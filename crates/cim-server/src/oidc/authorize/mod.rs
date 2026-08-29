pub mod client_credentials;
pub mod code;
pub mod jwt_bearer;
pub mod password;
pub mod refresh;

pub use jwt_bearer::JwtBearerGrantHandler;

use std::collections::HashMap;

use async_trait::async_trait;
use chrono::Utc;
use http::HeaderMap;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use cim_slo::{errors, next_id, Result};
use cim_storage::{refresh_token, Claim, Interface};

use crate::AppState;

// Re-export grant-type constants so grant handlers (and external
// callers — `provider::token_handler`) read them from the same
// namespace the dispatch logic uses.
pub use crate::oidc::protocol::{
    GRANT_TYPE_AUTHORIZATION_CODE, GRANT_TYPE_CLIENT_CREDENTIALS,
    GRANT_TYPE_JWT_BEARER, GRANT_TYPE_PASSWORD, GRANT_TYPE_REFRESH_TOKEN,
};

// ---------------------------------------------------------------------------
// Grant dispatcher for `/token`.
//
// Every OAuth2 grant the OP accepts is a [`Grant`] impl with three
// responsibilities:
//
// - identify itself by the wire `grant_type` string;
// - decode its own options from the form body;
// - run the flow and produce a [`TokenResponse`]
//   (RFC 6749 §4–§6 grants and RFC 7523 federation alike).
//
// The HTTP handler in `oidc::provider::token_handler` looks the
// `grant_type` up in a single [`GrantRegistry`] and dispatches —
// no per-grant `match` arm in the transport layer. New grants
// register an impl, not a handler.
//
// Grants that need storage build an
// [`OIDCStore`](crate::oidc::store::OIDCStore) aggregate facade from
// the borrowed [`AppState`] — the facade is the mock seam grant
// tests substitute, and the only abstraction that knows about the
// four storage impls.
//
// Both the in-process RP (the cim console) and any external RP
// consume the same `/token` endpoint — `client_credentials` and
// `urn:ietf:params:oauth:grant-type:jwt-bearer` are how service
// principals and federated workloads authenticate today; there is
// no separate `/v1/internal/token` endpoint. This is the
// "external and internal use the same surface" half of the
// OIDC-architecture goal.
// ---------------------------------------------------------------------------

/// A single OAuth2 grant.
///
/// Grants are stateless structs holding a borrowed [`AppState`]
/// handle — they are constructed per request from the registry and
/// drop at the end of the handler. The trait is `async_trait` so
/// grant logic can chain async storage calls without blocking.
///
/// Every grant produces the same envelope: a [`TokenResponse`]. The
/// federation grant (RFC 7523 jwt-bearer) mints the session JWT on
/// this surface like any other grant — there is no separate STS
/// response shape and no stored federation session.
#[async_trait]
pub trait Grant: Send + Sync {
    /// Wire-level `grant_type` the OP advertises in
    /// `/token` dispatch (RFC 6749 §5.1, OIDC Core §3.1.3.2).
    fn grant_type(&self) -> &'static str;

    /// Decode the grant's options from the form body and run the
    /// flow. The dispatcher has already identified the right
    /// [`Grant`] impl — `decode` is just `serde_urlencoded::from_bytes`.
    /// Grants that need storage build an
    /// [`OIDCStore`](crate::oidc::store::OIDCStore) facade from the
    /// borrowed [`AppState`].
    async fn handle(
        &self,
        app: &AppState,
        form: &[u8],
        headers: &HeaderMap,
    ) -> Result<TokenResponse>;
}

/// Decode helper for grants whose options are a plain
/// `serde::DeserializeOwned` struct. Grants don't need to reimplement
/// this.
pub fn decode<T: DeserializeOwned>(form: &[u8]) -> Result<T> {
    serde_urlencoded::from_bytes(form).map_err(errors::any)
}

/// The production registry, built once and shared. Immutable, so it
/// is not protocol state and every replica builds the same
/// [`GrantRegistry::standard`].
static STANDARD: std::sync::LazyLock<GrantRegistry> =
    std::sync::LazyLock::new(GrantRegistry::build);

/// A registry of grant impls. The HTTP handler looks the grant up
/// once and forwards the form to it.
pub struct GrantRegistry {
    by_type: HashMap<&'static str, Box<dyn Grant>>,
}

impl GrantRegistry {
    /// The production registry: every grant the OP supports. Grant
    /// tests mock [`crate::oidc::store::OIDCStore`], not the
    /// registry, so there is no need for test registries.
    pub fn standard() -> &'static Self {
        &STANDARD
    }

    fn build() -> Self {
        let grants: Vec<Box<dyn Grant>> = vec![
            Box::new(code::CodeGrantHandler),
            Box::new(refresh::RefreshGrantHandler),
            Box::new(client_credentials::ClientCredentialsGrantHandler),
            Box::new(password::PasswordGrantHandler),
            Box::new(jwt_bearer::JwtBearerGrantHandler),
        ];
        let mut by_type = HashMap::with_capacity(grants.len());
        for grant in grants {
            by_type.insert(grant.grant_type(), grant);
        }
        Self { by_type }
    }

    /// Look up the grant impl for a `grant_type`. Returns
    /// [`cim_slo::errors::Error::BadRequest`] when the OP doesn't
    /// support the requested type — the same wire shape the legacy
    /// `match` arm produced.
    pub async fn dispatch(
        &self,
        grant_type: &str,
        app: &AppState,
        form: &[u8],
        headers: &HeaderMap,
    ) -> Result<TokenResponse> {
        let grant = self.by_type.get(grant_type).ok_or_else(|| {
            errors::bad_request(&format!("unknown grant type: {grant_type}"))
        })?;
        grant.handle(app, form, headers).await
    }

    /// Iterate the registered grant_types — the registry-contract
    /// check used by tests. (The discovery document composes its own
    /// list from the [`crate::oidc::protocol`] constants.)
    #[cfg(test)]
    pub fn grant_types(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.by_type.keys().copied()
    }
}

/// Validate a scope set: `openid` is mandatory, every other scope must
/// be one the OP recognises. The cross-client audience scopes
/// (`audience:server:client_id:`) died with the client registry.
///
/// This only checks scope *names* — audience construction lives in
/// [`audience_for`], so callers never need to derive one from the
/// other.
pub async fn valid_scope(scopes: &[String]) -> Result<()> {
    use cim_slo::errors;

    let mut has_open_id_scope = false;
    let mut unrecognized = Vec::new();
    for scope in scopes {
        match scope.as_str() {
            crate::oidc::protocol::SCOPE_OPENID => has_open_id_scope = true,
            crate::oidc::protocol::SCOPE_OFFLINE_ACCESS
            | crate::oidc::protocol::SCOPE_EMAIL
            | crate::oidc::protocol::SCOPE_PROFILE
            | crate::oidc::protocol::SCOPE_GROUPS
            | crate::oidc::protocol::SCOPE_FEDERATED_ID => {}
            _ => unrecognized.push(scope.clone()),
        }
    }
    if !has_open_id_scope {
        return Err(errors::bad_request(
            r#"Missing required scope(s) ["openid"]."#,
        ));
    }
    if !unrecognized.is_empty() {
        return Err(errors::bad_request(&format!(
            r#"Unrecognized scope(s) {:?}"#,
            unrecognized
        )));
    }
    Ok(())
}

/// The audience for tokens issued to the self provider row. With the
/// client registry retired the relying party of record is cim itself,
/// so the audience is its id (or the canonical name as a fallback).
/// Single string — RFC 7519 §4.1.3 single-aud form, which is all the
/// OP ever mints.
pub fn audience_for(provider_id: &str) -> String {
    if provider_id.is_empty() {
        crate::oidc::SELF_PROVIDER_NAME.to_owned()
    } else {
        provider_id.to_owned()
    }
}

#[async_trait]
pub trait Token {
    async fn token(&self, claims: &Claims) -> Result<(String, i64)>;
    /// Like [`Token::token`] but with an explicit lifetime in seconds
    /// (STS exchange caps tokens at the subject token's remaining life).
    /// No default: silently ignoring `ttl_sec` would mint tokens with
    /// the wrong lifetime.
    async fn token_with_ttl(
        &self,
        claims: &Claims,
        ttl_sec: i64,
    ) -> Result<(String, i64)>;
}

/// Hard restrictions carried by STS-exchanged tokens (a3s restricted
/// tokens). Restrictions only ever narrow what the subject could do:
/// normal policy evaluation still applies on top of them.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Restriction {
    /// Token is only valid inside these account subtrees (account ids).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<String>,
    /// Allowed `resource:action1,actionN` patterns, e.g.
    /// `crn:iam:user:get,update` or `crn:iam:*:*`. Empty = no narrowing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
}

/// JWT claims shared by access and id tokens. The OIDC `nonce`,
/// `aud`, `iss` and `at_hash` claims are exposed as proper fields so
/// RP code can verify them without re-parsing custom JSON.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Claims {
    /// Audience — single string per RFC 7519 §4.1.3 (single-aud form).
    pub aud: String,
    /// Issued at (UTC timestamp).
    pub iat: i64,
    /// Required — expiration time (UTC timestamp).
    pub exp: i64,
    /// Not before (UTC timestamp).
    pub nbf: i64,
    /// Issuer — the OP URL.
    pub iss: String,

    /// Unique token id, used for STS revocation.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub jti: String,

    /// Present when the token identifies an OAuth client (service
    /// principal) instead of a user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,

    /// OIDC nonce — emitted only on id_tokens; RP verifies it
    /// against the original `/authorize` request's `nonce`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,

    /// `at_hash` — base64url(SHA256(access_token)[..16]). Emitted on
    /// id_tokens per OIDC Core §3.1.3.7 / RFC 7519 §3.1.6. The full
    /// hash bytes are stored as a base64url string on the claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_hash: Option<String>,

    /// Roles granted directly by the token (federation / STS); resolved
    /// by the PDP without a principal lookup.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// Actor chain (RFC 8693 `act`): set on exchanged tokens to the
    /// subject that requested the exchange.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<String>,

    /// STS restrictions (see [`Restriction`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restriction: Option<Restriction>,

    #[serde(flatten)]
    pub claim: Claim,
}

#[derive(Debug, Clone, Deserialize, Default, Serialize)]
pub struct ClaimRefreshToken {
    pub refresh_id: String,
    pub token: String,
}

/// Token endpoint response (RFC 6749 §5.1, OIDC Core §3.1.3.2).
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    /// Seconds until expiry (RFC 6749 §5.1 requires it).
    pub expires_in: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
}

#[derive(Debug, Clone)]
pub struct RefreshTokenHandler<'a, R> {
    pub refresh_token_store: &'a R,
}

impl<R> RefreshTokenHandler<'_, R>
where
    R: Interface<T = refresh_token::RefreshToken>,
{
    /// Mint a fresh refresh-token row and return the opaque envelope
    /// (`ClaimRefreshToken` JSON) the OP returns from
    /// `grant_type=authorization_code`. The `refresh_token` row is the
    /// single source of truth for the session — no auxiliary bookkeeping
    /// table is touched (the earlier `offline_session` map was dropped
    /// as duplicative).
    pub async fn handle(
        &self,
        scopes: Vec<String>,
        client_id: &str,
        nonce: &str,
        claim: &Claim,
    ) -> Result<String> {
        let refresh_token = refresh_token::RefreshToken {
            id: next_id().map_err(errors::any)?.to_string(),
            client_id: client_id.to_string(),
            scopes: scopes.clone(),
            nonce: nonce.to_string(),
            token: uuid::Uuid::new_v4().to_string(),
            claim: claim.clone(),
            last_used_at: Utc::now().naive_utc(),
            ..Default::default()
        };
        let refresh_token_value = serde_json::to_string(&ClaimRefreshToken {
            refresh_id: refresh_token.id.clone(),
            token: refresh_token.token.clone(),
        })
        .map_err(errors::any)?;

        self.refresh_token_store.put(&refresh_token).await?;
        Ok(refresh_token_value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_includes_all_supported_grants() {
        let r = GrantRegistry::standard();
        let types: Vec<&str> = r.grant_types().collect();
        assert!(types
            .contains(&crate::oidc::protocol::GRANT_TYPE_AUTHORIZATION_CODE));
        assert!(
            types.contains(&crate::oidc::protocol::GRANT_TYPE_REFRESH_TOKEN)
        );
        assert!(types
            .contains(&crate::oidc::protocol::GRANT_TYPE_CLIENT_CREDENTIALS));
        assert!(types.contains(&crate::oidc::protocol::GRANT_TYPE_PASSWORD));
        assert!(types.contains(&crate::oidc::protocol::GRANT_TYPE_JWT_BEARER));
    }

    #[tokio::test]
    async fn valid_scope_requires_openid_and_rejects_unknown() {
        valid_scope(&["openid".to_owned()]).await.unwrap();

        let err = valid_scope(&[]).await.unwrap_err();
        assert!(err.to_string().contains("openid"));

        let err = valid_scope(&["openid".to_owned(), "bogus".to_owned()]).await;
        assert!(err.unwrap_err().to_string().contains("Unrecognized scope"));
    }

    #[test]
    fn audience_for_returns_self_name_when_id_empty() {
        assert_eq!(audience_for(""), crate::oidc::SELF_PROVIDER_NAME);
    }

    #[test]
    fn audience_for_returns_id_otherwise() {
        assert_eq!(audience_for("abc"), "abc");
    }
}
