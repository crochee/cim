pub mod client_credentials;
pub mod code;
pub mod grant;
pub mod refresh;
pub mod tokenx;

pub use grant::jwt_bearer::JwtBearerGrantHandler;

use async_trait::async_trait;
use chrono::Utc;
use serde::{Deserialize, Serialize};

use cim_slo::{errors, next_id, Result};
use cim_storage::{
    oidc_provider, refresh_token, Claim, Interface, List, Pagination,
};

pub use tokenx::AccessToken;

// Re-export grant-type constants so grant handlers (and external
// callers — `provider::token_handler`) read them from the same
// namespace the dispatch logic uses.
pub use crate::oidc::protocol::{
    GRANT_TYPE_AUTHORIZATION_CODE, GRANT_TYPE_CLIENT_CREDENTIALS,
    GRANT_TYPE_JWT_BEARER, GRANT_TYPE_REFRESH_TOKEN,
};

/// Resolve the self provider id (the relying party of record for
/// first-party grants). Errors when no self row is registered —
/// callers depend on a non-empty audience and a registered row is
/// the only source of truth for it.
pub async fn self_provider_id(
    provider_store: &impl Interface<
        T = oidc_provider::OidcProvider,
        L = oidc_provider::ListParams,
    >,
) -> Result<String> {
    let mut providers = List::default();
    provider_store
        .list(
            &oidc_provider::ListParams {
                id: None,
                name: Some(crate::oidc::SELF_PROVIDER_NAME.to_string()),
                pagination: Pagination {
                    count_disable: true,
                    limit: 1,
                    ..Default::default()
                },
            },
            &mut providers,
        )
        .await?;
    providers
        .data
        .into_iter()
        .next()
        .map(|p| p.id)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| errors::forbidden("self provider not registered"))
}

#[async_trait]
pub trait Token {
    async fn token(&self, claims: &Claims) -> Result<(String, i64)>;
    /// Like [`Token::token`] but with an explicit lifetime in seconds
    /// (STS exchange caps tokens at the subject token's remaining life).
    async fn token_with_ttl(
        &self,
        claims: &Claims,
        ttl_sec: i64,
    ) -> Result<(String, i64)> {
        let _ = ttl_sec;
        self.token(claims).await
    }
    async fn verify(&self, token: &str) -> Result<Claims>;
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
    pub expires_in: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    /// RFC 8693 token exchange: type of the issued token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_token_type: Option<String>,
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
