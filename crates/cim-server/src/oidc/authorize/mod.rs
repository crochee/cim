pub mod client_credentials;
pub mod code;
pub mod exchange;
pub mod issue;
pub mod jwt_bearer;
pub mod password;
pub mod refresh;

pub use jwt_bearer::JwtBearerGrantHandler;

use std::collections::HashMap;
use std::net::IpAddr;

use async_trait::async_trait;
use http::HeaderMap;
use serde::de::DeserializeOwned;

use cim_slo::{errors, Result};

use crate::AppState;

// Re-export grant-type constants so grant handlers (and external
// callers — `provider::token_handler`) read them from the same
// namespace the dispatch logic uses.
pub use crate::oidc::protocol::{
    GRANT_TYPE_AUTHORIZATION_CODE, GRANT_TYPE_CLIENT_CREDENTIALS,
    GRANT_TYPE_JWT_BEARER, GRANT_TYPE_PASSWORD, GRANT_TYPE_REFRESH_TOKEN,
};

// Re-export the issuance vocabulary ([`issue`]) so every consumer —
// the grants themselves, the OP endpoints, `tokenx` — keeps reading
// `authorize::Claims`, `authorize::TokenResponse`, `authorize::Token`,
// `authorize::valid_scope`, `authorize::audience_for`, … from the one
// namespace the dispatch logic uses.
pub use issue::{
    audience_for, valid_scope, ClaimRefreshToken, Claims, RefreshTokenHandler,
    Restriction, Token, TokenResponse,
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
    ///
    /// `client_ip` is the peer address the transport extracted
    /// (trusted proxy header when configured) — grants that gate on
    /// it (the password grant's replica-shared brute-force limiter)
    /// key their budget by it; the rest ignore it.
    async fn handle(
        &self,
        app: &AppState,
        form: &[u8],
        headers: &HeaderMap,
        client_ip: IpAddr,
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
            Box::new(exchange::ExchangeGrantHandler),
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
        client_ip: IpAddr,
    ) -> Result<TokenResponse> {
        let grant = self.by_type.get(grant_type).ok_or_else(|| {
            errors::bad_request(&format!("unknown grant type: {grant_type}"))
        })?;
        grant.handle(app, form, headers, client_ip).await
    }

    /// Iterate the registered grant_types — the registry-contract
    /// check used by tests. (The discovery document composes its own
    /// list from the [`crate::oidc::protocol`] constants.)
    #[cfg(test)]
    pub fn grant_types(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.by_type.keys().copied()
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
        assert!(
            types.contains(&crate::oidc::protocol::GRANT_TYPE_TOKEN_EXCHANGE)
        );
    }

    #[test]
    fn valid_scope_requires_openid_and_rejects_unknown() {
        valid_scope(&["openid".to_owned()]).unwrap();

        let err = valid_scope(&[]).unwrap_err();
        assert!(err.to_string().contains("openid"));

        let err = valid_scope(&["openid".to_owned(), "bogus".to_owned()]);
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
