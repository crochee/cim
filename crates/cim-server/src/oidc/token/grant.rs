//! Grant dispatcher for `/token`.
//!
//! Every OAuth2 grant the OP accepts is a [`Grant`] impl with three
//! responsibilities:
//!
//! - identify itself by the wire `grant_type` string;
//! - decode its own options from the form body;
//! - run the flow and produce a [`GrantOutcome`]
//!   ([`GrantOutcome::Token`] for RFC 6749 §4–§6 grants,
//!   [`GrantOutcome::Federation`] for RFC 7523 STS).
//!
//! The HTTP handler in `oidc::provider::token_handler` looks the
//! `grant_type` up in a single [`GrantRegistry`] and dispatches —
//! no per-grant `match` arm in the transport layer. New grants
//! register an impl, not a handler.
//!
//! Grants that need storage build an
//! [`OIDCStore`](crate::oidc::store::OIDCStore) aggregate facade from
//! the borrowed [`AppState`] — the facade is the mock seam grant
//! tests substitute, and the only abstraction that knows about the
//! four storage impls.
//!
//! Both the in-process RP (the cim console) and any external RP
//! consume the same `/token` endpoint — `client_credentials` and
//! `urn:ietf:params:oauth:grant-type:jwt-bearer` are how service
//! principals and federated workloads authenticate today; there is
//! no separate `/v1/internal/token` endpoint. This is the
//! "external and internal use the same surface" half of the
//! OIDC-architecture goal.

use std::collections::HashMap;

use async_trait::async_trait;
use http::HeaderMap;
use serde::de::DeserializeOwned;

use cim_slo::{errors, Result};

use crate::oidc::token::TokenResponse;
use crate::services::federation::FederationCredentials;
use crate::AppState;

/// Discriminated union of every response shape `/token` can return.
/// The HTTP layer chooses the JSON envelope per variant.
#[derive(Debug)]
pub enum GrantOutcome {
    /// RFC 6749 §5.1 / OIDC Core §3.1.3.2 — bearer tokens.
    Token(TokenResponse),
    /// RFC 7523 §2.2 / AWS STS AssumeRoleWithOIDC — session JWT +
    /// temporary AK/SK triple.
    Federation(FederationCredentials),
}

/// A single OAuth2 grant.
///
/// Grants are stateless structs holding a borrowed [`AppState`]
/// handle — they are constructed per request from the registry and
/// drop at the end of the handler. The trait is `async_trait` so
/// grant logic can chain async storage calls without blocking.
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
    ) -> Result<GrantOutcome>;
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
            Box::new(super::code::CodeGrantHandler),
            Box::new(super::refresh::RefreshGrantHandler),
            Box::new(super::client_credentials::ClientCredentialsGrantHandler),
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
    ) -> Result<GrantOutcome> {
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

// -----------------------------------------------------------------------------
// Federation grant adapter
//
// Federation lives in `services/federation.rs` (where the trust
// policy and the AK/SK issuance live). Wrap it as a `Grant` so the
// dispatcher doesn't need a fifth special arm.
// -----------------------------------------------------------------------------
pub mod jwt_bearer {
    use super::{decode, Grant, GrantOutcome};
    use crate::services::federation::{assume_role_with_oidc, AssertionOpts};
    use crate::AppState;
    use async_trait::async_trait;
    use cim_slo::Result;
    use http::HeaderMap;

    pub struct JwtBearerGrantHandler;

    #[async_trait]
    impl Grant for JwtBearerGrantHandler {
        fn grant_type(&self) -> &'static str {
            crate::oidc::protocol::GRANT_TYPE_JWT_BEARER
        }

        async fn handle(
            &self,
            app: &AppState,
            form: &[u8],
            _headers: &HeaderMap,
        ) -> Result<GrantOutcome> {
            let opts: AssertionOpts = decode(form)?;
            let creds = assume_role_with_oidc(app, &opts).await?;
            // Mirror the legacy token_handler audit hook so the
            // operator log keeps the same shape.
            crate::services::audit::record(
                app,
                "token",
                "federation.jwt_bearer",
                "external",
                None,
                None,
                Some(serde_json::json!({
                    "access_key_id": creds.access_key_id,
                })),
            )
            .await;
            Ok(GrantOutcome::Federation(creds))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_includes_all_four_grants() {
        let r = GrantRegistry::standard();
        let types: Vec<&str> = r.grant_types().collect();
        assert!(types
            .contains(&crate::oidc::protocol::GRANT_TYPE_AUTHORIZATION_CODE));
        assert!(
            types.contains(&crate::oidc::protocol::GRANT_TYPE_REFRESH_TOKEN)
        );
        assert!(types
            .contains(&crate::oidc::protocol::GRANT_TYPE_CLIENT_CREDENTIALS));
        assert!(types.contains(&crate::oidc::protocol::GRANT_TYPE_JWT_BEARER));
    }
}
