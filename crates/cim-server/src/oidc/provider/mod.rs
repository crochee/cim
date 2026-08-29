//! OIDC provider HTTP surface — discovery, JWKS, `/authorize`,
//! `/token`, `/userinfo`, `/revoke` — all routed from one router so the
//! endpoints share a single mount point and a single audit perimeter.
//!
//! cim is itself an OIDC provider. The OAuth2 client registry was
//! retired: the only relying party is cim's own console/CLI, whose
//! identity in the data model is the self `oidc_provider` row
//! (name = [`crate::oidc::SELF_PROVIDER_NAME`]) registered by the
//! server at startup.
//!
//! Each handler file owns one endpoint's logic; this `mod.rs` owns the
//! single router that registers every OP route (using the `*_PATH`
//! constants from [`crate::oidc::protocol`]) and re-exports
//! [`discovery::openid_configuration`] for `services::bootstrap`.
//!
//! It also owns [`valid_scope`] — the single gate every grant runs
//! through. The actual audience for issued tokens is the self
//! provider id; [`audience_for`] returns it as a one-element slice so
//! grant handlers stop encoding it themselves.

pub mod authorize;
mod discovery;
mod jwks;
mod revoke;
mod token_handler;
mod userinfo;

pub use discovery::openid_configuration;

// Re-export the OP endpoint paths so external callers
// (`routes::AppRouter::fallback`, tests) reach them through the
// `provider` namespace — the canonical definitions still live in
// [`crate::oidc::protocol`].
pub use crate::oidc::protocol::{
    AUTHORIZE_PATH, DISCOVERY_PATH, JWKS_PATH, REVOKE_PATH, TOKEN_PATH,
    USERINFO_PATH,
};

use axum::{
    routing::{get, post},
    Router,
};

use cim_slo::{errors, Result};

use crate::oidc::protocol::{
    SCOPE_EMAIL, SCOPE_FEDERATED_ID, SCOPE_GROUPS, SCOPE_OFFLINE_ACCESS,
    SCOPE_OPENID, SCOPE_PROFILE,
};
use crate::AppState;

// Compile-time pin: `provider::mod` and `end_user::mod` reference the
// canonical name through `oidc::SELF_PROVIDER_NAME`; this assertion
// makes a future rename of the constant a `cargo build` failure here
// rather than a silent breakage in five call sites.
#[allow(dead_code)]
const _: &str = crate::oidc::SELF_PROVIDER_NAME;

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route(DISCOVERY_PATH, get(discovery::discovery_handler))
        .route(JWKS_PATH, get(jwks::jwk_handler))
        .route(AUTHORIZE_PATH, get(authorize::auth_handler))
        .route(TOKEN_PATH, post(token_handler::token_handler))
        .route(USERINFO_PATH, get(userinfo::userinfo))
        .route(REVOKE_PATH, post(revoke::revoke))
        .with_state(state)
}

/// Validate a scope set: `openid` is mandatory, every other scope must
/// be one the OP recognises. The cross-client audience scopes
/// (`audience:server:client_id:`) died with the client registry.
///
/// This only checks scope *names* — audience construction lives in
/// [`audience_for`], so callers never need to derive one from the
/// other.
pub async fn valid_scope(scopes: &[String]) -> Result<()> {
    let mut has_open_id_scope = false;
    let mut unrecognized = Vec::new();
    for scope in scopes {
        match scope.as_str() {
            SCOPE_OPENID => has_open_id_scope = true,
            SCOPE_OFFLINE_ACCESS | SCOPE_EMAIL | SCOPE_PROFILE
            | SCOPE_GROUPS | SCOPE_FEDERATED_ID => {}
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
pub fn audience_for(provider_id: &str) -> Vec<String> {
    if provider_id.is_empty() {
        vec![crate::oidc::SELF_PROVIDER_NAME.to_owned()]
    } else {
        vec![provider_id.to_owned()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(
            audience_for(""),
            vec![crate::oidc::SELF_PROVIDER_NAME.to_owned()]
        );
    }

    #[test]
    fn audience_for_returns_id_otherwise() {
        assert_eq!(audience_for("abc"), vec!["abc".to_owned()]);
    }
}
