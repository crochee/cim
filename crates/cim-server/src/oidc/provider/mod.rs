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
//! constants from [`crate::oidc::protocol`]).
//!
//! The discovery document is composed from the server config at
//! request time ([`discovery::openid_configuration`]) — nothing about
//! the OP's own metadata is stored in the `oidc_provider` row. Scope
//! validation and audience construction are token-issuance concerns
//! and live in [`crate::oidc::authorize`].

pub mod authorize;
mod discovery;
mod jwks;
mod revoke;
mod token_handler;
mod userinfo;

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
