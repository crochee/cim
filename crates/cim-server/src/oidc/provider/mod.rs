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
//! Each handler file owns one route; this `mod.rs` only stitches the
//! sub-routers and re-exports [`discovery::openid_configuration`] for
//! `services::bootstrap::register_self_provider`, which mirrors the
//! discovery document into the provider row's `attrs` column.

pub mod authorize;
mod discovery;
mod jwks;
mod revoke;
mod token_handler;
mod userinfo;

pub use discovery::openid_configuration;

use axum::Router;

use crate::AppState;

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .merge(discovery::router(state.clone()))
        .merge(jwks::router(state.clone()))
        .merge(authorize::router(state.clone()))
        .merge(token_handler::router(state.clone()))
        .merge(userinfo::router(state.clone()))
        .merge(revoke::router(state))
}
