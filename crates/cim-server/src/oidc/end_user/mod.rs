//! End-user login surface — the browser-facing OIDC flow
//! (`/login` HTML form, `/callback` POST that completes an
//! authorization request). Each route lives in its own handler file;
//! this `mod.rs` only stitches the sub-routers and exposes shared row
//! types.

mod callback;
mod login;

use axum::Router;

use crate::AppState;

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .merge(callback::router(state.clone()))
        .merge(login::router(state))
}

/// One identity provider row as rendered on the end-user login page.
/// The page is driven entirely by this database data — no client
/// credentials are ever collected from the user.
#[derive(Debug, Clone)]
pub struct ProviderRow {
    pub name: String,
    pub issuer: String,
}
