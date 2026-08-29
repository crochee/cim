//! End-user login surface — the browser-facing OIDC flow.
//!
//! Two sides, two files, two paths:
//!
//! - [`page`] handles `GET /login`: renders the askama page with
//!   every `oidc_provider` row as radio buttons (the row named by
//!   the pending request's `client_id` — always the self 'cim' row —
//!   is selected), collects a username / password plus a hidden
//!   `state`, and posts the form to [`CALLBACK_PATH`], cim's
//!   internal login callback.
//! - [`callback`] handles `POST /login/callback` — the in-process
//!   "login callback". The pending request's `client_id` picks the
//!   provider row (overridable by the radio's `provider_id`): the
//!   self 'cim' row runs the local password grant, external rows
//!   forward the credentials to their token endpoint. Either way it
//!   redirects back to the relying party with `code` + `state`.
//!
//! This module is the in-process "relying party" of the login
//! experience. The OP (`crate::oidc::provider`) only depends on it
//! through [`LOGIN_PATH`] and the
//! [`crate::oidc::provider::authorize::AuthRequestState`] contract —
//! swap [`page`] for a new template (and [`callback`] for a new
//! handler) and the whole EU surface changes without touching OP
//! protocol logic. Federating to an external IdP doesn't change
//! either file: it runs through the `/token` `jwt-bearer` grant
//! ([`crate::oidc::authorize::jwt_bearer`]), not the EU browser login.
//! Password authentication lives in an inner `password` module at
//! the bottom of [`callback`] — shared by the self-password login
//! branch and the `/token` password grant.

// Shared with the `/token` password grant, which reuses the local
// password authenticator and the provider-by-client_id resolver.
pub(crate) mod callback;
mod page;

use axum::{
    routing::{get, post},
    Router,
};

use cim_slo::Result;
use cim_storage::authrequest;

use crate::AppState;

/// Route the end-user login **page** is served at. The OP redirects
/// `/authorize` requests here and the page registers its route from
/// this same constant — one source of truth for both sides.
pub const LOGIN_PATH: &str = "/login";

/// Route the login form **posts to** — cim's internal login
/// callback. The login page always posts here; which provider row
/// authenticates the user is decided from the pending request's
/// `client_id` inside the callback, not by the form. It is a
/// sub-path of [`LOGIN_PATH`] on purpose: the `cim_oidc_state` cookie
/// is scoped `path=/login`, and RFC 6265 path-match covers
/// `/login/callback` without widening the cookie to the whole site.
pub const CALLBACK_PATH: &str = "/login/callback";

/// Shown when the pending `/authorize` request is gone or expired —
/// the browser must restart the login round-trip.
pub(crate) const EXPIRED_SESSION_MESSAGE: &str =
    "Your sign-in session has expired. Please start again.";

/// Cookie name carrying the OIDC `state` for the in-process login
/// round-trip. `HttpOnly` keeps the value out of `document.cookie`
/// (XSS can't read it), `Secure` blocks plain HTTP, `SameSite=Lax`
/// is the OIDC-standard CSRF guard: a cross-site POST has no
/// SameSite cookie to send, so the state mismatch fails closed.
pub(crate) const STATE_COOKIE_NAME: &str = "cim_oidc_state";

/// `POST /login/callback` form fields. `state` ties the attempt to
/// the pending `/authorize` request; username/password are the
/// credentials for the chosen row's password flow. `provider_id` is
/// the radio selection (an `oidc_provider.id`); when absent or
/// stale the authenticating row is resolved from the pending
/// request's `client_id` (falling back to the self 'cim' row).
/// Everything else (scopes, nonce, redirect_uri, PKCE challenge) is
/// read back from that stored request.
#[derive(Debug, serde::Deserialize)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
    pub state: String,
    #[serde(default)]
    pub provider_id: Option<String>,
}

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route(LOGIN_PATH, get(page::password_login_html))
        .route(CALLBACK_PATH, post(callback::login_callback))
        .with_state(state)
}

/// Load the pending authorization request that `/authorize` persisted,
/// keyed by the `state` the login page received.
pub async fn get_auth_request(
    auth_request_store: &cim_storage::AuthRequestImpl,
    state: &str,
) -> Result<authrequest::AuthRequest> {
    auth_request_store.get_by_state(state).await
}
