//! End-user login surface — the browser-facing OIDC flow.
//!
//! Two sides, two files, two paths:
//!
//! - [`page`] handles `GET /login`: renders the askama page with
//!   every `oidc_provider` row as radio buttons (default selected
//!   = the self 'cim' row), collects a username / password plus a
//!   hidden `state`, and posts the form to [`CALLBACK_PATH`].
//! - [`callback`] handles `POST /login/callback` — the in-process
//!   "login callback": cim's own implementation of the same
//!   contract external IdP rows carry in their `login_callback_uri`
//!   column. It branches on the form's `provider_id`: the self
//!   'cim' row runs the password grant and redirects back to the
//!   relying party with `code` + `state`; any other row 302s the
//!   browser to that row's `login_callback_uri` so the external
//!   IdP can complete the flow.
//!
//! This module is the in-process "relying party" of the login
//! experience. The OP (`crate::oidc::provider`) only depends on it
//! through [`LOGIN_PATH`] and the
//! [`crate::oidc::provider::authorize::AuthRequestState`] contract —
//! swap [`page`] for a new template (and [`callback`] for a new
//! handler) and the whole EU surface changes without touching OP
//! protocol logic. Federating to an external IdP doesn't change
//! either file: just set `login_callback_uri` on the external
//! `oidc_provider` row and the callback handler redirects there.
//! Password authentication lives in an inner `password` module at
//! the bottom of [`callback`] — the only caller is the
//! [`SelfPassword`] authenticator impl in [`callback`].

mod callback;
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
/// callback. The self 'cim' `oidc_provider` row registers this same
/// value in its `login_callback_uri` column, so the column keeps a
/// single uniform meaning: "the URL the login flow hands the
/// browser to when this row is picked". It is a sub-path of
/// [`LOGIN_PATH`] on purpose: the `cim_oidc_state` cookie is scoped
/// `path=/login`, and RFC 6265 path-match covers `/login/callback`
/// without widening the cookie to the whole site.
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
/// the pending `/authorize` request; `provider_id` chooses which
/// `oidc_provider` row authenticates the user (the self 'cim' row
/// keeps the password flow, every other row 302s the browser to
/// that row's `login_callback_uri`).
/// Everything else (scopes, nonce, redirect_uri, PKCE challenge) is
/// read back from that stored request.
#[derive(Debug, serde::Deserialize)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
    pub state: String,
    #[serde(default)]
    pub provider_id: String,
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
