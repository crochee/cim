//! End-user login surface — the browser-facing OIDC flow.
//!
//! Three files, three paths:
//!
//! - [`page`] handles `GET /login`: renders the askama password page
//!   under the self 'cim' row's identity, collects a username /
//!   password plus a hidden `state`, and posts the form to
//!   [`CALLBACK_PATH`], cim's internal login callback.
//! - [`callback`] handles `POST /login/callback` — the in-process
//!   "login callback". The self 'cim' row runs the local password
//!   grant and the round-trip redirects back to the relying party
//!   with `code` + `state`.
//! - [`mfa`] handles `POST /login/mfa` — the second-factor step.
//!   When the authenticated user has TOTP MFA enabled, the password
//!   callback pauses the round-trip with a one-shot `mfa_pending`
//!   row and renders the challenge page; this handler verifies the
//!   code and completes the request.
//!
//! This module is the in-process "relying party" of the login
//! experience. The OP (`crate::oidc::provider`) only depends on it
//! through [`LOGIN_PATH`] and the
//! [`crate::oidc::provider::authorize::AuthRequestState`] contract —
//! swap [`page`] for a new template (and [`callback`] for a new
//! handler) and the whole EU surface changes without touching OP
//! protocol logic. Federation to an external IdP runs through the
//! `/token` `jwt-bearer` grant
//! ([`crate::oidc::authorize::jwt_bearer`]), not the EU browser
//! login — the external password relay was removed (OAuth 2.1 /
//! RFC 9700 deprecate the resource-owner password grant). Password
//! authentication lives in an inner `password` module at the
//! bottom of [`callback`] — shared by the self-password login
//! branch and the `/token` password grant.

// Shared with the `/token` password grant, which reuses the local
// password authenticator and the provider-by-client_id resolver.
pub(crate) mod callback;
mod mfa;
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
/// callback. The login page always posts here; the self 'cim' row
/// authenticates the user. It is a sub-path of [`LOGIN_PATH`] on
/// purpose: the `cim_oidc_state` cookie is scoped `path=/login`, and
/// RFC 6265 path-match covers `/login/callback` without widening the
/// cookie to the whole site.
pub const CALLBACK_PATH: &str = "/login/callback";

/// Route the MFA challenge form **posts to** — the second-factor
/// step of the login round-trip. When the authenticated user has TOTP
/// MFA enabled, the password callback stores a one-shot
/// `mfa_pending` row and renders the challenge page; this route
/// verifies the code and completes the pending request. Like
/// [`CALLBACK_PATH`] it is a sub-path of [`LOGIN_PATH`], so the
/// `cim_oidc_state` cookie (path=/login) covers it without widening.
pub const MFA_PATH: &str = "/login/mfa";

/// Seconds an `mfa_pending` challenge stays valid. Matches the
/// auth-code TTL posture: the second factor is a fresh credential
/// and must not linger after the round-trip it protects.
pub(crate) const MFA_CHALLENGE_TTL_SECS: i64 = 300;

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
/// credentials for the self 'cim' row's password flow. Everything
/// else (scopes, nonce, redirect_uri, PKCE challenge) is read back
/// from that stored request.
#[derive(Debug, serde::Deserialize)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
    pub state: String,
}

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route(LOGIN_PATH, get(page::password_login_html))
        .route(CALLBACK_PATH, post(callback::login_callback))
        .route(MFA_PATH, post(mfa::mfa_challenge_callback))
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
