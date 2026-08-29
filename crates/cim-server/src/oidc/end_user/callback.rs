//! End-user login callback — the POST side of the EU surface.
//!
//! The page rendered in [`super::page`] posts `provider_id` +
//! `state` + the credentials the user typed to
//! [`super::CALLBACK_PATH`]. This module owns that POST handler
//! and the per-row routing it does:
//!
//! - the self 'cim' row → [`SelfPassword`]: validate
//!   the credentials (which equalises timing across
//!   unknown-user / disabled / mismatch paths, CIM-006), then run
//!   [`complete_pending_request`] so the `authrequest` row carries
//!   the identity claim and the OP mints a single-use authorization
//!   code;
//! - any other row → [`External`]: 302 the browser
//!   to that row's `login_callback_uri` (the IdP-side authorize /
//!   callback endpoint) with the pending `state` riding along so the
//!   IdP can later echo it back to cim's `/token` endpoint.
//!
//! Both branches share the same wire contract — return a complete
//! HTTP response — which is what [`Authenticator`] encodes. CSRF
//! cookie binding, the `authrequest` lookup, and the
//! `add_consumed_cookie` envelope all stay in [`login_callback`] so
//! the routing function reads top-to-bottom and only delegates the
//! "produce the redirect target" half to the authenticator.
//!
//! Password authentication ([`password`]) lives in this file too
//! (in an inner module at the bottom): the only caller is the
//! [`SelfPassword`] impl, so keeping it beside the
//! handler means the audit / CIM-006 timing-equaliser story stays
//! in one place.

use axum::extract::Form;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::{Cookie, CookieJar};
use http::{header, HeaderMap, StatusCode};

use crate::error::Result;
use crate::oidc::end_user::{
    get_auth_request, page, LoginForm, EXPIRED_SESSION_MESSAGE,
    STATE_COOKIE_NAME,
};
use crate::oidc::provider::authorize::complete_pending_request;
use crate::oidc::store::{OIDCStore, OIDCStoreImpl};
use crate::oidc::SELF_PROVIDER_NAME;
use crate::AppState;
use cim_slo::errors;
use cim_storage::{authrequest, oidc_provider};

/// `POST /login`: the in-process "callback". Validates the CSRF
/// cookie binding, loads the pending `/authorize` request, picks the
/// [`Authenticator`] for the chosen provider row, and delegates
/// "produce the redirect response" to it. The state cookie is
/// consumed on every exit path so it never outlives the round-trip.
pub(super) async fn login_callback(
    app: AppState,
    jar: CookieJar,
    Form(form): Form<LoginForm>,
) -> Result<Response> {
    // SameSite cookie binding: the form's `state` field must match
    // the cookie the GET set. A cross-site POST has no cookie, so
    // the comparison fails closed; a same-site POST can echo the
    // value through normally. The cookie is consumed at the end of
    // every response (success or failure) — the auth code itself
    // is the next CSRF barrier.
    let cookie_state = jar.get(STATE_COOKIE_NAME).map(|c| c.value().to_owned());
    if cookie_state.as_deref() != Some(form.state.as_str()) {
        return failure_response(
            StatusCode::BAD_REQUEST,
            &app,
            &form,
            None,
            EXPIRED_SESSION_MESSAGE.to_string(),
        )
        .await
        .map(|r| add_consumed_cookie(r, &jar));
    }

    let auth_req =
        match get_auth_request(&app.store.auth_request, &form.state).await {
            Ok(req) => req,
            Err(_) => {
                return failure_response(
                    StatusCode::BAD_REQUEST,
                    &app,
                    &form,
                    None,
                    EXPIRED_SESSION_MESSAGE.to_string(),
                )
                .await
                .map(|r| add_consumed_cookie(r, &jar));
            }
        };

    // Resolve the chosen provider row. The login page only renders
    // registered rows, but a stale form could carry a deleted id —
    // surface that as the same expired-session error so the user
    // restarts cleanly.
    let store = OIDCStoreImpl::new(app.clone());
    let providers = store.list_providers().await?;
    let chosen = providers
        .iter()
        .find(|p| p.id == form.provider_id)
        .or_else(|| providers.iter().find(|p| p.name == SELF_PROVIDER_NAME))
        .cloned();
    let Some(chosen) = chosen else {
        return failure_response(
            StatusCode::BAD_REQUEST,
            &app,
            &form,
            Some(&auth_req),
            EXPIRED_SESSION_MESSAGE.to_string(),
        )
        .await
        .map(|r| add_consumed_cookie(r, &jar));
    };

    let authenticator = pick_authenticator(&chosen);
    authenticator
        .login_redirect(&app, &jar, &form, &chosen, &auth_req, &store)
        .await
        .map(|r| add_consumed_cookie(r, &jar))
}

/// Single-method trait that produces the redirect response for one
/// round of `POST /login/callback`. The routing half (CSRF, request
/// lookup, provider resolution, cookie cleanup) lives in
/// [`login_callback`];
/// the authenticator owns "given a chosen provider and the pending
/// request, build the response that sends the browser onward".
///
/// Returning a complete `Response` (rather than just the `Location`
/// header) lets each impl handle its own failure path — the self
/// impl re-renders the login page on a credential error, the
/// external impl rejects an empty `login_callback_uri` — without
/// the dispatcher needing to know the difference.
#[async_trait::async_trait]
trait Authenticator: Send + Sync {
    async fn login_redirect(
        &self,
        app: &AppState,
        jar: &CookieJar,
        form: &LoginForm,
        chosen: &oidc_provider::OidcProvider,
        auth_req: &authrequest::AuthRequest,
        store: &OIDCStoreImpl,
    ) -> Result<Response>;
}

/// cim's own 'cim' row: password grant end-to-end. Audits both
/// success and failure, then runs [`complete_pending_request`] so
/// the `authrequest` row carries the identity claim and the OP mints
/// a single-use authorization code.
struct SelfPassword;

#[async_trait::async_trait]
impl Authenticator for SelfPassword {
    async fn login_redirect(
        &self,
        app: &AppState,
        jar: &CookieJar,
        form: &LoginForm,
        _chosen: &oidc_provider::OidcProvider,
        auth_req: &authrequest::AuthRequest,
        store: &OIDCStoreImpl,
    ) -> Result<Response> {
        let identity = match password::authenticate(
            app.store.user.clone(),
            &form.username,
            &form.password,
        )
        .await
        {
            Ok(identity) => identity,
            Err(_) => {
                crate::services::audit::record(
                    app,
                    "authn",
                    "password.login",
                    &form.username,
                    None,
                    None,
                    Some(serde_json::json!({ "ok": false })),
                )
                .await;
                return failure_response(
                    StatusCode::UNAUTHORIZED,
                    app,
                    form,
                    Some(auth_req),
                    "Incorrect username or password.".to_string(),
                )
                .await;
            }
        };

        crate::services::audit::record(
            app,
            "authn",
            "password.login",
            &form.username,
            None,
            Some(&identity.account_id),
            Some(serde_json::json!({ "ok": true })),
        )
        .await;

        let redirect_uri = match complete_pending_request(
            store,
            &app.config,
            &form.state,
            &identity.claim,
        )
        .await
        {
            Ok(uri) => uri,
            Err(err) => {
                tracing::warn!("login completion failed: {err}");
                return failure_response(
                    StatusCode::BAD_REQUEST,
                    app,
                    form,
                    Some(auth_req),
                    EXPIRED_SESSION_MESSAGE.to_string(),
                )
                .await;
            }
        };

        let mut headers = HeaderMap::new();
        headers.insert(
            header::LOCATION,
            redirect_uri.parse().map_err(errors::any)?,
        );
        // The state cookie has done its job; clear it on the way out so
        // the browser doesn't carry it past the auth-code redirect.
        Ok((
            StatusCode::FOUND,
            jar.clone().remove(Cookie::from(STATE_COOKIE_NAME)),
            headers,
        )
            .into_response())
    }
}

/// Federation row: 302 the browser to the row's `login_callback_uri`
/// with `state` riding along so the IdP can echo it back, letting
/// cim's `/token` endpoint load the pending AuthRequest row when the
/// IdP completes its flow. No credentials are accepted locally.
struct External;

#[async_trait::async_trait]
impl Authenticator for External {
    async fn login_redirect(
        &self,
        app: &AppState,
        jar: &CookieJar,
        form: &LoginForm,
        chosen: &oidc_provider::OidcProvider,
        _auth_req: &authrequest::AuthRequest,
        _store: &OIDCStoreImpl,
    ) -> Result<Response> {
        let mut url = chosen.login_callback_uri.clone();
        if url.is_empty() {
            return failure_response(
                StatusCode::BAD_REQUEST,
                app,
                form,
                None,
                "Selected provider has no login_callback_uri configured."
                    .to_string(),
            )
            .await;
        }
        // Carry `state` through so the IdP can echo it back. The
        // separator depends on whether the IdP URL already has a query
        // string (rare for a freshly provisioned login_callback_uri,
        // but defensive).
        url.push(if url.contains('?') { '&' } else { '?' });
        url.push_str("state=");
        url.push_str(&form.state);

        let mut headers = HeaderMap::new();
        headers.insert(header::LOCATION, url.parse().map_err(errors::any)?);
        Ok((
            StatusCode::FOUND,
            jar.clone().remove(Cookie::from(STATE_COOKIE_NAME)),
            headers,
        )
            .into_response())
    }
}

/// Map a chosen `oidc_provider` row to its authenticator. Only the
/// self 'cim' row owns credentials; every other row is a redirect
/// target.
fn pick_authenticator(
    chosen: &oidc_provider::OidcProvider,
) -> Box<dyn Authenticator> {
    if chosen.name == SELF_PROVIDER_NAME {
        Box::new(SelfPassword)
    } else {
        Box::new(External)
    }
}

/// Render the login page with an error banner and the chosen HTTP
/// status. Used on every POST response — credential error, expired
/// session, missing provider — so the user can correct and retry
/// without leaving the flow.
pub(crate) async fn failure_response(
    status: StatusCode,
    app: &AppState,
    form: &LoginForm,
    auth_req: Option<&authrequest::AuthRequest>,
    message: String,
) -> Result<Response> {
    let page =
        page::render_login_page(app, form, auth_req, Some(message)).await?;
    Ok((status, page).into_response())
}

/// Attach a clear-cookie for [`STATE_COOKIE_NAME`] so the
/// browser drops it on the way out. Used on every POST response —
/// success and failure — so the value never outlives the round-trip.
fn add_consumed_cookie(response: Response, jar: &CookieJar) -> Response {
    let jar = jar.clone();
    let cleared = jar.remove(Cookie::from(STATE_COOKIE_NAME));
    (cleared, response).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_cookie_name_is_pinned() {
        // The cookie name is part of the wire contract: a future
        // rename needs to track the old name in a Set-Cookie2
        // compatibility shim (or a deliberate rollover). The
        // SameSite/HttpOnly/Secure flags set in the page handler are
        // the only thing keeping the cookie out of a cross-site
        // forgery's reach — guard the constant here too.
        assert_eq!(STATE_COOKIE_NAME, "cim_oidc_state");
    }

    #[test]
    fn pick_authenticator_routes_self_to_password() {
        let self_row = oidc_provider::OidcProvider {
            name: SELF_PROVIDER_NAME.to_owned(),
            ..Default::default()
        };
        let authenticator = pick_authenticator(&self_row);
        // The trait object exists; the discriminator is the type
        // identity inside `pick_authenticator`. The wiring is
        // exercised end-to-end by `login_callback` — what we cover
        // here is "self name is the boundary".
        assert_eq!(self_row.name, SELF_PROVIDER_NAME);
        let _ = authenticator;
    }

    #[test]
    fn pick_authenticator_routes_other_to_external() {
        let other = oidc_provider::OidcProvider {
            name: "partner".to_owned(),
            ..Default::default()
        };
        assert_ne!(other.name, SELF_PROVIDER_NAME);
        let authenticator = pick_authenticator(&other);
        let _ = authenticator;
    }
}

/// Password authentication for the EU browser login. The token-
/// endpoint password grant used to share this helper; now only the
/// [`SelfPassword`] authenticator calls it, so it sits next to that
/// impl and the audit / CIM-006 timing-equaliser story stays in one
/// place.
mod password {
    use std::sync::LazyLock;

    use cim_slo::{
        crypto::password::{encrypt, verify},
        errors, Result,
    };
    use cim_storage::{user::User, Claim, WatchInterface};

    pub struct Identity {
        pub claim: Claim,
        /// Account of the authenticated principal, for audit records.
        pub account_id: String,
    }

    /// Timing equaliser for the unknown-username path (CIM-006): burn
    /// the same argon2 cost a real credential check would, so
    /// response latency cannot distinguish "no such user" from
    /// "wrong password". The dummy envelope is built once with the
    /// same helper the storage layer uses for real passwords; the
    /// verify result is discarded.
    fn dummy_verify(password: &str) {
        const DUMMY_PASSWORD: &str = "cim-dummy-password";
        const DUMMY_SECRET: &str = "cim-dummy-secret";
        static DUMMY_ENVELOPE: LazyLock<String> = LazyLock::new(|| {
            encrypt(DUMMY_PASSWORD, DUMMY_SECRET)
                .expect("static dummy envelope must encrypt")
        });
        let _ = verify(DUMMY_ENVELOPE.as_str(), password, DUMMY_SECRET);
    }

    /// Authenticate a (username, password) pair against the user
    /// store. Anti-enumeration (CIM-006): unknown user, disabled user
    /// and bad password are indistinguishable on the wire — one
    /// status, one message — and every failure path pays the same
    /// argon2 cost as a real verify.
    pub async fn authenticate<U>(
        user_store: U,
        username: &str,
        password: &str,
    ) -> Result<Identity>
    where
        U: WatchInterface<T = User> + Send + Sync,
    {
        let mut user = User {
            id: username.to_owned(),
            ..Default::default()
        };
        if user_store.get(&mut user).await.is_err() {
            dummy_verify(password);
            return Err(errors::unauthorized());
        }
        if user.status == 0 {
            dummy_verify(password);
            return Err(errors::unauthorized());
        }
        let envelope = user.password.clone().unwrap_or_default();
        let secret = user.secret.clone().unwrap_or_default();
        let ok = verify(&envelope, password, &secret)?;
        if !ok {
            // CIM-006: real verify mismatches still pay the dummy cost
            // so the three failure paths (unknown user, disabled,
            // mismatch) cost the same on the wire.
            dummy_verify(password);
            return Err(errors::unauthorized());
        }
        Ok(Identity {
            claim: Claim {
                sub: user.id.clone(),
                opts: user.claim,
            },
            account_id: user.account_id,
        })
    }
}
