//! End-user MFA challenge — the second-factor step of the login
//! round-trip.
//!
//! When the authenticated user has TOTP MFA enabled, the password
//! callback ([`super::callback::login_self_password`]) does NOT
//! complete the pending request: it stores a one-shot `mfa_pending`
//! row (carrying the authenticated identity's claim, TTL-bound) and
//! renders this page ([`MfaChallenge`]) instead. The form posts
//! `state` + `code` to [`super::MFA_PATH`]; this handler verifies
//! the code against the stored secret (skew ±1), deletes the pending
//! row, and runs [`super::callback::complete_pending_request`] with
//! the stored claim so the OP mints the authorization code. Wrong
//! codes re-render the page with an error; the replica-shared
//! [`LoginLimiter`] gates the step on (ip, user id) with the same
//! budget as the password step.

use askama::Template;
use axum::extract::Form;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::{Cookie, CookieJar};
use chrono::Utc;
use http::{header, HeaderMap, StatusCode};

use crate::error::Result;
use crate::oidc::end_user::{
    callback, get_auth_request, EXPIRED_SESSION_MESSAGE, MFA_PATH,
    STATE_COOKIE_NAME,
};
use crate::oidc::store::{OIDCStore, OIDCStoreImpl};
use crate::services::ratelimit::LoginLimiter;
use crate::template::HtmlTemplate;
use crate::valid::ClientIp;
use crate::AppState;
use cim_slo::errors;
use cim_storage::user::User;
use cim_storage::Interface;

/// `POST /login/mfa` form fields: the auth-request state carried
/// over from the password page plus the TOTP code.
#[derive(Debug, serde::Deserialize)]
pub struct MfaForm {
    pub state: String,
    pub code: String,
}

/// The MFA challenge page — mirrors the password page's structure:
/// a hidden `state` riding the round-trip, a server-rendered error
/// banner, and the same post_url / hidden-attribute conventions.
#[derive(Template, Default)]
#[template(path = "mfa.html")]
pub struct MfaChallenge {
    /// Where the challenge form posts — always [`MFA_PATH`].
    pub post_url: String,
    /// Issuer URL of the self 'cim' provider row, rendered in the
    /// page footer for context (same as the password page).
    pub provider_issuer: String,
    /// Pending `/authorize` state carried back with the code.
    pub state: String,
    /// Server-side error rendered on the page (`None` = fresh page).
    pub error: Option<String>,
}

/// Render the MFA challenge page for the given auth-request state.
pub(crate) async fn render_mfa_page(
    app: &AppState,
    state: &str,
    error: Option<String>,
) -> Result<HtmlTemplate<MfaChallenge>> {
    let store = OIDCStoreImpl::new(app.clone());
    let self_row = store.self_provider().await?;
    Ok(HtmlTemplate(MfaChallenge {
        post_url: MFA_PATH.to_string(),
        provider_issuer: self_row.issuer,
        state: state.to_string(),
        error,
    }))
}

/// Render the challenge page with an error banner and either consume
/// (`terminal`) or re-issue (`retry`) the state cookie. Terminal
/// legs (CSRF failure, expired challenge) clear the cookie — the
/// round-trip cannot complete; retry legs (wrong code, rate limit)
/// keep it alive so the user can correct the code.
async fn mfa_failure_response(
    app: &AppState,
    jar: &CookieJar,
    state: &str,
    message: String,
    terminal: bool,
) -> Result<Response> {
    let page = render_mfa_page(app, state, Some(message)).await?;
    let response = (StatusCode::OK, page).into_response();
    Ok(if terminal {
        callback::add_consumed_cookie(response, jar)
    } else {
        callback::rebind_state_cookie(
            response,
            jar,
            state,
            app.config.auth_code_ttl,
        )
    })
}

/// `POST /login/mfa`: verify the TOTP code for a pending second-
/// factor challenge and complete the login round-trip. Reads
/// top-to-bottom: CSRF cookie binding, challenge lookup + expiry,
/// user re-check, rate gate, code verification, one-shot delete,
/// then the auth-code mint via [`callback::complete_pending_request`].
pub(super) async fn mfa_challenge_callback(
    app: AppState,
    jar: CookieJar,
    ip: ClientIp,
    Form(form): Form<MfaForm>,
) -> Result<Response> {
    // SameSite cookie binding, mirroring the password callback: the
    // form's `state` must match the cookie the GET /login set. A
    // cross-site POST has no cookie, so the comparison fails closed.
    let cookie_state = jar.get(STATE_COOKIE_NAME).map(|c| c.value().to_owned());
    if cookie_state.as_deref() != Some(form.state.as_str()) {
        return mfa_failure_response(
            &app,
            &jar,
            &form.state,
            EXPIRED_SESSION_MESSAGE.to_string(),
            true,
        )
        .await;
    }

    // Load the pending second-factor challenge; missing or expired →
    // the round-trip can no longer complete, restart login.
    let pending = match app.store.mfa_pending.get_by_state(&form.state).await {
        Ok(pending) => pending,
        Err(_) => {
            return mfa_failure_response(
                &app,
                &jar,
                &form.state,
                EXPIRED_SESSION_MESSAGE.to_string(),
                true,
            )
            .await;
        }
    };
    if Utc::now().timestamp() > pending.expiry {
        let _ = app.store.mfa_pending.delete(&pending).await;
        return mfa_failure_response(
            &app,
            &jar,
            &form.state,
            EXPIRED_SESSION_MESSAGE.to_string(),
            true,
        )
        .await;
    }

    // Re-load the user: the pending row carries only the id (the TOTP
    // secret never lands there), and this re-checks status / MFA
    // state in case the account changed mid-flow.
    let mut user = User {
        id: pending.user_id.clone(),
        ..Default::default()
    };
    app.store.user.get(&mut user).await?;
    if user.status == 0 || !user.mfa_enabled {
        let _ = app.store.mfa_pending.delete(&pending).await;
        return mfa_failure_response(
            &app,
            &jar,
            &form.state,
            EXPIRED_SESSION_MESSAGE.to_string(),
            true,
        )
        .await;
    }

    // Replica-shared brute-force gate on (ip, user id): the second
    // factor is a second credential and gets the same aggregate
    // budget as the password step.
    let limiter = LoginLimiter::new(
        &app.store.login_attempt,
        app.config.login_max_attempts,
        app.config.login_rate_window_secs,
    );
    let subject = LoginLimiter::subject(&ip.ip.to_string(), &user.id);
    let now = Utc::now().timestamp();
    if !limiter.allowed(&subject, now).await? {
        crate::metrics::incr_login_rejected();
        crate::services::audit::record(
            &app,
            "authn",
            "mfa.verify.rate_limited",
            &user.id,
            Some(&ip.ip.to_string()),
            Some(&user.account_id),
            Some(serde_json::json!({ "ok": false })),
        )
        .await;
        return mfa_failure_response(
            &app,
            &jar,
            &form.state,
            "Too many attempts. Try again later.".to_string(),
            false,
        )
        .await;
    }

    let secret = user.mfa_secret.as_deref().unwrap_or_default();
    if !crate::services::mfa::verify_totp(secret, &form.code) {
        let _ = limiter.record_failure(&subject, now).await;
        crate::services::audit::record(
            &app,
            "authn",
            "mfa.verify",
            &user.id,
            Some(&ip.ip.to_string()),
            Some(&user.account_id),
            Some(serde_json::json!({ "ok": false })),
        )
        .await;
        return mfa_failure_response(
            &app,
            &jar,
            &form.state,
            "Incorrect verification code.".to_string(),
            false,
        )
        .await;
    }

    // One-shot: delete the challenge before completing, so a replayed
    // POST cannot reuse the same code + row.
    app.store.mfa_pending.delete(&pending).await?;

    let auth_req =
        match get_auth_request(&app.store.auth_request, &form.state).await {
            Ok(req) => req,
            Err(_) => {
                return mfa_failure_response(
                    &app,
                    &jar,
                    &form.state,
                    EXPIRED_SESSION_MESSAGE.to_string(),
                    true,
                )
                .await;
            }
        };

    let store = OIDCStoreImpl::new(app.clone());
    let redirect_uri = match callback::complete_pending_request(
        &store,
        &app.config,
        &auth_req,
        &pending.claim,
    )
    .await
    {
        Ok(uri) => uri,
        Err(err) => {
            tracing::warn!("mfa login completion failed: {err}");
            return mfa_failure_response(
                &app,
                &jar,
                &form.state,
                EXPIRED_SESSION_MESSAGE.to_string(),
                true,
            )
            .await;
        }
    };

    crate::services::audit::record(
        &app,
        "authn",
        "mfa.verify",
        &user.id,
        Some(&ip.ip.to_string()),
        Some(&user.account_id),
        Some(serde_json::json!({ "ok": true })),
    )
    .await;

    // Success: redirect with code + state; the state cookie has done
    // its job, clear it (the auth code is the next CSRF barrier).
    let mut headers = HeaderMap::new();
    headers
        .insert(header::LOCATION, redirect_uri.parse().map_err(errors::any)?);
    Ok((
        StatusCode::FOUND,
        jar.clone().remove(Cookie::from(STATE_COOKIE_NAME)),
        headers,
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use askama::Template as _;

    use super::*;

    fn challenge() -> MfaChallenge {
        MfaChallenge {
            post_url: MFA_PATH.to_owned(),
            provider_issuer: "http://127.0.0.1:30050".to_owned(),
            state: "s1".to_owned(),
            error: None,
        }
    }

    #[test]
    fn template_renders_challenge_form_without_leaks() {
        let html = challenge().render().expect("template renders");

        // Hidden state rides along; the form posts to /login/mfa.
        assert!(html.contains("name=\"state\""));
        assert!(html.contains("value=\"s1\""));
        assert!(html.contains(&format!("action=\"{MFA_PATH}\"")));
        assert!(html.contains("name=\"code\""));
        // No template braces leak.
        assert!(!html.contains("{%"));
        assert!(!html.contains("{{"));
    }

    #[test]
    fn template_renders_server_side_error() {
        let mut c = challenge();
        c.error = Some("Incorrect verification code.".to_owned());
        let html = c.render().expect("template renders");

        assert!(html.contains("Incorrect verification code."));
        assert!(html.contains("role=\"alert\""));
        assert!(html.contains("aria-invalid=\"true\""));
    }

    #[test]
    fn mfa_path_is_a_login_subpath_for_cookie_coverage() {
        // The `cim_oidc_state` cookie is scoped path=/login; RFC 6265
        // path-match must cover the MFA POST without widening.
        assert!(MFA_PATH.starts_with(crate::oidc::end_user::LOGIN_PATH));
        assert_ne!(MFA_PATH, crate::oidc::end_user::CALLBACK_PATH);
    }
}
