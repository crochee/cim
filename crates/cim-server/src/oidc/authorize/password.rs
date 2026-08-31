//! RFC 6749 §4.3 resource-owner password credentials grant.
//!
//! The client presents a username/password and cim authenticates
//! against its own user store via
//! [`crate::oidc::end_user::callback::password::authenticate`]
//! (CIM-006 timing equaliser included) — the same helper the
//! end-user login callback uses. The grant validates the requested
//! scopes first ([`crate::oidc::authorize::valid_scope`]), then
//! checks the credentials, then mints cim's own token set exactly
//! like the authorization-code grant: access token first, `at_hash`
//! for the id_token, a refresh token only when `offline_access` was
//! requested.
//!
//! The password grant is one of the OAuth2 grants the OP dispatches
//! from `/token` — new callers do not get a separate endpoint, they
//! talk to the same surface.

use async_trait::async_trait;
use chrono::Utc;
use http::HeaderMap;
use serde::Deserialize;
use std::net::IpAddr;

use cim_slo::{errors, Result};

use crate::oidc::authorize::{self, decode, Grant, TokenResponse};
use crate::oidc::end_user::callback::password as local_password;
use crate::oidc::store::{OIDCStore, OIDCStoreImpl};
use crate::services::ratelimit::LoginLimiter;
use crate::AppState;

#[derive(Debug, Deserialize)]
pub struct PasswordGrantOptions {
    pub username: String,
    pub password: String,
    /// Space-separated scope list, validated before the credentials
    /// are checked and echoed on the response.
    #[serde(default)]
    pub scope: String,
    /// OIDC `nonce`, echoed on the id_token so the RP can bind the
    /// response to the session it started.
    #[serde(default)]
    pub nonce: Option<String>,
    /// TOTP code, required when the account has MFA enabled (the
    /// grant refuses password-only authentication for MFA accounts).
    #[serde(default)]
    pub totp: Option<String>,
}

/// `grant_type=password`: validate the scope, authenticate against
/// the local user store, then mint cim's own token set (access + id,
/// plus a refresh token when `offline_access` is requested).
pub struct PasswordGrantHandler;

#[async_trait]
impl Grant for PasswordGrantHandler {
    fn grant_type(&self) -> &'static str {
        crate::oidc::protocol::GRANT_TYPE_PASSWORD
    }

    async fn handle(
        &self,
        app: &AppState,
        form: &[u8],
        _headers: &HeaderMap,
        client_ip: IpAddr,
    ) -> Result<TokenResponse> {
        let opts: PasswordGrantOptions = decode(form)?;
        let scopes: Vec<String> =
            opts.scope.split_whitespace().map(str::to_owned).collect();

        // Scope first, credentials second: a bad scope fails before
        // any password work is burned (and before the CIM-006 dummy
        // verify runs).
        crate::oidc::authorize::valid_scope(&scopes)?;

        // Replica-shared brute-force gate — the same MariaDB-backed
        // budget the browser login path enforces. RFC 6749 §4.3.2.1
        // requires the AS to protect the resource owner's password;
        // the gate runs BEFORE credential verification so an
        // exhausted window rejects without burning argon2 or leaking
        // anything about the account (one generic message for every
        // subject).
        let limiter = LoginLimiter::new(
            &app.store.login_attempt,
            app.config.login_max_attempts,
            app.config.login_rate_window_secs,
        );
        let subject =
            LoginLimiter::subject(&client_ip.to_string(), &opts.username);
        let now = Utc::now().timestamp();
        if !limiter.allowed(&subject, now).await? {
            crate::metrics::incr_login_rejected();
            crate::services::audit::record(
                app,
                "authn",
                "password.login.rate_limited",
                &opts.username,
                Some(&client_ip.to_string()),
                None,
                Some(serde_json::json!({ "ok": false })),
            )
            .await;
            return Err(errors::too_many_requests(
                "too many login attempts, try again later",
            ));
        }

        let identity = match local_password::authenticate(
            app.store.user.clone(),
            &opts.username,
            &opts.password,
        )
        .await
        {
            Ok(identity) => identity,
            Err(err) => {
                // Only actual credential failures burn budget — a
                // success must not count against the user.
                let _ = limiter.record_failure(&subject, now).await;
                crate::services::audit::record(
                    app,
                    "authn",
                    "password.login",
                    &opts.username,
                    Some(&client_ip.to_string()),
                    None,
                    Some(serde_json::json!({ "ok": false })),
                )
                .await;
                return Err(err);
            }
        };

        // MFA-capable accounts refuse password-only grants (OAuth 2.1
        // posture): the `totp` parameter must carry a current code
        // verified against the enrolled secret before any token is
        // minted. Missing / wrong codes are treated as credential
        // failures — they burn the same login budget as a bad
        // password, so an attacker cannot probe codes for free.
        if identity.mfa_enabled {
            let Some(code) = opts.totp.as_deref() else {
                return Err(errors::bad_request(
                    "totp code is required for MFA-enabled accounts",
                ));
            };
            let secret = identity.mfa_secret.as_deref().unwrap_or_default();
            if !crate::services::mfa::verify_totp(secret, code) {
                let _ = limiter.record_failure(&subject, now).await;
                crate::services::audit::record(
                    app,
                    "authn",
                    "password.login",
                    &opts.username,
                    Some(&client_ip.to_string()),
                    Some(&identity.account_id),
                    Some(serde_json::json!({ "ok": false, "mfa": true })),
                )
                .await;
                return Err(errors::bad_request("invalid totp code"));
            }
        }

        let store = OIDCStoreImpl::new(app.clone());
        let client_id = store.self_provider_id().await?;
        let result = mint_password_tokens(
            app,
            &client_id,
            &identity,
            &scopes,
            opts.nonce.as_deref(),
        )
        .await;

        let ok = result.is_ok();
        crate::services::audit::record_token_grant(
            app,
            "password",
            &opts.username,
            None,
            ok,
        )
        .await;
        Ok(result?)
    }
}

/// Mint cim's token set for a locally authenticated identity via the
/// shared issuance helpers ([`authorize::issue::mint_user_tokens`]
/// and [`authorize::issue::issue_refresh_session`]) — access token
/// first, `at_hash` for the id_token, refresh only for
/// `offline_access`. The OIDC `nonce` (if any) is bound to the
/// id_token and the refresh session, like the code grant binds the
/// stored request's nonce.
async fn mint_password_tokens(
    app: &AppState,
    client_id: &str,
    identity: &local_password::Identity,
    scopes: &[String],
    nonce: Option<&str>,
) -> Result<authorize::TokenResponse> {
    let minted = authorize::issue::mint_user_tokens(
        &app.access_token,
        &identity.claim,
        client_id,
        nonce,
        scopes,
    )
    .await?;
    let refresh_token_value = authorize::issue::issue_refresh_session(
        &app.store.refresh,
        client_id,
        &identity.claim,
        scopes,
        nonce.unwrap_or_default(),
    )
    .await?;

    Ok(authorize::TokenResponse {
        access_token: minted.access_token,
        token_type: "bearer".to_owned(),
        expires_in: minted.expires_in,
        refresh_token: refresh_token_value,
        id_token: Some(minted.id_token),
        scopes: Some(scopes.to_vec()),
    })
}
