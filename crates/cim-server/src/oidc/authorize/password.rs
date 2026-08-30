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
use http::HeaderMap;
use serde::Deserialize;

use cim_slo::Result;

use crate::oidc::authorize::{self, decode, Grant, TokenResponse};
use crate::oidc::end_user::callback::password as local_password;
use crate::oidc::store::{OIDCStore, OIDCStoreImpl};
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
    ) -> Result<TokenResponse> {
        let opts: PasswordGrantOptions = decode(form)?;
        let scopes: Vec<String> =
            opts.scope.split_whitespace().map(str::to_owned).collect();

        // Scope first, credentials second: a bad scope fails before
        // any password work is burned (and before the CIM-006 dummy
        // verify runs).
        crate::oidc::authorize::valid_scope(&scopes)?;
        let identity = local_password::authenticate(
            app.store.user.clone(),
            &opts.username,
            &opts.password,
        )
        .await?;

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
