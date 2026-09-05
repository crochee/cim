//! OIDC Core §5 RP-Initiated Logout — `/end_session`.
//!
//! The OP keeps no ambient browser session (it is stateless; the
//! login-page cookie only covers the authorize round-trip), so the
//! session state worth ending is the user's live refresh sessions.
//! `end_session` with an `id_token_hint` validates the hint and
//! revokes every live refresh session of that subject (one logout
//! ends all the user's devices). `post_logout_redirect_uri` must
//! share the OP issuer's origin (same rule as `/authorize`) and is
//! echoed back with the optional `state` appended.
//!
//! Both GET (query parameters) and POST (form-encoded body) are
//! served — RFCs allow either; some RPs avoid tokens in URLs.

use std::collections::HashSet;
use std::iter::once;

use axum::{
    extract::{Query, RawForm},
    response::{IntoResponse, Redirect},
};
use http::StatusCode;
use serde::Deserialize;

use cim_slo::errors;

use crate::error::Result;
use crate::oidc::provider::authorize::validate_redirect_uri;
use crate::oidc::store::{OIDCStore, OIDCStoreImpl};
use crate::AppState;

#[derive(Debug, Deserialize)]
pub struct EndSessionParams {
    #[serde(default)]
    pub id_token_hint: Option<String>,
    #[serde(default)]
    pub post_logout_redirect_uri: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
}

/// GET `/end_session` — parameters arrive as query strings.
pub(crate) async fn end_session_get(
    app: AppState,
    Query(params): Query<EndSessionParams>,
) -> Result<impl IntoResponse> {
    end_session(app, &params).await
}

/// POST `/end_session` — same contract, form-encoded body.
pub(crate) async fn end_session_post(
    app: AppState,
    RawForm(bytes): RawForm,
) -> Result<impl IntoResponse> {
    let params: EndSessionParams =
        serde_urlencoded::from_bytes(&bytes).map_err(errors::any)?;
    end_session(app, &params).await
}

async fn end_session(
    app: AppState,
    params: &EndSessionParams,
) -> Result<impl IntoResponse> {
    if let Some(hint) = &params.id_token_hint {
        let store = OIDCStoreImpl::new(app.clone());
        let aud: HashSet<String> =
            once(store.self_provider_id().await?).collect();
        let claims = app
            .access_token
            .verify_aud(hint, &aud)
            .await
            .map_err(|_| errors::bad_request("invalid id_token_hint"))?;
        let client_id = store.self_provider_id().await?;
        store
            .revoke_sessions_for_subject(&client_id, &claims.claim.sub)
            .await?;
        crate::services::audit::record(
            &app,
            "authn",
            "end_session",
            &claims.claim.sub,
            None,
            None,
            Some(serde_json::json!({ "ok": true })),
        )
        .await;
    }

    match &params.post_logout_redirect_uri {
        Some(uri)
            if validate_redirect_uri(
                &app.config.base_url(),
                uri,
                app.config.allow_localhost_redirect,
            ) =>
        {
            let mut target = uri.clone();
            if let Some(state) = &params.state {
                let sep = if uri.contains('?') { '&' } else { '?' };
                target.push(sep);
                target.push_str("state=");
                target.push_str(state);
            }
            Ok(Redirect::to(&target).into_response())
        }
        Some(_) => {
            Err(errors::bad_request("Invalid post_logout_redirect_uri").into())
        }
        None => Ok(StatusCode::OK.into_response()),
    }
}
