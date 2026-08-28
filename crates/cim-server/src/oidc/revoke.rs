//! RFC 7009 token revocation endpoint.
//!
//! `POST /revoke` invalidates a refresh token by stamping
//! `refresh_token.revoked_at`. With the client registry retired there
//! is no client to authenticate: possession of the rotating refresh
//! token value (the `token` half of the opaque JSON) is the
//! credential, so a caller can only revoke a session they hold. Access
//! tokens carry no server-side kill switch — they die at their own
//! short expiry (the session admin surface revokes by refresh token
//! id).

use axum::{extract::RawForm, routing::post, Json, Router};

use cim_slo::errors;
use cim_storage::refresh_token::RefreshToken;
use cim_storage::Interface;

use crate::error::Result;
use crate::oidc::token::ClaimRefreshToken;
use crate::AppState;

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route("/revoke", post(revoke))
        .with_state(state)
}

#[derive(Debug, serde::Deserialize)]
pub struct RevokeOpts {
    pub token: String,
    #[serde(default)]
    pub token_type_hint: Option<String>,
}

async fn revoke(
    app: AppState,
    RawForm(bytes): RawForm,
) -> Result<Json<serde_json::Value>> {
    let opts: RevokeOpts = serde_urlencoded::from_bytes(&bytes)
        .map_err(|err| errors::bad_request(&err))?;

    let mut revoked: Option<String> = None;
    // Access tokens cannot be revoked statelessly; honour the hint by
    // skipping the refresh-token path only for a hint of access_token.
    let hinted_access = opts.token_type_hint.as_deref() == Some("access_token");
    if !hinted_access {
        if let Ok(parsed) =
            serde_json::from_str::<ClaimRefreshToken>(&opts.token)
        {
            if revoke_refresh(&app, &parsed.refresh_id, &parsed.token).await? {
                revoked = Some(format!("refresh_token:{}", parsed.refresh_id));
            }
        }
    }

    crate::services::audit::record(
        &app,
        "token",
        "rfc7009.revoke",
        revoked.as_deref().unwrap_or("opaque"),
        None,
        None,
        Some(serde_json::json!({
            "ok": revoked.is_some(),
            "hint": opts.token_type_hint,
        })),
    )
    .await;

    Ok(Json(serde_json::json!({ "revoked": revoked })))
}

/// Revoke a refresh token row when the presented inner value matches
/// the live (or currently rotating) token. Returns Ok(false) when the
/// token is unknown, already revoked, or the value does not match —
/// the response stays 200 per RFC 7009 §2.2 (token already invalid).
async fn revoke_refresh(
    app: &AppState,
    refresh_id: &str,
    token_value: &str,
) -> Result<bool> {
    let mut rt = RefreshToken {
        id: refresh_id.to_string(),
        ..Default::default()
    };
    if app.store.refresh.get(&mut rt).await.is_err() {
        return Ok(false);
    }
    if rt.revoked_at.is_some() {
        return Ok(false);
    }
    if rt.token != token_value && rt.obsolete_token != token_value {
        return Ok(false);
    }
    app.store.refresh.revoke(refresh_id).await?;
    Ok(true)
}
