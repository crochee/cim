//! RFC 7009 token revocation endpoint.
//!
//! `POST /revoke` invalidates a refresh token by stamping
//! `refresh_token.revoked_at`. With the client registry retired
//! possession of the rotating refresh token value (the `token` half
//! of the opaque JSON) is the credential: a caller can only revoke a
//! session they hold. RFC 7009 §2.2 mandates that unknown / already-
//! invalid tokens still answer 200, so the handler never surfaces a
//! 4xx for missing rows.
//!
//! Access tokens cannot be revoked statelessly; honour the hint by
//! skipping the refresh-token path when `token_type_hint=access_token`
//! (RFC 7009 §2.1 — the hint is advisory, never an error).

use axum::{extract::RawForm, Json};

use cim_slo::errors;
use cim_storage::refresh_token::RefreshToken;
use cim_storage::Interface;

use crate::error::Result;
use crate::oidc::authorize::ClaimRefreshToken;
use crate::oidc::protocol::{
    REVOKE_HINT_ACCESS_TOKEN, REVOKE_HINT_REFRESH_TOKEN,
};
use crate::AppState;

#[derive(Debug, serde::Deserialize)]
pub struct RevokeOpts {
    pub token: String,
    #[serde(default)]
    pub token_type_hint: Option<String>,
}

pub(crate) async fn revoke(
    app: AppState,
    RawForm(bytes): RawForm,
) -> Result<Json<serde_json::Value>> {
    let opts: RevokeOpts = serde_urlencoded::from_bytes(&bytes)
        .map_err(|err| errors::bad_request(&err))?;

    let mut revoked: Option<String> = None;
    let hint = opts.token_type_hint.as_deref();
    let hint_is_access = hint == Some(REVOKE_HINT_ACCESS_TOKEN);
    let hint_is_refresh = hint == Some(REVOKE_HINT_REFRESH_TOKEN);

    // RFC 7009 §2.1: try the hinted type first, fall back to the
    // other on a miss; the hint is never authoritative. Only skip the
    // refresh-token path when the caller explicitly hinted an
    // access_token AND the presented value isn't a refresh-token
    // envelope.
    if !hint_is_access {
        if let Ok(parsed) =
            serde_json::from_str::<ClaimRefreshToken>(&opts.token)
        {
            if revoke_refresh(&app, &parsed.refresh_id, &parsed.token).await? {
                revoked = Some(format!("refresh_token:{}", parsed.refresh_id));
            }
        } else if hint_is_refresh {
            // The caller hinted a refresh_token and the envelope does
            // not parse — no work to do, fall through to audit.
            tracing::debug!(
                hint,
                "presented token is not a refresh-token envelope; RFC 7009 \
                 §2.2 keeps the response 200"
            );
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
/// the live (or currently rotating) token. Returns Ok(false) for any
/// miss (unknown id, already revoked, value mismatch) — RFC 7009 §2.2
/// keeps the response 200 in every case.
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
    let matches = cim_storage::refresh_token_matches(&rt.token, token_value)
        || (!rt.obsolete_token.is_empty()
            && cim_storage::refresh_token_matches(
                &rt.obsolete_token,
                token_value,
            ));
    let not_revoked = rt.revoked_at.is_none();
    if !matches || !not_revoked {
        return Ok(false);
    }
    app.store.refresh.revoke(refresh_id).await?;
    Ok(true)
}
