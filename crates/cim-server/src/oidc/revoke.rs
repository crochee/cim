//! RFC 7009 token revocation endpoint.
//!
//! `POST /revoke` invalidates a refresh token (and optionally an access
//! token) by writing its `jti` into the revocation table. Confidential-
//! client-only per RFC 7009 §2.1 (matches the rest of the /token
//! surface).
//!
//! For the cim storage model, refresh tokens have a stable `id` that
//! also serves as their revocation key (`refresh_id`). Access tokens
//! carry a `jti` minted at signing time. Both lookups hit the same
//! `revocation` table.

use axum::{extract::RawForm, http::HeaderMap, routing::post, Json, Router};
use chrono::Utc;
use serde::Deserialize;

use crate::auth::basic_credentials;
use crate::error::{AppError, Result};
use crate::oidc::token::ClaimRefreshToken;
use crate::AppState;
use cim_slo::{errors, next_id};
use cim_storage::{
    client::Client, refresh_token::RefreshToken, revocation::Revocation,
    Interface,
};

/// Default revocation lifetime for /revoke (RFC 7009 §2.2 recommends
/// the token's full remaining lifetime; we floor at 7d so a refresh
/// token revoked today stays dead for its absolute ceiling).
const DEFAULT_REVOKE_TTL: i64 = 7 * 24 * 60 * 60;

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route("/revoke", post(revoke))
        .with_state(state)
}

#[derive(Debug, Deserialize)]
pub struct RevokeOpts {
    /// RFC 7009 §2.1: required. The token to revoke. Accept either a
    /// refresh token envelope (JSON: `{"refresh_id","token"}`) or a
    /// raw JWT access token.
    pub token: String,
    /// RFC 7009 §2.1: optional. `access_token` or `refresh_token`.
    #[serde(default)]
    pub token_type_hint: Option<String>,
}

async fn revoke(
    app: AppState,
    headers: HeaderMap,
    RawForm(bytes): RawForm,
) -> Result<Json<serde_json::Value>> {
    let opts: RevokeOpts =
        serde_urlencoded::from_bytes(&bytes).map_err(errors::any)?;
    tracing::info!(token_len = opts.token.len(), hint = ?opts.token_type_hint, "revoke request received");

    let client = resolve_client(&app, &headers, &bytes).await?;

    let now = Utc::now().timestamp();
    let hinted = opts.token_type_hint.as_deref();
    let mut revoked: Option<String> = None;

    if hinted != Some("access_token") {
        if let Some(refresh_id) = try_parse_refresh_token(&opts.token) {
            if let Some(id) =
                revoke_refresh(&app, &client, &refresh_id, now).await?
            {
                revoked = Some(format!("refresh_token:{id}"));
            }
        }
    }

    if revoked.is_none() && hinted != Some("refresh_token") {
        let id = next_id().map_err(errors::any)?.to_string();
        app.store
            .revocation
            .put(&Revocation {
                id,
                token_id: opts.token.clone(),
                expiration: now + DEFAULT_REVOKE_TTL,
                desc: "rfc7009.revoke".to_string(),
                ..Default::default()
            })
            .await?;
        revoked = Some(format!("opaque:{}", opts.token));
    }

    crate::services::audit::record(
        &app,
        "token",
        "revoke",
        &client.id,
        None,
        Some(&client.account_id),
        Some(serde_json::json!({
            "ok": revoked.is_some(),
            "hint": hinted,
        })),
    )
    .await;

    Ok(Json(serde_json::json!({ "revoked": revoked })))
}

async fn resolve_client(
    app: &AppState,
    headers: &HeaderMap,
    bytes: &[u8],
) -> std::result::Result<Client, AppError> {
    #[derive(Deserialize)]
    struct Form {
        client_id: Option<String>,
        client_secret: Option<String>,
    }
    let form: Form =
        serde_urlencoded::from_bytes(bytes).map_err(errors::any)?;
    let (id, secret) = match (form.client_id, form.client_secret) {
        (Some(id), Some(secret)) => (id, secret),
        _ => basic_credentials(headers).ok_or_else(|| {
            AppError::from(errors::bad_request(
                "missing client credentials: use client_secret_post or client_secret_basic",
            ))
        })?,
    };
    let mut client = Client {
        id: id.clone(),
        ..Default::default()
    };
    app.store.client.get(&mut client).await?;
    // Every client row must hold the opaque envelope from
    // `cim_slo::crypto::password::encrypt` — a fixed-length hex blob.
    // We check its shape rather than any algorithm prefix so the
    // stored column does not advertise the underlying scheme.
    if client.secret.len() != cim_slo::crypto::password::ENVELOPE_HEX_LEN {
        return Err(AppError::from(errors::forbidden("invalid client secret")));
    }
    let ok = cim_slo::crypto::password::verify(&client.secret, &secret, "")
        .map_err(AppError::from)?;
    if !ok {
        return Err(AppError::from(errors::forbidden("invalid client secret")));
    }
    Ok(client)
}

fn try_parse_refresh_token(input: &str) -> Option<String> {
    serde_json::from_str::<ClaimRefreshToken>(input)
        .ok()
        .map(|c| c.refresh_id)
}

async fn revoke_refresh(
    app: &AppState,
    client: &Client,
    refresh_id: &str,
    now: i64,
) -> Result<Option<String>> {
    let mut rt = RefreshToken {
        id: refresh_id.to_string(),
        ..Default::default()
    };
    if app.store.refresh.get(&mut rt).await.is_err() {
        return Ok(None);
    }
    if rt.client_id != client.id {
        return Err(AppError::from(errors::forbidden(
            "refresh token does not belong to this client",
        )));
    }
    let id = next_id().map_err(errors::any)?.to_string();
    app.store
        .revocation
        .put(&Revocation {
            id,
            token_id: refresh_id.to_string(),
            expiration: now + DEFAULT_REVOKE_TTL,
            desc: "rfc7009.revoke".to_string(),
            ..Default::default()
        })
        .await?;
    Ok(Some(refresh_id.to_string()))
}
