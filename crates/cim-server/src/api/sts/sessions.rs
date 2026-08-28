//! Session & token admin surface: live refresh-token sessions (human
//! logins) and STS federation sessions (temporary AK/SK credentials).
//! Both are read + revoke only — minting happens exclusively through
//! the `/token` and jwt-bearer grant endpoints, never here.
//!
//! Session administration is platform-level security operations (rows
//! span every tenant and refresh rows carry live credential material):
//! every handler requires the platform (bootstrap) chain, and the
//! refresh-token values are NEVER serialized — possession of the
//! stored value is the credential for the refresh grant.

use axum::{
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use http::StatusCode;

use crate::error::Result;
use cim_slo::errors;
use cim_storage::{
    refresh_token::{ListParams as RefreshList, RefreshToken},
    sts_session::{ListParams as StsList, StsSession},
    Interface,
};

use crate::{
    auth::Info,
    services::authorization::{account_context, is_platform_chain},
    valid::{ListWatch, ValidPath},
    AppState,
};

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route("/sts_sessions", get(list_sts_session))
        .route(
            "/sts_sessions/{id}",
            get(get_sts_session).delete(delete_sts_session),
        )
        .route("/refresh_tokens", get(list_refresh_token))
        .route(
            "/refresh_tokens/{id}",
            get(get_refresh_token).delete(delete_refresh_token),
        )
        .with_state(state)
}

/// Session administration spans every tenant; only the platform
/// (bootstrap) chain may enumerate or revoke across them.
async fn require_platform(info: &mut Info, app: &AppState) -> Result<()> {
    let target = info.default_account();
    info.is_allow(app, account_context(&target)).await?;
    let chain = app.store.account_impl.chain(&target).await?;
    if !is_platform_chain(app, &chain).await {
        return Err(errors::forbidden(
            "session administration is platform-only",
        )
        .into());
    }
    Ok(())
}

async fn list_sts_session(
    mut info: Info,
    app: AppState,
    list_params: ListWatch<StsList>,
) -> Result<Response> {
    require_platform(&mut info, &app).await?;
    match list_params {
        ListWatch::List(opts) => {
            let mut list = cim_storage::List::default();
            app.store.sts_session.list(&opts, &mut list).await?;
            Ok(Json(list).into_response())
        }
        ListWatch::Watch(_) => {
            Err(errors::bad_request("sts_sessions do not support watch").into())
        }
    }
}

async fn get_sts_session(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<StsSession>> {
    require_platform(&mut info, &app).await?;
    let mut result = StsSession {
        id: id.clone(),
        ..Default::default()
    };
    app.store.sts_session.get(&mut result).await?;
    Ok(result.into())
}

/// Revokes a federation session: the soft delete removes the AK/SK
/// record, so the credential fails its next validation.
async fn delete_sts_session(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    require_platform(&mut info, &app).await?;
    let result = StsSession {
        id: id.clone(),
        ..Default::default()
    };
    app.store.sts_session.delete(&result).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "sts_session.revoke",
        &info.subject,
        None,
        None,
        Some(serde_json::json!({ "id": id })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_refresh_token(
    mut info: Info,
    app: AppState,
    list_params: ListWatch<RefreshList>,
) -> Result<Response> {
    require_platform(&mut info, &app).await?;
    match list_params {
        ListWatch::List(opts) => {
            let mut list = cim_storage::List::default();
            app.store.refresh.list(&opts, &mut list).await?;
            for row in list.data.iter_mut() {
                redact(row);
            }
            Ok(Json(list).into_response())
        }
        ListWatch::Watch(_) => {
            Err(errors::bad_request("refresh_tokens do not support watch")
                .into())
        }
    }
}

/// The stored token halves are bearer credentials (the refresh grant
/// accepts them verbatim); the admin surface must never return them.
fn redact(row: &mut RefreshToken) {
    row.token = String::new();
    row.obsolete_token = String::new();
}

async fn get_refresh_token(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<RefreshToken>> {
    require_platform(&mut info, &app).await?;
    let mut result = RefreshToken {
        id: id.clone(),
        ..Default::default()
    };
    app.store.refresh.get(&mut result).await?;
    redact(&mut result);
    Ok(result.into())
}

/// Revokes a login session: stamps `refresh_token.revoked_at`, so the
/// next refresh attempt (and only that — already-issued access tokens
/// die at their own short expiry) fails. The row stays visible with
/// the revocation marker instead of disappearing from the list.
async fn delete_refresh_token(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    require_platform(&mut info, &app).await?;
    app.store.refresh.revoke(&id).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "refresh_token.revoke",
        &info.subject,
        None,
        None,
        Some(serde_json::json!({ "id": id })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
