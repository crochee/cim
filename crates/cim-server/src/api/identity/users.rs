use axum::{response::Response, routing::get, Json, Router};
use http::StatusCode;

use crate::error::Result;
use cim_slo::errors;
use cim_storage::{user, user::User, Interface};

use crate::api::list_watch;
use crate::{
    auth::{Info, OptionalInfo},
    services::{self, authorization::account_context},
    valid::{ListWatch, Valid, ValidPath},
    AppState,
};

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route("/users", get(list_user).post(create_user))
        .route(
            "/users/{id}",
            get(get_user).put(put_user).delete(delete_user),
        )
        .with_state(state)
}

async fn create_user(
    app: AppState,
    OptionalInfo(mut info): OptionalInfo,
    Valid(Json(mut input)): Valid<Json<user::Content>>,
) -> Result<(StatusCode, Json<services::bootstrap::Created>)> {
    if let Some(info) = info.as_mut() {
        // Scoped collection-level check: the new user's account when
        // given, else the caller's home account — and creation defaults
        // to that same target.
        let target = input
            .account_id
            .clone()
            .unwrap_or_else(|| info.account_id.clone());
        info.is_allow(&app, account_context(&target)).await?;
        input.account_id = Some(target);
    }
    // No token: bootstrap path, only allowed while no account exists
    // (enforced by services::bootstrap::create_user).
    let created = services::bootstrap::create_user(app, input).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn list_user(
    mut info: Info,
    app: AppState,
    mut list_params: ListWatch<user::ListParams>,
) -> Result<Response> {
    // Default the scope to the caller's (or restricted) account so tenant
    // listings never leak across accounts.
    let target = list_params
        .param()
        .and_then(|p| p.account_id.clone())
        .unwrap_or_else(|| info.default_account());
    if let Some(params) = list_params.param_mut() {
        params.account_id = Some(target.clone());
    }
    info.is_allow(&app, account_context(&target)).await?;
    list_watch(app.store.user.clone(), list_params, |value, opts| {
        if let Some(v) = &opts.id {
            if value.id.ne(v) {
                return true;
            }
        }
        if let Some(v) = &opts.account_id {
            if value.account_id.ne(v) {
                return true;
            }
        }
        false
    })
    .await
}

async fn get_user(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<User>> {
    let mut result = User {
        id: id.clone(),
        ..Default::default()
    };
    app.store.user.get(&mut result).await?;
    info.is_allow(&app, account_context(&result.account_id))
        .await?;
    result.secret = None;
    result.password = None;
    Ok(result.into())
}

async fn delete_user(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    let mut result = User {
        id: id.clone(),
        ..Default::default()
    };
    app.store.user.get(&mut result).await?;
    info.is_allow(&app, account_context(&result.account_id))
        .await?;
    app.store.user.delete(&result).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "user.delete",
        &info.subject,
        None,
        Some(&result.account_id),
        Some(serde_json::json!({ "id": id })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
async fn put_user(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
    Valid(Json(content)): Valid<Json<user::Content>>,
) -> Result<StatusCode> {
    let mut user = User {
        id: id.clone(),
        ..Default::default()
    };
    app.store.user.get(&mut user).await?;
    info.is_allow(&app, account_context(&user.account_id))
        .await?;

    // Self-service edits must prove the current credential: without
    // this, any caller with user-update rights on the account could
    // rotate the tenant admin's password and take it over. Admin
    // resets of OTHER users stay on the plain policy check (and are
    // audited below).
    let self_edit = info.subject == user.id;
    if self_edit {
        let Some(current) = content.current_password.as_deref() else {
            return Err(errors::forbidden(
                "current password is required to change your own user",
            )
            .into());
        };
        let ok = cim_slo::crypto::password::verify(
            user.password.as_deref().unwrap_or_default(),
            current,
            user.secret.as_deref().unwrap_or_default(),
        )?;
        if !ok {
            return Err(errors::unauthorized().into());
        }
    }

    user.desc = content.desc;
    user.claim = content.claim;
    user.password = Some(content.password);
    user.attrs = content.attrs;
    app.store.user.put(&user).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "user.update",
        &info.subject,
        None,
        Some(&user.account_id),
        Some(serde_json::json!({
            "id": id,
            "self_edit": self_edit,
            "credential_reset": true,
        })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
