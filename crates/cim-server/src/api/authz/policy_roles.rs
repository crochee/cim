//! Policy-to-role attachments: the only way permissions reach roles.

use axum::{response::Response, routing::get, Json, Router};
use http::StatusCode;

use crate::error::Result;
use cim_slo::{errors, next_id};
use cim_storage::{
    policy_role::Content, policy_role::ListParams, policy_role::PolicyRole,
    Interface, WatchInterface, ID,
};

use crate::{
    api::list_watch,
    auth::Info,
    services::authorization::account_context,
    valid::{ListWatch, Valid, ValidPath},
    AppState,
};

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route(
            "/policy_roles",
            get(list_policy_role).post(create_policy_role),
        )
        .route(
            "/policy_roles/{id}",
            get(get_policy_role)
                .put(put_policy_role)
                .delete(delete_policy_role),
        )
        .with_state(state)
}

async fn create_policy_role(
    mut info: Info,
    app: AppState,
    Valid(Json(input)): Valid<Json<Content>>,
) -> Result<(StatusCode, Json<ID>)> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let id = next_id().map_err(errors::any)?;
    app.store
        .policy_role
        .create(&PolicyRole {
            id: id.to_string(),
            policy_id: input.policy_id,
            role_id: input.role_id,
            ..Default::default()
        })
        .await?;
    Ok((StatusCode::CREATED, Json(ID { id: id.to_string() })))
}

async fn list_policy_role(
    mut info: Info,
    app: AppState,
    list_params: ListWatch<ListParams>,
) -> Result<Response> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    list_watch(app.store.policy_role.clone(), list_params, |value, opts| {
        if let Some(v) = &opts.id {
            if value.id.ne(v) {
                return true;
            }
        }
        if let Some(v) = &opts.policy_id {
            if value.policy_id.ne(v) {
                return true;
            }
        }
        if let Some(v) = &opts.role_id {
            if value.role_id.ne(v) {
                return true;
            }
        }
        false
    })
    .await
}

async fn get_policy_role(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<PolicyRole>> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let mut result = PolicyRole {
        id: id.clone(),
        ..Default::default()
    };
    app.store.policy_role.get(&mut result).await?;
    Ok(result.into())
}

async fn delete_policy_role(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let result = PolicyRole {
        id: id.clone(),
        ..Default::default()
    };
    app.store.policy_role.delete(&result).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn put_policy_role(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
    Valid(Json(content)): Valid<Json<Content>>,
) -> Result<StatusCode> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let mut result = PolicyRole {
        id: id.clone(),
        ..Default::default()
    };
    app.store.policy_role.get(&mut result).await?;
    result.policy_id = content.policy_id;
    result.role_id = content.role_id;
    app.store.policy_role.put(&result).await?;
    Ok(StatusCode::NO_CONTENT)
}
