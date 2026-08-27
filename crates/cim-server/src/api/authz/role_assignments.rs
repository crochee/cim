//! Role assignments: principal (user / group / service account) ->
//! role, the only path roles reach principals.

use axum::{response::Response, routing::get, Json, Router};
use http::StatusCode;

use crate::error::Result;
use cim_slo::{errors, next_id};
use cim_storage::{
    role_assignment::{Content, ListParams, RoleAssignment},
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
            "/role_assignments",
            get(list_role_assignment).post(create_role_assignment),
        )
        .route(
            "/role_assignments/{id}",
            get(get_role_assignment)
                .put(put_role_assignment)
                .delete(delete_role_assignment),
        )
        .with_state(state)
}

async fn create_role_assignment(
    mut info: Info,
    app: AppState,
    Valid(Json(input)): Valid<Json<Content>>,
) -> Result<(StatusCode, Json<ID>)> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let id = next_id().map_err(errors::any)?;
    app.store
        .role_assignment
        .create(&RoleAssignment {
            id: id.to_string(),
            role_id: input.role_id,
            principal_type: input.principal_type,
            principal_id: input.principal_id,
            condition: input.condition,
            ..Default::default()
        })
        .await?;
    Ok((StatusCode::CREATED, Json(ID { id: id.to_string() })))
}

async fn list_role_assignment(
    mut info: Info,
    app: AppState,
    list_params: ListWatch<ListParams>,
) -> Result<Response> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    list_watch(
        app.store.role_assignment.clone(),
        list_params,
        |value, opts| {
            if let Some(v) = &opts.id {
                if value.id.ne(v) {
                    return true;
                }
            }
            if let Some(v) = &opts.role_id {
                if value.role_id.ne(v) {
                    return true;
                }
            }
            if let Some(v) = &opts.principal_id {
                if value.principal_id.ne(v) {
                    return true;
                }
            }
            false
        },
    )
    .await
}

async fn get_role_assignment(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<RoleAssignment>> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let mut result = RoleAssignment {
        id: id.clone(),
        ..Default::default()
    };
    app.store.role_assignment.get(&mut result).await?;
    Ok(result.into())
}

async fn delete_role_assignment(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let result = RoleAssignment {
        id: id.clone(),
        ..Default::default()
    };
    app.store.role_assignment.delete(&result).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn put_role_assignment(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
    Valid(Json(content)): Valid<Json<Content>>,
) -> Result<StatusCode> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let mut result = RoleAssignment {
        id: id.clone(),
        ..Default::default()
    };
    app.store.role_assignment.get(&mut result).await?;
    result.role_id = content.role_id;
    result.condition = content.condition;
    // `principal_type` / `principal_id` are immutable on PUT: rebinding
    // a role to a different principal would let a caller with
    // "create role_assignment" rights on tenant X quietly grant
    // admin-of-X to a Y-principal. Until a dedicated move-role-binding
    // endpoint exists, the existing principal is preserved and a
    // rebinding requires DELETE + POST.
    app.store.role_assignment.put(&result).await?;
    Ok(StatusCode::NO_CONTENT)
}
