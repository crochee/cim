//! Role-to-policy bindings: the only way permissions reach roles.
//!
//! This is the m:n edge between roles and policies. The principal <-> role
//! edge lives on `role_assignment` (see `role_assignments.rs`); the role
//! <-> policy edge lives here so the two relations can evolve
//! independently.

use axum::{response::Response, routing::get, Json, Router};
use http::StatusCode;

use crate::error::Result;
use cim_slo::{errors, next_id};
use cim_storage::{
    role_policy_binding::{Content, ListParams, RolePolicyBinding},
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
            "/role_policy_bindings",
            get(list_role_policy_binding).post(create_role_policy_binding),
        )
        .route(
            "/role_policy_bindings/{id}",
            get(get_role_policy_binding).delete(delete_role_policy_binding),
        )
        .with_state(state)
}

async fn create_role_policy_binding(
    mut info: Info,
    app: AppState,
    Valid(Json(input)): Valid<Json<Content>>,
) -> Result<(StatusCode, Json<ID>)> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let id = next_id().map_err(errors::any)?;
    app.store
        .role_policy_binding
        .create(&RolePolicyBinding {
            id: id.to_string(),
            account_id: target,
            role_id: input.role_id,
            policy_id: input.policy_id,
            condition: input.condition,
            ..Default::default()
        })
        .await?;
    Ok((StatusCode::CREATED, Json(ID { id: id.to_string() })))
}

async fn list_role_policy_binding(
    mut info: Info,
    app: AppState,
    list_params: ListWatch<ListParams>,
) -> Result<Response> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    list_watch(
        app.store.role_policy_binding.clone(),
        list_params,
        |value, opts| {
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
        },
    )
    .await
}

async fn get_role_policy_binding(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<RolePolicyBinding>> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let mut result = RolePolicyBinding {
        id: id.clone(),
        ..Default::default()
    };
    app.store.role_policy_binding.get(&mut result).await?;
    Ok(result.into())
}

async fn delete_role_policy_binding(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let result = RolePolicyBinding {
        id: id.clone(),
        ..Default::default()
    };
    app.store.role_policy_binding.delete(&result).await?;
    Ok(StatusCode::NO_CONTENT)
}

// Intentionally no `put_role_policy_binding`: a role-policy binding is
// a structural truth (role X is bound to policy Y). Letting callers
// rewrite either side would let a caller with "create role_policy_binding"
// rights on tenant X quietly graft a sensitive policy from tenant Y onto
// an X-side role. Rebinding requires DELETE + POST.
