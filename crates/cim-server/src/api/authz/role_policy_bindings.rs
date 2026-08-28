//! Role-to-policy bindings: the only way permissions reach roles.
//!
//! This is the m:n edge between roles and policies. The principal <-> role
//! edge lives on `role_assignment` (see `role_assignments.rs`); the role
//! <-> policy edge lives here so the two relations can evolve
//! independently.
//!
//! Ownership invariants (adjudicated security review):
//! - the role must resolve inside the caller's authorized chain;
//! - a non-platform caller may only bind policies owned by the SAME
//!   account as the role — binding a global (platform) policy onto a
//!   tenant role is the platform-takeover graft and is rejected;
//! - by-id handlers authorize against the binding's own account
//!   (load-then-check), not the caller's home account.

use axum::{response::Response, routing::get, Json, Router};
use http::StatusCode;

use crate::error::Result;
use cim_slo::{errors, next_id};
use cim_storage::{
    policy, role,
    role_policy_binding::{Content, ListParams, RolePolicyBinding},
    Interface, WatchInterface, ID,
};

use crate::{
    api::list_watch,
    auth::Info,
    services::authorization::{account_context, is_platform_chain},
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
    let chain = app
        .store
        .account_impl
        .chain(&info.default_account())
        .await?;
    let platform = is_platform_chain(&app, &chain).await;

    // The role decides the binding's owning account (the storage layer
    // denormalises it from the role on write).
    let mut role_row = role::Role {
        id: input.role_id.clone(),
        ..Default::default()
    };
    app.store.role.get(&mut role_row).await?;
    if !platform && !chain.contains(&role_row.account_id) {
        return Err(errors::forbidden(
            "role does not belong to an authorized account",
        )
        .into());
    }

    // A global (platform) policy applies to every account chain at
    // evaluation time; letting a tenant graft one onto its own role
    // is a platform-wide privilege escalation.
    let policy_row = policy::Policy {
        id: input.policy_id.clone(),
        ..Default::default()
    };
    if !platform && policy_row.account_id != Some(role_row.account_id.clone()) {
        return Err(errors::forbidden(
            "policy does not belong to the role's account",
        )
        .into());
    }

    // The authz decision targets the account that owns the role.
    info.is_allow(&app, account_context(&role_row.account_id))
        .await?;

    let id = next_id().map_err(errors::any)?;
    app.store
        .role_policy_binding
        .create(&RolePolicyBinding {
            id: id.to_string(),
            account_id: role_row.account_id,
            role_id: input.role_id,
            policy_id: input.policy_id,
            condition: input.condition,
            ..Default::default()
        })
        .await?;
    crate::services::audit::record(
        &app,
        "admin",
        "role_policy_binding.create",
        &info.subject,
        None,
        None,
        Some(serde_json::json!({ "id": id.to_string() })),
    )
    .await;
    Ok((StatusCode::CREATED, Json(ID { id: id.to_string() })))
}

async fn list_role_policy_binding(
    mut info: Info,
    app: AppState,
    list_params: ListWatch<ListParams>,
) -> Result<Response> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;

    // Tenant scoping: non-platform callers only see their own chain's
    // bindings (SQL-side filter on the denormalised account_id).
    let chain = app.store.account_impl.chain(&target).await?;
    let list_params = if is_platform_chain(&app, &chain).await {
        list_params
    } else {
        let Some(scope) = chain.first().cloned() else {
            return Err(errors::forbidden("unknown account").into());
        };
        match list_params {
            ListWatch::List(mut opts) => {
                opts.account_id = Some(scope);
                ListWatch::List(opts)
            }
            ListWatch::Watch(mut opts) => {
                opts.account_id = Some(scope);
                ListWatch::Watch(opts)
            }
        }
    };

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

/// Load-then-check: fetch the row and authorize against ITS account.
/// Legacy rows with an empty account fall back to platform-only.
async fn load_authorized(
    info: &mut Info,
    app: &AppState,
    id: &str,
) -> Result<RolePolicyBinding> {
    let mut result = RolePolicyBinding {
        id: id.to_owned(),
        ..Default::default()
    };
    app.store.role_policy_binding.get(&mut result).await?;
    if result.account_id.is_empty() {
        let chain = app
            .store
            .account_impl
            .chain(&info.default_account())
            .await?;
        if !is_platform_chain(app, &chain).await {
            return Err(errors::forbidden(
                "binding does not belong to an authorized account",
            )
            .into());
        }
        return Ok(result);
    }
    info.is_allow(app, account_context(&result.account_id))
        .await?;
    Ok(result)
}

async fn get_role_policy_binding(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<RolePolicyBinding>> {
    let result = load_authorized(&mut info, &app, &id).await?;
    Ok(result.into())
}

async fn delete_role_policy_binding(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    let result = load_authorized(&mut info, &app, &id).await?;
    app.store.role_policy_binding.delete(&result).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "role_policy_binding.delete",
        &info.subject,
        None,
        Some(&result.account_id),
        Some(serde_json::json!({ "id": id })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// Intentionally no `put_role_policy_binding`: a role-policy binding is
// a structural truth (role X is bound to policy Y). Letting callers
// rewrite either side would let a caller with "create role_policy_binding"
// rights on tenant X quietly graft a sensitive policy from tenant Y onto
// an X-side role. Rebinding requires DELETE + POST.
