//! Role assignments: principal (user / group / service account) ->
//! role, the only path roles reach principals.
//!
//! Ownership invariants (adjudicated security review):
//! - the referenced role must resolve to an account inside the
//!   caller's authorized chain (the platform chain may operate
//!   across accounts);
//! - the principal must live in the SAME account as the role it is
//!   granted — cross-account grants are the privilege-escalation
//!   primitive this module must never allow;
//! - by-id handlers authorize against the OWNING account of the
//!   loaded row (load-then-check), not the caller's home account.

use axum::{response::Response, routing::get, Json, Router};
use http::StatusCode;

use crate::error::Result;
use cim_slo::{errors, next_id};
use cim_storage::{
    group, role,
    role_assignment::{Content, ListParams, PrincipalType, RoleAssignment},
    service_account, user, Interface, WatchInterface, ID,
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

/// Resolve the account a role belongs to.
async fn role_owner(app: &AppState, role_id: &str) -> Result<String> {
    let mut role = role::Role {
        id: role_id.to_owned(),
        ..Default::default()
    };
    app.store.role.get(&mut role).await?;
    Ok(role.account_id)
}

/// Resolve the account a principal belongs to. `OidcProvider`
/// principals are platform-global and have no account.
async fn principal_owner(
    app: &AppState,
    principal_type: &PrincipalType,
    principal_id: &str,
) -> Result<Option<String>> {
    match principal_type {
        PrincipalType::User => {
            let mut principal = user::User {
                id: principal_id.to_owned(),
                ..Default::default()
            };
            app.store.user.get(&mut principal).await?;
            Ok(Some(principal.account_id))
        }
        PrincipalType::Group => {
            let mut principal = group::Group {
                id: principal_id.to_owned(),
                ..Default::default()
            };
            app.store.group.get(&mut principal).await?;
            Ok(Some(principal.account_id))
        }
        PrincipalType::ServiceAccount => {
            let mut principal = service_account::ServiceAccount {
                id: principal_id.to_owned(),
                ..Default::default()
            };
            app.store.service_account.get(&mut principal).await?;
            Ok(Some(principal.account_id))
        }
        PrincipalType::OidcProvider => Ok(None),
    }
}

/// Shared create-time guard: the role must sit inside the caller's
/// authorized scope, the principal must share the role's account, and
/// platform-global principals (OidcProvider) are platform-only.
async fn authorize_binding(
    info: &mut Info,
    app: &AppState,
    role_id: &str,
    principal_type: &PrincipalType,
    principal_id: &str,
) -> Result<()> {
    let chain = app
        .store
        .account_impl
        .chain(&info.default_account())
        .await?;
    let platform = is_platform_chain(app, &chain).await;

    let role_account = role_owner(app, role_id).await?;
    if !platform && !chain.contains(&role_account) {
        return Err(errors::forbidden(
            "role does not belong to an authorized account",
        )
        .into());
    }

    match principal_owner(app, principal_type, principal_id).await? {
        Some(principal_account) => {
            if principal_account != role_account {
                return Err(errors::forbidden(
                    "principal must belong to the role's account",
                )
                .into());
            }
        }
        None => {
            // OidcProvider principals are platform-global bindings.
            if !platform {
                return Err(errors::forbidden(
                    "provider principals may only be bound by the platform",
                )
                .into());
            }
        }
    }

    // The authz decision targets the account that owns the role.
    info.is_allow(app, account_context(&role_account)).await?;
    Ok(())
}

async fn create_role_assignment(
    mut info: Info,
    app: AppState,
    Valid(Json(input)): Valid<Json<Content>>,
) -> Result<(StatusCode, Json<ID>)> {
    authorize_binding(
        &mut info,
        &app,
        &input.role_id,
        &input.principal_type,
        &input.principal_id,
    )
    .await?;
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
    crate::services::audit::record(
        &app,
        "admin",
        "role_assignment.create",
        &info.subject,
        None,
        None,
        Some(serde_json::json!({ "id": id.to_string() })),
    )
    .await;
    Ok((StatusCode::CREATED, Json(ID { id: id.to_string() })))
}

async fn list_role_assignment(
    mut info: Info,
    app: AppState,
    list_params: ListWatch<ListParams>,
) -> Result<Response> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;

    // Tenant scoping: non-platform callers only see assignments whose
    // roles belong to their own chain (SQL-side subquery filter).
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

/// Load-then-check: fetch the row, resolve its role's account and
/// authorize against THAT account.
async fn load_authorized(
    info: &mut Info,
    app: &AppState,
    id: &str,
) -> Result<RoleAssignment> {
    let mut result = RoleAssignment {
        id: id.to_owned(),
        ..Default::default()
    };
    app.store.role_assignment.get(&mut result).await?;
    // The row carries its owning account directly (denormalised from
    // `role` on write) — no second hop needed for authz.
    info.is_allow(app, account_context(&result.account_id))
        .await?;
    Ok(result)
}

async fn get_role_assignment(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<RoleAssignment>> {
    let result = load_authorized(&mut info, &app, &id).await?;
    Ok(result.into())
}

async fn delete_role_assignment(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    let result = load_authorized(&mut info, &app, &id).await?;
    app.store.role_assignment.delete(&result).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "role_assignment.delete",
        &info.subject,
        None,
        None,
        Some(serde_json::json!({ "id": id })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn put_role_assignment(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
    Valid(Json(content)): Valid<Json<Content>>,
) -> Result<StatusCode> {
    let mut result = load_authorized(&mut info, &app, &id).await?;
    // `principal_type` / `principal_id` are immutable on PUT: rebinding
    // a role to a different principal would let a caller with
    // "create role_assignment" rights on tenant X quietly grant
    // admin-of-X to a Y-principal. Until a dedicated move-role-binding
    // endpoint exists, the existing principal is preserved and a
    // rebinding requires DELETE + POST.
    //
    // The replacement role must satisfy the same ownership invariant
    // and stay within the binding's current account.
    authorize_binding(
        &mut info,
        &app,
        &content.role_id,
        &result.principal_type,
        &result.principal_id,
    )
    .await?;
    result.role_id = content.role_id;
    result.condition = content.condition;
    app.store.role_assignment.put(&result).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "role_assignment.update",
        &info.subject,
        None,
        None,
        Some(serde_json::json!({ "id": id })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
