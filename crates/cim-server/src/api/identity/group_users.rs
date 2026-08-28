//! Group memberships: user ↔ group edges.
//!
//! Ownership invariants (adjudicated security review):
//! - the group AND the member user must belong to the same account,
//!   inside the caller's authorized chain — a cross-tenant membership
//!   is how a tenant reaches another tenant's (or the platform's)
//!   role assignments transitively;
//! - by-id handlers authorize against the group's account
//!   (load-then-check), not the caller's home account.

use axum::{response::Response, routing::get, Json, Router};
use http::StatusCode;

use crate::error::Result;
use cim_slo::{errors, next_id};
use cim_storage::{
    group,
    group_user::{Content, GroupUser, ListParams},
    user, Interface, WatchInterface, ID,
};

use crate::{
    auth::Info,
    services::authorization::{account_context, is_platform_chain},
    valid::{ListWatch, Valid, ValidPath},
    AppState,
};

use crate::api::list_watch;

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route("/group_users", get(list_group_user).post(create_group_user))
        .route(
            "/group_users/{id}",
            get(get_group_user)
                .delete(delete_group_user)
                .put(put_group_user),
        )
        .with_state(state)
}

async fn create_group_user(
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

    let mut group_row = group::Group {
        id: input.group_id.clone(),
        ..Default::default()
    };
    app.store.group.get(&mut group_row).await?;
    if !platform && !chain.contains(&group_row.account_id) {
        return Err(errors::forbidden(
            "group does not belong to an authorized account",
        )
        .into());
    }

    let mut user_row = user::User {
        id: input.user_id.clone(),
        ..Default::default()
    };
    app.store.user.get(&mut user_row).await?;
    if user_row.account_id != group_row.account_id {
        return Err(errors::forbidden(
            "user must belong to the group's account",
        )
        .into());
    }

    // The authz decision targets the account that owns the group.
    info.is_allow(&app, account_context(&group_row.account_id))
        .await?;

    let id = next_id().map_err(errors::any)?;
    app.store
        .group_user
        .create(&GroupUser {
            id: id.to_string(),
            group_id: input.group_id,
            user_id: input.user_id,
            ..Default::default()
        })
        .await?;
    crate::services::audit::record(
        &app,
        "admin",
        "group_user.create",
        &info.subject,
        None,
        Some(&group_row.account_id),
        Some(serde_json::json!({ "id": id.to_string() })),
    )
    .await;
    Ok((StatusCode::CREATED, ID { id: id.to_string() }.into()))
}

async fn list_group_user(
    mut info: Info,
    app: AppState,
    list_params: ListWatch<ListParams>,
) -> Result<Response> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;

    // Tenant scoping: non-platform callers only see memberships of
    // groups owned by their own chain (SQL-side subquery filter).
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

    list_watch(app.store.group_user.clone(), list_params, |value, opts| {
        if let Some(v) = &opts.id {
            if value.id.ne(v) {
                return true;
            }
        }
        false
    })
    .await
}

/// Load-then-check: fetch the row, resolve the group's account and
/// authorize against THAT account.
async fn load_authorized(
    info: &mut Info,
    app: &AppState,
    id: &str,
) -> Result<GroupUser> {
    let mut result = GroupUser {
        id: id.to_owned(),
        ..Default::default()
    };
    app.store.group_user.get(&mut result).await?;
    // The row carries its owning account directly (denormalised
    // from `group` on write) — no second hop needed for authz.
    info.is_allow(app, account_context(&result.account_id))
        .await?;
    Ok(result)
}

async fn get_group_user(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<GroupUser>> {
    let result = load_authorized(&mut info, &app, &id).await?;
    Ok(result.into())
}

async fn delete_group_user(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    let result = load_authorized(&mut info, &app, &id).await?;
    app.store.group_user.delete(&result).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "group_user.delete",
        &info.subject,
        None,
        None,
        Some(serde_json::json!({ "id": id })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn put_group_user(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
    Valid(Json(content)): Valid<Json<Content>>,
) -> Result<StatusCode> {
    let result = load_authorized(&mut info, &app, &id).await?;

    // F31: `user_id` / `group_id` are immutable on PUT — rebinding
    // would let a caller with "create group_user" rights on tenant X
    // quietly grant Y-admin's group memberships to an X-controlled
    // user. The existing principals stay in place; rebinding
    // requires DELETE + POST.
    let _ = content;
    app.store.group_user.put(&result).await?;
    Ok(StatusCode::NO_CONTENT)
}
