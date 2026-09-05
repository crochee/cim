use crate::error::Result;
use axum::{response::Response, routing::get, Json, Router};
use cim_slo::{errors, next_id};
use cim_storage::{
    role::{Content, ListParams, Role},
    Interface, ID,
};
use http::StatusCode;

use crate::{
    api::list,
    auth::Info,
    services::authorization::{account_context, is_platform_chain},
    valid::{Valid, ValidPath},
    AppState,
};

/// Whether a caller may VIEW a role: platform callers see all; an
/// account caller sees its own roles plus platform-global (NULL)
/// ones.
fn can_view_role(platform: bool, caller_account: &str, role: &Role) -> bool {
    platform
        || role.account_id.is_none()
        || role.account_id.as_deref() == Some(caller_account)
}

/// Whether a caller may ADMINISTER a role (create aside): platform
/// callers may touch any role, account callers only their own —
/// platform-global roles are platform-managed.
fn check_role_admin(
    platform: bool,
    caller_account: &str,
    role: &Role,
) -> Result<()> {
    if !platform && role.account_id.as_deref() != Some(caller_account) {
        return Err(
            errors::forbidden("role does not belong to your account").into()
        );
    }
    Ok(())
}

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route("/roles", get(list_role).post(create_role))
        .route(
            "/roles/{id}",
            get(get_role).delete(delete_role).put(put_role),
        )
        .with_state(state)
}

async fn create_role(
    mut info: Info,
    app: AppState,
    Valid(Json(input)): Valid<Json<Content>>,
) -> Result<(StatusCode, Json<ID>)> {
    let target = info.account_id.clone();
    info.is_allow(&app, account_context(&target)).await?;
    let chain = app.store.account.chain(&target).await?;
    let platform = is_platform_chain(&app, &chain).await;
    // Tenant isolation: account callers create roles in their own
    // account only (any supplied account_id is overwritten); the
    // platform may create platform-global (NULL) roles.
    let account_id = if platform {
        input.account_id
    } else {
        Some(target)
    };
    let id = next_id().map_err(errors::any)?;
    app.store
        .role
        .create(&Role {
            id: id.to_string(),
            account_id: account_id.clone(),
            name: input.name,
            desc: input.desc,
            ..Default::default()
        })
        .await?;
    crate::services::audit::record(
        &app,
        "admin",
        "role.create",
        &info.subject,
        None,
        account_id.as_deref(),
        Some(serde_json::json!({ "id": id.to_string() })),
    )
    .await;
    Ok((StatusCode::CREATED, ID { id: id.to_string() }.into()))
}

async fn list_role(
    mut info: Info,
    app: AppState,
    Valid(mut opts): Valid<ListParams>,
) -> Result<Response> {
    let target = opts
        .account_id
        .clone()
        .unwrap_or_else(|| info.default_account());
    info.is_allow(&app, account_context(&target)).await?;
    let chain = app.store.account.chain(&target).await?;
    // Tenant visibility: an account caller sees its own roles plus
    // platform-global (NULL) ones; the platform sees everything. The
    // scope is injected server-side, never trusted from the caller.
    if !is_platform_chain(&app, &chain).await {
        opts.visible_account_id = Some(target);
    }
    list(app.store.role.clone(), opts).await
}

async fn get_role(
    info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<Role>> {
    let target = info.default_account();
    let mut result = Role {
        id: id.clone(),
        ..Default::default()
    };
    app.store.role.get(&mut result).await?;
    let chain = app.store.account.chain(&target).await?;
    let platform = is_platform_chain(&app, &chain).await;
    if !can_view_role(platform, &target, &result) {
        return Err(
            errors::forbidden("role not visible to your account").into()
        );
    }
    Ok(result.into())
}

async fn delete_role(
    info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    let target = info.default_account();
    let mut result = Role {
        id: id.clone(),
        ..Default::default()
    };
    app.store.role.get(&mut result).await?;
    let chain = app.store.account.chain(&target).await?;
    let platform = is_platform_chain(&app, &chain).await;
    check_role_admin(platform, &target, &result)?;
    app.store.role.delete(&result).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "role.delete",
        &info.subject,
        None,
        None,
        Some(serde_json::json!({ "id": result.id })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn put_role(
    info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
    Valid(Json(content)): Valid<Json<Content>>,
) -> Result<StatusCode> {
    let target = info.default_account();
    let mut role = Role {
        id: id.clone(),
        ..Default::default()
    };
    app.store.role.get(&mut role).await?;
    let chain = app.store.account.chain(&target).await?;
    let platform = is_platform_chain(&app, &chain).await;
    check_role_admin(platform, &target, &role)?;
    role.name = content.name;
    role.desc = content.desc;
    app.store.role.update(&role).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "role.update",
        &info.subject,
        None,
        None,
        Some(serde_json::json!({ "id": role.id })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn role(id: &str, account_id: Option<&str>) -> Role {
        Role {
            id: id.to_owned(),
            account_id: account_id.map(str::to_owned),
            ..Default::default()
        }
    }

    #[test]
    fn platform_caller_sees_every_role() {
        assert!(can_view_role(true, "10", &role("1", None)));
        assert!(can_view_role(true, "10", &role("2", Some("20"))));
    }

    #[test]
    fn account_caller_sees_own_and_global_roles() {
        assert!(can_view_role(false, "10", &role("1", Some("10"))));
        assert!(can_view_role(false, "10", &role("2", None)));
        assert!(!can_view_role(false, "10", &role("3", Some("20"))));
    }

    #[test]
    fn platform_global_roles_are_platform_managed() {
        check_role_admin(true, "10", &role("1", None))
            .expect("platform manages global roles");
        let err = check_role_admin(false, "10", &role("1", None))
            .expect_err("accounts cannot manage global roles");
        assert!(err.to_string().contains("does not belong"));
    }

    #[test]
    fn account_caller_administer_own_roles_only() {
        check_role_admin(false, "10", &role("1", Some("10")))
            .expect("own role is administrable");
        let err = check_role_admin(false, "10", &role("2", Some("20")))
            .expect_err("another account's role is not administrable");
        assert!(err.to_string().contains("does not belong"));
    }
}
