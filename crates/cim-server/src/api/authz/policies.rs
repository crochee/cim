use axum::{response::Response, routing::get, Json, Router};
use http::StatusCode;

use crate::error::Result;
use cim_slo::{errors, next_id};
use cim_storage::{
    policy::{Content, ListParams, Policy},
    Interface, ID,
};

use crate::{
    api::list,
    auth::Info,
    services::authorization::{account_context, is_platform_chain},
    valid::{Valid, ValidPath},
    AppState,
};

/// Whether a caller may VIEW a policy: platform callers see all; an
/// account caller sees its own policies plus platform-global (NULL)
/// ones.
fn can_view_policy(
    platform: bool,
    caller_account: &str,
    policy: &Policy,
) -> bool {
    platform
        || policy
            .account_id
            .as_deref()
            .is_none_or(|a| a == caller_account)
}

/// Whether a caller may ADMINISTER a policy (create aside): platform
/// callers may touch any policy, account callers only their own —
/// platform-global policies are platform-managed.
fn check_policy_admin(
    platform: bool,
    caller_account: &str,
    policy: &Policy,
) -> Result<()> {
    if !platform && policy.account_id.as_deref() != Some(caller_account) {
        return Err(errors::forbidden(
            "policy does not belong to your account",
        )
        .into());
    }
    Ok(())
}

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route("/policies", get(list_policy).post(create_policy))
        .route(
            "/policies/{id}",
            get(get_policy).delete(delete_policy).put(put_policy),
        )
        .with_state(state)
}

async fn create_policy(
    mut info: Info,
    app: AppState,
    Valid(Json(mut content)): Valid<Json<Content>>,
) -> Result<(StatusCode, Json<ID>)> {
    // Bare shell globs (`*`, `users/*`) are literal matches in the
    // PDP's matcher — normalize them to the regex form every caller
    // actually means before the statements are persisted.
    for statement in &mut content.statement {
        statement.normalize_globs();
    }
    let target = info.account_id.clone();
    info.is_allow(&app, account_context(&target)).await?;
    let chain = app.store.account.chain(&target).await?;
    let platform = is_platform_chain(&app, &chain).await;
    // Tenant isolation: account callers create policies in their own
    // account only (any supplied account_id is overwritten); the
    // platform may create platform-global (NULL) policies.
    let account_id = if platform {
        content.account_id
    } else {
        Some(target)
    };
    let id = next_id().map_err(errors::any)?;
    app.store
        .policy
        .create(&Policy {
            id: id.to_string(),
            account_id: account_id.clone(),
            desc: content.desc,
            statement: content.statement,
            ..Default::default()
        })
        .await?;
    crate::services::audit::record(
        &app,
        "admin",
        "policy.create",
        &info.subject,
        None,
        account_id.as_deref(),
        Some(serde_json::json!({ "id": id.to_string() })),
    )
    .await;
    Ok((StatusCode::CREATED, ID { id: id.to_string() }.into()))
}

async fn list_policy(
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
    // Tenant visibility: an account caller sees its own policies plus
    // platform-global (NULL) ones (the storage layer's account_id
    // filter already widens to `account_id IS NULL OR ...`); the
    // platform sees everything. The scope is injected server-side,
    // never trusted from the caller.
    if !is_platform_chain(&app, &chain).await {
        opts.account_id = Some(target);
    }
    list(app.store.policy.clone(), opts).await
}

async fn get_policy(
    info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<Policy>> {
    let target = info.default_account();
    let mut result = Policy {
        id: id.clone(),
        ..Default::default()
    };
    app.store.policy.get(&mut result).await?;
    let chain = app.store.account.chain(&target).await?;
    let platform = is_platform_chain(&app, &chain).await;
    if !can_view_policy(platform, &target, &result) {
        return Err(
            errors::forbidden("policy not visible to your account").into()
        );
    }
    Ok(result.into())
}

async fn delete_policy(
    info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    let target = info.default_account();
    let mut result = Policy {
        id: id.clone(),
        ..Default::default()
    };
    app.store.policy.get(&mut result).await?;
    let chain = app.store.account.chain(&target).await?;
    let platform = is_platform_chain(&app, &chain).await;
    check_policy_admin(platform, &target, &result)?;
    app.store.policy.delete(&result).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "policy.delete",
        &info.subject,
        None,
        None,
        Some(serde_json::json!({ "id": result.id })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn put_policy(
    info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
    Valid(Json(mut content)): Valid<Json<Content>>,
) -> Result<StatusCode> {
    // Same normalization as the create path — a PUT's statements are
    // just as susceptible to the bare-glob foot-gun.
    for statement in &mut content.statement {
        statement.normalize_globs();
    }
    let target = info.default_account();
    let mut result = Policy {
        id: id.clone(),
        ..Default::default()
    };
    app.store.policy.get(&mut result).await?;
    let chain = app.store.account.chain(&target).await?;
    let platform = is_platform_chain(&app, &chain).await;
    check_policy_admin(platform, &target, &result)?;
    result.desc = content.desc;
    result.statement = content.statement;
    app.store.policy.update(&result).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "policy.update",
        &info.subject,
        None,
        None,
        Some(serde_json::json!({ "id": result.id })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(id: &str, account_id: Option<&str>) -> Policy {
        Policy {
            id: id.to_owned(),
            account_id: account_id.map(str::to_owned),
            ..Default::default()
        }
    }

    #[test]
    fn platform_caller_sees_every_policy() {
        assert!(can_view_policy(true, "10", &policy("1", None)));
        assert!(can_view_policy(true, "10", &policy("2", Some("20"))));
    }

    #[test]
    fn account_caller_sees_own_and_global_policies() {
        assert!(can_view_policy(false, "10", &policy("1", Some("10"))));
        assert!(can_view_policy(false, "10", &policy("2", None)));
        assert!(!can_view_policy(false, "10", &policy("3", Some("20"))));
    }

    #[test]
    fn platform_global_policies_are_platform_managed() {
        check_policy_admin(true, "10", &policy("1", None))
            .expect("platform manages global policies");
        let err = check_policy_admin(false, "10", &policy("1", None))
            .expect_err("accounts cannot manage global policies");
        assert!(err.to_string().contains("does not belong"));
    }

    #[test]
    fn account_caller_administer_own_policies_only() {
        check_policy_admin(false, "10", &policy("1", Some("10")))
            .expect("own policy is administrable");
        let err = check_policy_admin(false, "10", &policy("2", Some("20")))
            .expect_err("another account's policy is not administrable");
        assert!(err.to_string().contains("does not belong"));
    }
}
