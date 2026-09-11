//! Trusted external OIDC providers (federation registry).
//!
//! A provider pins the external issuer and the audience the
//! federation expects on assertions. The statements that gate the role
//! assumption are stored as a regular `policy` row and bound to the
//! same role the provider assumes — i.e. `oidc-provider`, role and
//! policy all meet via the polymorphic `role_assignment` table
//! (`principal_type = OidcProvider`). From the PDP's perspective there
//! is no difference between a federation policy and an authz policy:
//! both end up as `policy` rows on the same `role_id`.
//!
//! All SQL for the provider↔role↔policy graph lives in
//! [`cim_storage::OidcProviderImpl`] (`role_id_for` / `policy_id_for` /
//! `rebind` / `unbind`) — the handlers never see the joins.

use axum::{response::Response, routing::get, Json, Router};
use http::StatusCode;

use crate::error::Result;
use cim_slo::{errors, next_id};
use cim_storage::{
    oidc_provider::{Content, ListParams, OidcProvider},
    policy::Policy,
    Interface, ID,
};

use crate::{
    api::list,
    auth::Info,
    oidc::SELF_PROVIDER_NAME,
    services::authorization::{account_context, is_platform_chain},
    valid::{Valid, ValidPath},
    AppState,
};

/// Whether a caller may VIEW a provider row: platform callers see
/// all; an account caller sees its own rows plus the global self
/// 'cim' row (visible to every account, read-only for all).
fn can_view(platform: bool, caller_account: &str, row: &OidcProvider) -> bool {
    platform
        || row.name == SELF_PROVIDER_NAME
        || row.account_id.as_deref() == Some(caller_account)
}

/// Whether a caller may ADMINISTER a provider row (create aside):
/// platform callers may touch any non-self row; account callers only
/// their own. The self 'cim' row is bootstrap-managed — read-only
/// for everyone, platform included.
fn check_provider_admin(
    platform: bool,
    caller_account: &str,
    row: &OidcProvider,
) -> Result<()> {
    if row.name == SELF_PROVIDER_NAME {
        return Err(errors::forbidden(
            "the self 'cim' provider is bootstrap-managed and read-only",
        )
        .into());
    }
    if !platform && row.account_id.as_deref() != Some(caller_account) {
        return Err(errors::forbidden(
            "provider does not belong to your account",
        )
        .into());
    }
    Ok(())
}

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route("/oidc_providers", get(list_provider).post(create_provider))
        .route(
            "/oidc_providers/{id}",
            get(get_provider).put(put_provider).delete(delete_provider),
        )
        .with_state(state)
}

async fn create_provider(
    mut info: Info,
    app: AppState,
    Valid(Json(mut input)): Valid<Json<Content>>,
) -> Result<(StatusCode, Json<ID>)> {
    // Same bare-glob normalization as the policy create path: the
    // federation statements ride a regular policy row.
    for statement in &mut input.statement {
        statement.normalize_globs();
    }
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let chain = app.store.account.chain(&target).await?;
    let platform = is_platform_chain(&app, &chain).await;
    // Tenant isolation: an account caller's provider rows are born in
    // its own account (any supplied account_id is overwritten); the
    // platform may scope a row to any account or leave it global.
    if !platform {
        input.account_id = Some(target);
    }
    let provider_id = next_id().map_err(errors::any)?;
    let policy_id = next_id().map_err(errors::any)?;
    let assignment_id = next_id().map_err(errors::any)?;
    let binding_id = next_id().map_err(errors::any)?;

    // 1. Federation statement as a regular policy row.
    app.store
        .policy
        .create(&Policy {
            id: policy_id.to_string(),
            account_id: input.account_id.clone(),
            desc: format!("{}:policy", input.name),
            statement: input.statement.clone(),
            ..Default::default()
        })
        .await?;

    // 2. The provider row itself (no statement, no role id).
    app.store
        .oidc_provider
        .create(&OidcProvider {
            id: provider_id.to_string(),
            account_id: input.account_id.clone(),
            name: input.name.clone(),
            issuer: input.issuer,
            audience: input.audience,
            ..Default::default()
        })
        .await?;

    // 3+4. Provider → role (`role_assignment`) and role ↔ policy
    // (`role_policy_binding`), written atomically with the account
    // derived from the role row.
    app.store
        .oidc_provider
        .rebind(
            &provider_id.to_string(),
            &input.role_id,
            &policy_id.to_string(),
            &assignment_id.to_string(),
            &binding_id.to_string(),
        )
        .await?;

    crate::services::audit::record(
        &app,
        "admin",
        "oidc_provider.create",
        &info.subject,
        None,
        input.account_id.as_deref(),
        Some(serde_json::json!({
            "id": provider_id.to_string(),
            "name": input.name,
        })),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(ID {
            id: provider_id.to_string(),
        }),
    ))
}

async fn list_provider(
    mut info: Info,
    app: AppState,
    Valid(opts): Valid<ListParams>,
) -> Result<Response> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let chain = app.store.account.chain(&target).await?;
    let platform = is_platform_chain(&app, &chain).await;
    // Tenant isolation: an account caller sees only its own rows plus
    // the global self 'cim' row; the platform sees everything. The
    // scope is injected server-side — the caller's `visible_account_id`
    // is overwritten, never trusted.
    let mut opts = opts;
    if !platform {
        opts.visible_account_id = Some(target);
    }
    list(app.store.oidc_provider.clone(), opts).await
}

async fn get_provider(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<OidcProvider>> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let mut result = OidcProvider {
        id: id.clone(),
        ..Default::default()
    };
    app.store.oidc_provider.get(&mut result).await?;
    let chain = app.store.account.chain(&target).await?;
    let platform = is_platform_chain(&app, &chain).await;
    if !can_view(platform, &target, &result) {
        return Err(
            errors::forbidden("provider not visible to your account").into()
        );
    }
    Ok(result.into())
}

async fn delete_provider(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;

    // Admin gate before any teardown: the self 'cim' row is
    // read-only, and account callers only delete their own rows.
    let mut row = OidcProvider {
        id: id.clone(),
        ..Default::default()
    };
    app.store.oidc_provider.get(&mut row).await?;
    let chain = app.store.account.chain(&target).await?;
    let platform = is_platform_chain(&app, &chain).await;
    check_provider_admin(platform, &target, &row)?;

    // Tear down the binding edges before the rows themselves —
    // `policy.delete` refuses a policy still referenced by
    // `role_policy_binding`. `unbind` removes the provider→role and
    // role↔policy edges in one transaction; the caller then removes
    // the policy and provider rows.
    let policy_id = app.store.oidc_provider.policy_id_for(&id).await?;
    if let Some(policy_id) = policy_id.as_ref() {
        app.store.oidc_provider.unbind(&id, Some(policy_id)).await?;
        let mut policy = Policy {
            id: policy_id.clone(),
            ..Default::default()
        };
        app.store.policy.get(&mut policy).await?;
        app.store.policy.delete(&policy).await?;
    } else {
        // No policy row: still drop the provider→role edge if any.
        app.store.oidc_provider.unbind(&id, None).await?;
    }

    let result = OidcProvider {
        id: id.clone(),
        ..Default::default()
    };
    app.store.oidc_provider.delete(&result).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "oidc_provider.delete",
        &info.subject,
        None,
        None,
        Some(serde_json::json!({ "id": result.id, "name": result.name })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn put_provider(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
    Valid(Json(mut content)): Valid<Json<Content>>,
) -> Result<StatusCode> {
    // Same bare-glob normalization as the policy update path.
    for statement in &mut content.statement {
        statement.normalize_globs();
    }
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let mut result = OidcProvider {
        id: id.clone(),
        ..Default::default()
    };
    app.store.oidc_provider.get(&mut result).await?;
    let chain = app.store.account.chain(&target).await?;
    let platform = is_platform_chain(&app, &chain).await;
    check_provider_admin(platform, &target, &result)?;
    let new_name = content.name.clone();
    let new_statement = content.statement.clone();
    let new_role_id = content.role_id.clone();

    // Resolve the provider's existing federation policy BEFORE the
    // rename lands: the linkage is the policy's `desc`
    // (`"<provider.name>:policy"`), so looking it up afterwards would
    // miss the row and orphan it under the old name.
    let existing_policy_id = app.store.oidc_provider.policy_id_for(&id).await?;

    result.name = content.name;
    result.issuer = content.issuer;
    result.audience = content.audience;
    app.store.oidc_provider.update(&result).await?;

    // The provider row carries no statement / role — both live on the
    // role graph. Update (or create) the federation policy row, then
    // re-issue the edges atomically on the (possibly new) role.
    let policy_id = match &existing_policy_id {
        Some(v) => v.clone(),
        None => next_id().map_err(errors::any)?.to_string(),
    };
    let policy_account_id =
        content.account_id.clone().or(result.account_id.clone());
    let policy_desc = format!("{}:policy", new_name);
    if let Some(existing_id) = existing_policy_id.as_ref() {
        let mut policy = Policy {
            id: existing_id.clone(),
            ..Default::default()
        };
        app.store.policy.get(&mut policy).await?;
        policy.account_id = policy_account_id;
        policy.desc = policy_desc;
        policy.statement = new_statement.clone();
        app.store.policy.update(&policy).await?;
    } else {
        app.store
            .policy
            .create(&Policy {
                id: policy_id.clone(),
                account_id: policy_account_id,
                desc: policy_desc,
                statement: new_statement.clone(),
                ..Default::default()
            })
            .await?;
    }

    let assignment_id = next_id().map_err(errors::any)?.to_string();
    let binding_id = next_id().map_err(errors::any)?.to_string();
    app.store
        .oidc_provider
        .rebind(&id, &new_role_id, &policy_id, &assignment_id, &binding_id)
        .await?;

    crate::services::audit::record(
        &app,
        "admin",
        "oidc_provider.update",
        &info.subject,
        None,
        None,
        Some(serde_json::json!({ "id": id, "name": new_name })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, name: &str, account_id: Option<&str>) -> OidcProvider {
        OidcProvider {
            id: id.to_owned(),
            name: name.to_owned(),
            account_id: account_id.map(str::to_owned),
            ..Default::default()
        }
    }

    fn self_row() -> OidcProvider {
        row("1", SELF_PROVIDER_NAME, None)
    }

    #[test]
    fn platform_caller_sees_every_row() {
        let rows = [
            self_row(),
            row("2", "partner-a", Some("10")),
            row("3", "partner-b", None),
        ];
        for r in rows.iter() {
            assert!(can_view(true, "10", r), "platform sees {}", r.name);
        }
    }

    #[test]
    fn account_caller_sees_self_row_and_own_rows_only() {
        // The self 'cim' row is visible to every account.
        assert!(can_view(false, "10", &self_row()));
        // Own rows are visible.
        assert!(can_view(false, "10", &row("2", "a", Some("10"))));
        // Another account's rows are not.
        assert!(!can_view(false, "10", &row("3", "b", Some("20"))));
        // Platform-created, non-self global rows stay platform-only.
        assert!(!can_view(false, "10", &row("4", "g", None)));
    }

    #[test]
    fn self_row_is_read_only_for_everyone() {
        let err = check_provider_admin(true, "1", &self_row())
            .expect_err("platform cannot rewrite the self row");
        assert!(err.to_string().contains("read-only"));
        let err = check_provider_admin(false, "1", &self_row())
            .expect_err("accounts cannot rewrite the self row");
        assert!(err.to_string().contains("read-only"));
    }

    #[test]
    fn account_caller_administer_own_rows_only() {
        check_provider_admin(false, "10", &row("2", "a", Some("10")))
            .expect("own row is administrable");
        let err = check_provider_admin(false, "10", &row("3", "b", Some("20")))
            .expect_err("another account's row is not administrable");
        assert!(err.to_string().contains("does not belong"));
    }

    #[test]
    fn platform_caller_administer_any_non_self_row() {
        check_provider_admin(true, "10", &row("2", "a", Some("10")))
            .expect("platform administers own rows");
        check_provider_admin(true, "10", &row("3", "b", Some("20")))
            .expect("platform administers any account's rows");
        check_provider_admin(true, "10", &row("4", "g", None))
            .expect("platform administers global rows");
    }
}
