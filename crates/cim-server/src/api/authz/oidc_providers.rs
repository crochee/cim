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
    services::authorization::account_context,
    valid::{Valid, ValidPath},
    AppState,
};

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
    Valid(Json(input)): Valid<Json<Content>>,
) -> Result<(StatusCode, Json<ID>)> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let provider_id = next_id().map_err(errors::any)?;
    let policy_id = next_id().map_err(errors::any)?;
    let assignment_id = next_id().map_err(errors::any)?;
    let binding_id = next_id().map_err(errors::any)?;

    // 1. Federation statement as a regular policy row.
    app.store
        .policy
        .put(&Policy {
            id: policy_id.to_string(),
            account_id: input.account_id.clone(),
            desc: format!("{}:policy", input.name),
            version: "v1.0.0".to_owned(),
            statement: input.statement.clone(),
            ..Default::default()
        })
        .await?;

    // 2. The provider row itself (no statement, no role id).
    app.store
        .oidc_provider
        .put(&OidcProvider {
            id: provider_id.to_string(),
            account_id: input.account_id,
            name: input.name,
            issuer: input.issuer,
            audience: input.audience,
            client_id: input.client_id,
            client_secret: input.client_secret,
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
    Ok(result.into())
}

async fn delete_provider(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;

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
    Ok(StatusCode::NO_CONTENT)
}

async fn put_provider(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
    Valid(Json(content)): Valid<Json<Content>>,
) -> Result<StatusCode> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let mut result = OidcProvider {
        id: id.clone(),
        ..Default::default()
    };
    app.store.oidc_provider.get(&mut result).await?;
    let new_name = content.name.clone();
    let new_statement = content.statement.clone();
    let new_role_id = content.role_id.clone();
    result.name = content.name;
    result.issuer = content.issuer;
    result.audience = content.audience;
    result.client_id = content.client_id;
    app.store.oidc_provider.put(&result).await?;

    // The provider row carries no statement / role — both live on the
    // role graph. Update (or create) the federation policy row, then
    // re-issue the edges atomically on the (possibly new) role.
    let existing_policy_id = app.store.oidc_provider.policy_id_for(&id).await?;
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
        policy.version = "v1.0.0".to_owned();
        policy.statement = new_statement.clone();
        app.store.policy.put(&policy).await?;
    } else {
        app.store
            .policy
            .put(&Policy {
                id: policy_id.clone(),
                account_id: policy_account_id,
                desc: policy_desc,
                version: "v1.0.0".to_owned(),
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

    Ok(StatusCode::NO_CONTENT)
}
