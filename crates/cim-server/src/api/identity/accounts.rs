use axum::{response::Response, routing::get, Json, Router};
use http::StatusCode;

use crate::error::Result;
use cim_slo::errors;
use cim_storage::{account, account::Account, Interface};

use crate::api::list_watch;
use crate::{
    auth::Info,
    services::{self, identity::Created},
    valid::{ListWatch, Valid, ValidPath},
    AppState,
};

use crate::services::authorization::account_context;

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route("/accounts", get(list_account).post(create_account))
        .route(
            "/accounts/{id}",
            get(get_account).put(put_account).delete(delete_account),
        )
        .with_state(state)
}

async fn create_account(
    mut info: Info,
    app: AppState,
    Valid(Json(input)): Valid<Json<services::identity::CreateContent>>,
) -> Result<(StatusCode, Json<Created>)> {
    // Authorize against the account being created: accounts are flat
    // (no parent tree), so the target is the not-yet-existing id
    // itself — only globally scoped (platform) policies allow creating
    // tenants.
    let target = cim_slo::next_id().map_err(errors::any)?.to_string();
    info.is_allow(&app, account_context(&target)).await?;
    let auto_admin = input.admin.is_none();
    let created =
        services::identity::create_account(app.clone(), input).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "account.create",
        &info.subject,
        None,
        Some(&created.id),
        Some(serde_json::json!({
            "account_id": created.id,
            "admin_id": created.admin_id,
            "auto_provisioned_admin": auto_admin,
        })),
    )
    .await;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn list_account(
    mut info: Info,
    app: AppState,
    list_params: ListWatch<account::ListParams>,
) -> Result<Response> {
    let target = list_params
        .param()
        .and_then(|p| p.id.clone())
        .unwrap_or_else(|| info.default_account());
    info.is_allow(&app, account_context(&target)).await?;

    // Restricted tokens only see their own subtrees: precompute the
    // allowed account ids (accounts are few; chains are tiny).
    let restricted = info
        .claims
        .restriction
        .as_ref()
        .map(|r| r.accounts.clone())
        .unwrap_or_default();
    let mut allowed_ids: Option<Vec<String>> = None;
    if !restricted.is_empty() {
        let mut all = cim_storage::List::<Account>::default();
        app.store
            .account
            .list(
                &account::ListParams {
                    id: None,
                    name: None,
                    pagination: cim_storage::Pagination {
                        limit: 1000,
                        count_disable: true,
                        ..Default::default()
                    },
                },
                &mut all,
            )
            .await?;
        let mut allowed = Vec::with_capacity(all.data.len());
        for account in all.data.iter() {
            let chain = app.store.account_impl.chain(&account.id).await?;
            if restricted.iter().any(|r| chain.contains(r)) {
                allowed.push(account.id.clone());
            }
        }
        allowed_ids = Some(allowed);
    }
    list_watch(
        app.store.account.clone(),
        list_params,
        move |value, _opts| match &allowed_ids {
            Some(allowed) => !allowed.contains(&value.id),
            None => false,
        },
    )
    .await
}
async fn get_account(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<Account>> {
    let mut result = Account {
        id: id.clone(),
        ..Default::default()
    };
    app.store.account.get(&mut result).await?;
    info.is_allow(&app, account_context(&result.id)).await?;
    Ok(result.into())
}

async fn delete_account(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    let mut result = Account {
        id: id.clone(),
        ..Default::default()
    };
    app.store.account.get(&mut result).await?;
    info.is_allow(&app, account_context(&result.id)).await?;
    app.store.account.delete(&result).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "account.delete",
        &info.subject,
        None,
        Some(&result.id),
        Some(serde_json::json!({
            "account_id": result.id,
            "name": result.name,
        })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn put_account(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
    Valid(Json(content)): Valid<Json<account::Content>>,
) -> Result<StatusCode> {
    let mut result = Account {
        id: id.clone(),
        ..Default::default()
    };
    app.store.account.get(&mut result).await?;
    info.is_allow(&app, account_context(&result.id)).await?;
    let previous_name =
        std::mem::replace(&mut result.name, content.name.clone());
    let previous_desc =
        std::mem::replace(&mut result.desc, content.desc.clone());
    // Accounts are flat (no parent tree): PUT only ever mutates
    // name/desc, so there is no structural move to guard.
    app.store.account.put(&result).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "account.update",
        &info.subject,
        None,
        Some(&result.id),
        Some(serde_json::json!({
            "account_id": result.id,
            "previous_name": previous_name,
            "new_name": result.name,
            "previous_desc": previous_desc,
            "new_desc": result.desc,
        })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
