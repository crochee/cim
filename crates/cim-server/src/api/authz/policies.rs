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
    services::authorization::account_context,
    valid::{Valid, ValidPath},
    AppState,
};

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
    Valid(Json(content)): Valid<Json<Content>>,
) -> Result<(StatusCode, Json<ID>)> {
    let target = info.account_id.clone();
    info.is_allow(&app, account_context(&target)).await?;
    let id = next_id().map_err(errors::any)?;
    app.store
        .policy
        .put(&Policy {
            id: id.to_string(),
            account_id: Some(target),
            desc: content.desc,
            version: content.version,
            statement: content.statement,
            ..Default::default()
        })
        .await?;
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
    opts.account_id = Some(target.clone());
    info.is_allow(&app, account_context(&target)).await?;
    list(app.store.policy.clone(), opts).await
}

async fn get_policy(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<Policy>> {
    let mut result = Policy {
        id: id.clone(),
        ..Default::default()
    };
    app.store.policy.get(&mut result).await?;
    // Global policies (account_id NULL) are only manageable with a
    // globally-scoped policy: an unknown account id yields a chain that
    // only NULL-account policies cover.
    let target = result
        .account_id
        .clone()
        .unwrap_or_else(|| result.id.clone());
    info.is_allow(&app, account_context(&target)).await?;
    Ok(result.into())
}

async fn delete_policy(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    let mut result = Policy {
        id: id.clone(),
        ..Default::default()
    };
    app.store.policy.get(&mut result).await?;
    // Global policies (account_id NULL) are only manageable with a
    // globally-scoped policy: an unknown account id yields a chain that
    // only NULL-account policies cover.
    let target = result
        .account_id
        .clone()
        .unwrap_or_else(|| result.id.clone());
    info.is_allow(&app, account_context(&target)).await?;
    app.store.policy.delete(&result).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn put_policy(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
    Valid(Json(content)): Valid<Json<Content>>,
) -> Result<StatusCode> {
    let mut result = Policy {
        id: id.clone(),
        ..Default::default()
    };
    app.store.policy.get(&mut result).await?;
    // Global policies (account_id NULL) are only manageable with a
    // globally-scoped policy: an unknown account id yields a chain that
    // only NULL-account policies cover.
    let target = result
        .account_id
        .clone()
        .unwrap_or_else(|| result.id.clone());
    info.is_allow(&app, account_context(&target)).await?;

    result.desc = content.desc;
    result.version = content.version;
    result.statement = content.statement;
    app.store.policy.put(&result).await?;
    Ok(StatusCode::NO_CONTENT)
}
