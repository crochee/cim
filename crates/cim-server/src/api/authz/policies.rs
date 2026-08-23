use axum::{response::Response, routing::get, Json, Router};
use http::StatusCode;

use crate::error::Result;
use cim_slo::{errors, next_id};
use cim_storage::{
    policy::{Content, ListParams, Policy},
    Interface, WatchInterface, ID,
};

use crate::{
    auth::Info,
    services::authorization::account_context,
    valid::{ListWatch, Valid, ValidPath},
    AppState,
};

use crate::api::list_watch;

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
        .create(&Policy {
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
    mut list_params: ListWatch<ListParams>,
) -> Result<Response> {
    let target = list_params
        .param()
        .and_then(|p| p.account_id.clone())
        .unwrap_or_else(|| info.default_account());
    if let Some(params) = list_params.param_mut() {
        params.account_id = Some(target.clone());
    }
    info.is_allow(&app, account_context(&target)).await?;
    list_watch(app.store.policy.clone(), list_params, |value, opts| {
        if let Some(ref v) = opts.id {
            if value.id.ne(v) {
                return true;
            }
        }
        if let (Some(v), Some(a)) = (&opts.account_id, &value.account_id) {
            if a.ne(v) {
                return true;
            }
        }
        false
    })
    .await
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
