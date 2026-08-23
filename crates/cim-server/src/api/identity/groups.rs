use axum::{response::Response, routing::get, Json, Router};
use http::StatusCode;

use crate::error::Result;
use cim_slo::{errors, next_id};
use cim_storage::{
    group::{Content, Group, ListParams},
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
        .route("/groups", get(list_group).post(create_group))
        .route(
            "/groups/{id}",
            get(get_group).delete(delete_group).put(put_group),
        )
        .with_state(state)
}

async fn create_group(
    mut info: Info,
    app: AppState,
    Valid(Json(input)): Valid<Json<Content>>,
) -> Result<(StatusCode, Json<ID>)> {
    let target = info.account_id.clone();
    info.is_allow(&app, account_context(&target)).await?;
    let id = next_id().map_err(errors::any)?;
    app.store
        .group
        .create(&Group {
            id: id.to_string(),
            account_id: target,
            name: input.name,
            desc: input.desc,
            ..Default::default()
        })
        .await?;
    Ok((StatusCode::CREATED, ID { id: id.to_string() }.into()))
}

async fn list_group(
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
    list_watch(app.store.group.clone(), list_params, |value, opts| {
        if let Some(ref v) = opts.id {
            if value.id.ne(v) {
                return true;
            }
        }
        if let Some(ref v) = opts.account_id {
            if value.account_id.ne(v) {
                return true;
            }
        }
        false
    })
    .await
}

async fn get_group(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<Group>> {
    let mut result = Group {
        id: id.clone(),
        ..Default::default()
    };
    app.store.group.get(&mut result).await?;
    info.is_allow(&app, account_context(&result.account_id))
        .await?;
    Ok(result.into())
}

async fn delete_group(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    let mut result = Group {
        id: id.clone(),
        ..Default::default()
    };
    app.store.group.get(&mut result).await?;
    info.is_allow(&app, account_context(&result.account_id))
        .await?;
    app.store.group.delete(&result).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn put_group(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
    Valid(Json(content)): Valid<Json<Content>>,
) -> Result<StatusCode> {
    let mut result = Group {
        id: id.clone(),
        ..Default::default()
    };
    app.store.group.get(&mut result).await?;
    info.is_allow(&app, account_context(&result.account_id))
        .await?;

    result.name = content.name;
    result.desc = content.desc;
    app.store.group.put(&result).await?;
    Ok(StatusCode::NO_CONTENT)
}
