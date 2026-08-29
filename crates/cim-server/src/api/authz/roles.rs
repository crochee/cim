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
    services::authorization::account_context,
    valid::{Valid, ValidPath},
    AppState,
};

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
    let id = next_id().map_err(errors::any)?;
    app.store
        .role
        .put(&Role {
            id: id.to_string(),
            account_id: target,
            name: input.name,
            desc: input.desc,
            ..Default::default()
        })
        .await?;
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
    opts.account_id = Some(target.clone());
    info.is_allow(&app, account_context(&target)).await?;
    list(app.store.role.clone(), opts).await
}

async fn get_role(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<Role>> {
    let mut result = Role {
        id: id.clone(),
        ..Default::default()
    };
    app.store.role.get(&mut result).await?;
    info.is_allow(&app, account_context(&result.account_id))
        .await?;
    Ok(result.into())
}

async fn delete_role(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    let mut result = Role {
        id: id.clone(),
        ..Default::default()
    };
    app.store.role.get(&mut result).await?;
    info.is_allow(&app, account_context(&result.account_id))
        .await?;
    app.store.role.delete(&result).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn put_role(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
    Valid(Json(content)): Valid<Json<Content>>,
) -> Result<StatusCode> {
    let mut role = Role {
        id: id.clone(),
        ..Default::default()
    };
    app.store.role.get(&mut role).await?;
    info.is_allow(&app, account_context(&role.account_id))
        .await?;
    role.name = content.name;
    role.desc = content.desc;
    app.store.role.put(&role).await?;
    Ok(StatusCode::NO_CONTENT)
}
