use axum::{response::Response, routing::get, Json, Router};
use http::StatusCode;

use crate::error::Result;
use cim_slo::{errors, next_id};
use cim_storage::{
    group::{Content, Group, ListParams},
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
            account_id: target.clone(),
            name: input.name,
            desc: input.desc,
            ..Default::default()
        })
        .await?;
    crate::services::audit::record(
        &app,
        "admin",
        "group.create",
        &info.subject,
        None,
        Some(&target),
        Some(serde_json::json!({ "id": id.to_string() })),
    )
    .await;
    Ok((StatusCode::CREATED, ID { id: id.to_string() }.into()))
}

async fn list_group(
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
    list(app.store.group.clone(), opts).await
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
    crate::services::audit::record(
        &app,
        "admin",
        "group.delete",
        &info.subject,
        None,
        Some(&result.account_id),
        Some(serde_json::json!({ "id": result.id })),
    )
    .await;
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
    app.store.group.update(&result).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "group.update",
        &info.subject,
        None,
        Some(&result.account_id),
        Some(serde_json::json!({ "id": result.id })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
