use axum::{response::Response, routing::get, Json, Router};
use http::StatusCode;

use crate::error::Result;
use cim_slo::{errors, next_id};
use cim_storage::{
    group_user::{Content, GroupUser, ListParams},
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
        .route("/group_users", get(list_group_user).post(create_group_user))
        .route(
            "/group_users/{id}",
            get(get_group_user)
                .delete(delete_group_user)
                .put(put_group_user),
        )
        .with_state(state)
}

async fn create_group_user(
    mut info: Info,
    app: AppState,
    Valid(Json(input)): Valid<Json<Content>>,
) -> Result<(StatusCode, Json<ID>)> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let id = next_id().map_err(errors::any)?;
    app.store
        .group_user
        .create(&GroupUser {
            id: id.to_string(),
            group_id: input.group_id,
            user_id: input.user_id,
            ..Default::default()
        })
        .await?;
    Ok((StatusCode::CREATED, ID { id: id.to_string() }.into()))
}

async fn list_group_user(
    mut info: Info,
    app: AppState,
    list_params: ListWatch<ListParams>,
) -> Result<Response> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    list_watch(app.store.group_user.clone(), list_params, |value, opts| {
        if let Some(ref v) = opts.id {
            if value.id.ne(v) {
                return true;
            }
        }
        false
    })
    .await
}

async fn get_group_user(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<GroupUser>> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let mut result = GroupUser {
        id: id.clone(),
        ..Default::default()
    };
    app.store.group_user.get(&mut result).await?;
    Ok(result.into())
}

async fn delete_group_user(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let result = GroupUser {
        id: id.clone(),
        ..Default::default()
    };
    app.store.group_user.delete(&result).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn put_group_user(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
    Valid(Json(content)): Valid<Json<Content>>,
) -> Result<StatusCode> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let mut result = GroupUser {
        id: id.clone(),
        ..Default::default()
    };
    app.store.group_user.get(&mut result).await?;

    // F31: `user_id` / `group_id` are immutable on PUT — rebinding
    // would let a caller with "create group_user" rights on tenant X
    // quietly grant Y-admin's group memberships to an X-controlled
    // user. The existing principals stay in place; rebinding
    // requires DELETE + POST.
    let _ = content;
    app.store.group_user.put(&result).await?;
    Ok(StatusCode::NO_CONTENT)
}
