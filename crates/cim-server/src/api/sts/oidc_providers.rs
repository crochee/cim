//! Trusted external OIDC providers (federation trust registry). A
//! provider pins the issuer, the expected audience, the trust policy
//! evaluated over assertion claims and the role that may be assumed on
//! Allow.

use axum::{response::Response, routing::get, Json, Router};
use http::StatusCode;

use crate::error::Result;
use cim_slo::{errors, next_id};
use cim_storage::{
    oidc_provider::{Content, ListParams, OidcProvider},
    Interface, WatchInterface, ID,
};

use crate::{
    api::list_watch,
    auth::Info,
    services::authorization::account_context,
    valid::{ListWatch, Valid, ValidPath},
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
    let id = next_id().map_err(errors::any)?;
    app.store
        .oidc_provider
        .create(&OidcProvider {
            id: id.to_string(),
            account_id: input.account_id,
            name: input.name,
            issuer: input.issuer,
            jwks_uri: input.jwks_uri,
            audience: input.audience,
            trust_policy: input.trust_policy,
            role_id: input.role_id,
            ..Default::default()
        })
        .await?;
    Ok((StatusCode::CREATED, Json(ID { id: id.to_string() })))
}

async fn list_provider(
    mut info: Info,
    app: AppState,
    list_params: ListWatch<ListParams>,
) -> Result<Response> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    list_watch(
        app.store.oidc_provider.clone(),
        list_params,
        |value, opts| {
            if let Some(v) = &opts.id {
                if value.id.ne(v) {
                    return true;
                }
            }
            if let Some(v) = &opts.name {
                if value.name.ne(v) {
                    return true;
                }
            }
            false
        },
    )
    .await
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
    result.name = content.name;
    result.issuer = content.issuer;
    result.jwks_uri = content.jwks_uri;
    result.audience = content.audience;
    result.trust_policy = content.trust_policy;
    result.role_id = content.role_id;
    app.store.oidc_provider.put(&result).await?;
    Ok(StatusCode::NO_CONTENT)
}
