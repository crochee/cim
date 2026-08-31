//! Service accounts: machine identities for internal
//! service-to-service authentication. The client secret is generated
//! server-side and shown exactly once (create or rotate).

use axum::{response::Response, routing::get, Json, Router};
use http::StatusCode;
use rand::distr::SampleString;
use serde::Serialize;

use crate::error::Result;
use cim_slo::{errors, next_id};
use cim_storage::{
    service_account::{Content, ListParams, ServiceAccount},
    Interface,
};

use crate::{
    api::list,
    auth::Info,
    services::authorization::account_context,
    valid::{Valid, ValidPath},
    AppState,
};

#[derive(Serialize)]
pub struct Created {
    pub id: String,
    /// Shown once; store it in your secret manager.
    pub client_id: String,
    pub client_secret: String,
}

fn new_secret() -> String {
    rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 32)
}

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route(
            "/service_accounts",
            get(list_service_account).post(create_service_account),
        )
        .route(
            "/service_accounts/{id}",
            get(get_service_account)
                .put(put_service_account)
                .delete(delete_service_account),
        )
        .with_state(state)
}

async fn create_service_account(
    mut info: Info,
    app: AppState,
    Valid(Json(input)): Valid<Json<Content>>,
) -> Result<(StatusCode, Json<Created>)> {
    info.is_allow(&app, account_context(&input.account_id))
        .await?;
    let id = next_id().map_err(errors::any)?;
    let secret = new_secret();
    app.store
        .service_account
        .create(&ServiceAccount {
            id: id.to_string(),
            account_id: input.account_id.clone(),
            name: input.name,
            desc: input.desc,
            credential: secret.clone(),
            status: 1,
            ..Default::default()
        })
        .await?;
    crate::services::audit::record(
        &app,
        "admin",
        "service_account.create",
        &info.subject,
        None,
        Some(&input.account_id),
        Some(serde_json::json!({ "id": id.to_string() })),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(Created {
            id: id.to_string(),
            client_id: id.to_string(),
            client_secret: secret,
        }),
    ))
}

async fn list_service_account(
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
    list(app.store.service_account.clone(), opts).await
}

async fn get_service_account(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<ServiceAccount>> {
    let mut result = ServiceAccount {
        id: id.clone(),
        ..Default::default()
    };
    app.store.service_account.get(&mut result).await?;
    info.is_allow(&app, account_context(&result.account_id))
        .await?;
    Ok(result.into())
}

async fn delete_service_account(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    let mut result = ServiceAccount {
        id: id.clone(),
        ..Default::default()
    };
    app.store.service_account.get(&mut result).await?;
    info.is_allow(&app, account_context(&result.account_id))
        .await?;
    app.store.service_account.delete(&result).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "service_account.delete",
        &info.subject,
        None,
        Some(&result.account_id),
        Some(serde_json::json!({ "id": result.id })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// PUT rotates the secret (returns it once) and updates name/desc.
async fn put_service_account(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
    Valid(Json(content)): Valid<Json<Content>>,
) -> Result<Json<Created>> {
    let mut result = ServiceAccount {
        id: id.clone(),
        ..Default::default()
    };
    app.store.service_account.get(&mut result).await?;
    info.is_allow(&app, account_context(&result.account_id))
        .await?;
    result.name = content.name;
    result.desc = content.desc;
    let secret = new_secret();
    result.credential = secret.clone();
    app.store.service_account.update(&result).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "service_account.update",
        &info.subject,
        None,
        Some(&result.account_id),
        Some(serde_json::json!({ "id": result.id, "rotated": true })),
    )
    .await;
    Ok(Json(Created {
        client_id: result.id.clone(),
        id: result.id,
        client_secret: secret,
    }))
}
