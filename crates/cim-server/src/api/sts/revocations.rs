use axum::{
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use chrono::Utc;
use http::StatusCode;

use crate::error::Result;
use cim_slo::{errors, next_id};
use cim_storage::{revocation, revocation::Revocation, Interface, ID};

use crate::{
    auth::Info,
    services::authorization::account_context,
    valid::{ListWatch, Valid, ValidPath},
    AppState,
};

/// Default revocation lifetime when unspecified. Long enough to
/// outlive the longest default credential (refresh tokens live for
/// days; a 24h window would let a revoked refresh token come back
/// to life after the revocation expired). Operators should still
/// pass an explicit `expiration` when revoking short-lived tokens.
const DEFAULT_REVOCATION_TTL: i64 = 7 * 24 * 60 * 60;

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route("/revocations", get(list_revocation).post(create_revocation))
        .route(
            "/revocations/{id}",
            get(get_revocation)
                .put(put_revocation)
                .delete(delete_revocation),
        )
        .with_state(state)
}

async fn create_revocation(
    mut info: Info,
    app: AppState,
    Valid(Json(input)): Valid<Json<revocation::Content>>,
) -> Result<(StatusCode, Json<ID>)> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let expiration = match input.expiration {
        // 0 (or any past value) means "use the default TTL".
        v if v > Utc::now().timestamp() => v,
        _ => Utc::now().timestamp() + DEFAULT_REVOCATION_TTL,
    };
    let id = next_id().map_err(errors::any)?;
    app.store
        .revocation
        .put(&Revocation {
            id: id.to_string(),
            token_id: input.token_id,
            expiration,
            desc: input.desc.unwrap_or_default(),
            ..Default::default()
        })
        .await?;
    Ok((StatusCode::CREATED, ID { id: id.to_string() }.into()))
}

async fn list_revocation(
    mut info: Info,
    app: AppState,
    list_params: ListWatch<revocation::ListParams>,
) -> Result<Response> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    list_watch_direct(app, list_params).await
}

async fn get_revocation(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<Revocation>> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let mut result = Revocation {
        id: id.clone(),
        ..Default::default()
    };
    app.store.revocation.get(&mut result).await?;
    Ok(result.into())
}

async fn delete_revocation(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let result = Revocation {
        id: id.clone(),
        ..Default::default()
    };
    app.store.revocation.delete(&result).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn put_revocation(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
    Valid(Json(content)): Valid<Json<revocation::Content>>,
) -> Result<StatusCode> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let mut result = Revocation {
        id: id.clone(),
        ..Default::default()
    };
    app.store.revocation.get(&mut result).await?;
    result.token_id = content.token_id;
    result.expiration = content.expiration;
    result.desc = content.desc.unwrap_or_default();
    app.store.revocation.put(&result).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Plain JSON list for a non-watched store.
async fn list_watch_direct(
    app: AppState,
    list_params: ListWatch<revocation::ListParams>,
) -> Result<Response> {
    match list_params {
        ListWatch::List(opts) => {
            let mut list = cim_storage::List::default();
            app.store.revocation.list(&opts, &mut list).await?;
            Ok(Json(list).into_response())
        }
        ListWatch::Watch(_) => {
            Err(errors::bad_request("revocations do not support watch").into())
        }
    }
}
