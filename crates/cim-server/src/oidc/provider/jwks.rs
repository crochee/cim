use axum::{routing::get, Json, Router};
use chrono::Utc;
use http::{header, HeaderMap};

use crate::error::Result;
use crate::services::key;
use crate::AppState;
use cim_slo::errors;
use cim_storage::{Interface, List};

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/jwks", get(jwk_handler))
        .with_state(state)
}

async fn jwk_handler(
    app: AppState,
) -> Result<(http::HeaderMap, Json<key::JsonWebKeySet>)> {
    let mut list = List::default();
    app.store.key.list(&(), &mut list).await?;

    let mut jwks = key::JsonWebKeySet {
        keys: Vec::with_capacity(list.total as usize * 2 + 1),
    };
    let mut max_age = 120;
    for keys in list.data {
        for vk in keys.verification_keys {
            jwks.keys.push(vk.public_key.clone());
        }
        let age = keys.next_rotation - Utc::now().timestamp();
        if age > max_age {
            max_age = age
        }
    }
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        format!("max-age={}, must-revalidate", max_age)
            .parse()
            .map_err(errors::any)?,
    );
    Ok((headers, Json(jwks)))
}
