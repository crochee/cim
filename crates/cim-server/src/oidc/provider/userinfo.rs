use axum::{routing::get, Json, Router};
use axum_extra::{
    headers::{authorization::Bearer, Authorization},
    TypedHeader,
};

use crate::error::Result;
use crate::oidc::token::{Claims, Token};
use crate::AppState;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/userinfo", get(userinfo))
        .with_state(state)
}

async fn userinfo(
    app: AppState,
    TypedHeader(info): TypedHeader<Authorization<Bearer>>,
) -> Result<Json<Claims>> {
    let claims = app.access_token.verify(info.token()).await?;
    // No jti deny list: access tokens are short-lived and die at their
    // own expiry; session revocation is a refresh-token property.
    Ok(Json(claims))
}
