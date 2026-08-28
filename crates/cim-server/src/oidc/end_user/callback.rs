use axum::{extract::Request, response::Redirect, routing::get, Router};

use crate::error::Result;
use crate::oidc::auth_page_callback;
use crate::oidc::provider::authorize::AuthRequestState;
use crate::valid::Valid;
use crate::AppState;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/callback", get(callback_handle))
        .with_state(state)
}

async fn callback_handle(
    app: AppState,
    Valid(state): Valid<AuthRequestState>,
    req: Request,
) -> Result<Redirect> {
    let redirect_uri = auth_page_callback(
        &app.store.auth_request,
        &app.store.user,
        &app.store.auth_code,
        &app.store.offline_session,
        &state,
        &app,
        req,
    )
    .await?;
    Ok(Redirect::to(&redirect_uri))
}
