use std::collections::HashMap;

use askama::Template;
use axum::{
    extract::{Query, Request},
    response::Redirect,
    routing::get,
    Json, Router,
};
use http::Uri;

use crate::error::Result;
use crate::template::HtmlTemplate;
use cim_slo::errors;

use crate::{
    oidc::{auth, auth_page_callback, get_auth_request},
    valid::Valid,
    AppState,
};

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route("/callback", get(callback_handle))
        // cim impl callback
        .route("/login", get(password_login_html))
        // example redirect_uri api
        .route("/redirect", get(redirect_callback))
        .with_state(state)
}

async fn redirect_callback(
    Query(hm): Query<HashMap<String, String>>,
) -> Json<HashMap<String, String>> {
    Json(hm)
}

async fn callback_handle(
    app: AppState,
    Valid(state): Valid<auth::AuthRequestState>,
    req: Request,
) -> Result<Redirect> {
    let redirect_uri = auth_page_callback(
        &app.store.auth_request,
        &app.store.user,
        &app.store.auth_code,
        &app.store.offline_session,
        &app.access_token,
        &state,
        &app.config,
        req,
    )
    .await?;
    Ok(Redirect::to(&redirect_uri))
}

#[derive(Template, Default)]
#[template(path = "password.html")]
pub struct Password {
    pub post_url: String,
    pub scopes: Vec<String>,
    pub username_prompt: String,
}

async fn password_login_html(
    app: AppState,
    Valid(state): Valid<auth::AuthRequestState>,
) -> Result<HtmlTemplate<Password>> {
    let auth_req =
        get_auth_request(&app.store.auth_request, &state.state).await?;

    let mut u = state.callback.unwrap_or("/callback".to_string());
    let url = u.parse::<Uri>().map_err(|err| errors::bad_request(&err))?;
    if url.query().is_none() {
        u.push('?');
    } else {
        u.push('&');
    }
    u.push_str("state=");
    u.push_str(&state.state);

    Ok(HtmlTemplate(Password {
        post_url: u,
        scopes: auth_req.scopes,
        username_prompt: "Enter your username".to_string(),
    }))
}
