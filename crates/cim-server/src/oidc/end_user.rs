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
    oidc::{
        auth, auth_page_callback, get_auth_request, oidc_provider,
        SELF_PROVIDER_NAME,
    },
    valid::Valid,
    AppState,
};
use cim_storage::Interface;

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

/// One identity provider row as rendered on the end-user login page.
/// The page is driven entirely by this database data — no client
/// credentials are ever collected from the user.
#[derive(Debug, Clone)]
pub struct ProviderRow {
    pub name: String,
    pub issuer: String,
}

#[derive(Template, Default)]
#[template(path = "password.html")]
pub struct Password {
    pub post_url: String,
    pub scopes: Vec<String>,
    pub username_prompt: String,
    /// Identity of the provider serving this page — the self 'cim'
    /// `oidc_provider` row registered at startup.
    pub provider_name: String,
    pub provider_issuer: String,
    /// Every registered identity provider row (self + external),
    /// fetched from the `oidc_provider` table.
    pub providers: Vec<ProviderRow>,
}

/// List every registered identity provider row. The self 'cim' row
/// drives the interactive password form; external rows are rendered as
/// federation entries (RFC 7523 jwt-bearer — machine federation, not
/// browser login).
async fn list_providers(app: &AppState) -> Result<Vec<ProviderRow>> {
    let mut providers = cim_storage::List::default();
    app.store
        .oidc_provider
        .list(
            &oidc_provider::ListParams {
                id: None,
                name: None,
                pagination: cim_storage::Pagination {
                    count_disable: true,
                    limit: 1000,
                    ..Default::default()
                },
            },
            &mut providers,
        )
        .await?;
    Ok(providers
        .data
        .into_iter()
        .map(|provider| ProviderRow {
            name: provider.name,
            issuer: provider.issuer,
        })
        .collect())
}

/// Resolve the self provider record (name = 'cim'). The end-user login
/// page renders under this row's identity, so the page and the OP
/// discovery metadata always agree.
async fn self_provider(providers: &[ProviderRow]) -> Result<ProviderRow> {
    providers
        .iter()
        .find(|provider| provider.name == SELF_PROVIDER_NAME)
        .cloned()
        .ok_or_else(|| errors::forbidden("self provider not registered").into())
}

async fn password_login_html(
    app: AppState,
    Valid(state): Valid<auth::AuthRequestState>,
) -> Result<HtmlTemplate<Password>> {
    let auth_req =
        get_auth_request(&app.store.auth_request, &state.state).await?;
    let providers = list_providers(&app).await?;
    let provider = self_provider(&providers).await?;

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
        provider_name: provider.name,
        provider_issuer: provider.issuer,
        providers,
    }))
}
