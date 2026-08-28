use axum::{routing::get, Router};
use chrono::Utc;
use http::{header, HeaderMap, StatusCode};
use serde::{Deserialize, Serialize};
use validator::Validate;

use crate::error::Result;
use crate::oidc::parse_auth_request;
use crate::valid::Valid;
use crate::AppState;
use cim_slo::errors;
use cim_storage::Interface;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/authorize", get(auth_handler))
        .with_state(state)
}

async fn auth_handler(
    app: AppState,
    Valid(mut auth_request): Valid<AuthRequest>,
) -> Result<(StatusCode, HeaderMap)> {
    // Validate the request against the self provider row (the only
    // relying party) and the redirect policy, then persist it: the
    // end-user login page loads it back by `state`. The row `id` is a
    // server-side UUID — the client-supplied `state` is only a lookup
    // key, never our primary key (states can exceed CHAR(36)).
    let mut pending = parse_auth_request(
        &app.store.oidc_provider,
        &app.config,
        &auth_request,
    )
    .await?;
    pending.id = uuid::Uuid::new_v4().to_string();
    pending.expiry = Utc::now().timestamp() + app.config.auth_code_ttl;
    app.store.auth_request.put(&pending).await?;

    let login_uri = build_login_redirect(&mut auth_request)?;
    // redirect to EU login uri
    let mut headers = HeaderMap::new();
    headers.insert(header::LOCATION, login_uri.parse().map_err(errors::any)?);
    Ok((StatusCode::FOUND, headers))
}

/// `/authorize` query parameters. Validated by the `Valid` extractor in
/// [`auth_handler`] before the request hits the OP logic.
#[derive(Debug, Deserialize, Serialize, Validate)]
pub struct AuthRequest {
    #[validate(length(min = 1, max = 255))]
    pub response_type: String,
    #[validate(length(min = 1, max = 255))]
    pub client_id: String,
    #[validate(url)]
    pub redirect_uri: String,
    pub scope: String,
    #[validate(length(min = 1, max = 255))]
    #[serde(skip_serializing_if = "String::is_empty")]
    pub state: String,
    #[validate(length(min = 1, max = 255))]
    pub nonce: String,

    #[validate(length(min = 1))]
    pub code_challenge: String,
    pub code_challenge_method: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_approval: Option<bool>,
}

/// Build the login-page URL for an `/authorize` request. With no
/// connector abstraction to route through, every authorize lands on the
/// local password login page — the callback `state` carries the
/// pending AuthRequest id, the user round-trips through `/login`,
/// and `/callback` finalizes the code.
fn build_login_redirect(req: &mut AuthRequest) -> cim_slo::Result<String> {
    let mut url = String::from("/login?");
    let state = req.state.clone();
    req.state = String::new();
    url.push_str(&serde_urlencoded::to_string(req).map_err(errors::any)?);
    if url.contains('=') {
        url.push('&');
    } else {
        url.pop();
        url.push('?');
    }
    url.push_str("state=");
    url.push_str(&state);
    Ok(url)
}

/// `state` (+ optional `callback`) carried from the authorize page to
/// the login page and back. The login page and the `/callback` POST
/// both consume this so the pending AuthRequest row can be loaded.
#[derive(Debug, Deserialize, Serialize, Validate)]
pub struct AuthRequestState {
    pub state: String,
    pub callback: Option<String>,
}
