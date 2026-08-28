use axum::{routing::get, Json, Router};

use crate::AppConfig;
use crate::AppState;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/.well-known/openid-configuration", get(discovery_handler))
        .with_state(state)
}

#[derive(Debug, serde::Serialize)]
pub struct OpenIDConfiguration {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub revocation_endpoint: String,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    pub subject_types_supported: Vec<String>,
    pub response_types_supported: Vec<String>,
    pub scopes_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub code_challenge_methods_supported: Vec<String>,
    pub claims_supported: Vec<String>,
}

/// Single source of truth for the OP discovery document. The
/// self-registered `oidc_provider` row (name = 'cim') stores exactly
/// this value in its `attrs` column, so the well-known endpoint and
/// the provider record can never drift.
pub fn openid_configuration(config: &AppConfig) -> OpenIDConfiguration {
    let issuer = format!("http://{}:{}", config.issuer, config.port);
    OpenIDConfiguration {
        issuer: issuer.to_string(),
        authorization_endpoint: format!("{issuer}/authorize"),
        token_endpoint: format!("{issuer}/token"),
        jwks_uri: format!("{issuer}/jwks"),
        userinfo_endpoint: format!("{issuer}/userinfo"),
        revocation_endpoint: format!("{issuer}/revoke"),
        id_token_signing_alg_values_supported: vec!["RS256".to_string()],
        grant_types_supported: vec![
            "authorization_code".to_string(),
            "refresh_token".to_string(),
            "password".to_string(),
            "client_credentials".to_string(),
            "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
        ],
        subject_types_supported: vec!["public".to_string()],
        response_types_supported: vec!["code".to_string()],
        scopes_supported: vec![
            "openid".to_string(),
            "profile".to_string(),
            "email".to_string(),
        ],
        token_endpoint_auth_methods_supported: vec![
            "client_secret_post".to_string(),
            "client_secret_basic".to_string(),
            "none".to_string(),
        ],
        code_challenge_methods_supported: vec![
            "plain".to_string(),
            "S256".to_string(),
        ],
        claims_supported: vec![
            "aud".to_string(),
            "email".to_string(),
            "email_verified".to_string(),
            "exp".to_string(),
            "iat".to_string(),
            "iss".to_string(),
            "name".to_string(),
            "picture".to_string(),
            "sub".to_string(),
            "locale".to_string(),
            "at_hash".to_string(),
            "preferred_username".to_string(),
            "jti".to_string(),
            "client_id".to_string(),
            "act".to_string(),
        ],
    }
}

async fn discovery_handler(app: AppState) -> Json<OpenIDConfiguration> {
    Json(openid_configuration(&app.config))
}
