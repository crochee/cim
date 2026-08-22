use axum::{
    extract::RawForm,
    routing::{get, post},
    Json, Router,
};
use axum_extra::{
    headers::{authorization::Bearer, Authorization},
    TypedHeader,
};
use chrono::{Duration, Utc};
use http::{header, HeaderMap, StatusCode};
use serde::{Deserialize, Serialize};

use cim_slo::{errors, Result};
use cim_storage::{Interface, List};

use crate::{
    oidc::{
        auth::{auth, AuthRequest},
        key,
        token::{self, Claims, Token},
    },
    valid::Valid,
    AppState,
};

pub fn new_router(state: AppState) -> Router {
    Router::new()
        // op common api
        .route("/.well-known/openid-configuration", get(discovery_handler))
        .route("/jwks", get(jwk_handler))
        // auth api
        .route("/authorize", get(auth_handler))
        .route("/token", post(token_handler))
        .route("/userinfo", get(userinfo))
        .with_state(state)
}

#[derive(Debug, Serialize)]
pub struct OpenIDConfiguration {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub userinfo_endpoint: String,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    pub subject_types_supported: Vec<String>,
    pub response_types_supported: Vec<String>,
    pub scopes_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub code_challenge_methods_supported: Vec<String>,
    pub claims_supported: Vec<String>,
}

async fn discovery_handler(app: AppState) -> Json<OpenIDConfiguration> {
    let issuer = format!("http://{}:{}", app.config.issuer, app.config.port);
    Json(OpenIDConfiguration {
        issuer: issuer.to_string(),
        authorization_endpoint: format!("{issuer}/authorize"),
        token_endpoint: format!("{issuer}/token"),
        jwks_uri: format!("{issuer}/jwks"),
        userinfo_endpoint: format!("{issuer}/userinfo"),
        id_token_signing_alg_values_supported: vec!["RS256".to_string()],
        grant_types_supported: vec![
            "authorization_code".to_string(),
            "refresh_token".to_string(),
            "password".to_string(),
            "client_credentials".to_string(),
            "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
        ],
        subject_types_supported: vec!["public".to_string()],
        response_types_supported: vec![
            "code".to_string(),
            "token".to_string(),
            "id_token".to_string(),
        ],
        scopes_supported: vec![
            "openid".to_string(),
            "profile".to_string(),
            "email".to_string(),
        ],
        token_endpoint_auth_methods_supported: vec![
            "client_secret_post".to_string(),
            "client_secret_basic".to_string(),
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
    })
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

async fn auth_handler(
    app: AppState,
    Valid(mut auth_request): Valid<AuthRequest>,
) -> Result<(StatusCode, HeaderMap)> {
    let login_uri = auth(&app.store.connector, &mut auth_request).await?;
    // redirect to EU login uri
    let mut headers = HeaderMap::new();
    headers.insert(header::LOCATION, login_uri.parse().map_err(errors::any)?);
    Ok((StatusCode::FOUND, headers))
}

#[derive(Deserialize)]
struct GrantOpts {
    grant_type: String,
}

/// Extract `client_id:client_secret` from an `Authorization: Basic`
/// header (client_secret_basic).
fn basic_client_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    use base64::engine::Engine;

    let value = headers.get(http::header::AUTHORIZATION)?.to_str().ok()?;
    let rest = value.strip_prefix("Basic ")?;
    let decoded = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(rest)
            .ok()?,
    )
    .ok()?;
    let (id, secret) = decoded.split_once(':')?;
    Some((id.to_owned(), secret.to_owned()))
}

/// Client credentials come from the form (client_secret_post) or the
/// Basic header, form first.
fn resolve_client(
    form: (Option<String>, Option<String>),
    basic: &Option<(String, String)>,
) -> Result<(String, String)> {
    let id = form.0.or_else(|| basic.as_ref().map(|(i, _)| i.clone()));
    let secret = form.1.or_else(|| basic.as_ref().map(|(_, s)| s.clone()));
    match (id, secret) {
        (Some(id), Some(secret)) => Ok((id, secret)),
        _ => Err(errors::bad_request(
            "missing client credentials: use client_secret_post or client_secret_basic",
        )),
    }
}

async fn token_handler(
    app: AppState,
    headers: HeaderMap,
    RawForm(bytes): RawForm,
) -> Result<(HeaderMap, Json<serde_json::Value>)> {
    let grant_opts: GrantOpts =
        serde_urlencoded::from_bytes(&bytes).map_err(errors::any)?;
    let basic = basic_client_credentials(&headers);
    let toekn_result = match grant_opts.grant_type.as_str() {
        token::GRANT_TYPE_AUTHORIZATION_CODE => {
            let opts: token::code::CodeGrantOpts =
                serde_urlencoded::from_bytes(&bytes).map_err(errors::any)?;
            let (id, secret) = resolve_client(
                (opts.client_id.clone(), opts.client_secret.clone()),
                &basic,
            )?;
            let client_info =
                token::get_client_and_valid(&app.store.client, &id, &secret)
                    .await?;
            let cg = token::code::CodeGrant {
                auth_store: &app.store.auth_code,
                connector_store: &app.store.connector,
                token_creator: &app.access_token,
                refresh_token_store: &app.store.refresh,
                offline_session_store: &app.store.offline_session,
                user_store: &app.store.user,
            };
            cg.grant(&client_info, &opts).await?
        }
        token::GRANT_TYPE_REFRESH_TOKEN => {
            let opts: token::refresh::RefreshGrantOpts =
                serde_urlencoded::from_bytes(&bytes).map_err(errors::any)?;
            let (id, secret) = resolve_client(
                (opts.client_id.clone(), opts.client_secret.clone()),
                &basic,
            )?;
            let client_info =
                token::get_client_and_valid(&app.store.client, &id, &secret)
                    .await?;
            let rg = token::refresh::RefreshGrant {
                client_store: &app.store.client,
                refresh_store: &app.store.refresh,
                connector_store: &app.store.connector,
                token_creator: &app.access_token,
                offline_session_store: &app.store.offline_session,
                user_store: &app.store.user,
                absolute_lifetime: Duration::seconds(
                    app.config.absolute_lifetime,
                ),
                valid_if_not_used_for: Duration::seconds(
                    app.config.valid_if_not_used_for,
                ),
                reuse_interval: Duration::seconds(app.config.reuse_interval),
                rotate_refresh_tokens: app.config.rotate_refresh_tokens,
            };
            rg.grant(&client_info, &opts).await?
        }
        token::GRANT_TYPE_PASSWORD => {
            let opts: token::password::PasswordGrantOpts =
                serde_urlencoded::from_bytes(&bytes).map_err(errors::any)?;
            let (id, secret) = resolve_client(
                (opts.client_id.clone(), opts.client_secret.clone()),
                &basic,
            )?;
            let client_info =
                token::get_client_and_valid(&app.store.client, &id, &secret)
                    .await?;

            let pg = token::password::PasswordGrant {
                client_store: &app.store.client,
                connector_store: &app.store.connector,
                token_creator: &app.access_token,
                refresh_token_store: &app.store.refresh,
                offline_session_store: &app.store.offline_session,
                user_store: &app.store.user,
            };
            let result = pg.grant(&client_info, &opts).await;
            crate::services::audit::record(
                &app,
                "authn",
                "password.grant",
                &opts.username,
                None,
                None,
                Some(serde_json::json!({ "ok": result.is_ok() })),
            )
            .await;
            result?
        }
        token::GRANT_TYPE_CLIENT_CREDENTIALS => {
            let opts: token::client_credentials::ClientCredentialsGrantOpts =
                serde_urlencoded::from_bytes(&bytes).map_err(errors::any)?;
            let (id, secret) = resolve_client(
                (opts.client_id.clone(), opts.client_secret.clone()),
                &basic,
            )?;
            let client_info =
                token::get_client_and_valid(&app.store.client, &id, &secret)
                    .await?;
            let cg = token::client_credentials::ClientCredentialsGrant {
                token_creator: &app.access_token,
            };
            cg.grant(&client_info, &opts).await?
        }
        token::GRANT_TYPE_TOKEN_EXCHANGE => {
            let opts: token::exchange::ExchangeGrantOpts =
                serde_urlencoded::from_bytes(&bytes).map_err(errors::any)?;
            let eg = token::exchange::ExchangeGrant {
                token_creator: &app.access_token,
                revocation_store: &app.store.revocation,
                account_store: &app.store.account_impl,
                default_ttl: app.config.expiration,
            };
            eg.grant(&opts).await?
        }
        token::GRANT_TYPE_JWT_BEARER => {
            // RFC 7523 federation (AssumeRoleWithOIDC): returns the
            // session token plus a temporary AK/SK triple.
            let opts: crate::services::federation::AssertionOpts =
                serde_urlencoded::from_bytes(&bytes).map_err(errors::any)?;
            let creds =
                crate::services::federation::assume_role_with_oidc(&app, &opts)
                    .await?;
            crate::services::audit::record(
                &app,
                "token",
                "federation.jwt_bearer",
                "external",
                None,
                None,
                Some(serde_json::json!({
                    "access_key_id": creds.access_key_id,
                })),
            )
            .await;
            let mut headers = HeaderMap::new();
            headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
            headers.insert(header::PRAGMA, "no-cache".parse().unwrap());
            return Ok((
                headers,
                Json(serde_json::to_value(creds).map_err(errors::any)?),
            ));
        }
        _ => {
            return Err(errors::bad_request(
                format!("unknown grant type: {}", grant_opts.grant_type)
                    .as_str(),
            ))
        }
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    headers.insert(header::PRAGMA, "no-cache".parse().unwrap());
    let body = serde_json::to_value(toekn_result).map_err(errors::any)?;
    Ok((headers, Json(body)))
}

async fn userinfo(
    app: AppState,
    TypedHeader(info): TypedHeader<Authorization<Bearer>>,
) -> Result<Json<Claims>> {
    let claims = app.access_token.verify(info.token()).await?;
    if app
        .store
        .revocation
        .is_revoked(&claims.jti, Utc::now().timestamp())
        .await?
    {
        return Err(errors::forbidden("token has been revoked"));
    }
    Ok(Json(claims))
}
