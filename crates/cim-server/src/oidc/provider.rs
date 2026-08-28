use axum::{
    extract::RawForm,
    routing::{get, post},
    Json, Router,
};
use axum_extra::{
    headers::{
        authorization::{Basic, Bearer},
        Authorization, HeaderMapExt,
    },
    TypedHeader,
};
use chrono::Utc;
use http::{header, HeaderMap, StatusCode};
use serde::Serialize;

use crate::error::Result;
use cim_slo::errors;
use cim_storage::{service_account::ServiceAccount, Interface, List};

use crate::{
    oidc::{
        auth::{auth, AuthRequest},
        key, parse_auth_request,
        token::{self, Claims, Token},
    },
    valid::Valid,
    AppConfig, AppState,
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

    let login_uri = auth(&mut auth_request)?;
    // redirect to EU login uri
    let mut headers = HeaderMap::new();
    headers.insert(header::LOCATION, login_uri.parse().map_err(errors::any)?);
    Ok((StatusCode::FOUND, headers))
}

#[derive(serde::Deserialize)]
struct GrantOpts {
    grant_type: String,
}

async fn token_handler(
    app: AppState,
    headers: HeaderMap,
    RawForm(bytes): RawForm,
) -> Result<(HeaderMap, Json<serde_json::Value>)> {
    let grant_opts: GrantOpts =
        serde_urlencoded::from_bytes(&bytes).map_err(errors::any)?;
    let toekn_result = match grant_opts.grant_type.as_str() {
        token::GRANT_TYPE_AUTHORIZATION_CODE => {
            let opts: token::code::CodeGrantOptions =
                serde_urlencoded::from_bytes(&bytes).map_err(errors::any)?;
            // The authorization code is the bearer credential; PKCE and
            // redirect_uri binding protect the exchange. The client
            // registry is gone — the code itself names its issuer.
            let cg = token::code::CodeGrant {
                auth_store: &app.store.auth_code,
                token_creator: &app.access_token,
                refresh_token_store: &app.store.refresh,
                offline_session_store: &app.store.offline_session,
                user_store: &app.store.user,
            };
            let client_id =
                token::self_provider_id(&app.store.oidc_provider).await?;
            cg.grant(&client_id, &opts).await?
        }
        token::GRANT_TYPE_REFRESH_TOKEN => {
            let opts: token::refresh::RefreshGrantOptions =
                serde_urlencoded::from_bytes(&bytes).map_err(errors::any)?;
            // Possession of the rotating refresh token is the
            // credential; the row carries its own relying-party label,
            // so no client lookup happens on this path.
            let rg = token::refresh::RefreshGrant {
                refresh_store: &app.store.refresh,
                token_creator: &app.access_token,
                offline_session_store: &app.store.offline_session,
                user_store: &app.store.user,
                absolute_lifetime: chrono::Duration::seconds(
                    app.config.absolute_lifetime,
                ),
                valid_if_not_used_for: chrono::Duration::seconds(
                    app.config.valid_if_not_used_for,
                ),
                reuse_interval: chrono::Duration::seconds(
                    app.config.reuse_interval,
                ),
                rotate_refresh_tokens: app.config.rotate_refresh_tokens,
            };
            rg.grant(&opts).await?
        }

        token::GRANT_TYPE_PASSWORD => {
            let opts: token::password::PasswordGrantOptions =
                serde_urlencoded::from_bytes(&bytes).map_err(errors::any)?;
            // The resource owner's username/password authenticate the
            // call; the relying-party label defaults to the self
            // provider (the console/CLI are cim's own first-party
            // clients).
            let pg = token::password::PasswordGrant {
                token_creator: &app.access_token,
                refresh_token_store: &app.store.refresh,
                offline_session_store: &app.store.offline_session,
                user_store: &app.store.user,
            };
            let client_id =
                token::self_provider_id(&app.store.oidc_provider).await?;
            let result = pg.grant(&client_id, &opts).await;
            crate::services::audit::record(
                &app,
                "authn",
                "password.grant",
                &opts.username,
                None,
                None,
                Some(serde_json::json!({
                    "ok": result.is_ok(),
                    "client_id": client_id,
                })),
            )
            .await;
            result?
        }
        token::GRANT_TYPE_CLIENT_CREDENTIALS => {
            let opts: token::client_credentials::ClientCredentialsGrantOpts =
                serde_urlencoded::from_bytes(&bytes).map_err(errors::any)?;
            // Machine credentials: the `client_id`/`client_secret`
            // pair authenticates a service account (the client
            // registry was retired; service_account is the machine
            // principal store).
            let cg = token::client_credentials::ClientCredentialsGrant {
                token_creator: &app.access_token,
                service_account_store: &app.store.service_account,
            };
            let result = cg.grant(&headers, &opts).await;
            // Audit subject: the presented client id (form field, or
            // the Basic header). The service-account row is re-read
            // for account correlation when the id resolves.
            let client_id = opts.client_id.clone().or_else(|| {
                headers
                    .typed_get::<Authorization<Basic>>()
                    .map(|ab| ab.username().to_string())
            });
            let account_id = if let Some(id) = client_id.as_ref() {
                let mut account = ServiceAccount {
                    id: id.clone(),
                    ..Default::default()
                };
                app.store
                    .service_account
                    .get(&mut account)
                    .await
                    .ok()
                    .map(|_| account.account_id)
                    .filter(|v| !v.is_empty())
            } else {
                None
            };
            // Best-effort: audit::record never fails the caller.
            crate::services::audit::record(
                &app,
                "token",
                "client_credentials",
                client_id.as_deref().unwrap_or("unknown"),
                None,
                account_id.as_deref(),
                Some(serde_json::json!({ "ok": result.is_ok() })),
            )
            .await;
            result?
        }
        token::GRANT_TYPE_TOKEN_EXCHANGE => {
            let opts: token::exchange::ExchangeGrantOpts =
                serde_urlencoded::from_bytes(&bytes).map_err(errors::any)?;
            let eg = token::exchange::ExchangeGrant {
                token_creator: &app.access_token,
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
            )
            .into())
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
    // No jti deny list: access tokens are short-lived and die at their
    // own expiry; session revocation is a refresh-token property.
    Ok(Json(claims))
}
