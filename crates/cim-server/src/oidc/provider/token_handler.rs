use axum::{extract::RawForm, routing::post, Json, Router};
use axum_extra::headers::{
    authorization::{Authorization, Basic},
    HeaderMapExt,
};
use http::{header, HeaderMap};

use crate::error::Result;
use crate::oidc::token;
use crate::AppState;
use cim_slo::errors;
use cim_storage::{service_account::ServiceAccount, Interface};

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/token", post(token_handler))
        .with_state(state)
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
