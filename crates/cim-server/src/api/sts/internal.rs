//! Internal STS: `POST /v1/internal/token` — service accounts exchange
//! their client credentials for a short-lived service JWT (15-30min
//! per the IAM baseline). This is the credential path for internal
//! microservices; the token subject is the service account id and its
//! roles resolve through role assignments like any principal.

use axum::{extract::RawForm, routing::post, Json, Router};
use http::HeaderMap;
use serde::Deserialize;

use cim_slo::{crypto::password, errors, Result};
use cim_storage::service_account::ServiceAccount;
use cim_storage::Interface;

use crate::{
    oidc::token::{Claims, Token},
    AppState,
};

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route("/v1/internal/token", post(token))
        .with_state(state)
}

#[derive(Debug, Deserialize)]
struct InternalTokenOpts {
    #[serde(default)]
    grant_type: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
}

/// `Authorization: Basic <id:secret>` for service credentials.
fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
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

async fn token(
    app: AppState,
    headers: HeaderMap,
    RawForm(bytes): RawForm,
) -> Result<Json<InternalTokenResponse>> {
    let opts: InternalTokenOpts = serde_urlencoded::from_bytes(&bytes)
        .map_err(|err| errors::bad_request(&err))?;
    if let Some(grant) = &opts.grant_type {
        if grant != "client_credentials" {
            return Err(errors::bad_request(
                "only client_credentials is supported here",
            ));
        }
    }
    let (client_id, client_secret) = match (opts.client_id, opts.client_secret)
    {
        (Some(id), Some(secret)) => (id, secret),
        _ => basic_credentials(&headers).ok_or_else(|| {
            errors::bad_request(
                "missing service credentials: use the form or Basic auth",
            )
        })?,
    };

    let mut account = ServiceAccount {
        id: client_id,
        ..Default::default()
    };
    app.store.service_account.get(&mut account).await?;
    if account.status == 0 {
        return Err(errors::forbidden("service account is disabled"));
    }
    // argon2 verify against the stored credential hash.
    if !password::verify(&account.credential, &client_secret, "")? {
        return Err(errors::forbidden("invalid service credentials"));
    }

    // No client_id claim: that maps to OAuth clients. The subject alone
    // resolves to the service account principal.
    let claims = Claims {
        claim: cim_storage::Claim {
            sub: account.id.clone(),
            ..Default::default()
        },
        ..Default::default()
    };
    let (access_token, expires_in) = app
        .access_token
        .token_with_ttl(&claims, app.config.internal_token_ttl)
        .await?;

    crate::services::audit::record(
        &app,
        "token",
        "internal.client_credentials",
        &account.id,
        None,
        Some(&account.account_id),
        None,
    )
    .await;

    Ok(Json(InternalTokenResponse {
        access_token,
        token_type: "bearer".to_owned(),
        expires_in,
    }))
}

#[derive(Debug, serde::Serialize)]
pub struct InternalTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: i64,
}
