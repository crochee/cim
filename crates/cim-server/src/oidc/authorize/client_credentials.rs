use axum_extra::headers::{
    authorization::{Authorization, Basic},
    HeaderMapExt,
};
use http::HeaderMap;
use serde::Deserialize;

use cim_slo::{crypto::password, errors, Result};
use cim_storage::service_account::ServiceAccount;
use cim_storage::Interface;

use crate::oidc::authorize::{self, Token};

#[derive(Debug, Deserialize)]
pub struct ClientCredentialsGrantOpts {
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
}

/// OAuth2 client-credentials grant: mints a service-principal JWT for a
/// service account. With the OAuth client registry retired, the
/// `client_id`/`client_secret` pair authenticates a `service_account`
/// — the machine-principal store the retired `/v1/internal/token`
/// endpoint used to resolve. The token subject is the service account
/// id (`client_id` claim set), so ABAC policies can target services
/// exactly like users via direct policy bindings. TTL comes from
/// [`crate::AppConfig::machine_token_ttl`] (15-30min per the IAM
/// baseline).
pub struct ClientCredentialsGrant<'a, T, S> {
    pub token_creator: &'a T,
    pub service_account_store: &'a S,
}

impl<T, S> ClientCredentialsGrant<'_, T, S>
where
    T: Token,
    S: Interface<T = ServiceAccount>,
{
    pub async fn grant(
        &self,
        headers: &HeaderMap,
        opts: &ClientCredentialsGrantOpts,
        ttl_sec: i64,
    ) -> Result<authorize::TokenResponse> {
        let (id, secret) =
            resolve_credentials(headers, &opts.client_id, &opts.client_secret)?;
        let mut account = ServiceAccount {
            id: id.clone(),
            ..Default::default()
        };
        self.service_account_store.get(&mut account).await?;
        if account.status == 0 {
            return Err(errors::forbidden("service account is disabled"));
        }
        if !password::verify(&account.credential, &secret, "")? {
            return Err(errors::forbidden("invalid service credentials"));
        }
        let claims = authorize::Claims {
            claim: cim_storage::Claim {
                sub: account.id.clone(),
                ..Default::default()
            },
            client_id: Some(account.id.clone()),
            aud: account.id.clone(),
            ..Default::default()
        };
        let (access_token, expires_in) =
            self.token_creator.token_with_ttl(&claims, ttl_sec).await?;

        Ok(authorize::TokenResponse {
            access_token,
            token_type: "bearer".to_owned(),
            expires_in,
            refresh_token: None,
            id_token: None,
            scopes: None,
        })
    }
}

/// [`Grant`](crate::oidc::authorize::Grant) adapter for the
/// client-credentials grant. Audit is wired here so the operator
/// log keeps the same shape it had when the dispatch was a `match`
/// arm in the transport layer.
pub struct ClientCredentialsGrantHandler;

#[async_trait::async_trait]
impl crate::oidc::authorize::Grant for ClientCredentialsGrantHandler {
    fn grant_type(&self) -> &'static str {
        crate::oidc::protocol::GRANT_TYPE_CLIENT_CREDENTIALS
    }

    async fn handle(
        &self,
        app: &crate::AppState,
        form: &[u8],
        headers: &http::HeaderMap,
    ) -> Result<crate::oidc::authorize::TokenResponse> {
        use crate::oidc::authorize::decode;
        let opts: ClientCredentialsGrantOpts = decode(form)?;
        let grant = ClientCredentialsGrant {
            token_creator: &app.access_token,
            service_account_store: &app.store.service_account,
        };
        let result = grant
            .grant(headers, &opts, app.config.machine_token_ttl)
            .await;

        // Audit: capture the presented client id (form field, or
        // the Basic header) and the resolved service-account id when
        // the id resolves. Best-effort; never fails the caller.
        let client_id = opts.client_id.clone().or_else(|| {
            headers
                .typed_get::<axum_extra::headers::authorization::Authorization<
                    axum_extra::headers::authorization::Basic,
                >>()
                .map(|ab| ab.username().to_string())
        });
        let account_id = match client_id.as_ref() {
            Some(id) => {
                let mut account = ServiceAccount {
                    id: id.clone(),
                    ..Default::default()
                };
                match app.store.service_account.get(&mut account).await.ok() {
                    Some(_) if !account.account_id.is_empty() => {
                        Some(account.account_id)
                    }
                    _ => None,
                }
            }
            None => None,
        };
        crate::services::audit::record(
            app,
            "token",
            "client_credentials",
            client_id.as_deref().unwrap_or("unknown"),
            None,
            account_id.as_deref(),
            Some(serde_json::json!({ "ok": result.is_ok() })),
        )
        .await;
        let resp = result?;
        Ok(resp)
    }
}

/// Resolve the caller pair from the form (`client_secret_post`) or the
/// Basic header (`client_secret_basic`), form winning per half. Both
/// halves must come from somewhere — the grant is confidential-only.
fn resolve_credentials(
    headers: &HeaderMap,
    form_id: &Option<String>,
    form_secret: &Option<String>,
) -> Result<(String, String)> {
    let basic: Option<(String, String)> = headers
        .typed_get::<Authorization<Basic>>()
        .map(|ab| (ab.username().to_string(), ab.password().to_string()));
    let id = form_id
        .clone()
        .or_else(|| basic.as_ref().map(|(i, _)| i.clone()));
    let secret = form_secret
        .clone()
        .or_else(|| basic.as_ref().map(|(_, s)| s.clone()));
    match (id, secret) {
        (Some(id), Some(secret)) => Ok((id, secret)),
        _ => Err(errors::bad_request(
            "missing client credentials: use client_secret_post or client_secret_basic",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_credentials;

    #[test]
    fn resolve_credentials_form_wins_per_half() {
        use base64::engine::Engine;
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD
                    .encode("basic:basicsec")
            )
            .parse()
            .unwrap(),
        );
        let got = resolve_credentials(
            &headers,
            &Some("form".into()),
            &Some("formsec".into()),
        )
        .unwrap();
        assert_eq!(got, ("form".into(), "formsec".into()));

        let got = resolve_credentials(&headers, &None, &None).unwrap();
        assert_eq!(got, ("basic".into(), "basicsec".into()));
    }

    #[test]
    fn resolve_credentials_rejects_partial() {
        let headers = http::HeaderMap::new();
        assert!(
            resolve_credentials(&headers, &Some("id".into()), &None).is_err()
        );
        assert!(
            resolve_credentials(&headers, &None, &Some("sec".into())).is_err()
        );
        assert!(resolve_credentials(&headers, &None, &None).is_err());
    }
}
