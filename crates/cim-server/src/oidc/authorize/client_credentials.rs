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
use crate::oidc::store::OIDCStore;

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
/// exactly like users via direct policy bindings. The audience is the
/// resource server — the self provider id (RFC 9068 §2), the same
/// value every other mint path stamps, so the API gate binds it.
/// TTL comes from [`crate::AppConfig::machine_token_ttl`] (15-30min
/// per the IAM baseline).
///
/// The caller resolves the service-account row ONCE and hands it in:
/// the handler needs the same row for the audit record, so a second
/// SELECT (the previous design fetched inside `grant` and again in
/// the audit block) is a redundant round-trip on the hot path.
pub struct ClientCredentialsGrant<'a, T> {
    pub token_creator: &'a T,
    /// Audience stamped on the minted token — the self provider id
    /// (the RS identifier), resolved by the handler.
    pub aud: String,
}

impl<T> ClientCredentialsGrant<'_, T>
where
    T: Token,
{
    pub async fn grant(
        &self,
        account: &ServiceAccount,
        secret: &str,
        ttl_sec: i64,
    ) -> Result<authorize::TokenResponse> {
        if account.status == 0 {
            return Err(errors::forbidden("service account is disabled"));
        }
        if !password::verify(&account.credential, secret, "")? {
            return Err(errors::forbidden("invalid service credentials"));
        }
        let claims = authorize::Claims {
            claim: cim_storage::Claim {
                sub: account.id.clone(),
                ..Default::default()
            },
            client_id: Some(account.id.clone()),
            aud: self.aud.clone(),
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
        _client_ip: std::net::IpAddr,
    ) -> Result<crate::oidc::authorize::TokenResponse> {
        use crate::oidc::authorize::decode;
        let opts: ClientCredentialsGrantOpts = decode(form)?;
        // The audience is the resource server — the self provider id,
        // resolved through the same TTL cache the other grants and
        // the API gate use.
        let store = crate::oidc::store::OIDCStoreImpl::new(app.clone());
        let aud = crate::oidc::authorize::audience_for(
            &store.self_provider_id().await?,
        );
        // Resolve the caller pair first: a malformed request must not
        // trigger a store lookup. Both halves must come from one
        // method (RFC 6749 §2.3.1).
        let (id, secret) = match resolve_credentials(
            headers,
            &opts.client_id,
            &opts.client_secret,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                let client_id = presented_client_id(headers, &opts);
                crate::services::audit::record_token_grant(
                    app,
                    "client_credentials",
                    client_id.as_deref().unwrap_or("unknown"),
                    None,
                    false,
                )
                .await;
                return Err(err);
            }
        };
        // Single service-account load: the grant authenticates against
        // this row and the audit record below reuses its account_id —
        // no second SELECT on the hot path.
        let mut account = ServiceAccount {
            id: id.clone(),
            ..Default::default()
        };
        let loaded = match app.store.service_account.get(&mut account).await {
            Ok(()) => true,
            Err(err) => {
                crate::services::audit::record_token_grant(
                    app,
                    "client_credentials",
                    &id,
                    None,
                    false,
                )
                .await;
                return Err(err);
            }
        };
        let grant = ClientCredentialsGrant {
            token_creator: &app.access_token,
            aud,
        };
        let result = grant
            .grant(&account, &secret, app.config.machine_token_ttl)
            .await;

        // Audit: capture the presented client id (form field, or
        // the Basic header) and the resolved service-account account
        // id from the row already loaded above. Best-effort; never
        // fails the caller.
        let account_id = if loaded && !account.account_id.is_empty() {
            Some(account.account_id.clone())
        } else {
            None
        };
        crate::services::audit::record_token_grant(
            app,
            "client_credentials",
            &id,
            account_id.as_deref(),
            result.is_ok(),
        )
        .await;
        result
    }
}

/// Resolve the caller pair from the form (`client_secret_post`) or the
/// Basic header (`client_secret_basic`) — one method, never a mix of
/// halves (RFC 6749 §2.3.1). Both halves must come from somewhere:
/// the grant is confidential-only.
fn resolve_credentials(
    headers: &HeaderMap,
    form_id: &Option<String>,
    form_secret: &Option<String>,
) -> Result<(String, String)> {
    let basic: Option<(String, String)> = headers
        .typed_get::<Authorization<Basic>>()
        .map(|ab| (ab.username().to_owned(), ab.password().to_owned()));
    match (form_id, form_secret, basic) {
        (Some(id), Some(secret), _) => Ok((id.clone(), secret.clone())),
        (None, None, Some((id, secret))) => Ok((id, secret)),
        _ => Err(errors::bad_request(
            "missing client credentials: use client_secret_post or client_secret_basic",
        )),
    }
}

/// Presented client id for the audit record: the form field
/// (`client_secret_post`) or the Basic header username
/// (`client_secret_basic`). Only used on the malformed-request path
/// where the pair did not resolve.
fn presented_client_id(
    headers: &HeaderMap,
    opts: &ClientCredentialsGrantOpts,
) -> Option<String> {
    opts.client_id.clone().or_else(|| {
        headers
            .typed_get::<Authorization<Basic>>()
            .map(|ab| ab.username().to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::resolve_credentials;

    #[test]
    fn resolve_credentials_uses_one_method() {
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
        // Form pair (client_secret_post) wins over a Basic header.
        let got = resolve_credentials(
            &headers,
            &Some("form".into()),
            &Some("formsec".into()),
        )
        .unwrap();
        assert_eq!(got, ("form".into(), "formsec".into()));

        // No form pair — the Basic header (client_secret_basic) is used.
        let got = resolve_credentials(&headers, &None, &None).unwrap();
        assert_eq!(got, ("basic".into(), "basicsec".into()));
    }

    #[test]
    fn resolve_credentials_rejects_mixed_halves() {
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
        // One half in the form, the other in the header: a method mix
        // RFC 6749 §2.3.1 does not define — reject it.
        assert!(
            resolve_credentials(&headers, &Some("id".into()), &None).is_err()
        );
        assert!(
            resolve_credentials(&headers, &None, &Some("sec".into())).is_err()
        );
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
