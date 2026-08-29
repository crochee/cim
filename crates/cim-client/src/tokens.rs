//! OAuth 2.0 / OIDC token endpoint grants (RFC 6749 §3.2) + discovery.

use crate::client::CimClient;
use crate::types::{DiscoveryDocument, FederationCredentials, TokenResponse};
use crate::Error;
use crate::Result;

/// Grants over `POST /token` (plus discovery). All calls are
/// unauthenticated form POSTs per the OAuth spec.
#[derive(Clone, Copy, Debug)]
pub struct Tokens<'a> {
    client: &'a CimClient,
}

impl<'a> Tokens<'a> {
    pub(crate) fn new(client: &'a CimClient) -> Self {
        Self { client }
    }

    pub async fn discovery(&self) -> Result<DiscoveryDocument> {
        self.client
            .get_json::<_, ()>("/.well-known/openid-configuration", None)
            .await
    }

    /// Refresh grant with rotation.
    pub async fn refresh(&self, refresh_token: &str) -> Result<TokenResponse> {
        self.post(vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ])
        .await
    }

    /// Client-credentials grant: the OAuth client itself is the subject.
    pub async fn client_credentials(
        &self,
        client_id: &str,
        client_secret: &str,
    ) -> Result<TokenResponse> {
        self.post(vec![
            ("grant_type", "client_credentials"),
            ("client_id", client_id),
            ("client_secret", client_secret),
        ])
        .await
    }

    /// RFC 7523 jwt-bearer federation (AssumeRoleWithOIDC): exchange an
    /// external IdP assertion for a session token + temporary AK/SK.
    pub async fn jwt_bearer(
        &self,
        assertion: &str,
    ) -> Result<FederationCredentials> {
        let response = self
            .client
            .post_form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion),
            ])
            .await?;
        let text = response.text().await?;
        serde_json::from_str(&text).map_err(Error::from)
    }

    /// Service-account machine token: `POST /v1/internal/token`.
    pub async fn internal(
        &self,
        client_id: &str,
        client_secret: &str,
    ) -> Result<TokenResponse> {
        let url = self.client.join("/v1/internal/token", None)?;
        let response = self
            .client
            .http()
            .post(url)
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", client_id),
                ("client_secret", client_secret),
            ])
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(crate::client::lift_error_response(response).await);
        }
        let text = response.text().await?;
        serde_json::from_str(&text).map_err(Error::from)
    }

    async fn post(&self, form: Vec<(&str, &str)>) -> Result<TokenResponse> {
        let response = self.client.post_form(&form).await?;
        let text = response.text().await?;
        serde_json::from_str(&text).map_err(Error::from)
    }
}
