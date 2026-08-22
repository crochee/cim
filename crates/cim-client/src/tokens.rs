//! OAuth 2.0 / OIDC token endpoint grants (RFC 6749 §3.2) + discovery.

use crate::client::CimClient;
use crate::error::SdkResult;
use crate::types::{
    DiscoveryDocument, ExchangeNarrowing, FederationCredentials, TokenResponse,
};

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

    pub async fn discovery(&self) -> SdkResult<DiscoveryDocument> {
        self.client
            .get_json::<_, ()>("/.well-known/openid-configuration", None)
            .await
    }

    /// Resource-owner password grant — the console/CLI login path.
    /// Pass credentials when the deployment requires them.
    pub async fn password(
        &self,
        username: &str,
        password: &str,
        client_id: Option<&str>,
        client_secret: Option<&str>,
    ) -> SdkResult<TokenResponse> {
        let nonce = uuid::Uuid::new_v4().to_string();
        let mut form = vec![
            ("grant_type", "password"),
            ("username", username),
            ("password", password),
            ("scope", "openid profile email offline_access"),
            ("nonce", nonce.as_str()),
        ];
        if let (Some(id), secret) = (client_id, client_secret) {
            form.push(("client_id", id));
            if let Some(secret) = secret {
                form.push(("client_secret", secret));
            }
        }
        self.post(form).await
    }

    /// Refresh grant with rotation.
    pub async fn refresh(
        &self,
        refresh_token: &str,
    ) -> SdkResult<TokenResponse> {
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
    ) -> SdkResult<TokenResponse> {
        self.post(vec![
            ("grant_type", "client_credentials"),
            ("client_id", client_id),
            ("client_secret", client_secret),
        ])
        .await
    }

    /// RFC 8693 token exchange: narrow an existing JWT's
    /// accounts/permissions and mint a fresh one.
    pub async fn exchange(
        &self,
        subject_token: &str,
        narrowing: ExchangeNarrowing,
    ) -> SdkResult<TokenResponse> {
        let accounts = narrowing.account.as_ref().map(|list| list.join(" "));
        let permissions =
            narrowing.permission.as_ref().map(|list| list.join(" "));
        let duration =
            narrowing.duration_seconds.map(|value| value.to_string());
        let mut form = vec![
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", subject_token),
            ("subject_token_type", "urn:ietf:params:oauth:token-type:jwt"),
        ];
        if let Some(audience) = narrowing.audience.as_deref() {
            form.push(("audience", audience));
        }
        if let Some(joined) = accounts.as_deref() {
            form.push(("account", joined));
        }
        if let Some(joined) = permissions.as_deref() {
            form.push(("permission", joined));
        }
        if let Some(value) = duration.as_deref() {
            form.push(("duration_seconds", value));
        }
        self.post(form).await
    }

    /// RFC 7523 jwt-bearer federation (AssumeRoleWithOIDC): exchange an
    /// external IdP assertion for a session token + temporary AK/SK.
    pub async fn jwt_bearer(
        &self,
        assertion: &str,
    ) -> SdkResult<FederationCredentials> {
        let response = self
            .client
            .post_form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion),
            ])
            .await?;
        let text = response.text().await?;
        serde_json::from_str(&text).map_err(crate::error::CimError::Parse)
    }

    /// Service-account machine token: `POST /v1/internal/token`.
    pub async fn internal(
        &self,
        client_id: &str,
        client_secret: &str,
    ) -> SdkResult<TokenResponse> {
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
        serde_json::from_str(&text).map_err(crate::error::CimError::Parse)
    }

    async fn post(&self, form: Vec<(&str, &str)>) -> SdkResult<TokenResponse> {
        let response = self.client.post_form(&form).await?;
        let text = response.text().await?;
        serde_json::from_str(&text).map_err(crate::error::CimError::Parse)
    }
}
