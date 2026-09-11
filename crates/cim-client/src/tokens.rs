//! OAuth 2.0 / OIDC token endpoint grants (RFC 6749 §3.2) + discovery.

use crate::client::CimClient;
use crate::types::{DiscoveryDocument, TokenResponse};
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

    /// Authorization-code grant (RFC 6749 §4.1.3 + PKCE §4.5): the
    /// browser leg (GET `/authorize` → login → redirect back with
    /// `code` + `state`) is driven by the host app; this exchanges
    /// the single-use code for the token set. `client_id` is the
    /// relying party the code was issued to (the self provider id or
    /// name, RFC 6749 §4.1.3); `code_verifier` is the PKCE verifier
    /// the host generated for `/authorize`.
    pub async fn authorization_code(
        &self,
        client_id: &str,
        code: &str,
        redirect_uri: &str,
        code_verifier: &str,
    ) -> Result<TokenResponse> {
        self.post(vec![
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", code_verifier),
        ])
        .await
    }

    /// RFC 7009 revocation. Unknown / already-invalid tokens answer
    /// 200 per §2.2, so `Ok(None)` only means "the OP accepted the
    /// request", not "a live session was revoked". `Ok(Some(id))`
    /// names the refresh family that was actually revoked
    /// (`refresh_token:<id>`).
    pub async fn revoke(&self, token: &str) -> Result<Option<String>> {
        let url = self.client.join("/revoke", None)?;
        let response = self
            .client
            .http()
            .post(url)
            .form(&[("token", token)])
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(crate::client::lift_error_response(response).await);
        }
        #[derive(serde::Deserialize)]
        struct Revocation {
            revoked: Option<String>,
        }
        let body: Revocation = response.json().await?;
        Ok(body.revoked)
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
    /// external IdP assertion for a session token. The grant mints on
    /// the same `/token` envelope as every other grant — the response
    /// is a plain [`TokenResponse`].
    pub async fn jwt_bearer(&self, assertion: &str) -> Result<TokenResponse> {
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

    /// RFC 8693 token exchange (cross-account `AssumeRole`): exchange
    /// a live access token for a new token scoped to the role named by
    /// `audience` (a role id). The issued token carries the assumed
    /// role, is confined to the role's owning account subtree, and
    /// expires no later than the subject token. The target role's
    /// policy set must Allow `sts:AssumeRole` for the subject.
    pub async fn token_exchange(
        &self,
        subject_token: &str,
        audience: &str,
    ) -> Result<TokenResponse> {
        self.post(vec![
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", subject_token),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
            ("audience", audience),
        ])
        .await
    }

    async fn post(&self, form: Vec<(&str, &str)>) -> Result<TokenResponse> {
        let response = self.client.post_form(&form).await?;
        let text = response.text().await?;
        serde_json::from_str(&text).map_err(Error::from)
    }
}
