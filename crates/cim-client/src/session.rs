//! Session management: login, transparent refresh, single-flight.

use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::sync::{Mutex, RwLock};

use crate::client::lift_error_response;
use crate::types::TokenResponse;
use crate::{Error, Result};

/// Refresh this long before actual expiry so an in-flight request never
/// races the clock.
const REFRESH_MARGIN: Duration = Duration::from_secs(30);

/// Serialized session state — persist wherever the host app keeps state
/// (the CLI stores it in `~/.cim/config.toml`).
#[derive(Clone, Debug)]
pub struct SessionState {
    /// Bearer token for the management API.
    pub access_token: String,
    /// Opaque refresh token (server-managed JSON string).
    pub refresh_token: Option<String>,
    /// Access-token expiry.
    pub expires_at: DateTime<Utc>,
    /// Login identity for display.
    pub subject: Option<String>,
}

/// Client credentials for the token endpoint (`client_secret_post`).
#[derive(Clone, Debug)]
pub struct ClientCredentials {
    pub client_id: String,
    pub client_secret: String,
}

/// Owns the access/refresh token pair for one principal.
///
/// - [`SessionManager::access_token`] returns a non-expired token,
///   transparently refreshing when inside the skew margin.
/// - [`SessionManager::force_refresh`] always mints a new pair and backs
///   the client's 401 retry (server-side revocation of a still-valid
///   token must be recoverable).
/// - Concurrent refreshes share one in-flight guard.
#[derive(Debug)]
pub struct SessionManager {
    http: reqwest::Client,
    base: reqwest::Url,
    credentials: ClientCredentials,
    state: RwLock<Option<SessionState>>,
    refresh_gate: Mutex<()>,
}

impl SessionManager {
    /// Build a session manager for the server at `base_url`. Client
    /// credentials are mandatory: every token-endpoint grant in cim is
    /// confidential-client-only (RFC 6749 §4.3, OAuth 2.1 §4.3), and
    /// refresh tokens are bound to the issuing client — without the
    /// pair neither login nor refresh can succeed.
    pub fn new(
        base_url: &str,
        client_id: &str,
        client_secret: &str,
    ) -> Result<Self> {
        let base = reqwest::Url::parse(base_url.trim_end_matches('/'))
            .map_err(|_| Error::invalid_base(base_url.to_string()))?;
        let credentials = ClientCredentials {
            client_id: client_id.to_string(),
            client_secret: client_secret.to_string(),
        };
        Ok(Self {
            http: reqwest::Client::new(),
            base,
            credentials,
            state: RwLock::new(None),
            refresh_gate: Mutex::new(()),
        })
    }

    /// Restore a persisted session (e.g. a CLI config file).
    pub async fn restore(&self, state: SessionState) {
        {
            let mut current = self.state.write().await;
            *current = Some(state);
        }
    }

    /// A clone of the current state, if a session is active.
    pub async fn state_snapshot(&self) -> Option<SessionState> {
        self.state.read().await.clone()
    }

    /// End the session locally (the refresh token is not revoked
    /// server-side; use `POST /apis/v1/revocations` to kill tokens).
    pub async fn logout(&self) {
        {
            let mut current = self.state.write().await;
            *current = None;
        }
    }

    /// Password-grant login (the console/CLI flow). Stores the session.
    pub async fn login_password(
        &self,
        username: &str,
        password: &str,
    ) -> Result<SessionState> {
        let nonce = uuid::Uuid::new_v4().to_string();
        let mut form = vec![
            ("grant_type", "password"),
            ("username", username),
            ("password", password),
            ("scope", "openid profile email offline_access"),
            ("nonce", nonce.as_str()),
        ];
        form.push(("client_id", self.credentials.client_id.as_str()));
        form.push(("client_secret", self.credentials.client_secret.as_str()));
        let response = self.token_request(&form).await?;
        self.adopt(response, Some(username)).await
    }

    /// Adopt any externally obtained [`TokenResponse`].
    pub async fn adopt(
        &self,
        response: TokenResponse,
        subject: Option<&str>,
    ) -> Result<SessionState> {
        let state = SessionState {
            access_token: response.access_token,
            refresh_token: response.refresh_token,
            expires_at: Utc::now()
                + Duration::from_secs(response.expires_in.max(0) as u64),
            subject: subject.map(str::to_string),
        };
        {
            let mut current = self.state.write().await;
            *current = Some(state.clone());
        }
        Ok(state)
    }

    /// A non-expired access token, refreshing transparently when inside
    /// the skew margin. Falls back to the stale token when refresh is
    /// impossible so the transport's 401 path can drive logout.
    pub async fn access_token(&self) -> Result<String> {
        let snapshot = self
            .state
            .read()
            .await
            .clone()
            .ok_or_else(Error::no_session)?;
        if expiry_skew(&snapshot) <= REFRESH_MARGIN {
            if let Ok(refreshed) = self.force_refresh().await {
                return Ok(refreshed.access_token);
            }
        }
        Ok(snapshot.access_token)
    }

    /// Always mint a fresh pair; errors when the refresh token is dead.
    /// Concurrent callers coalesce: whoever holds the gate refreshes, the
    /// others reuse its result instead of replaying a rotated token.
    pub async fn force_refresh(&self) -> Result<SessionState> {
        let before = self
            .state
            .read()
            .await
            .clone()
            .ok_or_else(Error::no_session)?;
        let _gate = self.refresh_gate.lock().await;
        let current = self
            .state
            .read()
            .await
            .clone()
            .ok_or_else(Error::no_session)?;
        // Another task refreshed while this one waited on the gate —
        // its pair is newer, reuse it instead of rotating again.
        if current.access_token != before.access_token {
            return Ok(current);
        }
        let refresh_token = current
            .refresh_token
            .clone()
            .ok_or_else(Error::no_refresh_token)?;
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
        ];
        form.push(("client_id", self.credentials.client_id.as_str()));
        form.push(("client_secret", self.credentials.client_secret.as_str()));
        let response = self.token_request(&form).await?;
        let subject = current.subject.clone();
        self.adopt(response, subject.as_deref()).await
    }

    async fn token_request(
        &self,
        form: &[(&str, &str)],
    ) -> Result<TokenResponse> {
        let url = self
            .base
            .join("token")
            .map_err(|_| Error::invalid_base(self.base.to_string()))?;
        let response = self.http.post(url).form(form).send().await?;
        if !response.status().is_success() {
            return Err(lift_error_response(response).await);
        }
        let text = response.text().await?;
        serde_json::from_str(&text).map_err(Error::from)
    }
}

fn expiry_skew(state: &SessionState) -> Duration {
    (state.expires_at - Utc::now())
        .to_std()
        .unwrap_or(Duration::ZERO)
}
