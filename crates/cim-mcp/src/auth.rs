//! Per-process adopted session — a thin holder for the latest
//! `TokenResponse` so the MCP server can serve tools that need an
//! authenticated `cim-client`.
//!
//! The MCP server is **stateless from cim's perspective** — every
//! tool call drives `cim-client` which performs transparent
//! refresh via the embedded [`SessionManager`]. A session is
//! "adopted" by mutating this slot; subsequent tool calls see the
//! new credentials through the same client.

use std::sync::Arc;

use cim_client::{SessionManager, TokenResponse};
use tokio::sync::Mutex;

use crate::error::McpError;

type Slot = Option<TokenResponse>;

/// A `Clone`-able session slot — internally an `Arc<Mutex<…>>` so
/// the [`crate::CimMcpServer`] and every spawned task share the
/// same adopted credentials.
#[derive(Clone)]
pub struct Session {
    server_url: String,
    inner: Arc<Mutex<Slot>>,
}

impl Session {
    /// Create an empty session slot pointing at the upstream
    /// server. Tools that need to mint a session (e.g. via
    /// `client_credentials`) populate it through [`Session::set`].
    #[must_use]
    pub fn new(server_url: String) -> Self {
        Self {
            server_url,
            inner: Arc::new(Mutex::new(None)),
        }
    }

    /// Adopt a freshly-acquired [`TokenResponse`]. The next
    /// authenticated tool call will use the new access token.
    pub async fn set(&self, token: TokenResponse) {
        *self.inner.lock().await = Some(token);
    }

    /// Clear the adopted session.
    pub async fn clear(&self) {
        *self.inner.lock().await = None;
    }

    /// `true` when a session is currently adopted.
    pub async fn is_authenticated(&self) -> bool {
        self.inner.lock().await.is_some()
    }

    /// Snapshot of the current [`TokenResponse`] (cloned) — used
    /// by tools that need to surface the access/refresh tokens
    /// directly (e.g. so the host MCP client can hand them to a
    /// non-MCP consumer).
    pub async fn snapshot(&self) -> Option<TokenResponse> {
        self.inner.lock().await.clone()
    }

    /// Borrow the upstream server URL.
    #[must_use]
    pub fn server_url(&self) -> &str {
        &self.server_url
    }

    /// Build a [`SessionManager`] pre-populated with the adopted
    /// token (if any). Async because [`SessionManager::adopt`]
    /// holds the lock asynchronously.
    pub async fn manager(&self) -> Result<SessionManager, McpError> {
        let manager = SessionManager::new(&self.server_url)
            .map_err(|err| McpError::Config(err.to_string()))?;
        if let Some(token) = self.inner.lock().await.clone() {
            manager
                .adopt(token, None)
                .await
                .map_err(|err| McpError::Adopt(err.to_string()))?;
        }
        Ok(manager)
    }
}
