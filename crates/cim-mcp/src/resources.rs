//! MCP resources — read-only named data the MCP client can pull
//! at any time. Two are exposed:
//!
//! - [`RESOURCE_SERVER_URL`] (`cim://server`) — the upstream cim
//!   server URL this MCP instance is bound to. Useful for the
//!   host MCP client to confirm the routing before invoking any
//!   tool.
//! - [`RESOURCE_WHOAMI`] (`cim://whoami`) — the subject of the
//!   currently adopted session, or `null` when no session has
//!   been adopted.

use rmcp::model::{ReadResourceResult, Resource, ResourceContents};
use serde::Serialize;

use crate::auth::Session;
use crate::server::CimMcpServer;

/// JSON payload returned by `cim://server`.
#[derive(Debug, Serialize)]
pub struct ServerInfoPayload {
    /// Upstream cim server base URL.
    pub server_url: String,
    /// The cim-mcp version (matches the workspace version).
    pub version: &'static str,
}

/// JSON payload returned by `cim://whoami`. Deliberately carries
/// no token material — resources may be logged by MCP clients.
#[derive(Debug, Serialize)]
pub struct WhoAmIPayload {
    /// `true` when a session has been adopted.
    pub authenticated: bool,
    /// Access-token expiry (RFC 3339), if a session is adopted.
    pub expires_at: Option<String>,
}

impl ServerInfoPayload {
    /// Build the resource body for `cim://server`.
    pub fn body(server_url: &str) -> Self {
        Self {
            server_url: server_url.to_string(),
            version: env!("CARGO_PKG_VERSION"),
        }
    }
}

impl WhoAmIPayload {
    /// Build the resource body for `cim://whoami`.
    pub async fn body(session: &Session) -> Self {
        let snapshot = session.snapshot().await;
        let expires_at = snapshot.as_ref().map(|token| {
            let expires_in = token.expires_in.max(0);
            let now = chrono::Utc::now().timestamp();
            chrono::DateTime::<chrono::Utc>::from_timestamp(now + expires_in, 0)
                .map(|dt| dt.to_rfc3339())
                .unwrap_or_else(|| "unknown".to_string())
        });
        Self {
            authenticated: snapshot.is_some(),
            expires_at,
        }
    }
}
pub fn list() -> Vec<Resource> {
    vec![
        Resource::new(crate::RESOURCE_SERVER_URL, "cim-server")
            .with_description(
                "Upstream cim server this MCP instance is bound to",
            )
            .with_mime_type("application/json"),
        Resource::new(crate::RESOURCE_WHOAMI, "cim-whoami")
            .with_description(
                "Subject of the currently adopted session (null when anonymous)",
            )
            .with_mime_type("application/json"),
    ]
}

/// Read the contents of a resource by URI. Returns the raw
/// [`ReadResourceResult`] rmcp wants to ship to the client.
pub async fn read(
    server: &CimMcpServer,
    uri: &str,
) -> Option<ReadResourceResult> {
    match uri {
        crate::RESOURCE_SERVER_URL => {
            let payload = ServerInfoPayload::body(server.config().server_url());
            let body = serde_json::to_string(&payload).ok()?;
            Some(ReadResourceResult::new(vec![ResourceContents::text(
                body,
                uri.to_string(),
            )]))
        }
        crate::RESOURCE_WHOAMI => {
            let payload = WhoAmIPayload::body(server.session()).await;
            let body = serde_json::to_string(&payload).ok()?;
            Some(ReadResourceResult::new(vec![ResourceContents::text(
                body,
                uri.to_string(),
            )]))
        }
        _ => None,
    }
}
