//! Server-level configuration for a [`crate::CimMcpServer`].
//!
//! The MCP server is a stateless shell that talks to one upstream
//! cim server. The only config it really needs is the upstream URL
//! — session credentials are adopted on a per-tool-call basis
//! through `service_account_*` / `*_grant` tools so a single
//! process can serve multiple identities.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::auth::Session;

/// What the binary reads from env / CLI to boot the MCP server.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpConfig {
    /// Upstream cim server base URL (e.g. `http://localhost:30050`).
    pub server_url: String,
    /// Optional description surfaced to MCP clients (`instructions`
    /// field in `ServerInfo`); defaults to a short product blurb.
    #[serde(default)]
    pub instructions: Option<String>,
}

impl McpConfig {
    /// Build a config with the minimum required field.
    pub fn new(server_url: String) -> Self {
        Self {
            server_url,
            instructions: None,
        }
    }

    /// Build from environment variables — `CIM_SERVER_URL` for the
    /// upstream URL, optional `CIM_MCP_INSTRUCTIONS` override.
    /// Falls back to `http://localhost:30050` when the upstream URL
    /// is unset, mirroring the cim-server's default issuer.
    pub fn from_env() -> Self {
        let server_url = crate::env_var("CIM_SERVER_URL")
            .unwrap_or_else(|| "http://localhost:30050".to_string());
        let instructions = crate::env_var("CIM_MCP_INSTRUCTIONS");
        Self::new(server_url).with_instructions(instructions)
    }

    /// Replace the human-facing instructions line.
    #[must_use]
    pub fn with_instructions(mut self, instructions: Option<String>) -> Self {
        self.instructions = instructions;
        self
    }

    /// Default instructions line: a single sentence the MCP client
    /// surfaces to the user when this server is connected.
    pub fn default_instructions() -> &'static str {
        "cim MCP server — typed tools for cim identity & access management: \
         accounts, users, groups, service accounts, roles, policies, role \
         bindings, role assignments, audit events, OIDC federation, and the \
         full OAuth/OIDC token grant surface."
    }

    /// Effective instructions (override or default) — owned so the
    /// caller can hand it to rmcp's `with_instructions` without
    /// tripping the `'static` bound.
    pub fn effective_instructions(&self) -> String {
        self.instructions
            .clone()
            .unwrap_or_else(|| Self::default_instructions().to_string())
    }

    /// Borrow the upstream server URL.
    #[must_use]
    pub fn server_url(&self) -> &str {
        &self.server_url
    }

    /// Wrap the config in an `Arc` so it can be cheaply cloned
    /// through the rmcp handler.
    pub fn shared(self) -> Arc<Self> {
        Arc::new(self)
    }

    /// Create a fresh empty [`Session`] handle attached to this
    /// server. Tools call [`Session::set`] / [`Session::take`] to
    /// adopt credentials.
    #[must_use]
    pub fn session_handle(&self) -> Session {
        Session::new(self.server_url.clone())
    }
}
