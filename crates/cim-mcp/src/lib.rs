//! # cim-mcp
//!
//! Model Context Protocol (MCP) server for the cim identity & access
//! management platform. Built on the official Rust MCP SDK
//! ([`rmcp`](https://crates.io/crates/rmcp)) at the `2026-07-28` spec
//! revision.
//!
//! ## What it exposes
//!
//! One tool per cim management resource, plus the auth/PDP surfaces:
//!
//! - Identity: `accounts_*`, `users_*`, `groups_*`,
//!   `group_users_*`, `service_accounts_*` (with `rotate`).
//! - Authorization: `roles_*`, `policies_*`, `role_policy_bindings_*`
//!   (with `bind`), `role_assignments_*`, `authz_check`,
//!   `audit_events_list`.
//! - Federation: `oidc_providers_*`.
//! - Token grants: `client_credentials`, `jwt_bearer`,
//!   `token_exchange`, `authorization_code`, `revoke`, `refresh`,
//!   `discovery`.
//!
//! Plus two MCP resources ([`cim://server`](RESOURCE_SERVER_URL),
//! [`cim://whoami`](RESOURCE_WHOAMI)), an `iam-bootstrap` prompt, and
//! two transports:
//!
//! - **stdio** — the standard way MCP clients (Claude Code, Cursor,
//!   Zed …) launch a local MCP server as a child process. The
//!   default subcommand.
//! - **Streamable HTTP** (`streamable-http` subcommand) — `2026-07-28`
//!   stateless transport so an MCP client can talk to a remote
//!   `cim-mcp` over the network.
//!
//! All tools and resources are implemented as methods on
//! [`CimMcpServer`]; the transport is selected at startup.
//!
//! ```no_run
//! use std::sync::Arc;
//! use cim_mcp::{CimMcpServer, McpConfig, serve_stdio};
//!
//! # async fn demo() -> anyhow::Result<()> {
//! let server = Arc::new(CimMcpServer::new(McpConfig::new(
//!     "http://localhost:30050".into(),
//! )));
//! serve_stdio(server).await?;
//! # Ok(()) }
//! ```

mod auth;
mod config;
mod error;
mod resources;
mod server;
mod tokens;
mod tools;

pub use config::McpConfig;
pub use error::McpError;
pub use server::{serve_stdio, serve_streamable_http, CimMcpServer};

/// MCP resource URI advertising the upstream cim server base URL.
pub const RESOURCE_SERVER_URL: &str = "cim://server";
/// MCP resource URI for the currently adopted session subject
/// (`None` when no session has been adopted).
pub const RESOURCE_WHOAMI: &str = "cim://whoami";
/// MCP prompt that bootstraps an IAM workflow.
pub const PROMPT_IAM_BOOTSTRAP: &str = "iam-bootstrap";

/// Read a single env var (`$KEY` or `${KEY}` fallback) — used by
/// [`crate::config::McpConfig::from_env`] to bridge env to typed config.
pub(crate) fn env_var(key: &str) -> Option<String> {
    std::env::var(key).ok()
}
