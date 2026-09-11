//! Re-exports the `cim_client` types that the tool layer uses for
//! OAuth/OIDC grants + discovery. Keeping them in one module lets
//! the tool definitions stay flat.
//!
//! All grant methods are async and return `cim_client::Result<...>`,
//! which the tool layer maps to [`crate::error::McpError`] at the
//! `tool_router` boundary.

pub use cim_client::TokenResponse;

use std::sync::Arc;

use cim_client::CimClient;

use crate::auth::Session;
use crate::error::McpError;

/// Build an unauthenticated `CimClient` (suitable for token-grant
/// and discovery calls) from the configured upstream URL.
pub fn unauthenticated_client(server_url: &str) -> Result<CimClient, McpError> {
    Ok(CimClient::new(server_url)?)
}

/// Build an authenticated `CimClient` from a live [`Session`]
/// (refreshes the access token on 401 transparently).
pub async fn authenticated_client(
    session: &Session,
) -> Result<CimClient, McpError> {
    let manager = session.manager().await?;
    let client =
        CimClient::new(session.server_url())?.with_session(Arc::new(manager));
    Ok(client)
}
