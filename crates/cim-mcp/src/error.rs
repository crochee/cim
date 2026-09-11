//! Error type for the MCP layer.
//!
//! - Tools return `Result<T, McpError>` from the macro-generated
//!   handlers.
//! - `rmcp::ErrorData` is constructed at the `tool_router`
//!   boundary via `McpError::into_error_data(self)` so the wire
//!   side carries a typed code (`INTERNAL_ERROR` /
//!   `INVALID_PARAMS`) the MCP client can branch on.
//!
//! The taxonomy follows the spirit of cim-slo: one variant per
//! failure mode, foreign errors carried via a manual `From`
//! because cim-slo's `Error` is `#[non_exhaustive]`.

use thiserror::Error;

/// All errors a tool / resource / prompt may surface to the MCP
/// client.
#[derive(Debug, Error)]
pub enum McpError {
    /// Underlying cim-client call failed (HTTP, transport, JSON).
    #[error("cim client error: {0}")]
    Client(String),

    /// Invalid arguments to a tool — e.g. an unknown id format.
    /// Maps to `INVALID_PARAMS` on the wire.
    #[error("invalid params: {0}")]
    InvalidParams(String),

    /// The MCP server has no adopted session but the tool
    /// requires one. Maps to `INVALID_PARAMS` with a hint to call
    /// `client_credentials` / `jwt_bearer` first.
    #[error("no active session: {0}")]
    NoSession(String),

    /// Configuration problem (URL parse failure, unreachable
    /// upstream, …). Maps to `INTERNAL_ERROR`.
    #[error("configuration error: {0}")]
    Config(String),

    /// Failed to adopt a freshly acquired token into the
    /// [`crate::auth::Session`].
    #[error("session adopt failed: {0}")]
    Adopt(String),

    /// JSON serialization / deserialization failure.
    #[error("serde error: {0}")]
    Serde(#[from] serde_json::Error),

    /// Catch-all for unexpected failures — the wire code is
    /// `INTERNAL_ERROR`.
    #[error("internal error: {0}")]
    Internal(String),
}

impl McpError {
    /// Convert into an `rmcp::ErrorData` with the right code
    /// classification. Used at the `tool_router` boundary to
    /// preserve error semantics over the wire.
    pub fn into_error_data(self) -> rmcp::ErrorData {
        use rmcp::model::{ErrorCode, ErrorData};
        let code = match &self {
            Self::InvalidParams(_) | Self::NoSession(_) => {
                ErrorCode::INVALID_PARAMS
            }
            Self::Client(_)
            | Self::Config(_)
            | Self::Adopt(_)
            | Self::Serde(_)
            | Self::Internal(_) => ErrorCode::INTERNAL_ERROR,
        };
        ErrorData::new(code, self.to_string(), None)
    }
}

impl From<cim_client::Error> for McpError {
    fn from(err: cim_client::Error) -> Self {
        // cim-slo's `Error` is `#[non_exhaustive]` so we can't
        // auto-derive `From`; lift the `Display` instead.
        Self::Client(err.to_string())
    }
}

/// Convenience — `Result<T, McpError>` shorthand.
pub type McpResult<T> = Result<T, McpError>;
