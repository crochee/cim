//! Error surface of the client SDK.
//!
//! Every failed API call funnels into [`CimError`]; the `Api` variant
//! mirrors the server's envelope `{"code", "message"}` so callers can
//! branch on `status`/`code` exactly like the TypeScript SDK.

use std::fmt;

/// Result alias used across the crate.
pub type SdkResult<T> = Result<T, CimError>;

/// API-transport failure categories.
#[derive(Debug)]
pub enum CimError {
    /// Transport-level failure (DNS, connect, TLS, timeout).
    Http(reqwest::Error),
    /// The body was not the JSON the SDK expected.
    Decode(reqwest::Error),
    /// The configured base URL could not be parsed.
    InvalidBase(String),
    /// A request body or query string failed to serialize.
    Encode(String),
    /// A successful response body failed to deserialize into an SDK type.
    Parse(serde_json::Error),
    /// A success response carried no body where one was required.
    UnexpectedBody(String),
    /// The server answered with its error envelope.
    Api {
        /// HTTP status code.
        status: u16,
        /// Server error code, e.g. `1010005` (see cim-slo/src/errors.rs).
        code: String,
        /// Human-readable message from the envelope.
        message: String,
    },
    /// The SDK was used without a configured session.
    NoSession,
    /// No refresh token is available to refresh an expired session.
    NoRefreshToken,
}

impl fmt::Display for CimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(err) => write!(f, "transport error: {err}"),
            Self::Decode(err) => {
                write!(f, "could not decode response body: {err}")
            }
            Self::InvalidBase(url) => write!(f, "invalid base URL: {url}"),
            Self::Encode(message) => {
                write!(f, "could not encode request: {message}")
            }
            Self::Parse(err) => {
                write!(f, "could not parse response body: {err}")
            }
            Self::UnexpectedBody(message) => write!(f, "{message}"),
            Self::Api {
                status,
                code,
                message,
            } => write!(f, "cim api error {status} (code {code}): {message}"),
            Self::NoSession => {
                write!(f, "no session configured for this client")
            }
            Self::NoRefreshToken => write!(f, "session has no refresh token"),
        }
    }
}

impl std::error::Error for CimError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Http(err) | Self::Decode(err) => Some(err),
            Self::Parse(err) => Some(err),
            Self::Api { .. }
            | Self::InvalidBase(_)
            | Self::Encode(_)
            | Self::UnexpectedBody(_)
            | Self::NoSession
            | Self::NoRefreshToken => None,
        }
    }
}

impl From<reqwest::Error> for CimError {
    fn from(err: reqwest::Error) -> Self {
        if err.is_decode() {
            Self::Decode(err)
        } else {
            Self::Http(err)
        }
    }
}

impl CimError {
    /// HTTP status for `Api` errors; `None` for transport failures.
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Api { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// Whether the failure is an HTTP 401 (missing/invalid/expired token).
    pub fn is_unauthorized(&self) -> bool {
        self.status() == Some(401)
    }
}
