//! Operator-wide error type. Library users see [`OpError`]; the binary
//! uses [`anyhow::Error`] and lets the `?` operator lift `OpError`
//! through `From<OpError> for anyhow::Error`.

use thiserror::Error;

/// All errors that can originate inside the operator library. The
/// binary entry point promotes these to `anyhow::Error` via the
/// standard blanket impl.
#[derive(Debug, Error)]
pub enum OpError {
    /// A Kubernetes API call failed (typed `kube::Error`).
    #[error("kubernetes api error: {0}")]
    Kube(#[from] kube::Error),

    /// An I/O failure (filesystem, env, socket).
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// A required or supplied value failed validation.
    #[error("invalid configuration: {0}")]
    Invalid(String),
}
