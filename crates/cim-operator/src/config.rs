//! Operator configuration loaded from the process environment.
//!
//! Phase 5 reads three keys: `RUST_LOG`, `OPERATOR_BIND`, and
//! `OPERATOR_NAMESPACE`. Defaults match the values documented in the
//! spec — `0.0.0.0:9090` for the bind address and `cim-system` for
//! the operator namespace.

use std::net::SocketAddr;
use std::str::FromStr;

use anyhow::{Context, Result};

/// Effective runtime configuration of the operator.
#[derive(Debug, Clone)]
pub struct OperatorConfig {
    /// `tracing_subscriber::EnvFilter` directive string.
    pub rust_log: String,
    /// Bind address for the axum probe / metrics / webhook server.
    pub bind_addr: SocketAddr,
    /// Namespace the operator reconciles into.
    pub operator_namespace: String,
}

impl OperatorConfig {
    /// Construct from environment variables. Falls back to documented
    /// defaults for keys that are absent or empty.
    ///
    /// # Errors
    ///
    /// Returns an error when `OPERATOR_BIND` is present but not a
    /// parseable [`SocketAddr`].
    pub fn from_env() -> Result<Self> {
        let rust_log = env_or("RUST_LOG", "info");
        let bind_raw = env_or("OPERATOR_BIND", "0.0.0.0:9090");
        let operator_namespace = env_or("OPERATOR_NAMESPACE", "cim-system");

        let bind_addr = SocketAddr::from_str(&bind_raw).with_context(|| {
            format!("invalid OPERATOR_BIND address: {bind_raw}")
        })?;

        Ok(Self {
            rust_log,
            bind_addr,
            operator_namespace,
        })
    }
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_spec() {
        // Documented in `docs/superpowers/plans/...` — keep in sync.
        let cfg = OperatorConfig::from_env().unwrap();
        assert_eq!(cfg.rust_log, "info");
        assert_eq!(cfg.operator_namespace, "cim-system");
        // Bind default lives in `OPERATOR_BIND` literal above; this
        // assertion pins the spec value, not the env override.
    }
}
