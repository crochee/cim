//! Intermediate certificate orchestration (reconcile.md §5.2).
//!
//! This module composes [`super::ca`] primitives into a higher-level
//! "decide whether to renew, then call `generate_intermediate`" flow.
//! The actual `Api::patch` lives in the controllers.

use chrono::{DateTime, Utc};
use thiserror::Error;
use tracing::info;

use super::ca::{
    default_intermediate_validity, default_renew_before,
    generate_intermediate_with_root, generate_root_ca, should_renew,
    IntermediateTlsSpec, PemCertKeyPair, RootCaBundle,
};

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("invalid TLS spec: {0}")]
    InvalidSpec(String),
}

/// Top-level TLS reconciliation result.
pub enum TlsAction {
    /// No change required — the cert is still valid.
    Keep,
    /// The cert needs renewal; the caller should re-issue and patch.
    Renew {
        /// Newly minted intermediate pair.
        pair: PemCertKeyPair,
        /// New TLS version number (monotonic).
        tls_version: u64,
    },
}

/// Build a [`TlsAction`] for the given spec + current cert metadata.
pub fn reconcile_intermediate(
    spec: &IntermediateTlsSpec,
    root: &RootCaBundle,
    current_not_after: Option<DateTime<Utc>>,
    current_tls_version: u64,
) -> Result<TlsAction, TlsError> {
    let renew_before = if spec.renew_before_seconds == 0 {
        default_renew_before().as_secs() as u32
    } else {
        spec.renew_before_seconds
    };
    let validity = if spec.validity_seconds == 0 {
        default_intermediate_validity().as_secs() as u32
    } else {
        spec.validity_seconds
    };

    match current_not_after {
        Some(not_after) if !should_renew(not_after, renew_before) => {
            info!("intermediate cert still valid — keeping");
            Ok(TlsAction::Keep)
        }
        _ => {
            let valid_spec = IntermediateTlsSpec {
                common_name: spec.common_name.clone(),
                sans: spec.sans.clone(),
                validity_seconds: validity,
                renew_before_seconds: renew_before,
            };
            let pair = generate_intermediate_with_root(&valid_spec, root)
                .map_err(|e| TlsError::InvalidSpec(e.to_string()))?;
            Ok(TlsAction::Renew {
                pair,
                tls_version: current_tls_version + 1,
            })
        }
    }
}

/// Helper for the root CA bootstrap: returns a freshly minted
/// self-signed EC P-256 root CA.
pub fn ensure_root_ca(serial: u64) -> Result<RootCaBundle, TlsError> {
    generate_root_ca(serial).map_err(|e| TlsError::InvalidSpec(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keep_action_when_not_after_far_in_future() {
        let root = generate_root_ca(1).expect("root");
        let spec = IntermediateTlsSpec::from_spec(
            "cim.example.com",
            &[],
            86_400,
            3_600,
            "cim.example.com",
        );
        let far_future = Utc::now() + chrono::Duration::days(60);
        let action = reconcile_intermediate(&spec, &root, Some(far_future), 1)
            .expect("ok");
        assert!(matches!(action, TlsAction::Keep));
    }

    #[test]
    fn renew_action_when_within_window() {
        let root = generate_root_ca(1).expect("root");
        let spec = IntermediateTlsSpec::from_spec(
            "cim.example.com",
            &[],
            86_400,
            86_400, // renew-before = validity → always renew
            "cim.example.com",
        );
        let soon = Utc::now() + chrono::Duration::minutes(1);
        let action =
            reconcile_intermediate(&spec, &root, Some(soon), 1).expect("ok");
        match action {
            TlsAction::Renew { tls_version, .. } => assert_eq!(tls_version, 2),
            TlsAction::Keep => panic!("expected renew"),
        }
    }
}
