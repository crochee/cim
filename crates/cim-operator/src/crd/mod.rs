//! `cim-operator` custom resource definitions.
//!
//! The `Cim` CRD is the operator's only top-level resource; its
//! typed spec lives in [`cim`]. Children (database, server, web,
//! key rotation) are embedded inside `Cim.spec` and reconciled by
//! the per-child controllers under [`crate::controllers`].

pub mod cim;

pub use cim::{
    AutoscalingSpec, Cim, CimSpec, CimStatus, ConcurrencyPolicy, ConfigMapRef,
    DatabaseSpec, EnvFromSource, IngressSpec, KeyRotationSpec, MigrationSpec,
    PodManagementPolicy, RetentionPolicy, SecretRef, ServerSpec, WebSpec,
    WebTlsMode, WebTlsSpec,
};
