//! `cim-operator` custom resource definitions.
//!
//! The `Cim` CRD is the operator's only top-level resource; its
//! typed spec lives in [`cim`]. Children (database, server, web,
//! rotation) are embedded inside `Cim.spec` and reconciled by
//! the per-child controllers under [`crate::controllers`].

pub mod cim;

pub use cim::{
    AutoscalingSpec, Cim, CimSpec, CimStatus, DatabaseSpec, EnvFromSource,
    IngressSpec, PodManagementPolicy, RetentionPolicy, SecretRef, ServerSpec,
    WebSpec, WebTlsMode, WebTlsSpec,
};
