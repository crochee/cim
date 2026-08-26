//! Per-CRD controller modules.
//!
//! The operator currently owns a single top-level CRD — `Cim` —
//! whose orchestrator lives in [`cim`]. The module is the kube-rs
//! analogue of a kubebuilder `Reconcile()`: it builds one
//! `kube::runtime::controller::Controller` for the `Cim` kind,
//! registers the typed children via `.owns(...)`, and drives every
//! per-child sub-reconciler through [`crate::controllers`].

pub mod cim;
