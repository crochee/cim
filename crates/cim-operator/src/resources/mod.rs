//! Builder stubs for the child Kubernetes resources the operator
//! owns (Deployments, PVCs, CronJobs, Jobs, Ingress, Service, ...).
//!
//! Each module exposes a `builder()` function returning a typed
//! descriptor. Phase 6 fills in the bodies; the signatures stay
//! stable so callers can already wire up the runtime loop.

pub mod database;
pub mod key_rotation;
pub mod migration;
pub mod server;
pub mod web;
