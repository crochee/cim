//! Per-resource reconcilers under the `Cim` umbrella.
//!
//! These modules are pure-function builders — they take typed
//! specs and emit k8s values. They do **not** touch the API server;
//! the actual `Api::patch` / `Api::create` calls live in
//! [`crate::controllers`].

pub mod ca;
pub mod tls;
