//! Sub-reconcilers for the four child resources owned by a
//! `Cim`.
//!
//! Each module exposes a `Controller` (or `Controller`-shaped
//! struct) plus a typed `reconcile(...)` method. The top-level
//! orchestrator ([`crate::controller::cim`]) calls them in the
//! order reconcile.md §3 prescribes, then aggregates the
//! conditions + child status into the `CimStatus` it patches
//! back on the CR.

pub mod database;
pub mod key_rotation;
pub mod migration;
pub mod server;
pub mod tls;
pub mod web;

// Re-export `kube::runtime::controller::Action` so children can
// spell `controllers::Action::requeue(...)` without importing
// `kube`.
pub use kube::runtime::controller::Action;
