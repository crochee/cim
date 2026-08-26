//! `cim-operator` — Kubernetes operator that reconciles the `Cim`
//! custom resource into the cim-server, database, web, and key
//! rotation children.
//!
//! ## Architecture (kube-rs / kubebuilder style)
//!
//! | Module                | Role                                            |
//! | --------------------- | ----------------------------------------------- |
//! | [`config`]            | Env-driven configuration.                       |
//! | [`manager`]           | `Manager` + `ControllerBuilder` trait.          |
//! | [`controller`]        | Per-CRD reconciler wiring.                      |
//! | [`controllers`]       | Per-child reconcilers under a `Cim`.            |
//! | [`crd`]               | Typed CRD specs.                                |
//! | [`apply`]             | `create or patch` SSA helpers.                  |
//! | [`error`]             | Operator-wide `OpError`.                        |
//! | [`finalizer`]         | Finalizer string + typed `FinalizerError`.      |
//! | [`metrics`]           | Prometheus metric vectors.                      |
//! | [`migrations`]        | Embedded migration set (build-time).            |
//! | [`reconcile`]         | Pure decision functions (TLS, etc).             |
//! | [`reflector_builder`] | One watcher+reflector per Kind.                 |
//! | [`resources`]         | Pure-function child resource builders.          |
//! | [`runtime`]           | `Manager` startup + signal handling.            |
//! | [`state`]             | `State` — typed `Store<K>` cache + observers.   |
//! | [`status`]            | `CimStatus` / condition / phase types.          |
//! | [`events`]            | Kubernetes Event recorder (best-effort).        |
//! | [`webhook`]           | axum probe / metrics server.                    |

pub mod apply;
pub mod config;
pub mod controller;
pub mod controllers;
pub mod crd;
pub mod error;
pub mod events;
pub mod finalizer;
pub mod manager;
pub mod metrics;
pub mod migrations;
pub mod reconcile;
pub mod reflector_builder;
pub mod resources;
pub mod runtime;
pub mod state;
pub mod status;
pub mod webhook;
/// five seconds so a healthy operator sees at most one apiserver
/// round-trip per ~10 kubelet probes (kubelet default `periodSeconds`
/// = 10s) while still recovering quickly from a transient apiserver
/// blip.
pub fn readyz_cache_ttl() -> std::time::Duration {
    std::time::Duration::from_secs(5)
}
