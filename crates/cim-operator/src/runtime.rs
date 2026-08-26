//! Operator runtime entry point.
//!
//! Wires together the three primitives the kubebuilder pattern
//! prescribes:
//!
//! 1. **CRD install** — server-side-apply the `Cim` CRD once at
//!    startup so the operator's schema is in place before the
//!    controller starts watching.
//! 2. **Watchers / reflectors** — one `kube::runtime::watcher` +
//!    `kube::runtime::reflector::reflector` pair per Kind, scoped
//!    to the operator's namespace. The reflector populates a
//!    typed `Store<K>` that reconcilers read instead of paying
//!    `Api::get_opt(...)` round-trips.
//! 3. **Controller** — one `kube::runtime::controller::Controller`
//!    per top-level CRD. The `Cim` controller's `.owns(...)` hooks
//!    trigger a parent reconcile whenever an owned child Kind
//!    changes, so no polling is required.
//!
//! The same `Arc<State>` is shared between every reconciler
//! (via the controller's `Ctx`) and the webhook handlers
//! (via [`crate::webhook::WebState`]).

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use kube::api::Api;
use kube::core::crd::CustomResourceExt;
use kube::Client;
use tracing::{info, warn};

use crate::config::OperatorConfig;
use crate::controller::cim::CimControllerBuilder;
use crate::crd::Cim;
use crate::manager::{
    build_holder_identity, spawn_leader_loop, wait_for_shutdown,
    LeaderElection, Manager,
};
use crate::metrics::Metrics;
use crate::reflector_builder::build_state;

/// Run the operator until SIGINT/SIGTERM.
///
/// Returns when the graceful-shutdown signal arrives.
pub async fn run(cfg: OperatorConfig) -> Result<()> {
    info!("initializing operator metrics");
    let metrics = Arc::new(Metrics::default());

    // In-cluster config takes precedence; `KUBECONFIG` for local dev.
    let client = Client::try_default().await.context(
        "could not build kube::Client (set KUBECONFIG or run in-cluster)",
    )?;

    install_cim_crd(&client).await?;

    // Build the leader-election handle first so the renew loop,
    // the Manager, and the webhook server all share the same
    // `Arc<LeaderElection>`. Holder identity is `hostname-<8-hex>`
    // so two replicas never collide (mirrors controller-runtime's
    // `hostname + uuid` recipe).
    let leader = LeaderElection::new(build_holder_identity());
    let leader_handle = spawn_leader_loop(
        client.clone(),
        Arc::new(cfg.clone()),
        Arc::clone(&leader),
    );

    // Build the shared typed cache (one watcher + reflector per
    // Kind). The returned `State` owns every `Store` and a clone
    // of the API client. Reconcile futures, the webhook server,
    // and any future multi-CRD controllers all consume the same
    // `Arc<State>`.
    let state = build_state(client.clone(), &cfg.operator_namespace);

    // Build the Kubernetes Event recorder before constructing
    // the Manager — every reconciler reuses the same handle so
    // `kubectl describe` shows a single `cim-operator` reporter
    // for every event.
    let recorder =
        Arc::new(crate::events::OperatorRecorder::new(client.clone()));

    // The manager shares the SAME leader handle the renew loop
    // drives — a separate flag here would leave the controller
    // permanently in "follower" mode.
    let mut manager = Manager::new(
        cfg.clone(),
        client,
        state,
        metrics,
        Arc::clone(&leader),
        Arc::clone(&recorder),
    );
    manager.add_builder("Cim", CimControllerBuilder);
    // Capture the handle for graceful lease release + the lease
    // Api to drive it with. `manager.context().client.clone()` lives
    // past `Manager::new` so the shutdown path can use it after the
    // manager's internal handles drop.
    let lease_api: Api<k8s_openapi::api::coordination::v1::Lease> =
        Api::namespaced(
            manager.context().client.clone(),
            &cfg.operator_namespace,
        );

    // The operator exposes liveness / readiness / Prometheus on the
    // configured bind address. JWKS publication is no longer our
    // concern — `cim-ops keys rotate` is the sole writer of the
    // `key` table and `cim-server` reads that table on every token
    // request, so no operator webhook is required for rotation.
    let webhook_handle = manager.spawn_webhook();
    let manager_handle = tokio::spawn(async move {
        if let Err(e) = manager.run_until_shutdown().await {
            tracing::error!(error = %e, "manager exited");
        }
    });

    let shutdown = wait_for_shutdown().await;
    info!(?shutdown, "shutdown signal received");
    if let Err(e) = leader.release(&lease_api, &cfg.operator_namespace).await {
        warn!(error = %e, "could not release leader lease on shutdown");
    }
    leader_handle.abort();
    let _ = tokio::time::timeout(Duration::from_secs(5), manager_handle).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), webhook_handle).await;
    Ok(())
}

/// Server-side-apply the `Cim` CRD once at startup.
///
/// The manifest comes from `kube::CustomResourceExt::crd()` so it
/// can never drift from the typed `#[derive(CustomResource)]`
/// schema in [`crate::crd::cim`]. Re-apply is a no-op when the
/// stored CRD already matches.
async fn install_cim_crd(client: &Client) -> Result<()> {
    use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
    use kube::api::{Patch, PatchParams};

    let manifest: CustomResourceDefinition = serde_json::from_value(
        serde_json::to_value(Cim::crd()).context("Cim CRD serialization")?,
    )
    .context("Cim CRD manifest parse failed")?;
    let api: Api<CustomResourceDefinition> = Api::all(client.clone());
    match api.get_opt("cims.cloud.crochee.io").await {
        Ok(Some(_)) => {
            info!(crd = "cims.cloud.crochee.io", "CRD already present");
        }
        Ok(None) => {
            info!(
                crd = "cims.cloud.crochee.io",
                "CRD missing — installing from rendered manifest"
            );
        }
        Err(e) => {
            warn!(error = %e, "CRD get failed; attempting install anyway");
        }
    }
    api.patch(
        "cims.cloud.crochee.io",
        &PatchParams::apply("cim-operator"),
        &Patch::Apply(&manifest),
    )
    .await
    .context("Cim CRD install failed")?;
    Ok(())
}
