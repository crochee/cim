//! cim-server child reconciler (reconcile.md §4 / §10).
//!
//! Reconciles the Deployment / Service / ConfigMap / HPA / PDB of
//! the embedded Rust API server child.
//!
//! The migration lifecycle is **not** part of this reconciler: per
//! reconcile.md §1 decision 5 + §8, migrations run as one-shot
//! `cim-ops` Jobs and the server Deployment is never modified for
//! them. `controllers::migration` owns that path; this module only
//! keeps the serving topology in sync with `ServerSpec`.

use std::time::Duration;

use crate::apply;
use crate::crd::cim::{DatabaseSpec, ServerSpec};
use crate::resources::server as srv_res;
use crate::status::{ServerState, ServerStatus};
use anyhow::{Context as _, Result};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;
use kube::api::Api;
use tracing::{debug, info};

/// Minimum poll interval requeued by the top-level orchestrator.
const CHILD_POLL_INTERVAL: Duration = Duration::from_secs(30);

/// Reconciler for the cim-server child of a `Cim`.
pub struct ServerController {
    /// Kubernetes API client (cloned cheaply, contains an `Arc`).
    pub client: kube::Client,
    /// Shared reflector-backed cache.
    pub state: std::sync::Arc<crate::state::State>,
}

impl ServerController {
    /// Reconcile the cim-server children (`Deployment`, `Service`,
    /// `ConfigMap`, `HPA`, `PDB`).
    ///
    /// Returns the [`ServerStatus`] to be merged into the parent
    /// `Cim.status.server`.
    pub async fn reconcile(
        &self,
        owner: &OwnerReference,
        cim_name: &str,
        ns: &str,
        server: &ServerSpec,
        db: &DatabaseSpec,
    ) -> Result<ServerStatus> {
        let name = format!("{cim_name}-server");

        let cm_api: Api<k8s_openapi::api::core::v1::ConfigMap> =
            Api::namespaced(self.client.clone(), ns);
        apply::apply(
            &cm_api,
            &format!("{name}-config"),
            &srv_res::desired_config_map(&name, ns, server, owner),
        )
        .await
        .context("ConfigMap apply failed")?;

        // JWKS is read directly from the `Keys` row in the database
        // by `cim-server` on every token issuance, so the operator
        // does not provision a JWKS Secret here.
        let dep_api: Api<k8s_openapi::api::apps::v1::Deployment> =
            Api::namespaced(self.client.clone(), ns);
        apply::apply(
            &dep_api,
            &name,
            &srv_res::desired_deployment(&name, ns, server, db, owner),
        )
        .await
        .context("Deployment apply failed")?;

        let svc_api: Api<k8s_openapi::api::core::v1::Service> =
            Api::namespaced(self.client.clone(), ns);
        apply::apply(
            &svc_api,
            &name,
            &srv_res::desired_service(&name, ns, owner),
        )
        .await
        .context("Service apply failed")?;

        if let Some(hpa) =
            srv_res::desired_hpa(&name, ns, server.autoscaling.as_ref(), owner)
        {
            let hpa_api: Api<
                k8s_openapi::api::autoscaling::v2::HorizontalPodAutoscaler,
            > = Api::namespaced(self.client.clone(), ns);
            apply::apply(&hpa_api, &name, &hpa)
                .await
                .context("HPA apply failed")?;
        }
        if let Some(pdb) =
            srv_res::desired_pdb(&name, ns, server.pdb_min_available, owner)
        {
            let pdb_api: Api<
                k8s_openapi::api::policy::v1::PodDisruptionBudget,
            > = Api::namespaced(self.client.clone(), ns);
            apply::apply(&pdb_api, &format!("{name}-pdb"), &pdb)
                .await
                .context("PDB apply failed")?;
        }

        let ready_replicas = self.state.deployment_ready_replicas(&name, ns);
        let state = if ready_replicas >= server.replicas {
            ServerState::Ready
        } else {
            ServerState::Pending
        };
        let endpoint = format!(
            "http://{name}.{ns}.svc.cluster.local:{}",
            srv_res::SERVER_PORT
        );
        debug!(
            cim = cim_name,
            ns,
            ready_replicas,
            desired = server.replicas,
            state = ?state,
            "server reconcile complete"
        );
        info!(cim = cim_name, ns, "reconciled cim-server children");

        Ok(ServerStatus {
            state,
            ready_replicas,
            role: "server".to_string(),
            endpoint,
        })
    }
}

/// Child poll interval surfaced for [`crate::controller::cim`].
pub const SERVER_POLL_INTERVAL: Duration = CHILD_POLL_INTERVAL;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_interval_is_thirty_seconds() {
        assert_eq!(SERVER_POLL_INTERVAL.as_secs(), 30);
    }
}
