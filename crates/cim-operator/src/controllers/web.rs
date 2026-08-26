//! cim-web child reconciler (spec §3.1.web + §5).
//!
//! Reconciles the nginx Deployment / Service / Ingress /
//! `cim-web-nginx` ConfigMap. Honors `WebSpec.enabled` — every apply
//! path short-circuits when the user opts out.

use std::time::Duration;

use anyhow::{Context as _, Result};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;
use kube::api::Api;
use tracing::{debug, info};

use crate::apply;
use crate::crd::cim::WebSpec;
use crate::resources::web as web_res;
use crate::state::State;
use crate::status::{WebState, WebStatus};

/// Minimum poll interval requeued by the top-level orchestrator.
pub const WEB_POLL_INTERVAL: Duration = Duration::from_secs(30);

/// Reconciler for the cim-web child. Named `WebController` rather
/// than `Controller` to avoid shadowing the parent
/// `kube::runtime::controller::Controller` re-exported from
/// `crate::controllers`.
pub struct WebController {
    /// Kubernetes API client (cloned cheaply, contains an `Arc`).
    pub client: kube::Client,
    /// Shared reflector-backed cache. `reconcile` reads ready-replica
    /// counts from `state.deployments` instead of the API server.
    pub state: std::sync::Arc<State>,
}

impl WebController {
    /// Reconcile the cim-web children. Skips every apply call when
    /// `spec.enabled = false` (spec §3.1.web.enabled).
    ///
    /// `tls_version` comes from [`crate::controllers::tls`]: it is
    /// stamped on the pod template so a renewal triggers a rolling
    /// restart (reconcile.md §5.2).
    pub async fn reconcile(
        &self,
        owner: &OwnerReference,
        cim_name: &str,
        ns: &str,
        spec: &WebSpec,
        tls_version: u64,
    ) -> Result<WebStatus> {
        if !spec.enabled {
            debug!(cim = cim_name, ns, "web disabled — skipping reconcile");
            return Ok(WebStatus {
                state: WebState::Disabled,
                ready_replicas: 0,
                url: String::new(),
            });
        }

        let name = format!("{cim_name}-web");
        info!(cim = cim_name, ns, web = &name, "reconciling cim-web");

        let dep_api: Api<k8s_openapi::api::apps::v1::Deployment> =
            Api::namespaced(self.client.clone(), ns);
        apply::apply(
            &dep_api,
            &name,
            &web_res::desired_deployment(&name, ns, spec, tls_version, owner),
        )
        .await
        .context("Deployment apply failed")?;

        let svc_api: Api<k8s_openapi::api::core::v1::Service> =
            Api::namespaced(self.client.clone(), ns);
        apply::apply(
            &svc_api,
            &name,
            &web_res::desired_service(&name, ns, owner),
        )
        .await
        .context("Service apply failed")?;

        let cm_api: Api<k8s_openapi::api::core::v1::ConfigMap> =
            Api::namespaced(self.client.clone(), ns);
        apply::apply(
            &cm_api,
            &format!("{name}-nginx"),
            &web_res::desired_nginx_config_map(&name, ns, spec, owner),
        )
        .await
        .context("ConfigMap apply failed")?;

        if let Some(ing) = web_res::desired_ingress(&name, ns, spec, owner) {
            let ing_api: Api<k8s_openapi::api::networking::v1::Ingress> =
                Api::namespaced(self.client.clone(), ns);
            apply::apply(&ing_api, &name, &ing)
                .await
                .context("Ingress apply failed")?;
        }

        let ready_replicas = self.state.deployment_ready_replicas(&name, ns);
        let state = if ready_replicas >= spec.replicas {
            WebState::Ready
        } else {
            WebState::Pending
        };
        let url = spec
            .ingress
            .as_ref()
            .filter(|i| i.enabled)
            .map(|i| format!("https://{}", i.host))
            .unwrap_or_default();

        Ok(WebStatus {
            state,
            ready_replicas,
            url,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_interval_is_thirty_seconds() {
        assert_eq!(WEB_POLL_INTERVAL.as_secs(), 30);
    }
}
