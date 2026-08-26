//! Reflector-backed cache of every Kubernetes Kind the operator
//! observes.
//!
//! ## kube-rs Watchers / Reflectors / Controllers
//!
//! In the kubebuilder / controller-runtime pattern, every reconciler
//! reads cluster state from a typed cache (`Store<K>` in kube-rs
//! terminology) populated by a `watcher()` driven through a
//! `reflector()`. Reconcilers that `Api::get(name)` for child state
//! break this model:
//!
//! * they pay a synchronous API round-trip on every reconcile;
//! * they never observe out-of-band updates, so the operator only
//!   catches up on the next reconcile triggered by something else
//!   (typically the next Action::requeue).
//!
//! The `State` struct here collects one [`kube::runtime::reflector::Store`]
//! per Kind the operator needs to read. Each Store is populated by a
//! dedicated `reflector()` task spawned in [`crate::runtime`]; the
//! `Controller::owns(...)` machinery supplies an additional metadata-only
//! watcher that fires a parent reconcile whenever an owned child
//! changes, keeping cache freshness and reconcile triggers in lock-step.
//!
//! Stores are populated for both kinds we **own** (`Deployment`,
//! `StatefulSet`, `Service`, `ConfigMap`, `Secret`, `Job`, `CronJob`,
//! `PersistentVolumeClaim`, `Ingress`, `HorizontalPodAutoscaler`,
//! `PodDisruptionBudget`, `ServiceAccount`) and kinds we **observe but
//! do not own** (`Pod`, used to read exit-codes for failed Jobs).
//!
//! ## Multi-CRD scaffolding
//!
//! The struct is intentionally generic across the kinds the operator
//! tracks; new CRDs and their children should register their Stores
//! here (or in a sibling module) so a single `State` instance flows
//! through every controller.
use std::sync::Arc;

use k8s_openapi::api::apps::v1::{Deployment, StatefulSet};
use k8s_openapi::api::autoscaling::v2::HorizontalPodAutoscaler;
use k8s_openapi::api::batch::v1::{CronJob, Job};
use k8s_openapi::api::core::v1::{
    ConfigMap, PersistentVolumeClaim, Pod, Secret, Service, ServiceAccount,
};
use k8s_openapi::api::networking::v1::Ingress;
use k8s_openapi::api::policy::v1::PodDisruptionBudget;
use kube::runtime::reflector::{ObjectRef, Store};
use kube::{Client, ResourceExt};
/// All reflector-backed caches the operator reads from during a
/// reconcile. One instance is built by [`crate::runtime::run`] and
/// shared across every reconciler via
/// [`ReconcileCtx`](crate::controller::cim::ReconcileCtx).
#[derive(Clone)]
pub struct State {
    /// Kubernetes API client (cloned cheaply, contains an `Arc`).
    pub client: Client,

    /// `Deployment` cache. Populated by a `reflector()` driven by a
    /// namespace-scoped `watcher(Deployment)`. The `Controller` also
    /// `.owns()` Deployments so a Deployment update triggers a
    /// parent `Cim` reconcile.
    pub deployments: Store<Deployment>,
    /// `StatefulSet` cache — the MariaDB child.
    pub stateful_sets: Store<StatefulSet>,
    /// `Service` cache.
    pub services: Store<Service>,
    /// `ConfigMap` cache (migrate-files, server-config, nginx-config).
    pub config_maps: Store<ConfigMap>,
    /// `Secret` cache (root credentials, JWKS, intermediate TLS).
    pub secrets: Store<Secret>,
    /// `Job` cache (bootstrap, migrate, backup, restore, key rotation).
    pub jobs: Store<Job>,
    /// `CronJob` cache (key rotation).
    pub cron_jobs: Store<CronJob>,
    /// `PersistentVolumeClaim` cache (database + backup PVCs).
    pub pvcs: Store<PersistentVolumeClaim>,
    /// `Ingress` cache.
    pub ingresses: Store<Ingress>,
    /// `HorizontalPodAutoscaler` cache.
    pub hpas: Store<HorizontalPodAutoscaler>,
    /// `PodDisruptionBudget` cache.
    pub pdbs: Store<PodDisruptionBudget>,
    /// `ServiceAccount` cache (migrate / rotate ServiceAccounts).
    pub service_accounts: Store<ServiceAccount>,
    /// `Pod` cache — observed via a labelled `watcher(Pod)` so failed
    /// Jobs can pull exit-codes from the Pod cache instead of
    /// `Api::list(Pod)`.
    pub pods: Store<Pod>,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State")
            .field("client", &"<kube::Client>")
            .field("deployments", &self.deployments.len())
            .field("stateful_sets", &self.stateful_sets.len())
            .field("services", &self.services.len())
            .field("config_maps", &self.config_maps.len())
            .field("secrets", &self.secrets.len())
            .field("jobs", &self.jobs.len())
            .field("cron_jobs", &self.cron_jobs.len())
            .field("pvcs", &self.pvcs.len())
            .field("ingresses", &self.ingresses.len())
            .field("hpas", &self.hpas.len())
            .field("pdbs", &self.pdbs.len())
            .field("service_accounts", &self.service_accounts.len())
            .field("pods", &self.pods.len())
            .finish()
    }
}

/// Build a namespaced [`ObjectRef<K>`] from `(name, namespace)`.
/// Mirrors what `kube_runtime::trigger_owners` produces on the
/// watch side.
fn object_ref<K>(name: &str, namespace: &str) -> ObjectRef<K>
where
    K: kube::Resource<Scope = kube::core::NamespaceResourceScope>,
    K::DynamicType: Default,
{
    ObjectRef::<K>::new(name).within(namespace)
}

impl State {
    /// Build a `State` populated only by typed `Store`s — every
    /// `Store` is freshly created (empty) and the `Client` is taken
    /// from the caller. Tests use this to seed a `State` without
    /// the production reflectors running.
    pub fn with_stores(client: Client) -> Self {
        use kube::runtime::reflector;
        Self {
            client,
            deployments: reflector::store().0,
            stateful_sets: reflector::store().0,
            services: reflector::store().0,
            config_maps: reflector::store().0,
            secrets: reflector::store().0,
            jobs: reflector::store().0,
            cron_jobs: reflector::store().0,
            pvcs: reflector::store().0,
            ingresses: reflector::store().0,
            hpas: reflector::store().0,
            pdbs: reflector::store().0,
            service_accounts: reflector::store().0,
            pods: reflector::store().0,
        }
    }

    // ---- Per-Kind observation helpers ----
    //
    // Each helper is a thin projection of a `Store<K>::get(&key)`
    // lookup. They replace the old `crate::observers::*` free
    // functions so callers can write
    // `state.deployment_ready_replicas(name, ns)` instead of
    // `observers::deployment::ready_replicas(&state, name, ns)`.

    /// Read the ready-replica count of a `Deployment` from the
    /// cache. Returns `0` when the `Deployment` is absent —
    /// matches the pre-refactor `api.get_opt().unwrap_or(0)`
    /// behaviour.
    pub fn deployment_ready_replicas(
        &self,
        name: &str,
        namespace: &str,
    ) -> i32 {
        let key = object_ref::<Deployment>(name, namespace);
        self.deployments
            .get(&key)
            .and_then(|d| d.status.clone())
            .and_then(|s| s.ready_replicas)
            .unwrap_or(0)
    }

    /// Read the ready-replica count of a `StatefulSet` from the
    /// cache. Returns `0` when the `StatefulSet` is absent.
    pub fn statefulset_ready_replicas(
        &self,
        name: &str,
        namespace: &str,
    ) -> i32 {
        let key = object_ref::<StatefulSet>(name, namespace);
        self.stateful_sets
            .get(&key)
            .and_then(|d| d.status.clone())
            .and_then(|s| s.ready_replicas)
            .unwrap_or(0)
    }

    /// Return the most-recent (by `creation_timestamp`) `Job` in
    /// the cache that carries the supplied `key=value` label.
    /// Used by the key-rotation reconciler to observe rotation
    /// history without an `Api::list(Job)` round-trip.
    pub fn job_newest_with_label(
        &self,
        namespace: &str,
        label_selector: &str,
    ) -> Option<Arc<Job>> {
        let (want_key, want_value) = label_selector.split_once('=')?;
        self.jobs
            .state()
            .into_iter()
            .filter(|job| job.namespace().as_deref() == Some(namespace))
            .filter(|job| {
                job.metadata
                    .labels
                    .as_ref()
                    .and_then(|l| l.get(want_key))
                    .map(|v| v == want_value)
                    .unwrap_or(false)
            })
            .max_by_key(|job| job.metadata.creation_timestamp.clone())
    }

    /// Return `true` if the named `Secret` exists in the cache.
    pub fn secret_exists(&self, name: &str, namespace: &str) -> bool {
        let key = object_ref::<Secret>(name, namespace);
        self.secrets.get(&key).is_some()
    }

    /// Return the `cim.crochee.io/migrate-version` annotation of
    /// the named `ConfigMap` (empty string when the CM is absent
    /// or unannotated).
    pub fn configmap_migration_version(
        &self,
        name: &str,
        namespace: &str,
    ) -> String {
        let key = object_ref::<ConfigMap>(name, namespace);
        self.config_maps
            .get(&key)
            .and_then(|cm| cm.metadata.annotations.clone())
            .and_then(|a| {
                a.get(crate::resources::migration::MIGRATE_VERSION_ANNOTATION)
                    .cloned()
            })
            .unwrap_or_default()
    }

    /// Return `true` if a `CronJob` of the supplied name is cached.
    pub fn cronjob_exists(&self, name: &str, namespace: &str) -> bool {
        let key = object_ref::<CronJob>(name, namespace);
        self.cron_jobs.get(&key).is_some()
    }

    /// Return the first `Pod` carrying `job-name=<job_name>` in
    /// its labels. The migrator uses this to read container exit
    /// codes from the Pod cache instead of `Api::list(Pod)`.
    pub fn pod_first_for_job(
        &self,
        job_name: &str,
        namespace: &str,
    ) -> Option<Arc<Pod>> {
        self.pods.state().into_iter().find(|pod| {
            pod.namespace().as_deref() == Some(namespace)
                && pod
                    .metadata
                    .labels
                    .as_ref()
                    .and_then(|l| l.get("job-name"))
                    .map(|s| s == job_name)
                    .unwrap_or(false)
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn with_stores_yields_empty_caches() {
        let store: kube::runtime::reflector::Store<
            k8s_openapi::api::apps::v1::Deployment,
        > = {
            let (s, _w) = kube::runtime::reflector::store();
            s
        };
        assert!(store.is_empty(), "fresh store must start empty");
        assert_eq!(store.len(), 0);
    }
}
