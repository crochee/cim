//! Helper to construct the typed [`State`] caches by spawning one
//! `reflector()` task per Kind.
//!
//! ## kube-rs Watchers / Reflectors / Controllers
//!
//! Each typed `Store<K>` is populated by a [`kube::runtime::reflector::reflector`]
//! task: a [`kube::runtime::watcher`] stream of `Event<K>` events is
//! fed through the reflector into the corresponding `Writer<K>`. The
//! matching `Store<K>` is the read-side handle reconcilers use to
//! observe cluster state without round-tripping the API server.
//!
//! ## Why per-namespace?
//!
//! The operator owns exactly one `Cim` namespace by default.
//! Restricting the watch to that namespace keeps the store small.
//! No label selector is applied — children the operator creates
//! carry `app=<child>` labels, not `app.kubernetes.io/managed-by`,
//! so a label filter would blind the store to the operator's own
//! children (matching the rustfs operator reference).

use futures_util::StreamExt;
use k8s_openapi::api::apps::v1::{Deployment, StatefulSet};
use k8s_openapi::api::autoscaling::v2::HorizontalPodAutoscaler;
use k8s_openapi::api::batch::v1::{CronJob, Job};
use k8s_openapi::api::core::v1::{
    ConfigMap, PersistentVolumeClaim, Pod, Secret, Service, ServiceAccount,
};
use k8s_openapi::api::networking::v1::Ingress;
use k8s_openapi::api::policy::v1::PodDisruptionBudget;
use kube::runtime::reflector;
use kube::runtime::watcher;
use kube::runtime::WatchStreamExt;
use kube::{Api, Client};
use tracing::warn;

use crate::state::State;

/// Spawn one reflector task per Kind and return the populated
/// [`State`]. The returned `State` is safe to read as soon as the
/// orchestrator hands it to the controller; the stores expose
/// `wait_until_ready()` for callers that need to block on the first
/// LIST before serving traffic.
///
/// `namespace` is the namespace the operator reconciles into. The
/// operator's `.owns(...)` hooks must match the watch namespace so
/// owner→parent reconcile triggers fire for the right objects.
pub fn build_state(client: Client, namespace: &str) -> State {
    let deployments = build_one::<Deployment>(&client, namespace);
    let stateful_sets = build_one::<StatefulSet>(&client, namespace);
    let services = build_one::<Service>(&client, namespace);
    let config_maps = build_one::<ConfigMap>(&client, namespace);
    let secrets = build_one::<Secret>(&client, namespace);
    let jobs = build_one::<Job>(&client, namespace);
    let cron_jobs = build_one::<CronJob>(&client, namespace);
    let pvcs = build_one::<PersistentVolumeClaim>(&client, namespace);
    let ingresses = build_one::<Ingress>(&client, namespace);
    let hpas = build_one::<HorizontalPodAutoscaler>(&client, namespace);
    let pdbs = build_one::<PodDisruptionBudget>(&client, namespace);
    let service_accounts = build_one::<ServiceAccount>(&client, namespace);
    let pods = build_one::<Pod>(&client, namespace);

    State {
        client,
        deployments,
        stateful_sets,
        services,
        config_maps,
        secrets,
        jobs,
        cron_jobs,
        pvcs,
        ingresses,
        hpas,
        pdbs,
        service_accounts,
        pods,
    }
}

/// Build a single `(Store<K>, Writer<K>)` pair, spawn the
/// reflector task that drives the writer from the API server's
/// watcher stream, and return the `Store<K>` read handle.
///
/// `K` must be a namespaced Kubernetes Kind (the standard
/// `kube::Resource` bound that drives `Api::namespaced`).
fn build_one<K>(
    client: &Client,
    namespace: &str,
) -> kube::runtime::reflector::Store<K>
where
    K: kube::Resource<Scope = kube::core::NamespaceResourceScope>
        + kube::runtime::reflector::Lookup
        + Clone
        + serde::de::DeserializeOwned
        + std::fmt::Debug
        + Send
        + Sync
        + 'static,
    <K as kube::Resource>::DynamicType:
        std::hash::Hash + Eq + Clone + Default + Send + Sync,
    <K as kube::runtime::reflector::Lookup>::DynamicType:
        std::hash::Hash + Eq + Clone + Default + Send + Sync,
{
    let api = Api::<K>::namespaced(client.clone(), namespace);
    let (store, writer) = reflector::store::<K>();
    // Watch the whole namespace — children the operator creates
    // carry `app=<child>` labels, not the operator's own
    // managed-by label, so a label filter here would blind the
    // store to the operator's own children.
    let cfg = watcher::Config::default();
    let stream = watcher(api, cfg).default_backoff();
    let reflector_stream = stream.reflect(writer);
    tokio::spawn(async move {
        reflector_stream
            .for_each(|res| async {
                if let Err(e) = res {
                    warn!(error = %e, "reflector stream error");
                }
            })
            .await;
    });
    store
}
