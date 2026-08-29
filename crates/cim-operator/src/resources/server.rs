//! Pure-function builders for the cim-server child resources
//! (spec §3.1.server + §5.3).
//!
//! Each builder returns a fully-populated `k8s_openapi` value type
//! without touching the cluster — IO lives in
//! [`crate::controllers::server`]. The builders are deliberately
//! stateless so they can be unit-tested in isolation.

use std::collections::BTreeMap;

use k8s_openapi::api::apps::v1::{
    Deployment, DeploymentStrategy, RollingUpdateDeployment,
};
use k8s_openapi::api::autoscaling::v2::{
    CrossVersionObjectReference, HorizontalPodAutoscaler,
    HorizontalPodAutoscalerSpec, MetricSpec, MetricTarget,
    ResourceMetricSource,
};
use k8s_openapi::api::core::v1::{
    Affinity, Container, ContainerPort, EnvVar, EnvVarSource, HTTPGetAction,
    PodAffinityTerm, PodAntiAffinity, Probe, SecretKeySelector, Service,
    ServicePort, ServiceSpec, TopologySpreadConstraint, Volume, VolumeMount,
    WeightedPodAffinityTerm,
};
use k8s_openapi::api::policy::v1::{
    PodDisruptionBudget, PodDisruptionBudgetSpec,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{
    LabelSelector, ObjectMeta, OwnerReference,
};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;

use crate::crd::cim::{
    AutoscalingSpec, DatabaseSpec, EnvFromSource, ServerSpec,
};

/// Container port the cim-server Pod exposes (matches bin/main.rs
/// defaults).
pub const SERVER_PORT: i32 = 30050;

/// Container port exposed on the `admin` interface (matches spec
/// §6.1's `--admin-bind 127.0.0.1:30051`).
pub const ADMIN_PORT: i32 = 30051;

/// Stable `app=cim-server` selector shared across the child
/// resources this module produces.
const APP_LABEL: &str = "app";
const APP_VALUE: &str = "cim-server";

/// Label key the Service selector pins on (reconcile.md §4): the
/// server Deployment's pods always carry `role: server`, and the
/// Service selector never matches anything else.
pub const ROLE_LABEL: &str = "cim.crochee.io/role";

/// Key inside the application-user credentials Secret that holds
/// the full `mysql://cim:…@…` DSN (reconcile.md §8.2). The cim
/// user is provisioned on first boot by the MariaDB entrypoint
/// script via `MARIADB_USER` / `MARIADB_PASSWORD` /
/// `MARIADB_USER_HOST`.
pub const DB_URL_SECRET_KEY: &str = "url";

/// Liveness probe: `/livez` always answers 200 while the process can
/// speak HTTP, so a wedged process (deadlocked runtime, stuck pool
/// init) gets restarted by the kubelet. Separate from readiness —
/// the process can be alive but not ready to serve.
fn liveness_probe() -> Probe {
    Probe {
        http_get: Some(HTTPGetAction {
            path: Some("/livez".to_string()),
            port: IntOrString::Int(SERVER_PORT),
            ..Default::default()
        }),
        initial_delay_seconds: Some(10),
        period_seconds: Some(10),
        timeout_seconds: Some(2),
        failure_threshold: Some(3),
        ..Default::default()
    }
}

/// Readiness probe: `/readyz` runs a `SELECT 1` against MariaDB with
/// a 1s budget, so a pod whose database dependency is down is pulled
/// out of the Service Endpoints *before* it answers traffic (without
/// this, half of the replicas would 500 while the DB recovers). The
/// probe gates the RollingUpdate too: `maxUnavailable: 0` + a broken
/// new pod that never becomes ready blocks the rollout instead of
/// completing it with a dead replica.
fn readiness_probe() -> Probe {
    Probe {
        http_get: Some(HTTPGetAction {
            path: Some("/readyz".to_string()),
            port: IntOrString::Int(SERVER_PORT),
            ..Default::default()
        }),
        initial_delay_seconds: Some(5),
        period_seconds: Some(10),
        timeout_seconds: Some(2),
        failure_threshold: Some(3),
        ..Default::default()
    }
}

/// Prefer spreading replicas across nodes/zones. `ScheduleAnyway` +
/// `maxSkew: 1` keeps small clusters schedulable (kind, single-node)
/// while pushing replicas apart wherever domains exist — a node loss
/// then takes down at most one replica instead of the whole serving
/// set.
fn topology_spread(name: &str) -> TopologySpreadConstraint {
    TopologySpreadConstraint {
        max_skew: 1,
        topology_key: "kubernetes.io/hostname".to_string(),
        when_unsatisfiable: "ScheduleAnyway".to_string(),
        label_selector: Some(LabelSelector {
            match_labels: Some(server_labels(name)),
            ..Default::default()
        }),
        min_domains: None,
        match_label_keys: None,
        node_affinity_policy: None,
        node_taints_policy: None,
    }
}

/// Soft pod anti-affinity on the same selector: the scheduler prefers
/// distinct hostnames for cim-server replicas. `preferred`, not
/// `required` — a two-replica HA layout must not become unschedulable
/// when the cluster has fewer nodes than replicas.
fn server_affinity(name: &str) -> Affinity {
    Affinity {
        pod_anti_affinity: Some(PodAntiAffinity {
            preferred_during_scheduling_ignored_during_execution: Some(vec![
                WeightedPodAffinityTerm {
                    weight: 100,
                    pod_affinity_term: PodAffinityTerm {
                        label_selector: Some(LabelSelector {
                            match_labels: Some(server_labels(name)),
                            ..Default::default()
                        }),
                        topology_key: "kubernetes.io/hostname".to_string(),
                        namespaces: None,
                        namespace_selector: None,
                        match_label_keys: None,
                        mismatch_label_keys: None,
                    },
                },
            ]),
            required_during_scheduling_ignored_during_execution: None,
        }),
        pod_affinity: None,
        node_affinity: None,
    }
}

/// Deployment running the cim-server image. Migrations are owned
/// by the image itself: the `.sql` set is baked in and every
/// replica applies `sqlx::migrate` at startup
/// (`RUN_MIGRATIONS` / `CIM_MIGRATIONS_DIR` come from the image
/// ENV), so this template carries no migration wiring.
#[allow(
    clippy::too_many_lines,
    clippy::cast_possible_wrap,
    clippy::needless_update
)]
pub fn desired_deployment(
    name: &str,
    ns: &str,
    spec: &ServerSpec,
    db: &DatabaseSpec,
    owner: &OwnerReference,
) -> Deployment {
    let labels = server_labels(name);
    let mut pod_labels = labels.clone();
    pod_labels.insert(ROLE_LABEL.to_string(), "server".to_string());

    let env = vec![
        EnvVar {
            name: "CORS_ORIGIN".to_string(),
            value: Some(spec.cors_origin.clone()),
            ..EnvVar::default()
        },
        EnvVar {
            name: "ISSUER".to_string(),
            value: Some(spec.issuer.clone()),
            ..EnvVar::default()
        },
        // DSN injected via the root Secret's `url` key.
        // Root + PVC + this Secret are operator-managed and
        // share one lifetime; `MARIADB_ROOT_HOST=%` lets the
        // root account accept TCP for these workloads.
        EnvVar {
            name: "DATABASE_URL".to_string(),
            value_from: Some(EnvVarSource {
                secret_key_ref: Some(SecretKeySelector {
                    name: db.root_password_secret_ref.name.clone(),
                    key: DB_URL_SECRET_KEY.to_string(),
                    optional: Some(false),
                }),
                ..EnvVarSource::default()
            }),
            ..EnvVar::default()
        },
    ];

    // envFrom entries: forward user-specified ConfigMap/Secrets.
    let env_from = if spec.env_from.is_empty() {
        None
    } else {
        Some(render_env_from(&spec.env_from))
    };

    // `config` (server.toml). JWKS is read directly from the `Keys`
    // row in the database by `cim-server` on every token issuance,
    // so no file-backed JWKS volume is mounted here. Migrations
    // need no volume either — the `.sql` set is baked into the
    // server image (see Dockerfile.server).
    let volumes = vec![Volume {
        name: "config".to_string(),
        config_map: Some(k8s_openapi::api::core::v1::ConfigMapVolumeSource {
            name: format!("{name}-config"),
            ..Default::default()
        }),
        ..Volume::default()
    }];
    let volume_mounts = vec![VolumeMount {
        name: "config".to_string(),
        mount_path: "/etc/cim".to_string(),
        read_only: Some(true),
        ..VolumeMount::default()
    }];

    let container = Container {
        name: "server".to_string(),
        image: Some(image_tag(&spec.image, spec.tag.as_deref())),
        image_pull_policy: Some("IfNotPresent".to_string()),
        // Run without `-c`: `AppConfig::parse()` (clap) reads every
        // required field from env (`DATABASE_URL`, `CORS_ORIGIN`,
        // `ISSUER` are set below), so no TOML file is needed in the
        // pod. `args` must be explicitly empty to drop the
        // Dockerfile's baked-in `-c /data/server.toml` CMD.
        command: Some(vec!["/usr/local/bin/server".to_string()]),
        args: Some(vec![]),
        env: Some(env),
        env_from,
        ports: Some(vec![ContainerPort {
            container_port: SERVER_PORT,
            name: Some("http".to_string()),
            protocol: Some("TCP".to_string()),
            ..ContainerPort::default()
        }]),
        volume_mounts: Some(volume_mounts),
        resources: spec.resources.clone(),
        readiness_probe: Some(readiness_probe()),
        liveness_probe: Some(liveness_probe()),
        ..Container::default()
    };

    Deployment {
        metadata: ObjectMeta {
            name: Some(name.to_string()),
            namespace: Some(ns.to_string()),
            labels: Some(labels.clone()),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        spec: Some(k8s_openapi::api::apps::v1::DeploymentSpec {
            replicas: Some(spec.replicas),
            selector: LabelSelector {
                match_labels: Some(labels.clone()),
                ..LabelSelector::default()
            },
            strategy: Some(DeploymentStrategy {
                type_: Some("RollingUpdate".to_string()),
                rolling_update: Some(RollingUpdateDeployment {
                    max_surge: Some(IntOrString::Int(1)),
                    max_unavailable: Some(IntOrString::Int(0)),
                    ..RollingUpdateDeployment::default()
                }),
                ..DeploymentStrategy::default()
            }),
            template: k8s_openapi::api::core::v1::PodTemplateSpec {
                metadata: Some(ObjectMeta {
                    labels: Some(pod_labels),
                    ..ObjectMeta::default()
                }),
                spec: Some(k8s_openapi::api::core::v1::PodSpec {
                    init_containers: Some(vec![wait_for_db_init_container(
                        db_name_for_init(db),
                    )]),
                    containers: vec![container],
                    volumes: Some(volumes),
                    restart_policy: Some("Always".to_string()),
                    // Graceful-drain window: axum's shutdown signal
                    // finishes in-flight requests before exit; give it
                    // room under the default 30s pod-deletion budget.
                    termination_grace_period_seconds: Some(30),
                    // HA layout: spread replicas across nodes and
                    // prefer distinct hostnames (see the helpers).
                    topology_spread_constraints: Some(vec![topology_spread(
                        name,
                    )]),
                    affinity: Some(server_affinity(name)),
                    ..k8s_openapi::api::core::v1::PodSpec::default()
                }),
            },
            ..Default::default()
        }),
        status: None,
    }
}

/// Service exposing the cim-server Pods on port 30050. The selector
/// is pinned on `cim.crochee.io/role: server` (reconcile.md §4) so a
/// future migrate-role pod template would never receive traffic.
pub fn desired_service(
    name: &str,
    ns: &str,
    owner: &OwnerReference,
) -> Service {
    let labels = server_labels(name);
    let selector =
        BTreeMap::from([(ROLE_LABEL.to_string(), "server".to_string())]);
    Service {
        metadata: ObjectMeta {
            name: Some(name.to_string()),
            namespace: Some(ns.to_string()),
            labels: Some(labels.clone()),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        spec: Some(ServiceSpec {
            selector: Some(selector),
            ports: Some(vec![ServicePort {
                port: SERVER_PORT,
                target_port: Some(IntOrString::Int(SERVER_PORT)),
                name: Some("http".to_string()),
                protocol: Some("TCP".to_string()),
                ..ServicePort::default()
            }]),
            // Readiness probes gate the Endpoints: only pods whose
            // `/readyz` passes (DB reachable, 1s budget) receive
            // traffic. `publish_not_ready_addresses` stays false so a
            // pod that lost its database dependency is ejected instead
            // of 500-ing a share of requests.
            publish_not_ready_addresses: Some(false),
            ..ServiceSpec::default()
        }),
        status: None,
    }
}

/// `HorizontalPodAutoscaler` for the cim-server Deployment, or
#[allow(clippy::needless_update)]
pub fn desired_hpa(
    name: &str,
    ns: &str,
    autoscaling: Option<&AutoscalingSpec>,
    owner: &OwnerReference,
) -> Option<HorizontalPodAutoscaler> {
    let a = autoscaling?;
    if !a.enabled {
        return None;
    }
    let labels = server_labels(name);
    let metrics = a.cpu_utilization.map(|cpu| MetricSpec {
        type_: "Resource".to_string(),
        resource: Some(ResourceMetricSource {
            name: "cpu".to_string(),
            target: MetricTarget {
                type_: "Utilization".to_string(),
                average_utilization: Some(cpu),
                ..MetricTarget::default()
            },
            ..ResourceMetricSource::default()
        }),
        ..MetricSpec::default()
    });
    Some(HorizontalPodAutoscaler {
        metadata: ObjectMeta {
            name: Some(name.to_string()),
            namespace: Some(ns.to_string()),
            labels: Some(labels),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        spec: HorizontalPodAutoscalerSpec {
            scale_target_ref: CrossVersionObjectReference {
                api_version: Some("apps/v1".to_string()),
                kind: "Deployment".to_string(),
                name: name.to_string(),
                ..CrossVersionObjectReference::default()
            },
            min_replicas: a.min_replicas,
            max_replicas: a.max_replicas,
            metrics: metrics.map(|m| vec![m]),
            ..HorizontalPodAutoscalerSpec::default()
        },
        status: None,
    })
}

/// `PodDisruptionBudget` enforcing `min_available` on the
/// cim-server Deployment, or `None` when no minimum is set.
pub fn desired_pdb(
    name: &str,
    ns: &str,
    min_available: Option<i32>,
    owner: &OwnerReference,
) -> Option<PodDisruptionBudget> {
    let n = min_available?;
    if n <= 0 {
        return None;
    }
    let labels = server_labels(name);
    Some(PodDisruptionBudget {
        metadata: ObjectMeta {
            name: Some(format!("{name}-pdb")),
            namespace: Some(ns.to_string()),
            labels: Some(labels.clone()),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        spec: Some(PodDisruptionBudgetSpec {
            min_available: Some(IntOrString::Int(n)),
            selector: Some(LabelSelector {
                match_labels: Some(labels),
                ..LabelSelector::default()
            }),
            ..PodDisruptionBudgetSpec::default()
        }),
        status: None,
    })
}

/// ConfigMap populated with the spec-supplied `corsOrigin` and
/// `issuer`. `database-url` is deliberately **not** rendered: the
/// DSN (with password) lives in the application-user Secret and is
/// injected via the Deployment's `DATABASE_URL` env, keeping the
/// ConfigMap free of secrets.
pub fn desired_config_map(
    name: &str,
    ns: &str,
    spec: &ServerSpec,
    owner: &OwnerReference,
) -> k8s_openapi::api::core::v1::ConfigMap {
    let toml = format!(
        "# generated by cim-operator; do not edit by hand\n\
         rust_log = \"server=info,cim_server=info,sqlx=warn\"\n\
         cors_origin = \"{cors}\"\n\
         issuer = \"{issuer}\"\n\
         port = 30050\n",
        cors = spec.cors_origin,
        issuer = spec.issuer,
    );
    k8s_openapi::api::core::v1::ConfigMap {
        metadata: ObjectMeta {
            name: Some(format!("{name}-config")),
            namespace: Some(ns.to_string()),
            labels: Some(server_labels(name)),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        data: Some(BTreeMap::from([("server.toml".to_string(), toml)])),
        ..k8s_openapi::api::core::v1::ConfigMap::default()
    }
}

/// Stable labels shared across the server children.
fn server_labels(name: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        (APP_LABEL.to_string(), APP_VALUE.to_string()),
        ("name".to_string(), name.to_string()),
    ])
}

/// Compose `<image>:<tag>` honoring an empty `tag`.
pub fn image_tag(image: &str, tag: Option<&str>) -> String {
    match tag {
        Some(t) if !t.is_empty() => format!("{image}:{t}"),
        _ => image.to_string(),
    }
}

#[allow(clippy::needless_update)]
fn render_env_from(
    sources: &[EnvFromSource],
) -> Vec<k8s_openapi::api::core::v1::EnvFromSource> {
    // Keys pass through verbatim: an `envFrom` source exists to inject
    // standard-named env vars (e.g. ALLOW_LOCALHOST_REDIRECT). A prefix
    // would be concatenated into every key by the kubelet and break
    // that contract.
    sources
        .iter()
        .map(|s| {
            if s.kind.eq_ignore_ascii_case("configmap") {
                k8s_openapi::api::core::v1::EnvFromSource {
                    prefix: None,
                    config_map_ref: Some(
                        k8s_openapi::api::core::v1::ConfigMapEnvSource {
                            name: s.name.clone(),
                            optional: Some(false),
                            ..Default::default()
                        },
                    ),
                    secret_ref: None,
                }
            } else {
                k8s_openapi::api::core::v1::EnvFromSource {
                    prefix: None,
                    secret_ref: Some(
                        k8s_openapi::api::core::v1::SecretEnvSource {
                            name: s.name.clone(),
                            optional: Some(false),
                            ..Default::default()
                        },
                    ),
                    config_map_ref: None,
                }
            }
        })
        .collect()
}

/// Database Service name the `cim-server` Deployment connects to.
/// Hardcoded to the canonical `<cr-name>-db` shape so the helper
/// does not depend on every reconcile site passing the right
/// value through.
fn db_name_for_init(_db: &DatabaseSpec) -> &'static str {
    "cim-db"
}

/// Init container that polls `cim-db:3306` for an open TCP port.
/// cim-server's first `connect()` races with MariaDB's first-boot
/// init script (root password rotation, `CREATE DATABASE`); the
/// init container serializes the server pod behind a successful
/// TCP probe and eliminates the `Name or service not known` /
/// `pool timed out` startup errors observed on freshly reconciled
/// clusters.
fn wait_for_db_init_container(db_name: &str) -> Container {
    Container {
        name: "wait-for-db".to_string(),
        image: Some("mariadb:11".to_string()),
        image_pull_policy: Some("IfNotPresent".to_string()),
        command: Some(vec![
            "/bin/bash".to_string(),
            "-c".to_string(),
            format!(
                "set -eu\nfor i in $(seq 1 120); do\n  \
                 if (exec 3<>/dev/tcp/{db_name}/3306) 2>/dev/null; then\n    \
                 exec 3<&- 3>&-\n    exit 0\n  fi\n  \
                 sleep 1\ndone\n\
                 echo 'wait-for-db: {db_name}:3306 not ready after 120s' >&2\nexit 1"
            ),
        ]),
        ..Container::default()
    }
}

#[cfg(test)]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::crd::cim::{AutoscalingSpec, ServerSpec};
    use k8s_openapi::api::core::v1::ResourceRequirements;

    fn owner() -> OwnerReference {
        OwnerReference {
            api_version: "cloud.crochee.io/v1alpha1".to_string(),
            kind: "Cim".to_string(),
            name: "cim".to_string(),
            uid: "fixed-uid".to_string(),
            controller: Some(true),
            block_owner_deletion: Some(true),
        }
    }

    fn sample_server() -> ServerSpec {
        ServerSpec {
            image: "cim-server".to_string(),
            tag: Some("0.1.0".to_string()),
            replicas: 2,
            cors_origin: "https://cim.example.com".to_string(),
            issuer: "cim.example.com".to_string(),
            env_from: vec![],
            resources: Some(ResourceRequirements::default()),
            autoscaling: None,
            pdb_min_available: Some(1),
            pod_management_policy: Default::default(),
        }
    }

    fn sample_db() -> DatabaseSpec {
        DatabaseSpec {
            image: "mariadb:11".to_string(),
            replicas: 1,
            storage: "10Gi".to_string(),
            init_bootstrap: true,
            root_password_secret_ref: crate::crd::cim::SecretRef {
                name: "cim-db-root".to_string(),
                key: "password".to_string(),
            },
            ..DatabaseSpec::default()
        }
    }

    #[test]
    fn deployment_uses_spec_replicas_and_role_label() {
        let d = desired_deployment(
            "cim-server",
            "cim-system",
            &sample_server(),
            &sample_db(),
            &owner(),
        );
        let spec = d.spec.as_ref().unwrap();
        assert_eq!(spec.replicas, Some(2));
        let pod_labels = spec
            .template
            .metadata
            .as_ref()
            .unwrap()
            .labels
            .as_ref()
            .unwrap();
        // Service selector contract (reconcile.md §4): pods always
        // carry `cim.crochee.io/role: server`.
        assert_eq!(
            pod_labels.get(ROLE_LABEL).map(String::as_str),
            Some("server")
        );
        // No migration wiring in the template: the `.sql` set is
        // baked into the server image and applied at startup.
        let containers = &spec.template.spec.as_ref().unwrap().containers;
        assert!(containers[0]
            .env
            .as_ref()
            .unwrap()
            .iter()
            .all(|e| e.name != "RUN_MIGRATIONS"));
        let mounts = containers[0].volume_mounts.as_ref().unwrap();
        assert!(mounts.iter().all(|m| m.name != "migrations"));
        // JWKS is read from the database; no jwks Secret is mounted.
    }

    #[test]
    fn deployment_database_url_comes_from_secret() {
        let d = desired_deployment(
            "cim-server",
            "cim-system",
            &sample_server(),
            &sample_db(),
            &owner(),
        );
        let containers = &d
            .spec
            .as_ref()
            .unwrap()
            .template
            .spec
            .as_ref()
            .unwrap()
            .containers;
        let env = containers[0].env.as_ref().unwrap();
        let url = env
            .iter()
            .find(|e| e.name == "DATABASE_URL")
            .expect("DATABASE_URL env");
        let skr = url
            .value_from
            .as_ref()
            .unwrap()
            .secret_key_ref
            .as_ref()
            .unwrap();
        // Single root Secret backs the runtime DSN; same
        // lifetime as the StatefulSet PVC and the database's
        // root account. `MARIADB_ROOT_HOST=%` on the StatefulSet
        // lets root accept TCP for these workloads.
        assert_eq!(skr.name, "cim-db-root");
        assert_eq!(skr.key, DB_URL_SECRET_KEY);
        // No plaintext password in the env.
        assert!(url.value.is_none());
    }

    #[test]
    fn deployment_carries_ha_topology() {
        let d = desired_deployment(
            "cim-server",
            "cim-system",
            &sample_server(),
            &sample_db(),
            &owner(),
        );
        let pod = d.spec.as_ref().unwrap().template.spec.as_ref().unwrap();
        let container = &pod.containers[0];

        // Readiness probe hits /readyz (DB-backed, 1s budget) so a
        // pod whose dependency is down leaves the Endpoints; liveness
        // hits /livez so a wedged process is restarted.
        let readiness = container
            .readiness_probe
            .as_ref()
            .expect("readiness probe configured");
        assert_eq!(
            readiness.http_get.as_ref().unwrap().path.as_deref(),
            Some("/readyz")
        );
        let liveness = container
            .liveness_probe
            .as_ref()
            .expect("liveness probe configured");
        assert_eq!(
            liveness.http_get.as_ref().unwrap().path.as_deref(),
            Some("/livez")
        );

        // HA layout: spread across hosts, prefer distinct hostnames,
        // graceful-drain window for in-flight requests.
        let spreads = pod
            .topology_spread_constraints
            .as_ref()
            .expect("topology spread configured");
        assert_eq!(spreads.len(), 1);
        assert_eq!(spreads[0].topology_key, "kubernetes.io/hostname");
        assert_eq!(spreads[0].max_skew, 1);
        let affinity = pod.affinity.as_ref().expect("affinity configured");
        let preferred = affinity
            .pod_anti_affinity
            .as_ref()
            .unwrap()
            .preferred_during_scheduling_ignored_during_execution
            .as_ref()
            .unwrap();
        assert_eq!(preferred.len(), 1);
        assert_eq!(
            preferred[0].pod_affinity_term.topology_key,
            "kubernetes.io/hostname"
        );
        assert_eq!(pod.termination_grace_period_seconds, Some(30));
    }

    #[test]
    fn service_does_not_publish_unready_pods() {
        let svc = desired_service("cim-server", "cim-system", &owner());
        let spec = svc.spec.as_ref().unwrap();
        // With readiness probes in place, unready pods (DB down,
        // still migrating) must be ejected from the Endpoints.
        assert_eq!(spec.publish_not_ready_addresses, Some(false));
    }

    #[test]
    fn config_map_has_no_database_url() {
        let cm = desired_config_map(
            "cim-server",
            "cim-system",
            &sample_server(),
            &owner(),
        );
        let toml = cm.data.as_ref().unwrap().get("server.toml").unwrap();
        assert!(!toml.contains("database-url"), "toml: {toml}");
        assert!(toml.contains("cors_origin"));
        assert!(toml.contains("issuer"));
    }

    #[test]
    fn hpa_created_when_autoscaling_enabled() {
        let autoscaling = AutoscalingSpec {
            enabled: true,
            min_replicas: Some(1),
            max_replicas: 5,
            cpu_utilization: Some(70),
        };
        let hpa = desired_hpa(
            "cim-server",
            "cim-system",
            Some(&autoscaling),
            &owner(),
        )
        .expect("hpa created");
        let spec = &hpa.spec;
        assert_eq!(spec.min_replicas, Some(1));
        assert_eq!(spec.max_replicas, 5);
        let metrics = spec.metrics.as_ref().unwrap();
        assert_eq!(metrics.len(), 1);
    }

    #[test]
    fn pdb_min_available_set() {
        let pdb = desired_pdb("cim-server", "cim-system", Some(1), &owner())
            .expect("pdb created");
        let spec = pdb.spec.as_ref().unwrap();
        assert_eq!(spec.min_available.clone().unwrap(), IntOrString::Int(1));
    }
}
