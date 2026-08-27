//! Pure-function builders for the database (MariaDB) child resources
//! managed by the `Cim` operator.
//!
//! Each builder returns a fully populated `k8s_openapi` value type
//! without touching the cluster — IO lives in
//! [`crate::controllers::database`]. The builders are deliberately
//! stateless and dependency-free so they can be unit-tested in
//! isolation.

use k8s_openapi::api::apps::v1::StatefulSet;
use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::core::v1::{
    Container, EnvVar, EnvVarSource, PersistentVolumeClaim,
    PersistentVolumeClaimSpec, Secret, SecretKeySelector, Service, ServicePort,
    ServiceSpec, Volume, VolumeMount,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{
    LabelSelector, ObjectMeta, OwnerReference,
};
use std::collections::BTreeMap;

use crate::crd::cim::DatabaseSpec;

/// Container image used for the one-shot `CREATE DATABASE` Job. Kept
/// as a constant so the same value is reused for both `image` and the
/// docs reference.
pub const BOOTSTRAP_IMAGE: &str = "mariadb:11";

/// Default PVC size when `DatabaseSpec.storage` is empty.
const DEFAULT_PVC_SIZE: &str = "10Gi";

/// Default database name created by the bootstrap Job. Matches the
/// value `cim-server` connects to.
const DEFAULT_DB_NAME: &str = "cim";

/// Number of characters in the generated MariaDB root password
/// (alphanumeric, base64-encoded into the Secret data map).
const PASSWORD_LEN: usize = 32;
const APP_LABEL: &str = "app";
const APP_VALUE: &str = "cim-db";

/// The headless Service that gives pods DNS records.
pub fn service(name: &str, ns: &str, owner: &OwnerReference) -> Service {
    let labels = db_labels(name);
    Service {
        metadata: ObjectMeta {
            name: Some(name.to_string()),
            namespace: Some(ns.to_string()),
            labels: Some(labels.clone()),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        spec: Some(ServiceSpec {
            cluster_ip: Some("None".to_string()),
            selector: Some(labels),
            ports: Some(vec![ServicePort {
                port: 3306,
                name: Some("mysql".to_string()),
                protocol: Some("TCP".to_string()),
                ..ServicePort::default()
            }]),
            publish_not_ready_addresses: Some(true),
            ..ServiceSpec::default()
        }),
        status: None,
    }
}

/// The StatefulSet that runs `mariadb:<image>` with the root password
/// sourced from a Secret.
#[allow(clippy::too_many_lines)]
pub fn stateful_set(
    name: &str,
    ns: &str,
    db: &DatabaseSpec,
    owner: &OwnerReference,
) -> StatefulSet {
    let labels = db_labels(name);
    let pvc_name = pvc_volume_name(name);
    let container = Container {
        name: "mariadb".to_string(),
        image: Some(db.image.clone()),
        image_pull_policy: Some("IfNotPresent".to_string()),
        env: Some(vec![
            EnvVar {
                name: "MARIADB_ROOT_PASSWORD".to_string(),
                value_from: Some(EnvVarSource {
                    secret_key_ref: Some(SecretKeySelector {
                        name: db.root_password_secret_ref.name.clone(),
                        key: "password".to_string(),
                        optional: Some(false),
                    }),
                    ..EnvVarSource::default()
                }),
                ..EnvVar::default()
            },
            // `MARIADB_ROOT_HOST=%` makes the root account accept
            // TCP logins from cim-server / migrate / key-rotation.
            // The root Secret + the StatefulSet PVC share one
            // lifetime (both GC'd by the operator when the
            // `Cim` CR is removed), so the password stays in
            // sync with the database the entry-point script
            // bootstrapped on first boot.
            EnvVar {
                name: "MARIADB_ROOT_HOST".to_string(),
                value: Some("%".to_string()),
                ..EnvVar::default()
            },
            // Provision the `cim` application user on first boot
            // via the entry-point script. Same Secret — same
            // lifetime — same password.
            EnvVar {
                name: "MARIADB_USER".to_string(),
                value: Some("cim".to_string()),
                ..EnvVar::default()
            },
            EnvVar {
                name: "MARIADB_USER_HOST".to_string(),
                value: Some("%".to_string()),
                ..EnvVar::default()
            },
            EnvVar {
                name: "MARIADB_PASSWORD".to_string(),
                value_from: Some(EnvVarSource {
                    secret_key_ref: Some(SecretKeySelector {
                        name: db.root_password_secret_ref.name.clone(),
                        key: "password".to_string(),
                        optional: Some(false),
                    }),
                    ..EnvVarSource::default()
                }),
                ..EnvVar::default()
            },
            EnvVar {
                name: "MARIADB_DATABASE".to_string(),
                value: Some(DEFAULT_DB_NAME.to_string()),
                ..EnvVar::default()
            },
        ]),
        ports: Some(vec![k8s_openapi::api::core::v1::ContainerPort {
            container_port: 3306,
            name: Some("mysql".to_string()),
            protocol: Some("TCP".to_string()),
            ..k8s_openapi::api::core::v1::ContainerPort::default()
        }]),
        volume_mounts: Some(vec![VolumeMount {
            name: pvc_name.clone(),
            mount_path: "/var/lib/mysql".to_string(),
            ..VolumeMount::default()
        }]),
        resources: db.resources.clone(),
        ..Container::default()
    };
    StatefulSet {
        metadata: ObjectMeta {
            name: Some(name.to_string()),
            namespace: Some(ns.to_string()),
            labels: Some(labels.clone()),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        spec: Some(k8s_openapi::api::apps::v1::StatefulSetSpec {
            service_name: Some(name.to_string()),
            replicas: Some(db.replicas),
            selector: LabelSelector {
                match_labels: Some(labels.clone()),
                ..LabelSelector::default()
            },
            template: k8s_openapi::api::core::v1::PodTemplateSpec {
                metadata: Some(ObjectMeta {
                    labels: Some(labels),
                    ..ObjectMeta::default()
                }),
                spec: Some(k8s_openapi::api::core::v1::PodSpec {
                    containers: vec![container],
                    volumes: Some(vec![Volume {
                        name: pvc_name,
                        persistent_volume_claim: Some(
                            k8s_openapi::api::core::v1::PersistentVolumeClaimVolumeSource {
                                claim_name: pvc_volume_name(name),
                                ..Default::default()
                            },
                        ),
                        ..Volume::default()
                    }]),
                    ..k8s_openapi::api::core::v1::PodSpec::default()
                }),
            },
            volume_claim_templates: Some(vec![pvc_template(name, db)]),
            ..Default::default()
        }),
        status: None,
    }
}

/// The PVC template referenced by `volume_claim_templates` — one
/// disk per StatefulSet pod.
pub fn pvc_template(name: &str, db: &DatabaseSpec) -> PersistentVolumeClaim {
    let size = if db.storage.is_empty() {
        DEFAULT_PVC_SIZE.to_string()
    } else {
        db.storage.clone()
    };
    let requests = BTreeMap::from([(
        "storage".to_string(),
        k8s_openapi::apimachinery::pkg::api::resource::Quantity(size),
    )]);
    PersistentVolumeClaim {
        metadata: ObjectMeta {
            name: Some(pvc_volume_name(name)),
            ..ObjectMeta::default()
        },
        spec: Some(PersistentVolumeClaimSpec {
            access_modes: Some(vec!["ReadWriteOnce".to_string()]),
            storage_class_name: db.storage_class_name.clone(),
            resources: Some(
                k8s_openapi::api::core::v1::VolumeResourceRequirements {
                    requests: Some(requests),
                    ..Default::default()
                },
            ),
            ..PersistentVolumeClaimSpec::default()
        }),
        status: None,
    }
}

/// The MariaDB root-credentials Secret. The caller decides whether
/// to apply it (skip when `spec.rootPasswordSecretRef.name` already
/// refers to a user-provided Secret).
///
/// `data` carries two keys (reconcile.md §8.2):
/// - `password` — the raw root password;
/// - `url` — a full `mysql://` DSN that migrate / rotate / dump /
///   restore Jobs and the cim-server Deployment consume via
///   `secretKeyRef { key: url }`.
///
/// User-supplied root Secrets must contain both keys.
pub fn root_secret(
    db_name: &str,
    secret_ref_name: &str,
    ns: &str,
    owner: &OwnerReference,
) -> Secret {
    let password = generate_password();
    let url = format!(
        "mysql://root:{}@{db_name}.{ns}.svc.cluster.local:3306/{DEFAULT_DB_NAME}",
        password
    );
    let data = BTreeMap::from([
        (
            "password".to_string(),
            k8s_openapi::ByteString(password.into_bytes()),
        ),
        ("url".to_string(), k8s_openapi::ByteString(url.into_bytes())),
    ]);
    Secret {
        metadata: ObjectMeta {
            name: Some(secret_ref_name.to_string()),
            namespace: Some(ns.to_string()),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        type_: Some("Opaque".to_string()),
        data: Some(data),
        ..Secret::default()
    }
}

/// PersistentVolumeClaim `<name>-backup` backing the migration
/// rollback path (reconcile.md §6). Sized from `spec.database.storage`
/// (10Gi default) on the database's storage class.
pub fn backup_pvc(
    name: &str,
    ns: &str,
    db: &DatabaseSpec,
    owner: &OwnerReference,
) -> PersistentVolumeClaim {
    let size = if db.storage.is_empty() {
        DEFAULT_PVC_SIZE.to_string()
    } else {
        db.storage.clone()
    };
    let requests = BTreeMap::from([(
        "storage".to_string(),
        k8s_openapi::apimachinery::pkg::api::resource::Quantity(size),
    )]);
    PersistentVolumeClaim {
        metadata: ObjectMeta {
            name: Some(format!("{name}-backup")),
            namespace: Some(ns.to_string()),
            labels: Some(db_labels(name)),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        spec: Some(PersistentVolumeClaimSpec {
            access_modes: Some(vec!["ReadWriteOnce".to_string()]),
            storage_class_name: db.storage_class_name.clone(),
            resources: Some(
                k8s_openapi::api::core::v1::VolumeResourceRequirements {
                    requests: Some(requests),
                    ..Default::default()
                },
            ),
            ..PersistentVolumeClaimSpec::default()
        }),
        status: None,
    }
}

/// One-shot Job that creates the `cim` database if it doesn't exist.
///
/// `unique_suffix` is appended to the Job name so the controller can
/// detect a re-run on each reconcile cycle (the Job object is
/// otherwise single-shot).
#[allow(clippy::too_many_lines)]
pub fn bootstrap_job(
    name: &str,
    ns: &str,
    _db: &DatabaseSpec,
    root_secret_name: &str,
    unique_suffix: &str,
    owner: &OwnerReference,
) -> Job {
    let mut labels = BTreeMap::<String, String>::new();
    labels.insert("cim.crochee.io/bootstrap".to_string(), "true".to_string());
    labels.insert("app".to_string(), "cim-db-bootstrap".to_string());
    labels.insert("name".to_string(), name.to_string());
    let container = Container {
        name: "bootstrap".to_string(),
        image: Some(BOOTSTRAP_IMAGE.to_string()),
        image_pull_policy: Some("IfNotPresent".to_string()),
        command: Some(vec![
            "bash".to_string(),
            "-c".to_string(),
            format!(
                "mariadb --skip-ssl -h {name} -uroot -p$MARIADB_ROOT_PASSWORD \
                 -e 'CREATE DATABASE IF NOT EXISTS cim'"
            ),
        ]),
        env: Some(vec![EnvVar {
            name: "MARIADB_ROOT_PASSWORD".to_string(),
            value_from: Some(EnvVarSource {
                secret_key_ref: Some(SecretKeySelector {
                    name: root_secret_name.to_string(),
                    // The bootstrap Job needs the raw root password,
                    // not the full DSN (`url` key). The operator's
                    // generated root Secret carries both `password`
                    // and `url` (reconcile.md §8.2).
                    key: "password".to_string(),
                    optional: Some(false),
                }),
                ..EnvVarSource::default()
            }),
            ..EnvVar::default()
        }]),
        ..Container::default()
    };
    let job_name = format!("bootstrap-create-database-{name}-{unique_suffix}");
    Job {
        metadata: ObjectMeta {
            name: Some(job_name),
            namespace: Some(ns.to_string()),
            labels: Some(labels.clone()),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        spec: Some(k8s_openapi::api::batch::v1::JobSpec {
            backoff_limit: Some(2),
            template: k8s_openapi::api::core::v1::PodTemplateSpec {
                metadata: Some(ObjectMeta {
                    labels: Some(labels.clone()),
                    ..ObjectMeta::default()
                }),
                spec: Some(k8s_openapi::api::core::v1::PodSpec {
                    containers: vec![container],
                    restart_policy: Some("OnFailure".to_string()),
                    ..k8s_openapi::api::core::v1::PodSpec::default()
                }),
            },
            ..Default::default()
        }),
        status: None,
    }
}

/// Stable labels shared across the database children.
fn db_labels(name: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        (APP_LABEL.to_string(), APP_VALUE.to_string()),
        ("name".to_string(), name.to_string()),
    ])
}

/// The single PVC name used in the `volume_claim_templates`.
pub fn pvc_volume_name(name: &str) -> String {
    format!("data-{name}-0")
}

/// Cryptographically random alphanumeric password.
fn generate_password() -> String {
    use rand::distr::{Alphanumeric, SampleString};
    Alphanumeric.sample_string(&mut rand::rng(), PASSWORD_LEN)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crd::cim::DatabaseSpec;

    fn sample_db() -> DatabaseSpec {
        DatabaseSpec {
            image: "mariadb:11.4".to_string(),
            replicas: 1,
            storage: "10Gi".to_string(),
            root_password_secret_ref: crate::crd::cim::SecretRef {
                name: "cim-db-root".to_string(),
                key: "password".to_string(),
            },
            ..DatabaseSpec::default()
        }
    }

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

    #[test]
    fn stateful_set_renders_image_and_replicas() {
        let db = DatabaseSpec {
            image: "mariadb:11.4".to_string(),
            replicas: 3,
            ..sample_db()
        };
        let sts = stateful_set("cim-db", "cim-system", &db, &owner());
        assert_eq!(sts.spec.as_ref().unwrap().replicas, Some(3));
        let spec = sts.spec.as_ref().unwrap();
        let containers = &spec.template.spec.as_ref().unwrap().containers;
        assert!(containers[0].image.as_ref().unwrap().contains("mariadb"));
    }

    #[test]
    fn stateful_set_runs_root_with_cim_user_from_same_secret() {
        let sts = stateful_set("cim-db", "cim-system", &sample_db(), &owner());
        let env = sts
            .spec
            .as_ref()
            .unwrap()
            .template
            .spec
            .as_ref()
            .unwrap()
            .containers[0]
            .env
            .as_ref()
            .unwrap()
            .clone();
        let find = |name: &str| -> String {
            env.iter()
                .find(|e| e.name == name)
                .unwrap_or_else(|| panic!("missing env {name}"))
                .value
                .clone()
                .unwrap_or_default()
        };
        // App-user + root share the root Secret — same
        // lifetime as the StatefulSet PVC.
        assert_eq!(find("MARIADB_USER"), "cim");
        assert_eq!(find("MARIADB_USER_HOST"), "%");
        assert_eq!(find("MARIADB_ROOT_HOST"), "%");
        assert_eq!(find("MARIADB_DATABASE"), "cim");
        for var in ["MARIADB_ROOT_PASSWORD", "MARIADB_PASSWORD"] {
            let entry = env.iter().find(|e| e.name == var).expect(var);
            let skr = entry
                .value_from
                .as_ref()
                .unwrap()
                .secret_key_ref
                .as_ref()
                .unwrap();
            assert_eq!(skr.name, "cim-db-root", "{var} secret");
            assert_eq!(skr.key, "password", "{var} key");
        }
    }

    #[test]
    fn service_is_headless() {
        let svc = service("cim-db", "cim-system", &owner());
        let spec = svc.spec.as_ref().unwrap();
        assert_eq!(spec.cluster_ip, Some("None".to_string()));
        assert_eq!(spec.ports.as_ref().unwrap()[0].port, 3306);
    }

    #[test]
    fn root_secret_is_opaque_32byte_password_with_url() {
        let s = root_secret("cim-db", "cim-db-root", "cim-system", &owner());
        assert_eq!(s.type_, Some("Opaque".to_string()));
        let data = s.data.expect("data set");
        let pw = data.get("password").expect("password key");
        // Raw bytes — Kubernetes base64-encodes on the wire.
        assert_eq!(pw.0.len(), 32, "password raw bytes = {}", pw.0.len());
        // The full DSN embeds the password and points at the headless
        // Service DNS name (reconcile.md §8.2).
        let url =
            String::from_utf8(data.get("url").expect("url key").0.clone())
                .expect("url utf8");
        assert!(url.starts_with("mysql://root:"));
        assert!(url.contains("@cim-db.cim-system.svc.cluster.local:3306/cim"));
    }

    #[test]
    fn backup_pvc_uses_db_storage_and_class() {
        let db = DatabaseSpec {
            storage: "20Gi".to_string(),
            storage_class_name: Some("slow".to_string()),
            ..sample_db()
        };
        let pvc = backup_pvc("cim-db", "cim-system", &db, &owner());
        assert_eq!(pvc.metadata.name.as_deref(), Some("cim-db-backup"));
        let spec = pvc.spec.unwrap();
        let reqs = spec.resources.unwrap().requests.unwrap();
        assert_eq!(reqs.get("storage").unwrap().0, "20Gi");
        assert_eq!(spec.storage_class_name.as_deref(), Some("slow"));
    }

    #[test]
    fn pvc_template_uses_default_size_when_blank() {
        let db = DatabaseSpec {
            storage: String::new(),
            ..sample_db()
        };
        let pvc = pvc_template("cim-db", &db);
        let spec = pvc.spec.unwrap();
        let reqs = spec.resources.unwrap().requests.unwrap();
        assert_eq!(reqs.get("storage").unwrap().0, "10Gi");
    }

    #[test]
    fn pvc_template_uses_configured_size() {
        let db = DatabaseSpec {
            storage: "50Gi".to_string(),
            storage_class_name: Some("fast".to_string()),
            ..sample_db()
        };
        let pvc = pvc_template("cim-db", &db);
        let spec = pvc.spec.unwrap();
        let reqs = spec.resources.unwrap().requests.unwrap();
        assert_eq!(reqs.get("storage").unwrap().0, "50Gi");
        assert_eq!(spec.storage_class_name.as_deref(), Some("fast"));
    }

    #[test]
    fn bootstrap_job_uses_mariadb_image_and_secret_ref() {
        let db = sample_db();
        let job = bootstrap_job(
            "cim-db",
            "cim-system",
            &db,
            "cim-db-root",
            "abcd",
            &owner(),
        );
        let container = &job
            .spec
            .as_ref()
            .unwrap()
            .template
            .spec
            .as_ref()
            .unwrap()
            .containers[0];
        assert_eq!(container.image.as_deref(), Some("mariadb:11"));
        let env = container.env.as_ref().unwrap();
        let pwd = env
            .iter()
            .find(|e| e.name == "MARIADB_ROOT_PASSWORD")
            .unwrap();
        let skr = pwd
            .value_from
            .as_ref()
            .unwrap()
            .secret_key_ref
            .as_ref()
            .unwrap();
        assert_eq!(skr.name, "cim-db-root");
        assert_eq!(skr.key, "password");
        assert_eq!(job.spec.as_ref().unwrap().backoff_limit, Some(2));
    }
}
