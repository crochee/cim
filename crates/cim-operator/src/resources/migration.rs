//! Builders for the migration lifecycle children (reconcile.md §7–§9).
//!
//! The migration path is **Job-based** (reconcile.md §1 decision 5):
//! the operator renders `ConfigMap <cr>-cim-migrate-files` from its
//! embedded `cim-storage` migration set, then drives a one-shot Job
//! running the `cim-ops` CLI (`cim-ops migrate up`) when the
//! ConfigMap's `cim.crochee.io/migrate-version` annotation does not
//! match `status.database.migratedVersion`. `cim-server` carries zero
//! migration code and its Deployment is never modified by the
//! migration path (reconcile.md §8.4).
//!
//! Rollback (reconcile.md §9.4–§9.6) is a `mariadb-dump` backup Job
//! followed by a `mariadb` restore Job, both backed by the
//! `<cr>-db-backup` PVC.

use std::collections::BTreeMap;

use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::core::v1::{
    ConfigMap, Container, EnvVar, EnvVarSource,
    PersistentVolumeClaimVolumeSource, SecretKeySelector, ServiceAccount,
    Volume, VolumeMount,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{
    ObjectMeta, OwnerReference,
};

use crate::crd::cim::{DatabaseSpec, MigrationSpec, SecretRef};
use crate::resources::server::image_tag;

/// Annotation key carrying the migration version currently mounted in
/// the migration ConfigMap (reconcile.md §7).
pub const MIGRATE_VERSION_ANNOTATION: &str = "cim.crochee.io/migrate-version";

/// Label marking a one-shot Job as a migration driver.
pub const MIGRATE_JOB_LABEL: &str = "cim.crochee.io/migrate";

/// Label marking a Job as a rollback backup / restore driver.
pub const ROLLBACK_JOB_LABEL: &str = "cim.crochee.io/rollback";

/// Name of the migration ServiceAccount (per-CR, reconcile.md §8.2).
pub fn migrate_sa_name(cr_name: &str) -> String {
    format!("{cr_name}-migrate")
}

/// Name of the migration ConfigMap (`<cr.name>-cim-migrate-files`).
pub fn migrate_cm_name(cr_name: &str) -> String {
    format!("{cr_name}-cim-migrate-files")
}

/// The ConfigMap the cim-ops migrate Job mounts at
/// `/etc/cim/migrations`. `data` keys are the `.sql` filenames and
/// the annotation carries the version the operator compares against
/// `status.database.migratedVersion`.
///
/// The version is the **max embedded sqlx version** (14-digit
/// `YYYYMMDDhhmmss`), not a separate 16-digit counter: reconcile.md
/// §8.3 step 2 requires `SELECT MAX(version) FROM _cim_migrations`
/// to equal `cm_version`, so both must live in the same number
/// space. The annotation is monotonic because sqlx versions are.
pub fn desired_migration_config_map(
    cr_name: &str,
    ns: &str,
    owner: &OwnerReference,
    version_override: Option<&str>,
) -> ConfigMap {
    let version = version_override
        .map(str::to_string)
        .unwrap_or_else(|| crate::migrations::MAX_VERSION.to_string());
    let mut data = BTreeMap::new();
    for (name, content) in crate::migrations::MIGRATION_FILES {
        data.insert(name.to_string(), content.to_string());
    }
    ConfigMap {
        metadata: ObjectMeta {
            name: Some(migrate_cm_name(cr_name)),
            namespace: Some(ns.to_string()),
            labels: Some(BTreeMap::from([
                ("app".to_string(), "cim-migrate-files".to_string()),
                ("name".to_string(), cr_name.to_string()),
            ])),
            annotations: Some(BTreeMap::from([(
                MIGRATE_VERSION_ANNOTATION.to_string(),
                version,
            )])),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        data: Some(data),
        ..ConfigMap::default()
    }
}

/// The ServiceAccount the migrate / backup / restore Jobs run under.
/// `automountServiceAccountToken: false` — these Jobs never talk to
/// the Kubernetes API.
pub fn migrate_sa(
    cr_name: &str,
    ns: &str,
    owner: &OwnerReference,
) -> ServiceAccount {
    ServiceAccount {
        metadata: ObjectMeta {
            name: Some(migrate_sa_name(cr_name)),
            namespace: Some(ns.to_string()),
            labels: Some(BTreeMap::from([
                ("app".to_string(), "cim-migrate".to_string()),
                ("name".to_string(), cr_name.to_string()),
            ])),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        automount_service_account_token: Some(false),
        ..ServiceAccount::default()
    }
}

/// One-shot migration Job (reconcile.md §8.2). `backoffLimit: 0` is
/// critical: a pre-check failure or DDL failure must not silently
/// retry — the operator decides whether to re-render.
pub fn migrate_job(
    cr_name: &str,
    ns: &str,
    cm_version: &str,
    db_secret: &SecretRef,
    ops_image: &str,
    spec: &MigrationSpec,
    owner: &OwnerReference,
) -> Job {
    let job_name = format!("{cr_name}-migrate-{cm_version}");
    let cm_name = migrate_cm_name(cr_name);
    let sa_name = migrate_sa_name(cr_name);
    let mut labels = job_labels(cr_name, cm_version);
    labels.insert(MIGRATE_JOB_LABEL.to_string(), cm_version.to_string());

    let script = "set -euo pipefail\n\
         cim-ops migrate up \\\n\
         \x20 --database-url \"$DATABASE_URL\" \\\n\
         \x20 --migrations-dir /etc/cim/migrations\n"
        .to_string();

    let container = Container {
        name: "migrate".to_string(),
        image: Some(ops_image.to_string()),
        image_pull_policy: Some("IfNotPresent".to_string()),
        command: Some(vec!["/bin/bash".to_string(), "-c".to_string(), script]),
        env: Some(vec![
            EnvVar {
                name: "DATABASE_URL".to_string(),
                value_from: Some(EnvVarSource {
                    secret_key_ref: Some(SecretKeySelector {
                        name: db_secret.name.clone(),
                        key: db_secret.key.clone(),
                        optional: Some(false),
                    }),
                    ..EnvVarSource::default()
                }),
                ..EnvVar::default()
            },
            EnvVar {
                name: "MIGRATE_TARGET_VERSION".to_string(),
                value: Some(cm_version.to_string()),
                ..EnvVar::default()
            },
            EnvVar {
                name: "RUST_LOG".to_string(),
                value: Some("info".to_string()),
                ..EnvVar::default()
            },
        ]),
        resources: Some(migrate_resources()),
        security_context: Some(migrate_security_context()),
        volume_mounts: Some(vec![VolumeMount {
            name: "migrations".to_string(),
            mount_path: "/etc/cim/migrations".to_string(),
            read_only: Some(true),
            ..VolumeMount::default()
        }]),
        ..Container::default()
    };

    Job {
        metadata: ObjectMeta {
            name: Some(job_name),
            namespace: Some(ns.to_string()),
            labels: Some(labels),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        spec: Some(k8s_openapi::api::batch::v1::JobSpec {
            backoff_limit: Some(0),
            ttl_seconds_after_finished: Some(600),
            active_deadline_seconds: Some(nonzero(spec.timeout_seconds, 300)),
            template: k8s_openapi::api::core::v1::PodTemplateSpec {
                metadata: Some(ObjectMeta {
                    labels: Some(job_pod_labels(cr_name, cm_version)),
                    ..ObjectMeta::default()
                }),
                spec: Some(k8s_openapi::api::core::v1::PodSpec {
                    service_account_name: Some(sa_name),
                    automount_service_account_token: Some(false),
                    restart_policy: Some("Never".to_string()),
                    security_context: Some(
                        k8s_openapi::api::core::v1::PodSecurityContext {
                            run_as_non_root: Some(true),
                            run_as_user: Some(65532),
                            run_as_group: Some(65532),
                            seccomp_profile: Some(
                                k8s_openapi::api::core::v1::SeccompProfile {
                                    type_: "RuntimeDefault".to_string(),
                                    ..Default::default()
                                },
                            ),
                            ..Default::default()
                        },
                    ),
                    init_containers: Some(vec![wait_for_db_init_container(
                        ops_image,
                    )]),
                    containers: vec![container],
                    volumes: Some(vec![Volume {
                        name: "migrations".to_string(),
                        config_map: Some(
                            k8s_openapi::api::core::v1::ConfigMapVolumeSource {
                                name: cm_name,
                                ..Default::default()
                            },
                        ),
                        ..Volume::default()
                    }]),
                    ..k8s_openapi::api::core::v1::PodSpec::default()
                }),
            },
            ..Default::default()
        }),
        status: None,
    }
}

/// Rollback step 1 — `mariadb-dump` into the backup PVC
/// (reconcile.md §9.4).
pub fn backup_job(
    cr_name: &str,
    ns: &str,
    suffix: &str,
    db_secret: &SecretRef,
    ops_image: &str,
    spec: &MigrationSpec,
    owner: &OwnerReference,
) -> Job {
    let job_name = format!("{cr_name}-db-backup-pre-migrate-{suffix}");
    let mut labels = job_labels(cr_name, "backup");
    labels.insert(ROLLBACK_JOB_LABEL.to_string(), "backup".to_string());
    let sa_name = migrate_sa_name(cr_name);

    let script = "set -euo pipefail\n\
         cim-ops db dump \\\n\
         \x20 --database-url \"$DATABASE_URL\" \\\n\
         \x20 --out /backup/pre-migrate.sql\n"
        .to_string();

    let container = Container {
        name: "backup".to_string(),
        image: Some(ops_image.to_string()),
        image_pull_policy: Some("IfNotPresent".to_string()),
        command: Some(vec!["/bin/bash".to_string(), "-c".to_string(), script]),
        env: Some(vec![EnvVar {
            name: "DATABASE_URL".to_string(),
            value_from: Some(EnvVarSource {
                secret_key_ref: Some(SecretKeySelector {
                    name: db_secret.name.clone(),
                    key: db_secret.key.clone(),
                    optional: Some(false),
                }),
                ..EnvVarSource::default()
            }),
            ..EnvVar::default()
        }]),
        resources: Some(migrate_resources()),
        security_context: Some(migrate_security_context()),
        volume_mounts: Some(vec![VolumeMount {
            name: "backup".to_string(),
            mount_path: "/backup".to_string(),
            read_only: Some(false),
            ..VolumeMount::default()
        }]),
        ..Container::default()
    };

    Job {
        metadata: ObjectMeta {
            name: Some(job_name),
            namespace: Some(ns.to_string()),
            labels: Some(labels),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        spec: Some(k8s_openapi::api::batch::v1::JobSpec {
            backoff_limit: Some(0),
            ttl_seconds_after_finished: Some(86400),
            active_deadline_seconds: Some(nonzero(spec.timeout_seconds, 300)),
            template: k8s_openapi::api::core::v1::PodTemplateSpec {
                metadata: Some(ObjectMeta {
                    labels: Some(job_pod_labels(cr_name, "backup")),
                    ..ObjectMeta::default()
                }),
                spec: Some(k8s_openapi::api::core::v1::PodSpec {
                    service_account_name: Some(sa_name),
                    automount_service_account_token: Some(false),
                    restart_policy: Some("Never".to_string()),
                    containers: vec![container],
                    volumes: Some(vec![Volume {
                        name: "backup".to_string(),
                        persistent_volume_claim: Some(
                            PersistentVolumeClaimVolumeSource {
                                claim_name: format!("{cr_name}-db-backup"),
                                ..Default::default()
                            },
                        ),
                        ..Volume::default()
                    }]),
                    ..k8s_openapi::api::core::v1::PodSpec::default()
                }),
            },
            ..Default::default()
        }),
        status: None,
    }
}

/// Rollback step 2 — restore the dump into the database
/// (reconcile.md §9.5).
pub fn restore_job(
    cr_name: &str,
    ns: &str,
    suffix: &str,
    db_secret: &SecretRef,
    ops_image: &str,
    spec: &MigrationSpec,
    owner: &OwnerReference,
) -> Job {
    let job_name = format!("{cr_name}-db-restore-pre-migrate-{suffix}");
    let mut labels = job_labels(cr_name, "restore");
    labels.insert(ROLLBACK_JOB_LABEL.to_string(), "restore".to_string());
    let sa_name = migrate_sa_name(cr_name);

    let script = "set -euo pipefail\n\
         cim-ops db restore \\\n\
         \x20 --database-url \"$DATABASE_URL\" \\\n\
         \x20 --in /backup/pre-migrate.sql\n"
        .to_string();

    let container = Container {
        name: "restore".to_string(),
        image: Some(ops_image.to_string()),
        image_pull_policy: Some("IfNotPresent".to_string()),
        command: Some(vec!["/bin/bash".to_string(), "-c".to_string(), script]),
        env: Some(vec![EnvVar {
            name: "DATABASE_URL".to_string(),
            value_from: Some(EnvVarSource {
                secret_key_ref: Some(SecretKeySelector {
                    name: db_secret.name.clone(),
                    key: db_secret.key.clone(),
                    optional: Some(false),
                }),
                ..EnvVarSource::default()
            }),
            ..EnvVar::default()
        }]),
        resources: Some(migrate_resources()),
        security_context: Some(migrate_security_context()),
        volume_mounts: Some(vec![VolumeMount {
            name: "backup".to_string(),
            mount_path: "/backup".to_string(),
            read_only: Some(true),
            ..VolumeMount::default()
        }]),
        ..Container::default()
    };

    Job {
        metadata: ObjectMeta {
            name: Some(job_name),
            namespace: Some(ns.to_string()),
            labels: Some(labels),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        spec: Some(k8s_openapi::api::batch::v1::JobSpec {
            backoff_limit: Some(0),
            ttl_seconds_after_finished: Some(300),
            active_deadline_seconds: Some(nonzero(spec.timeout_seconds, 300)),
            template: k8s_openapi::api::core::v1::PodTemplateSpec {
                metadata: Some(ObjectMeta {
                    labels: Some(job_pod_labels(cr_name, "restore")),
                    ..ObjectMeta::default()
                }),
                spec: Some(k8s_openapi::api::core::v1::PodSpec {
                    service_account_name: Some(sa_name),
                    automount_service_account_token: Some(false),
                    restart_policy: Some("Never".to_string()),
                    containers: vec![container],
                    volumes: Some(vec![Volume {
                        name: "backup".to_string(),
                        persistent_volume_claim: Some(
                            PersistentVolumeClaimVolumeSource {
                                claim_name: format!("{cr_name}-db-backup"),
                                ..Default::default()
                            },
                        ),
                        ..Volume::default()
                    }]),
                    ..k8s_openapi::api::core::v1::PodSpec::default()
                }),
            },
            ..Default::default()
        }),
        status: None,
    }
}

/// Derive the `cim-ops` image reference from the server image by
/// swapping the `cim-server` basename for `cim-ops` and reusing the
/// spec tag (reconcile.md §8.2 renders `image: cim-ops:tag`; the CRD
/// has no separate ops-image field, so the operator assumes the two
/// images share a registry + tag).
pub fn ops_image(server_image: &str, server_tag: Option<&str>) -> String {
    let (registry, _) =
        server_image.rsplit_once('/').unwrap_or(("", server_image));
    let base = if registry.is_empty() {
        "cim-ops".to_string()
    } else {
        format!("{registry}/cim-ops")
    };
    image_tag(&base, server_tag)
}

fn job_labels(cr_name: &str, version: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("app".to_string(), "cim-migrate".to_string()),
        ("name".to_string(), cr_name.to_string()),
        ("version".to_string(), version.to_string()),
    ])
}

fn job_pod_labels(cr_name: &str, version: &str) -> BTreeMap<String, String> {
    job_labels(cr_name, version)
}

fn migrate_resources() -> k8s_openapi::api::core::v1::ResourceRequirements {
    // reconcile.md §8.2 defaults.
    let quantity = |s: &str| {
        k8s_openapi::apimachinery::pkg::api::resource::Quantity(s.to_string())
    };
    k8s_openapi::api::core::v1::ResourceRequirements {
        requests: Some(BTreeMap::from([
            ("cpu".to_string(), quantity("100m")),
            ("memory".to_string(), quantity("128Mi")),
        ])),
        limits: Some(BTreeMap::from([
            ("cpu".to_string(), quantity("500m")),
            ("memory".to_string(), quantity("256Mi")),
        ])),
        ..Default::default()
    }
}

fn migrate_security_context() -> k8s_openapi::api::core::v1::SecurityContext {
    k8s_openapi::api::core::v1::SecurityContext {
        allow_privilege_escalation: Some(false),
        read_only_root_filesystem: Some(true),
        capabilities: Some(k8s_openapi::api::core::v1::Capabilities {
            drop: Some(vec!["ALL".to_string()]),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn nonzero(v: i32, fallback: i32) -> i64 {
    if v > 0 {
        i64::from(v)
    } else {
        i64::from(fallback)
    }
}

/// Init container that polls `cim-db:3306` for an open TCP port.
/// The migration Job's `cim-ops migrate up` connects to the
/// database the moment the container starts; if the headless
/// `cim-db` Service's only endpoint is still a pod in
/// `ContainerCreating`, the connect fails with `Name or service
/// not known` (no A/AAAA yet) or `pool timed out` (pod IP
/// unreachable). The init container serializes the Job behind a
/// successful TCP probe, eliminating both failure modes.
///
/// Reuses the `cim-ops` image so the container inherits the
/// bash + /dev/tcp probe without adding a second image to the
/// deployable set; the non-root security context inherited from
/// the Pod spec is honored.
fn wait_for_db_init_container(ops_image: &str) -> Container {
    Container {
        name: "wait-for-db".to_string(),
        image: Some(ops_image.to_string()),
        image_pull_policy: Some("IfNotPresent".to_string()),
        command: Some(vec![
            "/bin/bash".to_string(),
            "-c".to_string(),
            "set -eu\n\
             for i in $(seq 1 120); do\n  \
             if (exec 3<>/dev/tcp/cim-db/3306) 2>/dev/null; then\n    \
             exec 3<&- 3>&-\n    exit 0\n  fi\n  \
             sleep 1\ndone\n\
             echo 'wait-for-db: cim-db:3306 not ready after 120s' >&2\n\
             exit 1"
                .to_string(),
        ]),
        security_context: Some(migrate_security_context()),
        ..Container::default()
    }
}

/// Database spec helper: the SecretRef the migrate/backup/restore
/// Jobs read `DATABASE_URL` from (the root credentials Secret's
/// `url` key — reconcile.md §8.2). The root Secret + PVC +
/// runtime Secret references share one lifetime: all operator-
/// managed, all GC'd when the `Cim` CR is removed. The
/// `MARIADB_ROOT_HOST=%` env on the cim-db StatefulSet lets
/// the root account accept TCP logins from these workloads.
pub fn db_url_secret_ref(db: &DatabaseSpec) -> SecretRef {
    SecretRef {
        name: db.root_password_secret_ref.name.clone(),
        key: "url".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crd::cim::SecretRef;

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

    fn sample_spec() -> MigrationSpec {
        MigrationSpec {
            enabled: true,
            source_config_map_ref: Default::default(),
            auto_rollback: false,
            destructive: false,
            attempts_before_failing: 1,
            timeout_seconds: 300,
            scheduling_window_seconds: 0,
        }
    }

    fn db_secret() -> SecretRef {
        SecretRef {
            name: "cim-db-root".to_string(),
            key: "url".to_string(),
        }
    }

    #[test]
    fn cm_carries_migrate_version_annotation_and_files() {
        let cm = desired_migration_config_map(
            "cim",
            "cim-system",
            &owner(),
            Some("20260824000001"),
        );
        assert_eq!(cm.metadata.name.as_deref(), Some("cim-cim-migrate-files"));
        let annotations = cm.metadata.annotations.as_ref().unwrap();
        assert_eq!(
            annotations.get(MIGRATE_VERSION_ANNOTATION).unwrap(),
            "20260824000001"
        );
        let data = cm.data.as_ref().unwrap();
        // The embedded set is generated from
        // crates/cim-storage/migrations (currently the squashed
        // init pair); every embedded file must land in the
        // ConfigMap the migrate Job mounts.
        for (name, _) in crate::migrations::MIGRATION_FILES {
            assert!(data.contains_key(*name), "missing {name}");
        }
        assert!(data.contains_key("20240108014631_init.up.sql"));
        assert!(data.contains_key("20240108014631_init.down.sql"));
        assert_eq!(data.len(), crate::migrations::MIGRATION_FILES.len());
    }

    #[test]
    fn migrate_job_has_zero_backoff_and_deadline() {
        let spec = sample_spec();
        let job = migrate_job(
            "cim",
            "cim-system",
            "20260824000001",
            &db_secret(),
            "cim-ops:0.1.0",
            &spec,
            &owner(),
        );
        assert_eq!(
            job.metadata.name.as_deref(),
            Some("cim-migrate-20260824000001")
        );
        let js = job.spec.as_ref().unwrap();
        assert_eq!(js.backoff_limit, Some(0));
        assert_eq!(js.ttl_seconds_after_finished, Some(600));
        assert_eq!(js.active_deadline_seconds, Some(300));
        let pod = &js.template.spec.as_ref().unwrap();
        assert_eq!(pod.restart_policy.as_deref(), Some("Never"));
        assert_eq!(pod.service_account_name.as_deref(), Some("cim-migrate"));
        let container = &pod.containers[0];
        let env = container.env.as_ref().unwrap();
        let url = env.iter().find(|e| e.name == "DATABASE_URL").unwrap();
        let skr = url
            .value_from
            .as_ref()
            .unwrap()
            .secret_key_ref
            .as_ref()
            .unwrap();
        assert_eq!(skr.name, "cim-db-root");
        assert_eq!(skr.key, "url");
        let target = env
            .iter()
            .find(|e| e.name == "MIGRATE_TARGET_VERSION")
            .unwrap();
        assert_eq!(target.value.as_deref(), Some("20260824000001"));
        // The migrations ConfigMap is mounted read-only.
        let mount = &container.volume_mounts.as_ref().unwrap()[0];
        assert_eq!(mount.mount_path, "/etc/cim/migrations");
        assert_eq!(mount.read_only, Some(true));
    }

    #[test]
    fn backup_and_restore_jobs_mount_backup_pvc() {
        let spec = sample_spec();
        let b = backup_job(
            "cim",
            "cim-system",
            "abc123",
            &db_secret(),
            "cim-ops:0.1.0",
            &spec,
            &owner(),
        );
        assert!(b
            .metadata
            .name
            .as_deref()
            .unwrap()
            .contains("db-backup-pre-migrate"));
        let bvol = &b
            .spec
            .as_ref()
            .unwrap()
            .template
            .spec
            .as_ref()
            .unwrap()
            .volumes
            .as_ref()
            .unwrap()[0];
        assert_eq!(
            bvol.persistent_volume_claim.as_ref().unwrap().claim_name,
            "cim-db-backup"
        );
        let r = restore_job(
            "cim",
            "cim-system",
            "abc123",
            &db_secret(),
            "cim-ops:0.1.0",
            &spec,
            &owner(),
        );
        assert!(r
            .metadata
            .name
            .as_deref()
            .unwrap()
            .contains("db-restore-pre-migrate"));
        assert_eq!(
            r.spec.as_ref().unwrap().ttl_seconds_after_finished,
            Some(300)
        );
    }

    #[test]
    fn ops_image_swaps_basename_and_keeps_tag() {
        assert_eq!(ops_image("cim-server", Some("0.1.0")), "cim-ops:0.1.0");
        assert_eq!(
            ops_image("registry.example.com/cim-server", Some("0.1.0")),
            "registry.example.com/cim-ops:0.1.0"
        );
        assert_eq!(ops_image("cim-server", None), "cim-ops");
    }
}
