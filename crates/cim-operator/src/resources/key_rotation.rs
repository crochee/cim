//! Builders for the key rotation child (spec §3.1.keyRotation +
//! reconcile.md §9.8).
//!
//! The rotation `CronJob` runs the `cim-ops` CLI; the CLI connects
//! directly to the database and writes the new signing material to
//! the `key` table. `cim-server` reads that same row on every token
//! request, so no JWKS publish step is required — there is no
//! `/v1/keys` webhook, no ServiceAccount token projection, and no
//! operator-side Secret patch.
//!
//! ```text
//! cim-ops keys rotate    # business-domain write to the `key` table
//! ```
//!
//! A rotation failure does **not** corrupt the previous signing key:
//! the next scheduled run retries, and the `next_rotation` idempotency
//! guard in `KeyRotator::rotate()` keeps a duplicate run from
//! churning the row. We still model the rotation as a per-CR
//! `CronJob` (and a first-reconcile one-shot `Job`) so the operator
//! owns the *scheduling* surface, even though the *effect* is a
//! business-domain operation delegated to `cim-ops`.

use std::collections::BTreeMap;

use k8s_openapi::api::batch::v1::{
    CronJob, CronJobSpec, Job, JobSpec, JobTemplateSpec,
};
use k8s_openapi::api::core::v1::{
    Container, EnvVar, EnvVarSource, ResourceRequirements, SecretKeySelector,
    ServiceAccount,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{
    ObjectMeta, OwnerReference,
};

use crate::crd::cim::{
    ConcurrencyPolicy, DatabaseSpec, KeyRotationSpec, SecretRef,
};
use crate::resources::migration::db_url_secret_ref;

/// Stable name of the ServiceAccount the rotation Pod assumes
/// (per-CR, reconcile.md §11).
pub fn rotate_sa_name(cr_name: &str) -> String {
    format!("{cr_name}-key-rotate")
}

/// Stable CronJob name (per-CR, reconcile.md §11).
pub fn cronjob_name(cr_name: &str) -> String {
    format!("{cr_name}-key-rotate")
}

/// Stable name of the one-shot bootstrap rotation Job. Runs once
/// per CR lifetime so a fresh deployment gets its signing key
/// immediately instead of waiting for the CronJob's first
/// scheduled run.
pub fn initial_job_name(cr_name: &str) -> String {
    format!("{cr_name}-key-rotate-initial")
}

/// One-shot rotation Job that runs the same `keys rotate` +
/// `keys publish` pipeline the CronJob uses. The operator creates
/// it on the first reconcile pass (or whenever no rotation Job has
/// succeeded yet) so `cim-server` can mint tokens right away.
pub fn desired_initial_job(
    cr_name: &str,
    ns: &str,
    _operator_namespace: &str,
    db: &DatabaseSpec,
    ops_image_with_tag: &str,
    owner: &OwnerReference,
) -> Job {
    let name = initial_job_name(cr_name);
    let mut labels = rotation_labels(cr_name);
    // Mirror the CronJob-owned Jobs' label so `observe_history`
    // finds this Job via `job-name=<cronjob>`.
    labels.insert("job-name".to_string(), cronjob_name(cr_name));
    let db_secret = db_url_secret_ref(db);
    let container = Container {
        name: "rotate".to_string(),
        image: Some(ops_image_with_tag.to_string()),
        image_pull_policy: Some("IfNotPresent".to_string()),
        command: Some(vec![
            "/bin/bash".to_string(),
            "-c".to_string(),
            rotate_script(),
        ]),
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
        resources: default_resources(),
        ..Container::default()
    };
    Job {
        metadata: ObjectMeta {
            name: Some(name),
            namespace: Some(ns.to_string()),
            labels: Some(labels),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        spec: Some(JobSpec {
            backoff_limit: Some(1),
            ttl_seconds_after_finished: Some(600),
            template: k8s_openapi::api::core::v1::PodTemplateSpec {
                metadata: Some(ObjectMeta {
                    labels: Some(rotation_labels(cr_name)),
                    ..ObjectMeta::default()
                }),
                spec: Some(k8s_openapi::api::core::v1::PodSpec {
                    service_account_name: Some(rotate_sa_name(cr_name)),
                    automount_service_account_token: Some(false),
                    restart_policy: Some("OnFailure".to_string()),
                    security_context: Some(
                        k8s_openapi::api::core::v1::PodSecurityContext {
                            run_as_non_root: Some(true),
                            run_as_user: Some(65532),
                            run_as_group: Some(65532),
                            fs_group: Some(65532),
                            seccomp_profile: Some(
                                k8s_openapi::api::core::v1::SeccompProfile {
                                    type_: "RuntimeDefault".to_string(),
                                    ..Default::default()
                                },
                            ),
                            ..Default::default()
                        },
                    ),
                    containers: vec![container],
                    ..k8s_openapi::api::core::v1::PodSpec::default()
                }),
            },
            ..Default::default()
        }),
        status: None,
    }
}

/// Multi-line shell script the rotation Pod runs (reconcile.md
/// `key` table; `cim-server` picks it up on its next `/oauth2/token`
/// request, so no follow-up publish step is required.
pub fn rotate_script() -> String {
    "set -euo pipefail\n\
     \x20 cim-ops keys rotate --database-url \"$DATABASE_URL\"\n"
        .to_string()
}

/// `CronJob` rendered from the spec-supplied schedule / concurrency
#[allow(clippy::too_many_lines)]
pub fn desired_cronjob(
    cr_name: &str,
    ns: &str,
    _operator_namespace: &str,
    spec: &KeyRotationSpec,
    db: &DatabaseSpec,
    ops_image_with_tag: &str,
    owner: &OwnerReference,
) -> CronJob {
    let name = cronjob_name(cr_name);
    let labels = rotation_labels(cr_name);
    let concurrency = match spec.concurrency_policy {
        ConcurrencyPolicy::Forbid => "Forbid",
        ConcurrencyPolicy::Allow => "Allow",
        ConcurrencyPolicy::Replace => "Replace",
    };
    let db_secret = db_url_secret_ref(db);
    let container = Container {
        name: "rotate".to_string(),
        image: Some(ops_image_with_tag.to_string()),
        image_pull_policy: Some("IfNotPresent".to_string()),
        command: Some(vec![
            "/bin/bash".to_string(),
            "-c".to_string(),
            rotate_script(),
        ]),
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
        ..Container::default()
    };
    let pod_spec = k8s_openapi::api::core::v1::PodSpec {
        service_account_name: Some(rotate_sa_name(cr_name)),
        automount_service_account_token: Some(false),
        restart_policy: Some("OnFailure".to_string()),
        security_context: Some(
            k8s_openapi::api::core::v1::PodSecurityContext {
                run_as_non_root: Some(true),
                run_as_user: Some(65532),
                run_as_group: Some(65532),
                fs_group: Some(65532),
                seccomp_profile: Some(
                    k8s_openapi::api::core::v1::SeccompProfile {
                        type_: "RuntimeDefault".to_string(),
                        ..Default::default()
                    },
                ),
                ..Default::default()
            },
        ),
        containers: vec![container],
        ..Default::default()
    };
    let job_spec = JobSpec {
        backoff_limit: Some(spec.backoff_limit),
        template: k8s_openapi::api::core::v1::PodTemplateSpec {
            metadata: Some(ObjectMeta {
                labels: Some(labels.clone()),
                ..ObjectMeta::default()
            }),
            spec: Some(pod_spec),
        },
        ..Default::default()
    };
    CronJob {
        metadata: ObjectMeta {
            name: Some(name.clone()),
            namespace: Some(ns.to_string()),
            labels: Some(labels),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        spec: CronJobSpec {
            schedule: spec.schedule.clone(),
            concurrency_policy: Some(concurrency.to_string()),
            suspend: Some(spec.suspend),
            successful_jobs_history_limit: Some(
                spec.successful_jobs_history_limit,
            ),
            failed_jobs_history_limit: Some(spec.failed_jobs_history_limit),
            job_template: JobTemplateSpec {
                metadata: Some(ObjectMeta::default()),
                spec: Some(job_spec),
            },
            ..CronJobSpec::default()
        },
        status: None,
    }
}

/// `ServiceAccount <cr>-key-rotate` — its projected token is what
/// the operator's `/v1/keys` endpoint authenticates via
/// `TokenReview`.
pub fn desired_service_account(
    cr_name: &str,
    ns: &str,
    owner: &OwnerReference,
) -> ServiceAccount {
    ServiceAccount {
        metadata: ObjectMeta {
            name: Some(rotate_sa_name(cr_name)),
            namespace: Some(ns.to_string()),
            labels: Some(rotation_labels(cr_name)),
            owner_references: Some(vec![owner.clone()]),
            ..ObjectMeta::default()
        },
        automount_service_account_token: Some(true),
        ..ServiceAccount::default()
    }
}

fn default_resources() -> Option<ResourceRequirements> {
    Some(ResourceRequirements::default())
}

fn rotation_labels(cr_name: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("app".to_string(), "cim-key-rotate".to_string()),
        ("name".to_string(), cr_name.to_string()),
    ])
}

/// The SecretRef whose `url` key carries the DSN for the rotation
/// Job. Kept as a helper so callers do not need `DatabaseSpec`.
pub fn rotation_db_secret(db: &DatabaseSpec) -> SecretRef {
    db_url_secret_ref(db)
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

    fn sample() -> KeyRotationSpec {
        KeyRotationSpec {
            enabled: true,
            schedule: "0 2 * * *".to_string(),
            rotation_frequency_seconds: 86_400,
            keep_seconds: 604_800,
            backoff_limit: 3,
            concurrency_policy: ConcurrencyPolicy::Forbid,
            successful_jobs_history_limit: 3,
            failed_jobs_history_limit: 3,
            suspend: false,
            ..KeyRotationSpec::default()
        }
    }

    fn sample_db() -> DatabaseSpec {
        DatabaseSpec {
            image: "mariadb:11".to_string(),
            replicas: 1,
            storage: "10Gi".to_string(),
            root_password_secret_ref: SecretRef {
                name: "cim-db-root".to_string(),
                key: "url".to_string(),
            },
            ..DatabaseSpec::default()
        }
    }

    #[test]
    fn cronjob_passes_through_schedule_and_concurrency_policy() {
        let spec = sample();
        let cj = desired_cronjob(
            "cim",
            "cim-system",
            "cim-system",
            &spec,
            &sample_db(),
            "cim-ops:0.1.0",
            &owner(),
        );
        assert_eq!(cj.metadata.name.as_deref(), Some("cim-key-rotate"));
        let sj = &cj.spec;
        assert_eq!(sj.schedule, "0 2 * * *");
        assert_eq!(sj.concurrency_policy.as_deref(), Some("Forbid"));
        let job_spec = sj.job_template.spec.as_ref().unwrap();
        assert_eq!(job_spec.backoff_limit, Some(3));
        // Rotation pod runs cim-ops via direct DB connection. No
        // operator endpoint is touched, so neither OPERATOR_URL nor
        // SA_TOKEN_PATH should be set; the SA token should not be
        // mounted.
        let pod = &job_spec.template.spec.as_ref().unwrap();
        assert_eq!(pod.service_account_name.as_deref(), Some("cim-key-rotate"));
        assert_eq!(pod.automount_service_account_token, Some(false));
        let env = &pod.containers[0].env.as_ref().unwrap();
        assert!(env.iter().all(|e| e.name != "OPERATOR_URL"));
        assert!(env.iter().all(|e| e.name != "SA_TOKEN_PATH"));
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
    }

    #[test]
    fn script_runs_only_keys_rotate() {
        let s = rotate_script();
        assert!(s.contains("keys rotate"));
        assert!(!s.contains("keys publish"));
        assert!(!s.contains("OPERATOR_URL"));
        assert!(!s.contains("SA_TOKEN_PATH"));
    }

    #[test]
    fn names_are_per_cr() {
        assert_eq!(rotate_sa_name("cim"), "cim-key-rotate");
        assert_eq!(cronjob_name("cim2"), "cim2-key-rotate");
        assert_eq!(initial_job_name("cim"), "cim-key-rotate-initial");
    }

    #[test]
    fn initial_job_carries_job_name_label_and_rotation_env() {
        let job = desired_initial_job(
            "cim",
            "cim-system",
            "cim-system",
            &sample_db(),
            "cim-ops:0.1.0",
            &owner(),
        );
        assert_eq!(
            job.metadata.name.as_deref(),
            Some("cim-key-rotate-initial")
        );
        let labels = job.metadata.labels.as_ref().unwrap();
        assert_eq!(
            labels.get("job-name").map(String::as_str),
            Some("cim-key-rotate")
        );
        let pod = &job.spec.as_ref().unwrap().template.spec.as_ref().unwrap();
        assert_eq!(pod.service_account_name.as_deref(), Some("cim-key-rotate"));
        assert_eq!(pod.automount_service_account_token, Some(false));
        let env = &pod.containers[0].env.as_ref().unwrap();
        assert!(env.iter().all(|e| e.name != "OPERATOR_URL"));
        assert!(env.iter().all(|e| e.name != "SA_TOKEN_PATH"));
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
    }
}
