//! Key rotation child reconciler (spec §3.1.keyRotation +
//! reconcile.md §9.8).

use std::time::Duration;

use anyhow::{Context as _, Result};
use k8s_openapi::api::batch::v1::{CronJob, Job};
use k8s_openapi::api::core::v1::ServiceAccount;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;
use kube::api::Api;
use kube::runtime::reflector::ObjectRef;
use tracing::{debug, info, warn};

use crate::apply;
use crate::crd::cim::{DatabaseSpec, KeyRotationSpec, ServerSpec};
use crate::resources::key_rotation as kr_res;
use crate::resources::migration::ops_image;
use crate::status::{
    CimCondition, ConditionStatus, ConditionType, KeyRotationStatus,
};

pub const KEY_ROTATION_POLL_INTERVAL: Duration = Duration::from_secs(30);

/// Outcome of the key rotation reconcile pass.
pub struct KeyRotationOutcome {
    pub condition: CimCondition,
    pub status: KeyRotationStatus,
}

pub struct Controller {
    pub client: kube::Client,
    pub state: std::sync::Arc<crate::state::State>,
}
impl Controller {
    #[allow(clippy::too_many_arguments)]
    pub async fn reconcile(
        &self,
        owner: &OwnerReference,
        cr_name: &str,
        ns: &str,
        operator_namespace: &str,
        spec: &KeyRotationSpec,
        db: &DatabaseSpec,
        server: &ServerSpec,
        db_ready: bool,
    ) -> Result<KeyRotationOutcome> {
        if !spec.enabled {
            debug!(cim = cr_name, ns, "key rotation disabled — skipping");
            return Ok(KeyRotationOutcome {
                condition: CimCondition::now(
                    ConditionType::KeyRotationConfigured,
                    ConditionStatus::True,
                    "Disabled",
                    "keyRotation.enabled=false",
                ),
                status: KeyRotationStatus::default(),
            });
        }
        info!(cim = cr_name, ns, "reconciling key rotation CronJob");
        let sa_api: Api<ServiceAccount> =
            Api::namespaced(self.client.clone(), ns);
        apply::apply(
            &sa_api,
            &kr_res::rotate_sa_name(cr_name),
            &kr_res::desired_service_account(cr_name, ns, owner),
        )
        .await
        .context("ServiceAccount apply failed")?;

        let desired_ops_image = ops_image(&server.image, server.tag.as_deref());
        let cronjob = kr_res::desired_cronjob(
            cr_name,
            ns,
            operator_namespace,
            spec,
            db,
            &desired_ops_image,
            owner,
        );
        let cj_api: Api<CronJob> = Api::namespaced(self.client.clone(), ns);
        apply::apply(&cj_api, &kr_res::cronjob_name(cr_name), &cronjob)
            .await
            .context("CronJob apply failed")?;

        // Bootstrap: a fresh deployment has no signing key until the
        // CronJob's first scheduled run, which would leave
        // `cim-server` unable to mint tokens (HTTP 500 "key not
        // found"). Run the rotation pipeline once immediately so the
        // key exists right away. Gated on `db_ready` — the rotation
        // Job writes to the database, so creating it before the
        // StatefulSet is ready fails with `Access denied`. The
        // one-shot Job carries the same `job-name=<cronjob>` label,
        // so `observe_history` picks it up and reports its outcome.
        if db_ready && !self.rotation_job_succeeded(cr_name, ns) {
            self.retry_stale_initial_job(cr_name, ns, &desired_ops_image)
                .await?;
            let initial_job = kr_res::desired_initial_job(
                cr_name,
                ns,
                operator_namespace,
                db,
                &desired_ops_image,
                owner,
            );
            let job_api: Api<Job> = Api::namespaced(self.client.clone(), ns);
            apply::apply(
                &job_api,
                &kr_res::initial_job_name(cr_name),
                &initial_job,
            )
            .await
            .context("key rotation Job apply failed")?;
        }

        self.observe_history(cr_name, ns).await
    }

    /// Whether any rotation Job (CronJob-owned or the one-shot
    /// bootstrap) has completed successfully. Read from the
    /// reflector-backed cache.
    fn rotation_job_succeeded(&self, cr_name: &str, ns: &str) -> bool {
        let cj_name = kr_res::cronjob_name(cr_name);
        let selector = format!("job-name={cj_name}");
        self.state
            .job_newest_with_label(ns, &selector)
            .is_some_and(|job| job_succeeded(&job))
    }
    /// Delete a bootstrap rotation Job that can never converge on
    /// its own: one that already failed, or one whose pod template
    /// still carries a previous `spec.server.tag` (Job templates
    /// are immutable, so the apply above would be rejected
    /// forever). A succeeded Job is the bootstrap-done marker and
    /// is never touched.
    async fn retry_stale_initial_job(
        &self,
        cr_name: &str,
        ns: &str,
        desired_image: &str,
    ) -> Result<()> {
        let name = kr_res::initial_job_name(cr_name);
        let api: Api<Job> = Api::namespaced(self.client.clone(), ns);
        let Some(job) = api
            .get_opt(&name)
            .await
            .context("key rotation initial Job get failed")?
        else {
            return Ok(());
        };
        if job_succeeded(&job) {
            return Ok(());
        }
        if job_failed(&job) {
            api.delete(&name, &kube::api::DeleteParams::default())
                .await
                .context("key rotation initial Job delete failed")?;
            return Ok(());
        }
        if crate::controllers::delete_drifted_job(
            &api,
            &name,
            &job,
            desired_image,
        )
        .await?
        {
            info!(
                job = %name,
                ns,
                "deleted image-drifted key rotation initial Job for re-render"
            );
        }
        Ok(())
    }

    async fn observe_history(
        &self,
        cr_name: &str,
        ns: &str,
    ) -> Result<KeyRotationOutcome> {
        let cj_name = kr_res::cronjob_name(cr_name);
        // Read Jobs from the reflector-backed cache rather than
        // `Api::list(Job)`. The cache is populated by the watcher in
        // `runtime::run`, which labels every operator-managed Job
        // with `job-name=<cronjob>`. The newest one is the most
        // recent rotation attempt.
        let mut status = KeyRotationStatus::default();
        let condition = {
            let selector = format!("job-name={cj_name}");
            let newest = self.state.job_newest_with_label(ns, &selector);
            match newest {
                None => CimCondition::now(
                    ConditionType::KeyRotationConfigured,
                    ConditionStatus::True,
                    "Configured",
                    "CronJob exists; awaiting first scheduled run",
                ),
                Some(job) => {
                    let name = job
                        .metadata
                        .name
                        .clone()
                        .unwrap_or_else(|| cj_name.clone());
                    status.last_job_name = name;
                    status.last_error = String::new();
                    if job_succeeded(&job) {
                        status.last_succeeded_time = job
                            .status
                            .as_ref()
                            .and_then(|s| s.completion_time.clone())
                            .map(|t| crate::status::CimTimestamp::from(t.0));
                        CimCondition::now(
                            ConditionType::KeyRotationConfigured,
                            ConditionStatus::True,
                            "RotationPublished",
                            "key rotation Job succeeded; JWKS published",
                        )
                    } else if job_failed(&job) {
                        status.last_error = job_failure_message(&job);
                        warn!(
                            job = %status.last_job_name,
                            ns,
                            error = %status.last_error,
                            "key rotation Job failed"
                        );
                        CimCondition::now(
                            ConditionType::KeyRotationConfigured,
                            ConditionStatus::False,
                            "RotateFailed",
                            status.last_error.clone(),
                        )
                    } else {
                        CimCondition::now(
                            ConditionType::KeyRotationConfigured,
                            ConditionStatus::Unknown,
                            "Running",
                            "rotation Job in progress",
                        )
                    }
                }
            }
        };

        // CronJob's last schedule time: read from the cache (the
        // `.owns(CronJob)` watcher populates it).
        if self.state.cronjob_exists(&cj_name, ns) {
            let cj_ref =
                ObjectRef::<k8s_openapi::api::batch::v1::CronJob>::new(
                    &cj_name,
                )
                .within(ns);
            if let Some(cj) = self.state.cron_jobs.get(&cj_ref) {
                if let Some(st) = cj
                    .status
                    .as_ref()
                    .and_then(|s| s.last_schedule_time.clone())
                {
                    status.last_scheduled_time = Some(st.0.into());
                }
            }
        }

        Ok(KeyRotationOutcome { condition, status })
    }
}

fn job_succeeded(job: &Job) -> bool {
    job.status.as_ref().and_then(|s| s.succeeded) == Some(1)
}

fn job_failed(job: &Job) -> bool {
    job.status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .is_some_and(|cs| {
            cs.iter().any(|c| c.type_ == "Failed" && c.status == "True")
        })
}

fn job_failure_message(job: &Job) -> String {
    job.status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .and_then(|cs| {
            cs.iter().find(|c| c.type_ == "Failed").map(|c| {
                c.message
                    .clone()
                    .unwrap_or_else(|| c.reason.clone().unwrap_or_default())
            })
        })
        .unwrap_or_else(|| "rotation Job failed".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job_with(succeeded: Option<i32>, failed: bool) -> Job {
        let mut conditions = vec![];
        if failed {
            conditions.push(k8s_openapi::api::batch::v1::JobCondition {
                type_: "Failed".to_string(),
                status: "True".to_string(),
                reason: Some("BackoffLimitExceeded".to_string()),
                message: Some("rotate failed".to_string()),
                last_probe_time: None,
                last_transition_time: None,
            });
        }
        Job {
            metadata:
                k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta {
                    name: Some("cim-key-rotate-123".to_string()),
                    ..Default::default()
                },
            spec: None,
            status: Some(k8s_openapi::api::batch::v1::JobStatus {
                succeeded,
                conditions: if conditions.is_empty() {
                    None
                } else {
                    Some(conditions)
                },
                ..Default::default()
            }),
        }
    }

    #[test]
    fn job_outcome_detection() {
        assert!(job_succeeded(&job_with(Some(1), false)));
        assert!(!job_succeeded(&job_with(None, false)));
        assert!(job_failed(&job_with(None, true)));
        assert!(!job_failed(&job_with(None, false)));
    }

    #[test]
    fn failure_message_reads_condition() {
        assert_eq!(job_failure_message(&job_with(None, true)), "rotate failed");
        assert_eq!(
            job_failure_message(&job_with(None, false)),
            "rotation Job failed"
        );
    }
}
