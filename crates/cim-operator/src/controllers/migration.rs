//! Migration lifecycle reconciler (reconcile.md §8–§9).
//!
//! Detection (§8.1): the operator compares the migration ConfigMap's
//! `cim.crochee.io/migrate-version` annotation (`cm_version`) with
//! `status.database.migratedVersion`. Equal → `MigrationReady=True`;
//! different → the operator renders a one-shot `cim-ops` Job and
//! watches it to completion (§8.2–§8.3).
//!
//! Failure handling (§9): on Job failure the operator records
//! `lastMigrationError`, increments `rollbackAttempts`, and — when
//! `autoRollback && destructive` — drives backup → restore → state
//! recovery. The server Deployment is never touched (§8.4).

use anyhow::{Context as _, Result};
use chrono::{Timelike, Utc};
use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::core::v1::{ConfigMap, ServiceAccount};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;
use kube::api::{Api, Patch, PatchParams, PostParams};
use tracing::{info, warn};

use crate::apply;
use crate::crd::cim::{DatabaseSpec, MigrationSpec, ServerSpec};
use crate::resources::migration as mig_res;
use crate::resources::migration::MIGRATE_VERSION_ANNOTATION;
use crate::status::{
    CimCondition, ConditionStatus, ConditionType, DatabaseStatus,
    MigrationError,
};

/// Outcome of one migration reconcile pass. The orchestrator merges
/// these into `CimStatus.database` and the condition list.
pub struct MigrationOutcome {
    /// `migrate-version` annotation currently in effect.
    pub cm_version: String,
    /// Version to record as successfully applied (`""` = unchanged).
    pub migrated_version: String,
    /// Whether a migration is in flight.
    pub in_progress: bool,
    /// The `MigrationReady` condition for this pass.
    pub condition: CimCondition,
    /// Populated on failure (reconcile.md §9.2).
    pub last_error: Option<MigrationError>,
    /// Incremented on each rollback attempt (§9.2).
    pub rollback_attempts: u32,
}

impl MigrationOutcome {
    fn quiescent(
        cm_version: String,
        migrated_version: String,
        reason: &str,
        message: String,
    ) -> Self {
        Self {
            cm_version,
            migrated_version,
            in_progress: false,
            condition: CimCondition::now(
                ConditionType::MigrationReady,
                ConditionStatus::True,
                reason,
                message,
            ),
            last_error: None,
            rollback_attempts: 0,
        }
    }

    fn in_flight(
        cm_version: String,
        reason: &str,
        message: String,
        last_error: Option<MigrationError>,
        rollback_attempts: u32,
    ) -> Self {
        Self {
            cm_version,
            migrated_version: String::new(),
            in_progress: true,
            condition: CimCondition::now(
                ConditionType::MigrationReady,
                ConditionStatus::False,
                reason,
                message,
            ),
            last_error,
            rollback_attempts,
        }
    }
}

/// Reconciler for the migration lifecycle of a `Cim`.
pub struct MigrationController {
    /// Kubernetes API client (cloned cheaply, contains an `Arc`).
    pub client: kube::Client,
    /// Shared reflector-backed cache. The migrator reads Pod exit
    /// codes and Job status from the cache instead of
    /// `Api::list(Pod)`.
    pub state: std::sync::Arc<crate::state::State>,
}
impl MigrationController {
    /// One migration reconcile pass.
    ///
    /// `db_ready` gates Job creation on the database StatefulSet
    /// being ready (§8.2 / bootstrap ordering).
    #[allow(clippy::too_many_arguments)]
    pub async fn reconcile(
        &self,
        owner: &OwnerReference,
        cr_name: &str,
        ns: &str,
        db: &DatabaseSpec,
        server: &ServerSpec,
        db_ready: bool,
        prev: &DatabaseStatus,
    ) -> Result<MigrationOutcome> {
        let migration = match db.migration.as_ref() {
            Some(m) if m.enabled => m,
            _ => {
                return Ok(MigrationOutcome::quiescent(
                    String::new(),
                    prev.migrated_version.clone(),
                    "UpToDate",
                    "migrations disabled".to_string(),
                ));
            }
        };

        // Step 1 — effective migration ConfigMap + version (§7).
        let cm_name = if !migration.source_config_map_ref.name.is_empty() {
            // User-provided ConfigMap — do not render; just reference.
            migration.source_config_map_ref.name.clone()
        } else {
            let cm_name = mig_res::migrate_cm_name(cr_name);
            let cm_api: Api<ConfigMap> =
                Api::namespaced(self.client.clone(), ns);
            apply::apply(
                &cm_api,
                &cm_name,
                &mig_res::desired_migration_config_map(
                    cr_name, ns, owner, None,
                ),
            )
            .await
            .context("migrate ConfigMap apply failed")?;
            cm_name
        };
        // Fast path: read the migrate-version annotation from the
        // shared reflector cache (populated by the `.owns(ConfigMap)`
        // watcher in `runtime::run`). Fall back to `Api::get` only
        // when the cache is silent — which happens for a
        // user-supplied ConfigMap via `source_config_map_ref`,
        // because the operator does not own it and therefore does
        // not watch it.
        let cm_version = {
            let cached = self.state.configmap_migration_version(&cm_name, ns);
            if !cached.is_empty() {
                cached
            } else {
                let cm_api: Api<ConfigMap> =
                    Api::namespaced(self.client.clone(), ns);
                let cm = cm_api
                    .get_opt(&cm_name)
                    .await
                    .context("migrate ConfigMap get failed")?;
                cm.and_then(|c| {
                    c.metadata.annotations.and_then(|a| {
                        a.get(MIGRATE_VERSION_ANNOTATION).cloned()
                    })
                })
                .unwrap_or_default()
            }
        };
        if cm_version.is_empty() {
            return Ok(MigrationOutcome::quiescent(
                String::new(),
                prev.migrated_version.clone(),
                "UpToDate",
                "no migrate-version annotation".to_string(),
            ));
        }

        // §8.1 — nothing to do?
        if cm_version == prev.migrated_version {
            return Ok(MigrationOutcome::quiescent(
                cm_version,
                prev.migrated_version.clone(),
                "UpToDate",
                format!("migratedVersion={}", prev.migrated_version),
            ));
        }

        // Migration needed. Gate on DB readiness + scheduling window.
        if !db_ready {
            return Ok(MigrationOutcome::in_flight(
                cm_version.clone(),
                "DatabasePending",
                "database StatefulSet not ready; migration deferred"
                    .to_string(),
                None,
                prev.rollback_attempts,
            ));
        }
        if !in_scheduling_window(migration.scheduling_window_seconds) {
            return Ok(MigrationOutcome::in_flight(
                cm_version.clone(),
                "SchedulingWindowDeferred",
                "outside the configured migration scheduling window"
                    .to_string(),
                None,
                prev.rollback_attempts,
            ));
        }

        // Ensure the migration ServiceAccount exists (§8.2).
        let sa_api: Api<ServiceAccount> =
            Api::namespaced(self.client.clone(), ns);
        apply::apply(
            &sa_api,
            &mig_res::migrate_sa_name(cr_name),
            &mig_res::migrate_sa(cr_name, ns, owner),
        )
        .await
        .context("migrate ServiceAccount apply failed")?;

        let job_name = format!("{cr_name}-migrate-{cm_version}");
        let ops_image =
            mig_res::ops_image(&server.image, server.tag.as_deref());
        let secret_ref = mig_res::db_url_secret_ref(db);

        let job_api: Api<Job> = Api::namespaced(self.client.clone(), ns);
        match job_api.get_opt(&job_name).await.context("Job get failed")? {
            None => {
                let job = mig_res::migrate_job(
                    cr_name,
                    ns,
                    &cm_version,
                    &secret_ref,
                    &ops_image,
                    migration,
                    owner,
                );
                job_api
                    .create(&PostParams::default(), &job)
                    .await
                    .context("Job create failed")?;
                info!(job = %job_name, ns, "migration Job created");
                Ok(MigrationOutcome::in_flight(
                    cm_version,
                    "MigrationInProgress",
                    format!("migrate Job {job_name} running"),
                    None,
                    prev.rollback_attempts,
                ))
            }
            Some(job) => {
                if job_succeeded(&job) {
                    // §8.3 — all three completion signals hold.
                    info!(job = %job_name, ns, "migration completed");
                    Ok(MigrationOutcome {
                        cm_version: cm_version.clone(),
                        migrated_version: cm_version,
                        in_progress: false,
                        condition: CimCondition::now(
                            ConditionType::MigrationReady,
                            ConditionStatus::True,
                            "MigrationCompleted",
                            format!(
                                "migratedVersion={}",
                                job.metadata.name.as_deref().unwrap_or("?")
                            ),
                        ),
                        last_error: None,
                        rollback_attempts: prev.rollback_attempts,
                    })
                } else if crate::controllers::delete_drifted_job(
                    &job_api, &job_name, &job, &ops_image,
                )
                .await
                .context("migrate Job drift delete failed")?
                {
                    // The Job was rendered for a previous
                    // `spec.server.tag`; Job templates are immutable,
                    // so it is re-rendered with the current image on
                    // the next pass. Image drift is infrastructure,
                    // not a schema failure — it consumes no attempt.
                    info!(
                        job = %job_name,
                        ns,
                        "deleted image-drifted migration Job for re-render"
                    );
                    Ok(MigrationOutcome::in_flight(
                    cm_version,
                    "MigrationJobDrifted",
                    format!(
                        "migrate Job {job_name} re-rendered (server tag changed)"
                    ),
                    None,
                    prev.rollback_attempts,
                ))
                } else if job_failed(&job) {
                    self.handle_failure(
                        owner,
                        cr_name,
                        ns,
                        &cm_name,
                        &cm_version,
                        migration,
                        db,
                        server,
                        prev,
                        &job,
                    )
                    .await
                } else {
                    Ok(MigrationOutcome::in_flight(
                        cm_version,
                        "MigrationInProgress",
                        format!("migrate Job {job_name} still running"),
                        None,
                        prev.rollback_attempts,
                    ))
                }
            }
        }
    }

    /// §9.2–§9.6 — failure recording + guarded auto-rollback.
    #[allow(clippy::too_many_arguments)]
    async fn handle_failure(
        &self,
        owner: &OwnerReference,
        cr_name: &str,
        ns: &str,
        cm_name: &str,
        cm_version: &str,
        migration: &MigrationSpec,
        db: &DatabaseSpec,
        server: &ServerSpec,
        prev: &DatabaseStatus,
        job: &Job,
    ) -> Result<MigrationOutcome> {
        let job_name = job.metadata.name.clone().unwrap_or_default();
        let (reason, code) = self.failure_reason(&job_name, ns);
        let last_error = MigrationError {
            code,
            message: failure_message(job),
            attempt_pod: self.attempt_pod(&job_name, ns),
            timestamp: Utc::now().to_rfc3339(),
        };
        let rollback_attempts = prev.rollback_attempts + 1;
        warn!(
            job = %job_name,
            ns,
            reason,
            attempts = rollback_attempts,
            "migration failed"
        );

        if !migration.auto_rollback {
            // No rollback — bound the retry loop using
            // `spec.migration.attemptsBeforeFailing` (default 1).
            // Each failed Job bumps `rollback_attempts`; once we
            // cross the configured cap, the failed Job is left
            // in place and the operator surfaces MigrationReady=
            // False,reason=MigrationFailed for human intervention.
            // Below the cap we delete the Job so the next
            // reconcile pass recreates it from a fresh state
            // (K8s will not re-run a Failed Job on its own when
            // `backoffLimit=0`, which is the operator's chosen
            // setting for migration Jobs).
            let job_api: Api<Job> = Api::namespaced(self.client.clone(), ns);
            let cap = u32::try_from(migration.attempts_before_failing)
                .ok()
                .filter(|c| *c > 0)
                .unwrap_or(1);
            if rollback_attempts < cap {
                let del = job_api
                    .delete(&job_name, &kube::api::DeleteParams::default())
                    .await;
                match del {
                    Ok(_) => info!(
                        job = %job_name,
                        ns,
                        attempt = rollback_attempts,
                        cap,
                        "deleted failed migration Job for retry"
                    ),
                    Err(e) => warn!(
                        job = %job_name,
                        ns,
                        error = %e,
                        "failed to delete migration Job for retry"
                    ),
                }
                return Ok(MigrationOutcome::in_flight(
                    cm_version.to_string(),
                    "MigrationRetrying",
                    format!(
                        "{job_name}: {reason} (attempt {rollback_attempts}/{cap})"
                    ),
                    Some(last_error),
                    rollback_attempts,
                ));
            }
            return Ok(MigrationOutcome::in_flight(
                cm_version.to_string(),
                "MigrationFailed",
                format!(
                    "{job_name}: {reason} after {rollback_attempts}/{cap} attempts"
                ),
                Some(last_error),
                rollback_attempts,
            ));
        }
        if !migration.destructive {
            return Ok(MigrationOutcome::in_flight(
                cm_version.to_string(),
                "RollbackGuarded",
                "autoRollback=true requires destructive=true".to_string(),
                Some(last_error),
                rollback_attempts,
            ));
        }

        self.rollback(
            owner,
            cr_name,
            ns,
            cm_name,
            cm_version,
            migration,
            db,
            server,
            prev,
            last_error,
            rollback_attempts,
        )
        .await
    }

    /// §9.4–§9.6 — backup Job → restore Job → state recovery.
    #[allow(clippy::too_many_arguments)]
    async fn rollback(
        &self,
        owner: &OwnerReference,
        cr_name: &str,
        ns: &str,
        cm_name: &str,
        cm_version: &str,
        migration: &MigrationSpec,
        db: &DatabaseSpec,
        server: &ServerSpec,
        prev: &DatabaseStatus,
        last_error: MigrationError,
        rollback_attempts: u32,
    ) -> Result<MigrationOutcome> {
        // The suffix is stable per failure epoch (`cm_version` +
        // attempt count) so repeated reconciles do not spawn a second
        // backup Job while the first is still running.
        let suffix = format!("{cm_version}-{rollback_attempts}");
        let ops_image =
            mig_res::ops_image(&server.image, server.tag.as_deref());
        let secret_ref = mig_res::db_url_secret_ref(db);

        // §9.4 — step 1: backup.
        let backup_name = format!("{cr_name}-db-backup-pre-migrate-{suffix}");
        let job_api: Api<Job> = Api::namespaced(self.client.clone(), ns);
        match job_api
            .get_opt(&backup_name)
            .await
            .context("Job get failed")?
        {
            None => {
                let job = mig_res::backup_job(
                    cr_name,
                    ns,
                    &suffix,
                    &secret_ref,
                    &ops_image,
                    migration,
                    owner,
                );
                job_api
                    .create(&PostParams::default(), &job)
                    .await
                    .context("Job create failed")?;
                info!(job = %backup_name, ns, "backup Job created");
                return Ok(MigrationOutcome::in_flight(
                    cm_version.to_string(),
                    "BackingUp",
                    "pre-migrate backup running".to_string(),
                    Some(last_error),
                    rollback_attempts,
                ));
            }
            Some(job) => {
                if job_failed(&job) {
                    warn!(job = %backup_name, "backup Job failed");
                    return Ok(MigrationOutcome::in_flight(
                        cm_version.to_string(),
                        "BackupFailed",
                        format!("backup Job {backup_name} failed"),
                        Some(last_error),
                        rollback_attempts,
                    ));
                }
                if !job_succeeded(&job) {
                    return Ok(MigrationOutcome::in_flight(
                        cm_version.to_string(),
                        "BackingUp",
                        "pre-migrate backup running".to_string(),
                        Some(last_error),
                        rollback_attempts,
                    ));
                }
            }
        }

        // §9.5 — step 2: restore.
        let restore_name = format!("{cr_name}-db-restore-pre-migrate-{suffix}");
        match job_api
            .get_opt(&restore_name)
            .await
            .context("Job get failed")?
        {
            None => {
                let job = mig_res::restore_job(
                    cr_name,
                    ns,
                    &suffix,
                    &secret_ref,
                    &ops_image,
                    migration,
                    owner,
                );
                job_api
                    .create(&PostParams::default(), &job)
                    .await
                    .context("Job create failed")?;
                info!(job = %restore_name, ns, "restore Job created");
                return Ok(MigrationOutcome::in_flight(
                    cm_version.to_string(),
                    "Restoring",
                    "pre-migrate restore running".to_string(),
                    Some(last_error),
                    rollback_attempts,
                ));
            }
            Some(job) => {
                if job_failed(&job) {
                    warn!(job = %restore_name, "restore Job failed");
                    return Ok(MigrationOutcome::in_flight(
                        cm_version.to_string(),
                        "RestoreFailed",
                        format!("restore Job {restore_name} failed"),
                        Some(last_error),
                        rollback_attempts,
                    ));
                }
                if !job_succeeded(&job) {
                    return Ok(MigrationOutcome::in_flight(
                        cm_version.to_string(),
                        "Restoring",
                        "pre-migrate restore running".to_string(),
                        Some(last_error),
                        rollback_attempts,
                    ));
                }
            }
        }

        // §9.6 — step 3: state recovery. Rewrite the CM annotation
        // back to the last good version so the next reconcile does
        // not re-trigger the failing migration.
        let last_good = prev.migrated_version.clone();
        let cm_api: Api<ConfigMap> = Api::namespaced(self.client.clone(), ns);
        let patch = serde_json::json!({
            "metadata": {
                "annotations": { MIGRATE_VERSION_ANNOTATION: &last_good }
            }
        });
        cm_api
            .patch(cm_name, &PatchParams::default(), &Patch::Merge(&patch))
            .await
            .context("migrate ConfigMap annotation patch failed")?;
        info!(cm = cm_name, ns, last_good, "migration rolled back");
        Ok(MigrationOutcome {
            cm_version: cm_version.to_string(),
            migrated_version: last_good.clone(),
            in_progress: false,
            condition: CimCondition::now(
                ConditionType::MigrationReady,
                ConditionStatus::True,
                "AutoRolledBack",
                format!("rolled back to {last_good}"),
            ),
            last_error: Some(last_error),
            rollback_attempts,
        })
    }

    /// Map a failed migrate Job to a `MigrationReady` reason. Pre-check
    /// exit codes (reconcile.md §9.7) are read from the failed Pod's
    /// terminated container.
    fn failure_reason(&self, job_name: &str, ns: &str) -> (String, String) {
        let exit = self.pod_exit_code(job_name, ns);
        let (reason, code) = match exit {
            Some(2) => ("MigrationFailed", "PRECHECK_TABLE_MISSING"),
            Some(3) => ("PrecheckDirtyTable", "PRECHECK_DIRTY_TABLE"),
            Some(4) => ("PrecheckFilesIncomplete", "PRECHECK_FILES_INCOMPLETE"),
            Some(5) => ("PrecheckStaleVersion", "PRECHECK_STALE_VERSION"),
            Some(6) => ("MigrationFailed", "VERIFY_VERSION_MISMATCH"),
            _ => ("MigrationFailed", "MIGRATION_FAILED"),
        };
        (reason.to_string(), code.to_string())
    }

    fn pod_exit_code(&self, job_name: &str, ns: &str) -> Option<i32> {
        let pod = self.state.pod_first_for_job(job_name, ns)?;
        for status in pod.status.as_ref()?.container_statuses.as_ref()? {
            if let Some(state) = &status.state {
                if let Some(terminated) = &state.terminated {
                    return Some(terminated.exit_code);
                }
            }
        }
        None
    }

    fn attempt_pod(&self, job_name: &str, ns: &str) -> String {
        self.state
            .pod_first_for_job(job_name, ns)
            .and_then(|p| p.metadata.name.clone())
            .unwrap_or_default()
    }
}
/// §8.3 — `status.succeeded == 1` and `Complete` condition True.
fn job_succeeded(job: &Job) -> bool {
    if job.status.as_ref().and_then(|s| s.succeeded) != Some(1) {
        return false;
    }
    job.status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .is_some_and(|cs| {
            cs.iter()
                .any(|c| c.type_ == "Complete" && c.status == "True")
        })
}

/// §9.1 — `Failed` condition True. When both `Complete` and `Failed`
/// are simultaneously present (a Job quirk on retry races), trust
/// the success side: a Job only reports terminal failure once.
fn job_failed(job: &Job) -> bool {
    let cs = job.status.as_ref().and_then(|s| s.conditions.as_ref());
    let complete = cs
        .map(|cs| {
            cs.iter()
                .any(|c| c.type_ == "Complete" && c.status == "True")
        })
        .unwrap_or(false);
    let failed = cs
        .map(|cs| cs.iter().any(|c| c.type_ == "Failed" && c.status == "True"))
        .unwrap_or(false);
    failed && !complete
}

fn failure_message(job: &Job) -> String {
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
        .unwrap_or_else(|| "migration Job failed".to_string())
}

/// `schedulingWindowSeconds` semantics (reconcile.md §14): a window of
/// `N` seconds at the start of each day; `0` = any time.
fn in_scheduling_window(window_seconds: i32) -> bool {
    if window_seconds <= 0 {
        return true;
    }
    let secs = Utc::now().num_seconds_from_midnight();
    secs < window_seconds as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job_with(status_succeeded: Option<i32>, failed: bool) -> Job {
        let mut conditions = vec![];
        if status_succeeded == Some(1) {
            conditions.push(k8s_openapi::api::batch::v1::JobCondition {
                type_: "Complete".to_string(),
                status: "True".to_string(),
                reason: Some("Completed".to_string()),
                message: None,
                last_probe_time: None,
                last_transition_time: None,
            });
        }
        if failed {
            conditions.push(k8s_openapi::api::batch::v1::JobCondition {
                type_: "Failed".to_string(),
                status: "True".to_string(),
                reason: Some("BackoffLimitExceeded".to_string()),
                message: Some("boom".to_string()),
                last_probe_time: None,
                last_transition_time: None,
            });
        }
        Job {
            metadata:
                k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta {
                    name: Some("cim-migrate-20260824000001".to_string()),
                    ..Default::default()
                },
            spec: None,
            status: Some(k8s_openapi::api::batch::v1::JobStatus {
                succeeded: status_succeeded,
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
    fn succeeded_requires_succeeded_count_and_complete_condition() {
        assert!(job_succeeded(&job_with(Some(1), false)));
        // Succeeded count but no Complete condition → not done.
        let mut j = job_with(Some(1), false);
        j.status.as_mut().unwrap().conditions = None;
        assert!(!job_succeeded(&j));
        // Running (no succeeded, not failed).
        assert!(!job_succeeded(&job_with(None, false)));
    }

    #[test]
    fn failed_requires_failed_condition() {
        assert!(job_failed(&job_with(None, true)));
        assert!(!job_failed(&job_with(None, false)));
        assert!(!job_failed(&job_with(Some(1), true)));
    }

    #[test]
    fn scheduling_window_semantics() {
        assert!(in_scheduling_window(0));
        assert!(in_scheduling_window(-1));
        // Window larger than a day always passes.
        assert!(in_scheduling_window(86400));
        assert!(!in_scheduling_window(1));
    }

    #[test]
    fn failure_message_reads_failed_condition() {
        assert_eq!(failure_message(&job_with(None, true)), "boom");
        assert_eq!(
            failure_message(&job_with(None, false)),
            "migration Job failed"
        );
    }
}
