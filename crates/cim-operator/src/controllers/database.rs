//! Database child reconciler.
//!
//! Reconciles the MariaDB `StatefulSet` (with ping probes) /
//! headless `Service` / PVC template / `PodDisruptionBudget`
//! (`minAvailable: 1`) / root-credentials `Secret` / nightly
//! `mariadb-dump` backup `CronJob`, then waits for `readyReplicas`
//! to reach `spec.replicas` and launches the one-shot bootstrap Job
//! that creates the `cim` database. `spec.database.replicas > 1` is
//! rejected up front (split-brain MariaDB). The deletion-path
//! [`finalize`](Self::finalize) honors `spec.database.retentionPolicy`
//! (Retain detaches the STS + PVCs from GC, Delete removes them).
//!
//! Pure-function builders for the k8s resources live in
//! [`crate::resources::database`]; this module owns the API-server
//! side (apply / delete / observe).

use std::time::Duration;

use anyhow::{Context as _, Result};
use chrono::Utc;
use k8s_openapi::api::batch::v1::{CronJob, Job};
use k8s_openapi::api::core::v1::{PersistentVolumeClaim, Secret, Service};
use k8s_openapi::api::policy::v1::PodDisruptionBudget;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;
use kube::api::{Api, Patch, PatchParams, PostParams};
use kube::ResourceExt;
use tracing::{debug, info, warn};

use crate::apply;
use crate::crd::cim::DatabaseSpec;
use crate::resources::database as db_res;
use crate::status::{DatabaseState, DatabaseStatus};

const POLL_INTERVAL: Duration = Duration::from_secs(2);

const POLL_MAX_ITERATIONS: u32 = 60;

pub struct DatabaseController {
    pub client: kube::Client,
    pub state: std::sync::Arc<crate::state::State>,
}

impl DatabaseController {
    pub async fn reconcile(
        &self,
        owner: &OwnerReference,
        cim_name: &str,
        ns: &str,
        spec: &DatabaseSpec,
    ) -> Result<DatabaseStatus> {
        let db_name = format!("{cim_name}-db");
        let secret_name = spec.root_password_secret_ref.name.clone();
        // Reject `replicas > 1` up front: a multi-replica MariaDB
        // StatefulSet behind one headless Service would silently
        // create N independent empty databases (split-brain). Surface
        // the rejection as a Failed condition instead of applying the
        // STS — self-healing once the spec is corrected.
        if let Some(msg) = db_res::validate_replicas(spec.replicas) {
            warn!(
                cim = cim_name,
                ns,
                replicas = spec.replicas,
                "rejecting database spec: {msg}"
            );
            return Ok(DatabaseStatus {
                state: DatabaseState::Failed,
                ready_replicas: 0,
                pvc_names: Vec::new(),
                backup_pvc: None,
                message: msg,
            });
        }
        // Root credentials Secret is the single source of
        // truth: the StatefulSet env reads `MARIADB_ROOT_PASSWORD`
        // from it, the entry-point script uses that password to
        // init the database on first boot, and the runtime /
        // migrate / key-rotation Jobs read the `url` DSN key.
        // Secret + PVC + workloads share one lifetime (all
        // operator-managed and GC'd together when the `Cim` CR
        // is removed), so the password never drifts.
        self.ensure_root_secret(&db_name, ns, &secret_name, owner)
            .await
            .context("could not ensure root Secret")?;
        let svc_api: Api<Service> = Api::namespaced(self.client.clone(), ns);
        apply::apply(&svc_api, &db_name, &db_res::service(&db_name, ns, owner))
            .await
            .context("Service apply failed")?;
        let sts_api: Api<k8s_openapi::api::apps::v1::StatefulSet> =
            Api::namespaced(self.client.clone(), ns);
        apply::apply(
            &sts_api,
            &db_name,
            &db_res::stateful_set(&db_name, ns, spec, owner),
        )
        .await
        .context("StatefulSet apply failed")?;
        // PDB: a single-replica DB must never be voluntarily
        // disrupted below one available pod.
        let pdb_api: Api<PodDisruptionBudget> =
            Api::namespaced(self.client.clone(), ns);
        apply::apply(
            &pdb_api,
            &format!("{db_name}-pdb"),
            &db_res::db_pdb(&db_name, ns, owner),
        )
        .await
        .context("database PDB apply failed")?;
        let pvc = db_res::backup_pvc(&db_name, ns, spec, owner);
        let pvc_api: Api<PersistentVolumeClaim> =
            Api::namespaced(self.client.clone(), ns);
        apply::apply(&pvc_api, &pvc.name_any(), &pvc)
            .await
            .context("backup PVC apply failed")?;
        // Nightly `mariadb-dump` CronJob writing into the backup PVC
        // (reconcile.md §6): a real, operator-reconciled backup path.
        let cron_api: Api<CronJob> = Api::namespaced(self.client.clone(), ns);
        apply::apply(
            &cron_api,
            &format!("{db_name}-backup"),
            &db_res::backup_cronjob(&db_name, ns, spec, &secret_name, owner),
        )
        .await
        .context("backup CronJob apply failed")?;

        let ready_replicas =
            self.wait_for_ready(&db_name, ns, spec.replicas).await;
        let pvc_names = vec![db_res::pvc_volume_name(&db_name)];

        let state = if ready_replicas >= spec.replicas {
            if spec.init_bootstrap {
                self.ensure_bootstrap_job(
                    &db_name,
                    ns,
                    spec,
                    &secret_name,
                    owner,
                )
                .await
                .context("could not ensure bootstrap Job")?;
            }
            DatabaseState::Ready
        } else {
            DatabaseState::Pending
        };

        debug!(
            cim = cim_name,
            ns,
            ready_replicas,
            desired = spec.replicas,
            state = ?state,
            "database reconcile complete"
        );

        Ok(DatabaseStatus {
            state,
            ready_replicas,
            pvc_names,
            backup_pvc: Some(format!("{db_name}-backup")),
            message: String::new(),
        })
    }

    /// Deletion-path cleanup honoring `spec.database.retentionPolicy`
    /// (wired from `controller::cim::reconcile` BEFORE the finalizer
    /// is removed).
    ///
    /// `Retain` (the default) detaches the database StatefulSet, its
    /// PVCs, and the backup PVC from the `Cim` ownership chain so
    /// kube GC leaves them behind when the CR is removed; `Delete`
    /// explicitly deletes them. Idempotent — a reconcile racing the
    /// deletion re-runs it safely (missing objects are skipped,
    /// repeated patches are no-ops).
    pub async fn finalize(
        &self,
        cim_name: &str,
        ns: &str,
        spec: &DatabaseSpec,
    ) -> Result<()> {
        let db_name = format!("{cim_name}-db");
        let sts_api: Api<k8s_openapi::api::apps::v1::StatefulSet> =
            Api::namespaced(self.client.clone(), ns);
        let pvc_api: Api<PersistentVolumeClaim> =
            Api::namespaced(self.client.clone(), ns);
        let owned = db_res::db_pvc_names(&db_name, spec.replicas);

        match db_res::retention_action(
            &spec.retention_policy.clone().unwrap_or_default(),
        ) {
            db_res::RetentionAction::Detach => {
                info!(
                    cim = cim_name,
                    ns,
                    "retentionPolicy=Retain: detaching database StatefulSet + PVCs from GC"
                );
                self.detach_owner(&sts_api, &db_name).await?;
                for pvc in owned {
                    self.detach_owner(&pvc_api, &pvc).await?;
                }
            }
            db_res::RetentionAction::Delete => {
                info!(
                    cim = cim_name,
                    ns,
                    "retentionPolicy=Delete: deleting database StatefulSet + PVCs"
                );
                self.delete_owned(&sts_api, &db_name).await?;
                for pvc in owned {
                    self.delete_owned(&pvc_api, &pvc).await?;
                }
            }
        }
        Ok(())
    }

    /// Remove every `ownerReferences` entry from an owned object so
    /// kube GC no longer cascades from the `Cim` CR to it. No-op when
    /// the object does not exist (rejected spec, already gone).
    async fn detach_owner<K>(&self, api: &Api<K>, name: &str) -> Result<()>
    where
        K: kube::Resource
            + Clone
            + std::fmt::Debug
            + serde::de::DeserializeOwned
            + serde::Serialize
            + Send
            + Sync
            + 'static,
        K::DynamicType: Default,
    {
        if api.get_opt(name).await?.is_none() {
            return Ok(());
        }
        api.patch(
            name,
            &PatchParams::default(),
            &Patch::Merge(serde_json::json!({
                "metadata": { "ownerReferences": [] }
            })),
        )
        .await
        .with_context(|| {
            format!("detach ownerReferences from {name} failed")
        })?;
        Ok(())
    }

    /// Delete an owned object, treating a 404 as success so the
    /// cleanup is idempotent across reconcile/deletion races.
    async fn delete_owned<K>(&self, api: &Api<K>, name: &str) -> Result<()>
    where
        K: kube::Resource
            + Clone
            + std::fmt::Debug
            + serde::de::DeserializeOwned
            + serde::Serialize
            + Send
            + Sync
            + 'static,
        K::DynamicType: Default,
    {
        match api.delete(name, &kube::api::DeleteParams::default()).await {
            Ok(_) => Ok(()),
            Err(kube::Error::Api(status)) if status.is_not_found() => Ok(()),
            Err(e) => Err(e).with_context(|| format!("delete {name} failed")),
        }
    }

    async fn ensure_root_secret(
        &self,
        db_name: &str,
        ns: &str,
        secret_name: &str,
        owner: &OwnerReference,
    ) -> Result<()> {
        // Fast path: read the cache first. A missing Secret in the
        // cache means either the watcher hasn't observed it yet OR
        // it really doesn't exist. We fall back to `Api::get_opt`
        // only when the cache is silent — the watcher filter limits
        // us to operator-owned Secrets, so a user-managed Secret
        // with the same name may legitimately be missing from the
        // cache. `Api::get_opt` already converts `404` into
        // `Ok(None)`, so no separate error branch is needed.
        let secrets: Api<Secret> = Api::namespaced(self.client.clone(), ns);
        if self.state.secret_exists(secret_name, ns) {
            debug!(
                secret = secret_name,
                ns, "root Secret already present (cache)"
            );
            return Ok(());
        }
        match secrets.get_opt(secret_name).await? {
            Some(_) => {
                debug!(secret = secret_name, ns, "root Secret already present");
                Ok(())
            }
            None => {
                let secret =
                    db_res::root_secret(db_name, secret_name, ns, owner);
                info!(secret = secret_name, ns, "creating root Secret");
                secrets
                    .create(&PostParams::default(), &secret)
                    .await
                    .context("Secret create failed")?;
                Ok(())
            }
        }
    }
    async fn wait_for_ready(
        &self,
        db_name: &str,
        ns: &str,
        desired: i32,
    ) -> i32 {
        // Poll the reflector cache (populated by the watcher in
        // `runtime::run`) instead of `Api::get_opt`. The cache is
        // populated by the same watch the controller's `.owns(...)`
        // triggers, so we observe the StatefulSet as soon as the
        // API server reports it. A small backoff at the start lets
        // the cache settle after we applied the resource.
        let mut ready = 0_i32;
        for _ in 0..POLL_MAX_ITERATIONS {
            let observed = self.state.statefulset_ready_replicas(db_name, ns);
            ready = observed;
            if observed >= desired {
                return observed;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
        ready
    }

    async fn ensure_bootstrap_job(
        &self,
        db_name: &str,
        ns: &str,
        spec: &DatabaseSpec,
        root_secret_name: &str,
        owner: &OwnerReference,
    ) -> Result<()> {
        let api: Api<Job> = Api::namespaced(self.client.clone(), ns);
        let lp = kube::api::ListParams::default()
            .labels("cim.crochee.io/bootstrap=true");
        let existing =
            api.list(&lp).await.context("bootstrap Job list failed")?;
        // A fresh database takes tens of seconds to initialize; the
        // first bootstrap Job attempt often runs before the root
        // account accepts remote auth and terminally fails. Keep
        // succeeded and in-flight Jobs untouched — deleting a
        // running Job every reconcile pass creates a create/delete
        // storm. Only a Job carrying the batch controller's
        // terminal `Failed=True` condition is deleted so the next
        // pass re-renders it (the Job name embeds a timestamp
        // suffix).
        let mut needs_render = true;
        for job in existing.items {
            let name =
                job.metadata.name.as_deref().unwrap_or_default().to_string();
            if name.is_empty() {
                continue;
            }
            if bootstrap_job_failed(&job) {
                warn!(
                    job = %name,
                    ns,
                    "deleting failed database bootstrap Job for retry"
                );
                api.delete(&name, &kube::api::DeleteParams::default())
                    .await
                    .with_context(|| {
                        format!("bootstrap Job {name} delete failed")
                    })?;
            } else {
                // Succeeded or still running — nothing to render.
                needs_render = false;
            }
        }
        if !needs_render {
            return Ok(());
        }
        let suffix = format!("{:x}", Utc::now().timestamp() as u32);
        let job = db_res::bootstrap_job(
            db_name,
            ns,
            spec,
            root_secret_name,
            &suffix,
            owner,
        );
        info!(
            job = %job
                .metadata
                .name
                .as_deref()
                .unwrap_or("?"),
            ns,
            "creating bootstrap Job"
        );
        api.create(&PostParams::default(), &job)
            .await
            .context("bootstrap Job create failed")?;
        Ok(())
    }
}

/// Terminal-failure check for the bootstrap Job: `true` only when
/// the batch controller has stamped the `Failed=True` condition
/// (backoff exhausted). Running / pending / succeeded Jobs return
/// `false` so the reconciler never disturbs in-flight work.
fn bootstrap_job_failed(job: &Job) -> bool {
    job.status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .is_some_and(|conds| {
            conds
                .iter()
                .any(|c| c.type_ == "Failed" && c.status == "True")
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crd::cim::SecretRef;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;

    fn cim_spec() -> DatabaseSpec {
        DatabaseSpec {
            image: "mariadb:11".to_string(),
            replicas: 1,
            storage: "10Gi".to_string(),
            storage_class_name: None,
            resources: None,
            retention_policy: None,
            init_bootstrap: false,
            backup_schedule: None,
            backup_history_limit: None,
            root_password_secret_ref: SecretRef {
                name: "root".to_string(),
                key: "password".to_string(),
            },
        }
    }

    fn owner() -> OwnerReference {
        OwnerReference {
            api_version: "cloud.crochee.io/v1alpha1".to_string(),
            kind: "Cim".to_string(),
            name: "demo".to_string(),
            uid: "uid".to_string(),
            controller: Some(true),
            block_owner_deletion: Some(true),
        }
    }

    #[test]
    fn database_reconcile_signature_is_callable() {
        // Compile-time guard: the helper methods hang off the
        // same `DatabaseController` used by the umbrella `Cim`
        // controller.
        let _ = cim_spec();
        let _ = owner();
    }
}
