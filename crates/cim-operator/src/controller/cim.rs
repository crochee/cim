//! `Cim` CRD controller — the top-level controller for the
//! `Cim` resource.
//!
//! This module is the kube-rs analogue of a kubebuilder
//! `Reconcile()` for the `Cim` kind:
//!
//! * [`CimControllerBuilder`] — a [`ControllerBuilder`](crate::manager::ControllerBuilder)
//!   that produces a `kube::runtime::Controller<Cim>` with
//!   `.owns(...)` for every child Kind;
//! * [`reconcile`] — the typed reconciler invoked for each
//!   enqueued `Cim` (a closure of the form `FnMut(Arc<Cim>, Arc<ManagerContext>)
//!   -> ReconcilerFuture`).
//!
//! The actual child reconcilers (TLS, database, server, web, key
//! rotation, migration) live in [`crate::controllers`]. This
//! module is the orchestrator that fans out to them and merges
//! their results into the `CimStatus` patch.

use anyhow::{Context as _, Result};
use futures_util::StreamExt;
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::batch::v1::{CronJob, Job};
use k8s_openapi::api::core::v1::{
    ConfigMap, PersistentVolumeClaim, Secret, Service,
};
use k8s_openapi::api::networking::v1::Ingress;
use k8s_openapi::api::policy::v1::PodDisruptionBudget;
use k8s_openapi::api::{
    apps::v1::StatefulSet, autoscaling::v2::HorizontalPodAutoscaler,
};
use kube::api::Api;
use kube::runtime::controller::Action;
use kube::runtime::watcher::Config as WatcherConfig;
use kube::ResourceExt;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tracing::info;

use crate::crd::cim::{Cim, ConcurrencyPolicy, KeyRotationSpec};
use crate::finalizer::CIM_FINALIZER;
use crate::manager::{ControllerBuilder, ManagerContext, ReconcilerFuture};
use crate::status::{
    CimCondition, ConditionStatus, ConditionType, DatabaseState, ServerState,
    WebState,
};

/// Handle for the orchestrator's reconcile loop. Shared between
/// the top-level [`reconcile`] function and every child
/// reconciler (`tls`, `database`, `server`, `web`, `key_rotation`,
/// `migration`) so they read child state through the reflector
/// caches instead of paying an API round-trip.
///
/// Previously lived in `controllers::cim` — inlined here so the
/// orchestrator owns its own context type and the
/// `controllers/` module is purely the per-child reconcilers
/// (database, tls, server, web, key_rotation, migration), as its
/// docstring always claimed.
#[derive(Clone)]
pub struct ReconcileCtx {
    /// Reflector-backed cache + client. Cloning the inner
    /// `State` is cheap — every field is an `Arc`.
    pub state: Arc<crate::state::State>,
    /// Prometheus metric vectors.
    pub metrics: Arc<crate::metrics::Metrics>,
    /// Operator namespace — used by per-namespace children that
    /// need the operator's own deployment references.
    pub operator_namespace: String,
    /// Cheap leader-election flag. The top-level
    /// [`reconcile`] gates everything on `is_leader.load()`;
    /// children also read this defensively so they are safe to
    /// invoke from anywhere (not just from [`apply`]).
    pub is_leader: Arc<std::sync::atomic::AtomicBool>,
    /// Kubernetes Event recorder — mirrors the one in
    /// [`ManagerContext`]; passed through so child reconcilers
    /// can publish events on their own lifecycles if needed.
    pub recorder: Arc<crate::events::OperatorRecorder>,
}
/// Build the canonical `OwnerReference` for a `Cim` so child
/// resources inherit the operator's GC. Lives next to
/// [`reconcile`] (its sole caller) since the API version +
/// kind are coupled to the CRD definition in [`crate::crd::cim`].
pub fn cim_owner_reference(
    cim: &Cim,
) -> k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference {
    let meta = &cim.metadata;
    k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference {
        api_version: "cloud.crochee.io/v1alpha1".to_string(),
        kind: "Cim".to_string(),
        name: meta.name.clone().unwrap_or_default(),
        uid: meta.uid.clone().unwrap_or_default(),
        controller: Some(true),
        block_owner_deletion: Some(true),
    }
}
/// Requeue interval after a successful reconcile (kubebuilder
/// `RequeueAfter`).
const REQUEUE_INTERVAL_SECS: u64 = 30;

/// Requeue interval while not holding the leader lease — keeps
/// standby operators responsive without doing real work.
const FOLLOW_INTERVAL_SECS: u64 = 5;

/// Default `KeyRotationSpec` when the user did not opt in via
/// `spec.keyRotation`. Disabled — the operator does NOT
/// auto-create a CronJob unless `keyRotation.enabled = true`.
const KROTATION_DEFAULT: KeyRotationSpec = KeyRotationSpec {
    enabled: false,
    schedule: String::new(),
    rotation_frequency_seconds: 0,
    keep_seconds: 0,
    backoff_limit: 0,
    concurrency_policy: ConcurrencyPolicy::Forbid,
    successful_jobs_history_limit: 0,
    failed_jobs_history_limit: 0,
    suspend: false,
    resources: None,
};

/// Typed reconciler error — implements `std::error::Error + Send + Sync`
/// so the kube-rs finalizer helper accepts it directly.
#[derive(Debug, Error)]
pub enum ReconcileError {
    /// A child reconciler or the status patch failed.
    #[error("{0}")]
    Anyhow(#[from] anyhow::Error),
    /// A Kubernetes API call failed (finalizer merge-patch).
    #[error("kube api: {0}")]
    Kube(#[from] kube::Error),
}

/// `ControllerBuilder` implementation for the `Cim` CRD.
///
/// Add a new CRD by writing a sibling module that implements
/// [`ControllerBuilder`] and registering it in
/// [`crate::config::OperatorConfig::run`].
pub struct CimControllerBuilder;

impl ControllerBuilder for CimControllerBuilder {
    fn kind(&self) -> &'static str {
        "Cim"
    }
    fn build_controller(
        self: Box<Self>,
        ctx: Arc<ManagerContext>,
    ) -> ReconcilerFuture {
        // The Cim CR is the user's entry-point — the operator
        // must observe every Cim regardless of its labels so users
        // never have to know about `app.kubernetes.io/managed-by`
        // to apply a sample. The owned-children `.owns(...)` watchers
        // below still filter by the label so unrelated Deployments /
        // Secrets never reach the controller.
        let api: Api<Cim> = Api::all(ctx.client.clone());
        let main_cfg = WatcherConfig::default();

        // `.owns(...)` adds a metadata-watcher trigger that fires
        // a parent reconcile whenever an owned child of the
        // matching Kind changes. The metadata-only watcher is
        // bandwidth-cheap; full objects arrive via the
        // reflectors in `ctx.state`, which the reconciler reads
        // synchronously.
        // `.owns(...)` metadata-watchers: cluster-wide, no label
        // filter — the operator's children carry `app=<child>`
        // labels, not `app.kubernetes.io/managed-by`, so a label
        // filter here would miss the operator's own children and
        // never trigger parent reconciles. Metadata-only watches
        // are bandwidth-cheap; full objects arrive via the
        // reflectors in `ctx.state`.
        let cfg = WatcherConfig::default();
        // `reconcile_all_on` fires the kubebuilder `OnStartedLeading`
        // semantic: when this replica acquires the lease, every
        // cached `Cim` is re-enqueued immediately. Without it, a
        // quiet `Cim` (no recent watch events) would sit idle
        // until its next change, even though the new leader is
        // supposed to own it now.
        let ctrl = kube::runtime::controller::Controller::new(api, main_cfg)
            .reconcile_all_on(ctx.leader.became_leader())
            .owns(Api::<Deployment>::all(ctx.client.clone()), cfg.clone())
            .owns(Api::<StatefulSet>::all(ctx.client.clone()), cfg.clone())
            .owns(Api::<Service>::all(ctx.client.clone()), cfg.clone())
            .owns(Api::<ConfigMap>::all(ctx.client.clone()), cfg.clone())
            .owns(Api::<Secret>::all(ctx.client.clone()), cfg.clone())
            .owns(Api::<Job>::all(ctx.client.clone()), cfg.clone())
            .owns(Api::<CronJob>::all(ctx.client.clone()), cfg.clone())
            .owns(
                Api::<PersistentVolumeClaim>::all(ctx.client.clone()),
                cfg.clone(),
            )
            .owns(Api::<Ingress>::all(ctx.client.clone()), cfg.clone())
            .owns(
                Api::<HorizontalPodAutoscaler>::all(ctx.client.clone()),
                cfg.clone(),
            )
            .owns(
                Api::<PodDisruptionBudget>::all(ctx.client.clone()),
                cfg.clone(),
            )
            .shutdown_on_signal();

        Box::pin(async move {
            ctrl.run(
                move |cim, ctx| {
                    let ctx = (*ctx).clone();
                    async move { reconcile(ctx, cim).await }
                },
                |obj, err, _ctx| {
                    tracing::error!(
                        object = ?obj.metadata.name,
                        error = ?err,
                        "Cim reconcile error; requeueing"
                    );
                    Action::requeue(Duration::from_secs(10))
                },
                ctx,
            )
            .for_each(|res| async {
                if let Err(e) = res {
                    tracing::error!(error = ?e, "Cim controller stream error");
                }
            })
            .await;
            Ok::<(), anyhow::Error>(())
        })
    }
}

/// Reconcile one `Cim` instance.
///
/// The signature mirrors kubebuilder's `Reconcile`:
/// `(obj, ctx) -> Result<Action, Error>`. The kube-rs Controller
/// invokes this for every enqueue; the `Arc<Cim>` arrives via
/// the configured `Store<Cim>` so we see the same object the
/// watcher observed.
///
/// Finalizer handling is explicit (not via the kube-rs
/// `finalizer` helper): the helper's JSON-patch `Test` op races
/// with the reflector store and fails with `422 Invalid` when the
/// live object already carries the finalizer but the store is
/// stale. We therefore merge-patch the finalizer in and out and
/// gate child work on the leader flag ourselves — the pattern
/// the rustfs operator reference uses.
async fn reconcile(
    ctx: ManagerContext,
    cim: Arc<Cim>,
) -> Result<Action, ReconcileError> {
    let ns = cim.namespace().unwrap_or_default();
    let api: Api<Cim> = Api::namespaced(ctx.client.clone(), ns.as_str());

    // The child reconcilers accept a [`ReconcileCtx`]; build
    let child_ctx = ReconcileCtx {
        state: Arc::clone(&ctx.state),
        metrics: Arc::clone(&ctx.metrics),
        operator_namespace: ctx.config.operator_namespace.clone(),
        is_leader: ctx.leader.is_leader_flag(),
        recorder: Arc::clone(&ctx.recorder),
    };
    let name = cim.name_any();
    let is_deleting = cim.metadata.deletion_timestamp.is_some();

    // Deletion path: announce the deletion attempt, then remove our
    // finalizer so the API server can finish the delete. Children are
    // GC'd via their `OwnerReference` once the finalizer is gone, so
    // no explicit cleanup step is required here. The
    // `spec.database.retentionPolicy` knob is currently honored only
    // by the operator-level deletion of the database StatefulSet +
    // PVCs (kube's garbage collector does the rest); see
    // `docs/operator/reconcile.md` §11.
    if is_deleting {
        if !cim.finalizers().iter().any(|f| f == CIM_FINALIZER) {
            // Nothing to clean up — no finalizer, no-op.
            return Ok(Action::await_change());
        }
        ctx.recorder
            .normal(
                &cim,
                crate::events::reasons::DELETION_STARTED,
                "finalizer cleanup starting; children will be GC'd after removal",
            )
            .await;
        let remaining: Vec<String> = cim
            .finalizers()
            .iter()
            .filter(|f| **f != CIM_FINALIZER)
            .cloned()
            .collect();
        api.patch(
            &name,
            &kube::api::PatchParams::default(),
            &kube::api::Patch::Merge(serde_json::json!({
                "metadata": {"finalizers": remaining}
            })),
        )
        .await?;
        ctx.recorder
            .normal(
                &cim,
                crate::events::reasons::DELETION_COMPLETE,
                "finalizer removed; Cim is now eligible for deletion",
            )
            .await;
        return Ok(Action::await_change());
    }
    // Apply path: ensure the finalizer is present before doing
    // real work. Merge-patch is idempotent — no Test op, no race.
    if !cim.finalizers().iter().any(|f| f == CIM_FINALIZER) {
        let mut finalizers = cim.finalizers().to_vec();
        finalizers.push(CIM_FINALIZER.to_string());
        api.patch(
            &name,
            &kube::api::PatchParams::default(),
            &kube::api::Patch::Merge(serde_json::json!({
                "metadata": {"finalizers": finalizers}
            })),
        )
        .await?;
        // First-time observation of this Cim — publish a
        // `CimCreated` event so end users see operator activity
        // immediately on `kubectl describe`.
        ctx.recorder
            .normal(
                &cim,
                crate::events::reasons::CIM_CREATED,
                "operator has observed this Cim; child resources are being applied",
            )
            .await;
        // The patch triggers a new watch event; apply on the
        // refreshed object.
        return Ok(Action::await_change());
    }
    if !ctx.leader.is_leader() {
        // Standby replica: yield quickly so we don't churn the
        // API server while we wait for the leader. 5s is short
        // enough that takeover picks up almost immediately
        // after the lease flips.
        return Ok(Action::requeue(Duration::from_secs(FOLLOW_INTERVAL_SECS)));
    }

    // Generation-bump event: fire exactly once per reconcile
    // when the user's `.spec` changed since we last observed
    // it. Cheap O(1) check — no extra API call.
    let current_gen = cim.metadata.generation.unwrap_or(0);
    let observed_gen = cim
        .status
        .as_ref()
        .and_then(|s| s.observed_generation)
        .unwrap_or(0);
    if observed_gen > 0 && current_gen > observed_gen {
        ctx.recorder
            .normal(
                &cim,
                crate::events::reasons::SPEC_UPDATED,
                &format!(
                    "spec changed: generation {} -> {}",
                    observed_gen, current_gen
                ),
            )
            .await;
    }
    // `context.Context` passed to `OnStartedLeading` whenever
    // `OnStoppedLeading` fires. kube-rs has no native per-reconcile
    // cancel, so we approximate it with a `tokio::select!`
    // against the falling-edge leader watch. When this replica
    // loses leadership mid-reconcile, we abandon the in-flight
    // work — the new leader will pick the object up via
    // `reconcile_all_on(leader.became_leader())`.
    let mut lost_leader = ctx.leader.lost_leader();

    let apply_outcome = tokio::select! {
        biased;
        _ = lost_leader.next() => {
            tracing::info!(
                cim = %name, ns,
                "lost leadership mid-reconcile; aborting"
            );
            return Ok(Action::await_change());
        }
        res = apply(&child_ctx, cim.clone()) => res,
    };
    if let Err(e) = &apply_outcome {
        child_ctx
            .recorder
            .warning(
                &cim,
                crate::events::reasons::RECONCILE_FAILED,
                &format!("{e:#}"),
            )
            .await;
    }
    apply_outcome.map_err(ReconcileError::from)
}

async fn apply(ctx: &ReconcileCtx, cim: Arc<Cim>) -> Result<Action> {
    let spec = &cim.spec;
    let name = cim.name_any();
    let ns = cim.namespace().unwrap_or_default();
    let owner = cim_owner_reference(&cim);

    info!(cim = %name, ns, "reconciling Cim");

    // `Progressing=True` is recorded at the START of apply so
    // observers can see that the operator is actively working on
    // this Cim. Cleared at the END (after every child
    // reconciled) via `Progressing=False`. The pair of writes
    // means a `Progressing=True` row in `kubectl describe`
    // indicates a half-finished reconcile — usually just because
    // the operator is mid-loop, but stuck if it persists.
    let mut fresh_status = cim.status.clone().unwrap_or_default();
    fresh_status.upsert_condition(CimCondition::now(
        ConditionType::Progressing,
        ConditionStatus::True,
        "Reconciling",
        format!(
            "reconciling generation {}",
            cim.metadata.generation.unwrap_or(0)
        ),
    ));

    // Fan out the four child reconciles that are independent of
    // each other. `tls`, `database`, and `server` only consume
    // the (immutable) `CimSpec` plus `ctx`; they touch disjoint
    // Kinds. `tokio::join!` polls them on the same task and
    // merges onto free tokio workers, so a slow apiserver
    // round-trip on one child no longer blocks the others
    // (serializing these would N× wall-clock cost on a first-time
    // reconcile).
    //
    // `tls.tls_version` is read by the `web` reconciler to stamp
    // a rolling-restart annotation on the cim-web Deployment, so
    // `web` must wait for `tls`. `migration` and `key_rotation`
    // read `database.state == DatabaseState::Ready`, so they
    // wait for `database` to finish.
    //
    // Each child controller is bound to a `let` outside the
    // `join!` so the temporary lives long enough for the future
    // returned by `reconcile(&self, ...)` to keep the borrow
    // alive across `.await`.
    let tls_ctrl = crate::controllers::tls::TlsController {
        client: ctx.state.client.clone(),
        state: Arc::clone(&ctx.state),
    };
    let database_ctrl = crate::controllers::database::DatabaseController {
        client: ctx.state.client.clone(),
        state: Arc::clone(&ctx.state),
    };
    let server_ctrl = crate::controllers::server::ServerController {
        client: ctx.state.client.clone(),
        state: Arc::clone(&ctx.state),
    };
    let (tls_res, database_res, server_res) = tokio::join!(
        tls_ctrl.reconcile(&owner, &name, &ns, &spec.web),
        database_ctrl.reconcile(&owner, &name, &ns, &spec.database),
        server_ctrl.reconcile(&owner, &name, &ns, &spec.server, &spec.database),
    );
    let tls = tls_res.context("tls reconcile failed")?;
    let database_status = database_res.context("database reconcile failed")?;
    let server_status = server_res.context("server reconcile failed")?;

    // Three more children, all dependent on a `tls`/`database`
    // result above but otherwise independent of each other.
    // `web` reads `tls.tls_version`, the other two read
    // `database.state`. We extract `database_ready` once and
    // pass the same `bool` to both.
    let stored_db_status = cim
        .status
        .as_ref()
        .and_then(|s| s.database.clone())
        .unwrap_or_default();
    let database_ready = database_status.state == DatabaseState::Ready;

    // `KROTATION_DEFAULT` is a `const KeyRotationSpec`; we can
    // promote it to a `'static` reference without going through
    // `unwrap_or`'s temporary machinery.

    let key_rotation_spec: &KeyRotationSpec = match spec.key_rotation.as_ref() {
        Some(s) => s,
        None => &KROTATION_DEFAULT,
    };
    let web_ctrl = crate::controllers::web::WebController {
        client: ctx.state.client.clone(),
        state: Arc::clone(&ctx.state),
    };
    let migration_ctrl = crate::controllers::migration::MigrationController {
        client: ctx.state.client.clone(),
        state: Arc::clone(&ctx.state),
    };
    let key_rotation_ctrl = crate::controllers::key_rotation::Controller {
        client: ctx.state.client.clone(),
        state: Arc::clone(&ctx.state),
    };
    let (web_res, migration_res, key_rotation_res) = tokio::join!(
        web_ctrl.reconcile(&owner, &name, &ns, &spec.web, tls.tls_version),
        migration_ctrl.reconcile(
            &owner,
            &name,
            &ns,
            &spec.database,
            &spec.server,
            database_ready,
            &stored_db_status,
        ),
        key_rotation_ctrl.reconcile(
            &owner,
            &name,
            &ns,
            &ctx.operator_namespace,
            key_rotation_spec,
            &spec.database,
            &spec.server,
            database_ready,
        ),
    );
    let web_status = web_res.context("web reconcile failed")?;
    let migration = migration_res.context("migration reconcile failed")?;
    let key_rotation_outcome =
        key_rotation_res.context("key rotation reconcile failed")?;
    fresh_status.upsert_condition(tls.ca_condition.clone());
    fresh_status.upsert_condition(tls.cert_condition.clone());
    let ca_status = tls.ca_condition.status;
    let cert_status = tls.cert_condition.status;
    fresh_status.upsert_condition(server_ready_condition(
        &server_status.state,
        server_status.ready_replicas,
        spec.server.replicas,
    ));
    fresh_status.upsert_condition(web_ready_condition(&web_status));
    fresh_status.upsert_condition(database_condition(&database_status));
    fresh_status.upsert_condition(migration.condition.clone());
    let key_rotation_condition = key_rotation_outcome.condition.clone();
    fresh_status.upsert_condition(key_rotation_outcome.condition);
    // reconciled. Combined with the `True` written at the top of
    // apply(), a stuck `Progressing=True` row means the operator
    // started but never finished — almost always a transient
    // failure we requeue on.
    fresh_status.upsert_condition(CimCondition::now(
        ConditionType::Progressing,
        ConditionStatus::False,
        "ApplyComplete",
        format!(
            "reconcile of generation {} finished",
            cim.metadata.generation.unwrap_or(0)
        ),
    ));

    // `Reconciled=True` iff every child condition is `True` AND
    // the observed generation matches the metadata generation.
    // `observed_generation` is written below — at this point we
    // know every child succeeded, so the check reduces to
    // "every condition True".
    let all_children_true = [
        ca_status,
        cert_status,
        server_ready_condition(
            &server_status.state,
            server_status.ready_replicas,
            spec.server.replicas,
        )
        .status,
        web_ready_condition(&web_status).status,
        database_condition(&database_status).status,
        migration.condition.status.clone(),
        key_rotation_condition.status.clone(),
    ]
    .iter()
    .all(|s| matches!(s, ConditionStatus::True));
    fresh_status.upsert_condition(CimCondition::now(
        ConditionType::Reconciled,
        if all_children_true {
            ConditionStatus::True
        } else {
            ConditionStatus::False
        },
        if all_children_true {
            "AllChildrenReady"
        } else {
            "ChildrenNotReady"
        },
        if all_children_true {
            "all child resources reached Ready".to_string()
        } else {
            "one or more child resources not Ready".to_string()
        },
    ));

    // Edge-triggered `Ready` event: only publish on the
    // `False -> True` transition (not on every reconcile where
    // we are already Ready). Cheap because `upsert_condition`
    // preserves `lastTransitionTime` when the (type, status,
    // reason) triple is unchanged — we compare the freshly
    // inserted condition against the one we just replaced.
    if all_children_true {
        let previously_ready = cim
            .status
            .as_ref()
            .and_then(|s| {
                s.conditions
                    .iter()
                    .find(|c| c.r#type == ConditionType::Reconciled)
            })
            .map(|c| matches!(c.status, ConditionStatus::True))
            .unwrap_or(false);
        if !previously_ready {
            ctx.recorder
                .normal(
                    &cim,
                    crate::events::reasons::ALL_CHILDREN_READY,
                    "all child conditions transitioned to True",
                )
                .await;
        }
    }

    fresh_status.database = Some(merge_database_status(
        fresh_status.database,
        &database_status,
        &migration,
    ));
    fresh_status.server = Some(server_status);
    fresh_status.web = Some(web_status);
    fresh_status.key_rotation = Some(key_rotation_outcome.status);
    fresh_status.observed_generation = cim.metadata.generation;
    fresh_status.message = String::new();
    fresh_status.recompute_phase();
    // `phase`/`conditions`. Replace (PUT) the status subresource
    // with a full serialized `Cim` object: the kind apiserver
    // rejects a bare status payload (`Object 'Kind' is missing`)
    // and prunes merge-patched status fields (observed on
    // kindest/node v1.31).
    //
    // Short-circuit when the freshly computed status is semantically
    // identical to the prior one. The reconciler runs every ~30s per
    // `Cim` regardless of whether anything changed; a quiet cluster
    // otherwise pays one apiserver PUT per CR per reconcile loop.
    // `status_semantically_equal` ignores noise fields
    // (`lastTransitionTime`, free-form `message`) that do not affect
    // what `kubectl get` / `kubectl describe` render.
    if !crate::status::status_semantically_equal(
        cim.status.as_ref(),
        &fresh_status,
    ) {
        let mut status_obj = cim.as_ref().clone();
        status_obj.status = Some(fresh_status);
        let api: Api<Cim> =
            Api::namespaced(ctx.state.client.clone(), ns.as_str());
        replace_status_with_retry(
            &api,
            &name,
            &kube::api::PostParams::default(),
            &status_obj,
        )
        .await
        .context("Cim status patch failed")?;
    }

    ctx.metrics
        .reconcile_total
        .with_label_values(&["cim", "ok"])
        .inc();
    Ok(Action::requeue(Duration::from_secs(REQUEUE_INTERVAL_SECS)))
}

fn server_ready_condition(
    state: &ServerState,
    ready: i32,
    desired: i32,
) -> CimCondition {
    let body = format!("{ready}/{desired} replicas ready");
    match state {
        ServerState::Ready => CimCondition::now(
            ConditionType::ServerReady,
            ConditionStatus::True,
            "DeploymentReady",
            body,
        ),
        ServerState::Degraded => CimCondition::now(
            ConditionType::ServerReady,
            ConditionStatus::False,
            "DeploymentDegraded",
            body,
        ),
        ServerState::Pending => CimCondition::now(
            ConditionType::ServerReady,
            ConditionStatus::Unknown,
            "DeploymentPending",
            body,
        ),
    }
}

fn web_ready_condition(status: &crate::status::WebStatus) -> CimCondition {
    match status.state {
        WebState::Ready => CimCondition::now(
            ConditionType::WebReady,
            ConditionStatus::True,
            "DeploymentReady",
            "web Deployment ready",
        ),
        WebState::Pending => CimCondition::now(
            ConditionType::WebReady,
            ConditionStatus::Unknown,
            "DeploymentPending",
            "waiting for replicas",
        ),
        WebState::Disabled => CimCondition::now(
            ConditionType::WebReady,
            ConditionStatus::True,
            "Disabled",
            "spec.web.enabled=false",
        ),
    }
}

fn database_condition(status: &crate::status::DatabaseStatus) -> CimCondition {
    let body = format!(
        "{}/{} replicas ready",
        status.ready_replicas,
        status.ready_replicas.max(1)
    );
    match status.state {
        DatabaseState::Ready => CimCondition::now(
            ConditionType::DatabaseReady,
            ConditionStatus::True,
            "StatefulSetReady",
            body,
        ),
        DatabaseState::Pending => CimCondition::now(
            ConditionType::DatabaseReady,
            ConditionStatus::Unknown,
            "DatabasePending",
            body,
        ),
        DatabaseState::Failed => CimCondition::now(
            ConditionType::DatabaseReady,
            ConditionStatus::False,
            "DatabaseFailed",
            body,
        ),
    }
}

/// Replace a `Cim` status subresource, retrying once on a 409
/// Conflict. The HA operator runs two replicas behind a leader
/// lease, but the lease hand-off window plus the periodic 30 s
/// requeue still lets two reconciles reach the apiserver with
/// the same `resource_version`. Without retry, the loser sees
/// `409 Conflict`, the controller stream reports a
/// `ReconcilerFailed` error, and the orchestrator exits the
/// per-CR reconcile loop on this generation. A single re-PUT
/// is enough to break the tie in practice; if the second
/// attempt also conflicts the caller will surface the error.
async fn replace_status_with_retry(
    api: &Api<Cim>,
    name: &str,
    pp: &kube::api::PostParams,
    obj: &Cim,
) -> Result<Cim, kube::Error> {
    match api.replace_status(name, pp, obj).await {
        Ok(c) => Ok(c),
        Err(kube::Error::Api(status)) if status.code == 409 => {
            api.replace_status(name, pp, obj).await
        }
        Err(e) => Err(e),
    }
}

fn merge_database_status(
    prev: Option<crate::status::DatabaseStatus>,
    db: &crate::status::DatabaseStatus,
    migration: &crate::controllers::migration::MigrationOutcome,
) -> crate::status::DatabaseStatus {
    use crate::controllers::migration::MigrationOutcome;
    let mut out = db.clone();
    if let Some(prev) = prev {
        out.pvc_names = prev.pvc_names.clone();
        // Keep the last successful migration version across
        // loops: the fresh `db` status always carries an empty
        // `migrated_version`, and a failed/in-flight migration
        // outcome must not wipe the record of what already
        // applied.
        if out.migrated_version.is_empty() {
            out.migrated_version = prev.migrated_version.clone();
        }
    }
    out.migrate_version = migration.cm_version.clone();
    if !migration.migrated_version.is_empty() {
        out.migrated_version = migration.migrated_version.clone();
    }
    out.migration_in_progress = matches!(
        migration,
        MigrationOutcome {
            in_progress: true,
            ..
        }
    );
    out.rollback_attempts = migration.rollback_attempts;
    out.last_migration_error = migration.last_error.clone();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_kind_is_cim() {
        assert_eq!(CimControllerBuilder.kind(), "Cim");
    }

    #[test]
    fn requeue_interval_is_thirty_seconds() {
        assert_eq!(REQUEUE_INTERVAL_SECS, 30);
        assert_eq!(FOLLOW_INTERVAL_SECS, 5);
    }
}
