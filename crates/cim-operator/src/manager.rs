//! `Manager` — the operator process's top-level orchestrator.
//!
//! The `Manager` is the kube-rs analogue of a kubebuilder
//! [`Manager`](https://book.kubebuilder.io/reference/manager.html):
//! it owns the [`kube::Client`], the [`State`] reflector cache, the
//! Prometheus [`Metrics`], the [`LeaderElection`] handle, and the
//! set of registered CRD controllers. Every controller is plugged
//! in via the [`ControllerBuilder`] trait so adding a new CRD is a
//! localized change.
//!
//! ```text
//!   ┌──────────────┐   owns    ┌────────────────┐
//!   │   Manager    │──────────▶│ Controller(s)  │   one per CRD
//!   └──────┬───────┘           └────────┬───────┘
//!          │  Arc<State>                │  Arc<State>
//!          ▼                            ▼
//!   ┌──────────────────────────────────────┐
//!   │  Reflector cache (one Store per Kind) │
//!   └──────────────────────────────────────┘
//! ```
//!
//! ## Background reading
//!
//! * [`kube::runtime::Controller`] — primary control-loop primitive.
//! * [`kube::runtime::reflector::Store`] — typed read-side cache.
//! * [`kube::runtime::watcher`] — server-side watch stream that
//!   drives the reflector.
//! * [`kube::runtime::finalizer`] — finalizer add/remove helper.
//!
//! ## Adding a new CRD
//!
//! 1. Define a new module under [`crate::crd`] with the typed spec
//!    (`#[derive(CustomResource, …)]`).
//! 2. Implement [`ControllerBuilder`] for that CRD's
//!    `Controller` (a struct that owns the parts of `State` it
//!    needs).
//! 3. Register the builder in [`crate::config::OperatorConfig::run`]
//!    via [`Manager::add_builder`].
//!
//! Each builder returns a [`ReconcilerFuture`] that drives one
//! [`kube::runtime::controller::Controller`] until the [`Manager`]
//! is shut down.
//!
//! ## Leader election
//!
//! [`spawn_leader_loop`] mirrors client-go's `LeaderElector.Run`:
//! optimistic fast path (PUT with `resourceVersion`) → slow path
//! (`Get` → branch on holder/staleness) → takeover. The
//! [`LeaderElection`] handle exposes a cheap [`AtomicBool`] for
//! hot-path gating and a [`tokio::sync::watch`] channel that
//! emits on every rising edge so subscribers (typically
//! `Controller::reconcile_all_on`) can re-enqueue every cached
//! object — the `OnStartedLeading` semantic.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{Context as _, Result};
use futures_util::stream::{FuturesUnordered, StreamExt as _};
use futures_util::Stream;
use k8s_openapi::api::coordination::v1::{Lease, LeaseSpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::MicroTime;
use kube::api::{Api, PostParams};

use kube::Client;
use rand::Rng;
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

use crate::config::OperatorConfig;
use crate::metrics::Metrics;
use crate::state::State;
/// Current wall-clock time as a [`jiff::Timestamp`] so the lease
/// fields can wrap it in [`MicroTime`].
fn ts_now() -> jiff::Timestamp {
    let secs = chrono::Utc::now().timestamp();
    jiff::Timestamp::from_second(secs).expect("current time within jiff range")
}

/// One pinned boxed future driving a single CRD kind.
/// Returned by every [`ControllerBuilder::build_controller`]
///
/// implementation and awaited concurrently by
/// [`Manager::run_until_shutdown`].
pub type ReconcilerFuture =
    Pin<Box<dyn Future<Output = Result<()>> + Send + 'static>>;

/// Builder that produces a [`ReconcilerFuture`] for one CRD kind.
/// Mirrors kubebuilder's
/// [`Controller`](https://book.kubebuilder.io/cronjob-tutorial/basic-finalizer.html)
/// construction: a builder is registered once, materialized once,
/// and the resulting `ReconcilerFuture` runs until the operator
/// shuts down.
///
/// # Implementation contract
///
/// Implementors MUST:
///
/// * respect [`ctx.leader.is_leader()`](LeaderElection::is_leader) — skip work
///   while a peer holds the lease;
/// * subscribe to [`LeaderElection::became_leader`] as a
///   `reconcile_all_on` trigger so becoming leader fans a reconcile
///   out to every cached object;
/// * call [`kube::runtime::controller::Controller::shutdown_on_signal`]
///   so SIGINT / SIGTERM stop the loop;
/// * never panic — surface every error via `tracing::error!` and
///   the returned `Result`.
pub trait ControllerBuilder: Send + 'static {
    /// The `kube::runtime::controller::Controller` kind the
    /// builder wraps. Used for log labels.
    fn kind(&self) -> &'static str;

    /// Build a [`ReconcilerFuture`] that drives this CRD's
    /// controller until shutdown.
    fn build_controller(
        self: Box<Self>,
        ctx: Arc<ManagerContext>,
    ) -> ReconcilerFuture;
}

/// Shared context handed to every [`ControllerBuilder`].
///
/// Cloning a `ManagerContext` is cheap: every field is `Arc` /
/// `Client` under the hood. The set of fields matches what
/// kubebuilder's `Manager` exposes (`GetClient`, `GetConfig`,
/// `GetCache`, …) — but reduced to what `cim-operator` actually
/// consumes.
#[derive(Clone)]
pub struct ManagerContext {
    /// Operator process configuration.
    pub config: Arc<OperatorConfig>,
    /// Kubernetes API client (cheap to clone).
    pub client: Client,
    /// Reflector-backed cache of every Kind the operator watches.
    pub state: Arc<State>,
    /// Prometheus metrics.
    pub metrics: Arc<Metrics>,
    /// Leader-election handle — see [`LeaderElection`].
    pub leader: Arc<LeaderElection>,
    /// Event recorder — see [`crate::events::OperatorRecorder`].
    /// Emits Kubernetes Events on important `Cim` lifecycle
    /// transitions (`kubectl describe` / `kubectl get events`).
    pub recorder: Arc<crate::events::OperatorRecorder>,
}

impl std::fmt::Debug for ManagerContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagerContext")
            .field("config", &*self.config)
            .field("client", &"<kube::Client>")
            .field("state", &*self.state)
            .field("metrics", &"<Arc<Metrics>>")
            .field("leader", &*self.leader)
            .field("recorder", &"<Arc<OperatorRecorder>>")
            .finish()
    }
}

/// The operator's top-level orchestrator.
///
/// Constructed in [`crate::runtime::run`]; controllers are
/// registered via [`Manager::add_builder`]; the whole process is
/// driven to completion by [`Manager::run_until_shutdown`].
pub struct Manager {
    ctx: Arc<ManagerContext>,
    builders: Vec<Box<dyn ControllerBuilder>>,
    /// Human-readable label per registered builder, used in
    /// `info!` logging so operators can attribute restarts and
    /// errors to the right CRD.
    labels: Vec<String>,
}

impl std::fmt::Debug for Manager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Manager")
            .field("labels", &self.labels)
            .finish()
    }
}

impl Manager {
    /// Build a `Manager` from a [`kube::Client`], a populated
    /// [`State`] (reflector caches already running), a Prometheus
    /// [`Metrics`] handle, a shared [`LeaderElection`] handle,
    /// and an [`OperatorRecorder`](crate::events::OperatorRecorder).
    /// The leader election starts in the "follower" state; the
    /// loop flips it.
    pub fn new(
        config: OperatorConfig,
        client: Client,
        state: State,
        metrics: Arc<Metrics>,
        leader: Arc<LeaderElection>,
        recorder: Arc<crate::events::OperatorRecorder>,
    ) -> Self {
        let ctx = ManagerContext {
            config: Arc::new(config),
            client,
            state: Arc::new(state),
            metrics,
            leader,
            recorder,
        };
        Self {
            ctx: Arc::new(ctx),
            builders: Vec::new(),
            labels: Vec::new(),
        }
    }
    /// Register a [`ControllerBuilder`] with a human-readable
    /// label (the CRD's `Kind` is the conventional value).
    ///
    /// Order of registration is the order in which builders
    /// appear in startup logs; runtime execution is concurrent,
    /// so ordering only affects log output.
    pub fn add_builder<B>(&mut self, label: impl Into<String>, builder: B)
    where
        B: ControllerBuilder,
    {
        self.labels.push(label.into());
        self.builders.push(Box::new(builder));
    }

    /// Borrow the shared [`ManagerContext`].
    #[must_use]
    pub fn context(&self) -> Arc<ManagerContext> {
        Arc::clone(&self.ctx)
    }

    /// Run every registered controller concurrently until SIGINT
    /// or SIGTERM. Returns the first error observed after logging
    /// every subsequent one.
    pub async fn run_until_shutdown(self) -> Result<()> {
        let Self {
            ctx,
            builders,
            labels,
        } = self;
        info!(crds = ?labels, "starting manager");
        let mut futures = FuturesUnordered::new();
        for (label, builder) in labels.into_iter().zip(builders) {
            let ctx_for_builder = Arc::clone(&ctx);
            let label_for_log = label.clone();
            let fut = async move {
                let res = builder.build_controller(ctx_for_builder).await;
                match &res {
                    Ok(()) => {
                        info!(crd = %label_for_log, "controller exited cleanly");
                    }
                    Err(e) => {
                        error!(
                            crd = %label_for_log,
                            error = %e,
                            "controller exited with error"
                        );
                    }
                }
                res
            };
            futures.push(Box::pin(fut) as ReconcilerFuture);
        }

        let mut first_err: Option<anyhow::Error> = None;
        while let Some(res) = futures.next().await {
            if let Err(e) = res {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Spawn the axum-based probe / metrics server on the
    /// configured bind address. The returned handle resolves to
    /// `()` when the server exits (either because `serve()`
    /// returned or because it crashed).
    pub fn spawn_webhook(&self) -> tokio::task::JoinHandle<()> {
        let ready_cache =
            Arc::new(std::sync::Mutex::new(crate::webhook::ReadyCache::new()));
        let state = crate::webhook::WebState::new(
            self.ctx.client.clone(),
            self.ctx.leader.is_leader_flag(),
            ready_cache,
        );
        let web =
            crate::webhook::Web::with_state(self.ctx.config.bind_addr, state);
        tokio::spawn(async move {
            if let Err(e) = web.serve().await {
                error!(error = %e, "probe server exited");
            }
        })
    }
}

// =====================================================================
// Leader election
// =====================================================================
//
// The implementation below is a Rust analogue of client-go's
// `tools/leaderelection`: every reconcile of the loop calls
// `tryAcquireOrRenew`, which:
//
//   1. **Fast path** — if we still believe we're leader AND the
//      lease we last observed is younger than its
//      `lease_duration_seconds`, PUT the spec back with the
//      existing `acquire_time` / `lease_transitions` and the
//      observed `resourceVersion`. A `409 Conflict` means somebody
//      else won the race; we fall through to the slow path. This
//      matches `tryAcquireOrRenew`'s first branch in client-go and
//      is the mechanism that demotes a stale leader instantly when
//      another replica takes over.
//
//   2. **Slow path** — `Get` the lease. If absent, create it.
//      If `holder_identity == ours`, PUT a renewed spec back.
//      If `holder_identity != ours` and `renew_time + TTL < now`,
//      bump `lease_transitions` and PUT a takeover spec back.
//
// We deliberately use `replace` (PUT) instead of
// `patch(Merge)` so that stale `resourceVersion`s surface as
// `409 Conflict` and demote us — `Merge` patches never conflict.

// Leader-election constants. Mirrors the kubebuilder defaults
// (`LeaseDuration = 15s`, `RenewDeadline = 10s`, `RetryPeriod =
// 2s`); the durations are generous enough to survive a slow API
// server without losing leadership but short enough that takeover
// after a frozen leader is reasonably prompt.
const LEASE_NAME: &str = "cim-operator";
const LEASE_TTL_SECONDS: i32 = 30;
const LEASE_RENEW_SECONDS: u64 = 10;
/// Shorter sleep used after a renewal *failure* so a transient
/// apiserver blip is recovered quickly instead of waiting the
/// full lease-renew cadence. Mirrors the rustfs-operator
/// `retry_period = 2s` knob.
const LEASE_RETRY_SECONDS: u64 = 2;
/// path. Mirrors `LeaderElector.observedRecord` in client-go.
#[derive(Default)]
struct ObservedLease {
    /// `resourceVersion` of the Lease object we last observed.
    /// `None` means we have not observed it yet.
    resource_version: Option<String>,
    /// Spec we last observed (used to preserve `acquire_time`
    /// and `lease_transitions` on renewal).
    spec: Option<LeaseSpec>,
}
/// Handle shared between [`spawn_leader_loop`] and every
/// [`ControllerBuilder`]. The handle owns the cheap shared state
/// (`AtomicBool` for hot-path gating, the rising-edge watch for
/// `reconcile_all_on`, the observed-lease cache used by the
/// optimistic fast path).
///
/// Cheap to clone (`Arc` inside); never re-implements the renewal
/// loop — that's [`spawn_leader_loop`]'s job.
pub struct LeaderElection {
    /// Holder identity for this replica (`<hostname>-<8-hex>`).
    /// Compared against `spec.holderIdentity` to decide whether a
    /// `Get`-returned lease is "ours". Stable for the lifetime of
    /// the process.
    holder: String,
    /// Cheap inline leader check used by reconcilers' hot path.
    is_leader: Arc<AtomicBool>,
    /// Watch channel that mirrors [`Self::is_leader`]. Rising
    /// edges power [`Self::became_leader`] (the
    /// `reconcile_all_on` trigger); falling edges power
    /// [`Self::lost_leader`] (the in-flight cancel signal).
    state_tx: watch::Sender<bool>,
    /// Observed lease cache used by the optimistic fast path.
    /// Mutex-guarded because the renew loop is the sole writer
    /// and the reconcilers are read-only consumers.
    observed: Mutex<ObservedLease>,
}

impl LeaderElection {
    /// Construct a fresh `LeaderElection` for one operator pod.
    /// `holder` must be unique per replica — see
    /// [`build_holder_identity`].
    pub fn new(holder: String) -> Arc<Self> {
        let (state_tx, _initial_rx) = watch::channel(false);
        Arc::new(Self {
            holder,
            is_leader: Arc::new(AtomicBool::new(false)),
            state_tx,
            observed: Mutex::new(ObservedLease::default()),
        })
    }
    /// client-go. Use this on the reconciler hot path.
    pub fn is_leader(&self) -> bool {
        self.is_leader.load(Ordering::Acquire)
    }

    /// Clone of the cheap [`AtomicBool`] flag for callers that
    /// want to share it (e.g. [`crate::webhook::WebState`]). Most
    /// callers should prefer [`Self::is_leader`].
    pub fn is_leader_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.is_leader)
    }

    /// Holder identity this replica will write to the lease.
    pub fn holder(&self) -> &str {
        &self.holder
    }

    /// Lock guard for the observed-lease cache. Used by the renew
    /// loop to read/write the last-seen `resourceVersion` and
    /// spec; reconcilers never touch it.
    fn observed_lock(&self) -> MutexGuard<'_, ObservedLease> {
        self.observed.lock().expect("observed lock poisoned")
    }

    /// Stream that emits `()` on every rising edge (`false` →
    /// `true`). Feed it to `Controller::reconcile_all_on` for the
    /// kubebuilder `OnStartedLeading` semantic.
    pub fn became_leader(&self) -> LeaderEdgeStream {
        LeaderEdgeStream::new(self.state_tx.subscribe(), true, false)
    }

    /// Stream that emits `()` on every falling edge (`true` →
    /// `false`). Feed it into a `tokio::select!` inside the
    /// reconciler so in-flight reconciles abort when we lose
    /// leadership — the kubebuilder `OnStoppedLeading` semantic
    /// (which cancels the context handed to `OnStartedLeading`).
    pub fn lost_leader(&self) -> LeaderEdgeStream {
        LeaderEdgeStream::new(self.state_tx.subscribe(), false, true)
    }

    /// Release the lease (clear `holderIdentity` so the
    /// standby replica can take over immediately instead of
    /// waiting `LEASE_TTL_SECONDS` for the lease to expire).
    ///
    /// Mirrors `LeaseLock.Release` in client-go and
    /// `LeaderElector.release` in the rustfs
    /// `kube-leader-election` crate. Called from the operator's
    /// shutdown path on SIGINT/SIGTERM.
    pub async fn release(
        &self,
        api: &Api<Lease>,
        namespace: &str,
    ) -> Result<()> {
        let lease = api.get_opt(LEASE_NAME).await?;
        let Some(lease) = lease else {
            return Ok(());
        };
        // Only release if we still hold the lease — never
        // overwrite somebody else's holder_identity.
        let ours = lease
            .spec
            .as_ref()
            .and_then(|s| s.holder_identity.clone())
            .map(|h| h == self.holder)
            .unwrap_or(false);
        if !ours {
            return Ok(());
        }
        let now = ts_now();
        let renew_transitions = lease
            .spec
            .as_ref()
            .and_then(|s| s.lease_transitions)
            .unwrap_or(0);
        let release_spec = LeaseSpec {
            holder_identity: Some(String::new()),
            lease_duration_seconds: Some(1),
            acquire_time: Some(MicroTime(now)),
            renew_time: Some(MicroTime(now)),
            lease_transitions: Some(renew_transitions),
            preferred_holder: None,
            strategy: None,
        };
        let rv = lease.metadata.resource_version.clone();
        let mut meta = lease.metadata.clone();
        meta.name = Some(LEASE_NAME.to_string());
        meta.namespace = Some(namespace.to_string());
        meta.resource_version = rv;
        let released = Lease {
            metadata: meta,
            spec: Some(release_spec),
        };
        api.replace(LEASE_NAME, &PostParams::default(), &released)
            .await
            .context("could not release lease")?;
        // Demote locally so the rest of the shutdown sees the
        // falling edge and in-flight reconciles abort.
        self.is_leader.store(false, Ordering::Release);
        let _ = self.state_tx.send(false);
        Ok(())
    }
}
impl std::fmt::Debug for LeaderElection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaderElection")
            .field("holder", &self.holder)
            .field("is_leader", &self.is_leader.load(Ordering::Acquire))
            .finish()
    }
}
/// `Stream` over a `tokio::sync::watch<bool`>` that yields `()` only
/// when the watched value first transitions to `target`. Use
/// [`LeaderElection::became_leader`] (rising) or
/// [`LeaderElection::lost_leader`] (falling) for the two
/// kubebuilder semantics `OnStartedLeading` / `OnStoppedLeading`.
/// `tokio-stream` is already a transitive dependency (via `kube`'s
/// `runtime::WatchStreamExt`), but the manual adapter matches
/// `tokio_stream::wrappers::WatchStream::map(|_| ())` with a single
/// `filter(|v| *v == target)` and lets us avoid the `tokio-stream`
/// direct dep.
pub struct LeaderEdgeStream {
    rx: watch::Receiver<bool>,
    prev: bool,
    target: bool,
}

impl LeaderEdgeStream {
    fn new(rx: watch::Receiver<bool>, target: bool, initial: bool) -> Self {
        Self {
            rx,
            prev: initial,
            target,
        }
    }

    fn poll_inner(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<()>> {
        poll_edge(&mut self.rx, &mut self.prev, self.target, cx)
    }
}

impl Stream for LeaderEdgeStream {
    type Item = ();

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.poll_inner(cx)
    }
}

/// Shared edge-poll loop for [`LeaderEdgeStream`]. Drives
/// `rx.changed()` to completion inside its own scope (so the `&mut
/// rx` borrow is released before we read the new value), then yields
/// `()` whenever the watched bool first transitions to `target`.
fn poll_edge(
    rx: &mut watch::Receiver<bool>,
    prev: &mut bool,
    target: bool,
    cx: &mut std::task::Context<'_>,
) -> std::task::Poll<Option<()>> {
    // Drive the await to completion inside an async block; the
    // block's `await` is a yield point so the borrow checker
    // releases the `&mut rx` borrow held by `changed()` once the
    // future resolves. We can then safely call `borrow_and_update`.
    let poll_fut = std::pin::pin!(async {
        rx.changed().await.ok()?;
        Some(*rx.borrow_and_update())
    });
    let mut fut = poll_fut;
    match fut.as_mut().poll(cx) {
        std::task::Poll::Pending => std::task::Poll::Pending,
        std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
        std::task::Poll::Ready(Some(now)) => {
            *prev = now;
            if now == target {
                std::task::Poll::Ready(Some(()))
            } else {
                // Re-arm: keep polling until we see the desired edge.
                cx.waker().wake_by_ref();
                std::task::Poll::Pending
            }
        }
    }
}
/// Build a unique holder identity per replica. Mirrors
/// controller-runtime's `hostname + uuid` recipe: the pod name is
/// already unique, but the kubelet does not guarantee it stays
/// unique across replicas in pathological setups (e.g. `HOSTNAME`
/// env var absent in `kind`/local dev). The 8-hex suffix
/// eliminates that collision class entirely.
pub fn build_holder_identity() -> String {
    let mut buf = [0u8; 4];
    rand::rng().fill_bytes(&mut buf);
    let suffix = buf.iter().map(|b| format!("{b:02x}")).collect::<String>();
    match hostname() {
        Some(h) if !h.is_empty() => format!("{h}-{suffix}"),
        _ => format!("cim-operator-{suffix}"),
    }
}

fn hostname() -> Option<String> {
    std::env::var("HOSTNAME").ok().filter(|s| !s.is_empty())
}

/// Spawn the leader-election loop. The loop runs forever; the
/// caller is responsible for cancellation (typically by aborting
/// the task at process exit).
///
/// `cfg.operator_namespace` is the namespace the lease lives in
/// (so the operator can be deployed into any namespace — the
/// previous implementation hardcoded `cim-system` here, which
/// silently demoted the operator on any non-default namespace).
///
/// ## Shutdown semantics
///
/// On graceful shutdown (SIGINT/SIGTERM), [`runtime::run`](crate::runtime::run)
/// calls [`LeaderElection::release`] before aborting the loop.
/// This clears the lease's `holderIdentity` so the standby
/// operator (or the rolling replacement pod) can take over
/// without waiting `LEASE_TTL_SECONDS` for the lease to expire.
pub fn spawn_leader_loop(
    client: Client,
    cfg: Arc<OperatorConfig>,
    leader: Arc<LeaderElection>,
) -> tokio::task::JoinHandle<()> {
    let holder = leader.holder().to_string();
    let namespace = cfg.operator_namespace.clone();
    let lease_api: Api<Lease> = Api::namespaced(client, &namespace);

    tokio::spawn(async move {
        // `was_errored` gates per-iteration error logs so a
        // sustained apiserver outage produces one `error!` line
        // per replica and a single `info!("leader loop recovered")`
        // once the apiserver comes back, instead of one per
        // `LEASE_RETRY_SECONDS` per replica.
        let mut was_errored = false;
        loop {
            let outcome =
                try_acquire_or_renew(&lease_api, &namespace, &leader).await;
            // Pick the next sleep from the outcome: errors
            // retry quickly so a transient apiserver blip is
            // recovered without waiting the full renew cadence;
            // successful renews wait long enough to keep our
            // `PUT /lease` rate below one per ~10s under steady
            // state. The successful cadence matches the
            // kubebuilder default (`lease_duration / 3`).
            let next_sleep = match outcome.as_ref() {
                Ok(_) => Duration::from_secs(LEASE_RENEW_SECONDS),
                Err(_) => Duration::from_secs(LEASE_RETRY_SECONDS),
            };
            // Was this iteration a successful apiserver round
            // trip (any `Ok(_)`)? We use it to reset the error
            // edge below *before* we move `outcome` into the
            // match arm.
            let succeeded = outcome.is_ok();
            match outcome {
                Ok(Transition::Acquired)
                | Ok(Transition::Renewed)
                | Ok(Transition::TakenOver) => {
                    let was_follower =
                        leader.is_leader.swap(true, Ordering::Release);
                    if was_follower {
                        // Rising edge. Subscribers consume this
                        // for two purposes:
                        //   * `Controller::reconcile_all_on`
                        //     re-enqueues every cached object
                        //     (`OnStartedLeading`).
                        //   * In-flight reconcilers that are
                        //     `tokio::select!`ing on
                        //     `lost_leader()` see the change and
                        //     *continue* — only the falling edge
                        //     cancels them.
                        let _ = leader.state_tx.send(true);
                        info!(
                            holder = %holder,
                            ns = %namespace,
                            "operator became leader"
                        );
                    } else {
                        // Steady-state renew: stay quiet. Logging
                        // every `LEASE_RENEW_SECONDS` produces a
                        // high-volume noise line on long-lived
                        // leaders and is operationally useless
                        // (the rising edge already announced
                        // leadership). Operators that want this
                        // telemetry can enable `RUST_LOG=debug`.
                        debug!(holder = %holder, "lease renewed");
                    }
                }
                Ok(Transition::Lost) => {
                    let was_leader =
                        leader.is_leader.swap(false, Ordering::Release);
                    // Always send the falling edge — both rising
                    // and falling subscribers must observe it, so
                    // reconciliation that started under the
                    // previous leader aborts (the kubebuilder
                    // `OnStoppedLeading` semantic).
                    let _ = leader.state_tx.send(false);
                    if was_leader {
                        info!(
                            holder = %holder,
                            "operator lost leadership; becoming follower"
                        );
                    }
                    // Already-follower renewal: stay quiet. The
                    // initial "operator is a follower" line was
                    // never useful (every replica prints it on
                    // boot before the leader is even known) and
                    // repeating it every `LEASE_RENEW_SECONDS`
                    // adds nothing once the steady state is
                    // established.
                }
                Err(e) => {
                    if !was_errored {
                        // Edge-triggered: only log the *first*
                        // failure so a sustained apiserver outage
                        // produces one line per replica, not one
                        // per `LEASE_RETRY_SECONDS` per replica.
                        error!(error = %e, "leader loop error; demoting to follower");
                    } else {
                        debug!(error = %e, "leader loop still failing");
                    }
                    was_errored = true;
                    leader.is_leader.store(false, Ordering::Release);
                    let _ = leader.state_tx.send(false);
                }
            }
            if succeeded && was_errored {
                info!("leader loop recovered");
                was_errored = false;
            }
            tokio::time::sleep(next_sleep).await;
        }
    })
}
#[derive(Debug, PartialEq, Eq)]
enum Transition {
    /// Created the lease — we hold it now.
    Acquired,
    /// `Get` returned our own lease and we renewed it.
    Renewed,
    /// `Get` returned somebody else's lease and we replaced it.
    /// `lease_transitions` was bumped.
    TakenOver,
    /// Either the lease is held by someone else and is fresh, or
    /// somebody else took over from us between our `Get` and
    /// `Update`.
    Lost,
}

async fn try_acquire_or_renew(
    api: &Api<Lease>,
    namespace: &str,
    leader: &Arc<LeaderElection>,
) -> Result<Transition> {
    let now = ts_now();
    let holder = leader.holder().to_string();

    // -------- Optimistic fast path --------
    // Mirrors `tryAcquireOrRenew`'s first branch in client-go:
    // if we still believe we're leader AND the lease we last
    // observed is younger than its `lease_duration_seconds`, PUT
    // the spec back with the existing `acquire_time` /
    // `lease_transitions` and the cached `resourceVersion`. A
    // `409 Conflict` means somebody else won the race; we fall
    let (observed_spec, observed_rv, lease_valid_until) = {
        let obs = leader.observed_lock();
        let valid =
            obs.spec
                .as_ref()
                .and_then(|s| s.renew_time.as_ref())
                .map(|t| {
                    t.0 + jiff::SignedDuration::from_secs(
                        LEASE_TTL_SECONDS.into(),
                    )
                });
        (obs.spec.clone(), obs.resource_version.clone(), valid)
    };
    let we_believe_we_hold = leader.is_leader()
        && lease_valid_until.is_some_and(|until| until > now);

    if we_believe_we_hold {
        if let (Some(spec), Some(rv)) =
            (observed_spec.as_ref(), observed_rv.as_ref())
        {
            let mut next = spec.clone();
            next.holder_identity = Some(holder.clone());
            next.lease_duration_seconds = Some(LEASE_TTL_SECONDS);
            // `acquire_time` and `lease_transitions` preserved
            // across renewals.
            let meta =
                k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta {
                    name: Some(LEASE_NAME.to_string()),
                    namespace: Some(namespace.to_string()),
                    resource_version: Some(rv.clone()),
                    ..Default::default()
                };
            let lease_obj = Lease {
                metadata: meta,
                spec: Some(next),
            };
            match api
                .replace(LEASE_NAME, &PostParams::default(), &lease_obj)
                .await
            {
                Ok(replaced) => {
                    update_observed(leader, &replaced);
                    return Ok(Transition::Renewed);
                }
                Err(kube::Error::Api(status)) if status.code == 409 => {
                    warn!(
                        holder = %holder,
                        "lease fast-path 409: falling back to slow path"
                    );
                    // Fall through to slow path — the cache is
                    // now stale.
                    invalidate_observed(leader);
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    // -------- Slow path --------
    let lease = api.get_opt(LEASE_NAME).await?;
    let (existing_spec, existing_rv) = match lease.as_ref() {
        Some(l) => (l.spec.clone(), l.metadata.resource_version.clone()),
        None => (None, None),
    };
    let ours = existing_spec
        .as_ref()
        .and_then(|s| s.holder_identity.clone())
        .map(|h| h == holder)
        .unwrap_or(false);
    let renew_transitions = existing_spec
        .as_ref()
        .and_then(|s| s.lease_transitions)
        .unwrap_or(0);
    let acquire_time = existing_spec
        .as_ref()
        .and_then(|s| s.acquire_time.clone())
        .unwrap_or(MicroTime(now));
    if lease.is_none() {
        let spec = LeaseSpec {
            holder_identity: Some(holder.clone()),
            lease_duration_seconds: Some(LEASE_TTL_SECONDS),
            acquire_time: Some(MicroTime(now)),
            renew_time: Some(MicroTime(now)),
            lease_transitions: Some(0),
            preferred_holder: None,
            strategy: None,
        };
        let lease_obj = Lease {
            metadata:
                k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta {
                    name: Some(LEASE_NAME.to_string()),
                    namespace: Some(namespace.to_string()),
                    ..Default::default()
                },
            spec: Some(spec.clone()),
        };
        api.create(&PostParams::default(), &lease_obj)
            .await
            .context("could not create lease")?;
        {
            let mut obs = leader.observed_lock();
            obs.resource_version = None;
            obs.spec = Some(spec);
        }
        return Ok(Transition::Acquired);
    }

    if ours {
        let mut next = existing_spec.clone().unwrap_or_default();
        next.holder_identity = Some(holder.clone());
        next.lease_duration_seconds = Some(LEASE_TTL_SECONDS);
        next.renew_time = Some(MicroTime(now));
        next.acquire_time = Some(acquire_time.clone());
        next.lease_transitions = Some(renew_transitions);
        let meta = k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta {
            name: Some(LEASE_NAME.to_string()),
            namespace: Some(namespace.to_string()),
            resource_version: existing_rv.clone(),
            ..Default::default()
        };
        let lease_obj = Lease {
            metadata: meta,
            spec: Some(next),
        };
        match api
            .replace(LEASE_NAME, &PostParams::default(), &lease_obj)
            .await
        {
            Ok(replaced) => {
                update_observed(leader, &replaced);
                return Ok(Transition::Renewed);
            }
            Err(kube::Error::Api(status)) if status.code == 409 => {
                // Another replica took over between our `Get`
                // and our `Update`. Drop to follower.
                invalidate_observed(leader);
                return Ok(Transition::Lost);
            }
            Err(e) => return Err(e.into()),
        }
    }

    // Held by someone else.
    let stale = existing_spec
        .as_ref()
        .and_then(|s| s.renew_time.as_ref())
        .map(|t| (now - t.0).get_seconds() > i64::from(LEASE_TTL_SECONDS))
        .unwrap_or(true);
    if !stale {
        invalidate_observed(leader);
        return Ok(Transition::Lost);
    }

    // Take over a stale lease. Bump the transition counter.
    let mut next = existing_spec.clone().unwrap_or_default();
    next.holder_identity = Some(holder.clone());
    next.lease_duration_seconds = Some(LEASE_TTL_SECONDS);
    next.acquire_time = Some(MicroTime(now));
    next.renew_time = Some(MicroTime(now));
    next.lease_transitions = Some(renew_transitions + 1);
    let meta = k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta {
        name: Some(LEASE_NAME.to_string()),
        namespace: Some(namespace.to_string()),
        resource_version: existing_rv.clone(),
        ..Default::default()
    };
    let lease_obj = Lease {
        metadata: meta,
        spec: Some(next),
    };
    match api
        .replace(LEASE_NAME, &PostParams::default(), &lease_obj)
        .await
    {
        Ok(replaced) => {
            update_observed(leader, &replaced);
            Ok(Transition::TakenOver)
        }
        Err(kube::Error::Api(status)) if status.code == 409 => {
            // Another replica raced us to the takeover; back off.
            invalidate_observed(leader);
            Ok(Transition::Lost)
        }
        Err(e) => Err(e.into()),
    }
}

fn update_observed(leader: &Arc<LeaderElection>, lease: &Lease) {
    let mut obs = leader.observed_lock();
    obs.resource_version = lease.metadata.resource_version.clone();
    obs.spec = lease.spec.clone();
}

fn invalidate_observed(leader: &Arc<LeaderElection>) {
    let mut obs = leader.observed_lock();
    obs.resource_version = None;
    obs.spec = None;
}

/// Block until SIGINT or SIGTERM arrives. Returns the name of the
/// signal observed so the caller can log it.
pub async fn wait_for_shutdown() -> Option<&'static str> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal as unix_signal, SignalKind};
        let mut sigterm = unix_signal(SignalKind::terminate()).ok()?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => Some("SIGINT"),
            _ = sigterm.recv() => Some("SIGTERM"),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.ok()?;
        Some("SIGINT")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holder_identity_contains_random_suffix() {
        let id = build_holder_identity();
        // Format: `<prefix>-<8-hex>`. The prefix varies (hostname
        // or `cim-operator`), the suffix is always 8 lowercase
        // hex chars.
        let suffix = id.rsplit('-').next().expect("holder has suffix");
        assert_eq!(suffix.len(), 8);
        assert!(suffix.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(suffix.chars().any(|c| !c.is_ascii_digit()));
    }

    #[test]
    fn two_holder_identities_differ() {
        // The 8-hex suffix is the only collision-protection
        // guarantee — without it two replicas with the same
        // hostname would both believe they hold the lease.
        assert_ne!(build_holder_identity(), build_holder_identity());
    }

    #[test]
    fn leader_election_starts_as_follower() {
        let le = LeaderElection::new("test-12345678".into());
        assert!(!le.is_leader());
        assert!(!le.is_leader_flag().load(Ordering::Acquire));
    }
}
