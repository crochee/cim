//! Operator event recorder — thin wrapper around
//! [`kube_runtime::events::Recorder`] that publishes Kubernetes
//! Events for important lifecycle transitions on the `Cim`
//! resource (`Created`, `SpecUpdated`, `Ready`, `Failed`,
//! `DeletionStarted`, `DeletionComplete`).
//!
//! Events show up in `kubectl describe cim <name>` and
//! `kubectl get events --field-selector involvedObject.name=<name>`
//! so operators and end-users can audit what the controller has
//! done without scraping logs.
//!
//! ## RBAC
//!
//! Publishing events requires the operator's `ServiceAccount` to
//! hold `create`/`patch` on `events.events.k8s.io/events` in the
//! operator namespace. The dev manifests
//! ([`dev/02-rbac.yaml`]) and Helm chart
//! ([`chart/cim/templates/deployment.yaml`]) both grant this.

use std::sync::Arc;

use crate::crd::cim::Cim;
use kube::runtime::events::{Event, EventType, Recorder, Reporter};
use kube::{Client, Resource, ResourceExt};
/// from the `cim-operator` controller.
pub const REPORTER_CONTROLLER: &str = "cim-operator";

/// Build the [`Reporter`] used for every event published by this
/// operator process. The `instance` defaults to the pod name (via
/// the `HOSTNAME` env var) so two replicas can be told apart in
/// `kubectl get events`.
fn build_reporter() -> Reporter {
    Reporter {
        controller: REPORTER_CONTROLLER.to_string(),
        instance: std::env::var("HOSTNAME").ok().filter(|s| !s.is_empty()),
    }
}

/// Cheap handle around the underlying [`Recorder`]. Reconciles
/// clone it via [`Arc::clone`]; the recorder itself is cheap
/// because every internal field is already shared.
#[derive(Clone)]
pub struct OperatorRecorder {
    inner: Arc<Recorder>,
}

impl OperatorRecorder {
    /// Build a recorder bound to one `Client` and the operator's
    /// [`Reporter`].
    pub fn new(client: Client) -> Self {
        let inner = Recorder::new(client, build_reporter());
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Build a recorder from an existing `Arc<Recorder>` (mostly
    /// used by tests).
    pub fn from_arc(inner: Arc<Recorder>) -> Self {
        Self { inner }
    }

    /// Access the underlying [`Recorder`].
    pub fn raw(&self) -> &Recorder {
        &self.inner
    }

    /// Publish a Normal event for the given `Cim`. Errors are
    /// logged but do NOT propagate — event publishing is
    /// best-effort and must never abort a reconcile (which would
    /// risk a partial child rollout if the apiserver momentarily
    /// rejected an event).
    pub async fn normal(&self, cim: &Cim, reason: &str, note: &str) {
        self.publish(cim, EventType::Normal, reason, note).await;
    }

    /// Publish a Warning event for the given `Cim`. Same
    /// best-effort semantics as [`Self::normal`].
    pub async fn warning(&self, cim: &Cim, reason: &str, note: &str) {
        self.publish(cim, EventType::Warning, reason, note).await;
    }

    async fn publish(
        &self,
        cim: &Cim,
        type_: EventType,
        reason: &str,
        note: &str,
    ) {
        let ev = Event {
            type_,
            reason: reason.to_string(),
            note: Some(note.to_string()),
            // `action` is opaque to `kubectl describe`; we use
            // the same PascalCase as `reason` so the event is
            // self-describing in the JSON form.
            action: reason.to_string(),
            secondary: None,
        };
        let reference = cim.object_ref(&());
        if let Err(e) = self.inner.publish(&ev, &reference).await {
            // Don't propagate — best-effort.
            tracing::warn!(
                cim = %cim.name_any(),
                reason,
                error = %e,
                "could not publish operator event"
            );
        } else {
            tracing::debug!(
                cim = %cim.name_any(),
                reason,
                note,
                "published operator event"
            );
        }
    }
}

/// Reason codes emitted by the operator. Keep these aligned with
/// the `Reason` fields on `CimStatus.conditions` so the Event
/// stream and the Condition stream tell the same story.
pub mod reasons {
    /// The Cim resource was just observed for the first time and
    /// initial child resources are being applied.
    pub const CIM_CREATED: &str = "CimCreated";
    /// The Cim's `.spec` was changed (generation bumped).
    pub const SPEC_UPDATED: &str = "SpecUpdated";
    /// All child conditions are True — `kubectl describe` shows
    /// `Reason=Ready`.
    pub const ALL_CHILDREN_READY: &str = "AllChildrenReady";
    /// A child reconciler returned an error.
    pub const RECONCILE_FAILED: &str = "ReconcileFailed";
    /// The Cim is being deleted; the finalizer is in place and
    /// `cleanup` will run.
    pub const DELETION_STARTED: &str = "DeletionStarted";
    /// The finalizer completed; children are gone.
    pub const DELETION_COMPLETE: &str = "DeletionComplete";
}
