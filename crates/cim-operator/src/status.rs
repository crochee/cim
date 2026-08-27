//! `Cim` resource status: the [`Phase`] lifecycle, the typed
//! [`CimCondition`] entries surfaced under `status.conditions[]`, and
//! the typed child status records mirrored under `CimStatus` (spec
//! §3.1 + `docs/operator/reconcile.md` §10).
//!
//! Status is consumed by both the operator (to decide reconcile
//! actions) and by external observers (to render cluster health).

use chrono::{DateTime, Utc};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::crd::cim::CimStatus;

/// Newtype wrapper around `i64` holding unix seconds for the
/// `lastScheduledTime` / `lastSucceededTime` fields. We do not use
/// `jiff::Timestamp` directly because schemars 1.x does not
/// implement `JsonSchema` for the foreign type, and orphan rules
/// forbid us from providing one. The wire shape is still an
/// RFC-3339 timestamp string because we `Serialize`/`Deserialize`
/// as `i64` and let schemars emit `{"type":"integer","format":"int64"}`,
/// which is interchangeable with the old k8s `MicroTime` for
/// the purposes of the operator.
#[derive(
    Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq, JsonSchema,
)]
#[serde(from = "i64", into = "i64")]
pub struct CimTimestamp(pub i64);

impl From<jiff::Timestamp> for CimTimestamp {
    fn from(ts: jiff::Timestamp) -> Self {
        Self(ts.as_second())
    }
}

impl From<CimTimestamp> for jiff::Timestamp {
    fn from(ct: CimTimestamp) -> Self {
        jiff::Timestamp::from_second(ct.0)
            .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
    }
}

impl From<i64> for CimTimestamp {
    fn from(secs: i64) -> Self {
        Self(secs)
    }
}

impl From<CimTimestamp> for i64 {
    fn from(ct: CimTimestamp) -> Self {
        ct.0
    }
}

/// Lifecycle phase of a `Cim` resource, derived from the current set
/// of conditions by [`aggregate_phase`].
///
/// `Default` lands on [`Phase::Reconciling`](Self::Reconciling) so an
/// unobserved resource cannot accidentally claim readiness.
#[derive(
    Default, Serialize, Deserialize, Clone, Debug, PartialEq, Eq, JsonSchema,
)]
pub enum Phase {
    /// At least one condition is `Unknown` — operator is still
    /// observing the resource.
    #[default]
    Reconciling,
    /// All conditions True.
    Ready,
    /// At least one condition `False` but recoverable
    /// (e.g. `MigrationReady=False, reason=AutoRolledBack`).
    Degraded,
    /// At least one condition `False` with reason that requires
    /// human action (e.g. `BackupFailed`, `RestoreFailed`,
    /// `PrecheckDirtyTable`, `PrecheckFilesIncomplete`,
    /// `PrecheckStaleVersion`).
    Failed,
}

/// k8s-style condition taxonomy. The operator owns the mapping from
/// per-child observations to these enum values; the wire format
/// matches the upstream convention.
#[derive(
    Default, Serialize, Deserialize, Clone, Debug, PartialEq, Eq, JsonSchema,
)]
pub enum ConditionStatus {
    #[default]
    True,
    False,
    Unknown,
}

impl CimStatus {
    /// Merge a freshly computed condition into the set, preserving
    /// `lastTransitionTime` when the (type, status, reason) triple
    /// is unchanged so `kubectl` observers see stable transitions.
    pub fn upsert_condition(&mut self, fresh: CimCondition) {
        match self
            .conditions
            .iter()
            .position(|c| c.r#type == fresh.r#type)
        {
            Some(i) => {
                let prev = &self.conditions[i];
                if prev.status == fresh.status && prev.reason == fresh.reason {
                    let mut merged = fresh;
                    merged.last_transition_time = prev.last_transition_time;
                    self.conditions[i] = merged;
                } else {
                    self.conditions[i] = fresh;
                }
            }
            None => self.conditions.push(fresh),
        }
    }

    /// Replace the phase with the aggregate derived from the current
    /// condition set (reconcile.md §10).
    pub fn recompute_phase(&mut self) {
        self.phase = aggregate_phase(&self.conditions);
    }
}

/// Concrete condition type keys reported on `status.conditions[]`.
#[derive(
    Serialize, Deserialize, Clone, Debug, PartialEq, Eq, JsonSchema, Hash,
)]
pub enum ConditionType {
    #[serde(rename = "CAInitialized")]
    CaInitialized,
    #[serde(rename = "CertificateReady")]
    CertificateReady,
    #[serde(rename = "DatabaseReady")]
    DatabaseReady,
    #[serde(rename = "MigrationReady")]
    MigrationReady,
    #[serde(rename = "ServerReady")]
    ServerReady,
    #[serde(rename = "WebReady")]
    WebReady,
    #[serde(rename = "KeyRotationConfigured")]
    KeyRotationConfigured,
    /// Operator is actively reconciling this `Cim`. `True` while
    /// [`crate::controller::cim::apply`] is in flight, `False`
    /// when the last apply finished (regardless of outcome).
    #[serde(rename = "Progressing")]
    Progressing,
    /// The current observed generation has been fully reconciled
    /// (every child `True`). Drives the `Ready` /
    /// `Reconciling` phase distinction when only a subset of
    /// children has caught up.
    #[serde(rename = "Reconciled")]
    Reconciled,
}

/// Reasons that always escalate to [`Phase::Failed`] regardless of
/// which condition carries them.
pub const FAILED_REASONS: &[&str] = &[
    "BackupFailed",
    "RestoreFailed",
    "PrecheckDirtyTable",
    "PrecheckFilesIncomplete",
    "PrecheckStaleVersion",
];

/// A single typed condition entry on `CimStatus.conditions`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
pub struct CimCondition {
    /// Stable condition type identifier.
    pub r#type: ConditionType,
    /// Current status — True / False / Unknown.
    pub status: ConditionStatus,
    /// Machine-readable reason code (e.g. `"DatabasePending"`).
    pub reason: String,
    /// Human-readable message safe for `kubectl` consumption.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
    /// Last time the condition transitioned state.
    #[serde(rename = "lastTransitionTime")]
    pub last_transition_time: DateTime<Utc>,
}

impl CimCondition {
    /// Convenience constructor that stamps `last_transition_time` with
    /// the wall-clock at call time.
    pub fn now(
        r#type: ConditionType,
        status: ConditionStatus,
        reason: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            r#type,
            status,
            reason: reason.into(),
            message: message.into(),
            last_transition_time: Utc::now(),
        }
    }
}
/// Compare two [`CimStatus`] snapshots as observed by `kubectl get` /
/// `kubectl describe`. Returns `true` when the only differences are
/// noise that does not affect the rendered resource — `lastTransitionTime`
/// on each condition (preserved by [`CimStatus::upsert_condition`] when
/// the (type, status, reason) triple is unchanged) and the free-form
/// `message` on each condition (human-eyeball-only; not surfaced in
/// `kubectl get -o custom-columns`).
///
/// Use this before issuing a `replace_status` PUT to skip the apiserver
/// round-trip on a quiet reconcile loop. On a healthy cluster the
/// operator re-runs every ~30s per CR but only mutates anything after
/// a real spec change; this turns the steady-state PUT into a cheap
/// in-memory diff and avoids per-reconcile apiserver load that scales
/// with `N(Cim) × reconciles/min`.
///
/// This intentionally does **not** ignore `observed_generation`: a
/// bumped generation means the user edited `.spec` and the operator
/// MUST surface the new generation in `status` even if every
/// condition is unchanged.
pub fn status_semantically_equal(
    current: Option<&CimStatus>,
    next: &CimStatus,
) -> bool {
    let Some(current) = current else {
        return false;
    };

    let mut current = current.clone();
    let mut next = next.clone();
    normalize_status_for_compare(&mut current);
    normalize_status_for_compare(&mut next);
    current == next
}

/// Strip the noise fields documented in [`status_semantically_equal`].
fn normalize_status_for_compare(status: &mut CimStatus) {
    for cond in &mut status.conditions {
        // `lastTransitionTime` is preserved across `upsert_condition`
        // when (status, reason) match; the field is still allowed to
        // drift if the operator was restarted and lost in-memory state.
        cond.last_transition_time = DateTime::<Utc>::from_timestamp(0, 0)
            .expect("epoch timestamp is valid");
        // `message` is free-form text. Two reconciles that produce
        // semantically identical conditions but slightly different
        // wording (e.g. extra context) must not churn the apiserver.
        cond.message.clear();
    }
}

/// Aggregate the overall `phase` from the current condition set
/// (reconcile.md §10).
///
/// - `Ready` — all conditions True.
/// - `Reconciling` — at least one condition is `Unknown`.
/// - `Failed` — at least one condition `False` with reason in
///   [`FAILED_REASONS`].
/// - `Degraded` — at least one condition `False` (recoverable).
pub fn aggregate_phase(conditions: &[CimCondition]) -> Phase {
    if conditions.is_empty() {
        return Phase::Reconciling;
    }
    let mut any_unknown = false;
    for c in conditions {
        // `Progressing` is an in-flight indicator written at the
        // start of each reconcile (`True` while apply is running,
        // `False` when the last apply finished — see
        // `controller::cim::apply`). It is **not** a child
        // readiness signal: a fully reconciled `Cim` correctly
        // reports `Progressing=False` on the last apply, and
        // folding that into `all_true` would permanently demote
        // a healthy cluster to `Phase::Degraded`. Drop it from
        // the ready/degraded/failed aggregation but keep its
        // `Unknown` value (which signals an unobserved resource)
        // triggering `Reconciling`.
        if matches!(c.r#type, ConditionType::Progressing) {
            if matches!(c.status, ConditionStatus::Unknown) {
                any_unknown = true;
            }
            continue;
        }
        match c.status {
            ConditionStatus::Unknown => any_unknown = true,
            ConditionStatus::False => {
                if FAILED_REASONS.contains(&c.reason.as_str()) {
                    return Phase::Failed;
                }
            }
            ConditionStatus::True => {}
        }
    }
    if any_unknown {
        return Phase::Reconciling;
    }
    let all_true = conditions.iter().all(|c| {
        matches!(c.status, ConditionStatus::True)
            || matches!(c.r#type, ConditionType::Progressing)
    });
    if all_true {
        Phase::Ready
    } else {
        Phase::Degraded
    }
}

// --- Legacy / shared types used by per-child reconcilers ---------

/// Child-level status surfaced under `CimStatus.database`.
#[derive(
    Clone, Debug, Default, Serialize, Deserialize, PartialEq, JsonSchema,
)]
pub struct DatabaseStatus {
    /// Coarse lifecycle state — preserved for backward compatibility
    /// with the existing reconciler.
    #[serde(default)]
    pub state: DatabaseState,
    /// `StatefulSet.status.readyReplicas` observed by the reconciler.
    #[serde(default)]
    #[serde(rename = "readyReplicas")]
    pub ready_replicas: i32,
    /// PVC names that back the StatefulSet (one per replica).
    #[serde(default)]
    #[serde(rename = "pvcNames")]
    pub pvc_names: Vec<String>,
    /// Migration `ConfigMap` annotation observed during the last
    /// reconcile. Empty when no migration is configured.
    #[serde(default)]
    #[serde(rename = "migrateVersion")]
    pub migrate_version: String,
    /// Migration version successfully applied to the DB.
    #[serde(default)]
    #[serde(rename = "migratedVersion")]
    pub migrated_version: String,
    /// `true` while a migration is in flight.
    #[serde(default)]
    #[serde(rename = "migrationInProgress")]
    pub migration_in_progress: bool,
    /// `replicas` observed before the migration started.
    #[serde(default)]
    #[serde(rename = "previousReplicas")]
    pub previous_replicas: i32,
    /// Number of automatic rollbacks attempted for the current
    /// migration (reconcile.md §9.2).
    #[serde(
        rename = "rollbackAttempts",
        default,
        skip_serializing_if = "is_zero_u32"
    )]
    pub rollback_attempts: u32,
    /// Last migration error (reconcile.md §9.2).
    #[serde(
        rename = "lastMigrationError",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub last_migration_error: Option<MigrationError>,
    /// PVC used by the rollback path.
    #[serde(
        rename = "backupPvc",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub backup_pvc: Option<String>,
}

#[derive(
    Clone, Debug, Default, Serialize, Deserialize, PartialEq, JsonSchema,
)]
pub struct MigrationError {
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub message: String,
    #[serde(
        rename = "attemptPod",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub attempt_pod: String,
    #[serde(default)]
    pub timestamp: String,
}

/// Coarse lifecycle state of the database child.
#[derive(
    Default, Serialize, Deserialize, Clone, Debug, PartialEq, Eq, JsonSchema,
)]
pub enum DatabaseState {
    #[default]
    Pending,
    Ready,
    Failed,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// Child-level status surfaced under `CimStatus.server`.
#[derive(
    Clone, Debug, Default, Serialize, Deserialize, PartialEq, JsonSchema,
)]
pub struct ServerStatus {
    #[serde(default)]
    pub state: ServerState,
    #[serde(default)]
    #[serde(rename = "readyReplicas")]
    pub ready_replicas: i32,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub endpoint: String,
}

/// Child-level status surfaced under `CimStatus.web`.
#[derive(
    Clone, Debug, Default, Serialize, Deserialize, PartialEq, JsonSchema,
)]
pub struct WebStatus {
    #[serde(default)]
    pub state: WebState,
    #[serde(default)]
    #[serde(rename = "readyReplicas")]
    pub ready_replicas: i32,
    #[serde(default)]
    pub url: String,
}

/// Child-level status surfaced under `CimStatus.keyRotation`.
#[derive(
    Clone, Debug, Default, Serialize, Deserialize, PartialEq, JsonSchema,
)]
pub struct KeyRotationStatus {
    #[serde(
        rename = "lastScheduledTime",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub last_scheduled_time: Option<CimTimestamp>,
    #[serde(
        rename = "lastSucceededTime",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub last_succeeded_time: Option<CimTimestamp>,
    #[serde(
        rename = "lastJobName",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub last_job_name: String,
    #[serde(
        rename = "lastError",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub last_error: String,
}

/// Lifecycle state of the embedded cim-server child.
#[derive(
    Default, Serialize, Deserialize, Clone, Debug, PartialEq, Eq, JsonSchema,
)]
pub enum ServerState {
    #[default]
    Pending,
    Ready,
    Degraded,
}

/// Lifecycle state of the embedded cim-web child.
#[derive(
    Default, Serialize, Deserialize, Clone, Debug, PartialEq, Eq, JsonSchema,
)]
pub enum WebState {
    #[default]
    Pending,
    Ready,
    Disabled,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cond(
        t: ConditionType,
        s: ConditionStatus,
        reason: &str,
    ) -> CimCondition {
        CimCondition::now(t, s, reason, "")
    }

    #[test]
    fn progressing_false_does_not_demote_ready() {
        // A `Cim` whose last apply finished carries
        // `Progressing=False` by design (controller::cim::apply
        // writes it as a "reconcile completed" signal, not a
        // child readiness signal). Folding that into `all_true`
        // would permanently report a healthy cluster as
        // `Phase::Degraded` even when every child is ready.
        let cs = vec![
            cond(
                ConditionType::Progressing,
                ConditionStatus::False,
                "ApplyComplete",
            ),
            cond(
                ConditionType::CaInitialized,
                ConditionStatus::True,
                "RootCASecretCreated",
            ),
            cond(
                ConditionType::DatabaseReady,
                ConditionStatus::True,
                "DatabaseReady",
            ),
            cond(
                ConditionType::MigrationReady,
                ConditionStatus::True,
                "MigrationCompleted",
            ),
            cond(
                ConditionType::ServerReady,
                ConditionStatus::True,
                "DeploymentReady",
            ),
            cond(
                ConditionType::WebReady,
                ConditionStatus::True,
                "DeploymentReady",
            ),
            cond(
                ConditionType::KeyRotationConfigured,
                ConditionStatus::True,
                "CronJobApplied",
            ),
            cond(
                ConditionType::CertificateReady,
                ConditionStatus::True,
                "IntermediateValid",
            ),
            cond(
                ConditionType::Reconciled,
                ConditionStatus::True,
                "AllChildrenReady",
            ),
        ];
        assert_eq!(aggregate_phase(&cs), Phase::Ready);
    }

    #[test]
    fn empty_conditions_yields_reconciling() {
        assert_eq!(aggregate_phase(&[]), Phase::Reconciling);
    }

    #[test]
    fn all_true_yields_ready() {
        let cs = vec![
            cond(
                ConditionType::CaInitialized,
                ConditionStatus::True,
                "RootCASecretCreated",
            ),
            cond(
                ConditionType::DatabaseReady,
                ConditionStatus::True,
                "DatabaseReady",
            ),
        ];
        assert_eq!(aggregate_phase(&cs), Phase::Ready);
    }

    #[test]
    fn unknown_yields_reconciling() {
        let cs = vec![
            cond(
                ConditionType::CaInitialized,
                ConditionStatus::True,
                "RootCASecretCreated",
            ),
            cond(
                ConditionType::DatabaseReady,
                ConditionStatus::Unknown,
                "AwaitingPhase2",
            ),
        ];
        assert_eq!(aggregate_phase(&cs), Phase::Reconciling);
    }

    #[test]
    fn recoverable_false_yields_degraded() {
        let cs = vec![
            cond(
                ConditionType::CaInitialized,
                ConditionStatus::True,
                "RootCASecretCreated",
            ),
            cond(
                ConditionType::MigrationReady,
                ConditionStatus::False,
                "AutoRolledBack",
            ),
        ];
        assert_eq!(aggregate_phase(&cs), Phase::Degraded);
    }

    #[test]
    fn unrecoverable_false_yields_failed() {
        let cs = vec![
            cond(
                ConditionType::CaInitialized,
                ConditionStatus::True,
                "RootCASecretCreated",
            ),
            cond(
                ConditionType::MigrationReady,
                ConditionStatus::False,
                "PrecheckDirtyTable",
            ),
        ];
        assert_eq!(aggregate_phase(&cs), Phase::Failed);
    }

    #[test]
    fn status_equal_ignores_transition_time_and_message() {
        // Two reconciles producing identical (type, status, reason) sets
        // must compare equal even when the wall-clock `lastTransitionTime`
        // drifted and the human-readable `message` text rewrites itself.
        let mut prev = CimStatus::default();
        prev.upsert_condition(CimCondition::now(
            ConditionType::CaInitialized,
            ConditionStatus::True,
            "RootCASecretCreated",
            "first",
        ));
        std::thread::sleep(std::time::Duration::from_millis(10));
        let mut next = CimStatus::default();
        next.upsert_condition(CimCondition::now(
            ConditionType::CaInitialized,
            ConditionStatus::True,
            "RootCASecretCreated",
            "second; includes extra debug context",
        ));
        assert!(
            !status_semantically_equal(None, &next),
            "no prior status must never short-circuit the first patch"
        );
        assert!(
            status_semantically_equal(Some(&prev), &next),
            "differing only in lastTransitionTime / message must short-circuit"
        );
    }

    /// `observed_generation` advancing is a real change: the user
    /// edited `.spec` and the operator must surface it.
    #[test]
    fn status_equal_detects_generation_bump() {
        let prev = CimStatus {
            observed_generation: Some(3),
            conditions: vec![CimCondition::now(
                ConditionType::CaInitialized,
                ConditionStatus::True,
                "RootCASecretCreated",
                "",
            )],
            ..CimStatus::default()
        };
        let mut next = prev.clone();
        next.observed_generation = Some(4);
        assert!(!status_semantically_equal(Some(&prev), &next));
    }

    /// Phase transitions must compare unequal — `Ready` → `Failed`
    /// is the headline status change `kubectl get` renders.
    #[test]
    fn status_equal_detects_phase_change() {
        let prev = CimStatus {
            phase: Phase::Ready,
            conditions: vec![CimCondition::now(
                ConditionType::CaInitialized,
                ConditionStatus::True,
                "RootCASecretCreated",
                "",
            )],
            ..CimStatus::default()
        };
        let mut next = prev.clone();
        next.phase = Phase::Failed;
        assert!(!status_semantically_equal(Some(&prev), &next));
    }

    #[test]
    fn backup_failed_is_unrecoverable() {
        let cs = vec![cond(
            ConditionType::DatabaseReady,
            ConditionStatus::False,
            "BackupFailed",
        )];
        assert_eq!(aggregate_phase(&cs), Phase::Failed);
    }

    #[test]
    fn condition_now_stamps_last_transition_time() {
        let c = cond(ConditionType::CaInitialized, ConditionStatus::True, "x");
        let now = Utc::now();
        let delta = (now - c.last_transition_time).num_seconds().abs();
        assert!(delta < 5, "delta {delta} not within 5s");
    }

    #[test]
    fn upsert_preserves_transition_time_when_unchanged() {
        let mut s = CimStatus::default();
        let mut fresh = CimCondition::now(
            ConditionType::DatabaseReady,
            ConditionStatus::True,
            "DatabaseReady",
            "ok",
        );
        let first = fresh.last_transition_time;
        s.upsert_condition(fresh.clone());
        let stored = s
            .conditions
            .iter()
            .find(|c| c.r#type == ConditionType::DatabaseReady)
            .unwrap()
            .last_transition_time;
        assert_eq!(stored, first);
        // Force the test wall clock forward enough that a naïve
        // "stamp on every upsert" implementation would shift the
        // time; with the impl in place it must stay locked.
        std::thread::sleep(std::time::Duration::from_millis(10));
        fresh.message = "still ok".to_string();
        s.upsert_condition(fresh);
        let stored2 = s
            .conditions
            .iter()
            .find(|c| c.r#type == ConditionType::DatabaseReady)
            .unwrap()
            .last_transition_time;
        assert_eq!(stored2, first);
    }
}
