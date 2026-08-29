use cim_slo::next_id;
use cim_storage::audit_event::AuditEvent;

use crate::AppState;

/// Records an audit event (append-only store). Categories: `authn`,
/// `token`, `authz`, `admin`.
///
/// The event is enqueued into [`App::audit_tx`] and the caller returns
/// immediately — a dedicated writer task owns the database write. A
/// full or closed queue drops the event and logs, so audit volume can
/// never become a denial of service or add latency to the request
/// path (at-least-once, best-effort semantics).
pub async fn record(
    app: &AppState,
    category: &str,
    action: &str,
    subject: &str,
    ip: Option<&str>,
    account_id: Option<&str>,
    detail: Option<serde_json::Value>,
) {
    let event = AuditEvent {
        id: next_id().map(|v| v.to_string()).unwrap_or_default(),
        account_id: account_id.map(str::to_owned),
        category: category.to_owned(),
        action: action.to_owned(),
        subject: subject.to_owned(),
        ip: ip.map(str::to_owned),
        detail: detail.and_then(|v| {
            serde_json::value::RawValue::from_string(v.to_string()).ok()
        }),
        ..Default::default()
    };
    if let Err(err) = app.audit_tx.try_send(event) {
        crate::metrics::incr_audit_dropped();
        tracing::error!(%err, category, action, "audit enqueue failed");
    }
}
