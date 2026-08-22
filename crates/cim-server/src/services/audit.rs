use cim_slo::{next_id, Result};
use cim_storage::{audit_event, audit_event::AuditEvent, Interface};

use crate::AppState;

/// Records an audit event (append-only store). Categories: `authn`,
/// `token`, `authz`, `admin`.
///
/// Failures are logged but never break the caller's flow — an audit
/// write must not become a denial of service.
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
    if let Err(err) = app.store.audit.put(&event).await {
        tracing::error!(%err, category, action, "audit write failed");
    }
}

/// Convenience wrapper for the common "did it work" audit pattern.
pub async fn record_result<T>(
    app: &AppState,
    category: &str,
    action: &str,
    subject: &str,
    ip: Option<&str>,
    result: &Result<T>,
) {
    let ok = result.is_ok();
    record(
        app,
        category,
        action,
        subject,
        ip,
        None,
        Some(serde_json::json!({ "ok": ok })),
    )
    .await;
}

/// Exported for controllers that need the model types.
pub use audit_event::{Content, ListParams};
