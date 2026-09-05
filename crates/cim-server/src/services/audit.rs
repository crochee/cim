use cim_slo::next_id;
use cim_storage::audit_event::AuditEvent;
use cim_storage::Interface;

use crate::AppState;

/// Token-grant audit: every `/token` grant records the same envelope
/// (`category=token`, `detail.ok`), differing only in action /
/// subject / account. The password, client_credentials and
/// jwt-bearer grants all log through this helper so the operator
/// trail keeps one shape.
pub(crate) async fn record_token_grant(
    app: &AppState,
    action: &str,
    subject: &str,
    account_id: Option<&str>,
    ok: bool,
) {
    record(
        app,
        "token",
        action,
        subject,
        None,
        account_id,
        Some(serde_json::json!({ "ok": ok })),
    )
    .await;
}

/// Records an audit event (append-only store). Categories: `authn`,
/// `token`, `authz`, `admin`.
///
/// The event is written synchronously to the shared database — the
/// server holds no in-process audit queue, so every replica's trail
/// is exactly what reached the DB and nothing is lost on crash or
/// queue overflow. A failed write is logged and never fails the
/// caller: audit is append-only bookkeeping, not a request gate.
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
    if let Err(err) = app.store.audit.create(&event).await {
        tracing::error!(%err, category, action, "audit write failed");
    }
}
