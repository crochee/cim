use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use validator::Validate;

use crate::Pagination;

/// Append-only audit record: authentication events, token issuance and
/// permission denials. There is deliberately no update/delete path.
#[derive(Debug, Default, Deserialize, Serialize, Clone, utoipa::ToSchema)]
pub struct AuditEvent {
    pub id: String,
    pub account_id: Option<String>,
    /// `authn` | `token` | `authz` | `admin`.
    pub category: String,
    /// e.g. `password.grant`, `token.exchange`, `authz.deny`.
    pub action: String,
    pub subject: String,
    pub ip: Option<String>,
    /// Structured context (raw JSON).
    #[schema(value_type = String)]
    pub detail: Option<Box<serde_json::value::RawValue>>,
    pub created_at: NaiveDateTime,
}

/// Fields the API accepts when writing an audit record.
#[derive(Debug, Deserialize, Validate)]
pub struct Content {
    #[validate(length(min = 1, max = 32))]
    pub category: String,
    #[validate(length(min = 1, max = 64))]
    pub action: String,
    #[validate(length(min = 1, max = 255))]
    pub subject: String,
    pub ip: Option<String>,
    pub detail: Option<Box<serde_json::value::RawValue>>,
    pub account_id: Option<String>,
}

#[derive(Debug, Deserialize, Validate)]
pub struct ListParams {
    #[validate(length(min = 1, max = 32))]
    pub category: Option<String>,
    #[validate(length(min = 1, max = 255))]
    pub subject: Option<String>,
    /// Server-side tenant scoping: only events recorded for this
    /// account. Set by the API layer, not callers.
    #[validate(length(min = 1))]
    pub account_id: Option<String>,
    #[serde(flatten)]
    #[validate(nested)]
    pub pagination: Pagination,
}

/// RawValue has no PartialEq; compare by JSON text (used by tests and
/// watch filtering only).
impl PartialEq for AuditEvent {
    fn eq(&self, other: &Self) -> bool {
        serde_json::to_string(self).ok() == serde_json::to_string(other).ok()
    }
}
