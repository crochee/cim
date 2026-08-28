use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use validator::Validate;

use crate::Pagination;

/// m:n binding between a role and a policy.
///
/// Roles and policies are independent entities; this table records the
#[derive(Debug, Default, Deserialize, Serialize, Clone, utoipa::ToSchema)]
pub struct RolePolicyBinding {
    pub id: String,
    /// Owning account, denormalised from `role.account_id` so list
    /// queries stay tenant-scoped without a join.
    pub account_id: String,
    pub role_id: String,
    pub policy_id: String,
    /// `{"<context key>": {"type": ..., "options": ...}}` conditions.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = String)]
    pub condition: Option<Box<serde_json::value::RawValue>>,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

/// `RawValue` has no `PartialEq`; compare by JSON text. Used by
/// watch filtering and tests only.
impl PartialEq for RolePolicyBinding {
    fn eq(&self, other: &Self) -> bool {
        serde_json::to_string(self).ok() == serde_json::to_string(other).ok()
    }
}
#[derive(Debug, Deserialize, Validate)]
pub struct Content {
    #[validate(length(min = 1))]
    pub role_id: String,
    #[validate(length(min = 1))]
    pub policy_id: String,
    /// Optional ABAC condition JSON, ANDed into the bound policy's
    /// statements at evaluation time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition: Option<Box<serde_json::value::RawValue>>,
}

#[derive(Debug, Deserialize, Validate)]
pub struct ListParams {
    #[validate(length(min = 1))]
    pub id: Option<String>,
    #[validate(length(min = 1))]
    pub role_id: Option<String>,
    #[validate(length(min = 1))]
    pub policy_id: Option<String>,
    /// Server-side tenant scoping (the column exists for exactly
    /// this). Set by the API layer, not callers.
    #[validate(length(min = 1))]
    pub account_id: Option<String>,
    #[serde(flatten)]
    #[validate(nested)]
    pub pagination: Pagination,
}
