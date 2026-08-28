use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use validator::Validate;

use cim_slo::regexp::check_password;

use crate::{ClaimOpts, Pagination};

#[derive(Debug, Default, Deserialize, Serialize, Clone, utoipa::ToSchema)]
pub struct User {
    pub id: String,
    pub account_id: String,
    pub desc: String,
    #[serde(flatten)]
    pub claim: ClaimOpts,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// 1 enabled, 0 disabled; disabled users cannot authenticate.
    #[serde(default = "default_status")]
    pub status: i8,
    /// Subject attributes for ABAC (e.g. department, security_level),
    /// injected into the authorization context as `user.<key>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = String)]
    pub attrs: Option<Box<serde_json::value::RawValue>>,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

const fn default_status() -> i8 {
    1
}

#[derive(Debug, Deserialize, Validate)]
pub struct Content {
    #[validate(length(min = 1))]
    pub account_id: Option<String>,
    pub desc: String,
    #[serde(flatten)]
    #[validate(nested)]
    pub claim: ClaimOpts,
    #[validate(custom(function = "check_password"))]
    pub password: String,
    /// Proof of the CURRENT password, required only when the caller
    /// edits their own user (self-service credential change).
    #[serde(default)]
    pub current_password: Option<String>,
    /// Subject attributes for ABAC, e.g. `{"department":"研发部"}`.
    #[serde(default)]
    pub attrs: Option<Box<serde_json::value::RawValue>>,
}

#[derive(Debug, Deserialize, Validate)]
pub struct ListParams {
    #[validate(length(min = 1))]
    pub id: Option<String>,
    #[validate(length(min = 1))]
    pub account_id: Option<String>,
    #[validate(length(min = 1))]
    pub group_id: Option<String>,
    #[serde(flatten)]
    #[validate(nested)]
    pub pagination: Pagination,
}

/// RawValue has no PartialEq; compare by JSON text (used by tests and
/// watch filtering only).
impl PartialEq for User {
    fn eq(&self, other: &Self) -> bool {
        serde_json::to_string(self).ok() == serde_json::to_string(other).ok()
    }
}
