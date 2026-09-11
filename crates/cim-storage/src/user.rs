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
    /// Argon2 PHC envelope — self-contained salt + hash. Never
    /// exposed through the API after the create call.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
    /// 1 enabled, 0 disabled; disabled users cannot authenticate.
    #[serde(default = "default_status")]
    pub status: i8,
    /// TOTP base32 secret; `None` = no MFA enrollment. Never exposed
    /// through the API after enrollment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mfa_secret: Option<String>,
    /// 1 = TOTP second factor required at sign-in.
    #[serde(default)]
    pub mfa_enabled: bool,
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
    #[serde(default)]
    pub password: Option<String>,
    /// Create the user as an invitation: status 0 (cannot sign in),
    /// the password payload is ignored, and an invite code (7 day
    /// TTL) is minted + delivered. The invitee claims the account
    /// through `POST /apis/v1/password-reset/confirm`, which sets the
    /// password and enables the account (status 1).
    #[serde(default)]
    pub invite: bool,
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
