use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use validator::Validate;

use crate::Pagination;

/// Assigns a role to a principal (user, group or service account),
/// optionally constrained by attribute conditions that are ANDed into
/// every policy statement resolved through this assignment.
#[derive(Debug, Default, Deserialize, Serialize, Clone, utoipa::ToSchema)]
pub struct RoleAssignment {
    pub id: String,
    /// Owning account (authoritative). Derived from the role on
    /// write; the column is `NOT NULL` and indexed so list queries
    /// stay tenant-scoped without a join.
    pub account_id: String,
    pub role_id: String,
    pub principal_type: PrincipalType,
    pub principal_id: String,
    /// `{"<context key>": {"type": ..., "options": ...}}` conditions.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = String)]
    pub condition: Option<Box<serde_json::value::RawValue>>,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(
    Debug,
    Default,
    Deserialize,
    Serialize,
    PartialEq,
    Clone,
    Copy,
    utoipa::ToSchema,
)]
pub enum PrincipalType {
    #[default]
    User,
    Group,
    ServiceAccount,
    OidcProvider,
}

impl PrincipalType {
    pub fn as_u8(self) -> u8 {
        match self {
            Self::User => 1,
            Self::Group => 2,
            Self::ServiceAccount => 3,
            Self::OidcProvider => 5,
        }
    }
}

impl From<&PrincipalType> for u8 {
    fn from(v: &PrincipalType) -> Self {
        v.as_u8()
    }
}

impl TryFrom<u8> for PrincipalType {
    type Error = ();

    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            1 => Ok(Self::User),
            2 => Ok(Self::Group),
            3 => Ok(Self::ServiceAccount),
            5 => Ok(Self::OidcProvider),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Deserialize, Validate)]
pub struct Content {
    #[validate(length(min = 1))]
    pub role_id: String,
    pub principal_type: PrincipalType,
    #[validate(length(min = 1, max = 255))]
    pub principal_id: String,
    pub condition: Option<Box<serde_json::value::RawValue>>,
}

#[derive(Debug, Deserialize, Validate)]
pub struct ListParams {
    #[validate(length(min = 1))]
    pub id: Option<String>,
    #[validate(length(min = 1))]
    pub role_id: Option<String>,
    #[validate(length(min = 1, max = 255))]
    pub principal_id: Option<String>,
    /// Server-side tenant scoping: restrict to assignments of roles
    /// owned by this account (the table has no account column; the
    /// role subquery resolves it). Set by the API layer, not callers.
    #[validate(length(min = 1))]
    pub account_id: Option<String>,
    #[serde(flatten)]
    #[validate(nested)]
    pub pagination: Pagination,
}

/// RawValue has no PartialEq; compare by JSON text (used by tests and
/// watch filtering only).
impl PartialEq for RoleAssignment {
    fn eq(&self, other: &Self) -> bool {
        serde_json::to_string(self).ok() == serde_json::to_string(other).ok()
    }
}
