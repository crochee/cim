use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use validator::Validate;

use crate::Pagination;

/// A cloud tenant account. Accounts are flat tenant containers — there
/// is no parent/child hierarchy, so every account is a root tenant and
/// policies attached to it apply only to it.
#[derive(
    Debug, Default, Deserialize, Serialize, PartialEq, Clone, utoipa::ToSchema,
)]
pub struct Account {
    pub id: String,
    pub name: String,
    pub desc: String,
    /// Explicit platform-account marker, written once by the bootstrap
    /// insert. Storage-layer fact only — never serialized into the
    /// management API surface, and never writable through the update
    /// path, so a tenant can never promote itself.
    #[serde(skip)]
    pub platform: bool,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(Debug, Deserialize, Validate)]
pub struct Content {
    #[validate(length(min = 1, max = 255))]
    pub name: String,
    #[validate(length(min = 1, max = 255))]
    pub desc: String,
}

#[derive(Debug, Deserialize, Validate)]
pub struct ListParams {
    #[validate(length(min = 1))]
    pub id: Option<String>,
    #[validate(length(min = 1))]
    pub name: Option<String>,
    #[serde(flatten)]
    #[validate(nested)]
    pub pagination: Pagination,
}
