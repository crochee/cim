use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use validator::Validate;

use crate::Pagination;

/// A cloud tenant account. Accounts form a tree (`parent_id` NULL = root
/// tenant). Policies attached to an account apply to it and all children,
/// mirroring a3s namespace authorizations.
#[derive(
    Debug, Default, Deserialize, Serialize, PartialEq, Clone, utoipa::ToSchema,
)]
pub struct Account {
    pub id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub desc: String,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(Debug, Deserialize, Validate)]
pub struct Content {
    #[validate(length(min = 1, max = 255))]
    pub name: String,
    #[validate(length(min = 1, max = 255))]
    pub desc: String,
    #[validate(length(min = 1))]
    pub parent_id: Option<String>,
}

#[derive(Debug, Deserialize, Validate)]
pub struct ListParams {
    #[validate(length(min = 1))]
    pub id: Option<String>,
    #[validate(length(min = 1))]
    pub parent_id: Option<String>,
    #[validate(length(min = 1))]
    pub name: Option<String>,
    #[serde(flatten)]
    #[validate(nested)]
    pub pagination: Pagination,
}
