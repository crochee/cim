use std::collections::HashMap;

use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use validator::Validate;

use crate::Pagination;

#[derive(Debug, Default, Deserialize, Serialize, Clone, utoipa::ToSchema)]
pub struct OfflineSession {
    pub id: String,
    pub user_id: String,
    pub refresh: HashMap<String, RefreshTokenRef>,
}

impl PartialEq for OfflineSession {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.user_id == other.user_id
            && self.refresh == other.refresh
    }
}

#[derive(
    Debug, Default, Deserialize, Serialize, PartialEq, Clone, utoipa::ToSchema,
)]
pub struct RefreshTokenRef {
    pub id: String,
    pub client_id: String,
    pub created_at: NaiveDateTime,
    pub last_used_at: NaiveDateTime,
}

#[derive(Debug, Deserialize, Validate)]
pub struct ListParams {
    #[validate(length(min = 1))]
    pub user_id: Option<String>,
    #[serde(flatten)]
    #[validate(nested)]
    pub pagination: Pagination,
}
