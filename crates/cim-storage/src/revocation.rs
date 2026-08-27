use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use validator::Validate;

use crate::Pagination;
use cim_slo::Result;

/// Records an issued token (by its `jti`) as revoked until `expiration`.
/// Checked on every token verification, giving STS-issued tokens a
/// server-side kill switch.
#[derive(
    Debug, Default, Deserialize, Serialize, PartialEq, Clone, utoipa::ToSchema,
)]
pub struct Revocation {
    pub id: String,
    pub token_id: String,
    /// unix seconds; the revocation is moot afterwards
    pub expiration: i64,
    pub desc: String,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(Debug, Deserialize, Validate)]
pub struct Content {
    #[validate(length(min = 1, max = 64))]
    pub token_id: String,
    pub expiration: i64,
    #[validate(length(min = 1, max = 255))]
    pub desc: Option<String>,
}

#[derive(Debug, Deserialize, Validate)]
pub struct ListParams {
    #[validate(length(min = 1))]
    pub id: Option<String>,
    #[validate(length(min = 1, max = 64))]
    pub token_id: Option<String>,
    #[serde(flatten)]
    #[validate(nested)]
    pub pagination: Pagination,
}

/// Async trait the refresh grant binds to. Lets the refresh path ask
/// `is this jti revoked?` without depending on the MariaDB-backed
/// concrete impl directly.
#[async_trait::async_trait]
pub trait RevocationStore: Send + Sync {
    async fn is_revoked(&self, token_id: &str, now: i64) -> Result<bool>;
}
