use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use validator::Validate;

use crate::Pagination;

/// A federation-issued temporary credential session (STS AK/SK +
/// session token). `secret_hash` is an argon2 hash of the
/// SecretAccessKey; the session token itself is a signed JWT handed to
/// the client and never stored.
#[derive(
    Debug, Default, Deserialize, Serialize, PartialEq, Clone, utoipa::ToSchema,
)]
pub struct StsSession {
    pub id: String,
    pub account_id: Option<String>,
    pub provider_id: Option<String>,
    pub role_id: Option<String>,
    pub subject: String,
    pub access_key_id: String,
    /// Never serialized back out.
    #[serde(skip)]
    pub secret_hash: String,
    /// unix seconds.
    pub expiry: i64,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(Debug, Deserialize, Validate)]
pub struct ListParams {
    #[validate(length(min = 1))]
    pub id: Option<String>,
    #[validate(length(min = 1, max = 64))]
    pub access_key_id: Option<String>,
    #[serde(flatten)]
    #[validate(nested)]
    pub pagination: Pagination,
}
