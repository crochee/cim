use crate::{Claim, Pagination};
use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use validator::Validate;
#[derive(Debug, Default, Deserialize, Serialize, Clone, utoipa::ToSchema)]
pub struct RefreshToken {
    pub id: String,
    /// Relying-party label; after the client registry was retired this
    /// is the self `oidc_provider` id (name = 'cim').
    pub client_id: String,
    pub scopes: Vec<String>,
    pub nonce: String,
    pub token: String,
    pub obsolete_token: String,

    #[serde(flatten)]
    pub claim: Claim,

    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
    pub last_used_at: NaiveDateTime,
    /// Set when the session is revoked (RFC 7009 `/revoke` or the
    /// session admin DELETE). The refresh grant rejects non-NULL rows;
    /// there is no separate jti deny-list table.
    pub revoked_at: Option<NaiveDateTime>,
}

impl PartialEq for RefreshToken {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.client_id == other.client_id
            && self.scopes == other.scopes
            && self.nonce == other.nonce
            && self.token == other.token
            && self.obsolete_token == other.obsolete_token
            && self.claim == other.claim
            && self.created_at == other.created_at
            && self.updated_at == other.updated_at
            && self.last_used_at == other.last_used_at
            && self.revoked_at == other.revoked_at
    }
}

#[derive(Debug, Deserialize, Validate)]
pub struct ListParams {
    #[validate(length(min = 1))]
    pub id: Option<String>,
    /// Filters on the flattened claim's `sub` (the logged-in user).
    #[validate(length(min = 1))]
    pub user_id: Option<String>,
    #[validate(length(min = 1))]
    pub client_id: Option<String>,
    #[serde(flatten)]
    #[validate(nested)]
    pub pagination: Pagination,
}
