use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};

use crate::Claim;

#[derive(Debug, Default, Deserialize, Serialize, Clone, utoipa::ToSchema)]
pub struct RefreshToken {
    pub id: String,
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
    }
}
