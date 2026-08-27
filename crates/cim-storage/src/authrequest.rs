use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};

use crate::Claim;

#[derive(Debug, Default, Deserialize, Serialize, Clone, utoipa::ToSchema)]
pub struct AuthRequest {
    pub id: String,
    pub client_id: String,
    pub response_types: Vec<String>,
    pub scopes: Vec<String>,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub nonce: String,
    pub state: String,

    #[serde(flatten)]
    pub claim: Claim,

    pub expiry: i64,

    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

impl PartialEq for AuthRequest {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.client_id == other.client_id
            && self.response_types == other.response_types
            && self.scopes == other.scopes
            && self.redirect_uri == other.redirect_uri
            && self.code_challenge == other.code_challenge
            && self.code_challenge_method == other.code_challenge_method
            && self.nonce == other.nonce
            && self.state == other.state
            && self.claim == other.claim
            && self.expiry == other.expiry
            && self.created_at == other.created_at
            && self.updated_at == other.updated_at
    }
}
