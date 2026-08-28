use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use validator::Validate;

use cim_pim::Statement;

use crate::Pagination;
/// A trusted external OIDC identity provider for RFC 7523 federation.
/// Assertions are verified against the provider's JWKS, then the
/// `policy` row bound to the same role decides whether the mapped
/// role may be assumed.
#[derive(
    Debug, Default, Deserialize, Serialize, PartialEq, Clone, utoipa::ToSchema,
)]
pub struct OidcProvider {
    pub id: String,
    /// Owning account (NULL = platform level).
    pub account_id: Option<String>,
    pub name: String,
    /// External issuer (`iss` claim). For the self row this is the OP
    /// discovery issuer (`http://{config.issuer}:{config.port}`).
    pub issuer: String,
    /// JWKS URL override; discovered from the issuer when empty.
    pub jwks_uri: Option<String>,
    /// Expected `aud` of incoming assertions.
    pub audience: Option<String>,
    /// Extra attributes (JSON). The self 'cim' row stores the full
    /// discovery document here so the OP metadata has one source of
    /// truth with `/.well-known/openid-configuration`.
    pub attrs: Option<serde_json::Value>,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(Debug, Deserialize, Validate)]
pub struct Content {
    #[validate(length(min = 1, max = 255))]
    pub name: String,
    #[validate(length(min = 1, max = 255))]
    pub issuer: String,
    #[validate(length(min = 1, max = 255))]
    pub jwks_uri: Option<String>,
    #[validate(length(min = 1, max = 255))]
    pub audience: Option<String>,
    /// Statements persisted as a regular `policy` row, bound to the
    /// same role as the provider through the polymorphic
    /// `role_assignment` table. The PDP treats them like any other
    /// policy statement during the federation gate.
    #[validate(nested)]
    pub statement: Vec<Statement>,
    #[validate(length(min = 1))]
    pub role_id: String,
    #[validate(length(min = 1))]
    pub account_id: Option<String>,
}

#[derive(Debug, Deserialize, Validate)]
pub struct ListParams {
    #[validate(length(min = 1))]
    pub id: Option<String>,
    #[validate(length(min = 1, max = 255))]
    pub name: Option<String>,
    #[serde(flatten)]
    #[validate(nested)]
    pub pagination: Pagination,
}
