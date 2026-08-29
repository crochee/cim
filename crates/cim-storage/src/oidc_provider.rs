use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use validator::Validate;

use cim_pim::Statement;

use crate::Pagination;
/// A trusted external OIDC identity provider for RFC 7523 federation.
/// Assertions are verified against the provider's JWKS, then the
/// `policy` row bound to the same role decides whether the mapped
/// role may be assumed.
///
/// A row can additionally serve as the browser-login EU: the login
/// page lists it as a radio and the `POST /login/callback` handler
/// forwards the entered credentials to the row's token endpoint
/// (`grant_type=password`) when it is picked. The self 'cim' row
/// validates the credentials locally instead.
///
/// Only **non-derivable** facts are stored. Everything the issuer's
/// OIDC Discovery document (`{issuer}/.well-known/openid-configuration`)
/// can answer at run time — JWKS URI, token/authorize/userinfo/revoke
/// endpoints, the supported capability lists — is fetched live (see
/// `crates/cim-server/src/oidc/authorize/jwt_bearer.rs`), never persisted.
/// The self 'cim' row's own discovery document is likewise composed
/// on the fly from the server config, not stored.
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
    /// Expected `aud` of incoming assertions.
    pub audience: Option<String>,
    /// cim's relying-party client id registered at the external IdP.
    pub client_id: Option<String>,
    /// cim's relying-party client secret registered at the external
    /// IdP. Never derivable from the issuer well-known document — so
    /// it is stored.
    pub client_secret: Option<String>,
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
    pub audience: Option<String>,
    #[validate(length(max = 2048))]
    pub client_id: Option<String>,
    #[validate(length(max = 2048))]
    pub client_secret: Option<String>,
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
