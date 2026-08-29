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
/// A row can additionally serve as the browser-login EU (the
/// end-user login page cim redirects `/authorize` to). Set
/// [`OidcProvider::login_callback_uri`] to the **login callback URI**
/// that the `/login` form handler 302s the browser to when the user
/// picks this row. The self 'cim' row points this at the in-process
/// `/login` POST handler (the built-in password grant); external rows
/// point at their IdP-side authorize / callback endpoint.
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
    /// JWKS URL; discovered from the issuer when empty.
    pub jwks_uri: String,
    /// Expected `aud` of incoming assertions.
    pub audience: Option<String>,
    /// Login callback URI for the browser-login EU: when the user picks
    /// this row on the `/login` page, the form's POST handler 302s the
    /// browser to this URL (with the pending `state` riding along). The
    /// self 'cim' row carries the in-process `/login` POST handler
    /// here; external rows carry their IdP-side authorize / callback
    /// endpoint.
    pub login_callback_uri: String,
    /// cim's relying-party client id registered at the external IdP.
    pub client_id: Option<String>,
    /// OP discovery metadata (only meaningful on the self 'cim' row;
    /// empty on external rows). The endpoints are first-class columns;
    /// the supported capability lists are stored as JSON arrays.
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub revocation_endpoint: String,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    pub subject_types_supported: Vec<String>,
    pub response_types_supported: Vec<String>,
    pub scopes_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub code_challenge_methods_supported: Vec<String>,
    pub claims_supported: Vec<String>,
    /// Extra attributes (JSON). The self 'cim' row stores the full
    /// discovery document here so the OP metadata has one source of
    /// truth with `/.well-known/openid-configuration`.
    pub attrs: Option<serde_json::Value>,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

/// The OP discovery document (OIDC Discovery metadata) of the self
/// 'cim' provider — the shape served at
/// `/.well-known/openid-configuration`. It lives next to
/// [`OidcProvider`] and is projected from the row's first-class
/// discovery columns, so the endpoint and the stored record can never
/// drift.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpenIDConfiguration {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub revocation_endpoint: String,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    pub subject_types_supported: Vec<String>,
    pub response_types_supported: Vec<String>,
    pub scopes_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub code_challenge_methods_supported: Vec<String>,
    pub claims_supported: Vec<String>,
}

impl From<&OidcProvider> for OpenIDConfiguration {
    fn from(provider: &OidcProvider) -> Self {
        Self {
            issuer: provider.issuer.clone(),
            authorization_endpoint: provider.authorization_endpoint.clone(),
            token_endpoint: provider.token_endpoint.clone(),
            userinfo_endpoint: provider.userinfo_endpoint.clone(),
            jwks_uri: provider.jwks_uri.clone(),
            revocation_endpoint: provider.revocation_endpoint.clone(),
            id_token_signing_alg_values_supported: provider
                .id_token_signing_alg_values_supported
                .clone(),
            grant_types_supported: provider.grant_types_supported.clone(),
            subject_types_supported: provider.subject_types_supported.clone(),
            response_types_supported: provider.response_types_supported.clone(),
            scopes_supported: provider.scopes_supported.clone(),
            token_endpoint_auth_methods_supported: provider
                .token_endpoint_auth_methods_supported
                .clone(),
            code_challenge_methods_supported: provider
                .code_challenge_methods_supported
                .clone(),
            claims_supported: provider.claims_supported.clone(),
        }
    }
}

impl OidcProvider {
    /// Project the OP discovery document from this row's discovery
    /// columns. `None` when the row predates the discovery columns
    /// (they decode to empty values) — the caller falls back to the
    /// config-derived document.
    pub fn discovery(&self) -> Option<OpenIDConfiguration> {
        if self.authorization_endpoint.is_empty()
            || self.token_endpoint.is_empty()
            || self.userinfo_endpoint.is_empty()
            || self.revocation_endpoint.is_empty()
            || self.jwks_uri.is_empty()
        {
            return None;
        }
        Some(OpenIDConfiguration::from(self))
    }
}

#[derive(Debug, Deserialize, Validate)]
pub struct Content {
    #[validate(length(min = 1, max = 255))]
    pub name: String,
    #[validate(length(min = 1, max = 255))]
    pub issuer: String,
    #[serde(default)]
    #[validate(length(max = 255))]
    pub jwks_uri: String,
    #[validate(length(min = 1, max = 255))]
    pub audience: Option<String>,
    /// Login callback URI for the browser-login EU: when the user
    /// picks this row on the `/login` page, the form's POST handler
    /// 302s the browser to this URL (federation). Empty = the row
    /// shows up in the radio list but the callback 400s until the
    /// operator configures it.
    #[serde(default)]
    pub login_callback_uri: String,
    #[validate(length(max = 2048))]
    pub client_id: Option<String>,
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
