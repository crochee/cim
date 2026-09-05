//! OP discovery document — `/.well-known/openid-configuration`.
//!
//! The document is **composed from the server config at request time**,
//! never stored: every field derives from the issuer
//! ([`crate::AppConfig::base_url`]) plus the [`crate::oidc::protocol`]
//! constants — endpoint paths, grant-type names, scope names, signing
//! algorithm — so the discovery document, the OP router and the grant
//! handlers cannot drift. This is the same function that serves the
//! well-known endpoint and the single source of truth for the self
//! 'cim' provider's discovery metadata.

use axum::Json;

use crate::error::Result;
use crate::oidc::protocol::{
    AUTHORIZE_PATH, CODE_CHALLENGE_METHOD_S256, END_SESSION_PATH,
    GRANT_TYPE_AUTHORIZATION_CODE, GRANT_TYPE_CLIENT_CREDENTIALS,
    GRANT_TYPE_JWT_BEARER, GRANT_TYPE_PASSWORD, GRANT_TYPE_REFRESH_TOKEN,
    GRANT_TYPE_TOKEN_EXCHANGE, INTROSPECT_PATH, JWKS_PATH, RESPONSE_TYPE_CODE,
    REVOKE_PATH, SCOPE_ADDRESS, SCOPE_EMAIL, SCOPE_FEDERATED_ID, SCOPE_GROUPS,
    SCOPE_OFFLINE_ACCESS, SCOPE_OPENID, SCOPE_PHONE, SCOPE_PROFILE,
    SIGNING_ALG_RS256, TOKEN_AUTH_CLIENT_SECRET_BASIC,
    TOKEN_AUTH_CLIENT_SECRET_POST, TOKEN_AUTH_NONE, TOKEN_PATH, USERINFO_PATH,
};
use crate::AppConfig;
use crate::AppState;

/// The OP discovery document (OIDC Discovery metadata) of the self
/// 'cim' provider — the shape served at
/// `/.well-known/openid-configuration`. Composed by
/// [`openid_configuration`] from the server config and the protocol
/// constants, so the endpoint and the OP router can never drift.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct OpenIDConfiguration {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub revocation_endpoint: String,
    pub introspection_endpoint: String,
    pub end_session_endpoint: String,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    pub subject_types_supported: Vec<String>,
    pub response_types_supported: Vec<String>,
    pub scopes_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub code_challenge_methods_supported: Vec<String>,
    pub claims_supported: Vec<String>,
}

/// Build the canonical OP discovery document from the server config.
pub(crate) fn openid_configuration(config: &AppConfig) -> OpenIDConfiguration {
    let issuer = config.base_url();
    OpenIDConfiguration {
        issuer: issuer.clone(),
        authorization_endpoint: format!("{issuer}{AUTHORIZE_PATH}"),
        token_endpoint: format!("{issuer}{TOKEN_PATH}"),
        jwks_uri: format!("{issuer}{JWKS_PATH}"),
        userinfo_endpoint: format!("{issuer}{USERINFO_PATH}"),
        revocation_endpoint: format!("{issuer}{REVOKE_PATH}"),
        introspection_endpoint: format!("{issuer}{INTROSPECT_PATH}"),
        end_session_endpoint: format!("{issuer}{END_SESSION_PATH}"),
        id_token_signing_alg_values_supported: vec![
            SIGNING_ALG_RS256.to_string()
        ],
        grant_types_supported: vec![
            GRANT_TYPE_AUTHORIZATION_CODE.to_string(),
            GRANT_TYPE_REFRESH_TOKEN.to_string(),
            GRANT_TYPE_CLIENT_CREDENTIALS.to_string(),
            GRANT_TYPE_PASSWORD.to_string(),
            GRANT_TYPE_JWT_BEARER.to_string(),
            GRANT_TYPE_TOKEN_EXCHANGE.to_string(),
        ],
        subject_types_supported: vec!["public".to_string()],
        response_types_supported: vec![RESPONSE_TYPE_CODE.to_string()],
        // Every scope [`crate::oidc::authorize::valid_scope`] accepts —
        // discovery and the grant surface must not drift: an RP that
        // only trusts `scopes_supported` would otherwise miss
        // `offline_access` (the refresh-session trigger) and the
        // federated claims scopes.
        scopes_supported: vec![
            SCOPE_OPENID.to_string(),
            SCOPE_PROFILE.to_string(),
            SCOPE_EMAIL.to_string(),
            SCOPE_PHONE.to_string(),
            SCOPE_ADDRESS.to_string(),
            SCOPE_GROUPS.to_string(),
            SCOPE_OFFLINE_ACCESS.to_string(),
            SCOPE_FEDERATED_ID.to_string(),
        ],
        token_endpoint_auth_methods_supported: vec![
            TOKEN_AUTH_CLIENT_SECRET_POST.to_string(),
            TOKEN_AUTH_CLIENT_SECRET_BASIC.to_string(),
            TOKEN_AUTH_NONE.to_string(),
        ],
        code_challenge_methods_supported: vec![
            CODE_CHALLENGE_METHOD_S256.to_string()
        ],
        claims_supported: vec![
            "aud".to_string(),
            "email".to_string(),
            "email_verified".to_string(),
            "exp".to_string(),
            "iat".to_string(),
            "iss".to_string(),
            "name".to_string(),
            "picture".to_string(),
            "sub".to_string(),
            "locale".to_string(),
            "at_hash".to_string(),
            "preferred_username".to_string(),
            "jti".to_string(),
            "act".to_string(),
        ],
    }
}

/// Serve the discovery document. Pure config composition — no storage
/// read: the document derives entirely from the issuer and the
/// protocol constants (see [`openid_configuration`]).
pub(crate) async fn discovery_handler(
    app: AppState,
) -> Result<Json<OpenIDConfiguration>> {
    Ok(Json(openid_configuration(&app.config)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_uses_protocol_constants() {
        let doc = openid_configuration(&AppConfig::test_default());
        assert!(doc.authorization_endpoint.ends_with(AUTHORIZE_PATH));
        assert!(doc.token_endpoint.ends_with(TOKEN_PATH));
        assert!(doc.jwks_uri.ends_with(JWKS_PATH));
        assert!(doc.userinfo_endpoint.ends_with(USERINFO_PATH));
        assert!(doc.revocation_endpoint.ends_with(REVOKE_PATH));
        assert!(doc
            .response_types_supported
            .iter()
            .any(|v| v == RESPONSE_TYPE_CODE));
        assert!(doc
            .id_token_signing_alg_values_supported
            .iter()
            .any(|v| v == SIGNING_ALG_RS256));
        assert!(doc.grant_types_supported.iter().any(|v| v
            == GRANT_TYPE_AUTHORIZATION_CODE
            || v == GRANT_TYPE_REFRESH_TOKEN
            || v == GRANT_TYPE_CLIENT_CREDENTIALS
            || v == GRANT_TYPE_JWT_BEARER
            || v == GRANT_TYPE_TOKEN_EXCHANGE));
        assert!(doc
            .code_challenge_methods_supported
            .iter()
            .any(|v| v == CODE_CHALLENGE_METHOD_S256));
        // Every scope the grants accept must be declared: an RP that
        // only trusts `scopes_supported` must see `offline_access`
        // (refresh trigger) and the federated claim scopes.
        for scope in [
            SCOPE_OPENID,
            SCOPE_PROFILE,
            SCOPE_EMAIL,
            SCOPE_PHONE,
            SCOPE_ADDRESS,
            SCOPE_GROUPS,
            SCOPE_OFFLINE_ACCESS,
            SCOPE_FEDERATED_ID,
        ] {
            assert!(
                doc.scopes_supported.iter().any(|v| v == scope),
                "discovery must declare scope {scope}"
            );
        }
    }

    #[test]
    fn issuer_is_the_config_base_url() {
        let doc = openid_configuration(&AppConfig::test_default());
        assert_eq!(doc.issuer, AppConfig::test_default().base_url());
    }
}
