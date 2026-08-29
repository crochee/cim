use axum::Json;

use cim_storage::oidc_provider;
use cim_storage::Interface;

use crate::error::Result;
use crate::oidc::protocol::{
    AUTHORIZE_PATH, CODE_CHALLENGE_METHOD_S256, GRANT_TYPE_AUTHORIZATION_CODE,
    GRANT_TYPE_CLIENT_CREDENTIALS, GRANT_TYPE_JWT_BEARER,
    GRANT_TYPE_REFRESH_TOKEN, JWKS_PATH, RESPONSE_TYPE_CODE, REVOKE_PATH,
    SCOPE_EMAIL, SCOPE_OPENID, SCOPE_PROFILE, SELF_PROVIDER_NAME,
    SIGNING_ALG_RS256, TOKEN_AUTH_CLIENT_SECRET_BASIC,
    TOKEN_AUTH_CLIENT_SECRET_POST, TOKEN_AUTH_NONE, TOKEN_PATH, USERINFO_PATH,
};
use crate::AppConfig;
use crate::AppState;

/// Build the canonical OP discovery document from the server config.
///
/// Every field in the document is composed from [`crate::oidc::protocol`]
/// constants — endpoint paths, grant-type names, scope names, signing
/// algorithm — so the discovery document, the OP router, and the grant
/// handlers cannot drift. This is also the document bootstrap seeds
/// into the self `oidc_provider` row's first-class columns.
pub fn openid_configuration(
    config: &AppConfig,
) -> oidc_provider::OpenIDConfiguration {
    let issuer = format!("http://{}:{}", config.issuer, config.port);
    oidc_provider::OpenIDConfiguration {
        issuer: issuer.clone(),
        authorization_endpoint: format!("{issuer}{AUTHORIZE_PATH}"),
        token_endpoint: format!("{issuer}{TOKEN_PATH}"),
        jwks_uri: format!("{issuer}{JWKS_PATH}"),
        userinfo_endpoint: format!("{issuer}{USERINFO_PATH}"),
        revocation_endpoint: format!("{issuer}{REVOKE_PATH}"),
        id_token_signing_alg_values_supported: vec![
            SIGNING_ALG_RS256.to_string()
        ],
        grant_types_supported: vec![
            GRANT_TYPE_AUTHORIZATION_CODE.to_string(),
            GRANT_TYPE_REFRESH_TOKEN.to_string(),
            GRANT_TYPE_CLIENT_CREDENTIALS.to_string(),
            GRANT_TYPE_JWT_BEARER.to_string(),
        ],
        subject_types_supported: vec!["public".to_string()],
        response_types_supported: vec![RESPONSE_TYPE_CODE.to_string()],
        scopes_supported: vec![
            SCOPE_OPENID.to_string(),
            SCOPE_PROFILE.to_string(),
            SCOPE_EMAIL.to_string(),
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
            "client_id".to_string(),
            "act".to_string(),
        ],
    }
}

/// Serve the discovery document from the self 'cim' row — bootstrap
/// seeded it from [`openid_configuration`], so the well-known endpoint
/// reflects the stored record (including operator edits to its
/// discovery columns). Falls back to the in-memory config when the row
/// is absent or an existing row predates the discovery columns.
pub(crate) async fn discovery_handler(
    app: AppState,
) -> Result<Json<oidc_provider::OpenIDConfiguration>> {
    let mut providers = cim_storage::List::default();
    app.store
        .oidc_provider
        .list(
            &oidc_provider::ListParams {
                id: None,
                name: Some(SELF_PROVIDER_NAME.to_string()),
                pagination: cim_storage::Pagination {
                    count_disable: true,
                    limit: 1,
                    ..Default::default()
                },
            },
            &mut providers,
        )
        .await?;
    let doc = providers
        .data
        .first()
        .and_then(oidc_provider::OidcProvider::discovery)
        .unwrap_or_else(|| {
            tracing::warn!(
                "self provider row absent or predates discovery columns; \
                 serving in-memory fallback"
            );
            openid_configuration(&app.config)
        });
    Ok(Json(doc))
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
            || v == GRANT_TYPE_JWT_BEARER));
        assert!(doc
            .code_challenge_methods_supported
            .iter()
            .any(|v| v == CODE_CHALLENGE_METHOD_S256));
    }

    #[test]
    fn discovery_projects_a_seeded_row() {
        let provider = oidc_provider::OidcProvider {
            id: "1".to_owned(),
            name: SELF_PROVIDER_NAME.to_owned(),
            issuer: "http://127.0.0.1:30050".to_owned(),
            jwks_uri: "http://127.0.0.1:30050/jwks".to_owned(),
            authorization_endpoint: "http://127.0.0.1:30050/authorize"
                .to_owned(),
            token_endpoint: "http://127.0.0.1:30050/token".to_owned(),
            userinfo_endpoint: "http://127.0.0.1:30050/userinfo".to_owned(),
            revocation_endpoint: "http://127.0.0.1:30050/revoke".to_owned(),
            id_token_signing_alg_values_supported: vec![
                SIGNING_ALG_RS256.to_owned()
            ],
            grant_types_supported: vec![
                GRANT_TYPE_AUTHORIZATION_CODE.to_owned()
            ],
            subject_types_supported: vec!["public".to_owned()],
            response_types_supported: vec![RESPONSE_TYPE_CODE.to_owned()],
            scopes_supported: vec![SCOPE_OPENID.to_owned()],
            token_endpoint_auth_methods_supported: vec![
                TOKEN_AUTH_CLIENT_SECRET_POST.to_owned(),
            ],
            code_challenge_methods_supported: vec![
                CODE_CHALLENGE_METHOD_S256.to_owned()
            ],
            claims_supported: vec!["sub".to_owned()],
            ..Default::default()
        };

        let doc = provider.discovery().expect("seeded row maps to a document");
        assert_eq!(doc.issuer, "http://127.0.0.1:30050");
        assert_eq!(
            doc.authorization_endpoint,
            "http://127.0.0.1:30050/authorize"
        );
        assert_eq!(doc.token_endpoint, "http://127.0.0.1:30050/token");
        assert_eq!(doc.jwks_uri, "http://127.0.0.1:30050/jwks");
        assert_eq!(doc.scopes_supported, vec![SCOPE_OPENID.to_owned()]);
    }

    #[test]
    fn discovery_is_none_for_a_row_without_discovery_columns() {
        let stale = oidc_provider::OidcProvider {
            id: "1".to_owned(),
            name: SELF_PROVIDER_NAME.to_owned(),
            issuer: "http://127.0.0.1:30050".to_owned(),
            ..Default::default()
        };
        assert!(stale.discovery().is_none());
    }
}
