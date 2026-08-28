//! OIDC provider flows (discovery, authorization code + PKCE, token
//! grants, userinfo) and the end-user login (`/login`, `/callback`).
//!
//! cim is itself an OIDC provider. The OAuth2 client registry was
//! retired: the only relying party is cim's own console/CLI, whose
//! identity in the data model is the self `oidc_provider` row
//! (name = [`SELF_PROVIDER_NAME`]) registered by the server at
//! startup. The OP protocol storage (auth_request / auth_code /
//! refresh_token / key / offline_session) is grouped at the bottom of
//! the init schema — see the migration comments.

pub mod auth;
pub mod end_user;
pub mod key;
pub mod provider;
pub mod revoke;
pub mod token;

use axum::extract::Request;
use chrono::Utc;
use http::Uri;
use jsonwebkey as jwk;

use auth::AuthRequest;
use cim_slo::{errors, next_id, Result};
use cim_storage::{
    authcode, authrequest, offlinesession, oidc_provider, user, Interface,
    List, Pagination, WatchInterface,
};

use crate::{AppConfig, AppState};

/// Name of the self-registered `oidc_provider` row that represents cim
/// acting as its own OIDC provider (see
/// `services::bootstrap::register_self_provider`). The discovery
/// document it carries mirrors the well-known configuration exactly.
pub const SELF_PROVIDER_NAME: &str = "cim";

const CODE_CHALLENGE_METHOD_PLAIN: &str = "plain";
const CODE_CHALLENGE_METHOD_S256: &str = "S256";

/// Recognised OIDC scopes (`valid_scope` gate). Shared with the
/// end-user login page so consent wording and validation can never
/// drift apart.
pub(crate) const SCOPE_OFFLINE_ACCESS: &str = "offline_access";
pub(crate) const SCOPE_OPENID: &str = "openid";
pub(crate) const SCOPE_GROUPS: &str = "groups";
pub(crate) const SCOPE_EMAIL: &str = "email";
pub(crate) const SCOPE_PROFILE: &str = "profile";
pub(crate) const SCOPE_FEDERATED_ID: &str = "federated:id";

const RESPONSE_TYPE_CODE: &str = "code"; // "Regular" flow
                                         // Implicit and hybrid response types are rejected at parse time
                                         // (CIM-011): tokens only leave the OP via the code exchange.
const RESPONSE_TYPE_TOKEN: &str = "token";
const RESPONSE_TYPE_IDTOKEN: &str = "id_token";

// Dependency-injection orchestration over independent stores; a
// bundling struct would need the same generic parameters.
pub async fn get_auth_request(
    auth_request_store: &cim_storage::AuthRequestImpl,
    state: &str,
) -> Result<authrequest::AuthRequest> {
    auth_request_store.get_by_state(state).await
}
pub async fn auth_page_callback<
    A: Interface<T = authcode::AuthCode>,
    O: Interface<
        T = offlinesession::OfflineSession,
        L = offlinesession::ListParams,
    >,
    U: WatchInterface<T = user::User> + Send + Sync + Clone + 'static,
>(
    auth_request_store: &cim_storage::AuthRequestImpl,
    user_store: &U,
    auth_code_store: &A,
    offline_session_store: &O,
    auth_request_state: &auth::AuthRequestState,
    app: &AppState,
    req: Request,
) -> Result<String> {
    let mut auth_req = auth_request_store
        .get_by_state(&auth_request_state.state)
        .await?;

    // Password grant: Basic auth header carries user/password. Look up
    // the user, verify argon2 PHC against the supplied password, and
    // hand the resulting identity (Claim) to the same downstream path
    // the multi-connector dispatcher used to drive. The attempted
    // login name is captured first — the grant consumes the request —
    // so the audit trail can carry it.
    let attempted = password::attempted_username(&req);
    let identity = match password::authenticate(user_store.clone(), req).await {
        Ok(identity) => identity,
        Err(err) => {
            // Best-effort: audit::record never fails the caller.
            crate::services::audit::record(
                app,
                "authn",
                "browser.login",
                attempted.as_deref().unwrap_or_default(),
                None,
                None,
                Some(serde_json::json!({ "ok": false })),
            )
            .await;
            return Err(err);
        }
    };
    // Best-effort: audit::record never fails the caller.
    crate::services::audit::record(
        app,
        "authn",
        "browser.login",
        attempted.as_deref().unwrap_or_default(),
        None,
        Some(&identity.account_id),
        Some(serde_json::json!({ "ok": true })),
    )
    .await;

    auth_req.claim = identity.claim.clone();

    auth_request_store.put(&auth_req).await?;

    if auth_req.scopes.contains(&String::from("offline_access")) {
        let mut sessions = List::default();
        offline_session_store
            .list(
                &offlinesession::ListParams {
                    user_id: Some(auth_req.claim.sub.clone()),
                    pagination: cim_storage::Pagination {
                        count_disable: true,
                        ..Default::default()
                    },
                },
                &mut sessions,
            )
            .await?;
        if sessions.data.is_empty() {
            let id = next_id().map_err(errors::any)?;
            offline_session_store
                .put(&offlinesession::OfflineSession {
                    id: id.to_string(),
                    user_id: auth_req.claim.sub.clone(),
                    ..Default::default()
                })
                .await?;
        }
    }
    send_code(auth_request_store, auth_code_store, &app.config, &auth_req).await
}

pub mod password {
    use std::sync::LazyLock;

    use axum::extract::Request;
    use axum_extra::headers::authorization::{Basic, Credentials};
    use cim_slo::crypto::password::{encrypt, verify};
    use cim_slo::{errors, Result};
    use cim_storage::{user::User, Claim, WatchInterface};
    use http::header;

    pub struct Identity {
        pub claim: Claim,
        /// Account of the authenticated principal, for audit records.
        pub account_id: String,
    }

    /// Timing equaliser for the unknown-username path (CIM-006): burn
    /// the same argon2 cost a real credential check would, so
    /// response latency cannot distinguish "no such user" from
    /// "wrong password". The dummy envelope is built once with the
    /// same helper the storage layer uses for real passwords; the
    /// verify result is discarded.
    pub(crate) fn dummy_verify(password: &str) {
        const DUMMY_PASSWORD: &str = "cim-dummy-password";
        const DUMMY_SECRET: &str = "cim-dummy-secret";
        static DUMMY_ENVELOPE: LazyLock<String> = LazyLock::new(|| {
            encrypt(DUMMY_PASSWORD, DUMMY_SECRET).unwrap_or_default()
        });
        let _ = verify(DUMMY_ENVELOPE.as_str(), password, DUMMY_SECRET);
    }

    /// Best-effort login name carried by a request, for audit trails.
    pub(crate) fn attempted_username(req: &Request) -> Option<String> {
        let hv = req.headers().get(header::AUTHORIZATION)?;
        let info = Basic::decode(hv)?;
        Some(info.username().to_string())
    }

    pub async fn authenticate<U>(
        user_store: U,
        req: Request,
    ) -> Result<Identity>
    where
        U: WatchInterface<T = User> + Send + Sync,
    {
        let hv = req
            .headers()
            .get(header::AUTHORIZATION)
            .ok_or(errors::unauthorized())?;
        let info = Basic::decode(hv).ok_or(errors::unauthorized())?;

        let mut user = User {
            id: info.username().to_string(),
            ..Default::default()
        };
        // Anti-enumeration (CIM-006): unknown user, disabled user and
        // bad password are indistinguishable on the wire — one
        // status, one message — and every failure path pays the same
        // argon2 cost as a real verify.
        if user_store.get(&mut user).await.is_err() {
            dummy_verify(info.password());
            return Err(errors::unauthorized());
        }
        if user.status == 0 {
            dummy_verify(info.password());
            return Err(errors::unauthorized());
        }
        if !verify(
            &user.password.unwrap_or_default(),
            info.password(),
            &user.secret.unwrap_or_default(),
        )? {
            return Err(errors::unauthorized());
        };
        Ok(Identity {
            claim: Claim {
                sub: user.id.clone(),
                opts: user.claim,
            },
            account_id: user.account_id,
        })
    }
}

/// Authorization-code response: mint a single-use code bound to the
/// pending request and redirect with `code` + `state`. Implicit and
/// hybrid flows were removed (CIM-011) — `parse_auth_request`
/// rejects their response types up front, so no token is minted here.
pub async fn send_code<
    S: Interface<T = authrequest::AuthRequest>,
    C: Interface<T = authcode::AuthCode>,
>(
    auth_request_store: &S,
    authcode_store: &C,
    config: &AppConfig,
    auth_request: &authrequest::AuthRequest,
) -> Result<String> {
    if Utc::now().timestamp() > auth_request.expiry {
        return Err(errors::bad_request("User session has expired."));
    }
    auth_request_store.delete(auth_request).await?;
    let u = auth_request.redirect_uri.parse::<Uri>().map_err(|err| {
        errors::bad_request(format!("Invalid redirect_uri. {}", err).as_str())
    })?;
    let auth_code = authcode::AuthCode {
        id: uuid::Uuid::new_v4().to_string(),
        client_id: auth_request.client_id.clone(),
        scopes: auth_request.scopes.clone(),
        nonce: auth_request.nonce.clone(),
        redirect_uri: auth_request.redirect_uri.clone(),
        code_challenge: auth_request.code_challenge.clone(),
        code_challenge_method: auth_request.code_challenge_method.clone(),
        claim: auth_request.claim.clone(),
        // OAuth 2.1 §4.1.2 / IAM baseline: auth codes expire
        // in minutes. `config.auth_code_ttl` defaults to
        // 300s (was hard-coded to 30 min).
        expiry: Utc::now().timestamp() + config.auth_code_ttl,
        ..Default::default()
    };
    authcode_store.put(&auth_code).await?;
    let mut ru = auth_request.redirect_uri.clone();
    ru.push(if u.query().is_some() { '&' } else { '?' });
    ru.push_str("code=");
    ru.push_str(&auth_code.id);
    ru.push_str("&state=");
    ru.push_str(&auth_request.state);
    Ok(ru)
}

/// Validate a scope set: `openid` is mandatory, every other scope must
/// be one the OP recognises. The cross-client audience scopes
/// (`audience:server:client_id:`) died with the client registry.
/// Returns the audience list — with no registry to consult, the
/// audience is the caller-declared relying-party label.
pub async fn valid_scope(
    client_id: &str,
    scopes: &[String],
) -> Result<Vec<String>> {
    let mut has_open_id_scope = false;
    let mut unrecognized = Vec::new();
    for scope in scopes {
        match scope.as_str() {
            SCOPE_OPENID => has_open_id_scope = true,
            SCOPE_OFFLINE_ACCESS | SCOPE_EMAIL | SCOPE_PROFILE
            | SCOPE_GROUPS | SCOPE_FEDERATED_ID => {}
            _ => unrecognized.push(scope.clone()),
        }
    }
    if !has_open_id_scope {
        return Err(errors::bad_request(
            r#"Missing required scope(s) ["openid"]."#,
        ));
    }
    if !unrecognized.is_empty() {
        return Err(errors::bad_request(&format!(
            r#"Unrecognized scope(s) {:?}"#,
            unrecognized
        )));
    }

    Ok(vec![client_id.to_owned()])
}

/// Parse and validate an `/authorize` request. The client registry is
/// retired: the only relying party is cim itself, resolved through the
/// self provider row (name = [`SELF_PROVIDER_NAME`]) that the server
/// registers at startup. `client_id` must name that row (by id or by
/// name), and the redirect target must be same-origin with the OP
/// issuer (or a localhost dev hatch).
pub async fn parse_auth_request<
    P: Interface<T = oidc_provider::OidcProvider, L = oidc_provider::ListParams>,
>(
    provider_store: &P,
    config: &AppConfig,
    req: &AuthRequest,
) -> Result<authrequest::AuthRequest> {
    let scopes: Vec<String> =
        req.scope.split_whitespace().map(|x| x.to_owned()).collect();
    valid_scope(&req.client_id, &scopes).await?;

    let response_types: Vec<String> = req
        .response_type
        .split_whitespace()
        .map(|x| x.to_owned())
        .collect();
    if response_types.is_empty() {
        return Err(errors::bad_request("no response_type provided"));
    }

    for response_type in &response_types {
        match response_type.as_str() {
            RESPONSE_TYPE_CODE => {}
            RESPONSE_TYPE_TOKEN | RESPONSE_TYPE_IDTOKEN => {
                // CIM-011: implicit and hybrid flows are gone.
                // Tokens only leave the OP through the code +
                // token-endpoint exchange.
                return Err(errors::bad_request(
                    "implicit and hybrid flows are not supported; use code",
                ));
            }
            _ => {
                return Err(errors::bad_request(&format!(
                    r#"Invalid response_type value {response_type}"#
                )));
            }
        }
    }

    // PKCE: S256-only by default (OAuth 2.1 §4.1.1, OIDC draft). When
    // `require_pkce` is disabled we still accept plain, but an absent
    // method is treated as S256 to keep the default safe.
    let mut code_challenge_method = String::from(CODE_CHALLENGE_METHOD_S256);
    if let Some(value) = &req.code_challenge_method {
        match value.as_str() {
            CODE_CHALLENGE_METHOD_S256 => {
                code_challenge_method = value.to_string()
            }
            CODE_CHALLENGE_METHOD_PLAIN => {
                if config.require_pkce {
                    return Err(errors::bad_request(
                        "PKCE plain method is not allowed; use S256",
                    ));
                }
                code_challenge_method = value.to_string();
            }
            _ => {
                return Err(errors::bad_request(
                    "Invalid code_challenge_method value",
                ));
            }
        }
    }
    if config.require_pkce && req.code_challenge.trim().is_empty() {
        return Err(errors::bad_request(
            "PKCE is required: provide code_challenge",
        ));
    }

    // The relying party must be cim's own self provider row. This is
    // what makes `/authorize` a closed surface: with the client
    // registry gone there is no other registered RP to authorise.
    let mut providers = List::default();
    provider_store
        .list(
            &oidc_provider::ListParams {
                id: None,
                name: Some(SELF_PROVIDER_NAME.to_string()),
                pagination: Pagination {
                    count_disable: true,
                    limit: 1,
                    ..Default::default()
                },
            },
            &mut providers,
        )
        .await?;
    let self_provider = providers
        .data
        .into_iter()
        .next()
        .ok_or_else(|| errors::forbidden("self provider not registered"))?;
    if !req.client_id.eq(&self_provider.id)
        && !req.client_id.eq(&self_provider.name)
    {
        return Err(errors::bad_request(
            "unknown client_id: the self provider 'cim' is the only relying party",
        ));
    }

    let issuer = format!("http://{}:{}", config.issuer, config.port);
    if !validate_redirect_uri(
        &issuer,
        &req.redirect_uri,
        config.allow_localhost_redirect,
    ) {
        return Err(errors::bad_request("Invalid redirect_uri"));
    }

    Ok(authrequest::AuthRequest {
        client_id: self_provider.id.clone(),
        response_types,
        scopes,
        redirect_uri: req.redirect_uri.clone(),
        code_challenge: req.code_challenge.clone(),
        code_challenge_method,
        nonce: req.nonce.clone(),
        state: req.state.clone(),
        ..Default::default()
    })
}

/// Registry-free redirect validation: accept a target that shares the
/// OP issuer's origin (the console is served from the same host), or
/// any `http://localhost*` target when the dev hatch is on.
fn validate_redirect_uri(
    issuer: &str,
    redirect_uri: &str,
    allow_localhost_redirect: bool,
) -> bool {
    let u = match redirect_uri.parse::<Uri>() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let origin = match (u.scheme_str(), u.authority()) {
        (Some(scheme), Some(authority)) => {
            format!("{scheme}://{}", authority.as_str())
        }
        _ => return false,
    };
    if origin.eq(issuer) {
        return true;
    }
    // Dev-mode escape hatch (off by default): allow http://localhost*
    // so local consoles can redirect to the dev origin.
    allow_localhost_redirect
        && Some("http") == u.scheme_str()
        && Some("localhost") == u.host()
}

pub fn jwk_to_public(key: Box<jwk::Key>) -> Result<Box<jwk::Key>> {
    if !key.is_private() {
        return Ok(key);
    }
    if matches!(*key, jwk::Key::Symmetric { .. }) {
        return Err(errors::bad_request("not supported symmetric key"));
    }
    match key.to_public() {
        Some(cow) => Ok(Box::new(cow.into_owned())),
        None => Err(errors::bad_request("unsupported key type")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use async_trait::async_trait;
    use cim_storage::{oidc_provider::OidcProvider, Interface, List};
    use mockall::mock;

    mock! {
        pub ProviderStore {
            fn list(&self, opts: &oidc_provider::ListParams, output: &mut List<OidcProvider>) -> Result<()>;
        }
    }

    #[async_trait]
    impl Interface for MockProviderStore {
        type T = OidcProvider;
        type L = oidc_provider::ListParams;
        async fn put(&self, _input: &Self::T) -> Result<()> {
            unimplemented!()
        }
        async fn delete(&self, _input: &Self::T) -> Result<()> {
            unimplemented!()
        }
        async fn get(&self, _output: &mut Self::T) -> Result<()> {
            unimplemented!()
        }
        async fn list(
            &self,
            opts: &Self::L,
            output: &mut List<Self::T>,
        ) -> Result<()> {
            self.list(opts, output)
        }
    }

    fn provider_store() -> MockProviderStore {
        let mut store = MockProviderStore::new();
        store.expect_list().returning(|_, output| {
            output.data.push(OidcProvider {
                id: "1".to_owned(),
                name: SELF_PROVIDER_NAME.to_owned(),
                issuer: "http://0.0.0.0:30050".to_owned(),
                ..Default::default()
            });
            Ok(())
        });
        store
    }

    #[tokio::test]
    async fn test_parse_auth_request() {
        let provider_store = provider_store();

        let mut config = AppConfig::test_default();
        config.allow_localhost_redirect = true;
        let req = AuthRequest {
            client_id: "1".to_owned(),
            redirect_uri: "http://localhost:3000/callback".to_owned(),
            response_type: "code".to_owned(),
            scope: "openid".to_owned(),
            nonce: "nonce".to_owned(),
            state: "state".to_owned(),
            code_challenge: "R".to_owned(),
            code_challenge_method: None,
            skip_approval: None,
        };
        let auth_req = parse_auth_request(&provider_store, &config, &req)
            .await
            .unwrap();
        assert_eq!(auth_req.response_types, vec!["code"]);
        assert_eq!(auth_req.scopes, vec!["openid"]);
        assert_eq!(auth_req.redirect_uri, "http://localhost:3000/callback");
        assert_eq!(auth_req.nonce, "nonce");
        assert_eq!(auth_req.state, "state");
        assert_eq!(auth_req.code_challenge, "R");
        assert_eq!(auth_req.code_challenge_method, "S256");
        // The relying party recorded on the request is the self
        // provider id, not the caller-supplied label.
        assert_eq!(auth_req.client_id, "1");
    }

    #[tokio::test]
    async fn parse_auth_request_rejects_plain_pkce() {
        let provider_store = provider_store();
        let config = AppConfig::test_default();
        let req = AuthRequest {
            client_id: "1".to_owned(),
            redirect_uri: "http://0.0.0.0:30050/callback".to_owned(),
            response_type: "code".to_owned(),
            scope: "openid".to_owned(),
            nonce: "nonce".to_owned(),
            state: "state".to_owned(),
            code_challenge: "R".to_owned(),
            code_challenge_method: Some(CODE_CHALLENGE_METHOD_PLAIN.to_owned()),
            skip_approval: None,
        };
        let err = parse_auth_request(&provider_store, &config, &req)
            .await
            .expect_err("plain must be rejected when require_pkce=true");
        assert!(err.to_string().contains("PKCE plain"));
    }

    #[tokio::test]
    async fn parse_auth_request_rejects_implicit_and_hybrid() {
        let provider_store = provider_store();
        let config = AppConfig::test_default();
        for response_type in ["token", "id_token", "code token"] {
            let req = AuthRequest {
                client_id: "1".to_owned(),
                redirect_uri: "http://0.0.0.0:30050/callback".to_owned(),
                response_type: response_type.to_owned(),
                scope: "openid".to_owned(),
                nonce: "nonce".to_owned(),
                state: "state".to_owned(),
                code_challenge: "R".to_owned(),
                code_challenge_method: None,
                skip_approval: None,
            };
            let err = parse_auth_request(&provider_store, &config, &req)
                .await
                .expect_err("implicit/hybrid must be rejected");
            assert!(
                err.to_string()
                    .contains("implicit and hybrid flows are not supported"),
                "{response_type} rejected with: {err}"
            );
        }
    }

    #[tokio::test]
    async fn parse_auth_request_rejects_unknown_client_id() {
        let provider_store = provider_store();
        let config = AppConfig::test_default();
        let req = AuthRequest {
            client_id: "not-cim".to_owned(),
            redirect_uri: "http://0.0.0.0:30050/callback".to_owned(),
            response_type: "code".to_owned(),
            scope: "openid".to_owned(),
            nonce: "nonce".to_owned(),
            state: "state".to_owned(),
            code_challenge: "R".to_owned(),
            code_challenge_method: None,
            skip_approval: None,
        };
        let err = parse_auth_request(&provider_store, &config, &req)
            .await
            .expect_err("client_id must name the self provider");
        assert!(err.to_string().contains("unknown client_id"));
    }

    #[tokio::test]
    async fn parse_auth_request_rejects_cross_origin_redirect() {
        let provider_store = provider_store();
        let config = AppConfig::test_default(); // allow_localhost_redirect = false
        let req = AuthRequest {
            client_id: "1".to_owned(),
            redirect_uri: "http://evil.example/callback".to_owned(),
            response_type: "code".to_owned(),
            scope: "openid".to_owned(),
            nonce: "nonce".to_owned(),
            state: "state".to_owned(),
            code_challenge: "R".to_owned(),
            code_challenge_method: None,
            skip_approval: None,
        };
        let err = parse_auth_request(&provider_store, &config, &req)
            .await
            .expect_err("cross-origin redirects are not registered");
        assert!(err.to_string().contains("Invalid redirect_uri"));
    }

    #[test]
    fn valid_scope_requires_openid_and_rejects_unknown() {
        let ok = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(valid_scope("cim", &["openid".to_owned()]))
            .unwrap();
        assert_eq!(ok, vec!["cim".to_owned()]);

        let err = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(valid_scope("cim", &[]))
            .unwrap_err();
        assert!(err.to_string().contains("openid"));

        let err = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(valid_scope(
                "cim",
                &["openid".to_owned(), "bogus".to_owned()],
            ))
            .unwrap_err();
        assert!(err.to_string().contains("Unrecognized scope"));
    }
}
