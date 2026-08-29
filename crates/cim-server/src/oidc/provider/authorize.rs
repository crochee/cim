use chrono::Utc;
use http::{header, HeaderMap, StatusCode, Uri};
use serde::{Deserialize, Serialize};
use validator::Validate;

use crate::error::Result;
use crate::oidc::end_user::LOGIN_PATH;
use crate::oidc::protocol::{
    CODE_CHALLENGE_METHOD_PLAIN, CODE_CHALLENGE_METHOD_S256,
};
use crate::oidc::provider::valid_scope;
use crate::oidc::store::{OIDCStore, OIDCStoreImpl};
use crate::valid::Valid;
use crate::{AppConfig, AppState};
use cim_slo::{errors, Result as SloResult};
use cim_storage::authrequest as authrequest_store;
use cim_storage::{authcode, authrequest};

const RESPONSE_TYPE_TOKEN: &str = "token";
const RESPONSE_TYPE_IDTOKEN: &str = "id_token";

pub(crate) async fn auth_handler(
    app: AppState,
    Valid(mut auth_request): Valid<AuthRequest>,
) -> Result<(StatusCode, HeaderMap)> {
    let store = OIDCStoreImpl::new(app.clone());
    let mut pending =
        parse_auth_request(&store, &app.config, &auth_request).await?;
    pending.id = uuid::Uuid::new_v4().to_string();
    pending.expiry = Utc::now().timestamp() + app.config.auth_code_ttl;
    store.put_auth_request(&pending).await?;

    // The end-user login surface is the in-process password page
    // (`/login`) for every `/authorize` request — provider selection
    // happens on the page itself, not before it. The page form
    // posts to `/login/callback` (cim's internal login callback);
    // that handler branches on the selected `provider_id` (cim self
    // row → password check; external row → 302 to that row's
    // `login_callback_uri`).
    let login_page_url = in_process_login_redirect(&mut auth_request)?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::LOCATION,
        login_page_url.parse().map_err(errors::any)?,
    );
    Ok((StatusCode::FOUND, headers))
}

/// `/authorize` query parameters. Validated by the `Valid` extractor in
/// [`auth_handler`] before the request hits the OP logic.
#[derive(Debug, Deserialize, Serialize, Validate)]
pub struct AuthRequest {
    #[validate(length(min = 1, max = 255))]
    pub response_type: String,
    #[validate(length(min = 1, max = 255))]
    pub client_id: String,
    #[validate(url)]
    pub redirect_uri: String,
    pub scope: String,
    #[validate(length(min = 1, max = 255))]
    #[serde(skip_serializing_if = "String::is_empty")]
    pub state: String,
    #[validate(length(min = 1))]
    pub nonce: String,

    #[validate(length(min = 1))]
    pub code_challenge: String,
    pub code_challenge_method: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_approval: Option<bool>,
}

/// `state` carried from the authorize page to the login page and
/// back. The login page and the token-endpoint completion both
/// consume it so the pending AuthRequest row can be loaded.
#[derive(Debug, Deserialize, Serialize, Validate)]
pub struct AuthRequestState {
    pub state: String,
}

/// Same-origin redirect to the in-process end-user login page. The
/// `state` carries the pending AuthRequest lookup key; the user
/// lands on `/login`, whose form posts to `/login/callback` (cim's
/// internal login callback). Provider selection happens on the
/// page itself, not before the redirect.
fn in_process_login_redirect(req: &mut AuthRequest) -> SloResult<String> {
    let state = std::mem::take(&mut req.state);
    let mut url = String::from(LOGIN_PATH);
    url.push('?');
    url.push_str(&serde_urlencoded::to_string(req).map_err(errors::any)?);
    url.push('&');
    url.push_str("state=");
    url.push_str(&state);
    Ok(url)
}

/// Authorization-code response: mint a single-use code bound to the
/// pending request and redirect with `code` + `state`. Implicit and
/// hybrid flows are rejected at parse time (CIM-011) — no token is
/// minted here.
pub async fn send_code(
    store: &dyn OIDCStore,
    config: &AppConfig,
    auth_request: &authrequest::AuthRequest,
) -> SloResult<String> {
    if Utc::now().timestamp() > auth_request.expiry {
        return Err(errors::bad_request("User session has expired."));
    }
    store.delete_auth_request(auth_request).await?;
    let u = auth_request.redirect_uri.parse::<Uri>().map_err(|err| {
        errors::bad_request(&format!("Invalid redirect_uri. {err}"))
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
        // OAuth 2.1 §4.1.2 / IAM baseline: auth codes expire in
        // minutes. `config.auth_code_ttl` defaults to 300s.
        expiry: Utc::now().timestamp() + config.auth_code_ttl,
        ..Default::default()
    };
    store.put_auth_code(&auth_code).await?;
    let mut ru = auth_request.redirect_uri.clone();
    ru.push(if u.query().is_some() { '&' } else { '?' });
    ru.push_str("code=");
    ru.push_str(&auth_code.id);
    ru.push_str("&state=");
    ru.push_str(&auth_request.state);
    Ok(ru)
}

/// Complete a pending authorization request once the end user has
/// authenticated through the password grant (browser login): stamp
/// the identity onto the request and hand the finished request to
/// [`send_code`]. Returns the redirect back to the relying party
/// with `code` + `state`. Refresh-token bookkeeping (the
/// `offline_access` scope) happens at the token endpoint
/// ([`crate::oidc::token::code::CodeGrant::grant`]) when the
/// authorization code is exchanged — no session table is touched
/// here.
pub async fn complete_pending_request(
    store: &dyn OIDCStore,
    config: &AppConfig,
    state: &str,
    claim: &cim_storage::Claim,
) -> SloResult<String> {
    let mut auth_req = store.get_auth_request_by_state(state).await?;
    auth_req.claim = claim.clone();
    store.put_auth_request(&auth_req).await?;

    send_code(store, config, &auth_req).await
}

/// Parse and validate an `/authorize` request. The client registry is
/// retired: the only relying party is cim itself, resolved through
/// the self provider row (name = [`crate::oidc::SELF_PROVIDER_NAME`])
/// that the server registers at startup. `client_id` must name that
/// row (by id or by name), and the redirect target must be
/// same-origin with the OP issuer (or a localhost dev hatch).
pub async fn parse_auth_request(
    store: &dyn OIDCStore,
    config: &AppConfig,
    req: &AuthRequest,
) -> SloResult<authrequest::AuthRequest> {
    let scopes: Vec<String> =
        req.scope.split_whitespace().map(|x| x.to_owned()).collect();
    valid_scope(&scopes).await?;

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
            "code" => {}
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

    // PKCE: S256 is mandatory. Plain is rejected outright (OAuth 2.1
    // §4.1.1). The challenge itself is also mandatory — an empty
    // `code_challenge` reaches `token::code` where a missing verifier
    // would silently pass the comparison.
    if req.code_challenge.trim().is_empty() {
        return Err(errors::bad_request(
            "PKCE is required: provide code_challenge",
        ));
    }
    let code_challenge_method = match req
        .code_challenge_method
        .as_deref()
        .unwrap_or(CODE_CHALLENGE_METHOD_S256)
    {
        CODE_CHALLENGE_METHOD_S256 => CODE_CHALLENGE_METHOD_S256.to_owned(),
        CODE_CHALLENGE_METHOD_PLAIN => {
            return Err(errors::bad_request(
                "PKCE plain method is not allowed; use S256",
            ));
        }
        _ => {
            return Err(errors::bad_request(
                "Invalid code_challenge_method value",
            ));
        }
    };

    let self_provider = store.self_provider().await?;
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

// Keep `authrequest_store` import live: documents which type we
// mint. `Interface` is no longer referenced from this module now
// that `OIDCStore` is the storage facade.
#[allow(unused_imports)]
use authrequest_store as _;

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use cim_storage::{
        oidc_provider::OidcProvider, refresh_token, AuthRequestImpl,
    };
    use mockall::mock;

    use super::*;

    mock! {
        pub OidcStore {
            fn self_provider(&self) -> SloResult<OidcProvider>;
            fn list_providers(&self) -> SloResult<Vec<OidcProvider>>;
            fn get_auth_request_by_state(&self, state: &str) -> SloResult<authrequest::AuthRequest>;
            fn put_auth_request(&self, req: &authrequest::AuthRequest) -> SloResult<()>;
            fn delete_auth_request(&self, req: &authrequest::AuthRequest) -> SloResult<()>;
            fn get_auth_code(&self, id: &str) -> SloResult<authcode::AuthCode>;
            fn put_auth_code(&self, code: &authcode::AuthCode) -> SloResult<()>;
            fn consume_auth_code(&self, id: &str) -> SloResult<bool>;
            fn get_refresh(&self, id: &str) -> SloResult<refresh_token::RefreshToken>;
            fn put_refresh(&self, rt: &refresh_token::RefreshToken) -> SloResult<()>;
            fn revoke_refresh(&self, id: &str) -> SloResult<()>;
            fn rotate_refresh(&self, rt: &refresh_token::RefreshToken, expected_token: &str) -> SloResult<bool>;
        }
    }

    #[async_trait]
    impl OIDCStore for MockOidcStore {
        async fn self_provider(&self) -> SloResult<OidcProvider> {
            self.self_provider()
        }
        async fn self_provider_id(&self) -> SloResult<String> {
            self.self_provider().map(|p| p.id)
        }
        async fn list_providers(&self) -> SloResult<Vec<OidcProvider>> {
            self.list_providers()
        }
        async fn get_auth_request_by_state(
            &self,
            state: &str,
        ) -> SloResult<authrequest::AuthRequest> {
            self.get_auth_request_by_state(state)
        }
        async fn put_auth_request(
            &self,
            req: &authrequest::AuthRequest,
        ) -> SloResult<()> {
            self.put_auth_request(req)
        }
        async fn delete_auth_request(
            &self,
            req: &authrequest::AuthRequest,
        ) -> SloResult<()> {
            self.delete_auth_request(req)
        }
        async fn get_auth_code(
            &self,
            id: &str,
        ) -> SloResult<authcode::AuthCode> {
            self.get_auth_code(id)
        }
        async fn put_auth_code(
            &self,
            code: &authcode::AuthCode,
        ) -> SloResult<()> {
            self.put_auth_code(code)
        }
        async fn consume_auth_code(&self, id: &str) -> SloResult<bool> {
            self.consume_auth_code(id)
        }
        async fn get_refresh(
            &self,
            id: &str,
        ) -> SloResult<refresh_token::RefreshToken> {
            self.get_refresh(id)
        }
        async fn put_refresh(
            &self,
            rt: &refresh_token::RefreshToken,
        ) -> SloResult<()> {
            self.put_refresh(rt)
        }
        async fn revoke_refresh(&self, id: &str) -> SloResult<()> {
            self.revoke_refresh(id)
        }
        async fn rotate_refresh(
            &self,
            rt: &refresh_token::RefreshToken,
            expected_token: &str,
        ) -> SloResult<bool> {
            self.rotate_refresh(rt, expected_token)
        }
    }

    fn store_with_self_provider() -> MockOidcStore {
        let mut s = MockOidcStore::new();
        s.expect_self_provider().returning(|| {
            Ok(OidcProvider {
                id: "1".to_owned(),
                name: crate::oidc::SELF_PROVIDER_NAME.to_owned(),
                issuer: "http://0.0.0.0:30050".to_owned(),
                ..Default::default()
            })
        });
        s
    }

    fn auth_request(state: &str) -> AuthRequest {
        AuthRequest {
            client_id: "1".to_owned(),
            redirect_uri: "http://localhost:3000/callback".to_owned(),
            response_type: "code".to_owned(),
            scope: "openid".to_owned(),
            nonce: "nonce".to_owned(),
            state: state.to_owned(),
            code_challenge: "R".to_owned(),
            code_challenge_method: None,
            skip_approval: None,
        }
    }

    #[tokio::test]
    async fn parse_auth_request_accepts_s256_default() {
        let store = store_with_self_provider();
        let mut config = AppConfig::test_default();
        config.allow_localhost_redirect = true;
        let req = AuthRequest {
            code_challenge_method: None,
            ..auth_request("s1")
        };
        let parsed = parse_auth_request(&store, &config, &req).await.unwrap();
        assert_eq!(parsed.code_challenge_method, CODE_CHALLENGE_METHOD_S256);
    }

    #[tokio::test]
    async fn parse_auth_request_rejects_plain_pkce() {
        let store = store_with_self_provider();
        let config = AppConfig::test_default();
        let req = AuthRequest {
            code_challenge_method: Some(CODE_CHALLENGE_METHOD_PLAIN.to_owned()),
            ..auth_request("s1")
        };
        let err = parse_auth_request(&store, &config, &req)
            .await
            .expect_err("plain must be rejected");
        assert!(err.to_string().contains("PKCE plain"));
    }

    #[tokio::test]
    async fn parse_auth_request_rejects_empty_challenge() {
        // PKCE bypass guard: an empty `code_challenge` would otherwise
        // reach `token::code` and pass `calculate_code_challenge("",
        // "") == "" == auth_code.code_challenge`.
        let store = store_with_self_provider();
        let config = AppConfig::test_default();
        let req = AuthRequest {
            code_challenge: String::new(),
            ..auth_request("s1")
        };
        let err = parse_auth_request(&store, &config, &req)
            .await
            .expect_err("empty challenge must be rejected");
        assert!(err.to_string().contains("PKCE is required"));
    }

    #[tokio::test]
    async fn parse_auth_request_rejects_implicit_and_hybrid() {
        let store = store_with_self_provider();
        let config = AppConfig::test_default();
        for response_type in
            [RESPONSE_TYPE_TOKEN, RESPONSE_TYPE_IDTOKEN, "code token"]
        {
            let req = AuthRequest {
                response_type: response_type.to_owned(),
                ..auth_request("s1")
            };
            let err = parse_auth_request(&store, &config, &req)
                .await
                .expect_err("implicit/hybrid must be rejected");
            assert!(
                err.to_string().contains("implicit and hybrid flows"),
                "{response_type} rejected with: {err}"
            );
        }
    }

    #[tokio::test]
    async fn parse_auth_request_rejects_unknown_client_id() {
        let store = store_with_self_provider();
        let config = AppConfig::test_default();
        let req = AuthRequest {
            client_id: "not-cim".to_owned(),
            ..auth_request("s1")
        };
        let err = parse_auth_request(&store, &config, &req)
            .await
            .expect_err("client_id must name the self provider");
        assert!(err.to_string().contains("unknown client_id"));
    }

    #[tokio::test]
    async fn parse_auth_request_rejects_cross_origin_redirect() {
        let store = store_with_self_provider();
        let config = AppConfig::test_default(); // allow_localhost_redirect = false
        let req = AuthRequest {
            redirect_uri: "http://evil.example/callback".to_owned(),
            ..auth_request("s1")
        };
        let err = parse_auth_request(&store, &config, &req)
            .await
            .expect_err("cross-origin redirects are not registered");
        assert!(err.to_string().contains("Invalid redirect_uri"));
    }

    // Unused-import anchor: keep `AuthRequestImpl` referenced so
    // `cargo fmt` doesn't try to drop it when the test module is
    // feature-gated off in the future.
    #[allow(dead_code)]
    fn _anchors(_: AuthRequestImpl) {}

    #[test]
    fn in_process_login_redirect_points_at_login_path_with_state() {
        let mut req = auth_request("s1");
        let url = in_process_login_redirect(&mut req).unwrap();
        assert!(url.starts_with(LOGIN_PATH));
        assert_eq!(req.state, "");
        assert_eq!(url.matches("state=").count(), 1);
        assert!(url.contains("state=s1"));
    }
}
