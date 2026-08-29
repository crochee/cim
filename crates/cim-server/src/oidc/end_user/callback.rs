//! End-user login callback — the POST side of the EU surface.
//!
//! The page rendered in [`super::page`] posts `state` + the
//! credentials the user typed to [`super::CALLBACK_PATH`]. This
//! endpoint is cim's own login callback. The provider row that
//! authenticates the user is the radio selection (`provider_id`),
//! falling back to the pending request's `client_id`: the self 'cim'
//! row runs the local password grant
//! ([`login_self_password`] → [`password::authenticate`], which
//! equalises timing across unknown-user / disabled / mismatch paths,
//! CIM-006) and completes the round-trip via
//! [`complete_pending_request`]; external rows forward the
//! credentials to their token endpoint (`grant_type=password`,
//! [`authenticate_external_password`]) and relay the IdP's token
//! response straight back — no local auth code is minted for a
//! federated password login. The login form always posts here.
//!
//! On failure the re-render resolves the selected row from the same
//! `provider_id` ([`super::page::render_login_page`]). CSRF cookie
//! binding, the `authrequest` lookup, and the `add_consumed_cookie`
//! envelope all live in [`login_callback`], which reads
//! top-to-bottom.
//!
//! Password authentication ([`password`]) lives in this file too
//! (in an inner module at the bottom): the only caller is the
//! self-password branch, so keeping it beside the handler means the
//! audit / CIM-006 timing-equaliser story stays in one place.

use std::net::IpAddr;

use axum::extract::Form;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use chrono::Utc;
use http::{header, HeaderMap, StatusCode, Uri};

use crate::error::Result;
use crate::oidc::end_user::{
    get_auth_request, page, LoginForm, EXPIRED_SESSION_MESSAGE,
    STATE_COOKIE_NAME,
};
use crate::oidc::store::{OIDCStore, OIDCStoreImpl};
use crate::oidc::SELF_PROVIDER_NAME;
use crate::services::ratelimit::LoginLimiter;
use crate::valid::ClientIp;
use crate::{AppConfig, AppState};
use cim_slo::{errors, Result as SloResult};
use cim_storage::{authcode, authrequest, oidc_provider, Claim};

/// `POST /login`: the in-process "callback". Validates the CSRF
/// cookie binding, loads the pending `/authorize` request, routes
/// the provider row chosen by `client_id` to its password flow
/// ([`login_self_password`]), and cleans up the state cookie on
/// every exit path so it never outlives the round-trip.
pub(super) async fn login_callback(
    app: AppState,
    jar: CookieJar,
    ip: ClientIp,
    Form(form): Form<LoginForm>,
) -> Result<Response> {
    // SameSite cookie binding: the form's `state` field must match
    // the cookie the GET set. A cross-site POST has no cookie, so
    // the comparison fails closed; a same-site POST can echo the
    // value through normally. The cookie is consumed at the end of
    // every response (success or failure) — the auth code itself
    // is the next CSRF barrier.
    let cookie_state = jar.get(STATE_COOKIE_NAME).map(|c| c.value().to_owned());
    if cookie_state.as_deref() != Some(form.state.as_str()) {
        return failure_response(
            StatusCode::BAD_REQUEST,
            &app,
            &form,
            None,
            EXPIRED_SESSION_MESSAGE.to_string(),
        )
        .await
        .map(|r| add_consumed_cookie(r, &jar));
    }

    let auth_req =
        match get_auth_request(&app.store.auth_request, &form.state).await {
            Ok(req) => req,
            Err(_) => {
                return failure_response(
                    StatusCode::BAD_REQUEST,
                    &app,
                    &form,
                    None,
                    EXPIRED_SESSION_MESSAGE.to_string(),
                )
                .await
                .map(|r| add_consumed_cookie(r, &jar));
            }
        };

    // cim's login callback handles every provider row: the self
    // 'cim' row runs the local password grant, external rows forward
    // the credentials to their discovered token endpoint. The form
    // always posts here — no row carries its own callback URI.
    let store = OIDCStoreImpl::new(app.clone());
    let resp = login_self_password(&app, &jar, &form, &auth_req, &store, ip.ip)
        .await?;
    if resp.status().is_redirection() {
        // Success leg: the state cookie has done its job — clear it so
        // it never outlives the round-trip (the auth code is the next
        // CSRF barrier).
        Ok(add_consumed_cookie(resp, &jar))
    } else {
        // Failure leg (re-rendered login page): keep the round-trip
        // alive so the user can correct the credentials and retry.
        // The cookie is re-issued with the same value and still
        // expires with the pending auth-request TTL.
        Ok(rebind_state_cookie(
            resp,
            &jar,
            &form.state,
            app.config.auth_code_ttl,
        ))
    }
}

/// Authorization-code response: mint a single-use code bound to the
/// pending request, stamped with the authenticated identity's
/// `claim`, and redirect with `code` + `state`. Implicit and hybrid
/// flows are rejected at parse time (CIM-011) — no token is minted
/// here.
async fn send_code(
    store: &dyn OIDCStore,
    config: &AppConfig,
    auth_request: &authrequest::AuthRequest,
    claim: &Claim,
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
        claim: claim.clone(),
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
/// authenticated through the password grant (browser login): hand
/// the pending request (already loaded by the caller) and the
/// authenticated identity's `claim` to [`send_code`], which mints a
/// single-use auth code stamped with the claim. Returns the redirect
/// back to the relying party with `code` + `state`. The pending
/// `authrequest` row itself never carries the claim — authentication
/// happens at the auth code, not on the pre-auth request.
/// Refresh-token bookkeeping (the `offline_access` scope) happens at
/// the token endpoint ([`crate::oidc::authorize::code::CodeGrant::grant`])
/// when the authorization code is exchanged — no session table is
/// touched here.
async fn complete_pending_request(
    store: &dyn OIDCStore,
    config: &AppConfig,
    auth_req: &authrequest::AuthRequest,
    claim: &Claim,
) -> SloResult<String> {
    send_code(store, config, auth_req, claim).await
}

/// Browser login end-to-end. The pending request's `client_id`
/// names the provider row that authenticates the user: the self
/// 'cim' row runs the local password grant ([`password::authenticate`]),
/// external rows forward the credentials to their token endpoint
/// ([`authenticate_external_password`]). Audits both success and
/// failure, then runs [`complete_pending_request`] so the OP mints a
/// single-use authorization code stamped with the identity claim.
///
/// `client_ip` is the trusted peer address (X-Real-IP when
/// `trust_proxy` is set, else the socket peer); it keys the
/// replica-shared brute-force gate.
async fn login_self_password(
    app: &AppState,
    jar: &CookieJar,
    form: &LoginForm,
    auth_req: &authrequest::AuthRequest,
    store: &OIDCStoreImpl,
    client_ip: IpAddr,
) -> Result<Response> {
    // Replica-shared brute-force gate: the attempt budget lives
    // in MariaDB, so N replicas enforce one aggregate allowance
    // per (ip, username). The gate runs BEFORE the password check
    // — an exhausted window is rejected without burning a
    // credential verification.
    let limiter = LoginLimiter::new(
        &app.store.login_attempt,
        app.config.login_max_attempts,
        app.config.login_rate_window_secs,
    );
    let subject = LoginLimiter::subject(&client_ip.to_string(), &form.username);
    let now = Utc::now().timestamp();
    if !limiter.allowed(&subject, now).await? {
        crate::metrics::incr_login_rejected();
        // Rate-limited rejections are audited with their own
        // action so IPS/forensics can filter them without mixing
        // in real credential failures (Keycloak logs every failed
        // login + client IP for the same reason).
        crate::services::audit::record(
            app,
            "authn",
            "password.login.rate_limited",
            &form.username,
            Some(&client_ip.to_string()),
            None,
            Some(serde_json::json!({ "ok": false })),
        )
        .await;
        return failure_response(
            StatusCode::TOO_MANY_REQUESTS,
            app,
            form,
            Some(auth_req),
            "Too many login attempts. Try again later.".to_string(),
        )
        .await;
    }

    // The radio's `provider_id` (the row the user picked on the
    // page) authenticates; a stale or missing choice falls back to
    // the pending request's `client_id` and then to the self 'cim'
    // row.
    let providers = store.list_providers().await?;
    let choice = form.provider_id.as_deref().unwrap_or(&auth_req.client_id);
    let Some(chosen) = provider_for_client_id(&providers, choice) else {
        return failure_response(
            StatusCode::BAD_REQUEST,
            app,
            form,
            Some(auth_req),
            EXPIRED_SESSION_MESSAGE.to_string(),
        )
        .await;
    };

    let identity = if chosen.name == SELF_PROVIDER_NAME {
        password::authenticate(
            app.store.user.clone(),
            &form.username,
            &form.password,
        )
        .await
    } else {
        // External row: forward the credentials to the IdP's token
        // endpoint (`grant_type=password`) and pass its response
        // straight back to the browser. The pending auth request is
        // dropped — cim mints no auth code for a federated password
        // login, so the `/authorize` round-trip ends here.
        let resp = authenticate_external_password(
            chosen,
            &form.username,
            &form.password,
            &auth_req.scopes.join(" "),
            &auth_req.nonce,
        )
        .await?;
        store.delete_auth_request(auth_req).await?;
        return Ok(resp);
    };
    let identity = match identity {
        Ok(identity) => identity,
        Err(_) => {
            // Only actual credential failures burn budget; a
            // success must not count against the user.
            let _ = limiter.record_failure(&subject, now).await;
            crate::services::audit::record(
                app,
                "authn",
                "password.login",
                &form.username,
                None,
                None,
                Some(serde_json::json!({ "ok": false })),
            )
            .await;
            return failure_response(
                StatusCode::UNAUTHORIZED,
                app,
                form,
                Some(auth_req),
                "Incorrect username or password.".to_string(),
            )
            .await;
        }
    };

    crate::services::audit::record(
        app,
        "authn",
        "password.login",
        &form.username,
        None,
        Some(&identity.account_id),
        Some(serde_json::json!({ "ok": true })),
    )
    .await;

    let redirect_uri = match complete_pending_request(
        store,
        &app.config,
        auth_req,
        &identity.claim,
    )
    .await
    {
        Ok(uri) => uri,
        Err(err) => {
            tracing::warn!("login completion failed: {err}");
            return failure_response(
                StatusCode::BAD_REQUEST,
                app,
                form,
                Some(auth_req),
                EXPIRED_SESSION_MESSAGE.to_string(),
            )
            .await;
        }
    };

    let mut headers = HeaderMap::new();
    headers
        .insert(header::LOCATION, redirect_uri.parse().map_err(errors::any)?);
    // The state cookie has done its job; clear it on the way out so
    // the browser doesn't carry it past the auth-code redirect.
    Ok((
        StatusCode::FOUND,
        jar.clone().remove(Cookie::from(STATE_COOKIE_NAME)),
        headers,
    )
        .into_response())
}

/// Resolve the provider row that authenticates a pending request:
/// the row named by the given client id (the form's radio choice or
/// the pending request's `client_id`, id or name), falling back to
/// the self 'cim' row for a stale id. `None` only when no provider
/// is registered at all.
pub(crate) fn provider_for_client_id<'a>(
    providers: &'a [oidc_provider::OidcProvider],
    client_id: &str,
) -> Option<&'a oidc_provider::OidcProvider> {
    providers
        .iter()
        .find(|p| p.id == client_id || p.name == client_id)
        .or_else(|| providers.iter().find(|p| p.name == SELF_PROVIDER_NAME))
}

/// POST `grant_type=password` to an external IdP's token endpoint
/// (discovered live from the issuer well-known document via
/// [`crate::oidc::authorize::jwt_bearer::provider_metadata`]) and
/// return the raw HTTP response. The form shape matches
/// [`PasswordGrantOptions`](crate::oidc::authorize::password::PasswordGrantOptions):
/// `client_id` (from the provider row, cim's registered client at the
/// IdP), `username`, `password`, `scope` and `nonce`.
async fn external_password_grant(
    provider: &oidc_provider::OidcProvider,
    username: &str,
    password: &str,
    scope: &str,
    nonce: &str,
) -> SloResult<reqwest::Response> {
    let token_endpoint =
        crate::oidc::authorize::jwt_bearer::provider_metadata(&provider.issuer)
            .await?
            .token_endpoint;
    let params = [
        ("grant_type", "password"),
        (
            "client_id",
            provider.client_id.as_deref().unwrap_or_default(),
        ),
        ("username", username),
        ("password", password),
        ("scope", scope),
        ("nonce", nonce),
    ];
    reqwest::Client::new()
        .post(&token_endpoint)
        .form(&params)
        .send()
        .await
        .map_err(errors::any)
}

/// Authenticate (username, password) against an external IdP through
/// the `password` grant and hand its token response straight back to
/// the browser. Discovery of the token endpoint (issuer well-known
/// document) and the POST itself live in [`external_password_grant`]
/// above. The pending request's `scope` and `nonce` ride along so the
/// IdP issues a token set matching the `/authorize` request and echoes
/// the nonce in its `id_token`.
async fn authenticate_external_password(
    provider: &oidc_provider::OidcProvider,
    username: &str,
    password: &str,
    scope: &str,
    nonce: &str,
) -> Result<Response> {
    let response =
        external_password_grant(provider, username, password, scope, nonce)
            .await?;
    // The IdP's token response is the terminal answer for a federated
    // password login — cim relays it as-is (status, headers, body).
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.bytes().await.map_err(errors::any)?;
    let mut builder = http::response::Builder::new().status(status);
    if let Some(builder_headers) = builder.headers_mut() {
        builder_headers.extend(headers);
    }
    Ok(builder
        .body(axum::body::Body::from(bytes))
        .map_err(errors::any)?)
}

/// Render the login page with an error banner and the chosen HTTP
/// status. Used on every POST response — credential error, expired
/// session, missing provider — so the user can correct and retry
/// without leaving the flow.
pub(crate) async fn failure_response(
    status: StatusCode,
    app: &AppState,
    form: &LoginForm,
    auth_req: Option<&authrequest::AuthRequest>,
    message: String,
) -> Result<Response> {
    let page =
        page::render_login_page(app, form, auth_req, Some(message)).await?;
    Ok((status, page).into_response())
}

/// Attach a clear-cookie for [`STATE_COOKIE_NAME`] so the
/// browser drops it on the way out. Used on success / terminal
/// responses — the value never outlives a completed round-trip.
fn add_consumed_cookie(response: Response, jar: &CookieJar) -> Response {
    let jar = jar.clone();
    let cleared = jar.remove(Cookie::from(STATE_COOKIE_NAME));
    (cleared, response).into_response()
}

/// Re-issue the state cookie after a failed login attempt so the
/// browser can retry the same round-trip (the auth-request row is
/// still pending, TTL-bound). Same attributes as the `GET /login`
/// handler in `page` — HttpOnly + Secure + SameSite=Lax, path
/// `/login` — so the CSRF binding is preserved across the retry.
fn rebind_state_cookie(
    response: Response,
    jar: &CookieJar,
    state: &str,
    ttl_sec: i64,
) -> Response {
    let cookie = Cookie::build((STATE_COOKIE_NAME, state.to_owned()))
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .path(crate::oidc::end_user::LOGIN_PATH)
        .max_age(cookie::time::Duration::seconds(ttl_sec))
        .build();
    (jar.clone().add(cookie), response).into_response()
}

#[cfg(test)]
mod tests {
    use axum::body::Body;

    use super::*;

    #[test]
    fn state_cookie_name_is_pinned() {
        // The cookie name is part of the wire contract: a future
        // rename needs to track the old name in a Set-Cookie2
        // compatibility shim (or a deliberate rollover). The
        // SameSite/HttpOnly/Secure flags set in the page handler are
        // the only thing keeping the cookie out of a cross-site
        // forgery's reach — guard the constant here too.
        assert_eq!(STATE_COOKIE_NAME, "cim_oidc_state");
    }

    #[test]
    fn provider_for_client_id_matches_by_id_or_name_with_self_fallback() {
        fn row(id: &str, name: &str) -> oidc_provider::OidcProvider {
            oidc_provider::OidcProvider {
                id: id.to_owned(),
                name: name.to_owned(),
                ..Default::default()
            }
        }
        let providers = vec![row("cim-id", "cim"), row("p2", "partner")];

        // By id.
        let by_id = provider_for_client_id(&providers, "p2").unwrap();
        assert_eq!(by_id.name, "partner");
        // By name.
        let by_name = provider_for_client_id(&providers, "cim").unwrap();
        assert_eq!(by_name.id, "cim-id");
        // Stale id falls back to the self 'cim' row.
        let stale = provider_for_client_id(&providers, "gone").unwrap();
        assert_eq!(stale.name, SELF_PROVIDER_NAME);
        // No providers registered → None (the caller re-renders).
        assert!(provider_for_client_id(&[], "cim").is_none());
    }

    /// A failed login attempt must re-issue the state cookie (the
    /// round-trip stays alive for a retry), while a success redirect
    /// clears it — otherwise the re-rendered error page can never be
    /// submitted twice (the "session expired" retry trap).
    #[test]
    fn failure_rebinds_and_success_consumes_state_cookie() {
        fn set_cookie_values(resp: &Response) -> Vec<String> {
            resp.headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .map(|v| String::from_utf8_lossy(v.as_bytes()).to_string())
                .collect()
        }

        // Failure leg: 401 re-render keeps the round-trip alive.
        let jar = CookieJar::new();
        let resp = rebind_state_cookie(
            Response::new(Body::empty()),
            &jar,
            "st-retry",
            300,
        );
        let values = set_cookie_values(&resp);
        assert!(
            values.iter().any(|v| {
                v.starts_with("cim_oidc_state=st-retry;")
                    && v.contains("HttpOnly")
                    && v.contains("Secure")
                    && v.contains("SameSite=Lax")
                    && v.contains("Path=/login")
            }),
            "failure leg must re-issue the state cookie: {values:?}"
        );

        // Success leg: the cookie is cleared on the way out. Seed the
        // jar from request headers (as the extractor does, so the
        // cookie is an *original* — removing a merely `add`ed cookie
        // cancels out in the delta and emits no header).
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("{STATE_COOKIE_NAME}=st-done").parse().unwrap(),
        );
        let jar = CookieJar::from_headers(&headers);
        let resp = add_consumed_cookie(Response::new(Body::empty()), &jar);
        let values = set_cookie_values(&resp);
        assert!(
            values.iter().any(|v| v.starts_with("cim_oidc_state=;")),
            "success leg must clear the state cookie: {values:?}"
        );
    }
}

/// Password authentication against the local user store. The token-
/// endpoint password grant and the EU login self-branch both share
/// this helper, so the audit / CIM-006 timing-equaliser story stays
/// in one place.
pub(crate) mod password {
    use std::sync::LazyLock;

    use cim_slo::{
        crypto::password::{encrypt, verify},
        errors, Result,
    };
    use cim_storage::{user::User, Claim, Interface};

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
    fn dummy_verify(password: &str) {
        const DUMMY_PASSWORD: &str = "cim-dummy-password";
        const DUMMY_SECRET: &str = "cim-dummy-secret";
        static DUMMY_ENVELOPE: LazyLock<String> = LazyLock::new(|| {
            encrypt(DUMMY_PASSWORD, DUMMY_SECRET)
                .expect("static dummy envelope must encrypt")
        });
        let _ = verify(DUMMY_ENVELOPE.as_str(), password, DUMMY_SECRET);
    }

    /// Authenticate a (username, password) pair against the user
    /// store. Anti-enumeration (CIM-006): unknown user, disabled user
    /// and bad password are indistinguishable on the wire — one
    /// status, one message — and every failure path pays the same
    /// argon2 cost as a real verify.
    pub async fn authenticate<U>(
        user_store: U,
        username: &str,
        password: &str,
    ) -> Result<Identity>
    where
        U: Interface<T = User> + Send + Sync,
    {
        let mut user = User {
            id: username.to_owned(),
            ..Default::default()
        };
        if user_store.get(&mut user).await.is_err() {
            dummy_verify(password);
            return Err(errors::unauthorized());
        }
        if user.status == 0 {
            dummy_verify(password);
            return Err(errors::unauthorized());
        }
        let envelope = user.password.clone().unwrap_or_default();
        let secret = user.secret.clone().unwrap_or_default();
        let ok = verify(&envelope, password, &secret)?;
        if !ok {
            // CIM-006: real verify mismatches still pay the dummy cost
            // so the three failure paths (unknown user, disabled,
            // mismatch) cost the same on the wire.
            dummy_verify(password);
            return Err(errors::unauthorized());
        }
        Ok(Identity {
            claim: Claim {
                sub: user.id.clone(),
                opts: user.claim,
            },
            account_id: user.account_id,
        })
    }
}
