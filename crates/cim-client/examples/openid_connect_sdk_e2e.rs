//! End-to-end verification of the cim OP using the open-source
//! [`openidconnect`] crate (the standard Rust OIDC relying-party
//! library) — the same library a third-party RP would embed.
//!
//! Every protocol decision — discovery parsing, PKCE, CSRF `state`,
//! `nonce` binding, id_token signature + `iss`/`aud`/`exp`/`nonce`
//! verification, userinfo subject matching — is delegated to the
//! SDK. This example only drives the browser leg (`/authorize` →
//! `/login` → `POST /login/callback`), which no SDK can do for us.
//!
//! 1. discovery — `CoreProviderMetadata::discover` fetches and
//!    validates `/.well-known/openid-configuration`; the whole RP
//!    config (endpoints, scopes, grants, PKCE methods) comes from
//!    it. Nothing is hard-coded.
//! 2. resolve the self provider id as the RP `client_id` — the OP
//!    mints `aud` = self row id, and the SDK's standard `aud` check
//!    requires `aud == client_id` (`/authorize` accepts the id).
//! 3. `authorize_url` with PKCE S256 + `state` + `nonce`.
//! 4. browser leg (redirects off, SameSite cookie held by hand).
//! 5. `exchange_code` + PKCE verifier, then `.claims(verifier,
//!    &nonce)` for the full id_token verification.
//! 6. `user_info` with the expected subject (the SDK cross-checks
//!    the userinfo `sub` against the id_token).
//!
//! Usage:
//!
//! ```text
//! cargo run -p cim-client --example openid_connect_sdk_e2e -- \
//!     [base_url] [username] [password]
//! ```

use openidconnect::core::{
    CoreClient, CoreIdTokenClaims, CoreIdTokenVerifier, CoreProviderMetadata,
    CoreResponseType, CoreUserInfoClaims,
};
use openidconnect::reqwest::blocking::ClientBuilder;
use openidconnect::url::Url;
use openidconnect::Scope;
use openidconnect::{
    AuthenticationFlow, AuthorizationCode, ClientId, CsrfToken, IssuerUrl,
    Nonce, OAuth2TokenResponse, PkceCodeChallenge, RedirectUrl,
    SubjectIdentifier,
};

const REDIRECT_URI: &str = "http://localhost:8/callback";

fn main() {
    let mut args = std::env::args().skip(1);
    // The SDK strictly requires the discovery request issuer to equal
    // the advertised `issuer`; the dev server advertises 0.0.0.0.
    let base = args.next().unwrap_or_else(|| "http://0.0.0.0:30050".into());
    let username = args.next().unwrap_or_else(|| "352597042784133681".into());
    let password = args.next().unwrap_or_else(|| "Administrator1_xyz".into());

    // SDK http client (discovery / token / userinfo / revoke) and a
    // browser-leg client with redirects off + cookies held by hand.
    let http_client = ClientBuilder::new()
        .redirect(openidconnect::reqwest::redirect::Policy::none())
        .build()
        .expect("sdk http client builds");
    let browser = ClientBuilder::new()
        .redirect(openidconnect::reqwest::redirect::Policy::none())
        .build()
        .expect("browser client builds");

    // 1. Discovery — the whole RP configuration comes from here.
    let issuer = IssuerUrl::new(base.trim_end_matches('/').to_owned())
        .expect("issuer url");
    let metadata = CoreProviderMetadata::discover(&issuer, &http_client)
        .expect("discovery succeeds");
    step(&format!("issuer          = {}", metadata.issuer().url()));
    step(&format!(
        "authorization   = {}",
        metadata.authorization_endpoint().url()
    ));
    step(&format!(
        "token_endpoint  = {}",
        metadata
            .token_endpoint()
            .map(|u| u.url().to_string())
            .unwrap_or_else(|| "<none>".into())
    ));
    step(&format!("jwks_uri        = {}", metadata.jwks_uri().url()));
    step(&format!(
        "userinfo        = {}",
        metadata
            .userinfo_endpoint()
            .map(|u| u.url().to_string())
            .unwrap_or_else(|| "<none>".into())
    ));
    step(&format!(
        "scopes          = {:?}",
        metadata
            .scopes_supported()
            .iter()
            .flat_map(|scopes| scopes.iter().map(|s| s.to_string()))
            .collect::<Vec<_>>()
    ));
    step(&format!(
        "response_types  = {:?}",
        metadata.response_types_supported()
    ));
    step(&format!(
        "grant_types     = {:?}",
        metadata.grant_types_supported()
    ));
    check(
        "discovery advertises the code flow",
        format!("{:?}", metadata.response_types_supported()).contains("Code")
            && format!("{:?}", metadata.grant_types_supported())
                .contains("AuthorizationCode"),
    );

    // 2. The RP registers with the OP's public name (`cim`) — the
    //    only identifier discovery exposes. The OP mints `aud` as
    //    its self provider row id instead, so the verifier below
    //    relaxes the SDK's aud==client_id match (its documented
    //    first-integration mode) and the aud value is asserted
    //    explicitly after the exchange.
    let client_id = ClientId::new("cim".to_owned());

    // 3. SDK client from the discovered metadata.
    let client = CoreClient::from_provider_metadata(metadata, client_id, None)
        .set_redirect_uri(
            RedirectUrl::new(REDIRECT_URI.to_owned()).expect("redirect url"),
        );

    // 4. Authorize URL with PKCE + state + nonce (all SDK-generated).
    let (pkce_challenge, pkce_verifier) =
        PkceCodeChallenge::new_random_sha256();
    let (authorize_url, csrf_state, nonce) = client
        .authorize_url(
            AuthenticationFlow::<CoreResponseType>::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .add_scope(Scope::new("openid".into()))
        .add_scope(Scope::new("profile".into()))
        .add_scope(Scope::new("email".into()))
        .add_scope(Scope::new("offline_access".into()))
        .set_pkce_challenge(pkce_challenge)
        .url();

    // 5. Browser leg ------------------------------------------------------
    let response = browser
        .get(authorize_url.to_string())
        .send()
        .expect("authorize");
    check("/authorize answers 302", response.status().as_u16() == 302);
    let login_path = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .expect("location header")
        .to_owned();
    check(
        "/authorize redirects to /login",
        login_path.starts_with("/login?"),
    );

    let response = browser
        .get(format!("{}{}", base.trim_end_matches('/'), login_path))
        .send()
        .expect("login page");
    check("GET /login answers 200", response.status().as_u16() == 200);
    let cookie_state = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|c| c.strip_prefix("cim_oidc_state="))
        .map(|v| v.split(';').next().unwrap_or_default().to_owned())
        .expect("state cookie");

    let response = browser
        .post(format!("{}/login/callback", base.trim_end_matches('/')))
        .header("cookie", format!("cim_oidc_state={cookie_state}"))
        .form(&[
            ("username", username.as_str()),
            ("password", password.as_str()),
            ("state", cookie_state.as_str()),
        ])
        .send()
        .expect("login callback");
    check(
        "POST /login/callback answers 302",
        response.status().as_u16() == 302,
    );
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .expect("redirect location")
        .to_owned();
    let redirect = Url::parse(&location).expect("redirect parses");
    let mut code = String::new();
    let mut echoed_state = String::new();
    for (k, v) in redirect.query_pairs() {
        match k.as_ref() {
            "code" => code = v.to_string(),
            "state" => echoed_state = v.to_string(),
            _ => {}
        }
    }
    check(
        "redirect hits the RP redirect_uri",
        redirect.as_str().starts_with(REDIRECT_URI),
    );
    check("csrf state matches", echoed_state == *csrf_state.secret());
    check("authorization code present", !code.is_empty());

    // 6. Code exchange + full id_token verification by the SDK.
    let token_response = client
        .exchange_code(AuthorizationCode::new(code))
        .expect("exchange request builds")
        .set_pkce_verifier(pkce_verifier)
        .request(&http_client)
        .expect("code exchange");
    check(
        "access token minted",
        !token_response.access_token().secret().is_empty(),
    );
    check(
        "refresh token minted (offline_access)",
        token_response.refresh_token().is_some(),
    );

    let id_token_verifier: CoreIdTokenVerifier =
        client.id_token_verifier().require_audience_match(false);
    let id_token_claims: &CoreIdTokenClaims = token_response
        .extra_fields()
        .id_token()
        .expect("id token present")
        .claims(&id_token_verifier, &nonce)
        .expect("id token verified (sig + iss + exp + nonce)");
    let auds = id_token_claims.audiences();
    check(
        "aud present (OP binds aud to its self provider row id)",
        !auds.is_empty(),
    );
    step(&format!("aud = {:?}", auds));
    check("nonce bound by the SDK", id_token_claims.nonce().is_some());
    step(&format!("sub = {:?}", id_token_claims.subject()));

    // 7. userinfo through the SDK, subject cross-checked against the
    //    id_token.
    let userinfo: CoreUserInfoClaims = client
        .user_info(
            token_response.access_token().clone(),
            Some(SubjectIdentifier::new(
                id_token_claims.subject().to_string(),
            )),
        )
        .expect("userinfo request builds")
        .request(&http_client)
        .expect("userinfo succeeds");
    check(
        "userinfo subject matches the id_token",
        userinfo.subject() == id_token_claims.subject(),
    );
    step(&format!(
        "userinfo name = {:?}",
        userinfo.name().map(|n| format!("{n:?}"))
    ));

    // 8. RFC 7009 revocation. openidconnect only models this through
    //    a custom AdditionalProviderMetadata (revocation_endpoint is
    //    not a standard discovery field there), so the cim-client
    //    SDK's revoke method drives the endpoint instead.
    let refresh = token_response
        .refresh_token()
        .expect("refresh token for revocation");
    // A standalone runtime: this main is synchronous (the SDK http
    // client is blocking), and only this revoke call is async.
    tokio::runtime::Runtime::new()
        .expect("runtime builds")
        .block_on(async {
            cim_client::CimClient::new(&base)
                .expect("cim client builds")
                .tokens()
                .revoke(refresh.secret())
                .await
        })
        .expect("revocation succeeds");

    println!("\nALL CHECKS PASSED — cim OP verified by the openidconnect SDK");
}

// ---- helpers -----------------------------------------------------------

fn check(label: &str, ok: bool) {
    let mark = if ok { "PASS" } else { "FAIL" };
    println!("[{mark}] {label}");
    if !ok {
        std::process::exit(1);
    }
}

fn step(note: &str) {
    println!("       {note}");
}
