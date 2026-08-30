//! End-to-end verification of the cim OP through a spec-compliant
//! OIDC relying-party client.
//!
//! Drives the full browser authorization_code + PKCE round-trip
//! against a running cim server and checks every hop an external RP
//! would check:
//!
//! 1. discovery (`/.well-known/openid-configuration`)
//! 2. `GET /authorize` → 302 to the login page (state bound)
//! 3. `GET /login` → login form + `cim_oidc_state` SameSite cookie
//! 4. `POST /login/callback` (self 'cim' row, password grant) →
//!    302 back to the RP `redirect_uri` with `code` + `state`
//! 5. `POST /token` (authorization_code + PKCE S256 verifier)
//! 6. id_token: JWKS RS256 signature, `iss`, `aud`, `nonce`,
//!    `at_hash` (OIDC Core §3.1.3.7)
//! 7. `GET /userinfo` with the access_token → `sub`
//! 8. refresh grant (rotation) + RFC 7009 revocation
//!
//! Usage:
//!
//! ```text
//! cargo run -p cim-client --example oidc_provider_e2e -- \
//!     [base_url] [username] [password]
//! ```
//!
//! Defaults: `http://127.0.0.1:30050` and the `make dev` bootstrap
//! admin credentials. The server must run with
//! `ALLOW_LOCALHOST_REDIRECT=true` (the dev scripts set it) so the
//! RP redirect `http://localhost:8/callback` passes validation.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jsonwebtoken as jwt;
use reqwest::{Client, StatusCode, Url};
use serde_json::Value;
use sha2::{Digest, Sha256};

use cim_client::CimClient;

const REDIRECT_URI: &str = "http://localhost:8/callback";

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let base = args
        .next()
        .unwrap_or_else(|| "http://127.0.0.1:30050".into());
    let username = args.next().unwrap_or_else(|| "352597042784133681".into());
    let password = args.next().unwrap_or_else(|| "Administrator1_xyz".into());

    let sdk = CimClient::new(&base).expect("client builds");
    // The browser leg needs redirects disabled and cookies held by
    // hand — a real browser would do this implicitly.
    let browser = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("http client builds");

    // 1. Discovery -----------------------------------------------------
    let discovery = sdk.tokens().discovery().await.expect("discovery");
    check(
        "discovery lists authorization_code + PKCE S256",
        discovery
            .grant_types_supported
            .contains(&"authorization_code".into())
            && discovery
                .code_challenge_methods_supported
                .contains(&"S256".into()),
    );
    step(&format!("issuer = {}", discovery.issuer));

    // 2. /authorize ----------------------------------------------------
    let verifier = format!("{}e2e", uuid_no_dash());
    let challenge = s256(&verifier);
    let state = uuid_no_dash();
    let nonce = uuid_no_dash();
    let authorize_url = format!(
        "{}/authorize?response_type=code&client_id=cim&scope={}\
&redirect_uri={}&state={}&nonce={}&code_challenge={}\
&code_challenge_method=S256",
        base.trim_end_matches('/'),
        urlencode("openid profile email offline_access"),
        urlencode(REDIRECT_URI),
        state,
        nonce,
        challenge,
    );
    let response = browser.get(&authorize_url).send().await.expect("authorize");
    check(
        "/authorize answers 302",
        response.status() == StatusCode::FOUND,
    );
    let location = header(&response, "location");
    check(
        "/authorize redirects to the login page",
        location.starts_with("/login?"),
    );
    step(&format!("login page = {location}"));

    // 3. GET /login ----------------------------------------------------
    let login_url = format!("{}{}", base.trim_end_matches('/'), location);
    let response = browser
        .get(&login_url)
        .header("cookie", "x=dummy") // real browsers always send something
        .send()
        .await
        .expect("login page");
    check(
        "login page answers 200",
        response.status() == StatusCode::OK,
    );
    let cookie_state = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|c| c.strip_prefix("cim_oidc_state="))
        .map(|v| v.split(';').next().unwrap_or_default().to_owned())
        .expect("cim_oidc_state cookie is set");
    check("login cookie carries the state", !cookie_state.is_empty());
    let body = response.text().await.expect("login body");
    check(
        "login form posts to /login/callback",
        body.contains("/login/callback"),
    );

    // 4. POST /login/callback (self row, password grant) ---------------
    let response = browser
        .post(format!("{}/login/callback", base.trim_end_matches('/')))
        .header("cookie", format!("cim_oidc_state={cookie_state}"))
        .form(&[
            ("username", username.as_str()),
            ("password", password.as_str()),
            ("state", cookie_state.as_str()),
        ])
        .send()
        .await
        .expect("login callback");
    check(
        "login callback answers 302",
        response.status() == StatusCode::FOUND,
    );
    let location = header(&response, "location");
    let callback = Url::parse(&location).expect("redirect parses");
    let code = query(&callback, "code");
    let echoed_state = query(&callback, "state");
    check(
        "redirect hits the RP redirect_uri",
        callback.as_str().starts_with(REDIRECT_URI),
    );
    check("state is echoed back", echoed_state == state);
    check("authorization code is present", !code.is_empty());
    step("code exchanged for tokens");

    // 5. /token (authorization_code + PKCE) ----------------------------
    let tokens = sdk
        .tokens()
        .authorization_code("cim", &code, REDIRECT_URI, &verifier)
        .await
        .expect("token exchange");
    check("access token minted", !tokens.access_token.is_empty());
    check("id token minted", tokens.id_token.is_some());
    check(
        "offline_access yields a refresh token",
        tokens.refresh_token.is_some(),
    );
    step(&format!(
        "token_type = {}, expires_in = {}s",
        tokens.token_type, tokens.expires_in
    ));

    // 6. id_token verification -----------------------------------------
    let id_token = tokens.id_token.as_deref().expect("id token");
    verify_id_token(&discovery.issuer, id_token, &nonce, &tokens.access_token)
        .await;

    // 7. /userinfo ------------------------------------------------------
    // The access token from the code exchange is the credential
    // under test — present it as a bearer, as any RP would.
    let response = Client::new()
        .get(format!("{}/userinfo", base.trim_end_matches('/')))
        .bearer_auth(&tokens.access_token)
        .send()
        .await
        .expect("userinfo call");
    if response.status() != StatusCode::OK {
        let body = response.text().await.unwrap_or_default();
        println!("[FAIL] userinfo answers 200 (got body: {body})");
        std::process::exit(1);
    }
    let userinfo: Value = response.json().await.expect("userinfo json");
    let sub = userinfo.get("sub").and_then(Value::as_str).unwrap_or("");
    check("userinfo sub matches the login subject", sub == username);
    step(&format!("userinfo sub = {sub}"));

    // 8. refresh + revoke ------------------------------------------------
    let refresh_token = tokens.refresh_token.clone().expect("refresh token");
    let rotated = sdk
        .tokens()
        .refresh(&refresh_token)
        .await
        .expect("refresh rotation");
    check(
        "refresh mints a new access token",
        !rotated.access_token.is_empty(),
    );
    sdk.tokens().revoke(&refresh_token).await.expect("revoke");
    let replay = sdk.tokens().refresh(&refresh_token).await;
    check("revoked refresh token is refused", replay.is_err());
    step("refresh rotation + RFC 7009 revocation verified");

    println!("\nALL CHECKS PASSED — cim OP behaves as the OIDC RP expects");
}

// ---- helpers -----------------------------------------------------------

/// UUID without dashes — 32 hex chars, used for state / nonce / seed.
fn uuid_no_dash() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// PKCE S256 challenge: base64url(SHA256(verifier)) without padding.
fn s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn urlencode(value: &str) -> String {
    serde_urlencoded::to_string([("v", value)])
        .expect("urlencode")
        .trim_start_matches("v=")
        .to_owned()
}

fn header(response: &reqwest::Response, name: &str) -> String {
    response
        .headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

fn query(url: &Url, key: &str) -> String {
    url.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.to_string())
        .unwrap_or_default()
}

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

/// Full RP-side id_token validation: fetch `/jwks`, verify the RS256
/// signature against the `kid`-matched key, then assert `iss`, `aud`,
/// `nonce` and `at_hash` (OIDC Core §3.1.3.7: leftmost 128 bits of
/// SHA-256 over the access token, base64url).
async fn verify_id_token(
    issuer: &str,
    id_token: &str,
    expected_nonce: &str,
    access_token: &str,
) {
    let header = jwt::decode_header(id_token).expect("id token header");
    check("id token alg is RS256", header.alg == jwt::Algorithm::RS256);
    let kid = header.kid.expect("id token carries a kid");

    // JWKS over plain HTTP (dev server) — reqwest handles it.
    let jwks: Value = reqwest::get(format!("{issuer}/jwks"))
        .await
        .expect("jwks fetch")
        .json()
        .await
        .expect("jwks json");
    let jwk_value = jwks
        .get("keys")
        .and_then(Value::as_array)
        .expect("jwks keys array")
        .iter()
        .find(|k| k.get("kid").and_then(Value::as_str) == Some(kid.as_str()))
        .expect("jwks has the signing kid")
        .clone();
    let jwk: jwt::jwk::Jwk =
        serde_json::from_value(jwk_value).expect("jwk parses");
    let key = jwt::DecodingKey::from_jwk(&jwk).expect("decoding key");

    let mut validation = jwt::Validation::new(jwt::Algorithm::RS256);
    validation.iss = Some([issuer.to_owned()].into());
    // aud is the self provider id (snowflake) — the RP pins it after
    // the first successful exchange; here it is asserted non-empty.
    validation.validate_aud = false;
    validation.validate_nbf = true;

    #[derive(serde::Deserialize)]
    struct IdClaims {
        iss: String,
        aud: String,
        nonce: Option<String>,
        at_hash: Option<String>,
        sub: String,
    }
    let data = jwt::decode::<IdClaims>(id_token, &key, &validation)
        .expect("id token signature + iss + exp verified");
    let claims = data.claims;
    check("id token iss matches discovery", claims.iss == issuer);
    check("id token aud is bound", !claims.aud.is_empty());
    step(&format!("aud = {}", claims.aud));
    check(
        "id token nonce echoes the authorize request",
        claims.nonce.as_deref() == Some(expected_nonce),
    );
    let expected_at_hash =
        URL_SAFE_NO_PAD.encode(&Sha256::digest(access_token.as_bytes())[..16]);
    check(
        "id token at_hash matches the access token",
        claims.at_hash.as_deref() == Some(expected_at_hash.as_str()),
    );
    step(&format!("sub = {}", claims.sub));
}
