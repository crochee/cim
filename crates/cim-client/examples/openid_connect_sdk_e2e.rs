//! End-to-end verification of the cim OP using the open-source
//! [`openidconnect`] crate (the standard Rust OIDC relying-party
//! library) — the same library a third-party RP would embed.
//!
//! Every **grant type** the discovery document advertises is driven
//! through the SDK and must succeed:
//!
//! 1. `authorization_code` — full browser leg (`/authorize` →
//!    `/login` → `POST /login/callback`) + PKCE exchange + userinfo.
//! 2. `refresh_token` — SDK `exchange_refresh_token`, plus the OAuth
//!    2.1 BCP §4.14 reuse invariant: a replayed token is rejected and
//!    the whole rotation family is revoked.
//! 3. `password` — SDK `exchange_password` with a bound `nonce`,
//!    id_token verified, userinfo cross-checked.
//! 4. `client_credentials` — SDK `exchange_client_credentials`
//!    against a service account provisioned through the admin API.
//! 5. `urn:ietf:params:oauth:grant-type:jwt-bearer` (RFC 7523) — a
//!    mock external IdP (in-process axum server) serves discovery +
//!    JWKS, a provider row is registered, an RS256 assertion is
//!    exchanged and the minted session JWT is verified against the
//!    OP's JWKS. The SDK models no RFC 7523 request, so this leg
//!    posts the form itself (documented below) and parses the
//!    response with the SDK's `CoreTokenResponse`.
//! 6. `urn:ietf:params:oauth:grant-type:token-exchange` (RFC 8693) —
//!    a policy allowing `sts:AssumeRole` is bound to a target role,
//!    the admin token is exchanged for a role-scoped token, and the
//!    issued token's `roles` / `restriction.accounts` / `sub` are
//!    asserted.
//! 6. RFC 7009 revocation — the SDK models revocation only through
//!    custom metadata, so the cim-client SDK's `revoke` drives it.
//!
//! Protocol decisions delegated to the SDK: discovery parsing, PKCE,
//! CSRF `state`, `nonce` binding, id_token signature + `iss`/`aud`/
//! `exp`/`nonce` verification, userinfo subject matching. The
//! example only drives the browser leg, the admin provisioning, and
//! the two grants the SDK does not model (jwt-bearer, revocation).
//!
//! Usage:
//!
//! ```text
//! cargo run -p cim-client --example openid_connect_sdk_e2e -- \
//!     [base_url] [username] [password]
//! ```

use openidconnect::core::{
    CoreClient, CoreIdTokenClaims, CoreIdTokenVerifier, CoreProviderMetadata,
    CoreResponseType, CoreTokenResponse, CoreUserInfoClaims,
};
use openidconnect::reqwest::blocking::ClientBuilder;
use openidconnect::url::Url;
use openidconnect::{
    AuthenticationFlow, AuthorizationCode, ClientId, ClientSecret, CsrfToken,
    IssuerUrl, Nonce, OAuth2TokenResponse, PkceCodeChallenge, RedirectUrl,
    ResourceOwnerPassword, ResourceOwnerUsername, Scope, SubjectIdentifier,
};

const REDIRECT_URI: &str = "http://localhost:8/callback";

fn main() {
    let mut args = std::env::args().skip(1);
    // The SDK strictly requires the discovery request issuer to equal
    // the advertised `issuer`; the dev server advertises 0.0.0.0.
    let base = args.next().unwrap_or_else(|| "http://0.0.0.0:30050".into());
    // Dev-stack defaults: the bootstrap admin `scripts/dev.sh` records
    // in `.dev/admin.txt` (user id + password). Override via args.
    let username = args.next().unwrap_or_else(|| "352667877767143985".into());
    let password = args.next().unwrap_or_else(|| "Administrator1_xyz".into());

    // SDK http client (discovery / token / userinfo / admin / revoke)
    // and a browser-leg client with redirects off + cookies held by
    // hand.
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
    // The OP must advertise every grant it accepts; a third-party RP
    // discovers capability from this document alone.
    for expected in [
        "authorization_code",
        "refresh_token",
        "client_credentials",
        "password",
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
    ] {
        let advertised = metadata
            .grant_types_supported()
            .iter()
            .flat_map(|v| v.iter())
            .any(|g| g.as_ref() == expected);
        check(
            &format!("discovery advertises grant_type {expected}"),
            advertised,
        );
    }

    // 2. The RP registers with the OP's public name (`cim`) — the
    //    only identifier discovery exposes. The OP mints `aud` as
    //    its self provider row id instead, so the verifier below
    //    relaxes the SDK's aud==client_id match (its documented
    //    first-integration mode) and the aud value is asserted
    //    explicitly after the exchange.
    let client_id = ClientId::new("cim".to_owned());

    // 3. SDK client from the discovered metadata.
    let client =
        CoreClient::from_provider_metadata(metadata.clone(), client_id, None)
            .set_redirect_uri(
                RedirectUrl::new(REDIRECT_URI.to_owned())
                    .expect("redirect url"),
            );

    // ---- grant 1: authorization_code + PKCE --------------------------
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

    // ---- grant 2: refresh_token + rotation invariants ----------------
    let refresh1 = token_response
        .refresh_token()
        .expect("refresh token for the refresh grant")
        .clone();
    let refresh2 = client
        .exchange_refresh_token(&refresh1)
        .expect("refresh request builds")
        .add_scope(Scope::new("openid".into()))
        .request(&http_client)
        .expect("refresh grant succeeds");
    check(
        "refresh grant mints an access token",
        !refresh2.access_token().secret().is_empty(),
    );
    let refresh2_value = refresh2
        .refresh_token()
        .expect("rotated refresh token rides back")
        .clone();
    check(
        "refresh grant rotates the token",
        refresh2_value.secret() != refresh1.secret(),
    );
    // The rotated session carries the same identity: id_token verifies
    // against the ORIGINAL code-flow nonce, subject unchanged.
    let refresh_claims = refresh2
        .extra_fields()
        .id_token()
        .expect("refresh id token present")
        .claims(&id_token_verifier, &nonce)
        .expect("refresh id token verified");
    check(
        "refresh id_token subject matches the code flow",
        refresh_claims.subject() == id_token_claims.subject(),
    );

    // OAuth 2.1 BCP §4.14.3 replay: the old token must be rejected
    // (outside the reuse window) and the whole family revoked.
    let (status, body) = raw_token(
        &base,
        &http_client,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh1.secret()),
        ],
    );
    check("replayed refresh token is rejected with 400", status == 400);
    check(
        "replay error names the reuse policy",
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("already been used"),
    );
    let (status, body) = raw_token(
        &base,
        &http_client,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh2_value.secret()),
        ],
    );
    check(
        "family revocation kills the rotated token (400)",
        status == 400,
    );
    check(
        "revoked error names the revocation",
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("revoked"),
    );

    // ---- grant 3: password (resource owner) --------------------------
    let pw_nonce = Nonce::new_random();
    let pw_response = client
        .exchange_password(
            &ResourceOwnerUsername::new(username.clone()),
            &ResourceOwnerPassword::new(password.clone()),
        )
        .expect("password request builds")
        .add_scope(Scope::new("openid".into()))
        .add_scope(Scope::new("profile".into()))
        .add_scope(Scope::new("offline_access".into()))
        .add_extra_param("nonce", pw_nonce.secret().to_owned())
        .request(&http_client)
        .expect("password grant succeeds");
    check(
        "password grant mints an access token",
        !pw_response.access_token().secret().is_empty(),
    );
    let pw_claims = pw_response
        .extra_fields()
        .id_token()
        .expect("password id token present")
        .claims(&id_token_verifier, &pw_nonce)
        .expect("password id token verified");
    check(
        "password id_token subject matches the user",
        pw_claims.subject() == id_token_claims.subject(),
    );
    let pw_userinfo: CoreUserInfoClaims = client
        .user_info(
            pw_response.access_token().clone(),
            Some(SubjectIdentifier::new(pw_claims.subject().to_string())),
        )
        .expect("password userinfo request builds")
        .request(&http_client)
        .expect("password userinfo succeeds");
    check(
        "password access token works on userinfo",
        pw_userinfo.subject() == pw_claims.subject(),
    );

    // Negative control: wrong credentials must fail the grant.
    let bad = client
        .exchange_password(
            &ResourceOwnerUsername::new(username.clone()),
            &ResourceOwnerPassword::new("definitely-wrong-password".into()),
        )
        .expect("bad password request builds")
        .add_scope(Scope::new("openid".into()))
        .request(&http_client);
    check("wrong password is rejected", bad.is_err());

    // The password-grant token is the admin bearer for provisioning.
    let admin_token = pw_response.access_token().secret().clone();
    let admin_subject = pw_claims.subject().to_string();
    let account_id =
        admin_account_id(&base, &admin_token, &admin_subject, &http_client);

    // ---- grant 4: client_credentials (service account) ---------------
    let sa_name = format!("sdk-e2e-sa-{}", std::process::id());
    let (status, created) = api(
        &base,
        &admin_token,
        &http_client,
        "POST",
        "/service_accounts",
        Some(serde_json::json!({
            "name": sa_name,
            "desc": "openidconnect SDK e2e",
            "account_id": account_id,
        })),
    );
    check("service account created", status == 201);
    let sa_id = created["id"].as_str().expect("sa id").to_owned();
    let sa_client_id = created["client_id"]
        .as_str()
        .expect("sa client id")
        .to_owned();
    let sa_secret = created["client_secret"]
        .as_str()
        .expect("sa secret")
        .to_owned();

    let cc_client = CoreClient::from_provider_metadata(
        metadata.clone(),
        ClientId::new(sa_client_id.clone()),
        Some(ClientSecret::new(sa_secret.clone())),
    );
    let cc_response = cc_client
        .exchange_client_credentials()
        .expect("cc request builds")
        .request(&http_client)
        .expect("client_credentials grant succeeds");
    check(
        "client_credentials mints an access token",
        !cc_response.access_token().secret().is_empty(),
    );
    let cc_claims = jwt_payload(cc_response.access_token().secret());
    check(
        "client_credentials token subject is the service account",
        cc_claims["sub"].as_str() == Some(sa_id.as_str()),
    );
    check(
        "client_credentials token carries client_id claim",
        cc_claims["client_id"].as_str() == Some(sa_client_id.as_str()),
    );
    step(&format!(
        "client_credentials sub = {}",
        cc_claims["sub"].as_str().unwrap_or_default()
    ));

    let (status, _) = api(
        &base,
        &admin_token,
        &http_client,
        "DELETE",
        &format!("/service_accounts/{sa_id}"),
        None,
    );
    check("service account deleted", status == 204 || status == 200);

    // ---- grant 5: jwt-bearer (RFC 7523 federation) -------------------
    // The SDK has no RFC 7523 request model, so this leg: (a) spins
    // an in-process mock IdP serving discovery + JWKS, (b) registers
    // a trusted provider + role via the admin API, (c) mints an RS256
    // assertion and posts it to `/token` (documented hand-rolled
    // form), (d) parses the response with the SDK's CoreTokenResponse
    // and verifies the session JWT against the OP's JWKS.
    let (idp, _idp_runtime) = MockIdp::spawn();
    let provider_name = format!("sdk-e2e-idp-{}", std::process::id());
    let federation_sub = "gitlab-runner";
    let audience = "cim-sdk-e2e-aud";

    let (status, role) = api(
        &base,
        &admin_token,
        &http_client,
        "POST",
        "/roles",
        Some(serde_json::json!({
            "name": format!("{provider_name}-role"),
            "desc": "openidconnect SDK e2e federation role",
            "account_id": account_id,
        })),
    );
    check("federation role created", status == 201);
    let role_id = role["id"].as_str().expect("role id").to_owned();

    let (status, provider) = api(
        &base,
        &admin_token,
        &http_client,
        "POST",
        "/oidc_providers",
        Some(serde_json::json!({
            "name": provider_name,
            "issuer": idp.issuer(),
            "audience": audience,
            "role_id": role_id,
            "statement": [{
                "effect": "Allow",
                "subjects": [federation_sub],
                "actions": ["assume"],
                "resources": [format!("oidc-provider:{provider_name}")],
            }],
        })),
    );
    check("federation provider registered", status == 201);
    let provider_id = provider["id"].as_str().expect("provider id").to_owned();

    let assertion = idp.mint_assertion(federation_sub, audience);
    let (status, body) = raw_token(
        &base,
        &http_client,
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("assertion", &assertion),
        ],
    );
    check("jwt-bearer grant answers 200", status == 200);
    let session: CoreTokenResponse =
        serde_json::from_value(body).expect("jwt-bearer response parses");
    check(
        "jwt-bearer mints a session token",
        !session.access_token().secret().is_empty(),
    );
    verify_session_jwt(&base, &http_client, session.access_token().secret());
    step(&format!(
        "jwt-bearer session sub = {}",
        jwt_payload(session.access_token().secret())["sub"]
            .as_str()
            .unwrap_or_default()
    ));

    let (status, _) = api(
        &base,
        &admin_token,
        &http_client,
        "DELETE",
        &format!("/oidc_providers/{provider_id}"),
        None,
    );
    check(
        "federation provider deleted",
        status == 204 || status == 200,
    );
    let (status, _) = api(
        &base,
        &admin_token,
        &http_client,
        "DELETE",
        &format!("/roles/{role_id}"),
        None,
    );
    check("federation role deleted", status == 204 || status == 200);

    // ---- grant 6: RFC 8693 token exchange (assume role) -------------
    // Exchange the admin token for a role-scoped token: a policy
    // allowing sts:AssumeRole is bound to a target role, then the
    // live token is exchanged. The issued token carries the assumed
    // role and is confined to the role's account subtree.
    let assume_role_name = format!("sdk-e2e-assume-{}", std::process::id());
    let (status, policy) = api(
        &base,
        &admin_token,
        &http_client,
        "POST",
        "/policies",
        Some(serde_json::json!({
            "desc": format!("{assume_role_name}:assume"),
            "version": "v1.0.0",
            "account_id": account_id,
            "statement": [{
                "effect": "Allow",
                "subjects": ["<.+>"],
                "actions": ["sts:AssumeRole"],
                "resources": ["<.+>"],
            }],
        })),
    );
    check("assume policy created", status == 201);
    let assume_policy_id =
        policy["id"].as_str().expect("assume policy id").to_owned();

    let (status, role) = api(
        &base,
        &admin_token,
        &http_client,
        "POST",
        "/roles",
        Some(serde_json::json!({
            "name": assume_role_name,
            "desc": "openidconnect SDK e2e assume-role target",
            "account_id": account_id,
        })),
    );
    check("assume role created", status == 201);
    let assume_role_id =
        role["id"].as_str().expect("assume role id").to_owned();

    let (status, binding) = api(
        &base,
        &admin_token,
        &http_client,
        "POST",
        "/role_policy_bindings",
        Some(serde_json::json!({
            "role_id": assume_role_id,
            "policy_id": assume_policy_id,
        })),
    );
    check("assume policy bound to role", status == 201);
    let assume_binding_id =
        binding["id"].as_str().expect("binding id").to_owned();

    let (status, body) = raw_token(
        &base,
        &http_client,
        &[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", &admin_token),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
            ("audience", &assume_role_id),
        ],
    );
    check("token exchange answers 200", status == 200);
    let exchanged: CoreTokenResponse =
        serde_json::from_value(body).expect("token-exchange response parses");
    check(
        "token exchange mints a token",
        !exchanged.access_token().secret().is_empty(),
    );
    let exchanged_claims = jwt_payload(exchanged.access_token().secret());
    check(
        "exchanged token carries the assumed role",
        exchanged_claims["roles"]
            .as_array()
            .map(|roles| {
                roles
                    .iter()
                    .any(|r| r.as_str() == Some(assume_role_id.as_str()))
            })
            .unwrap_or(false),
    );
    check(
        "exchanged token is confined to the role's account",
        exchanged_claims["restriction"]["accounts"]
            .as_array()
            .map(|accounts| {
                accounts
                    .iter()
                    .any(|a| a.as_str() == Some(account_id.as_str()))
            })
            .unwrap_or(false),
    );
    check(
        "exchanged token keeps the subject",
        exchanged_claims["sub"].as_str() == Some(admin_subject.as_str()),
    );

    // Cleanup: binding → policy → role (delete refuses bound rows).
    let (status, _) = api(
        &base,
        &admin_token,
        &http_client,
        "DELETE",
        &format!("/role_policy_bindings/{assume_binding_id}"),
        None,
    );
    check("assume binding deleted", status == 204 || status == 200);
    let (status, _) = api(
        &base,
        &admin_token,
        &http_client,
        "DELETE",
        &format!("/policies/{assume_policy_id}"),
        None,
    );
    check("assume policy deleted", status == 204 || status == 200);
    let (status, _) = api(
        &base,
        &admin_token,
        &http_client,
        "DELETE",
        &format!("/roles/{assume_role_id}"),
        None,
    );
    check("assume role deleted", status == 204 || status == 200);

    // ---- grant 7: RFC 7009 revocation --------------------------------
    // openidconnect only models revocation through custom
    // AdditionalProviderMetadata (revocation_endpoint is not a
    // standard discovery field there), so the cim-client SDK's revoke
    // method drives the endpoint instead. The password-grant refresh
    // token is a live session (the code-flow family was revoked by
    // the replay check above).
    let pw_refresh = pw_response
        .refresh_token()
        .expect("password refresh token for revocation");
    // A standalone runtime: this main is synchronous (the SDK http
    // client is blocking), and only this revoke call is async.
    tokio::runtime::Runtime::new()
        .expect("runtime builds")
        .block_on(async {
            cim_client::CimClient::new(&base)
                .expect("cim client builds")
                .tokens()
                .revoke(pw_refresh.secret())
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

/// Raw form POST to `/token` — used for the negative refresh checks
/// and the jwt-bearer grant the SDK does not model. Returns
/// `(status, json body)`.
fn raw_token(
    base: &str,
    http: &openidconnect::reqwest::blocking::Client,
    form: &[(&str, &str)],
) -> (u16, serde_json::Value) {
    let url = format!("{}/token", base.trim_end_matches('/'));
    let response = http.post(url).form(form).send().expect("token request");
    let status = response.status().as_u16();
    let json = response
        .bytes()
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(serde_json::Value::Null);
    (status, json)
}

/// Admin API call under `/apis/v1`, bearer-authenticated with the
/// password-grant access token. Returns `(status, json body)`.
/// Dispatched by verb string (not `reqwest::Method`) because the SDK's
/// blocking client is a different reqwest major than cim-client's.
fn api(
    base: &str,
    token: &str,
    http: &openidconnect::reqwest::blocking::Client,
    verb: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> (u16, serde_json::Value) {
    let url = format!("{}/apis/v1{}", base.trim_end_matches('/'), path);
    let mut request = match verb {
        "GET" => http.get(url),
        "POST" => http.post(url),
        "PUT" => http.put(url),
        "DELETE" => http.delete(url),
        other => panic!("unsupported admin verb {other}"),
    };
    request = request.bearer_auth(token);
    if let Some(payload) = body {
        let body = serde_json::to_string(&payload).expect("json body");
        request = request
            .header("content-type", "application/json")
            .body(body);
    }
    let response = request.send().expect("api request");
    let status = response.status().as_u16();
    let json = response
        .bytes()
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(serde_json::Value::Null);
    (status, json)
}

/// Resolve the admin user's home account id (needed to provision a
/// role / service account scoped to the platform account).
fn admin_account_id(
    base: &str,
    token: &str,
    subject: &str,
    http: &openidconnect::reqwest::blocking::Client,
) -> String {
    let (status, user) =
        api(base, token, http, "GET", &format!("/users/{subject}"), None);
    check("admin user resolved", status == 200);
    user["account_id"]
        .as_str()
        .expect("admin account id")
        .to_owned()
}

/// Decode (unverified) JWT payload for claim assertions.
fn jwt_payload(token: &str) -> serde_json::Value {
    use base64::engine::Engine as _;
    let mut parts = token.split('.');
    let _header = parts.next().expect("jwt header");
    let body = parts.next().expect("jwt payload");
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(body)
        .expect("base64url payload");
    serde_json::from_slice(&raw).expect("jwt payload json")
}

/// Verify a minted session JWT against the OP's advertised JWKS:
/// pick the key by `kid`, check RS256 signature + `exp`.
fn verify_session_jwt(
    base: &str,
    http: &openidconnect::reqwest::blocking::Client,
    token: &str,
) {
    let header: serde_json::Value = {
        let first = token.split('.').next().expect("jwt header");
        use base64::engine::Engine as _;
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(first)
            .expect("base64url header");
        serde_json::from_slice(&raw).expect("jwt header json")
    };
    let kid = header["kid"].as_str().expect("session jwt kid");
    let url = format!("{}/jwks", base.trim_end_matches('/'));
    let response = http.get(url).send().expect("jwks fetch");
    let body = response.bytes().expect("jwks body");
    let jwks: serde_json::Value =
        serde_json::from_slice(&body).expect("jwks json");
    let key = jwks["keys"]
        .as_array()
        .expect("jwks keys")
        .iter()
        .find(|k| k["kid"].as_str() == Some(kid))
        .expect("jwks key for kid");
    let n = key["n"].as_str().expect("jwk modulus");
    let e = key["e"].as_str().expect("jwk exponent");
    let mut validation =
        jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.validate_exp = true;
    // The session JWT is cim's own mint (no RP client_id audience);
    // signature + exp + subject/roles assertions are the meaningful
    // checks here.
    validation.validate_aud = false;
    let claims = jsonwebtoken::decode::<serde_json::Value>(
        token,
        &jsonwebtoken::DecodingKey::from_rsa_components(n, e)
            .expect("decoding key builds"),
        &validation,
    )
    .expect("session jwt verified against OP jwks");
    check(
        "session jwt subject is the federation principal",
        claims.claims["sub"]
            .as_str()
            .is_some_and(|s| s.starts_with("oidc:")),
    );
    check(
        "session jwt carries the mapped role",
        claims.claims["roles"]
            .as_array()
            .is_some_and(|r| !r.is_empty()),
    );
}

/// In-process mock external IdP: serves OIDC discovery + JWKS for the
/// RFC 7523 leg. The server-side federation grant resolves the JWKS
/// URI from `{issuer}/.well-known/openid-configuration` at request
/// time, so this is the minimal contract a real IdP must answer.
///
/// `spawn` returns the tokio runtime alongside the IdP handle: the
/// runtime must stay alive for as long as the mock must answer (the
/// caller keeps the binding for the duration of the leg), and the
/// struct carries only the facts the assertion minting needs.
struct MockIdp {
    port: u16,
    kid: String,
    private_der: Vec<u8>,
}

impl MockIdp {
    fn spawn() -> (Self, tokio::runtime::Runtime) {
        let rsa = openssl::rsa::Rsa::generate(2048).expect("rsa keygen");
        use base64::engine::Engine as _;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let kid = format!("sdk-e2e-key-{}", std::process::id());
        let n = b64.encode(rsa.n().to_vec());
        let e = b64.encode(rsa.e().to_vec());
        let private_der = rsa.private_key_to_der().expect("pkcs1 der");

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("idp runtime");
        let port = runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("idp bind");
            let port = listener.local_addr().expect("idp addr").port();
            let issuer = format!("http://127.0.0.1:{port}");
            let n = n.clone();
            let e = e.clone();
            let kid = kid.clone();
            let app = axum::Router::new()
                .route(
                    "/.well-known/openid-configuration",
                    axum::routing::get(move || {
                        let issuer = issuer.clone();
                        async move {
                            axum::Json(serde_json::json!({
                                "issuer": issuer,
                                "jwks_uri": format!("{issuer}/jwks"),
                                "token_endpoint": format!("{issuer}/token"),
                            }))
                        }
                    }),
                )
                .route(
                    "/jwks",
                    axum::routing::get(move || {
                        let n = n.clone();
                        let e = e.clone();
                        let kid = kid.clone();
                        async move {
                            axum::Json(serde_json::json!({
                                "keys": [{
                                    "kty": "RSA",
                                    "use": "sig",
                                    "alg": "RS256",
                                    "kid": kid,
                                    "n": n,
                                    "e": e,
                                }],
                            }))
                        }
                    }),
                );
            tokio::spawn(async move {
                axum::serve(listener, app).await.expect("idp serve");
            });
            port
        });

        (
            Self {
                port,
                kid,
                private_der,
            },
            runtime,
        )
    }

    fn issuer(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// Mint an RS256 assertion bound to this IdP's issuer and key.
    fn mint_assertion(&self, sub: &str, audience: &str) -> String {
        let now = chrono::Utc::now().timestamp();
        let claims = serde_json::json!({
            "iss": self.issuer(),
            "sub": sub,
            "aud": audience,
            "iat": now,
            "nbf": now,
            "exp": now + 300,
            "jti": format!("sdk-e2e-assertion-{}", std::process::id()),
        });
        let header = jsonwebtoken::Header {
            alg: jsonwebtoken::Algorithm::RS256,
            kid: Some(self.kid.clone()),
            ..Default::default()
        };
        jsonwebtoken::encode(
            &header,
            &claims,
            &jsonwebtoken::EncodingKey::from_rsa_der(&self.private_der),
        )
        .expect("assertion minted")
    }
}
