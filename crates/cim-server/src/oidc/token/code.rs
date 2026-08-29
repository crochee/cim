use base64::engine::{general_purpose, Engine};
use chrono::Utc;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use cim_slo::{errors, Result};
use cim_storage::{authcode, refresh_token, Interface};

use crate::oidc::protocol::{CODE_CHALLENGE_METHOD_S256, SCOPE_OFFLINE_ACCESS};
use crate::oidc::store::OIDCStore;
use crate::oidc::token;
use crate::oidc::token::Claims;

#[derive(Debug, Deserialize)]
pub struct CodeGrantOptions {
    pub code: String,
    pub redirect_uri: String,
    pub code_verifier: Option<String>,
}

pub struct CodeGrant<'a, A, T, R> {
    pub auth_store: &'a A,
    pub token_creator: &'a T,
    pub refresh_token_store: &'a R,
}

impl<A, T, R> CodeGrant<'_, A, T, R>
where
    A: Interface<T = authcode::AuthCode>,
    T: token::Token,
    R: Interface<T = refresh_token::RefreshToken>,
{
    /// `client_id` is the relying-party label the refresh session is
    /// bound to (the self provider id). The code itself carries the
    /// client it was minted for; PKCE + redirect_uri + single-use are
    /// the protections — with the client registry retired there is no
    /// authenticated client to bind against.
    pub async fn grant(
        &self,
        store: &dyn OIDCStore,
        client_id: &str,
        opts: &CodeGrantOptions,
    ) -> Result<token::TokenResponse> {
        if opts.code.is_empty() {
            return Err(errors::bad_request("code is empty"));
        }
        let auth_code = store.get_auth_code(&opts.code).await?;

        if Utc::now().timestamp() > auth_code.expiry {
            return Err(errors::bad_request("code is expired"));
        }

        // PKCE: a stored challenge with no verifier is a hard fail;
        // an unknown method also fails closed (the authorize endpoint
        // already rejected plain; S256 is the only path the OP
        // mints). The empty/empty bypass is closed upstream in
        // `authorize::parse_auth_request`.
        let code_verifier = opts.code_verifier.clone().unwrap_or_default();
        if code_verifier.is_empty() && !auth_code.code_challenge.is_empty() {
            return Err(errors::bad_request(
                "Expecting parameter code_verifier in PKCE flow.",
            ));
        }
        if !code_verifier.is_empty() && auth_code.code_challenge.is_empty() {
            return Err(errors::bad_request(
                "No PKCE flow started. Cannot check code_verifier.",
            ));
        }
        let code_challenge = calculate_code_challenge(
            &code_verifier,
            &auth_code.code_challenge_method,
        )?;
        if code_challenge != auth_code.code_challenge {
            return Err(errors::bad_request("code_challenge is not match"));
        }
        if auth_code.redirect_uri != opts.redirect_uri {
            return Err(errors::bad_request("redirect_uri is not match"));
        }

        let audience =
            crate::oidc::provider::audience_for(&auth_code.client_id);
        let audience_str = audience.first().cloned().unwrap_or_default();

        let base_claims = Claims {
            claim: auth_code.claim.clone(),
            nonce: Some(auth_code.nonce.clone()),
            aud: audience_str,
            ..Default::default()
        };

        // Mint the access token first so we can compute `at_hash` for
        // the id_token per OIDC Core §3.1.3.7 / RFC 7519 §3.1.6.
        let (access_token, _) = self.token_creator.token(&base_claims).await?;
        let at_hash = at_hash_for(&access_token);
        let mut id_claims = base_claims.clone();
        id_claims.at_hash = Some(at_hash);
        let (id_token, expires_in) =
            self.token_creator.token(&id_claims).await?;

        // Single-use: delete the auth code only after both tokens are
        // minted. A crash between mint and delete means the code stays
        // in storage until expiry — preferable to a replay window.
        store.delete_auth_code(&auth_code).await?;

        let mut refresh_token_value = None;
        if auth_code.scopes.contains(&SCOPE_OFFLINE_ACCESS.to_owned()) {
            let rt = token::RefreshTokenHandler {
                refresh_token_store: self.refresh_token_store,
            };
            refresh_token_value = Some(
                rt.handle(
                    auth_code.scopes.clone(),
                    client_id,
                    &auth_code.nonce,
                    &auth_code.claim,
                )
                .await?,
            );
        }

        Ok(token::TokenResponse {
            access_token,
            token_type: "bearer".to_owned(),
            expires_in: Some(expires_in),
            refresh_token: refresh_token_value,
            id_token: Some(id_token),
            issued_token_type: None,
            scopes: Some(auth_code.scopes),
        })
    }
}

/// [`Grant`](crate::oidc::token::grant::Grant) adapter — see
/// [`crate::oidc::token::grant`] for the dispatcher. The handler
/// holds the borrowed `AppState` handles and decodes the
/// [`CodeGrantOptions`] itself; the trait impl is the bridge
/// between the wire-level form and the existing [`CodeGrant`] logic.
pub struct CodeGrantHandler;

#[async_trait::async_trait]
impl crate::oidc::token::grant::Grant for CodeGrantHandler {
    fn grant_type(&self) -> &'static str {
        crate::oidc::protocol::GRANT_TYPE_AUTHORIZATION_CODE
    }

    async fn handle(
        &self,
        app: &crate::AppState,
        store: &dyn OIDCStore,
        form: &[u8],
        _headers: &http::HeaderMap,
    ) -> Result<crate::oidc::token::grant::GrantOutcome> {
        let opts: CodeGrantOptions = crate::oidc::token::grant::decode(form)?;
        let client_id =
            crate::oidc::token::self_provider_id(&app.store.oidc_provider)
                .await?;
        let grant = CodeGrant {
            auth_store: &app.store.auth_code,
            token_creator: &app.access_token,
            refresh_token_store: &app.store.refresh,
        };
        let resp = grant.grant(store, &client_id, &opts).await?;
        Ok(crate::oidc::token::grant::GrantOutcome::Token(resp))
    }
}

/// RFC 7519 §3.1.6 / OIDC Core §3.1.3.7: `at_hash` is the
/// base64url-encoded leftmost 128 bits of SHA-256(access_token).
pub(crate) fn at_hash_for(access_token: &str) -> String {
    let digest = Sha256::digest(access_token.as_bytes());
    general_purpose::URL_SAFE_NO_PAD.encode(&digest[..16])
}

fn calculate_code_challenge(
    code_verifier: &str,
    code_challenge_method: &str,
) -> Result<String> {
    if code_challenge_method == CODE_CHALLENGE_METHOD_S256 {
        let mut hasher = Sha256::new();
        hasher.update(code_verifier.as_bytes());
        let hash = hasher.finalize();
        Ok(general_purpose::URL_SAFE_NO_PAD.encode(hash))
    } else {
        // The `/authorize` endpoint already rejects non-S256; this
        // branch exists only so a stored code with an unexpected
        // method does not panic.
        Err(errors::bad_request(
            "unsupported code_challenge_method; only S256 is accepted",
        ))
    }
}
