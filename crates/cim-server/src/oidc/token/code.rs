use base64::engine::{general_purpose, Engine};
use chrono::Utc;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use cim_slo::{errors, Result};
use cim_storage::{
    authcode, offlinesession, refresh_token, user, Interface, WatchInterface,
};

use crate::oidc::token;

#[derive(Debug, Deserialize)]
pub struct CodeGrantOptions {
    pub code: String,
    pub redirect_uri: String,
    pub code_verifier: Option<String>,
}

pub struct CodeGrant<'a, A, T, R, O, U> {
    pub auth_store: &'a A,
    pub token_creator: &'a T,
    pub refresh_token_store: &'a R,
    pub offline_session_store: &'a O,
    pub user_store: &'a U,
}

impl<A, T, R, O, U> CodeGrant<'_, A, T, R, O, U>
where
    A: Interface<T = authcode::AuthCode>,
    T: token::Token,
    R: Interface<T = refresh_token::RefreshToken>,
    O: Interface<
        T = offlinesession::OfflineSession,
        L = offlinesession::ListParams,
    >,
    U: WatchInterface<T = user::User> + Send + Sync + Clone + 'static,
{
    /// `client_id` is the relying-party label the refresh session is
    /// bound to (the self provider id). The code itself carries the
    /// client it was minted for; PKCE + redirect_uri + single-use are
    /// the protections — with the client registry retired there is no
    /// authenticated client to bind against.
    pub async fn grant(
        &self,
        client_id: &str,
        opts: &CodeGrantOptions,
    ) -> Result<token::TokenResponse> {
        if opts.code.is_empty() {
            return Err(errors::bad_request("code is empty"));
        }
        let mut auth_code = authcode::AuthCode {
            id: opts.code.clone(),
            ..Default::default()
        };
        self.auth_store.get(&mut auth_code).await?;

        if Utc::now().timestamp() > auth_code.expiry {
            return Err(errors::bad_request("code is expired"));
        }
        // code_challenge check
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
        if !code_challenge.eq(&auth_code.code_challenge) {
            return Err(errors::bad_request("code_challenge is not match"));
        }
        if auth_code.redirect_uri != opts.redirect_uri {
            return Err(errors::bad_request("redirect_uri is not match"));
        }
        let mut claims = token::Claims {
            claim: auth_code.claim.clone(),
            nonce: auth_code.nonce.clone(),
            aud: auth_code.client_id.clone(),
            ..Default::default()
        };

        let (access_token, _) = self.token_creator.token(&claims).await?;
        claims.access_token = Some(access_token.clone());

        let (id_token, expires_in) = self.token_creator.token(&claims).await?;

        self.auth_store.delete(&auth_code).await?;

        let mut refresh_token_value = None;
        if auth_code.scopes.contains(&"offline_access".to_string()) {
            let rt = token::RefreshTokenHandler {
                refresh_token_store: self.refresh_token_store,
                offline_session_store: self.offline_session_store,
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

fn calculate_code_challenge(
    code_verifier: &str,
    code_challenge_method: &str,
) -> Result<String> {
    if code_challenge_method == "S256" {
        let mut hasher = Sha256::new();
        hasher.update(code_verifier.as_bytes());
        let hash = hasher.finalize();
        Ok(general_purpose::URL_SAFE_NO_PAD.encode(hash))
    } else {
        Ok(code_verifier.to_owned())
    }
}
