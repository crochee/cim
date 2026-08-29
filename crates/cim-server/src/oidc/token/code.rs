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

        // Single-use, enforced atomically BEFORE any token is minted:
        // `consume_auth_code` deletes the row under InnoDB row locking
        // and reports whether THIS call won the race (RFC 6749
        // §4.1.2). Two replicas redeeming the same code concurrently
        // both pass the read-time checks above, but exactly one
        // `DELETE` affects a row — the loser gets `false` here and
        // the code is dead, so no second token set is ever issued.
        // A crash between consume and mint leaves the code consumed
        // with no tokens issued — the user retries the login; that is
        // preferable to a replay window, which is what a post-mint
        // delete would leave open.
        if !store.consume_auth_code(&auth_code.id).await? {
            return Err(errors::bad_request("code has already been used"));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc::store::OIDCStore;
    use crate::oidc::token::Token;
    use async_trait::async_trait;
    use cim_slo::Result as SloResult;
    use cim_storage::{
        authcode, authrequest, oidc_provider, refresh_token, Interface, List,
    };
    use mockall::mock;

    mock! {
        pub GrantStore {}
        #[async_trait]
        impl OIDCStore for GrantStore {
            async fn self_provider(&self) -> SloResult<oidc_provider::OidcProvider>;
            async fn self_provider_id(&self) -> SloResult<String>;
            async fn list_providers(&self) -> SloResult<Vec<oidc_provider::OidcProvider>>;
            async fn get_auth_request_by_state(&self, state: &str) -> SloResult<authrequest::AuthRequest>;
            async fn put_auth_request(&self, req: &authrequest::AuthRequest) -> SloResult<()>;
            async fn delete_auth_request(&self, req: &authrequest::AuthRequest) -> SloResult<()>;
            async fn get_auth_code(&self, id: &str) -> SloResult<authcode::AuthCode>;
            async fn put_auth_code(&self, code: &authcode::AuthCode) -> SloResult<()>;
            async fn consume_auth_code(&self, id: &str) -> SloResult<bool>;
            async fn get_refresh(&self, id: &str) -> SloResult<refresh_token::RefreshToken>;
            async fn put_refresh(&self, rt: &refresh_token::RefreshToken) -> SloResult<()>;
            async fn revoke_refresh(&self, id: &str) -> SloResult<()>;
            async fn rotate_refresh(&self, rt: &refresh_token::RefreshToken, expected_token: &str) -> SloResult<bool>;
        }
    }

    mock! {
        pub Mint {}
        #[async_trait]
        impl Token for Mint {
            async fn token(&self, claims: &Claims) -> SloResult<(String, i64)>;
            async fn token_with_ttl(&self, claims: &Claims, ttl_sec: i64) -> SloResult<(String, i64)>;
            async fn verify(&self, token: &str) -> SloResult<Claims>;
        }
    }

    // `CodeGrant` carries `auth_store` / `refresh_token_store` as
    // `Interface`-bounded fields; the grant body only touches them
    // through the `OIDCStore` param (and the refresh store only for
    // `offline_access`), so inert doubles satisfy the bounds.
    struct DummyAuth;
    #[async_trait]
    impl Interface for DummyAuth {
        type T = authcode::AuthCode;
        type L = ();
        async fn put(&self, _input: &Self::T) -> SloResult<()> {
            Ok(())
        }
        async fn delete(&self, _input: &Self::T) -> SloResult<()> {
            Ok(())
        }
        async fn get(&self, _output: &mut Self::T) -> SloResult<()> {
            Ok(())
        }
        async fn list(
            &self,
            _opts: &Self::L,
            _output: &mut List<Self::T>,
        ) -> SloResult<()> {
            Ok(())
        }
    }

    struct DummyRefresh;
    #[async_trait]
    impl Interface for DummyRefresh {
        type T = refresh_token::RefreshToken;
        type L = ();
        async fn put(&self, _input: &Self::T) -> SloResult<()> {
            Ok(())
        }
        async fn delete(&self, _input: &Self::T) -> SloResult<()> {
            Ok(())
        }
        async fn get(&self, _output: &mut Self::T) -> SloResult<()> {
            Ok(())
        }
        async fn list(
            &self,
            _opts: &Self::L,
            _output: &mut List<Self::T>,
        ) -> SloResult<()> {
            Ok(())
        }
    }

    /// A live auth code: S256 PKCE (the only method the OP mints),
    /// matching redirect_uri, unexpired.
    fn live_code() -> authcode::AuthCode {
        authcode::AuthCode {
            id: "code-1".to_owned(),
            client_id: "1".to_owned(),
            scopes: vec!["openid".to_owned()],
            nonce: "n".to_owned(),
            redirect_uri: String::new(),
            code_challenge: calculate_code_challenge(
                "verifier",
                CODE_CHALLENGE_METHOD_S256,
            )
            .unwrap(),
            code_challenge_method: CODE_CHALLENGE_METHOD_S256.to_owned(),
            claim: Default::default(),
            expiry: Utc::now().timestamp() + 300,
            ..Default::default()
        }
    }

    fn options() -> CodeGrantOptions {
        CodeGrantOptions {
            code: "code-1".to_owned(),
            redirect_uri: String::new(),
            code_verifier: Some("verifier".to_owned()),
        }
    }

    fn grant<'a>(
        mint: &'a MockMint,
    ) -> CodeGrant<'a, DummyAuth, MockMint, DummyRefresh> {
        CodeGrant {
            auth_store: &DummyAuth,
            token_creator: mint,
            refresh_token_store: &DummyRefresh,
        }
    }

    /// Multi-replica single-use: when the atomic consume loses the
    /// race (`false` — the code was already redeemed by another
    /// replica), the grant must NOT mint anything.
    #[tokio::test]
    async fn consume_loser_never_mints() {
        let mut store = MockGrantStore::new();
        store
            .expect_get_auth_code()
            .returning(move |_| Ok(live_code()));
        store.expect_consume_auth_code().returning(|_| Ok(false));

        let mut mint = MockMint::new();
        mint.expect_token().never();
        mint.expect_token_with_ttl().never();

        let err = grant(&mint)
            .grant(&store, "1", &options())
            .await
            .expect_err("lost consume must reject the grant");
        assert!(err.to_string().contains("already been used"));
    }

    /// The winner of the consume race mints exactly two tokens
    /// (access + id); the consumed id is the one read from the store.
    #[tokio::test]
    async fn consume_winner_mints_tokens() {
        let mut store = MockGrantStore::new();
        store
            .expect_get_auth_code()
            .returning(move |_| Ok(live_code()));
        store.expect_consume_auth_code().returning(|id| {
            assert_eq!(id, "code-1");
            Ok(true)
        });

        let mut mint = MockMint::new();
        mint.expect_token()
            .times(2)
            .returning(|_| Ok(("access-token".to_owned(), 3600)));
        mint.expect_token_with_ttl().never();

        let resp = grant(&mint)
            .grant(&store, "1", &options())
            .await
            .expect("winner mints");
        assert_eq!(resp.access_token, "access-token");
        assert!(
            resp.refresh_token.is_none(),
            "no offline_access scope requested"
        );
    }
}
