use base64::engine::{general_purpose, Engine};
use chrono::Utc;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use cim_slo::{errors, Result};
use cim_storage::{refresh_token, Interface};

use crate::oidc::authorize;
use crate::oidc::protocol::CODE_CHALLENGE_METHOD_S256;
use crate::oidc::store::{OIDCStore, OIDCStoreImpl};

#[derive(Debug, Deserialize)]
pub struct CodeGrantOptions {
    /// RFC 6749 §4.1.3 / OIDC Core §3.1.3.2: REQUIRED for public
    /// clients that do not authenticate — the relying party the code
    /// was issued to. Only the self provider row (id or name) is valid.
    pub client_id: String,
    pub code: String,
    pub redirect_uri: String,
    /// RFC 7636 §4.5: REQUIRED — PKCE S256 is mandatory on
    /// `/authorize`, so every code carries a challenge to check it
    /// against.
    pub code_verifier: String,
}

pub struct CodeGrant<'a, T, R> {
    pub token_creator: &'a T,
    pub refresh_token_store: &'a R,
}

impl<T, R> CodeGrant<'_, T, R>
where
    T: authorize::Token,
    R: Interface<T = refresh_token::RefreshToken>,
{
    /// Redeem an authorization code. The code carries everything the
    /// exchange needs — the client it was minted for, the PKCE
    /// challenge, the redirect target, the identity claim — so no
    /// client is looked up at exchange time (the client registry is
    /// retired). The token request's `client_id` is still required
    /// and bound to the code's own client (RFC 6749 §4.1.3); PKCE +
    /// redirect_uri + single-use are the remaining protections; the
    /// refresh session binds the code's own `client_id` (the self
    /// provider id).
    pub async fn grant(
        &self,
        store: &dyn OIDCStore,
        opts: &CodeGrantOptions,
    ) -> Result<authorize::TokenResponse> {
        if opts.code.is_empty() {
            return Err(errors::bad_request("code is empty"));
        }
        let auth_code = store.get_auth_code(&opts.code).await?;

        if Utc::now().timestamp() > auth_code.expiry {
            return Err(errors::bad_request("code is expired"));
        }

        // RFC 6749 §4.1.3: the token request must name the client the
        // code was issued to. Every code is minted for the self
        // provider row, so the presented value must name that row —
        // by id (the code's bound client) or by name — mirroring the
        // `/authorize` rule in `parse_auth_request`. The name is the
        // registered constant by construction (`self_provider()` finds
        // the row by it), so the check needs no provider-table read on
        // the exchange hot path.
        if opts.client_id != auth_code.client_id
            && opts.client_id != crate::oidc::SELF_PROVIDER_NAME
        {
            return Err(errors::bad_request(
                "client_id does not match the code's relying party",
            ));
        }

        // PKCE (RFC 7636): S256 is the only method the OP mints
        // (`parse_auth_request` rejects plain and empty challenges),
        // so the verifier is mandatory and the stored method is
        // trusted. A stored challenge with no verifier is a hard
        // fail; an unknown method also fails closed.
        let code_challenge = calculate_code_challenge(
            &opts.code_verifier,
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

        // Mint the access/id pair and — only for `offline_access` — a
        // fresh rotating session, through the shared issuance helpers
        // every user-session grant uses (access first, `at_hash` on
        // the id_token, OIDC Core §3.1.3.7).
        let minted = authorize::issue::mint_user_tokens(
            self.token_creator,
            &auth_code.claim,
            &auth_code.client_id,
            Some(&auth_code.nonce),
            &auth_code.scopes,
        )
        .await?;
        let refresh_token_value = authorize::issue::issue_refresh_session(
            self.refresh_token_store,
            &auth_code.client_id,
            &auth_code.claim,
            &auth_code.scopes,
            &auth_code.nonce,
        )
        .await?;

        Ok(authorize::TokenResponse {
            access_token: minted.access_token,
            token_type: "bearer".to_owned(),
            expires_in: minted.expires_in,
            refresh_token: refresh_token_value,
            id_token: Some(minted.id_token),
            scopes: Some(auth_code.scopes),
        })
    }
}

/// [`Grant`](crate::oidc::authorize::Grant) adapter — see
/// [`crate::oidc::authorize`] for the dispatcher. The handler
/// holds the borrowed `AppState` handles and decodes the
/// [`CodeGrantOptions`] itself; the trait impl is the bridge
/// between the wire-level form and the existing [`CodeGrant`] logic.
pub struct CodeGrantHandler;

#[async_trait::async_trait]
impl crate::oidc::authorize::Grant for CodeGrantHandler {
    fn grant_type(&self) -> &'static str {
        crate::oidc::protocol::GRANT_TYPE_AUTHORIZATION_CODE
    }

    async fn handle(
        &self,
        app: &crate::AppState,
        form: &[u8],
        _headers: &http::HeaderMap,
        _client_ip: std::net::IpAddr,
    ) -> Result<crate::oidc::authorize::TokenResponse> {
        let opts: CodeGrantOptions = crate::oidc::authorize::decode(form)?;
        let store: &dyn OIDCStore = &OIDCStoreImpl::new(app.clone());
        let grant = CodeGrant {
            token_creator: &app.access_token,
            refresh_token_store: &app.store.refresh,
        };
        grant.grant(store, &opts).await
    }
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
    use crate::oidc::store::test_util::{
        DummyRefresh, MockOidcStore, MockTokenCreator,
    };
    use cim_storage::authcode;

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
            client_id: "1".to_owned(),
            code: "code-1".to_owned(),
            redirect_uri: String::new(),
            code_verifier: "verifier".to_owned(),
        }
    }

    fn grant<'a>(
        mint: &'a MockTokenCreator,
    ) -> CodeGrant<'a, MockTokenCreator, DummyRefresh> {
        CodeGrant {
            token_creator: mint,
            refresh_token_store: &DummyRefresh,
        }
    }

    /// Multi-replica single-use: when the atomic consume loses the
    /// race (`false` — the code was already redeemed by another
    /// replica), the grant must NOT mint anything.
    #[tokio::test]
    async fn consume_loser_never_mints() {
        let mut store = MockOidcStore::new();
        store
            .expect_get_auth_code()
            .returning(move |_| Ok(live_code()));
        store.expect_consume_auth_code().returning(|_| Ok(false));

        let mut mint = MockTokenCreator::new();
        mint.expect_token().never();
        mint.expect_token_with_ttl().never();

        let err = grant(&mint)
            .grant(&store, &options())
            .await
            .expect_err("lost consume must reject the grant");
        assert!(err.to_string().contains("already been used"));
    }

    /// The winner of the consume race mints exactly two tokens
    /// (access + id); the consumed id is the one read from the store.
    #[tokio::test]
    async fn consume_winner_mints_tokens() {
        let mut store = MockOidcStore::new();
        store
            .expect_get_auth_code()
            .returning(move |_| Ok(live_code()));
        store.expect_consume_auth_code().returning(|id| {
            assert_eq!(id, "code-1");
            Ok(true)
        });

        let mut mint = MockTokenCreator::new();
        mint.expect_token()
            .times(2)
            .returning(|_| Ok(("access-token".to_owned(), 3600)));
        mint.expect_token_with_ttl().never();

        let resp = grant(&mint)
            .grant(&store, &options())
            .await
            .expect("winner mints");
        assert_eq!(resp.access_token, "access-token");
        assert!(
            resp.refresh_token.is_none(),
            "no offline_access scope requested"
        );
    }

    /// RFC 6749 §4.1.3: the token request's `client_id` must name the
    /// relying party the code was issued to. The self provider row's
    /// NAME is accepted alongside its id — the `/authorize` rule.
    /// The name is the registered constant, so no provider row is read
    /// on the exchange path.
    #[tokio::test]
    async fn client_id_may_name_the_self_provider() {
        let mut store = MockOidcStore::new();
        store
            .expect_get_auth_code()
            .returning(move |_| Ok(live_code()));
        store.expect_consume_auth_code().returning(|_| Ok(true));

        let mut mint = MockTokenCreator::new();
        mint.expect_token()
            .times(2)
            .returning(|_| Ok(("access-token".to_owned(), 3600)));
        mint.expect_token_with_ttl().never();

        let mut opts = options();
        opts.client_id = crate::oidc::SELF_PROVIDER_NAME.to_owned();
        let resp = grant(&mint)
            .grant(&store, &opts)
            .await
            .expect("the self provider name is a valid client_id");
        assert_eq!(resp.access_token, "access-token");
    }

    /// A token request naming a client the code was not issued to is
    /// rejected before any PKCE or consume work.
    #[tokio::test]
    async fn client_id_mismatch_is_rejected() {
        let mut store = MockOidcStore::new();
        store
            .expect_get_auth_code()
            .returning(move |_| Ok(live_code()));
        store.expect_consume_auth_code().never();

        let mut mint = MockTokenCreator::new();
        mint.expect_token().never();
        mint.expect_token_with_ttl().never();

        let mut opts = options();
        opts.client_id = "someone-else".to_owned();
        let err = grant(&mint)
            .grant(&store, &opts)
            .await
            .expect_err("a foreign client_id must be rejected");
        assert!(err.to_string().contains("client_id"));
    }

    /// PKCE verifier is mandatory: a missing verifier against a stored
    /// challenge is a hard fail before any minting.
    #[tokio::test]
    async fn missing_verifier_is_rejected() {
        let mut store = MockOidcStore::new();
        store
            .expect_get_auth_code()
            .returning(move |_| Ok(live_code()));
        store.expect_consume_auth_code().never();

        let mut mint = MockTokenCreator::new();
        mint.expect_token().never();
        mint.expect_token_with_ttl().never();

        let mut opts = options();
        opts.code_verifier = String::new();
        let err = grant(&mint)
            .grant(&store, &opts)
            .await
            .expect_err("an empty verifier must be rejected");
        assert!(err.to_string().contains("code_challenge"));
    }
}
