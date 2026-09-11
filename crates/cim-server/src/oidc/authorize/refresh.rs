use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;

use cim_slo::{errors, Result};
use cim_storage::{refresh_token, Claim};

use crate::oidc::authorize;
use crate::oidc::authorize::valid_scope;
use crate::oidc::store::{OIDCStore, OIDCStoreImpl};

#[derive(Debug, Deserialize)]
pub struct RefreshGrantOptions {
    pub refresh_token: String,
    /// RFC 6749 §6: optional; absent means "keep the originally
    /// granted scopes".
    #[serde(default)]
    pub scope: Option<String>,
}

pub struct RefreshGrant<'a, T> {
    pub token_creator: &'a T,
    pub absolute_lifetime: Duration,
    pub valid_if_not_used_for: Duration,
    pub reuse_interval: Duration,
    pub rotate_refresh_tokens: bool,
}

impl<T> RefreshGrant<'_, T>
where
    T: authorize::Token,
{
    pub fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }

    fn check_lifetime(
        now: DateTime<Utc>,
        anchor: DateTime<Utc>,
        lifetime: Duration,
    ) -> bool {
        if lifetime.is_zero() {
            return false;
        }
        now > anchor + lifetime
    }

    fn completely_expired(&self, created_at: DateTime<Utc>) -> bool {
        Self::check_lifetime(self.now(), created_at, self.absolute_lifetime)
    }

    fn expired_because_unused(&self, last_used: DateTime<Utc>) -> bool {
        Self::check_lifetime(self.now(), last_used, self.valid_if_not_used_for)
    }

    fn allow_reused(&self, last_used: DateTime<Utc>) -> bool {
        if self.reuse_interval.is_zero() {
            return false;
        }
        self.now() < (last_used + self.reuse_interval)
    }

    /// Revoke the entire rotation family on a reuse-detect. Best
    /// effort — a failed revoke is logged and never masks the reuse
    /// error.
    async fn revoke_family(&self, store: &dyn OIDCStore, id: &str) {
        if let Err(err) = store.revoke_refresh(id).await {
            tracing::warn!(
                %err,
                id,
                "failed to revoke reused refresh token family"
            );
        }
    }

    pub async fn grant(
        &self,
        store: &dyn OIDCStore,
        opts: &RefreshGrantOptions,
    ) -> Result<authorize::TokenResponse> {
        // A malformed envelope is the caller's problem (RFC 6749
        // §5.2 invalid_request), not a server fault — a 500 here used
        // to leak the serde internals.
        let mut claim_refresh_token: authorize::ClaimRefreshToken =
            serde_json::from_str(&opts.refresh_token)
                .map_err(|_| errors::bad_request("invalid refresh token"))?;
        let mut refresh_token =
            store.get_refresh(&claim_refresh_token.refresh_id).await?;
        // Possession gate: the presented value must be the live token
        // or the still-carrying `obsolete_token` half of the rotation
        // family. The obsolete half is admitted here — NOT rejected —
        // so `update_refresh_token` can apply the OAuth 2.1 BCP
        // §4.14.3 reuse policy: tolerated inside the reuse window,
        // whole-family revocation outside it. Rejecting it here would
        // make that branch (and the `reuse_interval` feature)
        // unreachable. Both columns are stored as SHA-256 digests for
        // new sessions (SEC-01); legacy plaintext rows still verify
        // through the dual-mode `refresh_token_matches` helper.
        let presented = claim_refresh_token.token.as_str();
        let is_obsolete = cim_storage::refresh_token_matches(
            &refresh_token.obsolete_token,
            presented,
        );
        if !cim_storage::refresh_token_matches(&refresh_token.token, presented)
            && !is_obsolete
        {
            return Err(errors::bad_request("invalid refresh token"));
        }
        // Revocation is a column now: a non-NULL `revoked_at` (RFC 7009
        // /revoke or the session admin DELETE) kills the whole chain —
        // no separate jti deny list to consult.
        if refresh_token.revoked_at.is_some() {
            return Err(errors::bad_request("refresh token has been revoked"));
        }
        if self.completely_expired(refresh_token.created_at.and_utc()) {
            return Err(errors::bad_request("refresh token expired"));
        }
        if self.expired_because_unused(refresh_token.last_used_at.and_utc()) {
            return Err(errors::bad_request(
                "refresh token expired because it was not used in time",
            ));
        }

        let scopes: Vec<String> = match opts.scope.as_deref() {
            Some(s) if !s.trim().is_empty() => {
                s.split_whitespace().map(|x| x.to_owned()).collect()
            }
            // RFC 6749 §6: no scope requested — keep the originally
            // granted ones.
            _ => refresh_token.scopes.clone(),
        };
        let unauthorized: Vec<String> = scopes
            .iter()
            .filter(|s| !refresh_token.scopes.contains(s))
            .cloned()
            .collect();
        if !unauthorized.is_empty() {
            return Err(errors::bad_request(&format!(
                "Requested scopes contain unauthorized scope(s): {unauthorized:?}",
            )));
        }

        valid_scope(&scopes)?;

        let claim = self
            .update_refresh_token(
                store,
                &mut claim_refresh_token,
                &mut refresh_token,
            )
            .await?;
        let refresh_token_value =
            serde_json::to_string(&claim_refresh_token).map_err(errors::any)?;

        // Mint the access/id pair (access first, `at_hash` on the
        // id_token) through the shared issuance helper every
        // user-session grant uses; the rotated envelope above rides
        // back as the response `refresh_token`.
        let minted = authorize::issue::mint_user_tokens(
            self.token_creator,
            &claim,
            &refresh_token.client_id,
            Some(&refresh_token.nonce),
            &scopes,
        )
        .await?;

        Ok(authorize::TokenResponse {
            access_token: minted.access_token,
            token_type: "bearer".to_owned(),
            expires_in: minted.expires_in,
            refresh_token: Some(refresh_token_value),
            id_token: Some(minted.id_token),
            scopes: Some(scopes),
        })
    }

    async fn update_refresh_token(
        &self,
        store: &dyn OIDCStore,
        claim_refresh_token: &mut authorize::ClaimRefreshToken,
        refresh_token: &mut refresh_token::RefreshToken,
    ) -> Result<Claim> {
        let claim = refresh_token.claim.clone();
        let now = self.now();
        let reused_allow =
            self.allow_reused(refresh_token.last_used_at.and_utc());
        let rotates = self.rotate_refresh_tokens;
        // The token value this replica observed BEFORE any mutation —
        // the CAS guard below writes only while the stored row still
        // holds this value, which is what makes rotation atomic
        // across replicas.
        let expected_token = refresh_token.token.clone();
        let mut last_used = now;
        if rotates && reused_allow {
            let matches = cim_storage::refresh_token_matches(
                &refresh_token.token,
                &claim_refresh_token.token,
            ) || cim_storage::refresh_token_matches(
                &refresh_token.obsolete_token,
                &claim_refresh_token.token,
            );
            if !matches {
                self.revoke_family(store, &refresh_token.id).await;
                return Err(errors::bad_request(
                    "refresh token has already been used",
                ));
            }
            if cim_storage::refresh_token_matches(
                &refresh_token.obsolete_token,
                &claim_refresh_token.token,
            ) {
                claim_refresh_token.token = refresh_token.token.clone();
            }
            last_used = refresh_token.last_used_at.and_utc();
        } else if rotates {
            if !cim_storage::refresh_token_matches(
                &refresh_token.token,
                &claim_refresh_token.token,
            ) {
                self.revoke_family(store, &refresh_token.id).await;
                return Err(errors::bad_request(
                    "refresh token has already been used",
                ));
            }
            // Stamp `obsolete_token` only AFTER the compare passes —
            // otherwise a benign double-submit mutates the column
            // before the rotation logic sees it. Both halves are
            // stored as SHA-256 digests (SEC-01); the client keeps
            // the plaintext UUIDs. Hashing the OLD stored value
            // migrates a legacy plaintext row to digests on its
            // first rotation.
            refresh_token.obsolete_token =
                cim_storage::hash_refresh_token(&refresh_token.token);
            claim_refresh_token.token = uuid::Uuid::new_v4().to_string();
            refresh_token.token =
                cim_storage::hash_refresh_token(&claim_refresh_token.token);
        }
        refresh_token.last_used_at = last_used.naive_utc();
        refresh_token.claim = claim.clone();
        // Compare-and-swap write: only the replica whose `expected`
        // still matches the stored row gets to rotate. A concurrent
        // grant (or a replay) loses the CAS and is treated as reuse —
        // the family is revoked and no second token set is issued,
        // closing the double-issuance window a plain `REPLACE` leaves
        // open between replicas (OAuth 2.1 BCP §4.14.2).
        if !store.rotate_refresh(refresh_token, &expected_token).await? {
            self.revoke_family(store, &refresh_token.id).await;
            return Err(errors::bad_request(
                "refresh token has already been used",
            ));
        }

        Ok(claim)
    }
}

/// [`Grant`](crate::oidc::authorize::Grant) adapter for the
/// refresh-token grant. The legacy `match` arm in
/// `provider::token_handler` is gone; this adapter is what the
/// [`GrantRegistry`](crate::oidc::authorize::GrantRegistry) calls.
pub struct RefreshGrantHandler;

#[async_trait::async_trait]
impl crate::oidc::authorize::Grant for RefreshGrantHandler {
    fn grant_type(&self) -> &'static str {
        crate::oidc::protocol::GRANT_TYPE_REFRESH_TOKEN
    }

    async fn handle(
        &self,
        app: &crate::AppState,
        form: &[u8],
        _headers: &http::HeaderMap,
        _client_ip: std::net::IpAddr,
    ) -> Result<crate::oidc::authorize::TokenResponse> {
        let store: &dyn OIDCStore = &OIDCStoreImpl::new(app.clone());
        let opts: RefreshGrantOptions = crate::oidc::authorize::decode(form)?;
        let grant = RefreshGrant {
            token_creator: &app.access_token,
            absolute_lifetime: chrono::Duration::seconds(
                app.config.absolute_lifetime,
            ),
            valid_if_not_used_for: chrono::Duration::seconds(
                app.config.valid_if_not_used_for,
            ),
            reuse_interval: chrono::Duration::seconds(
                app.config.reuse_interval,
            ),
            rotate_refresh_tokens: app.config.rotate_refresh_tokens,
        };
        let resp = grant.grant(store, &opts).await?;
        Ok(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc::authorize::ClaimRefreshToken;
    use crate::oidc::store::test_util::{MockOidcStore, MockTokenCreator};

    fn live_session() -> refresh_token::RefreshToken {
        let now = Utc::now().naive_utc();
        refresh_token::RefreshToken {
            id: "1".to_owned(),
            client_id: "1".to_owned(),
            scopes: vec!["openid".to_owned()],
            nonce: "n".to_owned(),
            token: "tok-old".to_owned(),
            obsolete_token: String::new(),
            claim: Default::default(),
            created_at: now,
            updated_at: now,
            last_used_at: now,
            revoked_at: None,
        }
    }

    fn options() -> RefreshGrantOptions {
        RefreshGrantOptions {
            refresh_token: serde_json::to_string(&ClaimRefreshToken {
                refresh_id: "1".to_owned(),
                token: "tok-old".to_owned(),
            })
            .unwrap(),
            scope: None,
        }
    }

    fn grant<'a>(
        mint: &'a MockTokenCreator,
    ) -> RefreshGrant<'a, MockTokenCreator> {
        RefreshGrant {
            token_creator: mint,
            absolute_lifetime: Duration::days(7),
            valid_if_not_used_for: Duration::days(60),
            reuse_interval: Duration::zero(),
            rotate_refresh_tokens: true,
        }
    }

    /// A malformed refresh-token envelope is a 400 invalid_request,
    /// not a 500 leaking serde internals — the parse happens before
    /// any store interaction, so the mock needs no expectations.
    #[tokio::test]
    async fn garbage_envelope_is_bad_request() {
        let mint = MockTokenCreator::new();
        let opts = RefreshGrantOptions {
            refresh_token: "not-json-at-all".to_owned(),
            scope: None,
        };
        let err = grant(&mint).grant(&MockOidcStore::new(), &opts).await;
        let err = err.unwrap_err();
        assert!(
            matches!(err, cim_slo::errors::Error::BadRequest { .. }),
            "malformed envelope is invalid_request, not a server fault"
        );
    }

    /// Multi-replica reuse-detect: when the CAS rotation loses (the
    /// row was already rotated by a concurrent grant), the family is
    /// revoked and no new token set is issued.
    #[tokio::test]
    async fn cas_loser_revokes_family_and_never_mints() {
        let mut store = MockOidcStore::new();
        store
            .expect_get_refresh()
            .returning(move |_| Ok(live_session()));
        store.expect_rotate_refresh().returning(|_, _| Ok(false));
        store.expect_revoke_refresh().times(1).returning(|_| Ok(()));

        let mut mint = MockTokenCreator::new();
        mint.expect_token().never();
        mint.expect_token_with_ttl().never();

        let err = grant(&mint)
            .grant(&store, &options())
            .await
            .expect_err("lost CAS must reject the grant");
        assert!(err.to_string().contains("already been used"));
    }

    /// The CAS winner rotates: the expected token passed to the CAS
    /// is the value observed at read time, and tokens are minted with
    /// the fresh refresh value in the response.
    #[tokio::test]
    async fn cas_winner_rotates_and_mints() {
        let mut store = MockOidcStore::new();
        store
            .expect_get_refresh()
            .returning(move |_| Ok(live_session()));
        store.expect_rotate_refresh().returning(|rt, expected| {
            assert_eq!(expected, "tok-old");
            assert_ne!(rt.token, "tok-old", "winner must rotate the value");
            // The rotated-away half is stored as its SHA-256 digest
            // (SEC-01); the legacy plaintext still verifies via the
            // dual-mode matcher until the next rotation.
            assert_eq!(
                rt.obsolete_token,
                cim_storage::hash_refresh_token("tok-old")
            );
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
            .expect("CAS winner mints");
        let new_value: ClaimRefreshToken =
            serde_json::from_str(resp.refresh_token.as_deref().unwrap())
                .unwrap();
        assert_eq!(new_value.refresh_id, "1");
        assert_ne!(new_value.token, "tok-old");
    }

    /// A session that already rotated once: live `tok-new`,
    /// `obsolete_token = tok-old`.
    fn rotated_session() -> refresh_token::RefreshToken {
        let mut rt = live_session();
        rt.token = "tok-new".to_owned();
        rt.obsolete_token = "tok-old".to_owned();
        rt
    }

    /// OAuth 2.1 BCP §4.14.3: a rotated-away token presented outside
    /// the reuse window is a replay — the WHOLE family is revoked and
    /// no token set is minted. (The possession gate admits the
    /// obsolete half precisely so this policy is reachable.)
    #[tokio::test]
    async fn obsolete_replay_outside_window_revokes_family() {
        let mut store = MockOidcStore::new();
        store
            .expect_get_refresh()
            .returning(move |_| Ok(rotated_session()));
        store.expect_revoke_refresh().times(1).returning(|_| Ok(()));
        store.expect_rotate_refresh().never();

        let mut mint = MockTokenCreator::new();
        mint.expect_token().never();
        mint.expect_token_with_ttl().never();

        let mut g = grant(&mint);
        g.reuse_interval = Duration::zero();
        let err = g
            .grant(&store, &options())
            .await
            .expect_err("replay outside the window must revoke the family");
        assert!(err.to_string().contains("already been used"));
    }

    /// Inside the reuse window a duplicate presentation of the
    /// rotated-away value is tolerated (network retries): the
    /// envelope is promoted back to the live token value and the
    /// session survives untouched — no new rotation, no revocation.
    #[tokio::test]
    async fn obsolete_replay_inside_window_promotes_to_live() {
        let mut store = MockOidcStore::new();
        store
            .expect_get_refresh()
            .returning(move |_| Ok(rotated_session()));
        store.expect_rotate_refresh().returning(|rt, expected| {
            assert_eq!(expected, "tok-new");
            assert_eq!(rt.token, "tok-new", "promotion keeps the live value");
            Ok(true)
        });
        store.expect_revoke_refresh().never();

        let mut mint = MockTokenCreator::new();
        mint.expect_token()
            .times(2)
            .returning(|_| Ok(("access-token".to_owned(), 3600)));
        mint.expect_token_with_ttl().never();

        let mut g = grant(&mint);
        g.reuse_interval = Duration::minutes(1);
        let resp = g
            .grant(&store, &options())
            .await
            .expect("replay inside the window is tolerated");
        let new_value: ClaimRefreshToken =
            serde_json::from_str(resp.refresh_token.as_deref().unwrap())
                .unwrap();
        assert_eq!(new_value.token, "tok-new", "envelope promoted to live");
    }
}
