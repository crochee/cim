use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;

use cim_slo::{errors, Result};
use cim_storage::{refresh_token, Interface};

use crate::oidc::provider::valid_scope;
use crate::oidc::store::OIDCStore;
use crate::oidc::token;

#[derive(Debug, Deserialize)]
pub struct RefreshGrantOptions {
    pub refresh_token: String,
    /// RFC 6749 §6: optional; absent means "keep the originally
    /// granted scopes".
    #[serde(default)]
    pub scope: Option<String>,
}

pub struct RefreshGrant<'a, R, T> {
    pub refresh_store: &'a R,
    pub token_creator: &'a T,
    pub absolute_lifetime: Duration,
    pub valid_if_not_used_for: Duration,
    pub reuse_interval: Duration,
    pub rotate_refresh_tokens: bool,
}

impl<R, T> RefreshGrant<'_, R, T>
where
    R: Interface<T = refresh_token::RefreshToken>,
    T: token::Token,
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
    ) -> Result<token::TokenResponse> {
        let mut claim_refresh_token: token::ClaimRefreshToken =
            serde_json::from_str(&opts.refresh_token).map_err(errors::any)?;
        let mut refresh_token =
            store.get_refresh(&claim_refresh_token.refresh_id).await?;
        if refresh_token.token != claim_refresh_token.token {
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

        valid_scope(&scopes).await?;

        let audience =
            crate::oidc::provider::audience_for(&refresh_token.client_id);
        let aud = audience.first().cloned().unwrap_or_default();
        let claim = refresh_token.claim.clone();
        let identity = self
            .update_refresh_token(
                store,
                &mut claim_refresh_token,
                &mut refresh_token,
            )
            .await?;
        let refresh_token_value =
            serde_json::to_string(&claim_refresh_token).map_err(errors::any)?;

        let mut base_claims = token::Claims {
            claim: identity.claim,
            nonce: Some(refresh_token.nonce.clone()),
            aud,
            ..Default::default()
        };
        // Mint the access token first so we can compute `at_hash` for
        // the id_token per OIDC Core §3.1.3.7 / RFC 7519 §3.1.6.
        let (access_token, _) = self.token_creator.token(&base_claims).await?;
        let at_hash = super::code::at_hash_for(&access_token);
        base_claims.at_hash = Some(at_hash);
        let (id_token, expires_in) =
            self.token_creator.token(&base_claims).await?;

        let _ = claim;

        Ok(token::TokenResponse {
            access_token,
            token_type: "bearer".to_owned(),
            expires_in: Some(expires_in),
            refresh_token: Some(refresh_token_value),
            id_token: Some(id_token),
            scopes: Some(scopes),
            issued_token_type: None,
        })
    }

    async fn update_refresh_token(
        &self,
        store: &dyn OIDCStore,
        claim_refresh_token: &mut token::ClaimRefreshToken,
        refresh_token: &mut refresh_token::RefreshToken,
    ) -> Result<token::Claims> {
        let claim = refresh_token.claim.clone();
        let now = self.now();
        let reused_allow =
            self.allow_reused(refresh_token.last_used_at.and_utc());
        let rotates = self.rotate_refresh_tokens;
        let mut last_used = now;
        if rotates && reused_allow {
            let matches = refresh_token.token == claim_refresh_token.token
                || refresh_token.obsolete_token == claim_refresh_token.token;
            if !matches {
                self.revoke_family(store, &refresh_token.id).await;
                return Err(errors::bad_request(
                    "refresh token has already been used",
                ));
            }
            if refresh_token.obsolete_token == claim_refresh_token.token {
                claim_refresh_token.token = refresh_token.token.clone();
            }
            last_used = refresh_token.last_used_at.and_utc();
        } else if rotates {
            if refresh_token.token != claim_refresh_token.token {
                self.revoke_family(store, &refresh_token.id).await;
                return Err(errors::bad_request(
                    "refresh token has already been used",
                ));
            }
            // Stamp `obsolete_token` only AFTER the compare passes —
            // otherwise a benign double-submit mutates the column
            // before the rotation logic sees it.
            refresh_token.obsolete_token = refresh_token.token.clone();
            claim_refresh_token.token = uuid::Uuid::new_v4().to_string();
        }
        refresh_token.token = claim_refresh_token.token.clone();
        refresh_token.last_used_at = last_used.naive_utc();
        refresh_token.claim = claim.clone();
        self.refresh_store.put(refresh_token).await?;

        Ok(token::Claims {
            claim,
            ..Default::default()
        })
    }
}

/// [`Grant`](crate::oidc::token::grant::Grant) adapter for the
/// refresh-token grant. The legacy `match` arm in
/// `provider::token_handler` is gone; this adapter is what the
/// [`GrantRegistry`](crate::oidc::token::grant::GrantRegistry) calls.
pub struct RefreshGrantHandler;

#[async_trait::async_trait]
impl crate::oidc::token::grant::Grant for RefreshGrantHandler {
    fn grant_type(&self) -> &'static str {
        crate::oidc::protocol::GRANT_TYPE_REFRESH_TOKEN
    }

    async fn handle(
        &self,
        app: &crate::AppState,
        store: &dyn OIDCStore,
        form: &[u8],
        _headers: &http::HeaderMap,
    ) -> Result<crate::oidc::token::grant::GrantOutcome> {
        let opts: RefreshGrantOptions =
            crate::oidc::token::grant::decode(form)?;
        let grant = RefreshGrant {
            refresh_store: &app.store.refresh,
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
        Ok(crate::oidc::token::grant::GrantOutcome::Token(resp))
    }
}
