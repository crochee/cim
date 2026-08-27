use serde::Deserialize;

use cim_slo::{errors, Result};
use cim_storage::{AccountImpl, RevocationImpl};

use crate::oidc::token::{self, Token};

pub const TOKEN_TYPE_JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
pub const TOKEN_TYPE_ACCESS_TOKEN: &str =
    "urn:ietf:params:oauth:token-type:access_token";

#[derive(Debug, Deserialize)]
pub struct ExchangeGrantOpts {
    /// The JWT to exchange (RFC 8693 `subject_token`).
    pub subject_token: String,
    #[serde(default)]
    pub subject_token_type: Option<String>,
    #[serde(default)]
    pub requested_token_type: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    /// Space- or comma-separated account ids to restrict the new token
    /// to (subtrees).
    #[serde(default)]
    pub account: Option<String>,
    /// Space- or comma-separated `resource:action1,actionN` permission
    /// patterns to restrict the new token to. Note the actions inside
    /// one permission use commas, so separate permissions with spaces.
    #[serde(default)]
    pub permission: Option<String>,
    /// Requested lifetime; capped at the subject token's remaining life.
    #[serde(default)]
    pub duration_seconds: Option<i64>,
}

fn split_list(value: &Option<String>, seps: &[char]) -> Vec<String> {
    value
        .as_deref()
        .map(|v| {
            v.split(seps)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// RFC 8693 token exchange with a3s restricted-token semantics: mints a
/// new JWT for the same subject that can only be *more* restricted than
/// the subject token — narrower account subtree, narrower permissions and
/// a shorter life. No refresh token is issued for exchanged tokens.
pub struct ExchangeGrant<'a, T, R, A> {
    pub token_creator: &'a T,
    pub revocation_store: &'a R,
    pub account_store: &'a A,
    pub default_ttl: i64,
}

impl<T, R, A> ExchangeGrant<'_, T, R, A>
where
    T: Token + Sync,
    R: RevocationCheck + Sync,
    A: AccountChain + Sync,
{
    pub async fn grant(
        &self,
        opts: &ExchangeGrantOpts,
    ) -> Result<token::TokenResponse> {
        if let Some(v) = &opts.subject_token_type {
            if v.ne(TOKEN_TYPE_JWT) && v.ne(TOKEN_TYPE_ACCESS_TOKEN) {
                return Err(errors::bad_request(
                    "unsupported subject_token_type, only JWT is supported",
                ));
            }
        }
        if let Some(v) = &opts.requested_token_type {
            if v.ne(TOKEN_TYPE_JWT) && v.ne(TOKEN_TYPE_ACCESS_TOKEN) {
                return Err(errors::bad_request(
                    "unsupported requested_token_type, only JWT is supported",
                ));
            }
        }
        let now = chrono::Utc::now().timestamp();
        let parent = self.token_creator.verify(&opts.subject_token).await?;
        if parent.exp <= now {
            return Err(errors::unauthorized());
        }
        if self.revocation_store.check(&parent.jti, now).await? {
            return Err(errors::forbidden("token has been revoked"));
        }
        // Exchange narrows an existing token. The subject token MUST
        // already carry a restriction — otherwise the call is a way
        // to mint a fresh JWT with a new `jti` (sidestepping the old
        // token's revocation status) without actually narrowing
        // anything. Restricted tokens are the only kind worth
        // exchanging; the new token inherits `accounts`/`permissions`
        // from the parent when the caller doesn't override.
        if parent.restriction.is_none() {
            return Err(errors::forbidden(
                "token exchange requires the subject token to carry \
                 an STS restriction",
            ));
        }

        let parent_accounts = parent
            .restriction
            .as_ref()
            .map(|r| r.accounts.clone())
            .unwrap_or_default();
        let mut accounts = split_list(&opts.account, &[' ', ',']);
        if accounts.is_empty() {
            accounts = parent_accounts.clone();
        }
        for account_id in accounts.iter() {
            let chain = self.account_store.chain(account_id).await?;
            if chain.is_empty() {
                return Err(errors::not_found("unknown account"));
            }
            if !parent_accounts.is_empty()
                && !parent_accounts.iter().any(|p| chain.contains(p))
            {
                return Err(errors::forbidden(
                    "requested account is outside the subject token scope",
                ));
            }
        }
        let mut permissions = split_list(&opts.permission, &[' ']);
        if permissions.is_empty() {
            permissions = parent
                .restriction
                .as_ref()
                .map(|r| r.permissions.clone())
                .unwrap_or_default();
        }

        let restriction = (!accounts.is_empty() || !permissions.is_empty())
            .then_some(token::Restriction {
                accounts,
                permissions,
            });

        // The new token may never outlive the subject token.
        let remaining = parent.exp - now;
        let ttl = opts
            .duration_seconds
            .unwrap_or(self.default_ttl)
            .min(remaining)
            .max(1);
        let mut claims = token::Claims {
            act: Some(parent.claim.sub.clone()),
            client_id: parent.client_id.clone(),
            aud: opts.audience.clone().unwrap_or(parent.aud.clone()),
            restriction,
            // fresh identity for the new token: revoking the child must
            // never revoke the subject token
            jti: String::new(),
            ..parent.clone()
        };
        claims.nbf = now;
        let (access_token, _exp) =
            self.token_creator.token_with_ttl(&claims, ttl).await?;

        Ok(token::TokenResponse {
            access_token,
            token_type: "bearer".to_owned(),
            expires_in: Some(ttl),
            refresh_token: None,
            id_token: None,
            scopes: None,
            issued_token_type: Some(TOKEN_TYPE_JWT.to_owned()),
        })
    }
}

/// Revocation check seam so the grant stays unit-testable.
#[async_trait::async_trait]
pub trait RevocationCheck {
    /// Ok(true) when the token id has an active revocation.
    async fn check(&self, jti: &str, now: i64) -> Result<bool>;
}

#[async_trait::async_trait]
impl RevocationCheck for RevocationImpl {
    async fn check(&self, jti: &str, now: i64) -> Result<bool> {
        self.is_revoked(jti, now).await
    }
}

/// Account chain seam.
#[async_trait::async_trait]
pub trait AccountChain {
    async fn chain(&self, account_id: &str) -> Result<Vec<String>>;
}

#[async_trait::async_trait]
impl AccountChain for AccountImpl {
    async fn chain(&self, account_id: &str) -> Result<Vec<String>> {
        AccountImpl::chain(self, account_id).await
    }
}
