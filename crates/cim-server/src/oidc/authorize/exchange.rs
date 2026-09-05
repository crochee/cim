//! RFC 8693 token-exchange grant — cross-account role assumption.
//!
//! The "cloud AssumeRole" surface: a caller holding a live cim access
//! token exchanges it for a NEW token scoped to a role in another
//! account. The minted token carries the assumed role (`roles`), an
//! account subtree restriction (`restriction.accounts` = the target
//! role's owning account) and a TTL capped at the subject token's
//! remaining life — the same envelope the jwt-bearer federation
//! session uses, so every downstream gate (Info extractor's federated
//! branch, account-list subtree filtering, `/authz` check) enforces
//! it with zero new code.
//!
//! The trust statement is a policy on the TARGET role: a statement
//! with `action = sts:AssumeRole` bound to the role via
//! `role_policy_binding`, evaluated by the same PDP as every other
//! authorization decision. The statement's `subjects` regex narrows
//! WHO may assume the role (default `["<.+>"]` = any authenticated
//! principal); `resources` matches `crn:iam:role:{id}`.
//!
//! Guards:
//! - the subject token must be a valid cim token (aud + signature);
//! - a restriction-carrying subject token cannot exchange — that
//!   would let a scoped token widen itself;
//! - the target role must exist and its policy set must Allow
//!   `sts:AssumeRole` for the subject;
//! - only `access_token` is accepted as subject / issued token type
//!   (RFC 8693 §2.1); other types are rejected, never silently
//!   minted.
//!
//! No `actor_token` is accepted (RFC 8693 §2.1): the exchanging
//! principal and the subject are the same party, so the minted token
//! keeps the subject's `sub` and carries no `act`.

use std::collections::HashSet;

use async_trait::async_trait;
use chrono::Utc;
use http::HeaderMap;
use serde::Deserialize;

use cim_slo::{errors, Result};
use cim_storage::{role::Role, Interface};

use crate::oidc::authorize::{
    audience_for, decode, Claims, Grant, Restriction, Token, TokenResponse,
};
use crate::oidc::protocol::{
    GRANT_TYPE_TOKEN_EXCHANGE, TOKEN_TYPE_ACCESS_TOKEN,
};
use crate::oidc::store::{OIDCStore, OIDCStoreImpl};
use crate::AppState;

/// RFC 8693 §2.1 token-exchange request. Only the fields the OP
/// understands are decoded; an unsupported optional (e.g.
/// `actor_token`) is rejected as an unknown parameter rather than
/// silently ignored.
#[derive(Debug, Deserialize)]
pub struct ExchangeOpts {
    /// The credential being exchanged — a live cim access token.
    pub subject_token: String,
    /// `urn:ietf:params:oauth:token-type:access_token` — the only
    /// token type the OP accepts as a subject.
    pub subject_token_type: String,
    /// The target role id the subject wants to assume (the `audience`
    /// of the exchange). The role's policy set must Allow
    /// `sts:AssumeRole`.
    pub audience: String,
    /// The issued token type (OPTIONAL). Only `access_token` is
    /// accepted; any other requested type is rejected.
    #[serde(default)]
    pub requested_token_type: Option<String>,
}

/// The resource identifier of a role in the PDP — what an
/// `sts:AssumeRole` statement's `resources` matches against.
pub(crate) fn role_resource(role_id: &str) -> String {
    format!("crn:iam:role:{role_id}")
}

/// Cap an exchanged token's TTL at the subject token's remaining
/// life (RFC 8693 §3: the issued token must not outlive the subject
/// token). `sts_ttl` is the upper bound; a non-positive remainder is
/// 0 so callers reject a dead subject.
pub(crate) fn cap_ttl(subject_exp: i64, now: i64, sts_ttl: i64) -> i64 {
    let remaining = subject_exp - now;
    if remaining <= 0 {
        0
    } else {
        remaining.min(sts_ttl)
    }
}

/// RFC 8693 §2.1: `subject_token_type` / `requested_token_type` —
/// only access tokens are exchanged.
fn accepts_token_type(ty: &str) -> bool {
    ty == TOKEN_TYPE_ACCESS_TOKEN
}

/// The token-exchange flow, run by [`ExchangeGrantHandler`]. Kept
/// outside the trait impl so the unit tests can drive it with a
/// plain [`AppState`] mock-free path split into pure helpers.
pub struct TokenExchange<'a> {
    pub app: &'a AppState,
}

impl TokenExchange<'_> {
    pub async fn grant(&self, opts: &ExchangeOpts) -> Result<TokenResponse> {
        if !accepts_token_type(&opts.subject_token_type) {
            return Err(errors::bad_request(&format!(
                "unsupported subject_token_type: {}",
                opts.subject_token_type
            )));
        }
        if let Some(requested) = opts.requested_token_type.as_deref() {
            if !accepts_token_type(requested) {
                return Err(errors::bad_request(&format!(
                    "unsupported requested_token_type: {requested}"
                )));
            }
        }

        let store = OIDCStoreImpl::new(self.app.clone());
        let aud: HashSet<String> =
            std::iter::once(store.self_provider_id().await?).collect();
        let subject_claims = self
            .app
            .access_token
            .verify_aud(&opts.subject_token, &aud)
            .await
            .map_err(|_| errors::unauthorized())?;

        // A scoped token cannot exchange: the issued token would
        // otherwise be free to widen the subtree it is confined to.
        if subject_claims.restriction.is_some() {
            return Err(errors::forbidden(
                "a restricted token cannot be exchanged",
            ));
        }

        // Resolve the target role and its owning account.
        let mut role = Role {
            id: opts.audience.clone(),
            ..Default::default()
        };
        if let Err(err) = self.app.store.role.get(&mut role).await {
            tracing::debug!(%err, role = %opts.audience, "exchange target role lookup failed");
            return Err(errors::bad_request("unknown target role"));
        }

        // Trust gate: the target role's policy set must Allow
        // `sts:AssumeRole` for the subject (same PDP, same tables as
        // every other decision — only the request context differs).
        let statements =
            self.app.store.policy.statements_for_role(&role.id).await?;
        let req = cim_pim::Request {
            resource: role_resource(&role.id),
            action: crate::oidc::protocol::ACTION_ASSUME_ROLE.to_owned(),
            subject: subject_claims.claim.sub.clone(),
            context: Default::default(),
        };
        if let Err(err) = self.app.matcher.is_allow(&statements, &req) {
            crate::services::audit::record_token_grant(
                self.app,
                GRANT_TYPE_TOKEN_EXCHANGE,
                &subject_claims.claim.sub,
                role.account_id.as_deref(),
                false,
            )
            .await;
            return Err(errors::forbidden(&err.to_string()));
        }

        let ttl = cap_ttl(
            subject_claims.exp,
            Utc::now().timestamp(),
            self.app.config.sts_ttl,
        );
        if ttl <= 0 {
            return Err(errors::bad_request("subject token has expired"));
        }

        let claims = Claims {
            claim: cim_storage::Claim {
                sub: subject_claims.claim.sub.clone(),
                ..Default::default()
            },
            aud: audience_for(&store.self_provider_id().await?),
            roles: vec![role.id.clone()],
            restriction: Some(Restriction {
                // A platform-global role carries no subtree
                // confinement (empty accounts = unrestricted); an
                // account role confines the token to its account.
                accounts: role
                    .account_id
                    .clone()
                    .map(|account| vec![account])
                    .unwrap_or_default(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (access_token, expires_in) =
            self.app.access_token.token_with_ttl(&claims, ttl).await?;

        crate::services::audit::record_token_grant(
            self.app,
            GRANT_TYPE_TOKEN_EXCHANGE,
            &subject_claims.claim.sub,
            role.account_id.as_deref(),
            true,
        )
        .await;

        Ok(TokenResponse {
            access_token,
            token_type: "bearer".to_owned(),
            expires_in,
            ..Default::default()
        })
    }
}

/// [`Grant`](crate::oidc::authorize::Grant) adapter — registered in
/// the standard registry under the RFC 8693 grant type, dispatched
/// from `/token` like every other grant.
pub struct ExchangeGrantHandler;

#[async_trait]
impl Grant for ExchangeGrantHandler {
    fn grant_type(&self) -> &'static str {
        GRANT_TYPE_TOKEN_EXCHANGE
    }

    async fn handle(
        &self,
        app: &AppState,
        form: &[u8],
        _headers: &HeaderMap,
        _client_ip: std::net::IpAddr,
    ) -> Result<TokenResponse> {
        let opts: ExchangeOpts = decode(form)?;
        TokenExchange { app }.grant(&opts).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_ttl_uses_the_subject_remaining_life_when_shorter() {
        // sts_ttl (15 min) is longer than the subject's remaining 5
        // minutes → the exchange must cap at 300.
        let now = 1_700_000_000;
        assert_eq!(cap_ttl(now + 300, now, 900), 300);
    }

    #[test]
    fn cap_ttl_uses_sts_ttl_when_the_subject_outlives_it() {
        let now = 1_700_000_000;
        assert_eq!(cap_ttl(now + 3600, now, 900), 900);
    }

    #[test]
    fn cap_ttl_is_zero_for_a_dead_subject() {
        let now = 1_700_000_000;
        assert_eq!(cap_ttl(now, now, 900), 0);
        assert_eq!(cap_ttl(now - 10, now, 900), 0);
    }

    #[test]
    fn role_resource_is_stable() {
        assert_eq!(role_resource("42"), "crn:iam:role:42");
    }

    #[test]
    fn only_access_token_type_is_accepted() {
        assert!(accepts_token_type(TOKEN_TYPE_ACCESS_TOKEN));
        assert!(!accepts_token_type(
            "urn:ietf:params:oauth:token-type:refresh_token"
        ));
        assert!(!accepts_token_type(""));
    }
}
