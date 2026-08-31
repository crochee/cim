//! Token issuance — the shapes and helpers every grant shares.
//!
//! The wire vocabulary of a `/token` response ([`TokenResponse`], the
//! claims both token kinds carry, the refresh-token envelope), the
//! [`Token`] trait the signing core ([`crate::oidc::tokenx`])
//! implements, and the two mint helpers every user-session grant
//! (authorization_code, password, refresh_token) used to hand-roll:
//!
//! - [`mint_user_tokens`] — access token first, then the id_token
//!   whose `at_hash` binds it (OIDC Core §3.1.3.7 / RFC 7519 §3.1.6);
//! - [`issue_refresh_session`] — a fresh rotating session, minted
//!   only when the granted scopes include `offline_access`.
//!
//! [`audience_for`] and [`valid_scope`](crate::oidc::authorize::valid_scope)
//! are the audience / scope semantics of this same vocabulary.

use async_trait::async_trait;
use base64::engine::{general_purpose, Engine};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use cim_slo::{errors, next_id, Result};
use cim_storage::{refresh_token, Claim, Interface};

/// The audience for tokens issued to the self provider row. With the
/// client registry retired the relying party of record is cim itself,
/// so the audience is its id (or the canonical name as a fallback).
/// Single string — RFC 7519 §4.1.3 single-aud form, which is all the
/// OP ever mints.
pub fn audience_for(provider_id: &str) -> String {
    if provider_id.is_empty() {
        crate::oidc::SELF_PROVIDER_NAME.to_owned()
    } else {
        provider_id.to_owned()
    }
}

/// Validate a scope set: `openid` is mandatory, every other scope must
/// be one the OP recognises. The cross-client audience scopes
/// (`audience:server:client_id:`) died with the client registry.
///
/// This only checks scope *names* — audience construction lives in
/// [`audience_for`], so callers never need to derive one from the
/// other.
pub fn valid_scope(scopes: &[String]) -> Result<()> {
    let mut has_open_id_scope = false;
    let mut unrecognized = Vec::new();
    for scope in scopes {
        match scope.as_str() {
            crate::oidc::protocol::SCOPE_OPENID => has_open_id_scope = true,
            crate::oidc::protocol::SCOPE_OFFLINE_ACCESS
            | crate::oidc::protocol::SCOPE_EMAIL
            | crate::oidc::protocol::SCOPE_PROFILE
            | crate::oidc::protocol::SCOPE_PHONE
            | crate::oidc::protocol::SCOPE_ADDRESS
            | crate::oidc::protocol::SCOPE_GROUPS
            | crate::oidc::protocol::SCOPE_FEDERATED_ID => {}
            _ => unrecognized.push(scope.clone()),
        }
    }
    if !has_open_id_scope {
        return Err(errors::bad_request(
            r#"Missing required scope(s) ["openid"]."#,
        ));
    }
    if !unrecognized.is_empty() {
        return Err(errors::bad_request(&format!(
            r#"Unrecognized scope(s) {:?}"#,
            unrecognized
        )));
    }
    Ok(())
}

#[async_trait]
pub trait Token {
    async fn token(&self, claims: &Claims) -> Result<(String, i64)>;
    /// Like [`Token::token`] but with an explicit lifetime in seconds
    /// (STS exchange caps tokens at the subject token's remaining life).
    /// No default: silently ignoring `ttl_sec` would mint tokens with
    /// the wrong lifetime.
    async fn token_with_ttl(
        &self,
        claims: &Claims,
        ttl_sec: i64,
    ) -> Result<(String, i64)>;
}

/// Hard restrictions carried by STS-exchanged tokens (a3s restricted
/// tokens). Restrictions only ever narrow what the subject could do:
/// normal policy evaluation still applies on top of them.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Restriction {
    /// Token is only valid inside these account subtrees (account ids).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<String>,
    /// Allowed `resource:action1,actionN` patterns, e.g.
    /// `crn:iam:user:get,update` or `crn:iam:*:*`. Empty = no narrowing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
}

/// JWT claims shared by access and id tokens. The OIDC `nonce`,
/// `aud`, `iss` and `at_hash` claims are exposed as proper fields so
/// RP code can verify them without re-parsing custom JSON.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Claims {
    /// Audience — single string per RFC 7519 §4.1.3 (single-aud form).
    pub aud: String,
    /// Issued at (UTC timestamp).
    pub iat: i64,
    /// Required — expiration time (UTC timestamp).
    pub exp: i64,
    /// Not before (UTC timestamp).
    pub nbf: i64,
    /// Issuer — the OP URL.
    pub iss: String,

    /// Unique token id, used for STS revocation.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub jti: String,

    /// Present when the token identifies an OAuth client (service
    /// principal) instead of a user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,

    /// OIDC nonce — emitted only on id_tokens; RP verifies it
    /// against the original `/authorize` request's `nonce`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,

    /// Granted scope set as a space-separated string (RFC 9068 §2
    /// access-token `scope` claim). Carried by access tokens so
    /// resource servers (/userinfo) can enforce OIDC Core §5.4
    /// claim-scope mapping; omitted from id_tokens.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scope: String,

    /// `at_hash` — base64url(SHA256(access_token)[..16]). Emitted on
    /// id_tokens per OIDC Core §3.1.3.7 / RFC 7519 §3.1.6. The full
    /// hash bytes are stored as a base64url string on the claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_hash: Option<String>,

    /// Roles granted directly by the token (federation / STS); resolved
    /// by the PDP without a principal lookup.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// Actor chain (RFC 8693 `act`): set on exchanged tokens to the
    /// subject that requested the exchange.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<String>,

    /// STS restrictions (see [`Restriction`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restriction: Option<Restriction>,

    #[serde(flatten)]
    pub claim: Claim,
}

#[derive(Debug, Clone, Deserialize, Default, Serialize)]
pub struct ClaimRefreshToken {
    pub refresh_id: String,
    pub token: String,
}

/// Token endpoint response (RFC 6749 §5.1, OIDC Core §3.1.3.2).
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    /// Seconds until expiry (RFC 6749 §5.1 requires it).
    pub expires_in: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
}

#[derive(Debug, Clone)]
pub struct RefreshTokenHandler<'a, R> {
    pub refresh_token_store: &'a R,
}

impl<R> RefreshTokenHandler<'_, R>
where
    R: Interface<T = refresh_token::RefreshToken>,
{
    /// Mint a fresh refresh-token row and return the opaque envelope
    /// (`ClaimRefreshToken` JSON) the OP returns from the grants. The
    /// `refresh_token` row is the single source of truth for the
    /// session — no auxiliary bookkeeping table is touched (the
    /// earlier `offline_session` map was dropped as duplicative).
    pub async fn handle(
        &self,
        scopes: Vec<String>,
        client_id: &str,
        nonce: &str,
        claim: &Claim,
    ) -> Result<String> {
        // The client keeps the plaintext UUID; only its SHA-256 digest
        // is persisted, so a database leak never yields a usable
        // refresh credential (SEC-01). The grant later verifies via
        // the dual-mode `refresh_token_matches` helper, which also
        // accepts legacy plaintext rows until they are rotated.
        let token_value = uuid::Uuid::new_v4().to_string();
        let refresh_token = refresh_token::RefreshToken {
            id: next_id().map_err(errors::any)?.to_string(),
            client_id: client_id.to_string(),
            scopes: scopes.clone(),
            nonce: nonce.to_string(),
            token: cim_storage::hash_refresh_token(&token_value),
            claim: claim.clone(),
            last_used_at: Utc::now().naive_utc(),
            ..Default::default()
        };
        let refresh_token_value = serde_json::to_string(&ClaimRefreshToken {
            refresh_id: refresh_token.id.clone(),
            token: token_value,
        })
        .map_err(errors::any)?;

        self.refresh_token_store.create(&refresh_token).await?;
        Ok(refresh_token_value)
    }
}

/// RFC 7519 §3.1.6 / OIDC Core §3.1.3.7: `at_hash` is the
/// base64url-encoded leftmost 128 bits of SHA-256(access_token).
pub(crate) fn at_hash_for(access_token: &str) -> String {
    let digest = Sha256::digest(access_token.as_bytes());
    general_purpose::URL_SAFE_NO_PAD.encode(&digest[..16])
}

/// One minted user token pair: the access token plus the id_token
/// whose `at_hash` binds it.
#[derive(Debug)]
pub(crate) struct MintedTokens {
    pub access_token: String,
    pub id_token: String,
    pub expires_in: i64,
}

/// Mint cim's user token pair. The order is load-bearing (OIDC Core
/// §3.1.3.7 / RFC 7519 §3.1.6): the access token comes first, the
/// id_token's `at_hash` is derived from it, then the id_token is
/// minted with the hash claim. Every grant that produces a user
/// session (authorization_code, password, refresh_token) shares this
/// one path — the three grants used to hand-roll the same five lines.
pub(crate) async fn mint_user_tokens<T: Token + ?Sized>(
    token_creator: &T,
    claim: &Claim,
    client_id: &str,
    nonce: Option<&str>,
    scopes: &[String],
) -> Result<MintedTokens> {
    let base_claims = Claims {
        // OIDC Core §5.4: a granted scope releases only the claims it
        // names — ungranted profile/email/phone/address fields are
        // withheld from BOTH tokens. `sub` always stays.
        claim: filter_claim_by_scope(claim, scopes),
        nonce: nonce.map(str::to_owned),
        aud: audience_for(client_id),
        scope: scopes.join(" "),
        ..Default::default()
    };
    let (access_token, _) = token_creator.token(&base_claims).await?;
    let at_hash = at_hash_for(&access_token);
    let mut id_claims = base_claims.clone();
    // The granted-scope list is an access-token concern (RFC 9068
    // §2); the id_token carries the OIDC Core identity claims only.
    id_claims.scope = String::new();
    id_claims.at_hash = Some(at_hash);
    let (id_token, expires_in) = token_creator.token(&id_claims).await?;
    Ok(MintedTokens {
        access_token,
        id_token,
        expires_in,
    })
}

/// OIDC Core §5.4 claim-scope mapping: clone the identity claim and
/// withhold every field whose scope was not granted. `sub` is always
/// released; profile / email / phone / address each unlock their
/// claim family. (Groups are not part of the stored claim — the
/// /userinfo handler gates its membership query on the `groups`
/// scope separately.)
pub(crate) fn filter_claim_by_scope(claim: &Claim, scopes: &[String]) -> Claim {
    let mut filtered = claim.clone();
    let granted = |scope: &str| scopes.iter().any(|s| s == scope);
    let opts = &mut filtered.opts;
    if !granted(crate::oidc::protocol::SCOPE_PROFILE) {
        opts.name = None;
        opts.given_name = None;
        opts.family_name = None;
        opts.middle_name = None;
        opts.nickname = None;
        opts.preferred_username = None;
        opts.profile = None;
        opts.picture = None;
        opts.website = None;
        opts.gender = None;
        opts.birthdate = None;
        opts.zoneinfo = None;
        opts.locale = None;
    }
    if !granted(crate::oidc::protocol::SCOPE_EMAIL) {
        opts.email = None;
        opts.email_verified = None;
    }
    if !granted(crate::oidc::protocol::SCOPE_PHONE) {
        opts.phone_number = None;
        opts.phone_number_verified = None;
    }
    if !granted(crate::oidc::protocol::SCOPE_ADDRESS) {
        opts.address = None;
    }
    filtered
}

/// Create a fresh refresh-token session when `offline_access` was
/// granted, returning the opaque envelope for the `/token` response.
/// Grants without `offline_access` get `None` and never touch the
/// refresh store.
pub(crate) async fn issue_refresh_session<R>(
    refresh_token_store: &R,
    client_id: &str,
    claim: &Claim,
    scopes: &[String],
    nonce: &str,
) -> Result<Option<String>>
where
    R: Interface<T = refresh_token::RefreshToken>,
{
    if !scopes.contains(&crate::oidc::protocol::SCOPE_OFFLINE_ACCESS.to_owned())
    {
        return Ok(None);
    }
    let handler = RefreshTokenHandler {
        refresh_token_store,
    };
    Ok(Some(
        handler
            .handle(scopes.to_vec(), client_id, nonce, claim)
            .await?,
    ))
}
