use std::collections::HashSet;

use axum::Json;
use axum_extra::{
    headers::{authorization::Bearer, Authorization},
    TypedHeader,
};
use serde::Serialize;

use crate::error::Result;
use crate::oidc::authorize::Claims;
use crate::oidc::store::OIDCStore;
use crate::AppState;

/// Whitelisted userinfo payload. Returning the full [`Claims`] shape
/// would leak `access_token`, `nonce`, `iat`/`exp` and other
/// non-OIDC fields into the wire response — restrict to the
/// OIDC-defined identity claims so callers see exactly what the
/// discovery document advertises.
#[derive(Debug, Serialize)]
pub struct UserInfo {
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
}

impl From<Claims> for UserInfo {
    fn from(claims: Claims) -> Self {
        Self {
            sub: claims.claim.sub.clone(),
            name: claims.claim.opts.name.clone(),
            email: claims.claim.opts.email.clone(),
            email_verified: claims.claim.opts.email_verified,
            picture: claims.claim.opts.picture.clone(),
            locale: claims.claim.opts.locale.clone(),
            preferred_username: claims.claim.opts.preferred_username.clone(),
        }
    }
}

pub(crate) async fn userinfo(
    app: AppState,
    TypedHeader(info): TypedHeader<Authorization<Bearer>>,
) -> Result<Json<UserInfo>> {
    // The self provider row is the audience every code-grant token is
    // minted for. It is served from the process-local TTL cache (see
    // `crate::app::SELF_PROVIDER_ID_CACHE_TTL`) — the store read
    // happens at most once per TTL per replica.
    let store = crate::oidc::store::OIDCStoreImpl::new(app.clone());
    let aud: HashSet<String> =
        std::iter::once(store.self_provider_id().await?).collect();
    let claims = app.access_token.verify_aud(info.token(), &aud).await?;
    Ok(Json(claims.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cim_storage::Claim;

    #[test]
    fn userinfo_drops_internal_claims() {
        let claims = Claims {
            aud: "cim".into(),
            iat: 1,
            exp: 2,
            nbf: 3,
            iss: "http://x".into(),
            jti: "j".into(),
            client_id: Some("svc".into()),
            roles: vec!["admin".into()],
            act: Some("alice".into()),
            restriction: None,
            nonce: Some("leaked-nonce".into()),
            at_hash: Some("h".into()),
            claim: Claim {
                sub: "u1".into(),
                opts: cim_storage::ClaimOpts {
                    name: Some("Alice".into()),
                    email: Some("a@example.com".into()),
                    email_verified: Some(true),
                    ..Default::default()
                },
            },
        };
        let info: UserInfo = claims.into();
        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(json["sub"], "u1");
        assert_eq!(json["name"], "Alice");
        assert_eq!(json["email"], "a@example.com");
        assert!(json.get("nonce").is_none());
        assert!(json.get("at_hash").is_none());
        assert!(json.get("client_id").is_none());
        assert!(json.get("roles").is_none());
        assert!(json.get("act").is_none());
        assert!(json.get("iat").is_none());
        assert!(json.get("exp").is_none());
        assert!(json.get("iss").is_none());
    }
}
