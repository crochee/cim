use std::collections::HashSet;

use axum::Json;
use axum_extra::{
    headers::{authorization::Bearer, Authorization},
    TypedHeader,
};
use serde::Serialize;

use cim_storage::{group_user, Interface, List, Pagination};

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
    /// Group memberships of the token's subject (group ids, the
    /// canonical identifier `role_assignment` keys on). Omitted when
    /// the subject is not a user (federated / service-account tokens
    /// have no `group_user` rows).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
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
            groups: Vec::new(),
        }
    }
}

/// All group ids the subject belongs to, paged until exhausted (the
/// storage default page is 20; a user may belong to more). `deleted`
/// memberships are filtered by the store itself.
async fn group_ids_for_user(
    app: &AppState,
    user_id: &str,
) -> Result<Vec<String>> {
    const PAGE: u64 = 100;
    let mut groups = Vec::new();
    let mut cursor = None;
    loop {
        let mut list = List::default();
        app.store
            .group_user
            .list(
                &group_user::ListParams {
                    id: None,
                    group_id: None,
                    user_id: Some(user_id.to_owned()),
                    account_id: None,
                    pagination: Pagination {
                        limit: PAGE,
                        cursor,
                        count_disable: true,
                        ..Default::default()
                    },
                },
                &mut list,
            )
            .await?;
        for row in &list.data {
            groups.push(row.group_id.clone());
        }
        match list.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    Ok(groups)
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
    let mut user_info = UserInfo::from(claims.clone());
    // OIDC Core §5.4: group memberships (sensitive permission
    // structure) are released only when the `groups` scope was
    // granted — a plain `openid` token gets identity claims only.
    // The profile/email fields themselves were already filtered at
    // mint time by `filter_claim_by_scope`.
    let granted =
        |scope: &str| claims.scope.split_whitespace().any(|s| s == scope);
    // Only a plain user token (no federation roles, no client
    // identity) has group memberships to report.
    if claims.roles.is_empty()
        && claims.client_id.is_none()
        && granted(crate::oidc::protocol::SCOPE_GROUPS)
    {
        user_info.groups = group_ids_for_user(&app, &claims.claim.sub).await?;
    }
    Ok(Json(user_info))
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
            scope: "openid profile email".to_owned(),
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
        // No memberships on the token itself — the groups claim is
        // only populated from the store by the handler.
        assert!(json.get("groups").is_none());
    }

    #[test]
    fn userinfo_groups_claim_wire_shape() {
        let claims = Claims {
            aud: "cim".into(),
            iat: 1,
            exp: 2,
            nbf: 3,
            iss: "http://x".into(),
            jti: "j".into(),
            claim: Claim {
                sub: "u1".into(),
                opts: Default::default(),
            },
            ..Default::default()
        };
        let info = UserInfo {
            groups: vec!["g1".into(), "g2".into()],
            ..UserInfo::from(claims)
        };
        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(json["groups"], serde_json::json!(["g1", "g2"]));
        assert_eq!(json["sub"], "u1");

        // Empty memberships are omitted, not `groups: []`.
        let empty = UserInfo {
            groups: Vec::new(),
            ..UserInfo::from(Claims {
                claim: Claim {
                    sub: "u1".into(),
                    opts: Default::default(),
                },
                ..Default::default()
            })
        };
        let json = serde_json::to_value(&empty).unwrap();
        assert!(json.get("groups").is_none());
    }
}
