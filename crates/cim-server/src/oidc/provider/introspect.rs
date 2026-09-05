//! RFC 7662 token introspection — `/introspect`.
//!
//! Resource servers that cannot (or will not) validate RFC 9068 JWTs
//! locally against the OP's JWKS ask this endpoint whether a token is
//! still active, and get the claims the OP minted for it.
//!
//! Access control mirrors every other API surface: the caller must
//! present a valid cim bearer token and the PDP must grant
//! `introspect` on the token resource (default deny). Grant a
//! resource-server role a policy allowing
//! `crn:iam:token:introspect` (e.g. a statement with
//! `"resources": ["<crn:iam:token.*>"], "actions": ["introspect"]`)
//! and its service account can introspect the tokens it receives.

use std::collections::HashMap;
use std::collections::HashSet;
use std::iter::once;

use axum::{extract::RawForm, Json};
use serde::Deserialize;

use cim_slo::errors;

use crate::auth::Info;
use crate::error::Result;
use crate::oidc::authorize::Claims;
use crate::oidc::store::{OIDCStore, OIDCStoreImpl};
use crate::services::authorization;
use crate::AppState;

#[derive(Debug, Deserialize)]
struct IntrospectOpts {
    token: String,
    /// `token_type_hint` is an RFC 7662 optional hint that lets an
    /// implementation short-circuit lookup by token type. cim only
    /// issues access / id JWTs of one shape, so the hint is accepted
    /// for protocol conformance but not consulted.
    #[allow(dead_code)]
    #[serde(default)]
    token_type_hint: Option<String>,
}

pub(crate) async fn introspect(
    info: Info,
    app: AppState,
    RawForm(bytes): RawForm,
) -> Result<Json<serde_json::Value>> {
    let target = info.default_account();
    // This endpoint sits outside the `/apis/v1` tree, so the
    // extractor-derived resource is degenerate — evaluate the PDP
    // explicitly against the token resource the caller must be
    // granted (`crn:iam:token:introspect`).
    let mut context: HashMap<String, Box<serde_json::value::RawValue>> =
        HashMap::new();
    context.insert(
        "account_id".to_owned(),
        serde_json::value::to_raw_value(&target).map_err(errors::any)?,
    );
    let req = cim_pim::Request {
        resource: "crn:iam:token:introspect".to_owned(),
        action: "introspect".to_owned(),
        subject: info.subject.clone(),
        context,
    };
    authorization::check(&app, &info.claims, &req).await?;

    let opts: IntrospectOpts =
        serde_urlencoded::from_bytes(&bytes).map_err(errors::any)?;

    // Only tokens the OP itself issued to the self provider audience
    // are introspectable; anything else (foreign JWT, garbage) is
    // simply inactive.
    let store = OIDCStoreImpl::new(app.clone());
    let aud: HashSet<String> = once(store.self_provider_id().await?).collect();
    match app.access_token.verify_aud(&opts.token, &aud).await {
        Ok(claims) => Ok(Json(introspection_payload(&claims))),
        Err(_) => Ok(Json(serde_json::json!({ "active": false }))),
    }
}

/// RFC 7662 §2.2 response: `active` plus the standard claims the
/// caller is entitled to see. `sub` / `scope` / `client_id` /
/// `token_type` are the fields resource servers key on; the rest are
/// the mint-time claims the OP itself set.
fn introspection_payload(claims: &Claims) -> serde_json::Value {
    serde_json::json!({
        "active": true,
        "sub": claims.claim.sub,
        "scope": claims.scope,
        "client_id": claims.client_id,
        "token_type": "Bearer",
        "iss": claims.iss,
        "aud": claims.aud,
        "exp": claims.exp,
        "iat": claims.iat,
        "nbf": claims.nbf,
        "jti": claims.jti,
    })
}
