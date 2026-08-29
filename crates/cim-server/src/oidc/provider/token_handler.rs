//! RFC 6749 §3.2 `/token` endpoint.
//!
//! The endpoint accepts `application/x-www-form-urlencoded` for every
//! grant and dispatches to a [`GrantRegistry`](crate::oidc::token::grant::GrantRegistry)
//! keyed by `grant_type`. The transport layer is now a single
//! `dispatch` call; new grants register an impl in
//! `oidc::token::grant::GrantRegistry::standard`, not a `match` arm
//! here.
//!
//! Both the in-process RP (the cim console going through `/authorize`)
//! and any external RP — service principals on
//! `client_credentials`, federated workloads on
//! `urn:ietf:params:oauth:grant-type:jwt-bearer` — talk to this same
//! endpoint. There is no separate `/v1/internal/token`; the OIDC
//! surface is the single authz boundary for every caller.

use axum::{extract::RawForm, Json};
use http::{header, HeaderMap, HeaderValue};

use crate::error::Result;
use crate::oidc::store::{OIDCStore, OIDCStoreImpl};
use crate::oidc::token::grant::{GrantOutcome, GrantRegistry};
use crate::AppState;
use cim_slo::errors;

const NO_STORE: HeaderValue = HeaderValue::from_static("no-store");
const NO_CACHE: HeaderValue = HeaderValue::from_static("no-cache");

pub(crate) async fn token_handler(
    app: AppState,
    headers: HeaderMap,
    RawForm(bytes): RawForm,
) -> Result<(HeaderMap, Json<serde_json::Value>)> {
    let store: &dyn OIDCStore = &OIDCStoreImpl::new(app.clone());
    let registry = GrantRegistry::standard();
    let grant_type = extract_grant_type(&bytes)?;
    let outcome = registry
        .dispatch(grant_type.as_str(), &app, store, &bytes, &headers)
        .await?;
    let body = match outcome {
        GrantOutcome::Token(resp) => serde_json::to_value(resp),
        GrantOutcome::Federation(creds) => serde_json::to_value(creds),
    }
    .map_err(errors::any)?;
    let mut response_headers = HeaderMap::new();
    response_headers.insert(header::CACHE_CONTROL, NO_STORE);
    response_headers.insert(header::PRAGMA, NO_CACHE);
    Ok((response_headers, Json(body)))
}

/// First-pass decode of the form to extract just `grant_type`. The
/// grant registry owns the full decode for the matched grant.
fn extract_grant_type(form: &[u8]) -> Result<String> {
    #[derive(serde::Deserialize)]
    struct GrantOpts {
        grant_type: String,
    }
    let opts: GrantOpts =
        serde_urlencoded::from_bytes(form).map_err(errors::any)?;
    Ok(opts.grant_type)
}
