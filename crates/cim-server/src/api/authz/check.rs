use std::collections::HashMap;

use axum::{routing::post, Json, Router};
use http::StatusCode;
use serde::Deserialize;
use validator::Validate;

use crate::error::Result;

use crate::{
    auth::Info,
    services::authorization,
    valid::{ClientIp, Host, Valid},
    AppState,
};

#[derive(Debug, Deserialize, Validate)]
pub struct AuthzRequest {
    /// Resource being accessed, e.g. `crn:iam:user:42`.
    #[validate(length(min = 1))]
    pub resource: String,
    /// Action, e.g. `get`, `create`.
    #[validate(length(min = 1))]
    pub action: String,
    /// Target account the resource lives in; scopes the policy lookup
    /// to that account's chain.
    #[validate(length(min = 1))]
    pub account_id: Option<String>,
    /// Extra context values for condition evaluation.
    #[serde(default)]
    pub context: Option<HashMap<String, String>>,
}

pub fn new_router(state: AppState) -> Router {
    Router::new().route("/authz", post(authz)).with_state(state)
}

/// a3s-style all-in-one permission check: `204` when the bearer is
/// allowed to perform `action` on `resource` in `account_id`, `403`
/// otherwise. Token verification and revocation happen in the `Info`
/// extractor; STS restrictions apply.
async fn authz(
    app: AppState,
    mut info: Info,
    _host: Host,
    _ip: ClientIp,
    Valid(Json(input)): Valid<Json<AuthzRequest>>,
) -> Result<StatusCode> {
    let mut context = HashMap::new();
    context.insert(
        "client_ip".to_owned(),
        serde_json::value::to_raw_value(&_ip.ip.to_string())
            .map_err(cim_slo::errors::any)?,
    );
    context.insert(
        "host".to_owned(),
        serde_json::value::to_raw_value(&_host.host)
            .map_err(cim_slo::errors::any)?,
    );
    if let Some(account_id) = &input.account_id {
        context.insert(
            "account_id".to_owned(),
            serde_json::value::to_raw_value(account_id)
                .map_err(cim_slo::errors::any)?,
        );
    }
    if let Some(extra) = &input.context {
        for (k, v) in extra {
            context.insert(
                k.clone(),
                serde_json::value::to_raw_value(v)
                    .map_err(cim_slo::errors::any)?,
            );
        }
    }
    // Server-derived facts (subject attributes `user.*`, token roles)
    // override caller-supplied values: the caller must not be able to
    // spoof its own attributes through the check API.
    for (k, v) in info.take_context() {
        context.insert(k, v);
    }
    let req = cim_pim::Request {
        resource: input.resource,
        action: input.action,
        subject: info.subject.clone(),
        context,
    };
    authorization::check(&app, &info.claims, &req).await?;
    Ok(StatusCode::NO_CONTENT)
}
