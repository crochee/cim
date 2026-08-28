use serde::{Deserialize, Serialize};
use validator::Validate;

use cim_slo::{errors, Result};

#[derive(Debug, Deserialize, Serialize, Validate)]
pub struct AuthRequest {
    #[validate(length(min = 1, max = 255))]
    pub response_type: String,
    #[validate(length(min = 1, max = 255))]
    pub client_id: String,
    #[validate(url)]
    pub redirect_uri: String,
    pub scope: String,
    #[validate(length(min = 1, max = 255))]
    #[serde(skip_serializing_if = "String::is_empty")]
    pub state: String,
    #[validate(length(min = 1, max = 255))]
    pub nonce: String,

    #[validate(length(min = 1))]
    pub code_challenge: String,
    pub code_challenge_method: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_approval: Option<bool>,
}

/// Build the login-page URL for an `/authorize` request. With no
/// connector abstraction to route through, every authorize lands on the
/// local password login page — the callback `state` carries the
/// pending AuthRequest id, the user round-trips through `/login`,
/// and `/callback` finalizes the code.
pub fn auth(req: &mut AuthRequest) -> Result<String> {
    let mut url = String::from("/login?");
    let state = req.state.clone();
    req.state = String::new();
    url.push_str(&serde_urlencoded::to_string(req).map_err(errors::any)?);
    if url.contains('=') {
        url.push('&');
    } else {
        url.pop();
        url.push('?');
    }
    url.push_str("state=");
    url.push_str(&state);
    Ok(url)
}

#[derive(Debug, Deserialize, Serialize, Validate)]
pub struct AuthRequestState {
    pub state: String,
    pub callback: Option<String>,
}
