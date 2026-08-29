use std::collections::HashMap;

use axum::extract::{FromRef, FromRequestParts, OriginalUri};
use axum_extra::{
    headers::{authorization::Bearer, Authorization},
    TypedHeader,
};
use http::{request::Parts, Method};

use crate::error::AppError;
use cim_slo::{errors, Result};
use cim_storage::{user::User, Interface};

use crate::{
    oidc::token::Claims,
    services::authorization,
    valid::{ClientIp, Host},
    AppState,
};

/// Extract `client_id:client_secret` from an `Authorization: Basic`
/// header (RFC 6749 §2.3.1 client_secret_basic).
pub(crate) fn basic_credentials(
    headers: &http::HeaderMap,
) -> Option<(String, String)> {
    use base64::engine::Engine;

    let value = headers.get(http::header::AUTHORIZATION)?.to_str().ok()?;
    let rest = value.strip_prefix("Basic ")?;
    let decoded = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(rest)
            .ok()?,
    )
    .ok()?;
    let (id, secret) = decoded.split_once(':')?;
    Some((id.to_owned(), secret.to_owned()))
}

/// Authenticated identity of a request, extracted from the Bearer token.
/// The subject is either a user or an OAuth client (service principal).
#[derive(Debug)]
pub struct Info {
    /// Numeric subject used for policy matching (user id or client id).
    pub subject: String,
    /// Home account: the user's account, or the client owner's account.
    pub account_id: String,
    /// Loaded user when the token is a user token.
    pub user: Option<User>,
    /// Set when the token is a client token.
    pub client_id: Option<String>,
    pub claims: Claims,
    req: cim_pim::Request,
}

fn singular(segment: &str) -> String {
    match segment.strip_suffix("ies") {
        Some(stem) => format!("{stem}y"),
        None => segment.trim_end_matches('s').to_owned(),
    }
}

/// Context keys the `Info` extractor already seeds and that handlers
/// therefore MUST NOT be allowed to override via [`Info::is_allow`] or
/// [`crate::api::authz::check`]. Adding a new reserved key requires
/// updating this list, the extractor, and the authz check endpoint in
/// lockstep.
fn is_reserved_context_key(key: &str) -> bool {
    matches!(key, "client_ip" | "host" | "token_roles")
        || key.starts_with("user.")
}

impl<S> FromRequestParts<S> for Info
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let TypedHeader(token) =
            TypedHeader::<Authorization<Bearer>>::from_request_parts(
                parts, state,
            )
            .await
            .map_err(|_| errors::unauthorized())?;

        let app = AppState::from_ref(state);

        // Signature / alg / expiry check only. The API gate serves
        // tokens from three mint paths with deliberately different
        // `aud` claims (user authorization-code = self provider id,
        // service-account client_credentials = account id, internal
        // STS = none), so a single allowed audience set would reject
        // two of the three. Identity and authorization resolve from
        // the claims plus the store rows and PDP policies below.
        let claims = app
            .access_token
            .verify_unbound(token.token())
            .await
            .map_err(|_| errors::unauthorized())?;

        // Resolve the principal. Three mutually exclusive shapes:
        //
        //   - federated/STS (roles claim set): the token carries its
        //     own identity, account_id is empty (downstream PDPs scope
        //     via `restriction`);
        //   - service principal (client_id claim): the token was
        //     minted by the client_credentials grant (or the internal
        //     STS endpoint) for a service account — the subject is the
        //     account id and its owner account comes from that row;
        //   - user / service-account: numeric ids are looked up as
        //     users first; missing rows fall back to the
        //     service-account store. Both internal service tokens and
        //     federation-mapped subjects can land here, so a clean
        //     refusal would break legitimate flows. The fallback logs
        //     loudly at warn level — `authn.subject_fallback` — so a
        //     stale bearer token shadowed by a service account row
        //     doesn't go unnoticed.
        let (subject, account_id, user) = if !claims.roles.is_empty() {
            (claims.claim.sub.clone(), String::new(), None)
        } else if claims.client_id.is_some() {
            let mut sa = cim_storage::service_account::ServiceAccount {
                id: claims.claim.sub.clone(),
                ..Default::default()
            };
            match app.store.service_account.get(&mut sa).await {
                Ok(()) => {
                    if sa.status == 0 {
                        return Err(errors::unauthorized().into());
                    }
                    (sa.id.clone(), sa.account_id.clone(), None)
                }
                Err(_) => return Err(errors::unauthorized().into()),
            }
        } else {
            let mut user = User {
                id: claims.claim.sub.clone(),
                ..Default::default()
            };
            match app.store.user.get(&mut user).await {
                Ok(()) => {
                    if user.status == 0 {
                        return Err(errors::unauthorized().into());
                    }
                    (user.id.clone(), user.account_id.clone(), Some(user))
                }
                Err(_) => {
                    let mut sa = cim_storage::service_account::ServiceAccount {
                        id: claims.claim.sub.clone(),
                        ..Default::default()
                    };
                    match app.store.service_account.get(&mut sa).await {
                        Ok(()) => {
                            if sa.status == 0 {
                                return Err(errors::unauthorized().into());
                            }
                            tracing::warn!(
                                subject = claims.claim.sub.as_str(),
                                "authn.subject_fallback: subject \
                                 missing from user store, resolved as \
                                 service account; investigate stale \
                                 bearer tokens"
                            );
                            (sa.id.clone(), sa.account_id.clone(), None)
                        }
                        Err(_) => return Err(errors::unauthorized().into()),
                    }
                }
            }
        };

        let host = Host::from_request_parts(parts, state).await?;
        let client_ip = ClientIp::from_request_parts(parts, state).await?;
        let action = match parts.method {
            Method::POST => "create",
            Method::GET => "get",
            Method::PUT => "update",
            Method::PATCH => "patch",
            Method::DELETE => "delete",
            _ => "",
        };
        // /apis/v1/<plural>[/<id>] -> crn:iam:<singular>[:<id>]. The
        // nested router strips the prefix from parts.uri, so use the
        // original request URI.
        let OriginalUri(original) =
            OriginalUri::from_request_parts(parts, state)
                .await
                .map_err(|err| errors::forbidden(err.to_string().as_str()))?;
        let segments: Vec<&str> =
            original.path().trim_start_matches('/').split('/').collect();
        let mut resource = String::from("crn:iam:");
        match segments.as_slice() {
            ["apis", "v1", plural, id, ..] => {
                resource.push_str(&singular(plural));
                resource.push(':');
                resource.push_str(id);
            }
            ["apis", "v1", plural] => resource.push_str(&singular(plural)),
            _ => {}
        }
        let mut context = HashMap::from([
            (
                "client_ip".to_owned(),
                serde_json::value::to_raw_value(&client_ip.ip.to_string())
                    .unwrap(),
            ),
            (
                "host".to_owned(),
                serde_json::value::to_raw_value(&host.host).unwrap(),
            ),
        ]);
        // Subject attributes for ABAC: `user.department`, ...
        if let Some(attrs) = user
            .as_ref()
            .and_then(|u| u.attrs.as_ref().map(|v| v.get()))
        {
            if let Ok(map) = serde_json::from_str::<
                serde_json::Map<String, serde_json::Value>,
            >(attrs)
            {
                for (k, v) in map {
                    if let Ok(raw) = serde_json::value::to_raw_value(&v) {
                        context.insert(format!("user.{k}"), raw);
                    }
                }
            }
        }
        // Roles carried by the token (federation / STS).
        if !claims.roles.is_empty() {
            if let Ok(raw) = serde_json::value::to_raw_value(&claims.roles) {
                context.insert("token_roles".to_owned(), raw);
            }
        }
        let req = cim_pim::Request {
            resource,
            action: action.to_owned(),
            subject: subject.clone(),
            context,
        };

        Ok(Self {
            subject,
            account_id,
            user,
            client_id: claims.client_id.clone(),
            claims,
            req,
        })
    }
}

impl Info {
    /// Take the extractor-derived request context (client_ip, host,
    /// subject attributes `user.*`, token roles). The `/authz` check
    /// API merges these server-side facts over caller-supplied values
    /// so attributes cannot be spoofed through the check endpoint.
    pub(crate) fn take_context(
        &mut self,
    ) -> HashMap<String, Box<serde_json::value::RawValue>> {
        std::mem::take(&mut self.req.context)
    }

    /// Default account scope for list requests: the first restricted
    /// account subtree when the token is restricted, else the home
    /// account.
    pub fn default_account(&self) -> String {
        self.claims
            .restriction
            .as_ref()
            .and_then(|r| r.accounts.first())
            .cloned()
            .unwrap_or_else(|| self.account_id.clone())
    }

    /// Evaluate ABAC policies (account-chain scoped) intersected with
    /// STS token restrictions for this request. Server-derived context
    /// (`client_ip`, `host`, `user.<attr>`, `token_roles`) always wins
    /// over caller-supplied values: handlers cannot spoof identity
    /// attributes through this method. Caller-supplied keys that
    /// collide with reserved ones are silently ignored so existing
    /// handlers passing e.g. `account_context(&target)` keep working.
    pub async fn is_allow(
        &mut self,
        app: &AppState,
        context: HashMap<String, String>,
    ) -> Result<()> {
        for (k, v) in context {
            if is_reserved_context_key(&k) {
                continue;
            }
            self.req.context.insert(
                k,
                serde_json::value::to_raw_value(&v).map_err(errors::any)?,
            );
        }
        authorization::check(app, &self.claims, &self.req).await
    }
}

/// `Option<Info>` that never fails: any token problem resolves to
/// `None`. Used by unauthenticated bootstrap paths that re-check state
/// in the service layer.
pub struct OptionalInfo(pub Option<Info>);

impl<S> FromRequestParts<S> for OptionalInfo
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> std::result::Result<Self, Self::Rejection> {
        Ok(Self(Info::from_request_parts(parts, state).await.ok()))
    }
}
