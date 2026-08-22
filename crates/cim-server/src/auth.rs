use std::collections::HashMap;

use axum::extract::{FromRef, FromRequestParts, OriginalUri};
use axum_extra::{
    headers::{authorization::Bearer, Authorization},
    TypedHeader,
};
use chrono::Utc;
use http::{request::Parts, Method};

use cim_slo::{
    errors::{self, WithBacktrace},
    Result,
};
use cim_storage::client::Client;
use cim_storage::{user::User, Interface};

use crate::{
    oidc::token::{Claims, Token},
    services::authorization,
    valid::{ClientIp, Host},
    AppState,
};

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

impl<S> FromRequestParts<S> for Info
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = WithBacktrace;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let TypedHeader(token) =
            TypedHeader::<Authorization<Bearer>>::from_request_parts(
                parts, state,
            )
            .await
            .map_err(|err| errors::forbidden(err.to_string().as_str()))?;

        let app = AppState::from_ref(state);

        let claims = app.access_token.verify(token.token()).await?;
        if app
            .store
            .revocation
            .is_revoked(&claims.jti, Utc::now().timestamp())
            .await?
        {
            return Err(errors::forbidden("token has been revoked"));
        }

        // Resolve the principal: an OAuth client (service principal) when
        // the client_id claim is set, otherwise a user. Federated/STS
        // tokens (roles claim set) carry their own identity.
        let (subject, account_id, user) = if !claims.roles.is_empty() {
            (claims.claim.sub.clone(), String::new(), None)
        } else if let Some(id) = &claims.client_id {
            let mut client = Client {
                id: id.clone(),
                ..Default::default()
            };
            app.store.client.get(&mut client).await?;
            (claims.claim.sub.clone(), client.account_id.clone(), None)
        } else {
            let mut user = User {
                id: claims.claim.sub.clone(),
                ..Default::default()
            };
            match app.store.user.get(&mut user).await {
                Ok(()) => {
                    if user.status == 0 {
                        return Err(errors::forbidden("user is disabled"));
                    }
                    (user.id.clone(), user.account_id.clone(), Some(user))
                }
                // numeric subjects that are not users resolve to
                // service accounts (internal STS tokens)
                Err(_) => {
                    let mut sa = cim_storage::service_account::ServiceAccount {
                        id: claims.claim.sub.clone(),
                        ..Default::default()
                    };
                    app.store.service_account.get(&mut sa).await?;
                    if sa.status == 0 {
                        return Err(errors::forbidden(
                            "service account is disabled",
                        ));
                    }
                    (sa.id.clone(), sa.account_id.clone(), None)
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
    /// STS token restrictions for this request.
    pub async fn is_allow(
        &mut self,
        app: &AppState,
        context: HashMap<String, String>,
    ) -> Result<()> {
        for (k, v) in context {
            self.req.context.insert(
                k,
                serde_json::value::to_raw_value(&v).map_err(errors::any)?,
            );
        }
        authorization::check(app, &self.claims, &self.req).await
    }
}

/// Authenticated + authorized extractor: identity plus an immediate
/// policy check for the request's collection-level resource/action.
#[derive(Debug)]
pub struct Auth {
    pub subject: String,
    pub account_id: String,
    pub user: Option<User>,
}

impl<S> FromRequestParts<S> for Auth
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = WithBacktrace;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let mut info = Info::from_request_parts(parts, state).await?;
        let app = AppState::from_ref(state);
        info.is_allow(&app, HashMap::new()).await?;

        Ok(Self {
            subject: info.subject,
            account_id: info.account_id,
            user: info.user,
        })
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
