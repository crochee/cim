//! Typed async client for the cim management API.

use std::sync::Arc;

use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;

use crate::error::{CimError, SdkResult};
use crate::resources::{
    Accounts, AuditEvents, GroupUsers, Groups, OidcProviders, Policies,
    PolicyRoles, Revocations, RoleAssignments, Roles, ServiceAccounts, Users,
};
use crate::session::SessionManager;
use crate::tokens::Tokens;
use crate::types::AuthzCheck;

/// One cim server, one optional session, typed access to every resource.
///
/// ```no_run
/// # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
/// use std::sync::Arc;
/// use cim_client::{CimClient, SessionManager};
///
/// let session = Arc::new(SessionManager::new("http://localhost:30050", None, None)?);
/// let client = CimClient::new("http://localhost:30050")?.with_session(session);
/// client.session().unwrap().login_password("admin", "pw").await?;
/// let users = client.users().list(Default::default()).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct CimClient {
    http: reqwest::Client,
    base: reqwest::Url,
    session: Option<Arc<SessionManager>>,
}

impl CimClient {
    /// Build an anonymous client against `base_url` (the server origin).
    pub fn new(base_url: &str) -> SdkResult<Self> {
        let base = reqwest::Url::parse(base_url.trim_end_matches('/'))
            .map_err(|_| CimError::InvalidBase(base_url.to_string()))?;
        Ok(Self {
            http: reqwest::Client::new(),
            base,
            session: None,
        })
    }

    /// Attach a session for bearer auth + transparent refresh.
    pub fn with_session(mut self, session: Arc<SessionManager>) -> Self {
        self.session = Some(session);
        self
    }

    /// The attached session, if any.
    pub fn session(&self) -> Option<&Arc<SessionManager>> {
        self.session.as_ref()
    }

    pub(crate) fn http(&self) -> &reqwest::Client {
        &self.http
    }

    // -- resource handles ---------------------------------------------------

    pub fn users(&self) -> Users<'_> {
        Users::new(self)
    }

    pub fn accounts(&self) -> Accounts<'_> {
        Accounts::new(self)
    }

    pub fn groups(&self) -> Groups<'_> {
        Groups::new(self)
    }

    pub fn group_users(&self) -> GroupUsers<'_> {
        GroupUsers::new(self)
    }

    pub fn service_accounts(&self) -> ServiceAccounts<'_> {
        ServiceAccounts::new(self)
    }

    pub fn roles(&self) -> Roles<'_> {
        Roles::new(self)
    }

    pub fn policies(&self) -> Policies<'_> {
        Policies::new(self)
    }

    pub fn policy_roles(&self) -> PolicyRoles<'_> {
        PolicyRoles::new(self)
    }

    pub fn role_assignments(&self) -> RoleAssignments<'_> {
        RoleAssignments::new(self)
    }

    pub fn audit_events(&self) -> AuditEvents<'_> {
        AuditEvents::new(self)
    }

    pub fn revocations(&self) -> Revocations<'_> {
        Revocations::new(self)
    }

    pub fn oidc_providers(&self) -> OidcProviders<'_> {
        OidcProviders::new(self)
    }

    pub fn tokens(&self) -> Tokens<'_> {
        Tokens::new(self)
    }

    // -- authenticated requests ----------------------------------------------

    /// PDP check against POST /authz: `true` on 204, `false` on 403.
    pub async fn check(&self, check: AuthzCheck) -> SdkResult<bool> {
        let outcome = self
            .request_json::<(), AuthzCheck>(
                &reqwest::Method::POST,
                "/authz",
                None,
                Some(&check),
            )
            .await;
        match outcome {
            Ok(()) => Ok(true),
            Err(CimError::Api { status: 403, .. }) => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// GET /userinfo — claims for the current bearer token.
    pub async fn userinfo(&self) -> SdkResult<Value> {
        self.request_json::<Value, Value>(
            &reqwest::Method::GET,
            "/userinfo",
            None,
            None::<&Value>,
        )
        .await
    }

    pub(crate) async fn get_json<T: DeserializeOwned, Q: Serialize + ?Sized>(
        &self,
        path: &str,
        query: Option<&Q>,
    ) -> SdkResult<T> {
        let encoded = encode_query(query)?;
        self.request_json::<T, Value>(
            &reqwest::Method::GET,
            path,
            encoded,
            None::<&Value>,
        )
        .await
    }

    pub(crate) async fn post_json<
        T: DeserializeOwned,
        B: Serialize + ?Sized,
    >(
        &self,
        path: &str,
        body: &B,
    ) -> SdkResult<T> {
        self.request_json::<T, B>(
            &reqwest::Method::POST,
            path,
            None,
            Some(body),
        )
        .await
    }

    pub(crate) async fn put_json<T: DeserializeOwned, B: Serialize + ?Sized>(
        &self,
        path: &str,
        body: &B,
    ) -> SdkResult<T> {
        self.request_json::<T, B>(&reqwest::Method::PUT, path, None, Some(body))
            .await
    }

    pub(crate) async fn delete(&self, path: &str) -> SdkResult<()> {
        self.request_json::<(), Value>(
            &reqwest::Method::DELETE,
            path,
            None,
            None::<&Value>,
        )
        .await
    }

    /// Shared request path: URL join, optional bearer, single 401 →
    /// refresh → replay cycle, error-envelope lifting.
    pub(crate) async fn request_json<
        T: DeserializeOwned,
        B: Serialize + ?Sized,
    >(
        &self,
        method: &reqwest::Method,
        path: &str,
        query: Option<String>,
        body: Option<&B>,
    ) -> SdkResult<T> {
        let url = self.join(path, query)?;
        let mut retried = false;
        loop {
            let mut request = self.http.request(method.clone(), url.clone());
            if let Some(payload) = body {
                request = request.json(payload);
            }
            if let Some(session) = &self.session {
                let token = session.access_token().await?;
                request = request.bearer_auth(token);
            }

            let response = request.send().await?;
            if !retried
                && response.status() == reqwest::StatusCode::UNAUTHORIZED
            {
                if let Some(session) = &self.session {
                    retried = true;
                    if session.force_refresh().await.is_ok() {
                        continue;
                    }
                }
            }
            return lift_success(response).await;
        }
    }

    /// Unauthenticated form POST used by the token endpoint helpers.
    pub(crate) async fn post_form(
        &self,
        form: &[(&str, &str)],
    ) -> SdkResult<reqwest::Response> {
        let url = self.join("/token", None)?;
        let response = self.http.post(url).form(form).send().await?;
        if !response.status().is_success() {
            return Err(lift_error_response(response).await);
        }
        Ok(response)
    }

    pub(crate) fn join(
        &self,
        path: &str,
        query: Option<String>,
    ) -> SdkResult<reqwest::Url> {
        let mut url = self
            .base
            .join(path.trim_start_matches('/'))
            .map_err(|_| CimError::InvalidBase(path.to_string()))?;
        if let Some(encoded) = query {
            if !encoded.is_empty() {
                url.set_query(Some(&encoded));
            }
        }
        Ok(url)
    }
}

fn encode_query<Q: Serialize + ?Sized>(
    query: Option<&Q>,
) -> SdkResult<Option<String>> {
    match query {
        None => Ok(None),
        Some(params) => serde_urlencoded::to_string(params)
            .map(Some)
            .map_err(|err| CimError::Encode(err.to_string())),
    }
}

/// Success-path lifting. 204/empty bodies deserialize from `null`, which
/// succeeds for `()` targets and errors loudly for non-unit targets — a
/// contract break must never pass silently.
async fn lift_success<T: DeserializeOwned>(
    response: reqwest::Response,
) -> SdkResult<T> {
    if !response.status().is_success() {
        return Err(lift_error_response(response).await);
    }
    let text = response.text().await?;
    if text.is_empty() {
        return serde_json::from_str("null").map_err(|_| {
            CimError::UnexpectedBody("expected a body but got 204/empty".into())
        });
    }
    serde_json::from_str(&text).map_err(CimError::Parse)
}

pub(crate) async fn lift_error_response(
    response: reqwest::Response,
) -> CimError {
    let status = response.status().as_u16();
    match response.json::<Value>().await {
        Ok(body) => CimError::Api {
            status,
            code: body
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            message: body
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        },
        Err(_) => CimError::Api {
            status,
            code: String::new(),
            message: format!("HTTP {status} with non-JSON body"),
        },
    }
}
