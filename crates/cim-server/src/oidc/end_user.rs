use std::collections::HashMap;

use askama::Template;
use axum::{
    extract::{Query, Request},
    response::Redirect,
    routing::get,
    Json, Router,
};
use http::Uri;

use crate::error::Result;
use crate::template::HtmlTemplate;
use cim_slo::errors;

use crate::{
    oidc::{
        auth, auth_page_callback, get_auth_request, oidc_provider, SCOPE_EMAIL,
        SCOPE_FEDERATED_ID, SCOPE_GROUPS, SCOPE_OFFLINE_ACCESS, SCOPE_OPENID,
        SCOPE_PROFILE, SELF_PROVIDER_NAME,
    },
    valid::Valid,
    AppState,
};
use cim_storage::Interface;

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route("/callback", get(callback_handle))
        // cim impl callback
        .route("/login", get(password_login_html))
        // example redirect_uri api
        .route("/redirect", get(redirect_callback))
        .with_state(state)
}

async fn redirect_callback(
    Query(hm): Query<HashMap<String, String>>,
) -> Json<HashMap<String, String>> {
    Json(hm)
}

async fn callback_handle(
    app: AppState,
    Valid(state): Valid<auth::AuthRequestState>,
    req: Request,
) -> Result<Redirect> {
    let redirect_uri = auth_page_callback(
        &app.store.auth_request,
        &app.store.user,
        &app.store.auth_code,
        &app.store.offline_session,
        &state,
        &app,
        req,
    )
    .await?;
    Ok(Redirect::to(&redirect_uri))
}

/// One identity provider row as rendered on the end-user login page.
/// The page is driven entirely by this database data — no client
/// credentials are ever collected from the user.
#[derive(Debug, Clone)]
pub struct ProviderRow {
    pub name: String,
    pub issuer: String,
}

/// One consent line on the login page: the raw scope string plus
/// user-facing wording (the Google-style "this app will be able to"
/// list). `description` is empty for scopes the OP does not know —
/// the template then falls back to the raw name.
#[derive(Debug, Clone)]
pub struct ScopeRow {
    pub name: String,
    pub description: &'static str,
}

impl ScopeRow {
    fn new(scope: &str) -> Self {
        let description = match scope {
            SCOPE_OPENID => "Verify your identity",
            SCOPE_EMAIL => "See your email address",
            SCOPE_PROFILE => "See your basic profile information",
            SCOPE_GROUPS => "See your group memberships",
            SCOPE_OFFLINE_ACCESS => {
                "Keep access when you are away (refresh tokens)"
            }
            SCOPE_FEDERATED_ID => "Assert your identity to federated providers",
            _ => "",
        };
        Self {
            name: scope.to_owned(),
            description,
        }
    }
}

#[derive(Template, Default)]
#[template(path = "password.html")]
pub struct Password {
    pub post_url: String,
    pub scopes: Vec<ScopeRow>,
    pub username_prompt: String,
    /// Identity of the provider serving this page — the self 'cim'
    /// `oidc_provider` row registered at startup.
    pub provider_name: String,
    pub provider_issuer: String,
    /// Every registered identity provider row (self + external),
    /// fetched from the `oidc_provider` table.
    pub providers: Vec<ProviderRow>,
}

/// List every registered identity provider row. The self 'cim' row
/// drives the interactive password form; external rows are rendered as
/// federation entries (RFC 7523 jwt-bearer — machine federation, not
/// browser login).
async fn list_providers(app: &AppState) -> Result<Vec<ProviderRow>> {
    let mut providers = cim_storage::List::default();
    app.store
        .oidc_provider
        .list(
            &oidc_provider::ListParams {
                id: None,
                name: None,
                pagination: cim_storage::Pagination {
                    count_disable: true,
                    limit: 1000,
                    ..Default::default()
                },
            },
            &mut providers,
        )
        .await?;
    Ok(providers
        .data
        .into_iter()
        .map(|provider| ProviderRow {
            name: provider.name,
            issuer: provider.issuer,
        })
        .collect())
}

/// Resolve the self provider record (name = 'cim'). The end-user login
/// page renders under this row's identity, so the page and the OP
/// discovery metadata always agree.
async fn self_provider(providers: &[ProviderRow]) -> Result<ProviderRow> {
    providers
        .iter()
        .find(|provider| provider.name == SELF_PROVIDER_NAME)
        .cloned()
        .ok_or_else(|| errors::forbidden("self provider not registered").into())
}

/// The login form posts the user's credentials to `callback`, so it
/// must stay a same-origin relative path: an absolute or
/// protocol-relative URL would exfiltrate them to a third party.
fn validate_same_origin_path(callback: &str) -> Result<()> {
    let absolute = callback
        .parse::<Uri>()
        .map(|u| u.scheme().is_some() || u.authority().is_some())
        .unwrap_or(false);
    if callback.trim().is_empty()
        || !callback.starts_with('/')
        || callback.starts_with("//")
        || absolute
    {
        return Err(errors::bad_request(
            "callback must be a same-origin relative path",
        )
        .into());
    }
    Ok(())
}

async fn password_login_html(
    app: AppState,
    Valid(state): Valid<auth::AuthRequestState>,
) -> Result<HtmlTemplate<Password>> {
    let auth_req =
        get_auth_request(&app.store.auth_request, &state.state).await?;
    let providers = list_providers(&app).await?;
    let provider = self_provider(&providers).await?;

    let mut u = state.callback.unwrap_or("/callback".to_string());
    validate_same_origin_path(&u)?;
    let url = u.parse::<Uri>().map_err(|err| errors::bad_request(&err))?;
    if url.query().is_none() {
        u.push('?');
    } else {
        u.push('&');
    }
    u.push_str("state=");
    u.push_str(&state.state);

    Ok(HtmlTemplate(Password {
        post_url: u,
        scopes: auth_req
            .scopes
            .iter()
            .map(|scope| ScopeRow::new(scope.as_str()))
            .collect(),
        username_prompt: "Enter your username".to_string(),
        provider_name: provider.name,
        provider_issuer: provider.issuer,
        providers,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider(name: &str, issuer: &str) -> ProviderRow {
        ProviderRow {
            name: name.to_owned(),
            issuer: issuer.to_owned(),
        }
    }

    #[test]
    fn every_recognised_scope_has_consent_wording() {
        for scope in [
            SCOPE_OPENID,
            SCOPE_EMAIL,
            SCOPE_PROFILE,
            SCOPE_GROUPS,
            SCOPE_OFFLINE_ACCESS,
            SCOPE_FEDERATED_ID,
        ] {
            let row = ScopeRow::new(scope);
            assert_eq!(row.name, scope);
            assert!(!row.description.is_empty(), "{scope} lost wording");
        }
    }

    #[test]
    fn unknown_scope_falls_back_to_empty_description() {
        let row = ScopeRow::new("audience:server:client_id:gone");
        assert_eq!(row.name, "audience:server:client_id:gone");
        assert!(row.description.is_empty());
    }

    #[test]
    fn callback_must_be_a_same_origin_relative_path() {
        assert!(validate_same_origin_path("/callback").is_ok());
        assert!(validate_same_origin_path("/cb?from=console").is_ok());
        for rejected in [
            "",
            "   ",
            "callback",
            "//evil.example/exfil",
            "https://evil.example/exfil",
            "http://127.0.0.1:3000/callback",
        ] {
            assert!(
                validate_same_origin_path(rejected).is_err(),
                "{rejected:?} must be rejected"
            );
        }
    }

    #[test]
    fn template_renders_login_page() {
        let page = Password {
            post_url: "/callback?from=console&state=s1".to_owned(),
            scopes: vec![
                ScopeRow::new(SCOPE_OPENID),
                ScopeRow::new(SCOPE_GROUPS),
                ScopeRow::new("custom:unmapped"),
            ],
            username_prompt: "Enter your username".to_owned(),
            provider_name: "cim".to_owned(),
            provider_issuer: "http://127.0.0.1:30050".to_owned(),
            providers: vec![
                provider("cim", "http://127.0.0.1:30050"),
                provider("partner", "https://partner.example.com"),
            ],
        };
        let html = page.render().expect("template renders");

        // Consent wording for known scopes, raw name for unknown ones.
        assert!(html.contains("Verify your identity"));
        assert!(html.contains("See your group memberships"));
        assert!(html.contains("custom:unmapped"));
        // Federation list appears once a second provider exists.
        assert!(html.contains("partner"));
        // No unresolved askama markers and no script interpolation
        // leaks (the fetch URL is read from the form at runtime).
        assert!(!html.contains("{%"));
        assert!(!html.contains("{{"));
        // The action attribute is HTML-escaped (browser decodes it),
        // so the raw `&` never appears verbatim.
        assert!(!html.contains("from=console&state=s1"));
    }
}
