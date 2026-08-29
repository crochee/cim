//! End-user login page — the GET side of the EU surface.
//!
//! Renders [`Password`], the askama template the browser sees at
//! [`LOGIN_PATH`]. The page lists every registered `oidc_provider`
//! row as radio buttons (the row named by the pending request's
//! `client_id` — always the self 'cim' row — is selected), collects
//! a username / password plus a hidden `state`, and posts the form
//! to [`CALLBACK_PATH`], cim's internal login callback implemented
//! in [`super::callback`]. The form target is a constant: which
//! provider authenticates the user is decided by the pending
//! request's `client_id`, not by the form.

use askama::Template;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use http::StatusCode;

use crate::error::Result;
use crate::oidc::end_user::{
    get_auth_request, LoginForm, CALLBACK_PATH, EXPIRED_SESSION_MESSAGE,
    LOGIN_PATH, STATE_COOKIE_NAME,
};
use crate::oidc::protocol::{
    SCOPE_EMAIL, SCOPE_FEDERATED_ID, SCOPE_GROUPS, SCOPE_OFFLINE_ACCESS,
    SCOPE_OPENID, SCOPE_PROFILE,
};
use crate::oidc::provider::authorize::AuthRequestState;
use crate::oidc::store::OIDCStore;
use crate::oidc::SELF_PROVIDER_NAME;
use crate::template::HtmlTemplate;
use crate::valid::Valid;
use crate::AppState;
use cim_slo::errors;
use cim_storage::{authrequest, oidc_provider};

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
    /// Where the login form posts — always [`crate::oidc::end_user::CALLBACK_PATH`],
    /// cim's own internal login callback. Constant: the provider that
    /// authenticates the user is resolved from the pending request's
    /// `client_id` inside the callback.
    pub post_url: String,
    pub scopes: Vec<ScopeRow>,
    pub username_prompt: String,
    /// Issuer URL of the self 'cim' provider row, rendered in the
    /// page footer for context (the page itself lives at that
    /// origin).
    pub provider_issuer: String,
    /// Every registered identity provider row (self + external),
    /// fetched from the `oidc_provider` table. The template renders
    /// them as radio buttons; the user picks which IdP authenticates
    /// them.
    pub providers: Vec<oidc_provider::OidcProvider>,
    /// `oidc_provider.id` of the row the form is currently showing
    /// as selected — resolved from the pending request's `client_id`
    /// (always the self 'cim' row); the self-row default applies
    /// when the session is already gone.
    pub selected_provider_id: String,
    /// Pending `/authorize` state carried back with the password.
    pub state: String,
    /// Username echoed on a failed attempt so the user does not retype it.
    pub username: String,
    /// Server-side login error rendered on the page (`None` = fresh page).
    pub error: Option<String>,
}

/// Resolve the self provider record (name = 'cim'). The end-user login
/// page renders under this row's identity, so the page and the OP
/// discovery metadata always agree.
fn self_provider_row(
    providers: &[oidc_provider::OidcProvider],
) -> Result<&oidc_provider::OidcProvider> {
    providers
        .iter()
        .find(|provider| provider.name == SELF_PROVIDER_NAME)
        .ok_or_else(|| errors::forbidden("self provider not registered").into())
}

/// Decide which `oidc_provider.id` is the default radio selection
/// when there is no pending request to name a row. The self 'cim'
/// row is the natural default — same identity the page already
/// advertises as the issuer of the prompt.
pub(crate) fn default_provider_id(
    providers: &[oidc_provider::OidcProvider],
) -> String {
    self_provider_row(providers)
        .map(|p| p.id.clone())
        .unwrap_or_default()
}

/// Resolve which `oidc_provider.id` the page shows as the selected
/// radio: the row the user picked on the form (remembered across a
/// failure re-render), else the row named by the pending request's
/// `client_id` (the self 'cim' row is the only relying party, so
/// this always lands on 'cim'), else the self-row default.
fn selected_provider_id_for(
    providers: &[oidc_provider::OidcProvider],
    form: &LoginForm,
    auth_req: Option<&authrequest::AuthRequest>,
) -> String {
    form.provider_id
        .as_deref()
        .and_then(|id| providers.iter().find(|p| p.id == id || p.name == id))
        .map(|p| p.id.clone())
        .or_else(|| {
            auth_req
                .and_then(|req| {
                    providers.iter().find(|p| p.id == req.client_id)
                })
                .map(|p| p.id.clone())
        })
        .unwrap_or_else(|| default_provider_id(providers))
}

/// Render the login page. `auth_req` is the pending request that
/// supplies the consent list and names the selected provider row; it
/// is `None` when the session is already gone (the page then renders
/// without consent and with `error`).
pub(crate) async fn render_login_page(
    app: &AppState,
    form: &LoginForm,
    auth_req: Option<&authrequest::AuthRequest>,
    error: Option<String>,
) -> Result<HtmlTemplate<Password>> {
    let store = crate::oidc::store::OIDCStoreImpl::new(app.clone());
    let providers = store.list_providers().await?;
    let self_row = self_provider_row(&providers)?.clone();
    let selected_provider_id =
        selected_provider_id_for(&providers, form, auth_req);
    Ok(HtmlTemplate(Password {
        post_url: CALLBACK_PATH.to_string(),
        scopes: auth_req
            .map(|req| {
                req.scopes
                    .iter()
                    .map(|scope| ScopeRow::new(scope.as_str()))
                    .collect()
            })
            .unwrap_or_default(),
        username_prompt: "Enter your username".to_string(),
        provider_issuer: self_row.issuer,
        providers,
        selected_provider_id,
        state: form.state.clone(),
        username: form.username.clone(),
        error,
    }))
}

/// `GET /login`: render the password page. The handler binds the
/// OIDC `state` into a SameSite cookie so the matching POST can echo
/// it back across the round-trip — cross-site forgeries have no
/// cookie to send, so the state mismatch in the callback handler
/// fails closed.
pub(super) async fn password_login_html(
    app: AppState,
    jar: CookieJar,
    Valid(state): Valid<AuthRequestState>,
) -> Result<Response> {
    let form = LoginForm {
        username: String::new(),
        password: String::new(),
        state: state.state.clone(),
        provider_id: None,
    };
    // Cookie path `/login` covers both endpoints of the round-trip:
    // RFC 6265 path-match sends it on `/login` (the GET that set
    // it) and on `/login/callback` (the POST that echoes it back),
    // without widening the cookie to the rest of the site.
    let cookie = Cookie::build((STATE_COOKIE_NAME, state.state.clone()))
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .path(LOGIN_PATH)
        .max_age(cookie::time::Duration::seconds(app.config.auth_code_ttl))
        .build();
    let page =
        match get_auth_request(&app.store.auth_request, &form.state).await {
            Ok(auth_req) => {
                render_login_page(&app, &form, Some(&auth_req), None).await?
            }
            Err(_) => {
                render_login_page(
                    &app,
                    &form,
                    None,
                    Some(EXPIRED_SESSION_MESSAGE.to_string()),
                )
                .await?
            }
        };
    let response = (StatusCode::OK, jar.add(cookie), page).into_response();
    Ok(response)
}

#[cfg(test)]
mod tests {
    use askama::Template as _;

    use super::*;

    fn provider(
        id: &str,
        name: &str,
        issuer: &str,
    ) -> oidc_provider::OidcProvider {
        oidc_provider::OidcProvider {
            id: id.to_owned(),
            name: name.to_owned(),
            issuer: issuer.to_owned(),
            ..Default::default()
        }
    }

    fn cim_row() -> oidc_provider::OidcProvider {
        provider("cim-id", "cim", "http://127.0.0.1:30050")
    }

    fn partner_row() -> oidc_provider::OidcProvider {
        provider("partner-id", "partner", "https://partner.example.com")
    }

    fn page() -> Password {
        let form = LoginForm {
            username: "alice".to_owned(),
            password: String::new(),
            state: "s1".to_owned(),
            provider_id: None,
        };
        Password {
            post_url: CALLBACK_PATH.to_owned(),
            scopes: vec![
                ScopeRow::new(SCOPE_OPENID),
                ScopeRow::new(SCOPE_GROUPS),
                ScopeRow::new("custom:unmapped"),
            ],
            username_prompt: "Enter your username".to_owned(),
            provider_issuer: "http://127.0.0.1:30050".to_owned(),
            providers: vec![cim_row(), partner_row()],
            selected_provider_id: "cim-id".to_owned(),
            state: form.state,
            username: form.username,
            error: None,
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
    fn default_provider_id_picks_self_row() {
        let providers = vec![cim_row(), partner_row()];
        assert_eq!(default_provider_id(&providers), "cim-id");
    }

    #[test]
    fn default_provider_id_is_empty_without_self_row() {
        let providers = vec![partner_row()];
        assert_eq!(default_provider_id(&providers), "");
    }

    #[test]
    fn selected_provider_id_comes_from_form_choice_or_pending_request() {
        let providers = vec![cim_row(), partner_row()];
        let auth_req = authrequest::AuthRequest {
            client_id: "cim-id".to_owned(),
            ..Default::default()
        };
        fn form(provider_id: Option<&str>) -> LoginForm {
            LoginForm {
                username: "alice".to_owned(),
                password: String::new(),
                state: "s1".to_owned(),
                provider_id: provider_id.map(str::to_owned),
            }
        }
        // The radio selection wins (the callback re-renders this
        // page on failure with the originally chosen row).
        assert_eq!(
            selected_provider_id_for(
                &providers,
                &form(Some("partner-id")),
                Some(&auth_req)
            ),
            "partner-id"
        );
        // A stale radio choice falls back to the pending request.
        assert_eq!(
            selected_provider_id_for(
                &providers,
                &form(Some("gone")),
                Some(&auth_req)
            ),
            "cim-id"
        );
        // No radio choice → the pending request names the row.
        assert_eq!(
            selected_provider_id_for(&providers, &form(None), Some(&auth_req)),
            "cim-id"
        );
        // No pending request (expired session) → self-row default.
        assert_eq!(
            selected_provider_id_for(&providers, &form(None), None),
            "cim-id"
        );
    }

    #[test]
    fn template_renders_radio_for_each_provider_with_self_checked() {
        let html = page().render().expect("template renders");

        // Every registered row renders as a radio. The self 'cim'
        // row carries `selected_provider_id`, so it is the default.
        assert!(html.contains("name=\"provider_id\""));
        assert!(html.contains("value=\"cim-id\""));
        assert!(html.contains("value=\"partner-id\""));
        assert!(html.contains("checked"));
        // Hidden state must still ride along.
        assert!(html.contains("name=\"state\""));
        assert!(html.contains("value=\"s1\""));
        // Username echo.
        assert!(html.contains("value=\"alice\""));
        // Form action points at the internal login callback.
        assert!(html.contains(&format!("action=\"{CALLBACK_PATH}\"")));
        // The template doesn't leak braces.
        assert!(!html.contains("{%"));
        assert!(!html.contains("{{"));
    }

    #[test]
    fn template_renders_server_side_login_error() {
        let mut p = page();
        p.error = Some("Incorrect username or password.".to_owned());
        let html = p.render().expect("template renders");

        assert!(html.contains("Incorrect username or password."));
        assert!(html.contains("role=\"alert\""));
        assert!(html.contains("aria-invalid=\"true\""));
    }

    #[test]
    fn self_provider_row_is_resolved_from_list() {
        let providers = vec![cim_row(), partner_row()];
        let row = self_provider_row(&providers).unwrap();
        assert_eq!(row.name, "cim");
    }

    #[test]
    fn self_provider_row_errors_when_missing() {
        let err = self_provider_row(&[partner_row()])
            .expect_err("missing self row must fail closed");
        assert!(err.to_string().contains("self provider"));
    }
}
