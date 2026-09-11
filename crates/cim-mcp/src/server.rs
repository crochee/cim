//! `CimMcpServer` — the rmcp server handler.
//!
//! Holds:
//! - an [`Arc<McpConfig>`] for the upstream cim URL + instructions,
//! - a [`crate::auth::Session`] for the adopted token set,
//! - the `#[tool_router]`-generated router,
//! - the `#[prompt_router]`-generated prompt router.
//!
//! Transport selection happens at startup (see [`serve_stdio`]
//! and [`serve_streamable_http`]) — the server itself is
//! transport-agnostic.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use axum::Router;
use rmcp::{
    handler::server::{
        router::{prompt::PromptRouter, tool::ToolRouter},
        wrapper::Parameters,
    },
    model::{
        CallToolResult, ErrorData, GetPromptResult, ListResourcesResult,
        ReadResourceRequestParams, ReadResourceResponse, ServerCapabilities,
        ServerInfo,
    },
    prompt, prompt_handler, prompt_router, tool, tool_handler, tool_router,
    transport::stdio,
    transport::streamable_http_server::{
        session::local::LocalSessionManager, StreamableHttpServerConfig,
        StreamableHttpService,
    },
    RoleServer, ServerHandler, ServiceExt,
};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::auth::Session;
use crate::config::McpConfig;
use crate::error::McpError;
use crate::tools;

// ===========================================================================
// Server struct
// ===========================================================================

/// The MCP server. `Clone` is cheap (two `Arc` clones + a tool
/// router).
#[derive(Clone)]
pub struct CimMcpServer {
    config: Arc<McpConfig>,
    session: Session,
    tool_router: ToolRouter<Self>,
    prompt_router: PromptRouter<Self>,
}

// ===========================================================================
// `tools` router — every cim tool is wired here.
// ===========================================================================

#[tool_router(vis = "pub(crate)", router = tool_router)]
impl CimMcpServer {
    // -- Identity: accounts ------------------------------------------------

    #[tool(description = "List accounts (tenants).")]
    async fn accounts_list(
        &self,
        Parameters(p): Parameters<tools::ListAccountsParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::accounts_list(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "Fetch one account by id.")]
    async fn accounts_get(
        &self,
        Parameters(p): Parameters<tools::GetParam>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::accounts_get(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(
        description = "Create an account. Returns the new id + the bootstrap admin's user id when admin is present."
    )]
    async fn accounts_create(
        &self,
        Parameters(p): Parameters<tools::CreateAccountParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::accounts_create(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "Replace an account (PUT semantics — full content).")]
    async fn accounts_update(
        &self,
        Parameters(p): Parameters<tools::UpdateBodyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::accounts_update(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "Delete an account.")]
    async fn accounts_delete(
        &self,
        Parameters(p): Parameters<tools::IdParam>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::accounts_delete(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    // -- Identity: users ---------------------------------------------------

    #[tool(description = "List human users.")]
    async fn users_list(
        &self,
        Parameters(p): Parameters<tools::ListUsersParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::users_list(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "Fetch one user by id.")]
    async fn users_get(
        &self,
        Parameters(p): Parameters<tools::GetParam>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::users_get(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "Create a human user.")]
    async fn users_create(
        &self,
        Parameters(p): Parameters<tools::JsonBodyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::users_create(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(
        description = "Replace a human user (PUT semantics — full content)."
    )]
    async fn users_update(
        &self,
        Parameters(p): Parameters<tools::UpdateBodyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::users_update(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "Delete a user.")]
    async fn users_delete(
        &self,
        Parameters(p): Parameters<tools::IdParam>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::users_delete(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    // -- Identity: groups --------------------------------------------------

    #[tool(description = "List groups.")]
    async fn groups_list(
        &self,
        Parameters(p): Parameters<tools::ListGroupsParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::groups_list(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "Fetch one group by id.")]
    async fn groups_get(
        &self,
        Parameters(p): Parameters<tools::GetParam>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::groups_get(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "Create a group.")]
    async fn groups_create(
        &self,
        Parameters(p): Parameters<tools::JsonBodyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::groups_create(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }
    #[tool(description = "Update a group's name/desc (full-content PUT).")]
    async fn groups_update(
        &self,
        Parameters(p): Parameters<tools::UpdateBodyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::groups_update(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "Delete a group.")]
    async fn groups_delete(
        &self,
        Parameters(p): Parameters<tools::IdParam>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::groups_delete(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }
    // -- Identity: group_users --------------------------------------------

    #[tool(description = "List group memberships.")]
    async fn group_users_list(
        &self,
        Parameters(p): Parameters<tools::ListGroupUsersParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::group_users_list(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "Add a user to a group.")]
    async fn group_users_create(
        &self,
        Parameters(p): Parameters<tools::JsonBodyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::group_users_create(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "Remove a user from a group.")]
    async fn group_users_delete(
        &self,
        Parameters(p): Parameters<tools::IdParam>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::group_users_delete(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    // -- Identity: service_accounts ---------------------------------------

    #[tool(description = "List service accounts.")]
    async fn service_accounts_list(
        &self,
        Parameters(p): Parameters<tools::ListServiceAccountsParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::service_accounts_list(
            self.session.clone(),
            Parameters(p),
        )
        .await
        .map_err(McpError::into_error_data)
    }

    #[tool(description = "Fetch one service account by id.")]
    async fn service_accounts_get(
        &self,
        Parameters(p): Parameters<tools::GetParam>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::service_accounts_get(
            self.session.clone(),
            Parameters(p),
        )
        .await
        .map_err(McpError::into_error_data)
    }

    #[tool(description = "Create a service account.")]
    async fn service_accounts_create(
        &self,
        Parameters(p): Parameters<tools::JsonBodyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::service_accounts_create(
            self.session.clone(),
            Parameters(p),
        )
        .await
        .map_err(McpError::into_error_data)
    }

    #[tool(
        description = "PUT a service account with secret rotation — returns the new client_secret exactly once. This is the ONLY update path: the server has no non-rotating update."
    )]
    async fn service_accounts_rotate(
        &self,
        Parameters(p): Parameters<tools::RotateServiceAccountParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::service_accounts_rotate(
            self.session.clone(),
            Parameters(p),
        )
        .await
        .map_err(McpError::into_error_data)
    }

    #[tool(description = "Delete a service account.")]
    async fn service_accounts_delete(
        &self,
        Parameters(p): Parameters<tools::IdParam>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::service_accounts_delete(
            self.session.clone(),
            Parameters(p),
        )
        .await
        .map_err(McpError::into_error_data)
    }

    // -- Authorization: roles ---------------------------------------------

    #[tool(description = "List roles (the unit principals are assigned).")]
    async fn roles_list(
        &self,
        Parameters(p): Parameters<tools::ListRolesParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::roles_list(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "Fetch one role by id.")]
    async fn roles_get(
        &self,
        Parameters(p): Parameters<tools::GetParam>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::roles_get(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "Create a role.")]
    async fn roles_create(
        &self,
        Parameters(p): Parameters<tools::JsonBodyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::roles_create(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "Replace a role (PUT semantics).")]
    async fn roles_update(
        &self,
        Parameters(p): Parameters<tools::UpdateBodyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::roles_update(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "Delete a role.")]
    async fn roles_delete(
        &self,
        Parameters(p): Parameters<tools::IdParam>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::roles_delete(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    // -- Authorization: policies ------------------------------------------

    #[tool(
        description = "List policies (ordered statements evaluated by the PDP)."
    )]
    async fn policies_list(
        &self,
        Parameters(p): Parameters<tools::ListPoliciesParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::policies_list(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "Fetch one policy by id.")]
    async fn policies_get(
        &self,
        Parameters(p): Parameters<tools::GetParam>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::policies_get(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "Create a policy.")]
    async fn policies_create(
        &self,
        Parameters(p): Parameters<tools::JsonBodyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::policies_create(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "Replace a policy (PUT semantics).")]
    async fn policies_update(
        &self,
        Parameters(p): Parameters<tools::UpdateBodyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::policies_update(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "Delete a policy.")]
    async fn policies_delete(
        &self,
        Parameters(p): Parameters<tools::IdParam>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::policies_delete(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    // -- Authorization: role_policy_bindings -------------------------------

    #[tool(description = "List role ↔ policy bindings.")]
    async fn role_policy_bindings_list(
        &self,
        Parameters(p): Parameters<tools::ListRolePolicyBindingsParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::role_policy_bindings_list(
            self.session.clone(),
            Parameters(p),
        )
        .await
        .map_err(McpError::into_error_data)
    }

    #[tool(
        description = "Bind a policy to a role — semantic alias for the generic create."
    )]
    async fn role_policy_bindings_bind(
        &self,
        Parameters(p): Parameters<tools::BindPolicyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::role_policy_bindings_bind(
            self.session.clone(),
            Parameters(p),
        )
        .await
        .map_err(McpError::into_error_data)
    }

    #[tool(
        description = "Create a role ↔ policy binding (generic — prefer bind when you have role_id + policy_id)."
    )]
    async fn role_policy_bindings_create(
        &self,
        Parameters(p): Parameters<tools::JsonBodyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::role_policy_bindings_create(
            self.session.clone(),
            Parameters(p),
        )
        .await
        .map_err(McpError::into_error_data)
    }

    #[tool(description = "Delete a role ↔ policy binding.")]
    async fn role_policy_bindings_delete(
        &self,
        Parameters(p): Parameters<tools::IdParam>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::role_policy_bindings_delete(
            self.session.clone(),
            Parameters(p),
        )
        .await
        .map_err(McpError::into_error_data)
    }

    // -- Authorization: role_assignments -----------------------------------

    #[tool(
        description = "List role ↔ principal assignments (User/Group/ServiceAccount/OidcProvider)."
    )]
    async fn role_assignments_list(
        &self,
        Parameters(p): Parameters<tools::ListRoleAssignmentsParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::role_assignments_list(
            self.session.clone(),
            Parameters(p),
        )
        .await
        .map_err(McpError::into_error_data)
    }

    #[tool(
        description = "Assign a role to a principal (with optional ABAC condition)."
    )]
    async fn role_assignments_create(
        &self,
        Parameters(p): Parameters<tools::JsonBodyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::role_assignments_create(
            self.session.clone(),
            Parameters(p),
        )
        .await
        .map_err(McpError::into_error_data)
    }

    #[tool(description = "Remove a role assignment.")]
    async fn role_assignments_delete(
        &self,
        Parameters(p): Parameters<tools::IdParam>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::role_assignments_delete(
            self.session.clone(),
            Parameters(p),
        )
        .await
        .map_err(McpError::into_error_data)
    }

    // -- Authorization: PDP / audit ----------------------------------------

    #[tool(
        description = "Run a single authorization decision through the PDP. Returns { allow: bool }."
    )]
    async fn authz_check(
        &self,
        Parameters(p): Parameters<tools::AuthzCheckParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::authz_check(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "List audit events (append-only).")]
    async fn audit_events_list(
        &self,
        Parameters(p): Parameters<tools::ListAuditEventsParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::audit_events_list(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    // -- Federation: oidc_providers ----------------------------------------

    #[tool(
        description = "List external OIDC providers (RFC 7523 jwt-bearer trust entries)."
    )]
    async fn oidc_providers_list(
        &self,
        Parameters(p): Parameters<tools::ListOidcProvidersParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::oidc_providers_list(
            self.session.clone(),
            Parameters(p),
        )
        .await
        .map_err(McpError::into_error_data)
    }

    #[tool(description = "Fetch one OIDC provider by id.")]
    async fn oidc_providers_get(
        &self,
        Parameters(p): Parameters<tools::GetParam>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::oidc_providers_get(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(description = "Register an external OIDC provider.")]
    async fn oidc_providers_create(
        &self,
        Parameters(p): Parameters<tools::JsonBodyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::oidc_providers_create(
            self.session.clone(),
            Parameters(p),
        )
        .await
        .map_err(McpError::into_error_data)
    }

    #[tool(description = "Update an OIDC provider.")]
    async fn oidc_providers_update(
        &self,
        Parameters(p): Parameters<tools::UpdateBodyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::oidc_providers_update(
            self.session.clone(),
            Parameters(p),
        )
        .await
        .map_err(McpError::into_error_data)
    }

    #[tool(description = "Delete an OIDC provider.")]
    async fn oidc_providers_delete(
        &self,
        Parameters(p): Parameters<tools::IdParam>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::oidc_providers_delete(
            self.session.clone(),
            Parameters(p),
        )
        .await
        .map_err(McpError::into_error_data)
    }

    // -- Token grants ------------------------------------------------------

    #[tool(
        description = "OAuth 2.0 client_credentials grant — exchanges a service-account id + secret for a session token. Adopts the token in the local session."
    )]
    async fn client_credentials(
        &self,
        Parameters(p): Parameters<tools::ClientCredentialsParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::client_credentials(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(
        description = "RFC 7523 jwt-bearer federation (AssumeRoleWithOIDC) — exchanges an external IdP assertion for a cim session token. Adopts the token in the local session."
    )]
    async fn jwt_bearer(
        &self,
        Parameters(p): Parameters<tools::JwtBearerParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::jwt_bearer(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(
        description = "RFC 8693 token exchange — assumes a role in another account subtree (cross-account STS)."
    )]
    async fn token_exchange(
        &self,
        Parameters(p): Parameters<tools::TokenExchangeParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::token_exchange(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(
        description = "OAuth 2.0 authorization_code grant with PKCE — exchanges a one-shot code for a token set. Adopts the token in the local session."
    )]
    async fn authorization_code(
        &self,
        Parameters(p): Parameters<tools::AuthorizationCodeParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::authorization_code(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(
        description = "OAuth 2.0 refresh grant with rotation. Adopts the fresh token in the local session."
    )]
    async fn token_refresh(
        &self,
        Parameters(p): Parameters<tools::RefreshTokenParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::token_refresh(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(
        description = "RFC 7009 token revocation. OP accepts unknown tokens with 200."
    )]
    async fn revoke_token(
        &self,
        Parameters(p): Parameters<tools::RevokeTokenParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::revoke_token(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(
        description = "Drop the local adopted session. Subsequent /apis/v1 tools will return INVALID_PARAMS until you re-auth."
    )]
    async fn logout(
        &self,
        Parameters(p): Parameters<tools::LogoutParams>,
    ) -> Result<CallToolResult, ErrorData> {
        tools::handlers::logout(self.session.clone(), Parameters(p))
            .await
            .map_err(McpError::into_error_data)
    }

    #[tool(
        description = "Fetch the OIDC discovery document for the upstream server."
    )]
    async fn discovery(&self) -> Result<CallToolResult, ErrorData> {
        tools::handlers::discovery(self.session.clone())
            .await
            .map_err(McpError::into_error_data)
    }
}

// ===========================================================================
// Prompts
// ===========================================================================

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BootstrapPromptArgs {
    /// Tenant name the agent should bootstrap — used to fill the
    /// prompt template's placeholders.
    #[schemars(
        description = "Tenant / account name the agent is bootstrapping for"
    )]
    pub account: String,
}

#[prompt_router]
impl CimMcpServer {
    /// Walk the agent through the cim bootstrap dance: create an
    /// account with a bootstrap admin user, then sign in as the
    /// admin to mint further identities.
    #[prompt(
        name = "iam-bootstrap",
        description = "Bootstrap a cim tenant — create an account + admin user, log in as the admin via client_credentials, and surface the next steps."
    )]
    async fn iam_bootstrap(
        &self,
        Parameters(args): Parameters<BootstrapPromptArgs>,
    ) -> Result<GetPromptResult, ErrorData> {
        use rmcp::model::{PromptMessage, Role};
        let body = format!(
            "You are provisioning a new tenant '{account}' on the cim IAM server \
             backing this MCP session.\n\
             Steps:\n\
             1. Confirm there is an adopted session (read `cim://whoami`); if \
                not, ask the user to log in.\n\
             2. Call `accounts_create` with name='{account}' and an `admin` \
                sub-object (desc + password). The response carries the new \
                account id and the admin user id — surface both to the user.\n\
             3. Call `client_credentials` with the admin user id as \
                client_id and the password as client_secret to adopt the \
                admin session.\n\
             4. Suggest next steps: roles / policies / role_policy_bindings, \
                then invite the first human user via `users_create`.\n\
             Always read the latest audit trail (`audit_events_list`) before \
             declaring success.",
            account = args.account,
        );
        Ok(GetPromptResult::new(vec![PromptMessage::new_text(
            Role::User,
            body,
        )]))
    }
}

// ===========================================================================
// ServerHandler — capabilities + info + the read_* / list_* fallbacks.
// ===========================================================================

#[tool_handler(router = self.tool_router, name = "cim-mcp", version = "0.1.0")]
#[prompt_handler(router = self.prompt_router)]
impl ServerHandler for CimMcpServer {
    fn get_info(&self) -> ServerInfo {
        let capabilities = ServerCapabilities::builder()
            .enable_tools()
            .enable_tool_list_changed()
            .enable_prompts()
            .enable_resources()
            .enable_resources_subscribe()
            .build();
        ServerInfo::new(capabilities)
            .with_instructions(self.config.effective_instructions())
    }

    async fn list_resources(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, ErrorData> {
        Ok(ListResourcesResult::with_all_items(crate::resources::list()))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: rmcp::service::RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, ErrorData> {
        match crate::resources::read(self, &request.uri).await {
            Some(result) => Ok(result.into()),
            None => Err(ErrorData::resource_not_found(
                format!("no resource at URI `{}`", request.uri),
                None,
            )),
        }
    }
    async fn list_prompts(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, ErrorData> {
        Ok(ListPromptsResult::with_all_items(vec![
            rmcp::model::Prompt::new(
                PROMPT_IAM_BOOTSTRAP,
                Some(
                    "Bootstrap a cim tenant — create an account + admin user, \
                     log in as the admin via client_credentials, and surface \
                     the next steps."
                        .to_string(),
                ),
                Some(vec![PromptArgument::new(
                    "account",
                    Some(
                        "Tenant / account name the agent is bootstrapping for",
                    ),
                    true,
                )]),
            ),
        ]))
    }
}

// ===========================================================================
// Constructors + transport entry points
// ===========================================================================

impl CimMcpServer {
    /// Build a server from the given config (fresh empty session).
    pub fn new(config: McpConfig) -> Self {
        let session = config.session_handle();
        Self::with_session(config, session)
    }

    /// Build a server around an externally-owned [`Session`] —
    /// the Streamable HTTP transport constructs a fresh handler
    /// per request, so it passes one shared session in to keep
    /// adopted credentials alive across requests.
    #[must_use]
    pub fn with_session(config: McpConfig, session: Session) -> Self {
        Self {
            config: config.shared(),
            session,
            tool_router: Self::tool_router(),
            prompt_router: Self::prompt_router(),
        }
    }

    /// Borrow the underlying [`McpConfig`].
    #[must_use]
    pub fn config(&self) -> &McpConfig {
        &self.config
    }

    /// Borrow the adopted-session handle.
    #[must_use]
    pub fn session(&self) -> &Session {
        &self.session
    }

    /// Serve over stdio — the standard way an MCP client (Claude
    /// Code, Cursor, Zed, …) launches a local MCP server as a
    /// child process.
    pub async fn serve_stdio(self) -> Result<()> {
        let server = self.serve(stdio()).await.context("stdio serve")?;
        let reason = server.waiting().await.context("stdio waiting")?;
        tracing::info!(?reason, "stdio MCP server stopped");
        Ok(())
    }
}

/// Convenience — `serve_stdio(server)`.
pub async fn serve_stdio(server: Arc<CimMcpServer>) -> Result<()> {
    Arc::try_unwrap(server)
        .map_err(|_| anyhow::anyhow!("stdio serve requires an exclusive owner"))
        .context("stdio ownership")?
        .serve_stdio()
        .await
}
/// Convenience — bind a fresh Streamable HTTP server on `addr`
/// and serve `/mcp` until the process is killed. Used by the
/// `streamable-http` subcommand. One shared [`Session`] backs
/// every request so adopted credentials survive across POSTs.
pub async fn serve_streamable_http(
    server: Arc<CimMcpServer>,
    addr: SocketAddr,
) -> Result<()> {
    let config = (*server.config).clone();
    // One shared session for every request: stateless HTTP still
    // constructs a handler per request, but adopted credentials
    // must survive across POSTs (authenticate → call → call …).
    let session = server.session.clone();
    let http_config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true);
    let service = StreamableHttpService::new(
        move || Ok(CimMcpServer::with_session(config.clone(), session.clone())),
        LocalSessionManager::default().into(),
        http_config,
    );
    let app = Router::new().nest_service("/mcp", service);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind {addr}"))?;
    tracing::info!(%addr, "Streamable HTTP MCP server listening on /mcp");
    axum::serve(listener, app).await.context("axum serve")?;
    Ok(())
}
