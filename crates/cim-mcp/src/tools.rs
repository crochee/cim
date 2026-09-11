//! MCP tool surface for cim.
//!
//! Each tool's input shape lives here as a small `Parameters`
//! struct. The cim-client entities themselves don't derive
//! `JsonSchema`, so all mutation tools take a `serde_json::Value`
//! content field — the agent supplies the JSON matching the
//! cim-server's typed contract, and the handler deserializes it
//! internally. List / id-based tools keep typed params because
//! their shapes are simple.

use rmcp::handler::server::wrapper::Parameters;
use schemars::JsonSchema;
use serde::Deserialize;

use crate::auth::Session;
use crate::error::{McpError, McpResult};
use crate::tokens::{unauthenticated_client, TokenResponse};

// ---------------------------------------------------------------------------
// Re-exports — typed list-param shapes from cim-client (these already
// impl Default + Deserialize and have primitive-only fields, so they
// `derive(JsonSchema)` cleanly via schemars).
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Generic param wrappers — the content fields are plain JSON because
// cim-client entities don't derive JsonSchema.
// ---------------------------------------------------------------------------

/// Wraps a raw JSON object as the body for a create / update /
/// rotate tool. The MCP client supplies the JSON matching the
/// cim-server's typed contract (see `cim_client::types`); the
/// handler deserializes it into the typed struct internally.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct JsonBodyParams {
    /// Raw JSON body — must match the cim-server's typed contract
    /// for the corresponding resource.
    #[schemars(
        description = "Raw JSON body matching the cim-server's contract"
    )]
    pub content: serde_json::Value,
}

/// Like [`JsonBodyParams`] but for an `accounts_create` call that
/// also bootstraps a tenant admin user.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CreateAccountParams {
    /// Raw JSON body — must match `AccountContent` with an optional
    /// `admin` sub-object (`AccountAdmin { desc, password }`).
    #[schemars(description = "Account JSON body, optionally with `admin`")]
    pub content: serde_json::Value,
}

/// `create / update / delete` body wrapping an `id` plus a raw
/// JSON content payload.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdateBodyParams {
    /// Snowflake id of the resource to update.
    pub id: String,
    /// Raw JSON body — must match the cim-server's typed contract
    /// for the corresponding resource.
    pub content: serde_json::Value,
}

/// `delete` body — id only.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct IdParam {
    /// Snowflake id of the resource to fetch / delete.
    pub id: String,
}

/// `get` body — id only.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetParam {
    /// Snowflake id of the resource to fetch.
    pub id: String,
}

// ---- List params (typed) ----------------------------------------------------

/// List accounts parameters — typed shape from `cim_client`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListAccountsParams {
    /// Optional raw-JSON list params (filters + pagination) —
    /// omitted means "list everything with server defaults".
    #[serde(default)]
    #[schemars(description = "Raw JSON list params — see cim-client types")]
    pub list: serde_json::Value,
}

/// List users parameters.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListUsersParams {
    /// Optional raw-JSON list params (filters + pagination) —
    /// omitted means "list everything with server defaults".
    #[serde(default)]
    #[schemars(description = "Raw JSON list params — see cim-client types")]
    pub list: serde_json::Value,
}

/// List groups parameters.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListGroupsParams {
    /// Optional raw-JSON list params (filters + pagination) —
    /// omitted means "list everything with server defaults".
    #[serde(default)]
    #[schemars(description = "Raw JSON list params — see cim-client types")]
    pub list: serde_json::Value,
}

/// List group memberships parameters.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListGroupUsersParams {
    /// Optional raw-JSON list params (filters + pagination) —
    /// omitted means "list everything with server defaults".
    #[serde(default)]
    #[schemars(description = "Raw JSON list params — see cim-client types")]
    pub list: serde_json::Value,
}

/// List service accounts parameters.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListServiceAccountsParams {
    /// Optional raw-JSON list params (filters + pagination) —
    /// omitted means "list everything with server defaults".
    #[serde(default)]
    #[schemars(description = "Raw JSON list params — see cim-client types")]
    pub list: serde_json::Value,
}

/// List roles parameters.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListRolesParams {
    /// Optional raw-JSON list params (filters + pagination) —
    /// omitted means "list everything with server defaults".
    #[serde(default)]
    #[schemars(description = "Raw JSON list params — see cim-client types")]
    pub list: serde_json::Value,
}

/// List policies parameters.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListPoliciesParams {
    /// Optional raw-JSON list params (filters + pagination) —
    /// omitted means "list everything with server defaults".
    #[serde(default)]
    #[schemars(description = "Raw JSON list params — see cim-client types")]
    pub list: serde_json::Value,
}

/// List role ↔ policy bindings parameters.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListRolePolicyBindingsParams {
    /// Optional raw-JSON list params (filters + pagination) —
    /// omitted means "list everything with server defaults".
    #[serde(default)]
    #[schemars(description = "Raw JSON list params — see cim-client types")]
    pub list: serde_json::Value,
}

/// List role assignments parameters.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListRoleAssignmentsParams {
    /// Optional raw-JSON list params (filters + pagination) —
    /// omitted means "list everything with server defaults".
    #[serde(default)]
    #[schemars(description = "Raw JSON list params — see cim-client types")]
    pub list: serde_json::Value,
}

/// List audit events parameters.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListAuditEventsParams {
    /// Optional raw-JSON list params (filters + pagination) —
    /// omitted means "list everything with server defaults".
    #[serde(default)]
    #[schemars(description = "Raw JSON list params — see cim-client types")]
    pub list: serde_json::Value,
}

/// List external OIDC providers parameters.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListOidcProvidersParams {
    /// Optional raw-JSON list params (filters + pagination) —
    /// omitted means "list everything with server defaults".
    #[serde(default)]
    #[schemars(description = "Raw JSON list params — see cim-client types")]
    pub list: serde_json::Value,
}

// ---- Bind / rotate --------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BindPolicyParams {
    pub role_id: String,
    pub policy_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RotateServiceAccountParams {
    pub id: String,
    pub content: serde_json::Value,
}

// ---- PDP / authz ----------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AuthzCheckParams {
    /// Resource CRN, e.g. `crn:iam:user:42`.
    pub resource: String,
    /// Action, e.g. `get` / `list` / `delete`.
    pub action: String,
    /// Target account the resource lives in; scopes the policy lookup
    /// to that account's chain and anchors STS-restricted tokens to a
    /// subtree. Required for tokens minted with an accounts
    /// restriction, ignored otherwise.
    #[serde(default)]
    pub account_id: Option<String>,
    /// Optional caller-supplied context (object of key/value
    /// strings). The PDP evaluates this against the policy's
    /// conditions.
    #[serde(default)]
    pub context: serde_json::Value,
}

// ---- Token grants ---------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ClientCredentialsParams {
    pub client_id: String,
    pub client_secret: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct JwtBearerParams {
    /// External IdP assertion (raw JWT).
    pub assertion: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TokenExchangeParams {
    pub subject_token: String,
    pub audience: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AuthorizationCodeParams {
    pub client_id: String,
    pub code: String,
    pub redirect_uri: String,
    pub code_verifier: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RefreshTokenParams {
    pub refresh_token: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RevokeTokenParams {
    pub token: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct LogoutParams {}

// ===========================================================================
// Free-standing tool handlers
// ===========================================================================

pub mod handlers {
    use rmcp::model::{CallToolResult, ContentBlock};
    use serde::Serialize;

    use super::*;
    use crate::tokens::authenticated_client;

    fn into_ok<T: Serialize>(value: &T) -> CallToolResult {
        let body = serde_json::to_string(value).unwrap_or_else(|err| {
            format!("{{\"error\":\"encode failed: {err}\"}}")
        });
        CallToolResult::success(vec![ContentBlock::text(body)])
    }

    async fn ensure_session(session: &Session) -> McpResult<()> {
        if session.is_authenticated().await {
            Ok(())
        } else {
            Err(McpError::NoSession(
                "call client_credentials / jwt_bearer / authorization_code \
                 first to adopt a session"
                    .into(),
            ))
        }
    }

    async fn client(session: &Session) -> McpResult<cim_client::CimClient> {
        authenticated_client(session).await
    }

    // ---- Identity: accounts --------------------------------------------

    pub async fn accounts_list(
        session: Session,
        Parameters(p): Parameters<ListAccountsParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let list: cim_client::AccountListParams =
            serde_json::from_value(if p.list.is_null() {
                serde_json::json!({})
            } else {
                p.list.clone()
            })
            .map_err(|err| McpError::InvalidParams(err.to_string()))?;
        let list = client(&session).await?.accounts().list(list).await?;
        Ok(into_ok(&list))
    }

    pub async fn accounts_get(
        session: Session,
        Parameters(p): Parameters<GetParam>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let value = client(&session).await?.accounts().get(&p.id).await?;
        Ok(into_ok(&value))
    }

    pub async fn accounts_create(
        session: Session,
        Parameters(p): Parameters<CreateAccountParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let content: cim_client::AccountContent =
            serde_json::from_value(p.content)?;
        let value = client(&session).await?.accounts().create(content).await?;
        Ok(into_ok(&value))
    }

    pub async fn accounts_update(
        session: Session,
        Parameters(p): Parameters<UpdateBodyParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let content: cim_client::AccountContent =
            serde_json::from_value(p.content)?;
        client(&session)
            .await?
            .accounts()
            .update(&p.id, content)
            .await?;
        Ok(into_ok(&serde_json::json!({ "updated": p.id })))
    }

    pub async fn accounts_delete(
        session: Session,
        Parameters(p): Parameters<IdParam>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        client(&session).await?.accounts().remove(&p.id).await?;
        Ok(into_ok(&serde_json::json!({ "deleted": p.id })))
    }

    // ---- Identity: users -----------------------------------------------

    pub async fn users_list(
        session: Session,
        Parameters(p): Parameters<ListUsersParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let list: cim_client::UserListParams =
            serde_json::from_value(if p.list.is_null() {
                serde_json::json!({})
            } else {
                p.list.clone()
            })
            .map_err(|err| McpError::InvalidParams(err.to_string()))?;
        let list = client(&session).await?.users().list(list).await?;
        Ok(into_ok(&list))
    }

    pub async fn users_get(
        session: Session,
        Parameters(p): Parameters<GetParam>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let value = client(&session).await?.users().get(&p.id).await?;
        Ok(into_ok(&value))
    }

    pub async fn users_create(
        session: Session,
        Parameters(p): Parameters<JsonBodyParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let content: cim_client::UserContent =
            serde_json::from_value(p.content)?;
        let value = client(&session).await?.users().create(content).await?;
        Ok(into_ok(&value))
    }

    pub async fn users_update(
        session: Session,
        Parameters(p): Parameters<UpdateBodyParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let content: cim_client::UserContent =
            serde_json::from_value(p.content)?;
        client(&session)
            .await?
            .users()
            .update(&p.id, content)
            .await?;
        Ok(into_ok(&serde_json::json!({ "updated": p.id })))
    }

    pub async fn users_delete(
        session: Session,
        Parameters(p): Parameters<IdParam>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        client(&session).await?.users().remove(&p.id).await?;
        Ok(into_ok(&serde_json::json!({ "deleted": p.id })))
    }

    // ---- Identity: groups ---------------------------------------------

    pub async fn groups_list(
        session: Session,
        Parameters(p): Parameters<ListGroupsParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let list: cim_client::GroupListParams =
            serde_json::from_value(if p.list.is_null() {
                serde_json::json!({})
            } else {
                p.list.clone()
            })
            .map_err(|err| McpError::InvalidParams(err.to_string()))?;
        let list = client(&session).await?.groups().list(list).await?;
        Ok(into_ok(&list))
    }

    pub async fn groups_get(
        session: Session,
        Parameters(p): Parameters<GetParam>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let value = client(&session).await?.groups().get(&p.id).await?;
        Ok(into_ok(&value))
    }

    pub async fn groups_create(
        session: Session,
        Parameters(p): Parameters<JsonBodyParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let content: cim_client::GroupContent =
            serde_json::from_value(p.content)?;
        let value = client(&session).await?.groups().create(content).await?;
        Ok(into_ok(&value))
    }

    pub async fn groups_delete(
        session: Session,
        Parameters(p): Parameters<IdParam>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        client(&session).await?.groups().remove(&p.id).await?;
        Ok(into_ok(&serde_json::json!({ "deleted": p.id })))
    }

    pub async fn groups_update(
        session: Session,
        Parameters(p): Parameters<UpdateBodyParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let content: cim_client::GroupContent =
            serde_json::from_value(p.content)?;
        client(&session)
            .await?
            .groups()
            .update(&p.id, content)
            .await?;
        Ok(into_ok(&serde_json::json!({ "updated": p.id })))
    }

    // ---- Identity: group_users ----------------------------------------

    pub async fn group_users_list(
        session: Session,
        Parameters(p): Parameters<ListGroupUsersParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let list: cim_client::GroupUserListParams =
            serde_json::from_value(if p.list.is_null() {
                serde_json::json!({})
            } else {
                p.list.clone()
            })
            .map_err(|err| McpError::InvalidParams(err.to_string()))?;
        let list = client(&session).await?.group_users().list(list).await?;
        Ok(into_ok(&list))
    }

    pub async fn group_users_create(
        session: Session,
        Parameters(p): Parameters<JsonBodyParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let content: cim_client::GroupUserContent =
            serde_json::from_value(p.content)?;
        let value = client(&session)
            .await?
            .group_users()
            .create(content)
            .await?;
        Ok(into_ok(&value))
    }

    pub async fn group_users_delete(
        session: Session,
        Parameters(p): Parameters<IdParam>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        client(&session).await?.group_users().remove(&p.id).await?;
        Ok(into_ok(&serde_json::json!({ "deleted": p.id })))
    }

    // ---- Identity: service_accounts -----------------------------------

    pub async fn service_accounts_list(
        session: Session,
        Parameters(p): Parameters<ListServiceAccountsParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let list: cim_client::ServiceAccountListParams =
            serde_json::from_value(if p.list.is_null() {
                serde_json::json!({})
            } else {
                p.list.clone()
            })
            .map_err(|err| McpError::InvalidParams(err.to_string()))?;
        let list = client(&session)
            .await?
            .service_accounts()
            .list(list)
            .await?;
        Ok(into_ok(&list))
    }
    pub async fn service_accounts_get(
        session: Session,
        Parameters(p): Parameters<GetParam>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let value = client(&session)
            .await?
            .service_accounts()
            .get(&p.id)
            .await?;
        Ok(into_ok(&value))
    }

    pub async fn service_accounts_create(
        session: Session,
        Parameters(p): Parameters<JsonBodyParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let content: cim_client::ServiceAccountContent =
            serde_json::from_value(p.content)?;
        let value = client(&session)
            .await?
            .service_accounts()
            .create(content)
            .await?;
        Ok(into_ok(&value))
    }

    pub async fn service_accounts_rotate(
        session: Session,
        Parameters(p): Parameters<RotateServiceAccountParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let content: cim_client::ServiceAccountContent =
            serde_json::from_value(p.content)?;
        let value = client(&session)
            .await?
            .service_accounts()
            .rotate(&p.id, content)
            .await?;
        Ok(into_ok(&value))
    }

    pub async fn service_accounts_delete(
        session: Session,
        Parameters(p): Parameters<IdParam>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        client(&session)
            .await?
            .service_accounts()
            .remove(&p.id)
            .await?;
        Ok(into_ok(&serde_json::json!({ "deleted": p.id })))
    }

    // ---- Authorization: roles -----------------------------------------

    pub async fn roles_list(
        session: Session,
        Parameters(p): Parameters<ListRolesParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let list: cim_client::RoleListParams =
            serde_json::from_value(if p.list.is_null() {
                serde_json::json!({})
            } else {
                p.list.clone()
            })
            .map_err(|err| McpError::InvalidParams(err.to_string()))?;
        let list = client(&session).await?.roles().list(list).await?;
        Ok(into_ok(&list))
    }

    pub async fn roles_get(
        session: Session,
        Parameters(p): Parameters<GetParam>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let value = client(&session).await?.roles().get(&p.id).await?;
        Ok(into_ok(&value))
    }

    pub async fn roles_create(
        session: Session,
        Parameters(p): Parameters<JsonBodyParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let content: cim_client::RoleContent =
            serde_json::from_value(p.content)?;
        let value = client(&session).await?.roles().create(content).await?;
        Ok(into_ok(&value))
    }

    pub async fn roles_update(
        session: Session,
        Parameters(p): Parameters<UpdateBodyParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let content: cim_client::RoleContent =
            serde_json::from_value(p.content)?;
        client(&session)
            .await?
            .roles()
            .update(&p.id, content)
            .await?;
        Ok(into_ok(&serde_json::json!({ "updated": p.id })))
    }

    pub async fn roles_delete(
        session: Session,
        Parameters(p): Parameters<IdParam>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        client(&session).await?.roles().remove(&p.id).await?;
        Ok(into_ok(&serde_json::json!({ "deleted": p.id })))
    }

    // ---- Authorization: policies --------------------------------------

    pub async fn policies_list(
        session: Session,
        Parameters(p): Parameters<ListPoliciesParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let list: cim_client::PolicyListParams =
            serde_json::from_value(if p.list.is_null() {
                serde_json::json!({})
            } else {
                p.list.clone()
            })
            .map_err(|err| McpError::InvalidParams(err.to_string()))?;
        let list = client(&session).await?.policies().list(list).await?;
        Ok(into_ok(&list))
    }

    pub async fn policies_get(
        session: Session,
        Parameters(p): Parameters<GetParam>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let value = client(&session).await?.policies().get(&p.id).await?;
        Ok(into_ok(&value))
    }

    pub async fn policies_create(
        session: Session,
        Parameters(p): Parameters<JsonBodyParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let content: cim_client::PolicyContent =
            serde_json::from_value(p.content)?;
        let value = client(&session).await?.policies().create(content).await?;
        Ok(into_ok(&value))
    }

    pub async fn policies_update(
        session: Session,
        Parameters(p): Parameters<UpdateBodyParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let content: cim_client::PolicyContent =
            serde_json::from_value(p.content)?;
        client(&session)
            .await?
            .policies()
            .update(&p.id, content)
            .await?;
        Ok(into_ok(&serde_json::json!({ "updated": p.id })))
    }

    pub async fn policies_delete(
        session: Session,
        Parameters(p): Parameters<IdParam>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        client(&session).await?.policies().remove(&p.id).await?;
        Ok(into_ok(&serde_json::json!({ "deleted": p.id })))
    }

    // ---- Authorization: role_policy_bindings ---------------------------

    pub async fn role_policy_bindings_list(
        session: Session,
        Parameters(p): Parameters<ListRolePolicyBindingsParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let list: cim_client::RolePolicyBindingListParams =
            serde_json::from_value(if p.list.is_null() {
                serde_json::json!({})
            } else {
                p.list.clone()
            })
            .map_err(|err| McpError::InvalidParams(err.to_string()))?;
        let list = client(&session)
            .await?
            .role_policy_bindings()
            .list(list)
            .await?;
        Ok(into_ok(&list))
    }

    pub async fn role_policy_bindings_create(
        session: Session,
        Parameters(p): Parameters<JsonBodyParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let content: cim_client::RolePolicyBindingContent =
            serde_json::from_value(p.content)?;
        let value = client(&session)
            .await?
            .role_policy_bindings()
            .create(content)
            .await?;
        Ok(into_ok(&value))
    }

    pub async fn role_policy_bindings_bind(
        session: Session,
        Parameters(p): Parameters<BindPolicyParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let value = client(&session)
            .await?
            .role_policy_bindings()
            .bind(&p.role_id, &p.policy_id)
            .await?;
        Ok(into_ok(&value))
    }

    pub async fn role_policy_bindings_delete(
        session: Session,
        Parameters(p): Parameters<IdParam>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        client(&session)
            .await?
            .role_policy_bindings()
            .remove(&p.id)
            .await?;
        Ok(into_ok(&serde_json::json!({ "deleted": p.id })))
    }

    // ---- Authorization: role_assignments -------------------------------

    pub async fn role_assignments_list(
        session: Session,
        Parameters(p): Parameters<ListRoleAssignmentsParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let list: cim_client::RoleAssignmentListParams =
            serde_json::from_value(if p.list.is_null() {
                serde_json::json!({})
            } else {
                p.list.clone()
            })
            .map_err(|err| McpError::InvalidParams(err.to_string()))?;
        let list = client(&session)
            .await?
            .role_assignments()
            .list(list)
            .await?;
        Ok(into_ok(&list))
    }

    pub async fn role_assignments_create(
        session: Session,
        Parameters(p): Parameters<JsonBodyParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let content: cim_client::RoleAssignmentContent =
            serde_json::from_value(p.content)?;
        let value = client(&session)
            .await?
            .role_assignments()
            .create(content)
            .await?;
        Ok(into_ok(&value))
    }

    pub async fn role_assignments_delete(
        session: Session,
        Parameters(p): Parameters<IdParam>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        client(&session)
            .await?
            .role_assignments()
            .remove(&p.id)
            .await?;
        Ok(into_ok(&serde_json::json!({ "deleted": p.id })))
    }

    // ---- Authorization: PDP / audit -----------------------------------

    pub async fn authz_check(
        session: Session,
        Parameters(p): Parameters<AuthzCheckParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let value = client(&session)
            .await?
            .check(cim_client::AuthzCheck {
                resource: p.resource,
                action: p.action,
                account_id: p.account_id,
                context: if p.context.is_null() {
                    None
                } else {
                    let map: std::collections::BTreeMap<String, String> =
                        serde_json::from_value(p.context)?;
                    Some(map)
                },
            })
            .await?;
        Ok(into_ok(&serde_json::json!({ "allow": value })))
    }

    pub async fn audit_events_list(
        session: Session,
        Parameters(p): Parameters<ListAuditEventsParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let list: cim_client::AuditListParams =
            serde_json::from_value(if p.list.is_null() {
                serde_json::json!({})
            } else {
                p.list.clone()
            })
            .map_err(|err| McpError::InvalidParams(err.to_string()))?;
        let list = client(&session).await?.audit_events().list(list).await?;
        Ok(into_ok(&list))
    }

    // ---- Federation: oidc_providers ------------------------------------

    pub async fn oidc_providers_list(
        session: Session,
        Parameters(p): Parameters<ListOidcProvidersParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let list: cim_client::OidcProviderListParams =
            serde_json::from_value(if p.list.is_null() {
                serde_json::json!({})
            } else {
                p.list.clone()
            })
            .map_err(|err| McpError::InvalidParams(err.to_string()))?;
        let list = client(&session).await?.oidc_providers().list(list).await?;
        Ok(into_ok(&list))
    }

    pub async fn oidc_providers_get(
        session: Session,
        Parameters(p): Parameters<GetParam>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let value = client(&session).await?.oidc_providers().get(&p.id).await?;
        Ok(into_ok(&value))
    }

    pub async fn oidc_providers_create(
        session: Session,
        Parameters(p): Parameters<JsonBodyParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let content: cim_client::OidcProviderContent =
            serde_json::from_value(p.content)?;
        let value = client(&session)
            .await?
            .oidc_providers()
            .create(content)
            .await?;
        Ok(into_ok(&value))
    }

    pub async fn oidc_providers_update(
        session: Session,
        Parameters(p): Parameters<UpdateBodyParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let content: cim_client::OidcProviderContent =
            serde_json::from_value(p.content)?;
        client(&session)
            .await?
            .oidc_providers()
            .update(&p.id, content)
            .await?;
        Ok(into_ok(&serde_json::json!({ "updated": p.id })))
    }

    pub async fn oidc_providers_delete(
        session: Session,
        Parameters(p): Parameters<IdParam>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        client(&session)
            .await?
            .oidc_providers()
            .remove(&p.id)
            .await?;
        Ok(into_ok(&serde_json::json!({ "deleted": p.id })))
    }

    // ---- Token grants --------------------------------------------------

    pub async fn client_credentials(
        session: Session,
        Parameters(p): Parameters<ClientCredentialsParams>,
    ) -> McpResult<CallToolResult> {
        let c = unauthenticated_client(session.server_url())?;
        let token = c
            .tokens()
            .client_credentials(&p.client_id, &p.client_secret)
            .await?;
        session.set(token.clone()).await;
        Ok(into_ok(&token))
    }

    pub async fn jwt_bearer(
        session: Session,
        Parameters(p): Parameters<JwtBearerParams>,
    ) -> McpResult<CallToolResult> {
        let c = unauthenticated_client(session.server_url())?;
        let token: TokenResponse = c.tokens().jwt_bearer(&p.assertion).await?;
        session.set(token.clone()).await;
        Ok(into_ok(&token))
    }

    pub async fn token_exchange(
        session: Session,
        Parameters(p): Parameters<TokenExchangeParams>,
    ) -> McpResult<CallToolResult> {
        ensure_session(&session).await?;
        let c = client(&session).await?;
        let token = c
            .tokens()
            .token_exchange(&p.subject_token, &p.audience)
            .await?;
        Ok(into_ok(&token))
    }

    pub async fn authorization_code(
        session: Session,
        Parameters(p): Parameters<AuthorizationCodeParams>,
    ) -> McpResult<CallToolResult> {
        let c = unauthenticated_client(session.server_url())?;
        let token = c
            .tokens()
            .authorization_code(
                &p.client_id,
                &p.code,
                &p.redirect_uri,
                &p.code_verifier,
            )
            .await?;
        session.set(token.clone()).await;
        Ok(into_ok(&token))
    }

    pub async fn token_refresh(
        session: Session,
        Parameters(p): Parameters<RefreshTokenParams>,
    ) -> McpResult<CallToolResult> {
        let c = unauthenticated_client(session.server_url())?;
        let token = c.tokens().refresh(&p.refresh_token).await?;
        session.set(token.clone()).await;
        Ok(into_ok(&token))
    }

    pub async fn revoke_token(
        session: Session,
        Parameters(p): Parameters<RevokeTokenParams>,
    ) -> McpResult<CallToolResult> {
        let c = unauthenticated_client(session.server_url())?;
        // Server truth: `Some("refresh_token:<id>")` = a live family
        // was revoked; `None` = RFC 7009 §2.2 accepted-but-no-op
        // (unknown / already-invalid / access-token-hint token).
        let revoked = c.tokens().revoke(&p.token).await?;
        Ok(into_ok(&serde_json::json!({ "revoked": revoked })))
    }

    pub async fn logout(
        session: Session,
        Parameters(_p): Parameters<LogoutParams>,
    ) -> McpResult<CallToolResult> {
        session.clear().await;
        Ok(into_ok(&serde_json::json!({ "logged_out": true })))
    }

    pub async fn discovery(session: Session) -> McpResult<CallToolResult> {
        let c = unauthenticated_client(session.server_url())?;
        let doc = c.tokens().discovery().await?;
        Ok(into_ok(&doc))
    }
}
