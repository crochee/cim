//! Typed resource handles over the `/apis/v1` collections.
//!
//! One `macro_rules!` generates the five standard CRUD methods per
//! resource; entities that deviate from the pattern (service accounts
//! rotate on PUT, audit is list-only) extend or trim the generated impl.

use crate::client::CimClient;
use crate::error::SdkResult;
use crate::types::*;

macro_rules! crud_resource {
    ($(#[$meta:meta])* $name:ident, $entity:ty, $content:ty, $params:ty, $path:expr) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug)]
        pub struct $name<'a> {
            client: &'a CimClient,
        }

        impl<'a> $name<'a> {
            pub(crate) fn new(client: &'a CimClient) -> Self {
                Self { client }
            }

            /// List (optionally filtered/paginated) entities.
            pub async fn list(&self, params: $params) -> SdkResult<ListResult<$entity>> {
                self.client
                    .get_json::<_, _>($path, Some(&params))
                    .await
            }

            /// Create an entity; returns the new id (+ credentials where
            /// the server returns them).
            pub async fn create(&self, content: $content) -> SdkResult<Created> {
                self.client.post_json($path, &content).await
            }

            /// Fetch one entity by id.
            pub async fn get(&self, id: &str) -> SdkResult<$entity> {
                let path = format!("{}/{}", $path, encode_path(id));
                self.client.get_json::<_, ()>(&path, None).await
            }

            /// Replace an entity (full-content PUT).
            pub async fn update(&self, id: &str, content: $content) -> SdkResult<()> {
                let path = format!("{}/{}", $path, encode_path(id));
                self.client.put_json::<(), _>(&path, &content).await
            }

            /// Delete an entity by id.
            pub async fn remove(&self, id: &str) -> SdkResult<()> {
                let path = format!("{}/{}", $path, encode_path(id));
                self.client.delete(&path).await
            }
        }
    };
}

fn encode_path(id: &str) -> String {
    // Ids are snowflake digits in practice; percent-encode defensively
    // so a hostile id can never inject path segments.
    let mut encoded = String::with_capacity(id.len());
    for byte in id.bytes() {
        match byte {
            b'0'..=b'9'
            | b'a'..=b'z'
            | b'A'..=b'Z'
            | b'-'
            | b'_'
            | b'.'
            | b'~' => {
                encoded.push(byte as char);
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

crud_resource!(
    /// Tenant containers: hierarchical, billing/isolation boundary.
    Accounts,
    Account,
    AccountContent,
    AccountListParams,
    "/apis/v1/accounts"
);
crud_resource!(
    /// Human identities with argon2 passwords and ABAC attributes.
    Users,
    User,
    UserContent,
    UserListParams,
    "/apis/v1/users"
);
crud_resource!(
    /// Groups batch role assignment for users.
    Groups,
    Group,
    GroupContent,
    GroupListParams,
    "/apis/v1/groups"
);
crud_resource!(
    /// Group memberships (user ↔ group edges).
    GroupUsers,
    GroupUser,
    GroupUserContent,
    GroupUserListParams,
    "/apis/v1/group_users"
);
crud_resource!(
    /// Machine identities with rotatable secrets.
    ServiceAccounts,
    ServiceAccount,
    ServiceAccountContent,
    ServiceAccountListParams,
    "/apis/v1/service_accounts"
);
crud_resource!(
    /// Roles: the unit principals are assigned.
    Roles,
    Role,
    RoleContent,
    RoleListParams,
    "/apis/v1/roles"
);
crud_resource!(
    /// Policies: ordered statements evaluated by the PDP.
    Policies,
    Policy,
    PolicyContent,
    PolicyListParams,
    "/apis/v1/policies"
);
crud_resource!(
    /// Policy ↔ role bindings.
    PolicyRoles,
    PolicyRole,
    PolicyRoleContent,
    PolicyRoleListParams,
    "/apis/v1/policy_roles"
);
crud_resource!(
    /// Role ↔ principal bindings with optional conditions.
    RoleAssignments,
    RoleAssignment,
    RoleAssignmentContent,
    RoleAssignmentListParams,
    "/apis/v1/role_assignments"
);
crud_resource!(
    /// Token kill-switch entries by `jti`.
    Revocations,
    Revocation,
    RevocationContent,
    RevocationListParams,
    "/apis/v1/revocations"
);
crud_resource!(
    /// External OIDC IdP trust entries for federation.
    OidcProviders,
    OidcProvider,
    OidcProviderContent,
    OidcProviderListParams,
    "/apis/v1/oidc_providers"
);

impl ServiceAccounts<'_> {
    /// Update + secret rotation in one call: PUT always returns a fresh
    /// `client_secret` and kills the old one immediately.
    pub async fn rotate(
        &self,
        id: &str,
        content: ServiceAccountContent,
    ) -> SdkResult<SecretRotation> {
        let path = format!("/apis/v1/service_accounts/{}", encode_path(id));
        self.client.put_json(&path, &content).await
    }
}

impl PolicyRoles<'_> {
    /// Attach a policy to a role — semantic alias for [`create`](Self::create).
    pub async fn attach(
        &self,
        policy_id: &str,
        role_id: &str,
    ) -> SdkResult<Created> {
        self.create(PolicyRoleContent {
            policy_id: policy_id.to_string(),
            role_id: role_id.to_string(),
        })
        .await
    }
}

impl RoleAssignments<'_> {
    /// Assign a role to a principal — semantic alias for [`create`](Self::create).
    pub async fn assign(
        &self,
        role_id: &str,
        principal_type: PrincipalType,
        principal_id: &str,
    ) -> SdkResult<Created> {
        self.create(RoleAssignmentContent {
            role_id: role_id.to_string(),
            principal_type: Some(principal_type),
            principal_id: principal_id.to_string(),
            condition: None,
        })
        .await
    }
}

/// Append-only audit trail: list-only by design (no create/update/delete
/// exists server-side).
#[derive(Clone, Copy, Debug)]
pub struct AuditEvents<'a> {
    client: &'a CimClient,
}

impl<'a> AuditEvents<'a> {
    pub(crate) fn new(client: &'a CimClient) -> Self {
        Self { client }
    }

    pub async fn list(
        &self,
        params: AuditListParams,
    ) -> SdkResult<ListResult<AuditEvent>> {
        self.client
            .get_json::<_, _>("/apis/v1/audit_events", Some(&params))
            .await
    }
}
