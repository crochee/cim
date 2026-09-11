//! Typed resource handles over the `/apis/v1` collections.
//!
//! One `macro_rules!` generates the five standard CRUD methods per
//! resource; entities that deviate from the pattern (service accounts
//! rotate on PUT, audit is list-only) extend or trim the generated impl.

use crate::client::CimClient;
use crate::types::*;
use crate::Result;

macro_rules! crud_resource {
    // Standard resource: full CRUD, PUT replaces.
    ($(#[$meta:meta])* $name:ident, $entity:ty, $content:ty, $params:ty, $path:expr) => {
        crud_resource!(
            @base $(#[$meta])* $name, $entity, $content, $params, $path
        );
        impl<'a> $name<'a> {
            /// Replace an entity (full-content PUT).
            pub async fn update(
                &self,
                id: &str,
                content: $content,
            ) -> Result<()> {
                let path = format!("{}/{}", $path, encode_path(id));
                self.client.put_json::<(), _>(&path, &content).await
            }
        }
    };
    // Entities whose PUT deviates from "replace and answer empty":
    // no generated `update` — the typed wrapper below owns the real
    // contract (service accounts: PUT always rotates the secret and
    // returns it once, so a unit-parsing `update` would both fail and
    // silently lose the rotated credential).
    (
        @base $(#[$meta:meta])* $name:ident, $entity:ty, $content:ty,
        $params:ty, $path:expr
    ) => {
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
            pub async fn list(
                &self,
                params: $params,
            ) -> Result<ListResult<$entity>> {
                self.client
                    .get_json::<_, _>($path, Some(&params))
                    .await
            }

            /// Create an entity; returns the new id (+ credentials where
            /// the server returns them).
            pub async fn create(&self, content: $content) -> Result<Created> {
                self.client.post_json($path, &content).await
            }

            /// Fetch one entity by id.
            pub async fn get(&self, id: &str) -> Result<$entity> {
                let path = format!("{}/{}", $path, encode_path(id));
                self.client.get_json::<_, ()>(&path, None).await
            }

            /// Delete an entity by id.
            pub async fn remove(&self, id: &str) -> Result<()> {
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
    @base
    /// Machine identities with rotatable secrets. No generated
    /// `update`: the server's PUT always rotates and answers with the
    /// new secret — use [`ServiceAccounts::rotate`].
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
    /// Role ↔ policy bindings.
    RolePolicyBindings,
    RolePolicyBinding,
    RolePolicyBindingContent,
    RolePolicyBindingListParams,
    "/apis/v1/role_policy_bindings"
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
    ) -> Result<SecretRotation> {
        let path = format!("/apis/v1/service_accounts/{}", encode_path(id));
        self.client.put_json(&path, &content).await
    }
}
impl RolePolicyBindings<'_> {
    /// Bind a policy to a role — semantic alias for [`create`](Self::create).
    pub async fn bind(
        &self,
        role_id: &str,
        policy_id: &str,
    ) -> Result<Created> {
        self.create(RolePolicyBindingContent {
            role_id: role_id.to_string(),
            policy_id: policy_id.to_string(),
            ..Default::default()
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
    ) -> Result<Created> {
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
    ) -> Result<ListResult<AuditEvent>> {
        self.client
            .get_json::<_, _>("/apis/v1/audit_events", Some(&params))
            .await
    }
}
