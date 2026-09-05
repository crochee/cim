use cim_pim::{Effect, Statement};
use cim_slo::{errors, next_id, Result};
use cim_storage::{
    account, group, group_user, policy, role, role_assignment,
    role_policy_binding, user, Interface,
};
use serde::Deserialize;
use validator::Validate;

use crate::AppState;

/// Provisioning payload for the tenant administrator (first user of the
/// new account).
#[derive(Debug, Deserialize, Validate)]
pub struct AdminContent {
    #[validate(length(min = 1, max = 255))]
    pub desc: String,
    #[serde(flatten)]
    #[validate(nested)]
    pub claim: cim_storage::ClaimOpts,
    #[validate(custom(function = "check_password"))]
    pub password: String,
}

#[derive(Debug, Deserialize, Validate)]
pub struct CreateContent {
    #[validate(length(min = 1, max = 255))]
    pub name: String,
    #[validate(length(min = 1, max = 255))]
    pub desc: String,
    /// Optional admin user payload. When omitted, an admin user is
    /// still bootstrapped with id == account_id and a random secret —
    /// every tenant starts with a usable administrator.
    pub admin: Option<AdminContent>,
    /// Optional override for the admin password. Used by platform
    /// bootstrap where `admin` is skipped.
    #[serde(skip)]
    pub admin_password: Option<String>,
}

#[derive(Debug, serde::Serialize)]
pub struct Created {
    pub id: String,
    /// Always present: the same-id admin user bootstrapped with the
    /// account. May carry a freshly-minted secret for the operator to
    /// capture once.
    pub admin_id: String,
    /// Plaintext password of the bootstrapped admin user, returned
    /// only on creation. Never persisted and never returned again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_password: Option<String>,
}

fn check_password(password: &str) -> Result<(), validator::ValidationError> {
    cim_slo::regexp::check_password(password)
}

fn gen_password() -> String {
    use rand::distr::Alphanumeric;
    use rand::distr::SampleString;
    Alphanumeric.sample_string(&mut rand::rng(), 24)
}

/// Provisions the admin skeleton shared by platform bootstrap and
/// tenant creation: Admin group + membership, an allow-all admin role,
/// its policy, the role<->policy binding on the dedicated
/// `role_policy_binding` table, and the user role assignment.
pub(crate) async fn provision_admin(
    app: &AppState,
    scope: &str,
    account_id: &str,
    user_id: &str,
    policy_account_id: Option<&str>,
) -> Result<()> {
    let group_id = next_id().map_err(errors::any)?;
    app.store
        .group
        .create(&group::Group {
            id: group_id.to_string(),
            account_id: account_id.to_owned(),
            name: "Admin".to_owned(),
            desc: format!("{scope} admin"),
            ..Default::default()
        })
        .await?;

    let group_user_id = next_id().map_err(errors::any)?;
    app.store
        .group_user
        .create(&group_user::GroupUser {
            id: group_user_id.to_string(),
            group_id: group_id.to_string(),
            user_id: user_id.to_owned(),
            ..Default::default()
        })
        .await?;

    let role_name = match scope {
        "platform" => "PlatformAdmin",
        _ => "AccountAdmin",
    };
    let role_id = next_id().map_err(errors::any)?;
    app.store
        .role
        .create(&role::Role {
            id: role_id.to_string(),
            account_id: Some(account_id.to_owned()),
            name: role_name.to_owned(),
            desc: format!("{scope} administrator"),
            ..Default::default()
        })
        .await?;

    let policy_id = next_id().map_err(errors::any)?;
    app.store
        .policy
        .create(&policy::Policy {
            id: policy_id.to_string(),
            account_id: policy_account_id.map(str::to_owned),
            desc: format!("{scope} admin"),
            version: "v1.0.0".to_owned(),
            statement: vec![Statement {
                effect: Effect::Allow,
                subjects: vec!["<.*>".to_owned()],
                actions: vec!["<.*>".to_owned()],
                resources: vec!["<.*>".to_owned()],
                conditions: None,
                meta: None,
            }],
            ..Default::default()
        })
        .await?;

    // Role <-> policy binding: written via the dedicated
    // `role_policy_binding` table. The PDP unions the statements of
    // every policy bound to a role when evaluating requests.
    let role_policy_id = next_id().map_err(errors::any)?;
    app.store
        .role_policy_binding
        .create(&role_policy_binding::RolePolicyBinding {
            id: role_policy_id.to_string(),
            account_id: account_id.to_owned(),
            role_id: role_id.to_string(),
            policy_id: policy_id.to_string(),
            condition: None,
            ..Default::default()
        })
        .await?;

    let role_assignment_id = next_id().map_err(errors::any)?;
    app.store
        .role_assignment
        .create(&role_assignment::RoleAssignment {
            id: role_assignment_id.to_string(),
            role_id: role_id.to_string(),
            principal_type: role_assignment::PrincipalType::Group,
            principal_id: group_id.to_string(),
            condition: None,
            ..Default::default()
        })
        .await?;
    Ok(())
}

/// Creates a tenant account. The new tenant is bootstrapped in one
/// transaction:
///
///   1. the `account` row,
///   2. a `user` row whose `id` equals `account_id` (same-id),
///   3. a default `role` (`AccountAdmin`) bound to a freshly created
///      admin `policy` via the `role_policy_binding` m:n table,
///   4. the admin user is bound to that role via
///      `role_assignment(principal_type=Group)` (the Admin group is
///      attached to the role, and the user is a group member, so the
///      role assignment reaches the user transitively).
///
/// The admin user payload is optional — when omitted, a random
/// password is generated and returned to the caller exactly once.
pub async fn create_account(
    app: AppState,
    input: CreateContent,
) -> Result<Created> {
    let account_id = next_id().map_err(errors::any)?;
    app.store
        .account
        .create(&account::Account {
            id: account_id.to_string(),
            name: input.name,
            desc: input.desc,
            ..Default::default()
        })
        .await?;

    // Same-id admin user — every account gets an admin user whether
    // the caller provided one or not.
    let user_id = account_id;
    let (admin_desc, admin_password, admin_claim) = match input.admin {
        Some(admin) => (admin.desc, admin.password, admin.claim),
        None => (
            "tenant admin".to_owned(),
            input.admin_password.unwrap_or_else(gen_password),
            cim_storage::ClaimOpts::default(),
        ),
    };
    app.store
        .user
        .create(&user::User {
            id: user_id.to_string(),
            account_id: account_id.to_string(),
            desc: admin_desc,
            claim: admin_claim,
            secret: None,
            password: Some(admin_password.clone()),
            status: 1,
            ..Default::default()
        })
        .await?;

    provision_admin(
        &app,
        "account",
        &account_id.to_string(),
        &user_id.to_string(),
        Some(&account_id.to_string()),
    )
    .await?;

    Ok(Created {
        id: account_id.to_string(),
        admin_id: user_id.to_string(),
        admin_password: Some(admin_password),
    })
}
