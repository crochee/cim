use cim_pim::{Effect, Statement};
use cim_slo::{errors, next_id, Result};
use cim_storage::{
    account, group, group_user, policy, policy_role, role, role_assignment,
    user, Interface, WatchInterface,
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
    #[validate(length(min = 1))]
    pub parent_id: Option<String>,
    #[validate(nested)]
    pub admin: Option<AdminContent>,
}

#[derive(Debug, serde::Serialize)]
pub struct Created {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_id: Option<String>,
}

fn check_password(password: &str) -> Result<(), validator::ValidationError> {
    cim_slo::regexp::check_password(password)
}

/// Provisions the admin skeleton shared by platform bootstrap and
/// tenant creation: Admin group + membership, an allow-all admin role,
/// its policy (`policy_account_id` None = platform-global, Some =
/// subtree-scoped), the policy-role binding and the group role
/// assignment.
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

    // Role discipline: policy -> role -> Admin group.
    let role_name = match scope {
        "platform" => "PlatformAdmin",
        _ => "AccountAdmin",
    };
    let role_id = next_id().map_err(errors::any)?;
    app.store
        .role
        .create(&role::Role {
            id: role_id.to_string(),
            account_id: account_id.to_owned(),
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

    let policy_role_id = next_id().map_err(errors::any)?;
    app.store
        .policy_role
        .create(&policy_role::PolicyRole {
            id: policy_role_id.to_string(),
            policy_id: policy_id.to_string(),
            role_id: role_id.to_string(),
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

/// Creates a tenant account, optionally provisioning its administrator
/// user and a subtree-scoped admin policy in one call. The admin policy
/// is attached to the new account, so — a3s style — it only ever applies
/// inside that account subtree.
pub async fn create_account(
    app: AppState,
    input: CreateContent,
) -> Result<Created> {
    if let Some(parent_id) = &input.parent_id {
        let mut parent = account::Account {
            id: parent_id.clone(),
            ..Default::default()
        };
        app.store.account.get(&mut parent).await?;
    }

    let account_id = next_id().map_err(errors::any)?;
    app.store
        .account
        .create(&account::Account {
            id: account_id.to_string(),
            parent_id: input.parent_id.clone(),
            name: input.name,
            desc: input.desc,
            ..Default::default()
        })
        .await?;

    let Some(admin) = input.admin else {
        return Ok(Created {
            id: account_id.to_string(),
            admin_id: None,
        });
    };

    let user_id = next_id().map_err(errors::any)?;
    app.store
        .user
        .create(&user::User {
            id: user_id.to_string(),
            account_id: account_id.to_string(),
            desc: admin.desc,
            claim: admin.claim,
            secret: None,
            password: Some(admin.password),
            status: 1,
            ..Default::default()
        })
        .await?;

    // Role discipline: policy attached to the account (a3s downward
    // propagation) -> account-admin role -> Admin group.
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
        admin_id: Some(user_id.to_string()),
    })
}
