use rand::distr::SampleString;

use cim_pim::{Effect, Statement};
use cim_slo::{errors, next_id, Result};
use cim_storage::{
    account, client, connector, group, group_user, policy, policy_role, role,
    role_assignment, user, Interface, List, Pagination, WatchInterface,
};

use crate::AppState;

/// Result of user creation: the user id, plus the OAuth client
/// credentials when this call bootstrapped the platform.
#[derive(Debug, serde::Serialize)]
pub struct Created {
    pub id: String,
    /// OAuth client credentials minted during platform bootstrap.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
}

/// Creates a user. With `account_id` the account must exist. Without it,
/// this bootstraps the platform account (first account + platform
/// administrator) and is only allowed while no account exists.
pub async fn create_user(
    app: AppState,
    input: user::Content,
) -> Result<Created> {
    if let Some(account_id) = &input.account_id {
        let mut account = account::Account {
            id: account_id.clone(),
            ..Default::default()
        };
        app.store.account.get(&mut account).await?;
        let id = next_id().map_err(errors::any)?;
        app.store
            .user
            .create(&user::User {
                id: id.to_string(),
                account_id: account_id.clone(),
                desc: input.desc,
                claim: input.claim,
                secret: None,
                password: Some(input.password),
                attrs: input.attrs,
                status: 1,
                ..Default::default()
            })
            .await?;
        return Ok(Created {
            id: id.to_string(),
            client_id: None,
            client_secret: None,
        });
    }

    // Bootstrap: only allowed while the platform has no account yet.
    let mut accounts = List::default();
    app.store
        .account
        .list(
            &account::ListParams {
                id: None,
                parent_id: None,
                name: None,
                pagination: Pagination {
                    limit: 1,
                    count_disable: true,
                    ..Default::default()
                },
            },
            &mut accounts,
        )
        .await?;
    if !accounts.data.is_empty() {
        return Err(errors::forbidden(
            "account_id is required to create a user",
        ));
    }

    let account_id = next_id().map_err(errors::any)?;
    app.store
        .account
        .create(&account::Account {
            id: account_id.to_string(),
            parent_id: None,
            name: "platform".to_owned(),
            desc: "platform account".to_owned(),
            ..Default::default()
        })
        .await?;

    let user_id = next_id().map_err(errors::any)?;
    app.store
        .user
        .create(&user::User {
            id: user_id.to_string(),
            account_id: account_id.to_string(),
            desc: input.desc,
            claim: input.claim,
            secret: None,
            password: Some(input.password),
            status: 1,
            ..Default::default()
        })
        .await?;

    let group_id = next_id().map_err(errors::any)?;
    app.store
        .group
        .create(&group::Group {
            id: group_id.to_string(),
            account_id: account_id.to_string(),
            name: "Admin".to_owned(),
            desc: "platform admin".to_owned(),
            ..Default::default()
        })
        .await?;

    let group_user_id = next_id().map_err(errors::any)?;
    app.store
        .group_user
        .create(&group_user::GroupUser {
            id: group_user_id.to_string(),
            group_id: group_id.to_string(),
            user_id: user_id.to_string(),
            ..Default::default()
        })
        .await?;

    // Platform administrator: global policy (account_id NULL) bound to
    // the Admin group.
    // Role discipline: policy -> role -> Admin group.
    let role_id = next_id().map_err(errors::any)?;
    app.store
        .role
        .create(&role::Role {
            id: role_id.to_string(),
            account_id: account_id.to_string(),
            name: "PlatformAdmin".to_owned(),
            desc: "platform administrator".to_owned(),
            ..Default::default()
        })
        .await?;

    let policy_id = next_id().map_err(errors::any)?;
    app.store
        .policy
        .create(&policy::Policy {
            id: policy_id.to_string(),
            account_id: None,
            desc: "platform admin".to_owned(),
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

    let connector_id = next_id().map_err(errors::any)?;
    app.store
        .connector
        .put(&connector::Connector {
            id: connector_id.to_string(),
            connector_type: "local".to_owned(),
            name: "owner".to_owned(),
            response_version: "v1.0.0".to_owned(),
            config: "{}".to_owned(),
            connector_data: None,
        })
        .await?;

    let client_id = next_id().map_err(errors::any)?;
    let secret = rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 12);
    app.store
        .client
        .put(&client::Client {
            id: client_id.to_string(),
            redirect_uris: vec!["http://localhost:30050/redirect".to_owned()],
            secret: secret.clone(),
            name: "owner".to_owned(),
            logo_url: "".to_owned(),
            account_id: account_id.to_string(),
            ..Default::default()
        })
        .await?;

    // The only channel to hand the operator the bootstrap client
    // credentials is this response.
    Ok(Created {
        id: user_id.to_string(),
        client_id: Some(client_id.to_string()),
        client_secret: Some(secret),
    })
}
