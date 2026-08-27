use rand::distr::SampleString;

use cim_slo::{crypto::password, errors, next_id, Result};
use cim_storage::{
    account, client, connector, user, Interface, List, Pagination,
    WatchInterface,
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

    // Platform administrator: global policy (account_id NULL) bound to
    // the Admin group via the shared provisioning skeleton.
    super::identity::provision_admin(
        &app,
        "platform",
        &account_id.to_string(),
        &user_id.to_string(),
        None,
    )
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
    // RFC 6749 §A.2 calls for client secrets with high entropy. The
    // bootstrap owner client is the operator's first credential, so we
    // issue a 32-character alphanumeric secret — well above the
    // 12-char minimum and resistant to offline guessing after the
    // initial copy into a secret manager. Rotate it after bootstrap
    // via PUT. The cleartext secret leaves the box exactly once, in
    // the HTTP response below; only its argon2 PHC string is stored.
    let cleartext =
        rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 32);
    let secret_hash = password::encrypt(&cleartext, "")?;
    app.store
        .client
        .put(&client::Client {
            id: client_id.to_string(),
            redirect_uris: vec!["http://localhost:30050/redirect".to_owned()],
            secret: secret_hash,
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
        client_secret: Some(cleartext),
    })
}
