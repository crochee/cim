use cim_slo::{errors, next_id, Result};
use cim_storage::{
    account, oidc_provider, user, Interface, List, Pagination, WatchInterface,
};

use crate::oidc::provider::openid_configuration;
use crate::oidc::SELF_PROVIDER_NAME;
use crate::AppState;

/// Result of user creation: the user id. The OAuth client registry is
/// retired, so platform bootstrap no longer mints client credentials —
/// the console/CLI log in with the user's own username/password.
#[derive(Debug, serde::Serialize)]
pub struct Created {
    pub id: String,
}

/// Register cim's own provider row (name = 'cim') at server startup,
/// and ensure the OIDC signing key exists.
///
/// cim is itself an OIDC provider: its `issuer`/`jwks_uri` mirror the
/// discovery document and `attrs` holds the full well-known JSON
/// (built by [`openid_configuration`], the same function the
/// `/.well-known/openid-configuration` endpoint serves) — so the
/// discovery endpoint, the end-user login page (`oidc/end_user.rs`)
/// and the stored record can never drift. Idempotent: an existing row
/// is left untouched, so restarts are no-ops and a pre-provisioned row
/// survives.
///
/// The signing key is provisioned alongside the provider row so the
/// OIDC provider can mint tokens from the very first boot, without a
/// manual `cim-ops keys rotate` step. This is bootstrap-only: it
/// writes a key only when the `Keys` table is empty and never re-keys
/// an existing row — scheduled rotation stays with the cim-ops
/// CronJob.
pub async fn register_self_provider(app: &AppState) -> Result<()> {
    let mut providers = List::default();
    app.store
        .oidc_provider
        .list(
            &oidc_provider::ListParams {
                id: None,
                name: Some(SELF_PROVIDER_NAME.to_string()),
                pagination: Pagination {
                    count_disable: true,
                    limit: 1,
                    ..Default::default()
                },
            },
            &mut providers,
        )
        .await?;
    if providers.data.is_empty() {
        let config = openid_configuration(&app.config);
        let id = next_id().map_err(errors::any)?;
        app.store
            .oidc_provider
            .put(&oidc_provider::OidcProvider {
                id: id.to_string(),
                account_id: None,
                name: SELF_PROVIDER_NAME.to_string(),
                issuer: config.issuer.clone(),
                jwks_uri: Some(config.jwks_uri.clone()),
                audience: None,
                attrs: Some(serde_json::to_value(config).map_err(errors::any)?),
                ..Default::default()
            })
            .await?;
    }

    // The provider can only sign once a signing key row exists; create
    // the initial one when the table is empty (no-op otherwise).
    crate::oidc::key::ensure_initial_key(&app.store.key).await
}

/// Creates a user. With `account_id` the account must exist. Without
/// it, this bootstraps the platform account (first account + platform
/// administrator) and is only allowed while no account exists.
///
/// Unlike tenant creation ([`crate::services::identity::create_account`],
/// which pins the admin user id to the account id), the platform
/// bootstrap mints an independent user id — the same-id convention
/// holds for tenant admins only.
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
        return Ok(Created { id: id.to_string() });
    }

    // Bootstrap: only allowed while the platform has no account yet.
    let mut accounts = List::default();
    app.store
        .account
        .list(
            &account::ListParams {
                id: None,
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

    Ok(Created {
        id: user_id.to_string(),
    })
}
