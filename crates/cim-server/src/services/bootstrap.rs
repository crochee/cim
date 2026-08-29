use cim_slo::{errors, next_id, Result};
use cim_storage::{
    account,
    key::{Keys, VerificationKey},
    oidc_provider, user, Interface, List, Pagination,
};
use rand::distr::SampleString;
use tracing::info;

use crate::oidc::SELF_PROVIDER_NAME;
use crate::services::key;
use crate::AppState;

/// Result of user creation: the user id. The OAuth client registry is
/// retired, so platform bootstrap no longer mints client credentials —
/// the console/CLI log in with the user's own username/password.
#[derive(Debug, serde::Serialize)]
pub struct Created {
    pub id: String,
}

/// Initial-key cadence lives in [`crate::services::key`] so the
/// bootstrap row and the in-process rotator agree on cadence and
/// verification grace.
use crate::services::key::{KEEP_SECS, ROTATION_FREQUENCY_SECS};

/// Bootstrap-only signing-key provisioning: when the `Keys` table is
/// empty, write the initial RSA-2048 row so the OIDC provider can sign
/// tokens from the very first request.
///
/// This deliberately never touches an existing row — scheduled rotation
/// (re-key cadence, `next_rotation` churn, verification-key pruning)
/// stays owned by the in-process rotator (see
/// [`crate::services::key::spawn_key_rotation`]). This is the
/// empty-table branch of that same pipeline.
pub async fn ensure_initial_key<S>(store: &S) -> Result<()>
where
    S: Interface<T = Keys, L = ()>,
{
    let mut output: List<Keys> = List::default();
    store.list(&(), &mut output).await?;

    if !output.data.is_empty() {
        return Ok(());
    }

    let (signing_key, signing_key_pub) = key::create_key()?;
    let now_time = key::time_now();
    let row = Keys {
        id: next_id().map_err(errors::any)?.to_string(),
        signing_key,
        signing_key_pub: signing_key_pub.clone(),
        verification_keys: vec![VerificationKey {
            expiry: now_time + KEEP_SECS,
            public_key: signing_key_pub,
        }],
        next_rotation: now_time + ROTATION_FREQUENCY_SECS,
    };
    store.put(&row).await?;
    info!("initial signing key created");
    Ok(())
}

/// Register cim's own provider row (name = 'cim') at server startup,
/// and ensure the OIDC signing key exists.
///
/// cim is itself an OIDC provider. The row stores only what is not
/// derivable: the `issuer` and the RP `client_secret`. The OP's own
/// discovery document is composed from the server config at request
/// time (`crate::oidc::provider::discovery`), so nothing about the
/// endpoints or capability lists is persisted.
/// Idempotent: an existing row is left untouched, so restarts are
/// no-ops and a pre-provisioned row survives.
///
/// The signing key is provisioned alongside the provider row so the
/// OIDC provider can mint tokens from the very first boot — no
/// external seeding step. This is bootstrap-only: it writes a key
/// only when the `Keys` table is empty and never re-keys an existing
/// row — scheduled rotation stays with the in-process rotator.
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
        let id = next_id().map_err(errors::any)?;
        // A fresh client secret so the self row is a complete
        // confidential client record. Everything else the row could
        // carry (endpoints, capability lists) is served from the
        // issuer's well-known document — composed from the config, not
        // stored.
        let client_secret =
            rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 40);
        app.store
            .oidc_provider
            .put(&oidc_provider::OidcProvider {
                id: id.to_string(),
                name: SELF_PROVIDER_NAME.to_string(),
                issuer: app.config.base_url(),
                audience: None,
                client_id: None,
                client_secret: Some(client_secret),
                ..Default::default()
            })
            .await?;
    }

    // The provider can only sign once a signing key row exists; create
    // the initial one when the table is empty (no-op otherwise).
    ensure_initial_key(&app.store.key).await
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
            .put(&user::User {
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
        .put(&account::Account {
            id: account_id.to_string(),
            name: "platform".to_owned(),
            desc: "platform account".to_owned(),
            ..Default::default()
        })
        .await?;

    let user_id = next_id().map_err(errors::any)?;
    app.store
        .user
        .put(&user::User {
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

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use mockall::mock;

    use super::*;

    mock! {
        pub KeyStore {
            fn list(&self, opts: &(), output: &mut List<Keys>) -> Result<()>;
            fn put(&self, input: &Keys) -> Result<()>;
        }
    }

    #[async_trait]
    impl Interface for MockKeyStore {
        type T = Keys;
        type L = ();
        async fn put(&self, input: &Self::T) -> Result<()> {
            self.put(input)
        }
        async fn delete(&self, _input: &Self::T) -> Result<()> {
            unimplemented!()
        }
        async fn get(&self, _output: &mut Self::T) -> Result<()> {
            unimplemented!()
        }
        async fn list(
            &self,
            opts: &Self::L,
            output: &mut List<Self::T>,
        ) -> Result<()> {
            self.list(opts, output)
        }
    }

    #[tokio::test]
    async fn ensure_initial_key_creates_when_table_empty() {
        let mut store = MockKeyStore::new();
        store.expect_list().returning(|_, output| {
            output.data = Vec::new();
            output.total = 0;
            Ok(())
        });
        store
            .expect_put()
            .withf(|k: &Keys| {
                k.signing_key.key_id.is_some()
                    && k.signing_key_pub.key_id.is_some()
                    && k.verification_keys.len() == 1
                    && k.next_rotation
                        > key::time_now() + ROTATION_FREQUENCY_SECS - 2
                    && k.verification_keys[0].expiry > key::time_now()
            })
            .returning(|_| Ok(()));

        ensure_initial_key(&store)
            .await
            .expect("initial key creation should succeed");
    }

    #[tokio::test]
    async fn ensure_initial_key_skips_existing_row() {
        let (signing_key, signing_key_pub) = key::create_key().unwrap();
        let mut store = MockKeyStore::new();
        store.expect_list().returning(move |_, output| {
            output.data = vec![Keys {
                id: "1".to_string(),
                signing_key: signing_key.clone(),
                signing_key_pub: signing_key_pub.clone(),
                verification_keys: vec![VerificationKey {
                    expiry: key::time_now() + KEEP_SECS,
                    public_key: signing_key_pub.clone(),
                }],
                next_rotation: key::time_now() + ROTATION_FREQUENCY_SECS,
            }];
            output.total = 1;
            Ok(())
        });
        store.expect_put().never();

        ensure_initial_key(&store)
            .await
            .expect("existing key should be left untouched");
    }
}
