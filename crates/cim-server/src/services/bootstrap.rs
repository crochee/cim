use cim_slo::{errors, next_id, Result};
use cim_storage::{
    account,
    key::{Keys, VerificationKey},
    oidc_provider, user, Interface, List, Pagination,
};
use tracing::info;

use crate::oidc::SELF_PROVIDER_NAME;
use crate::services::key;
use crate::AppState;

/// Result of user creation: the user id. The OAuth client registry is
/// retired, so platform bootstrap no longer mints client credentials —
/// the console/CLI log in with the user's own username/password.
///
/// Invited users (`invite: true`) additionally report how the invite
/// code left the server: `delivered` (SMTP) and, in dev / self-host
/// mode, the code itself (`token`).
#[derive(Debug, serde::Serialize)]
pub struct Created {
    pub id: String,
    /// Present on `invite: true` creates: whether the one-time code
    /// was emailed (SMTP configured + invitee address present).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivered: Option<bool>,
    /// The one-time invite code, present only when it was NOT emailed
    /// (dev / self-host mode). The caller must surface it to the
    /// invitee out of band.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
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
    store.create(&row).await?;
    info!("initial signing key created");
    Ok(())
}

/// Register cim's own provider row (name = 'cim') at server startup,
/// and ensure the OIDC signing key exists.
///
/// cim is itself an OIDC provider. The row stores only what is not
/// derivable: the `issuer`. The OP's own discovery document is
/// composed from the server config at request time
/// (`crate::oidc::provider::discovery`), so nothing about the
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
                visible_account_id: None,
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
        // The self row stores only what is not derivable: the issuer.
        // It carries no client credentials — every self-OP grant path
        // (code + PKCE, password, refresh) authenticates the user, not
        // an OAuth client.
        app.store
            .oidc_provider
            .create(&oidc_provider::OidcProvider {
                id: id.to_string(),
                name: SELF_PROVIDER_NAME.to_string(),
                issuer: app.config.base_url(),
                audience: None,
                ..Default::default()
            })
            .await?;
    }

    // The provider can only sign once a signing key row exists; create
    // the initial one when the table is empty (no-op otherwise). In
    // file mode the signing key is operator-managed — no DB row is
    // created and rotation stays disabled.
    if app.config.signing_key_file.is_none() {
        ensure_initial_key(&app.store.key).await
    } else {
        tracing::warn!(
            "signing key managed externally (signing_key_file); \
             skipping DB key bootstrap"
        );
        Ok(())
    }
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
    let invite = input.invite;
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
                // Invited users hold no credential until they claim
                // the code: `password` is ignored, status starts
                // disabled so the auth gate rejects them.
                password: if invite { None } else { input.password },
                attrs: input.attrs,
                status: if invite { 0 } else { 1 },
                ..Default::default()
            })
            .await?;
        let id = id.to_string();
        if invite {
            return invite_created(&app, &id).await;
        }
        return Ok(Created {
            id,
            delivered: None,
            token: None,
        });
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
    // Explicit platform marker — the authorization layer's platform
    // boundary is this flag, not id heuristics.
    app.store
        .account
        .mark_platform(&account_id.to_string())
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
            // Same invite contract as the account-scoped branch:
            // no credential, disabled until the code is claimed.
            password: if invite { None } else { input.password },
            status: if invite { 0 } else { 1 },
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

    let id = user_id.to_string();
    if invite {
        return invite_created(&app, &id).await;
    }
    Ok(Created {
        id,
        delivered: None,
        token: None,
    })
}

/// Mint + deliver the invite code for a freshly created (still
/// disabled) user and shape the create response. SMTP delivery when
/// configured; the code itself in dev / self-host mode.
async fn invite_created(app: &AppState, user_id: &str) -> Result<Created> {
    let mut user = user::User {
        id: user_id.to_owned(),
        ..Default::default()
    };
    app.store.user.get(&mut user).await?;
    let delivery = super::password_reset::issue(
        app,
        "invite",
        super::password_reset::INVITE_TTL_SECS,
        &user,
    )
    .await?;
    Ok(Created {
        id: user_id.to_owned(),
        delivered: Some(delivery.delivered),
        token: delivery.token,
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
        async fn create(&self, input: &Self::T) -> Result<()> {
            self.put(input)
        }
        async fn update(&self, input: &Self::T) -> Result<()> {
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
