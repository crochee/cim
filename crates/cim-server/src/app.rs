use std::{collections::HashSet, ops::Deref, sync::Arc};

use anyhow::Result;
use axum::{
    extract::{FromRef, FromRequestParts},
    http::request::Parts,
};
use sqlx::MySqlPool;
use tracing::info;

use cim_pim::{Pim, Regexp};
use cim_slo::errors;

use crate::{
    oidc::{
        key::{KeyRotator, RotationStrategy},
        token::AccessToken,
    },
    AppConfig,
};

pub struct App {
    pub config: AppConfig,
    pub matcher: Pim<Regexp>,
    pub store: Store,
    /// Raw pool handle for health probes (`/readyz`) — the domain stores
    /// hold their own clones; this one answers readiness queries.
    pub pool: MySqlPool,
    pub key_rotator: KeyRotator<cim_storage::KeysImpl>,
    pub access_token: AccessToken<cim_storage::KeysImpl>,
}

impl App {
    pub fn new(pool: MySqlPool, config: AppConfig) -> Result<Self> {
        info!("initializing utility services...");

        let matcher = Pim::new(Regexp::new(config.cache_size)?);

        let store = Store::new(pool.clone());

        let key_rotator = KeyRotator::new(
            cim_storage::KeysImpl::new(pool.clone()),
            RotationStrategy {
                rotation_frequency: 60 * 60,
                keep: 60 * 60,
            },
        );

        let access_token = AccessToken::new(
            cim_storage::KeysImpl::new(pool.clone()),
            config.expiration,
            HashSet::new(),
            format!("http://{}:{}", config.issuer, config.port),
        );
        info!("feature services successfully initialized!");
        Ok(Self {
            pool,
            config,
            store,
            matcher,
            key_rotator,
            access_token,
        })
    }

    /// In-process readiness checks. Each entry is `(check name, passed)`.
    ///
    /// The database check issues a trivial `SELECT 1` with a 1s budget:
    /// readiness means "route traffic here *now*", so a dependency that
    /// cannot answer within the probe budget must pull this instance
    /// out of rotation (503 on `/readyz`).
    pub async fn readiness_checks(&self) -> Vec<(&'static str, bool)> {
        let database = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            sqlx::query("SELECT 1").execute(&self.pool),
        )
        .await
        .map(|result| result.is_ok())
        .unwrap_or(false);
        vec![("database", database)]
    }
}

/// Every store the server touches, grouped by domain. Entities are
/// wrapped in [`cim_storage::WatchStore`] when they support the
/// SSE/WebSocket watch API.
pub struct Store {
    // identity
    pub user: cim_storage::WatchStore<cim_storage::UserImpl>,
    pub group: cim_storage::WatchStore<cim_storage::GroupImpl>,
    pub group_user: cim_storage::WatchStore<cim_storage::GroupUserImpl>,
    pub service_account:
        cim_storage::WatchStore<cim_storage::ServiceAccountImpl>,
    /// Raw account impl for account-chain lookups (STS restrictions,
    /// a3s-style downward policy propagation).
    pub account_impl: cim_storage::AccountImpl,
    pub account: cim_storage::WatchStore<cim_storage::AccountImpl>,

    // authorization (role discipline: policy -> role -> principal)
    pub statement: cim_storage::PolicyImpl,
    pub policy: cim_storage::WatchStore<cim_storage::PolicyImpl>,
    pub policy_role: cim_storage::WatchStore<cim_storage::PolicyRoleImpl>,
    pub role: cim_storage::WatchStore<cim_storage::RoleImpl>,
    pub role_assignment:
        cim_storage::WatchStore<cim_storage::RoleAssignmentImpl>,

    // sts / audit
    pub revocation: cim_storage::RevocationImpl,
    pub oidc_provider: cim_storage::WatchStore<cim_storage::OidcProviderImpl>,
    pub sts_session: cim_storage::StsSessionImpl,
    pub audit: cim_storage::AuditEventImpl,

    // oidc plumbing
    pub key: cim_storage::KeysImpl,
    pub auth_request: cim_storage::AuthRequestImpl,
    pub auth_code: cim_storage::AuthCodeImpl,
    pub connector: cim_storage::ConnectorImpl,
    pub client: cim_storage::ClientImpl,
    pub refresh: cim_storage::RefreshTokenImpl,
    pub offline_session: cim_storage::OfflineSessionImpl,
}

impl Store {
    pub fn new(pool: MySqlPool) -> Self {
        let user = cim_storage::WatchStore::new(cim_storage::UserImpl::new(
            pool.clone(),
        ));
        let group = cim_storage::WatchStore::new(cim_storage::GroupImpl::new(
            pool.clone(),
        ));
        let group_user = cim_storage::WatchStore::new(
            cim_storage::GroupUserImpl::new(pool.clone()),
        );
        let service_account = cim_storage::WatchStore::new(
            cim_storage::ServiceAccountImpl::new(pool.clone()),
        );
        let account_impl = cim_storage::AccountImpl::new(pool.clone());
        let account = cim_storage::WatchStore::new(account_impl.clone());

        let statement = cim_storage::PolicyImpl::new(pool.clone());
        let policy = cim_storage::WatchStore::new(statement.clone());
        let policy_role = cim_storage::WatchStore::new(
            cim_storage::PolicyRoleImpl::new(pool.clone()),
        );
        let role = cim_storage::WatchStore::new(cim_storage::RoleImpl::new(
            pool.clone(),
        ));
        let role_assignment = cim_storage::WatchStore::new(
            cim_storage::RoleAssignmentImpl::new(pool.clone()),
        );

        let revocation = cim_storage::RevocationImpl::new(pool.clone());
        let oidc_provider = cim_storage::WatchStore::new(
            cim_storage::OidcProviderImpl::new(pool.clone()),
        );
        let sts_session = cim_storage::StsSessionImpl::new(pool.clone());
        let audit = cim_storage::AuditEventImpl::new(pool.clone());

        let key = cim_storage::KeysImpl::new(pool.clone());
        let auth_request = cim_storage::AuthRequestImpl::new(pool.clone());
        let auth_code = cim_storage::AuthCodeImpl::new(pool.clone());
        let connector = cim_storage::ConnectorImpl::new(pool.clone());
        let client = cim_storage::ClientImpl::new(pool.clone());
        let refresh = cim_storage::RefreshTokenImpl::new(pool.clone());
        let offline_session = cim_storage::OfflineSessionImpl::new(pool);
        Self {
            user,
            group,
            group_user,
            service_account,
            account_impl,
            account,
            statement,
            policy,
            policy_role,
            role,
            role_assignment,
            revocation,
            oidc_provider,
            sts_session,
            audit,
            key,
            auth_request,
            auth_code,
            connector,
            client,
            refresh,
            offline_session,
        }
    }
}

#[derive(Clone)]
pub struct AppState(pub Arc<App>);

// deref so you can still access the inner fields easily
impl Deref for AppState {
    type Target = App;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<S> FromRequestParts<S> for AppState
where
    Self: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = errors::WithBacktrace;
    async fn from_request_parts(
        _: &mut Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self::from_ref(state))
    }
}
