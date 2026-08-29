use std::{collections::HashSet, ops::Deref, sync::Arc};

use anyhow::Result;
use axum::{
    extract::{FromRef, FromRequestParts},
    http::request::Parts,
};
use cim_storage::Interface;
use sqlx::MySqlPool;
use tokio::sync::OnceCell;
use tracing::info;

use cim_pim::{Pim, Regexp};

use crate::{oidc::token::AccessToken, AppConfig};

pub struct App {
    pub config: AppConfig,
    pub matcher: Pim<Regexp>,
    pub store: Store,
    /// Raw pool handle for health probes (`/readyz`) — the domain stores
    /// hold their own clones; this one answers readiness queries.
    pub pool: MySqlPool,
    /// Outbound audit queue. Request paths enqueue and return
    /// immediately (never block on the database); a dedicated writer
    /// task spawned in [`App::new`] drains it in batches.
    pub audit_tx:
        tokio::sync::mpsc::Sender<cim_storage::audit_event::AuditEvent>,
    /// Signs and verifies access tokens. The signing key is read from
    /// the `Keys` row, with a short-TTL in-process cache serving the
    /// hot path; rotation runs in-process (see
    /// [`crate::services::key::spawn_key_rotation`]) and refreshes
    /// this cache on every rotation.
    pub access_token: AccessToken<cim_storage::KeysImpl>,
    /// Process-lifetime cache of the OP token audience (the self
    /// provider row id). The row is created once by bootstrap and
    /// never changes while the process lives, so high-QPS endpoints
    /// (`/userinfo`) resolve it through [`App::oidc_token_audience`]
    /// — one database read per process, zero afterwards.
    oidc_aud: OnceCell<HashSet<String>>,
}

impl App {
    /// Build the application state.
    ///
    /// `ro` is the optional read-replica pool for read-write
    /// separation: when `Some`, management list scans are routed to
    /// it (see [`cim_storage`] impl constructors), everything else
    /// stays on the primary.
    pub fn new(
        pool: MySqlPool,
        ro: Option<MySqlPool>,
        config: AppConfig,
    ) -> Result<Self> {
        info!("initializing utility services...");

        let matcher = Pim::new(Regexp::new(config.cache_size)?);

        let store = Store::new(pool.clone(), ro);

        let access_token = AccessToken::new(
            cim_storage::KeysImpl::new(pool.clone()),
            config.expiration,
            HashSet::new(),
            config.base_url(),
        );

        // Async audit: the request path only enqueues; this task owns
        // the database writes so audit volume never adds latency or
        // failure to handlers (audit is append-only, at-least-once).
        let (audit_tx, mut audit_rx) = tokio::sync::mpsc::channel::<
            cim_storage::audit_event::AuditEvent,
        >(1024);
        let audit = store.audit.clone();
        tokio::spawn(async move {
            while let Some(event) = audit_rx.recv().await {
                crate::metrics::set_audit_queue_depth(audit_rx.len() as f64);
                if let Err(err) = audit.put(&event).await {
                    tracing::error!(%err, "audit write failed");
                }
            }
        });

        info!("feature services successfully initialized!");
        Ok(Self {
            pool,
            config,
            store,
            matcher,
            audit_tx,
            access_token,
            oidc_aud: OnceCell::new(),
        })
    }

    /// The audience set tokens are minted for (the self provider row
    /// id). Lazily resolved through the store on first use and cached
    /// for the process lifetime — the row is bootstrap-created and
    /// immutable while the server runs, so callers on hot paths
    /// (e.g. `/userinfo`) pay one database read per process.
    pub async fn oidc_token_audience(
        &self,
        store: &dyn crate::oidc::store::OIDCStore,
    ) -> cim_slo::Result<&HashSet<String>> {
        self.oidc_aud
            .get_or_try_init(|| async {
                let id = store.self_provider_id().await?;
                Ok(std::iter::once(id).collect())
            })
            .await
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

/// Every store the server touches, grouped by domain. All entities are
/// plain [`cim_storage::Interface`] implementations — the server is
/// stateless and every replica talks straight to the shared database.
pub struct Store {
    // identity
    pub user: cim_storage::UserImpl,
    pub group: cim_storage::GroupImpl,
    pub group_user: cim_storage::GroupUserImpl,
    pub service_account: cim_storage::ServiceAccountImpl,
    /// Raw account impl for account-chain lookups (STS restrictions,
    /// a3s-style downward policy propagation).
    pub account_impl: cim_storage::AccountImpl,
    pub account: cim_storage::AccountImpl,

    // authorization (role ↔ policy is m:n on `role_policy_binding`,
    // principal ↔ role is polymorphic on `role_assignment`).
    pub statement: cim_storage::PolicyImpl,
    pub policy: cim_storage::PolicyImpl,
    pub role_policy_binding: cim_storage::RolePolicyBindingImpl,
    pub role: cim_storage::RoleImpl,
    pub role_assignment: cim_storage::RoleAssignmentImpl,

    // sts / audit
    pub oidc_provider: cim_storage::OidcProviderImpl,
    pub sts_session: cim_storage::StsSessionImpl,
    pub audit: cim_storage::AuditEventImpl,
    /// Replica-shared login rate limiter (fixed window, MariaDB
    /// rows). Every replica enforces the same aggregate allowance.
    pub login_attempt: cim_storage::LoginAttemptImpl,

    // oidc plumbing
    pub key: cim_storage::KeysImpl,
    pub auth_request: cim_storage::AuthRequestImpl,
    pub auth_code: cim_storage::AuthCodeImpl,
    pub refresh: cim_storage::RefreshTokenImpl,
}
impl Store {
    pub fn new(pool: MySqlPool, ro: Option<MySqlPool>) -> Self {
        // Management list scans are read-replica tolerant; everything
        // else (point reads, writes, OIDC session traffic, keys) stays
        // on the primary for read-your-writes consistency.
        let user =
            cim_storage::UserImpl::with_replica(pool.clone(), ro.clone());
        let group =
            cim_storage::GroupImpl::with_replica(pool.clone(), ro.clone());
        let group_user =
            cim_storage::GroupUserImpl::with_replica(pool.clone(), ro.clone());
        let service_account = cim_storage::ServiceAccountImpl::with_replica(
            pool.clone(),
            ro.clone(),
        );
        let account_impl = cim_storage::AccountImpl::new(pool.clone());
        let account = account_impl.clone();

        let statement =
            cim_storage::PolicyImpl::with_replica(pool.clone(), ro.clone());
        let policy = statement.clone();
        let role_policy_binding =
            cim_storage::RolePolicyBindingImpl::with_replica(
                pool.clone(),
                ro.clone(),
            );
        let role =
            cim_storage::RoleImpl::with_replica(pool.clone(), ro.clone());
        let role_assignment = cim_storage::RoleAssignmentImpl::with_replica(
            pool.clone(),
            ro.clone(),
        );

        let oidc_provider = cim_storage::OidcProviderImpl::new(pool.clone());
        let sts_session = cim_storage::StsSessionImpl::new(pool.clone());
        let audit = cim_storage::AuditEventImpl::with_replica(pool.clone(), ro);
        let login_attempt = cim_storage::LoginAttemptImpl::new(pool.clone());

        let key = cim_storage::KeysImpl::new(pool.clone());
        let auth_request = cim_storage::AuthRequestImpl::new(pool.clone());
        let auth_code = cim_storage::AuthCodeImpl::new(pool.clone());
        let refresh = cim_storage::RefreshTokenImpl::new(pool.clone());
        Self {
            user,
            group,
            group_user,
            service_account,
            account_impl,
            account,
            statement,
            policy,
            role_policy_binding,
            role,
            role_assignment,
            oidc_provider,
            sts_session,
            audit,
            login_attempt,
            key,
            auth_request,
            auth_code,
            refresh,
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
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(
        _: &mut Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self::from_ref(state))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc::store::OIDCStore;
    use async_trait::async_trait;
    use cim_slo::Result as SloResult;
    use cim_storage::{authcode, authrequest, oidc_provider, refresh_token};
    use mockall::mock;

    mock! {
        pub AudStore {}
        #[async_trait]
        impl OIDCStore for AudStore {
            async fn self_provider(&self) -> SloResult<oidc_provider::OidcProvider>;
            async fn self_provider_id(&self) -> SloResult<String>;
            async fn list_providers(&self) -> SloResult<Vec<oidc_provider::OidcProvider>>;
            async fn get_auth_request_by_state(&self, state: &str) -> SloResult<authrequest::AuthRequest>;
            async fn put_auth_request(&self, req: &authrequest::AuthRequest) -> SloResult<()>;
            async fn delete_auth_request(&self, req: &authrequest::AuthRequest) -> SloResult<()>;
            async fn get_auth_code(&self, id: &str) -> SloResult<authcode::AuthCode>;
            async fn put_auth_code(&self, code: &authcode::AuthCode) -> SloResult<()>;
            async fn consume_auth_code(&self, id: &str) -> SloResult<bool>;
            async fn get_refresh(&self, id: &str) -> SloResult<refresh_token::RefreshToken>;
            async fn put_refresh(&self, rt: &refresh_token::RefreshToken) -> SloResult<()>;
            async fn revoke_refresh(&self, id: &str) -> SloResult<()>;
            async fn rotate_refresh(&self, rt: &refresh_token::RefreshToken, expected_token: &str) -> SloResult<bool>;
        }
    }

    /// A lazily-connected pool: `App::new` only constructs store impls
    /// (no queries), so no database is needed to test the cache.
    fn app_without_database() -> App {
        let pool = MySqlPool::connect_lazy("mysql://u:p@127.0.0.1:1/db")
            .expect("lazy pool");
        App::new(pool, None, AppConfig::test_default()).expect("app builds")
    }

    #[tokio::test]
    async fn oidc_token_audience_hits_the_store_once() {
        let app = app_without_database();
        let mut store = MockAudStore::new();
        store
            .expect_self_provider_id()
            .times(1)
            .returning(|| Ok("42".to_owned()));

        let aud = app.oidc_token_audience(&store).await.expect("first hit");
        assert!(aud.contains("42"));

        // Second call is served from the cache — the mockall
        // expectation above is `.times(1)`, so a second store hit
        // panics the test.
        let again = app.oidc_token_audience(&store).await.expect("cache hit");
        assert!(again.contains("42"));
    }
}
