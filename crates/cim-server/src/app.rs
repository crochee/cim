use std::{ops::Deref, sync::Arc, time::Duration};

use anyhow::Result;
use axum::{
    extract::{FromRef, FromRequestParts},
    http::request::Parts,
};
use sqlx::MySqlPool;
use tracing::info;

use cim_pim::{Pim, Regexp};

use crate::{cache::TtlCache, oidc::tokenx::AccessToken, AppConfig};

/// How long the self provider id stays cached in-process before a
/// re-read. The OIDC mint and verify paths both resolve it from the
/// cache, so within one process they always agree; a provider-id
/// change converges across replicas within one TTL.
pub const SELF_PROVIDER_ID_CACHE_TTL: Duration = Duration::from_secs(60);

pub struct App {
    pub config: AppConfig,
    pub matcher: Pim<Regexp>,
    pub store: Store,
    /// Raw pool handle for health probes (`/readyz`) — the domain stores
    /// hold their own clones; this one answers readiness queries.
    pub pool: MySqlPool,
    /// Signs and verifies access tokens from the shared `Keys` row,
    /// through a TTL cache (see [`crate::oidc::tokenx`]) with an
    /// unknown-`kid` reload fallback, so a rotation by any replica is
    /// visible within one cache TTL (see
    /// [`crate::services::key::spawn_key_rotation`]).
    pub access_token: AccessToken<cim_storage::KeysImpl>,
    /// The self provider id, TTL-cached (see
    /// [`SELF_PROVIDER_ID_CACHE_TTL`]) so the OIDC grant and userinfo
    /// paths need no per-request store read to know their audience.
    pub self_provider_id: TtlCache<String>,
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
            config.base_url(),
        );
        // File mode (SEC-02): the signing key comes from an
        // operator-managed file (mounted Secret) instead of the DB.
        let access_token = match &config.signing_key_file {
            Some(path) => {
                let loaded = crate::services::key::load_key_file(path)
                    .map_err(|err| {
                        cim_slo::errors::Error::internal(format!(
                            "cannot load signing key file {path}: {err}"
                        ))
                    })?;
                info!(
                    path = %path,
                    "signing key loaded from file; DB rotation disabled"
                );
                access_token.with_file_key(std::sync::Arc::new(loaded))
            }
            None => access_token,
        };

        let self_provider_id = TtlCache::new(SELF_PROVIDER_ID_CACHE_TTL);

        info!("feature services successfully initialized!");
        Ok(Self {
            pool,
            config,
            store,
            matcher,
            access_token,
            self_provider_id,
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

/// Every store the server touches, grouped by domain. All entities are
/// plain [`cim_storage::Interface`] implementations — the server is
/// stateless and every replica talks straight to the shared database.
pub struct Store {
    // identity
    pub user: cim_storage::UserImpl,
    pub group: cim_storage::GroupImpl,
    pub group_user: cim_storage::GroupUserImpl,
    pub service_account: cim_storage::ServiceAccountImpl,
    /// Account CRUD plus account-chain lookups (STS restrictions,
    /// a3s-style downward policy propagation).
    pub account: cim_storage::AccountImpl,

    // authorization (role ↔ policy is m:n on `role_policy_binding`,
    // principal ↔ role is polymorphic on `role_assignment`).
    /// Policy CRUD plus statement evaluation for the PDP.
    pub policy: cim_storage::PolicyImpl,
    pub role_policy_binding: cim_storage::RolePolicyBindingImpl,
    pub role: cim_storage::RoleImpl,
    pub role_assignment: cim_storage::RoleAssignmentImpl,

    // federation / audit
    pub oidc_provider: cim_storage::OidcProviderImpl,
    pub audit: cim_storage::AuditEventImpl,
    /// Replica-shared login rate limiter (fixed window, MariaDB
    /// rows). Every replica enforces the same aggregate allowance.
    pub login_attempt: cim_storage::LoginAttemptImpl,

    // oidc plumbing
    pub key: cim_storage::KeysImpl,
    pub auth_request: cim_storage::AuthRequestImpl,
    pub auth_code: cim_storage::AuthCodeImpl,
    /// Second-factor challenges pending a TOTP code (login flow).
    pub mfa_pending: cim_storage::MfaPendingImpl,
    /// One-time password-reset / invite codes (digest-only rows).
    pub password_reset: cim_storage::PasswordResetImpl,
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
        let account = cim_storage::AccountImpl::new(pool.clone());

        let policy =
            cim_storage::PolicyImpl::with_replica(pool.clone(), ro.clone());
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
        let audit = cim_storage::AuditEventImpl::with_replica(pool.clone(), ro);
        let login_attempt = cim_storage::LoginAttemptImpl::new(pool.clone());

        let key = cim_storage::KeysImpl::new(pool.clone());
        let auth_request = cim_storage::AuthRequestImpl::new(pool.clone());
        let auth_code = cim_storage::AuthCodeImpl::new(pool.clone());
        let mfa_pending = cim_storage::MfaPendingImpl::new(pool.clone());
        let password_reset = cim_storage::PasswordResetImpl::new(pool.clone());
        let refresh = cim_storage::RefreshTokenImpl::new(pool.clone());
        Self {
            user,
            group,
            group_user,
            service_account,
            account,
            policy,
            role_policy_binding,
            role,
            role_assignment,
            oidc_provider,
            audit,
            login_attempt,
            key,
            auth_request,
            auth_code,
            mfa_pending,
            password_reset,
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
