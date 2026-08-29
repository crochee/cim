//! Aggregate storage facade for the OIDC tree.
//!
//! Every handler under [`crate::oidc`] used to reach into
//! [`crate::AppState::Store`] directly, repeating the same
//! `list(name=Some(SELF_PROVIDER_NAME), limit=1)` block five times and
//! threading five references through every grant struct. This trait
//! is the one narrow seam between OP logic and storage: tests build
//! a single mock, grants receive `&dyn OIDCStore`, and the
//! `AppState`-backed implementation lives in [`OIDCStoreImpl`].
//!
//! The interface is intentionally narrow and OIDC-shaped — not a
//! generic `storage::*` re-export. Methods take domain values
//! (scopes, redirect_uri, client_id) and return the domain shape the
//! handlers already work with.

use async_trait::async_trait;

use cim_slo::{errors, Result};
use cim_storage::{
    authcode, authrequest, oidc_provider, refresh_token, Interface, List,
    Pagination,
};

use crate::oidc::protocol::SELF_PROVIDER_NAME;
use crate::AppState;

/// Every storage operation the OIDC tree needs. The implementation
/// (`OIDCStoreImpl`) just delegates to the concrete stores in
/// `AppState::Store`; tests substitute [`mockall`] doubles.
#[async_trait]
pub trait OIDCStore: Send + Sync {
    async fn self_provider(&self) -> Result<oidc_provider::OidcProvider>;
    async fn self_provider_id(&self) -> Result<String>;
    async fn list_providers(&self) -> Result<Vec<oidc_provider::OidcProvider>>;

    async fn get_auth_request_by_state(
        &self,
        state: &str,
    ) -> Result<authrequest::AuthRequest>;
    async fn put_auth_request(
        &self,
        req: &authrequest::AuthRequest,
    ) -> Result<()>;
    async fn delete_auth_request(
        &self,
        req: &authrequest::AuthRequest,
    ) -> Result<()>;

    async fn get_auth_code(&self, id: &str) -> Result<authcode::AuthCode>;
    async fn put_auth_code(&self, code: &authcode::AuthCode) -> Result<()>;
    /// Atomically consume a single-use authorization code. `true`
    /// when this call deleted the row (the grant may mint tokens),
    /// `false` when the code was already gone. The grant MUST gate
    /// issuance on this result — a read-then-delete window would let
    /// two replicas redeem the same code.
    async fn consume_auth_code(&self, id: &str) -> Result<bool>;

    async fn get_refresh(
        &self,
        id: &str,
    ) -> Result<refresh_token::RefreshToken>;
    async fn put_refresh(&self, rt: &refresh_token::RefreshToken)
        -> Result<()>;
    async fn revoke_refresh(&self, id: &str) -> Result<()>;
    /// Compare-and-swap rotation of a refresh session: write `rt`
    /// only while the stored row still holds `expected_token` and is
    /// alive. `true` = this rotation landed; `false` = concurrent use
    /// (revoke the family, reject the grant).
    async fn rotate_refresh(
        &self,
        rt: &refresh_token::RefreshToken,
        expected_token: &str,
    ) -> Result<bool>;
}

/// `AppState`-backed implementation. Cheap to clone — every field is
/// already an `Arc`-wrapped handle.
pub struct OIDCStoreImpl {
    pub state: AppState,
}

impl OIDCStoreImpl {
    pub fn new(state: AppState) -> Self {
        Self { state }
    }
}

#[async_trait]
impl OIDCStore for OIDCStoreImpl {
    async fn self_provider(&self) -> Result<oidc_provider::OidcProvider> {
        let providers = self.list_providers().await?;
        providers
            .into_iter()
            .find(|p| p.name == SELF_PROVIDER_NAME)
            .ok_or_else(|| errors::forbidden("self provider not registered"))
    }

    /// The self provider id, served from the process-local TTL cache
    /// ([`crate::app::SELF_PROVIDER_ID_CACHE_TTL`]). Grant minting
    /// (`authorize::code`, `authorize::refresh`) and verification
    /// (`provider::userinfo`) all resolve it through the same cache,
    /// so within one replica they always agree on the audience; a
    /// provider-id change converges across replicas within one TTL.
    async fn self_provider_id(&self) -> Result<String> {
        self.state
            .self_provider_id
            .get_or_load(|| async {
                let provider = self.self_provider().await?;
                Ok(if provider.id.is_empty() {
                    SELF_PROVIDER_NAME.to_owned()
                } else {
                    provider.id
                })
            })
            .await
    }

    async fn list_providers(&self) -> Result<Vec<oidc_provider::OidcProvider>> {
        let mut providers = List::default();
        self.state
            .store
            .oidc_provider
            .list(
                &oidc_provider::ListParams {
                    id: None,
                    name: None,
                    pagination: Pagination {
                        count_disable: true,
                        limit: 1000,
                        ..Default::default()
                    },
                },
                &mut providers,
            )
            .await?;
        Ok(providers.data)
    }

    async fn get_auth_request_by_state(
        &self,
        state: &str,
    ) -> Result<authrequest::AuthRequest> {
        self.state.store.auth_request.get_by_state(state).await
    }

    async fn put_auth_request(
        &self,
        req: &authrequest::AuthRequest,
    ) -> Result<()> {
        self.state.store.auth_request.put(req).await
    }

    async fn delete_auth_request(
        &self,
        req: &authrequest::AuthRequest,
    ) -> Result<()> {
        self.state.store.auth_request.delete(req).await
    }

    async fn get_auth_code(&self, id: &str) -> Result<authcode::AuthCode> {
        let mut code = authcode::AuthCode {
            id: id.to_owned(),
            ..Default::default()
        };
        self.state.store.auth_code.get(&mut code).await?;
        Ok(code)
    }

    async fn put_auth_code(&self, code: &authcode::AuthCode) -> Result<()> {
        self.state.store.auth_code.put(code).await
    }

    async fn consume_auth_code(&self, id: &str) -> Result<bool> {
        self.state.store.auth_code.consume(id).await
    }

    async fn get_refresh(
        &self,
        id: &str,
    ) -> Result<refresh_token::RefreshToken> {
        let mut rt = refresh_token::RefreshToken {
            id: id.to_owned(),
            ..Default::default()
        };
        self.state.store.refresh.get(&mut rt).await?;
        Ok(rt)
    }

    async fn put_refresh(
        &self,
        rt: &refresh_token::RefreshToken,
    ) -> Result<()> {
        self.state.store.refresh.put(rt).await
    }

    async fn revoke_refresh(&self, id: &str) -> Result<()> {
        self.state.store.refresh.revoke(id).await
    }

    async fn rotate_refresh(
        &self,
        rt: &refresh_token::RefreshToken,
        expected_token: &str,
    ) -> Result<bool> {
        self.state
            .store
            .refresh
            .rotate_cas(rt, expected_token)
            .await
    }
}
