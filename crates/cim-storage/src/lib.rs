pub mod account;
pub mod audit_event;
pub mod authcode;
pub mod authrequest;
pub mod convert;
pub mod group;
pub mod group_user;
pub mod key;
#[cfg(feature = "mariadb")]
mod mariadb;
pub mod mfa_pending;
mod model;
pub mod oidc_provider;
pub mod password_reset;
pub mod policy;
#[cfg(feature = "mariadb")]
mod pool;
pub mod refresh_token;
pub mod role;
pub mod role_assignment;
pub mod role_policy_binding;
pub mod service_account;
pub mod user;

use async_trait::async_trait;
#[cfg(feature = "mariadb")]
pub use mariadb::*;
use serde::{de::DeserializeOwned, Serialize};

use cim_slo::Result;
#[cfg(feature = "mariadb")]
#[allow(unused_imports)]
pub use mariadb::*;
pub use model::{encode_cursor, Claim, ClaimOpts, List, Pagination, ID};
#[cfg(feature = "mariadb")]
pub use pool::{connection_manager, with_advisory_lock};

/// Resolve an id reference used in a `WHERE` against a snowflake-keyed
/// (`BIGINT`) entity column.
///
/// - `Ok(Some(u64))` — snowflake decimal id; compare numerically.
/// - `Ok(None)` — a valid uuid v4 (`cim_slo::is_valid_id`): a first-class
///   id that can never match a `BIGINT` key. Callers map it to
///   not-found / empty-result semantics instead of `BadRequest`.
/// - `Err` (`BadRequest`) — malformed id: neither snowflake decimal nor
///   uuid v4.
///
/// Insert paths (values stored into `BIGINT` columns) keep parsing
/// numeric-only — a uuid row id is not representable there.
pub fn entity_id(id: &str) -> Result<Option<u64>> {
    if let Some(v) = cim_slo::snowflake_id(id) {
        return Ok(Some(v));
    }
    if cim_slo::is_valid_id(id) {
        return Ok(None);
    }
    Err(cim_slo::errors::bad_request("invalid id format"))
}

#[async_trait]
pub trait Interface: Sync {
    type T: DeserializeOwned
        + Serialize
        + Send
        + Sync
        + PartialEq
        + Clone
        + Default
        + 'static;

    type L: Sync + Send;

    /// Create a new row. A unique-key collision surfaces as
    /// [`cim_slo::errors::Error::Conflict`] (HTTP 409) — never a
    /// silent row replacement.
    async fn create(&self, input: &Self::T) -> Result<()>;
    /// Update an existing row by its primary key. Never resurrects
    /// soft-deleted rows; zero affected rows (no-op update or a
    /// concurrent delete) is accepted — callers validated existence
    /// via `get` before updating.
    async fn update(&self, input: &Self::T) -> Result<()>;
    async fn delete(&self, input: &Self::T) -> Result<()>;
    async fn get(&self, output: &mut Self::T) -> Result<()>;
    async fn list(
        &self,
        opts: &Self::L,
        output: &mut List<Self::T>,
    ) -> Result<()>;
}
