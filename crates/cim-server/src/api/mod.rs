//! Management API (`/apis/v1/...`) — thin HTTP controllers grouped by
//! domain. Business logic lives in [`crate::services`]; policy decisions
//! in [`crate::services::authorization`].
//!
//! - [`identity`]: accounts, users, groups, service accounts
//! - [`authz`]: policies, roles, role assignments, the `/authz` check
//! - [`sts`]: session admin, OIDC provider trust, internal tokens

pub mod authz;
pub mod identity;
pub mod sts;

use axum::{
    response::{IntoResponse, Response},
    Json,
};
use cim_storage::{Interface, List};

use crate::error::Result;

/// Shared list handler: the collection is served as a plain JSON
/// payload (RESTful — no SSE watch stream).
pub async fn list<W>(store: W, opts: W::L) -> Result<Response>
where
    W: Interface + Send + 'static + Sync,
{
    let mut list = List::default();
    store.list(&opts, &mut list).await?;
    Ok(Json(list).into_response())
}
