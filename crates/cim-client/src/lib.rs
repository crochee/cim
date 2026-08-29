//! # cim-client
//!
//! Async Rust client SDK for the [cim](https://github.com/) identity &
//! access management server. One [`CimClient`] per server, one optional
//! [`SessionManager`] for bearer auth with transparent refresh, typed
//! handles for every management resource.
//!
//! ```no_run
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! use std::sync::Arc;
//! use cim_client::{CimClient, SessionManager};
//!
//! let session = Arc::new(SessionManager::new("http://localhost:30050")?);
//! let client = CimClient::new("http://localhost:30050")?.with_session(session);
//! // Establish a session before calling the API — e.g. adopt the
//! // TokenResponse from the authorization_code (browser) flow.
//! // client.session().unwrap().adopt(response, Some("admin")).await?;
//!
//! for account in client.accounts().list(Default::default()).await?.data {
//!     println!("{} {}", account.id, account.name);
//! }
//! # Ok(())
//! # }
//! ```

mod client;
mod resources;
mod session;
mod tokens;
mod types;

pub use cim_slo::errors::Error;
pub use cim_slo::Result;
pub use client::CimClient;
pub use resources::{
    Accounts, AuditEvents, GroupUsers, Groups, OidcProviders, Policies, Users,
};
pub use session::{SessionManager, SessionState};
pub use tokens::Tokens;
pub use types::*;
