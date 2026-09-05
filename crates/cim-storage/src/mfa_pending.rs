use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};

use crate::Claim;

/// One row per login round-trip paused at the second factor: the
/// password leg authenticated, the TOTP code has not. Short-lived
/// (TTL-bound, GC'd by the cleanup loop) and one-shot — the row is
/// deleted the moment a code verifies, so a replayed POST cannot
/// reuse the challenge. The claim stored here is the authenticated
/// identity's, carried over from the password leg so the `/login/mfa`
/// finalizer can mint the auth code without re-authenticating. The
/// TOTP secret itself never lands in this table.
#[derive(
    Debug, Default, Deserialize, Serialize, Clone, PartialEq, utoipa::ToSchema,
)]
pub struct MfaPending {
    pub id: String,
    /// Authenticated user awaiting the second factor (snowflake id).
    pub user_id: String,
    pub claim: Claim,
    /// The `auth_request` state this challenge belongs to.
    pub state: String,
    /// Unix seconds; the cleanup loop purges expired rows.
    pub expiry: i64,
    pub created_at: NaiveDateTime,
}
