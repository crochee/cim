use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};

/// One row per minted one-time code: a self-service password reset
/// (`purpose = reset`, 30 min TTL) or an admin invitation
/// (`purpose = invite`, 7 day TTL). The client is handed the raw
/// uuid v4 code exactly once; only its SHA-256 hex digest lives here
/// (`token_hash`), so a database leak never yields a usable code.
/// Rows are single-use — the confirm endpoint claims them with an
/// atomic `consumed_at` stamp — and the cleanup loop purges expired
/// rows plus consumed rows past the retention window.
#[derive(
    Debug, Default, Deserialize, Serialize, Clone, PartialEq, utoipa::ToSchema,
)]
pub struct PasswordReset {
    /// Server-side row id (uuid v4); distinct from the client code.
    pub id: String,
    /// The user this code belongs to (snowflake id).
    pub user_id: String,
    /// `reset` or `invite` — what confirming the code accomplishes.
    pub purpose: String,
    /// SHA-256 hex digest of the one-time code. The only form of the
    /// credential ever persisted.
    pub token_hash: String,
    /// Unix seconds; past this the code is dead even if unconsumed.
    pub expiry: i64,
    /// When the code was redeemed; `None` = still live.
    pub consumed_at: Option<NaiveDateTime>,
    pub created_at: NaiveDateTime,
}
