//! Idempotent bulk cleanup of expired / terminal rows.
//!
//! Every replica runs the same cleanup loop ([`crate::services::cleanup`]
//! on the server side). All statements here are plain range `DELETE`s, so
//! concurrent replicas racing the same rows are harmless: at most one
//! `DELETE` affects each row, the rest match zero rows. No advisory lock
//! is needed — the operations commute.

use sqlx::MySqlPool;

use cim_slo::{errors, Result};

/// Drop authorization codes past their expiry (never redeemed). These
/// are pure protocol temp data; the grant already rejects expired
/// codes at use time, this only bounds table growth.
pub async fn purge_expired_auth_codes(pool: &MySqlPool) -> Result<u64> {
    let result = sqlx::query(
        r#"DELETE FROM `auth_code`
        WHERE `expiry` < UNIX_TIMESTAMP();"#,
    )
    .execute(pool)
    .await
    .map_err(errors::any)?;
    Ok(result.rows_affected())
}

/// Drop pending authorization requests past their expiry, plus
/// completed requests whose soft-delete mark is older than the
/// retention window (they are no longer listable or loadable).
pub async fn purge_expired_auth_requests(
    pool: &MySqlPool,
    retention_secs: i64,
) -> Result<u64> {
    let result = sqlx::query(
        r#"DELETE FROM `auth_request`
        WHERE `expiry` < UNIX_TIMESTAMP()
           OR (`deleted_at` IS NOT NULL
               AND `updated_at` < (UTC_TIMESTAMP(3) - INTERVAL ? SECOND));"#,
    )
    .bind(retention_secs)
    .execute(pool)
    .await
    .map_err(errors::any)?;
    Ok(result.rows_affected())
}

/// Drop expired federation sessions (temporary STS credentials). The
/// credential validation already rejects expired sessions at use time;
/// this bounds the table.
pub async fn purge_expired_sts_sessions(pool: &MySqlPool) -> Result<u64> {
    let result = sqlx::query(
        r#"DELETE FROM `sts_session`
        WHERE `expiry` < UNIX_TIMESTAMP();"#,
    )
    .execute(pool)
    .await
    .map_err(errors::any)?;
    Ok(result.rows_affected())
}

/// Drop refresh sessions in a terminal state (`revoked` via RFC 7009 /
/// the session admin DELETE, or soft-deleted) that have been terminal
/// for longer than `retention_secs`. Live sessions are never touched:
/// the admin surface still lists and revokes them.
pub async fn purge_terminal_refresh_tokens(
    pool: &MySqlPool,
    retention_secs: i64,
) -> Result<u64> {
    let result = sqlx::query(
        r#"DELETE FROM `refresh_token`
        WHERE (`deleted` != 0 OR `revoked_at` IS NOT NULL)
          AND `updated_at` < (UTC_TIMESTAMP(3) - INTERVAL ? SECOND);"#,
    )
    .bind(retention_secs)
    .execute(pool)
    .await
    .map_err(errors::any)?;
    Ok(result.rows_affected())
}

/// Drop login rate-limit windows that have fully elapsed. The limit
/// only gates the current window; old rows are dead weight.
pub async fn purge_stale_login_attempts(
    pool: &MySqlPool,
    window_secs: i64,
) -> Result<u64> {
    let result = sqlx::query(
        r#"DELETE FROM `login_attempt`
        WHERE `window_start` < (UNIX_TIMESTAMP() - ?);"#,
    )
    .bind(window_secs)
    .execute(pool)
    .await
    .map_err(errors::any)?;
    Ok(result.rows_affected())
}
