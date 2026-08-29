use sqlx::MySqlPool;

use cim_slo::{errors, Result};

/// MariaDB-backed fixed-window login rate limiter.
///
/// The window is *not* stored per-row: the caller computes
/// `window_start` from the configured window (unix seconds), and the
/// `(subject, window_start)` primary key makes a new window a new row.
/// `ON DUPLICATE KEY UPDATE` turns a concurrent first-record for the
/// same window into an increment instead of a duplicate-key error, so
/// `record` is race-free across replicas.
#[derive(Clone, Debug)]
pub struct LoginAttemptImpl {
    pool: MySqlPool,
}

impl LoginAttemptImpl {
    pub fn new(pool: MySqlPool) -> Self {
        Self { pool }
    }

    /// Record one attempt in `window_start` and return the running
    /// count for that window.
    #[tracing::instrument(skip(self))]
    pub async fn record(
        &self,
        subject: &str,
        window_start: i64,
    ) -> Result<u64> {
        sqlx::query(
            r#"INSERT INTO `login_attempt` (`subject`, `window_start`, `count`)
            VALUES (?, ?, 1)
            ON DUPLICATE KEY UPDATE `count` = `count` + 1;"#,
        )
        .bind(subject)
        .bind(window_start)
        .execute(&self.pool)
        .await
        .map_err(errors::any)?;

        let count: u64 = sqlx::query_scalar(
            r#"SELECT `count` FROM `login_attempt`
            WHERE `subject` = ? AND `window_start` = ?;"#,
        )
        .bind(subject)
        .bind(window_start)
        .fetch_one(&self.pool)
        .await
        .map_err(errors::any)?;
        Ok(count)
    }

    /// Current count for `subject` in `window_start`, without
    /// recording. Used by the login gate *before* the password check:
    /// an already-exhausted window is rejected without burning a
    /// credential verification.
    #[tracing::instrument(skip(self))]
    pub async fn current(
        &self,
        subject: &str,
        window_start: i64,
    ) -> Result<u64> {
        let count: Option<u64> = sqlx::query_scalar(
            r#"SELECT `count` FROM `login_attempt`
            WHERE `subject` = ? AND `window_start` = ?;"#,
        )
        .bind(subject)
        .bind(window_start)
        .fetch_optional(&self.pool)
        .await
        .map_err(errors::any)?;
        Ok(count.unwrap_or(0))
    }
}
