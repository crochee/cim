//! Background GC of expired / terminal rows.
//!
//! Every replica runs the same loop (started in [`bin::main`]) at the
//! same cadence. All deletions are idempotent bulk range `DELETE`s
//! (see `cim_storage::mariadb::purge`), so concurrent replicas racing
//! the same rows are harmless — at most one `DELETE` affects each
//! row, the others match zero. No advisory lock, no leader election:
//! convergence by idempotence, same as the key-rotation loop.
//!
//! Without this loop the OP's protocol tables grow without bound:
//! `auth_code` gains one row per login, `auth_request` one per
//! `/authorize`, and revoked / deleted refresh sessions accumulate
//! until the admin removes them.

use std::time::Duration;

use tokio::time::sleep;
use tracing::{info, warn};

use cim_slo::Result;

use crate::{metrics, AppState};

/// Wake cadence of the cleanup loop.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(3600);

/// One cleanup pass. Returns the number of rows purged per table so
/// the caller can log and metric the workload.
pub async fn purge_all(state: &AppState) -> Result<PurgeCounts> {
    let pool = &state.pool;
    let retention = state.config.session_retention_secs;
    let window = state.config.login_rate_window_secs;
    let absolute_lifetime = state.config.absolute_lifetime;
    let counts = PurgeCounts {
        auth_codes: cim_storage::purge_expired_auth_codes(pool).await?,
        auth_requests: cim_storage::purge_expired_auth_requests(
            pool, retention,
        )
        .await?,
        refresh_tokens: cim_storage::purge_terminal_refresh_tokens(
            pool,
            retention,
            absolute_lifetime,
        )
        .await?,
        login_attempts: cim_storage::purge_stale_login_attempts(pool, window)
            .await?,
        mfa_pending: cim_storage::purge_expired_mfa_pending(pool).await?,
        password_resets: cim_storage::purge_expired_password_resets(
            pool, retention,
        )
        .await?,
    };
    Ok(counts)
}

/// Rows purged in one pass, per table.
#[derive(Debug, Default, Clone, Copy)]
pub struct PurgeCounts {
    pub auth_codes: u64,
    pub auth_requests: u64,
    pub refresh_tokens: u64,
    pub login_attempts: u64,
    pub mfa_pending: u64,
    pub password_resets: u64,
}

impl PurgeCounts {
    pub fn total(&self) -> u64 {
        self.auth_codes
            + self.auth_requests
            + self.refresh_tokens
            + self.login_attempts
            + self.mfa_pending
            + self.password_resets
    }
}

/// Background loop. Idempotent by construction, so running it on
/// every replica is safe — the work is bounded and duplicates are
/// no-ops.
pub fn spawn_cleanup(state: AppState) {
    tokio::spawn(async move {
        loop {
            sleep(CLEANUP_INTERVAL).await;
            match purge_all(&state).await {
                Ok(counts) => {
                    if counts.total() > 0 {
                        info!(
                            auth_codes = counts.auth_codes,
                            auth_requests = counts.auth_requests,
                            refresh_tokens = counts.refresh_tokens,
                            login_attempts = counts.login_attempts,
                            mfa_pending = counts.mfa_pending,
                            password_resets = counts.password_resets,
                            "cleanup pass purged expired rows"
                        );
                    }
                    metrics::set_cleanup_purged(counts.total() as f64);
                }
                Err(err) => warn!("cleanup pass failed: {err}"),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_total_sums_every_table() {
        let counts = PurgeCounts {
            auth_codes: 1,
            auth_requests: 2,
            refresh_tokens: 4,
            login_attempts: 5,
            mfa_pending: 8,
            password_resets: 16,
        };
        assert_eq!(counts.total(), 36);
    }

    #[test]
    fn empty_counts_total_is_zero() {
        assert_eq!(PurgeCounts::default().total(), 0);
    }
}
