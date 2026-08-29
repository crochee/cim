//! Replica-shared login brute-force gate.
//!
//! The attempt budget lives in MariaDB (`login_attempt` rows), never
//! in process memory: an in-process counter would give every replica
//! its own allowance and multiply the permitted attempts by the
//! replica count — exactly the failure mode of per-node rate limiters
//! behind a load balancer. Fixed window, keyed by the normalized
//! username and the client IP (the two knobs an attacker controls),
//! so a distributed brute force hits one shared counter regardless of
//! which replica serves each attempt.
//!
//! The gate runs **before** the password check: an exhausted window
//! is rejected without burning a credential verification (and without
//! leaking anything about the account — the response is the same
//! generic "try again later" for every subject).

use cim_slo::Result;

/// Fixed-window login limiter backed by [`cim_storage::LoginAttemptImpl`].
pub struct LoginLimiter<'a> {
    store: &'a cim_storage::LoginAttemptImpl,
    max_attempts: u32,
    window_secs: i64,
}

impl<'a> LoginLimiter<'a> {
    pub fn new(
        store: &'a cim_storage::LoginAttemptImpl,
        max_attempts: u32,
        window_secs: i64,
    ) -> Self {
        Self {
            store,
            max_attempts,
            window_secs,
        }
    }

    /// Start of the fixed window containing `now` (unix seconds).
    /// Windows are aligned to the epoch so every replica computes the
    /// same boundary and shares one counter per window.
    pub fn window_start(now: i64, window_secs: i64) -> i64 {
        if window_secs <= 0 {
            return now;
        }
        now.div_euclid(window_secs) * window_secs
    }

    /// Rate-limit subject: normalized username + client IP. Usernames
    /// are case-insensitive for the gate (authentication itself stays
    /// case-sensitive); the IP prevents one user's attempts from
    /// locking out the same account from other networks, and vice
    /// versa.
    pub fn subject(ip: &str, username: &str) -> String {
        format!("{}|{}", ip, username.trim().to_lowercase())
    }

    /// Gate: may this subject attempt another login right now?
    /// `false` when the current window is exhausted. Reads only —
    /// the failure itself is recorded by [`Self::record_failure`], so
    /// successful logins never consume budget.
    pub async fn allowed(&self, subject: &str, now: i64) -> Result<bool> {
        if self.max_attempts == 0 {
            return Ok(true);
        }
        let count = self
            .store
            .current(subject, Self::window_start(now, self.window_secs))
            .await?;
        Ok(count < u64::from(self.max_attempts))
    }

    /// Record one failed attempt and return the running count for the
    /// window. Callers must only record actual credential failures —
    /// a success must not burn budget.
    pub async fn record_failure(&self, subject: &str, now: i64) -> Result<u64> {
        if self.max_attempts == 0 {
            return Ok(0);
        }
        let window = Self::window_start(now, self.window_secs);
        self.store.record(subject, window).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_start_aligns_to_epoch() {
        // 300s windows: t=0..299 -> 0, t=300..599 -> 300.
        assert_eq!(LoginLimiter::window_start(0, 300), 0);
        assert_eq!(LoginLimiter::window_start(299, 300), 0);
        assert_eq!(LoginLimiter::window_start(300, 300), 300);
        assert_eq!(LoginLimiter::window_start(599, 300), 300);
        assert_eq!(
            LoginLimiter::window_start(1_735_687_200, 300),
            1_735_687_200
        );
    }

    #[test]
    fn window_start_degenerate_window_is_identity() {
        assert_eq!(LoginLimiter::window_start(123, 0), 123);
        assert_eq!(LoginLimiter::window_start(123, -5), 123);
    }

    #[test]
    fn subject_normalizes_username_and_ip() {
        assert_eq!(
            LoginLimiter::subject("10.0.0.1", "Alice"),
            "10.0.0.1|alice"
        );
        assert_eq!(
            LoginLimiter::subject("10.0.0.1", "  ALICE  "),
            "10.0.0.1|alice"
        );
        // Different IPs are different subjects.
        assert_ne!(
            LoginLimiter::subject("10.0.0.1", "alice"),
            LoginLimiter::subject("10.0.0.2", "alice")
        );
    }
}
