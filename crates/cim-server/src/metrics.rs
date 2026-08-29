//! Operational metrics for cim-server, registered on the default
//! prometheus registry.
//!
//! - The HTTP RED vectors (`http_requests_total` /
//!   `http_requests_duration_seconds`), migrated from
//!   `cim-telemetry`. The vectors register globally on first access;
//!   until a tracked request records a labeled child,
//!   `prometheus::gather()` drops them from the scrape output, so a
//!   fresh process exposes an empty `/metrics` body by design
//!   (Prometheus treats it as no data, not an error).
//! - Operational gauges beyond the RED counters, updated by the
//!   background loops / hot paths that own the numbers:
//!   - `cim_key_next_rotation_seconds` — key-rotation freshness,
//!     written by the per-replica rotation loop every wake. A value
//!     drifting down to zero (or stuck below the check interval)
//!     signals a rotation problem that would soon start minting
//!     tokens with a retired key.
//!   - `cim_audit_queue_depth` / `cim_audit_dropped_total` — audit
//!     pipeline health: backlog in the writer queue and how many
//!     events were dropped because the queue was full.
//!   - `cim_cleanup_purged_total` — rows removed by the per-replica
//!     cleanup loop in the last pass (0 when nothing was due). A
//!     value stuck at 0 for a long time just means no expiry
//!     crossed; sustained growth of the protocol tables shows up as
//!     normal DB growth instead.

use prometheus::{
    register_gauge, register_histogram_vec, register_int_counter,
    register_int_counter_vec, Gauge, HistogramVec, IntCounter, IntCounterVec,
};

lazy_static::lazy_static! {
    /// Total HTTP requests, labeled by method and matched route path.
    pub static ref HTTP_REQUESTS_TOTAL: IntCounterVec = register_int_counter_vec!(
        "http_requests_total",
        "Total number of HTTP requests",
        &["method", "path"]
    )
    .unwrap();

    /// HTTP request latency in seconds, labeled by method and matched
    /// route path. Bucket boundaries cover sub-millisecond probes
    /// through long-tail API calls.
    pub static ref HTTP_REQUESTS_DURATION_SECONDS: HistogramVec = register_histogram_vec!(
        "http_requests_duration_seconds",
        "Duration of HTTP requests",
        &["method", "path"],
        vec![0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0]
    )
    .unwrap();

    /// Seconds until the signing key's next scheduled rotation, per
    /// this replica's cached JWKS row (updated every rotation-loop
    /// wake).
    static ref KEY_NEXT_ROTATION: Gauge = register_gauge!(
        "cim_key_next_rotation_seconds",
        "seconds until the signing key's next scheduled rotation \
         (from this replica's cached JWKS row)"
    )
    .unwrap();

    /// Audit events currently queued for the writer task (backlog).
    static ref AUDIT_QUEUE_DEPTH: Gauge = register_gauge!(
        "cim_audit_queue_depth",
        "audit events currently queued for the writer task"
    )
    .unwrap();

    /// Audit events dropped because the enqueue queue was full (never
    /// blocks the request path; the counter is the lost-audit signal).
    static ref AUDIT_DROPPED: IntCounter = register_int_counter!(
        "cim_audit_dropped_total",
        "audit events dropped due to a full enqueue queue"
    )
    .unwrap();

    /// Rows purged by the last cleanup pass (0 when nothing was due).
    static ref CLEANUP_PURGED: Gauge = register_gauge!(
        "cim_cleanup_purged_total",
        "rows removed by the per-replica cleanup loop in the last pass"
    )
    .unwrap();

    /// Login attempts rejected by the replica-shared brute-force gate
    /// (fixed-window counter in MariaDB).
    static ref LOGIN_REJECTED: IntCounter = register_int_counter!(
        "cim_login_rejected_total",
        "password attempts rejected by the shared login rate limiter"
    )
    .unwrap();
}

/// Set the seconds until the signing key's next scheduled rotation.
pub fn set_key_next_rotation(secs: f64) {
    KEY_NEXT_ROTATION.set(secs);
}

/// Set the current audit writer backlog.
pub fn set_audit_queue_depth(depth: f64) {
    AUDIT_QUEUE_DEPTH.set(depth);
}

/// Count an audit event dropped due to a full enqueue queue.
pub fn incr_audit_dropped() {
    AUDIT_DROPPED.inc();
}

/// Set the rows purged by the last cleanup pass.
pub fn set_cleanup_purged(rows: f64) {
    CLEANUP_PURGED.set(rows);
}

/// Count a login attempt rejected by the shared rate limiter.
pub fn incr_login_rejected() {
    LOGIN_REJECTED.inc();
}

#[cfg(test)]
mod tests {
    use prometheus::Encoder;

    use super::*;

    fn encode_metrics() -> String {
        let encoder = prometheus::TextEncoder::new();
        let mut buffer = vec![];
        encoder.encode(&prometheus::gather(), &mut buffer).unwrap();
        String::from_utf8(buffer).unwrap()
    }

    #[test]
    fn vectors_register_with_expected_names() {
        // Touch each vector at least once so the lazy registration
        // runs before the gather — otherwise empty families are
        // dropped and the name assertions below would falsely fail.
        HTTP_REQUESTS_TOTAL
            .with_label_values(&["GET", "/probe"])
            .inc();
        HTTP_REQUESTS_DURATION_SECONDS
            .with_label_values(&["GET", "/probe"])
            .observe(0.01);

        let text = encode_metrics();
        assert!(
            text.contains("http_requests_total"),
            "expected http_requests_total family, got: {text}"
        );
        assert!(
            text.contains("http_requests_duration_seconds"),
            "expected http_requests_duration_seconds family, got: {text}"
        );
    }
}
