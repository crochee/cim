//! HTTP RED metric vectors shared across cim servers.
//!
//! The vectors register globally on first access; until a tracked request
//! records a labeled child, `prometheus::gather()` drops them from the
//! scrape output, so a fresh process exposes an empty `/metrics` body by
//! design (Prometheus treats it as no data, not an error).

use prometheus::{
    register_histogram_vec, register_int_counter_vec, HistogramVec,
    IntCounterVec,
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
