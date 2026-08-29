//! Kubernetes-style health probes.
//!
//! - [`livez`] answers liveness: "can this process still serve HTTP?"
//!   If the handler runs at all the answer is yes — it returns 200
//!   unconditionally without touching shared state. A liveness failure
//!   gets the pod restarted, which must be reserved for unrecoverable
//!   states (deadlocked runtime, exhausted executor); dependency health
//!   belongs on [`readyz`].
//! - [`readyz`] answers readiness: "should traffic be routed here
//!   *now*?" Unlike liveness it inspects the database dependency via
//!   [`crate::app::App::readiness_checks`]; a failing check yields 503
//!   plus the failing check names, so an operator can see *why* the
//!   instance is not ready from the probe response itself.
//!
//! `Cache-Control: no-store` on both responses keeps orchestrators and
//! load balancers from reusing a cached verdict across the process
//! lifetime. Both routes are mounted outside the traced / metric
//! middleware stack (see `routes.rs`) — orchestrators probe every
//! second, and access logs, trace-id minting, or RED metrics on every
//! probe would flood the log pipeline and skew the numbers.

use axum::extract::State;
use axum::http::header::CACHE_CONTROL;
use axum::http::HeaderValue;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::response::Response;
use axum::Json;
use serde::Serialize;

use crate::AppState;

/// Minimal probe response body shared by `/livez` and `/readyz`.
#[derive(Serialize)]
pub(crate) struct ProbeResponse {
    pub status: &'static str,
    /// Names of readiness checks that failed. Omitted when every check
    /// passes; only meaningful for `/readyz`.
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub failed: Vec<&'static str>,
}

fn no_store_header() -> (axum::http::HeaderName, HeaderValue) {
    (CACHE_CONTROL, HeaderValue::from_static("no-store"))
}

/// GET /livez — Kubernetes-style liveness probe.
pub(crate) async fn livez() -> Response {
    (
        StatusCode::OK,
        [no_store_header()],
        Json(ProbeResponse {
            status: "ok",
            failed: Vec::new(),
        }),
    )
        .into_response()
}

/// GET /readyz — Kubernetes-style readiness probe.
pub(crate) async fn readyz(State(state): State<AppState>) -> Response {
    let failed: Vec<&'static str> = state
        .readiness_checks()
        .await
        .into_iter()
        .filter(|(_, passed)| !passed)
        .map(|(name, _)| name)
        .collect();

    if failed.is_empty() {
        return (
            StatusCode::OK,
            [no_store_header()],
            Json(ProbeResponse {
                status: "ok",
                failed,
            }),
        )
            .into_response();
    }

    tracing::warn!(checks = ?failed, "readiness probe failing");
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [no_store_header()],
        Json(ProbeResponse {
            status: "unavailable",
            failed,
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::App;
    use crate::AppConfig;
    use axum::body::to_bytes;
    use clap::Parser as _;

    /// Test config with a database URL that refuses connections
    /// instantly (nothing listens on 127.0.0.1:1), so the readiness
    /// check fails deterministically without a real MySQL.
    fn unreachable_config() -> AppConfig {
        AppConfig::parse_from([
            "server",
            "--database-url",
            "mysql://u:p@127.0.0.1:1/cim",
            "--cors-origin",
            "http://localhost:3000",
        ])
    }

    fn lazy_pool(url: &str) -> sqlx::MySqlPool {
        sqlx::mysql::MySqlPoolOptions::new()
            .max_connections(1)
            .connect_lazy(url)
            .expect("lazy connect never dials")
    }

    #[tokio::test]
    async fn livez_answers_200_unconditionally() {
        let response = livez().await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["status"], "ok");
        assert!(json.get("failed").is_none());
    }

    #[tokio::test]
    async fn readyz_reports_503_and_failed_checks_without_database() {
        let config = unreachable_config();
        let app =
            App::new(lazy_pool(&config.database_url), None, config).unwrap();
        let response = readyz(State(crate::AppState(Arc::new(app)))).await;

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["status"], "unavailable");
        assert_eq!(json["failed"][0], "database");
    }
}
