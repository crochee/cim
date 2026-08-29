use std::time::{Duration, Instant};

use anyhow::Result;
use axum::{
    body::Body,
    extract::{MatchedPath, Request},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use http::{
    header::{HeaderName, CONTENT_TYPE},
    HeaderValue,
};
use prometheus::{Encoder, TextEncoder};
use tower::{ServiceBuilder, ServiceExt};
use tower_http::{
    cors::{AllowHeaders, AllowMethods, AllowOrigin, CorsLayer, ExposeHeaders},
    services::{ServeDir, ServeFile},
    trace::{DefaultOnResponse, TraceLayer},
    LatencyUnit,
};
use tracing::Level;

use crate::error::AppError;
use cim_slo::errors;
use cim_telemetry::metrics::{
    HTTP_REQUESTS_DURATION_SECONDS, HTTP_REQUESTS_TOTAL,
};

#[allow(unused_imports)]
use crate::oidc::protocol::{
    AUTHORIZE_PATH as _, JWKS_PATH as _, REVOKE_PATH as _, TOKEN_PATH as _,
    USERINFO_PATH as _,
};
use crate::oidc::provider::{
    AUTHORIZE_PATH, JWKS_PATH, REVOKE_PATH, TOKEN_PATH, USERINFO_PATH,
};
use crate::{
    api::{authz, identity, sts},
    health, oidc, trace, AppState,
};

pub struct AppRouter;

impl AppRouter {
    pub fn build(state: AppState) -> Result<Router> {
        // Note: the RED metric vectors register lazily and export no
        // families until the first tracked request creates a labeled
        // child — `prometheus::gather()` drops childless families, so a
        // scrape between boot and the first API request is empty by
        // design (Prometheus treats it as no data, not an error).
        // CORS: `CORS_ORIGIN=*` (dev default) allows every origin —
        // no credentials (the CORS spec forbids `*` together with
        // `allow-credentials`; the SDK authenticates via bearer
        // headers, which don't need credentials). Any concrete
        // origin keeps the strict mode: exact match + credentials.
        let mut cors = CorsLayer::new()
            .expose_headers(ExposeHeaders::list(vec![
                HeaderName::from_static("x-auth-token"),
                HeaderName::from_static("traceparent"),
            ]))
            .allow_headers(AllowHeaders::mirror_request())
            .allow_methods(AllowMethods::mirror_request())
            .max_age(Duration::from_secs(60) * 60 * 12);
        if state.config.cors_origin == "*" {
            cors = cors.allow_origin(AllowOrigin::any());
        } else {
            let cors_origin =
                state.config.cors_origin.parse::<HeaderValue>()?;
            cors = cors
                .allow_origin(AllowOrigin::exact(cors_origin))
                .allow_credentials(true);
        }

        // API surface. Layer order matters: axum layers wrap everything
        // added before them, so the trace-context middleware (added
        // first) runs INSIDE the span created by TraceLayer — the
        // trace_id/span_id fields it records land on the span and on
        // every log line emitted under it.
        let api = Router::new()
            .merge(oidc::provider::new_router(state.clone()))
            .merge(oidc::end_user::new_router(state.clone()))
            .merge(authz::check::new_router(state.clone()))
            // internal STS endpoint (service-to-service)
            .merge(sts::internal::new_router(state.clone()))
            .nest(
                "/apis/v1",
                Router::new()
                    .merge(authz::policies::new_router(state.clone()))
                    .merge(authz::role_assignments::new_router(state.clone()))
                    .merge(authz::audit::new_router(state.clone()))
                    .merge(authz::role_policy_bindings::new_router(
                        state.clone(),
                    ))
                    .merge(authz::roles::new_router(state.clone()))
                    .merge(identity::group_users::new_router(state.clone()))
                    .merge(identity::groups::new_router(state.clone()))
                    .merge(identity::accounts::new_router(state.clone()))
                    .merge(identity::users::new_router(state.clone()))
                    .merge(identity::service_accounts::new_router(
                        state.clone(),
                    ))
                    .merge(sts::sessions::new_router(state.clone()))
                    .merge(sts::oidc_providers::new_router(state.clone())),
            )
            // Innermost: extract/mint the W3C trace context and stamp
            // trace_id/span_id onto the span created by the TraceLayer.
            .layer(middleware::from_fn(trace::trace_context))
            .layer(
                ServiceBuilder::new().layer(
                    TraceLayer::new_for_http()
                        .make_span_with(
                            MakeSpanWithTrace::new().level(Level::INFO),
                        )
                        .on_response(
                            DefaultOnResponse::new()
                                .level(Level::INFO)
                                .latency_unit(LatencyUnit::Millis),
                        ),
                ),
            )
            .layer(cors.clone())
            // Outermost of the API stack: RED metrics per route.
            .route_layer(middleware::from_fn(Self::track_metrics));

        // Public infrastructure endpoints, mounted OUTSIDE the traced /
        // metric stack on purpose: orchestrators hit /livez and /readyz
        // every second, and an access-log span, a minted trace id, or a
        // RED metric sample per probe would flood the log pipeline,
        // burn trace ids, and skew the latency histogram. /metrics is
        // untraced for the same reason (a scrape that counts itself is
        // noise). CORS still applies so a cross-origin console can call
        // the probes.
        let public = Router::new()
            .route("/livez", get(health::livez))
            .route("/readyz", get(health::readyz))
            .route("/metrics", get(Self::metrics))
            .layer(cors)
            .with_state(state);

        Ok(Router::new()
            .merge(api)
            .merge(public)
            .nest_service("/static", ServeDir::new("static"))
            .fallback(Self::fallback))
    }

    async fn track_metrics(request: Request, next: Next) -> impl IntoResponse {
        let path = if let Some(matched_path) =
            request.extensions().get::<MatchedPath>()
        {
            matched_path.as_str().to_owned()
        } else {
            request.uri().path().to_owned()
        };
        let start = Instant::now();
        let method = request.method().to_string();
        let mut response = next.run(request).await;
        let latency = start.elapsed();

        // Server-side wall-clock latency in milliseconds, measured
        // across the whole API middleware stack. E2E tests and
        // service-to-service callers assert latency budgets off this
        // header without including their own HTTP setup overhead.
        if let Ok(value) = HeaderValue::from_str(&format!(
            "{:.3}",
            latency.as_secs_f64() * 1000.0
        )) {
            response.headers_mut().insert("x-request-time-ms", value);
        }

        let labels = vec![method.as_str(), path.as_str()];
        HTTP_REQUESTS_TOTAL.with_label_values(&labels).inc();
        HTTP_REQUESTS_DURATION_SECONDS
            .with_label_values(&labels)
            .observe(latency.as_secs_f64());

        response
    }
    async fn metrics() -> impl IntoResponse {
        let encoder = TextEncoder::new();
        let metric_families = prometheus::gather();
        let mut buffer = vec![];
        encoder.encode(&metric_families, &mut buffer).unwrap();

        Response::builder()
            .status(200)
            .header(CONTENT_TYPE, encoder.format_type())
            .body(Body::from(buffer))
            .unwrap()
    }

    /// SPA + API fallback split: paths that belong to the API surface
    /// answer the JSON 404 envelope; everything else serves the console
    /// bundle (unknown browser routes get index.html, assets 404 to
    /// index.html so a stale chunk after a redeploy reloads cleanly).
    async fn fallback(request: Request) -> Response {
        let path = request.uri().path().to_string();
        if path.starts_with("/apis")
            || path.starts_with("/v1/")
            || path.starts_with("/.well-known/")
            || path.starts_with("/static/")
            || matches!(
                path.as_str(),
                TOKEN_PATH
                    | "/authz"
                    | USERINFO_PATH
                    | JWKS_PATH
                    | REVOKE_PATH
                    | AUTHORIZE_PATH
                    | "/metrics"
                    | "/livez"
                    | "/readyz"
                    | "/login"
                    | "/login/callback"
            )
        {
            return AppError::from(errors::not_found(&format!(
                "no route for {path}",
            )))
            .into_response();
        }
        let web_dir =
            ServeDir::new("dist").fallback(ServeFile::new("dist/index.html"));
        match web_dir.oneshot(request).await {
            Ok(response) => response.map(Body::new),
            Err(error) => match error {},
        }
    }
}

// ---- tracing middleware -------------------------------------------------

use tower_http::trace::MakeSpan;
use tracing::Span;

#[derive(Clone, Copy)]
pub struct MakeSpanWithTrace {
    level: Level,
}

impl MakeSpanWithTrace {
    pub fn new() -> Self {
        Self {
            level: Level::DEBUG,
        }
    }

    /// Set the [`Level`] used for the [tracing span].
    ///
    /// [tracing span]: https://docs.rs/tracing/latest/tracing/#spans
    pub fn level(mut self, level: Level) -> Self {
        self.level = level;
        self
    }
}

impl Default for MakeSpanWithTrace {
    fn default() -> Self {
        Self::new()
    }
}

impl<B> MakeSpan<B> for MakeSpanWithTrace {
    fn make_span(&mut self, request: &Request<B>) -> Span {
        // `trace_id` and `span_id` are `Empty` placeholders populated by
        // the W3C trace-context middleware (`trace::trace_context`),
        // which runs INSIDE this span and calls `Span::current()
        // .record(...)` before any handler executes — so the values are
        // present on the very first log line emitted under the span.
        // tracing::span! requires a static level argument, hence the
        // match over the configured level.
        macro_rules! make_span {
            ($level:expr) => {
                tracing::span!(
                    $level,
                    "http_request",
                    method = %request.method(),
                    uri = %request.uri(),
                    trace_id = tracing::field::Empty,
                    span_id = tracing::field::Empty,
                )
            }
        }

        match self.level {
            Level::ERROR => {
                make_span!(Level::ERROR)
            }
            Level::WARN => {
                make_span!(Level::WARN)
            }
            Level::INFO => {
                make_span!(Level::INFO)
            }
            Level::DEBUG => {
                make_span!(Level::DEBUG)
            }
            Level::TRACE => {
                make_span!(Level::TRACE)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::to_bytes;
    use axum::body::Body;
    use axum::http::Request as AxumRequest;
    use axum::http::StatusCode;
    use tower::ServiceExt;

    use super::*;
    use crate::App;
    use crate::AppConfig;
    use clap::Parser as _;

    /// Router built against a lazily-connected pool pointing at an
    /// unreachable database — construction stays offline, `/readyz`
    /// deterministically reports the failed check.
    fn test_router() -> Router {
        let config = AppConfig::parse_from([
            "server",
            "--database-url",
            "mysql://u:p@127.0.0.1:1/cim",
            "--cors-origin",
            "http://localhost:3000",
        ]);
        let pool = sqlx::mysql::MySqlPoolOptions::new()
            .max_connections(1)
            .connect_lazy(&config.database_url)
            .expect("lazy connect never dials");
        let app = App::new(pool, config).expect("app constructs offline");
        AppRouter::build(crate::AppState(Arc::new(app))).expect("router builds")
    }

    #[tokio::test]
    async fn livez_mounted_publicly_and_answers_200() {
        let response = test_router()
            .oneshot(
                AxumRequest::builder()
                    .uri("/livez")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["status"], "ok");
    }

    #[tokio::test]
    async fn readyz_mounted_publicly_and_reports_failed_database() {
        let response = test_router()
            .oneshot(
                AxumRequest::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["failed"][0], "database");
    }

    #[tokio::test]
    async fn metrics_endpoint_serves_prometheus_text() {
        let router = test_router();
        // Generate one tracked sample first: the counters register
        // lazily on first use, and only matched API routes traverse
        // track_metrics. GET on the POST-only /token route answers 405
        // from inside the matched route, so it still counts.
        let response = router
            .clone()
            .oneshot(
                AxumRequest::builder()
                    .uri("/token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);

        let response = router
            .oneshot(
                AxumRequest::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().get(CONTENT_TYPE).is_some());
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            text.contains("http_requests_total"),
            "prometheus families must be present, got: {text}"
        );
        assert!(
            text.contains("path=\"/token\""),
            "the tracked /token sample must be labeled, got: {text}"
        );
    }

    #[tokio::test]
    async fn api_route_stamps_trace_headers_and_probes_do_not() {
        let router = test_router();

        // API surface: GET on the POST-only /token route answers 405
        // from inside the matched route, so the request traverses the
        // full API middleware stack — the trace-context middleware
        // answers with a minted traceparent. (Unmatched paths fall
        // through to the SPA fallback, which deliberately bypasses the
        // API stack.)
        let response = router
            .clone()
            .oneshot(
                AxumRequest::builder()
                    .uri("/token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert!(response.headers().get("traceparent").is_some());

        // Public probes: no traceparent minted (they sit outside the
        // traced stack).
        let response = router
            .oneshot(
                AxumRequest::builder()
                    .uri("/livez")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(response.headers().get("traceparent").is_none());
    }
}
