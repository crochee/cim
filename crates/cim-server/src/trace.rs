//! W3C TraceContext propagation middleware.
//!
//! Extracts the inbound `traceparent` header, stamps the trace id and a
//! locally minted span id on the surrounding `tracing::Span` so they
//! appear on every log line emitted inside the handler, then echoes a
//! fresh `traceparent` (with our span id as the parent for downstream
//! services) on the response. The
//! middleware does **not** hand-roll the wire format — extraction /
//! injection is delegated to the OpenTelemetry SDK's reference
//! [`TraceContextPropagator`][prop] via the [`cim_telemetry`] helpers,
//! the canonical industry-standard implementation of
//! [W3C TraceContext Level 1][w3c].
//!
//! # tracestate without traceparent
//!
//! W3C `tracestate` is a sibling header that may legitimately travel
//! without a `traceparent` (the spec is permissive — many
//! implementations attach `tracestate` to the *previous* trace context
//! when the new request omits one). When the propagator cannot anchor a
//! span (no upstream `traceparent`) we still carry the inbound
//! `tracestate` through verbatim, so vendor metadata survives the hop.
//!
//! # Layering
//!
//! This middleware must run INSIDE the span-creating layer (tower-http
//! `TraceLayer` with `MakeSpanWithTrace`): the span declares `trace_id`
//! / `span_id` as `Empty` placeholders and this middleware fills them
//! via `Span::current().record(...)` before any handler executes, so
//! the values are present on the very first log line emitted under the
//! span. `routes.rs` therefore adds `from_fn(trace_context)` *before*
//! (i.e. inside) the `TraceLayer`.
//!
//! [w3c]: https://www.w3.org/TR/trace-context/
//! [prop]: opentelemetry_sdk::propagation::TraceContextPropagator

use axum::extract::Request;
use axum::http::HeaderMap;
use axum::http::HeaderName;
use axum::http::HeaderValue;
use axum::middleware::Next;
use axum::response::Response;
use cim_telemetry::extract_trace_context;
use cim_telemetry::format_span_id;
use cim_telemetry::format_trace_id;
use cim_telemetry::inject_trace_context;
use cim_telemetry::parse_trace_state;
use cim_telemetry::TRACESTATE_HEADER;
use opentelemetry::propagation::Extractor;
use opentelemetry::propagation::Injector;
use tracing::Span;

/// HTTP middleware that propagates W3C `traceparent`.
///
/// See the module-level docs for the algorithm.
pub(crate) async fn trace_context(request: Request, next: Next) -> Response {
    // 1. Extract — delegate to the registered W3C propagator.
    let extracted =
        extract_trace_context(&HeaderMapExtractor(request.headers()));

    // W3C `tracestate` is a sibling of `traceparent` and MAY travel
    // alone (the spec is permissive — many implementations attach
    // `tracestate` to the previous traceparent even when the new request
    // omits one). Read it directly from the headers so it survives even
    // when the OTel propagator can't anchor it to a valid span context.
    let raw_tracestate = request
        .headers()
        .get(TRACESTATE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    // The context we publish on the response: continue the upstream
    // trace when present, or mint a fresh root one. The local span id is
    // always freshly minted so downstream services see *us* as their
    // parent.
    let injected = match &extracted {
        Some(upstream) => {
            cim_telemetry::InjectedTraceContext::continuing(upstream)
        }
        None => cim_telemetry::InjectedTraceContext::new_root(
            raw_tracestate
                .as_deref()
                .map(parse_trace_state)
                .unwrap_or_default(),
        ),
    };

    // Stamp the ids on the current span so they appear on every log line
    // emitted from inside the handler. `Span::record` is a no-op when
    // the field is absent or already set with this value.
    Span::current().record(
        "trace_id",
        tracing::field::display(format_trace_id(injected.trace_id)),
    );
    Span::current().record(
        "span_id",
        tracing::field::display(format_span_id(injected.span_id)),
    );

    // 2. Run the inner service.
    let mut response = next.run(request).await;

    // 3. Inject the response headers so callers can correlate: the
    // propagator writes `traceparent` (and `tracestate` when non-empty),
    // which already carries the trace id.
    let headers = response.headers_mut();
    inject_trace_context(&mut HeaderMapInjector(headers), &injected);

    response
}

/// `axum::http::HeaderMap` adapter implementing
/// [`opentelemetry::propagation::Extractor`] for the inbound request.
struct HeaderMapExtractor<'a>(&'a HeaderMap);

impl Extractor for HeaderMapExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(|name| name.as_str()).collect()
    }
}

/// `axum::http::HeaderMap` adapter implementing
/// [`opentelemetry::propagation::Injector`] for the outbound response.
struct HeaderMapInjector<'a>(&'a mut HeaderMap);

impl Injector for HeaderMapInjector<'_> {
    fn set(&mut self, key: &str, value: String) {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(key.as_bytes()),
            HeaderValue::from_str(&value),
        ) {
            self.0.insert(name, val);
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request as AxumRequest;
    use axum::http::StatusCode;
    use axum::middleware;
    use axum::routing::get;
    use axum::Router;
    use cim_telemetry::TRACEPARENT_HEADER;
    use tower::ServiceExt;

    use super::*;

    async fn echo() -> &'static str {
        "ok"
    }

    fn app() -> Router {
        Router::new()
            .route("/probe", get(echo))
            .layer(middleware::from_fn(trace_context))
    }

    #[tokio::test]
    async fn generates_traceparent_when_absent() {
        let response = app()
            .oneshot(
                AxumRequest::builder()
                    .uri("/probe")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let tp = response
            .headers()
            .get(TRACEPARENT_HEADER)
            .expect("traceparent must be present")
            .to_str()
            .unwrap()
            .to_string();
        // Re-parse the response headers with the same propagator to
        // confirm round-trip validity.
        let parsed =
            extract_trace_context(&HeaderMapExtractor(response.headers()))
                .expect("the response traceparent must parse");
        assert_eq!(
            format_trace_id(parsed.trace_id),
            tp.split('-').nth(1).unwrap()
        );
    }

    #[tokio::test]
    async fn preserves_upstream_trace_id() {
        let upstream_trace_id = "0af7651916cd43dd8448eb211c80319c";
        let upstream_tp = format!("00-{upstream_trace_id}-b7ad6b7169203331-01");
        let response = app()
            .oneshot(
                AxumRequest::builder()
                    .uri("/probe")
                    .header(TRACEPARENT_HEADER, upstream_tp)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let echoed = response
            .headers()
            .get(TRACEPARENT_HEADER)
            .unwrap()
            .to_str()
            .unwrap();
        // The trace id must be preserved; only the parent span id
        // changes (it becomes our freshly minted local span).
        assert!(echoed.starts_with(&format!("00-{upstream_trace_id}-")));
        assert_ne!(echoed.split('-').nth(2).unwrap(), "b7ad6b7169203331");
    }

    #[tokio::test]
    async fn recovers_from_invalid_traceparent() {
        let response = app()
            .oneshot(
                AxumRequest::builder()
                    .uri("/probe")
                    .header(TRACEPARENT_HEADER, "this is not a traceparent")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        // We must not propagate the malformed value — the middleware
        // mints a fresh trace instead.
        let tp = response
            .headers()
            .get(TRACEPARENT_HEADER)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(!tp.contains("this is not a traceparent"));
        let parsed =
            extract_trace_context(&HeaderMapExtractor(response.headers()))
                .expect("response traceparent must parse");
        assert_ne!(
            format_trace_id(parsed.trace_id),
            "this is not a traceparent"
        );
    }

    #[tokio::test]
    async fn passes_tracestate_through() {
        // Per W3C TraceContext Level 1, `tracestate` is anchored to a
        // `traceparent`; the OTel reference propagator requires both to
        // extract the pair, so we send both.
        let upstream_trace_id = "0af7651916cd43dd8448eb211c80319c";
        let tracestate = "vendor1=value1,vendor2=value2";
        let upstream_tp = format!("00-{upstream_trace_id}-b7ad6b7169203331-01");
        let response = app()
            .oneshot(
                AxumRequest::builder()
                    .uri("/probe")
                    .header(TRACEPARENT_HEADER, upstream_tp)
                    .header(TRACESTATE_HEADER, tracestate)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let echoed = response
            .headers()
            .get(TRACESTATE_HEADER)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(echoed, tracestate);
    }
}
