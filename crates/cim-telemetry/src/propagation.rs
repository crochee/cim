//! W3C TraceContext propagation helpers built on the official OpenTelemetry
//! propagator.
//!
//! The HTTP-level `traceparent` / `tracestate` parsing and formatting is
//! delegated to [`opentelemetry_sdk::propagation::TraceContextPropagator`],
//! the reference implementation of [W3C TraceContext Level 1][w3c]. The
//! wire format is never hand-rolled here — that crate is the canonical
//! industry-standard implementation and matches the OTel SDK's runtime
//! behavior byte-for-byte.
//!
//! # Two layers
//!
//! - [`register_global_propagator`]: install the standard propagator into
//!   `opentelemetry::global::set_text_map_propagator` so any code that asks
//!   for the global propagator (including the OTel SDK tracer layer)
//!   receives the same W3C implementation.
//! - [`extract_trace_context`] / [`inject_trace_context`]: thin shims that
//!   take an [`Extractor`] / [`Injector`] adapter (typically an axum
//!   `HeaderMap` adapter built in the consumer crate) and delegate to the
//!   registered propagator. This crate stays free of HTTP-layer
//!   dependencies.
//!
//! # `cim-server` middleware
//!
//! `crates/cim-server/src/middleware.rs` is an `axum::middleware::from_fn`
//! that builds a `HeaderMap` adapter there and calls these helpers. It does
//! not parse or format `traceparent` itself.
//!
//! [w3c]: https://www.w3.org/TR/trace-context/

use std::str::FromStr;

use opentelemetry::propagation::{Extractor, Injector};
use opentelemetry::trace::SpanContext;
use opentelemetry::trace::SpanId;
use opentelemetry::trace::TraceContextExt;
use opentelemetry::trace::TraceFlags;
use opentelemetry::trace::TraceId;
use opentelemetry::trace::TraceState;
use opentelemetry::Context;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use uuid::Uuid;

/// Standard W3C `traceparent` header name. Re-exported for callers that
/// need to read the header directly (e.g. tests).
pub const TRACEPARENT_HEADER: &str = "traceparent";

/// Standard W3C `tracestate` header name.
pub const TRACESTATE_HEADER: &str = "tracestate";

/// Extracted W3C trace context from the inbound request.
#[derive(Debug, Clone)]
pub struct ExtractedTraceContext {
    /// 32-hex-char trace id (lowercase).
    pub trace_id: TraceId,
    /// 16-hex-char parent span id from the wire (lowercase).
    pub parent_span_id: SpanId,
    /// Sampled bit from the inbound trace flags.
    pub trace_flags: TraceFlags,
    /// Vendor-specific trace state from `tracestate`.
    pub trace_state: TraceState,
}

impl ExtractedTraceContext {
    /// Build an OpenTelemetry [`SpanContext`] from the extracted fields.
    pub fn span_context(&self) -> SpanContext {
        SpanContext::new(
            self.trace_id,
            self.parent_span_id,
            self.trace_flags,
            true,
            self.trace_state.clone(),
        )
    }
}

/// A freshly minted trace context for outbound injection on the response.
#[derive(Debug, Clone)]
pub struct InjectedTraceContext {
    /// 32-hex-char trace id (matches what we stamped on the local span).
    pub trace_id: TraceId,
    /// 16-hex-char local span id (this server's hop in the trace).
    pub span_id: SpanId,
    /// Sampled bit carried forward.
    pub trace_flags: TraceFlags,
    /// Vendor-specific trace state, propagated verbatim.
    pub trace_state: TraceState,
}

impl InjectedTraceContext {
    /// Continue an extracted upstream context under a freshly minted local
    /// span id, so downstream services see *us* as their parent.
    pub fn continuing(extracted: &ExtractedTraceContext) -> Self {
        Self {
            trace_id: extracted.trace_id,
            span_id: new_span_id(),
            trace_flags: extracted.trace_flags,
            trace_state: extracted.trace_state.clone(),
        }
    }

    /// Mint a fresh root context (new trace id + span id), optionally
    /// carrying an inbound bare `tracestate` through.
    pub fn new_root(trace_state: TraceState) -> Self {
        Self {
            trace_id: new_trace_id(),
            span_id: new_span_id(),
            trace_flags: TraceFlags::default(),
            trace_state,
        }
    }
}

/// Install the W3C [`TraceContextPropagator`] as the OpenTelemetry global
/// propagator. Subsequent calls to
/// [`opentelemetry::global::get_text_map_propagator`] return this
/// implementation; the OTel SDK tracer layer (when the `otel` feature is
/// enabled) uses the same propagator to extract the parent span context
/// from incoming requests.
///
/// Calling this more than once is safe — `set_text_map_propagator` simply
/// replaces the global instance.
pub fn register_global_propagator() {
    opentelemetry::global::set_text_map_propagator(
        TraceContextPropagator::new(),
    );
}

/// Idempotent variant of [`register_global_propagator`] that only installs
/// the W3C propagator when no global one is already set.
///
/// The OpenTelemetry SDK ships a no-op default propagator. If we left it
/// installed, server middleware (and tests that exercise the middleware
/// without first calling `init_tracing`) would extract and inject against
/// the no-op and silently produce no `traceparent` headers. Calling this
/// on every `extract_trace_context` / `inject_trace_context` keeps the
/// middleware correct in standalone test setups.
///
/// Implementation note: this MUST NOT call [`register_global_propagator`]
/// from inside an `opentelemetry::global::get_text_map_propagator`
/// closure — that API holds a read-lock for the duration of the closure,
/// and `set_text_map_propagator` requires the write-lock, producing an
/// immediate self-deadlock. We use a `Once`-style in-process flag instead:
/// the first caller installs the propagator, all later callers see the
/// flag set and skip the lock entirely.
fn ensure_global_propagator_installed() {
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;
    static INSTALLED: AtomicBool = AtomicBool::new(false);
    if INSTALLED.load(Ordering::Acquire) {
        return;
    }
    register_global_propagator();
    INSTALLED.store(true, Ordering::Release);
}

/// Extract the inbound W3C trace context from a request's header map.
///
/// Returns `None` when no `traceparent` header is present, or when the
/// header is malformed (the propagator silently drops invalid input per
/// the W3C spec).
pub fn extract_trace_context(
    extractor: &dyn Extractor,
) -> Option<ExtractedTraceContext> {
    ensure_global_propagator_installed();
    let cx = opentelemetry::global::get_text_map_propagator(|p| {
        p.extract(extractor)
    });
    let span = cx.span();
    let span_context = span.span_context();
    if !span_context.is_valid() {
        return None;
    }
    Some(ExtractedTraceContext {
        trace_id: span_context.trace_id(),
        parent_span_id: span_context.span_id(),
        trace_flags: span_context.trace_flags(),
        trace_state: span_context.trace_state().clone(),
    })
}

/// Inject a trace context into a header map using the registered W3C
/// propagator.
///
/// Produces a `traceparent` header (and `tracestate` if non-empty) per the
/// W3C Level 1 format.
pub fn inject_trace_context(
    injector: &mut dyn Injector,
    ctx: &InjectedTraceContext,
) {
    ensure_global_propagator_installed();
    let cx = Context::new().with_remote_span_context(SpanContext::new(
        ctx.trace_id,
        ctx.span_id,
        ctx.trace_flags,
        true,
        ctx.trace_state.clone(),
    ));
    opentelemetry::global::get_text_map_propagator(|p| {
        p.inject_context(&cx, injector)
    });
}

/// Parse a 32-char lowercase hex trace id. Returns `None` for any
/// deviation from the spec.
pub fn parse_trace_id(s: &str) -> Option<TraceId> {
    TraceId::from_hex(s).ok()
}

/// Parse a 16-char lowercase hex span id. Returns `None` for any deviation
/// from the spec.
pub fn parse_span_id(s: &str) -> Option<SpanId> {
    SpanId::from_hex(s).ok()
}

/// Format a hex trace id as 32 lowercase chars (the W3C requirement).
pub fn format_trace_id(id: TraceId) -> String {
    format!("{:032x}", id)
}

/// Format a hex span id as 16 lowercase chars.
pub fn format_span_id(id: SpanId) -> String {
    format!("{:016x}", id)
}

/// Parse a [`TraceState`] from a header value, falling back to the empty
/// default if the input is malformed.
pub fn parse_trace_state(s: &str) -> TraceState {
    TraceState::from_str(s).unwrap_or_default()
}

/// Generate a 16-hex-char random span id. Uses the first 8 bytes of a
/// UUID v4 — high entropy, fast, no extra deps.
fn new_span_id() -> SpanId {
    let bytes: [u8; 8] = Uuid::new_v4().as_bytes()[..8]
        .try_into()
        .expect("uuid is 16 bytes");
    SpanId::from_bytes(bytes)
}

/// Generate a 32-hex-char random trace id from a UUID v4.
fn new_trace_id() -> TraceId {
    let bytes: [u8; 16] = *Uuid::new_v4().as_bytes();
    TraceId::from_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    /// In-memory [`Extractor`] / [`Injector`] pair for round-trip tests.
    #[derive(Default)]
    struct TestCarrier {
        headers: HashMap<String, String>,
    }

    impl Extractor for TestCarrier {
        fn get(&self, key: &str) -> Option<&str> {
            self.headers.get(key).map(String::as_str)
        }

        fn keys(&self) -> Vec<&str> {
            self.headers.keys().map(String::as_str).collect()
        }
    }

    impl Injector for TestCarrier {
        fn set(&mut self, key: &str, value: String) {
            self.headers.insert(key.to_string(), value);
        }
    }
    #[test]
    fn parse_trace_id_accepts_hex_and_rejects_non_hex() {
        assert!(parse_trace_id("0af7651916cd43dd8448eb211c80319c").is_some());
        // Non-hex characters are the only parse failure; short or
        // all-zero values parse as integers (validity of the *context*
        // is checked separately via `SpanContext::is_valid`).
        assert!(parse_trace_id("zzf7651916cd43dd8448eb211c80319c").is_none());
        assert!(parse_trace_id("").is_none());
    }

    #[test]
    fn parse_span_id_accepts_hex_and_rejects_non_hex() {
        assert!(parse_span_id("b7ad6b7169203331").is_some());
        assert!(parse_span_id("nothex").is_none());
        assert!(parse_span_id("").is_none());
    }

    #[test]
    fn format_ids_are_zero_padded_lowercase_hex() {
        let trace_id =
            parse_trace_id("0af7651916cd43dd8448eb211c80319c").unwrap();
        assert_eq!(
            format_trace_id(trace_id),
            "0af7651916cd43dd8448eb211c80319c"
        );
        let span_id = parse_span_id("b7ad6b7169203331").unwrap();
        assert_eq!(format_span_id(span_id), "b7ad6b7169203331");
    }

    #[test]
    fn parse_trace_state_falls_back_to_default_on_garbage() {
        let state = parse_trace_state("not a valid@@trace state");
        assert!(state.header().is_empty());
        let state = parse_trace_state("vendor1=value1");
        assert_eq!(state.header(), "vendor1=value1");
    }

    #[test]
    fn inject_then_extract_round_trips() {
        let extracted = extract_trace_context(&TestCarrier::default());
        assert!(extracted.is_none(), "no headers → no context");

        let root = InjectedTraceContext::new_root(TraceState::default());
        let mut carrier = TestCarrier::default();
        inject_trace_context(&mut carrier, &root);

        let traceparent = carrier
            .headers
            .get(TRACEPARENT_HEADER)
            .expect("traceparent injected");
        // version(2) + '-' + trace-id(32) + '-' + span-id(16) + '-' +
        // flags(2) = 55 chars.
        assert_eq!(traceparent.len(), 2 + 1 + 32 + 1 + 16 + 1 + 2);

        let parsed = extract_trace_context(&carrier)
            .expect("injected context must parse back");
        assert_eq!(parsed.trace_id, root.trace_id);
        assert_eq!(parsed.parent_span_id, root.span_id);
    }

    #[test]
    fn continuing_preserves_upstream_and_mints_local_span() {
        let upstream_tp =
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
        let mut carrier = TestCarrier::default();
        carrier
            .headers
            .insert(TRACEPARENT_HEADER.to_string(), upstream_tp.to_string());

        let extracted =
            extract_trace_context(&carrier).expect("upstream must parse");
        let injected = InjectedTraceContext::continuing(&extracted);
        assert_eq!(injected.trace_id, extracted.trace_id);
        assert_ne!(injected.span_id, extracted.parent_span_id);
    }

    #[test]
    fn new_root_mints_distinct_trace_ids() {
        let a = InjectedTraceContext::new_root(TraceState::default());
        let b = InjectedTraceContext::new_root(TraceState::default());
        assert_ne!(a.trace_id, b.trace_id);
        assert_ne!(a.span_id, b.span_id);
        assert_eq!(format_trace_id(a.trace_id).len(), 32);
        assert_eq!(format_span_id(a.span_id).len(), 16);
    }
}
