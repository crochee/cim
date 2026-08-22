//! Tracing pipeline initialization.
//!
//! Three composable sinks behind [`crate::init_tracing`]:
//!
//! - **OTLP export** (`OTLP_ENDPOINT` env): spans
//!   flow to an OpenTelemetry collector over gRPC (tonic) or HTTP
//!   (reqwest), auto-selected from the endpoint URL scheme by
//!   [`detect_protocol`].
//! - **Console**: `tracing_subscriber` fmt layer on stdout (always on).
//! - **File** (`CIM_LOG_DIR` env): append-mode `{dir}/cim.log` with ANSI
//!   codes disabled.
//!
//! All layers compose under a single `try_init` call, so any combination
//! (OTLP + file, console + file, console only) installs atomically.

use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::anyhow;
use anyhow::Result;
use opentelemetry::global;
use opentelemetry::trace::TracerProvider;
use opentelemetry_otlp::SpanExporter;
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::runtime::Tokio;
use opentelemetry_sdk::trace::span_processor_with_async_runtime::BatchSpanProcessor;
use opentelemetry_sdk::trace::Sampler;
use opentelemetry_sdk::trace::SdkTracerProvider;
use opentelemetry_sdk::Resource;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::Layer;
use tracing_subscriber::Registry;

use crate::propagation::register_global_propagator;
use crate::FileLayer;
use crate::TelemetryConfig;

/// Environment variable for the OTLP collector endpoint.
pub const OTLP_ENDPOINT_ENV: &str = "OTLP_ENDPOINT";

/// Environment variable for the OTel sampler configuration.
///
/// Read at tracer initialization time by [`init_otlp_tracing`]. See
/// [`parse_sampler`] for supported values.
pub const OTEL_SAMPLER_ENV: &str = "OTEL_SAMPLER";

/// Environment variable for the local log file directory.
///
/// When set, [`crate::init_tracing`] composes a file logging layer
/// (writing to `{CIM_LOG_DIR}/cim.log` in append mode, ANSI codes
/// disabled) alongside the console layer — and, when an OTLP endpoint
/// is configured, alongside the OTLP layer.
pub const CIM_LOG_DIR_ENV: &str = "CIM_LOG_DIR";

/// Log file name inside [`CIM_LOG_DIR_ENV`].
pub const LOG_FILE_NAME: &str = "cim.log";

/// The OTLP transport protocol to use for the span exporter.
///
/// Selected automatically by [`detect_protocol`] based on the endpoint
/// URL scheme and (for `http://`) the gRPC/HTTP standard ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtlpProtocol {
    /// OTLP over gRPC (tonic transport).
    Grpc,
    /// OTLP over HTTP protobuf (reqwest transport).
    Http,
}

/// Detect the OTLP protocol to use based on the endpoint URL scheme and
/// port.
///
/// Selection rules (evaluated in priority order):
/// 1. `grpc://` scheme → gRPC (forced, regardless of port).
/// 2. `https://` scheme → gRPC (TLS, backward compatible).
/// 3. `http://` scheme → consult the port for backward compatibility:
///    - port `4317` (gRPC standard) → gRPC.
///    - port `4318` (HTTP standard), any other port, or no port → HTTP.
/// 4. No scheme or any other scheme → gRPC (backward compatible).
pub fn detect_protocol(endpoint: &str) -> OtlpProtocol {
    let trimmed = endpoint.trim();

    if trimmed.starts_with("grpc://") || trimmed.starts_with("https://") {
        return OtlpProtocol::Grpc;
    }

    if let Some(rest) = trimmed.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or(rest);
        if extract_port(authority) == Some(4317) {
            return OtlpProtocol::Grpc;
        }
        return OtlpProtocol::Http;
    }

    // No scheme or unrecognized scheme → gRPC (backward compatible).
    OtlpProtocol::Grpc
}

/// Extract the port from an authority string like `host:port`.
///
/// Returns `None` when no port is present or it is not a valid `u16`.
fn extract_port(authority: &str) -> Option<u16> {
    let port_str = authority.rsplit(':').next()?;
    if !port_str.is_empty() && port_str.bytes().all(|b| b.is_ascii_digit()) {
        port_str.parse().ok()
    } else {
        None
    }
}

/// Parse a sampler spec string into a raw [`Sampler`].
///
/// Supported values:
/// - `always_on` → `Sampler::AlwaysOn`
/// - `always_off` → `Sampler::AlwaysOff`
/// - `trace_id_ratio:<f64>` → `Sampler::TraceIdRatioBased(ratio)`
///   (an unparseable ratio defaults to `1.0` so a typo never silently
///   drops traces)
/// - anything else → `Sampler::AlwaysOn` (safe default that preserves the
///   SDK's out-of-the-box behavior)
///
/// This is the "inner" sampler; [`build_sampler`] wraps it in
/// `Sampler::ParentBased` so a parent trace's sampling decision is
/// honored.
pub fn parse_sampler(spec: &str) -> Sampler {
    let trimmed = spec.trim();
    match trimmed {
        "always_on" => Sampler::AlwaysOn,
        "always_off" => Sampler::AlwaysOff,
        s if s.starts_with("trace_id_ratio:") => {
            let raw = &s["trace_id_ratio:".len()..];
            let ratio: f64 = raw.trim().parse().unwrap_or(1.0);
            Sampler::TraceIdRatioBased(ratio)
        }
        _ => Sampler::AlwaysOn,
    }
}

/// Build the final sampler to install on the tracer provider.
///
/// Wraps the parsed inner sampler in `Sampler::ParentBased` so that the
/// parent trace's sampling decision is honored (matching the SDK default
/// behavior). When `spec` is `None` (env var unset) the inner sampler
/// defaults to `AlwaysOn`, yielding `ParentBased(AlwaysOn)`.
pub fn build_sampler(spec: Option<&str>) -> Sampler {
    let inner = match spec {
        Some(s) => parse_sampler(s),
        None => Sampler::AlwaysOn,
    };
    Sampler::ParentBased(Box::new(inner))
}

/// Result of initializing the tracing pipeline.
#[derive(Debug)]
pub enum TracerInitResult {
    /// OTLP tracing was successfully initialized. Keep the provider alive
    /// for the duration of the process; call `shutdown()` on exit to
    /// flush pending spans.
    Otlp(SdkTracerProvider),
    /// Fell back to console(+file) tracing (no OTLP endpoint configured).
    Console,
}

/// Build the `EnvFilter` from the configured log level, falling back to
/// `info` when the directive string cannot be parsed.
fn env_filter(config: &TelemetryConfig) -> EnvFilter {
    EnvFilter::try_new(&config.log_level).unwrap_or_else(|_| {
        EnvFilter::default().add_directive("info".parse().unwrap())
    })
}

/// Initialize the OpenTelemetry OTLP tracing pipeline, composing the
/// optional file layer and a console layer under a single `try_init`.
///
/// The transport protocol (gRPC via tonic or HTTP via reqwest) is
/// auto-selected from the endpoint URL scheme by [`detect_protocol`]:
/// `grpc://` / `https://` / no scheme → gRPC; `http://` → HTTP, except
/// port 4317 which stays gRPC for backward compatibility.
pub fn init_otlp_tracing(
    config: &TelemetryConfig,
    endpoint: &str,
    file_layer: Option<FileLayer>,
) -> Result<TracerInitResult> {
    let resource = Resource::builder()
        .with_service_name(config.service_name.clone())
        .build();

    let protocol = detect_protocol(endpoint);
    let endpoint_owned = endpoint.trim().to_string();
    let exporter = match protocol {
        OtlpProtocol::Grpc => SpanExporter::builder()
            .with_tonic()
            .with_endpoint(endpoint_owned)
            .with_timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| anyhow!("failed to build OTLP gRPC exporter: {e}"))?,
        OtlpProtocol::Http => SpanExporter::builder()
            .with_http()
            .with_endpoint(http_traces_endpoint(&endpoint_owned))
            .with_timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| anyhow!("failed to build OTLP HTTP exporter: {e}"))?,
    };

    let sampler_spec = std::env::var(OTEL_SAMPLER_ENV).ok();
    let sampler = build_sampler(sampler_spec.as_deref());

    // Assembly order: resource → sampler → batch exporter (span processor)
    // → build(). The async-runtime batch processor drives exports as tokio
    // tasks; the thread-based one would poll the async tonic/reqwest
    // exporters off-runtime and panic ("no reactor running"), so this
    // function MUST be called from within a tokio runtime (the server's
    // `#[tokio::main]`).
    let tracer_provider = SdkTracerProvider::builder()
        .with_resource(resource)
        .with_sampler(sampler)
        .with_span_processor(
            BatchSpanProcessor::builder(exporter, Tokio).build(),
        )
        .build();

    // Set as the global tracer provider first...
    global::set_tracer_provider(tracer_provider.clone());

    // ...then install the W3C TraceContext propagator as the OpenTelemetry
    // global text map propagator, before any spans are produced, so the
    // SDK tracer layer extracts the inbound `traceparent` into the parent
    // span context.
    register_global_propagator();

    let tracer = tracer_provider.tracer(config.service_name.clone());
    let telemetry_layer = tracing_opentelemetry::layer().with_tracer(tracer);

    Registry::default()
        // The boxed file layer only implements `Layer<Registry>`, so it
        // MUST be applied directly to the Registry (innermost).
        .with(file_layer)
        .with(env_filter(config))
        .with(tracing_subscriber::fmt::layer().with_target(true))
        .with(telemetry_layer)
        .try_init()
        .map_err(|e| anyhow!("failed to init tracing: {e}"))?;

    tracing::info!(
        endpoint = endpoint.trim(),
        service = config.service_name,
        protocol = ?protocol,
        sampler = ?sampler_spec.unwrap_or_else(|| "always_on".to_string()),
        "OpenTelemetry OTLP tracing initialized"
    );

    Ok(TracerInitResult::Otlp(tracer_provider))
}

/// Default the OTLP/HTTP signal path for endpoints without one.
///
/// `opentelemetry-otlp` uses the builder endpoint verbatim — the signal
/// path `/v1/traces` is only appended for env-var-provided endpoints —
/// so a bare `http://collector:4318` would POST to `/` and 404 on a
/// real collector. Endpoints with an explicit path (e.g. proxy
/// prefixes) are kept as-is.
fn http_traces_endpoint(endpoint: &str) -> String {
    let trimmed = endpoint.trim_end_matches('/');
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    if without_scheme.contains('/') {
        trimmed.to_string()
    } else {
        format!("{trimmed}/v1/traces")
    }
}

/// Initialize console(+file) tracing as the fallback pipeline.
///
/// Span fields (notably `trace_id` / `span_id` set by the server's
/// trace-context middleware) are included on every log line so operators
/// can correlate logs with W3C TraceContext traces and metrics without a
/// separate indexing step.
pub fn init_console_tracing(
    config: &TelemetryConfig,
    file_layer: Option<FileLayer>,
) -> Result<()> {
    // Install the W3C propagator even on the console-only path so
    // anything that calls `extract_trace_context` /
    // `inject_trace_context` later receives a real implementation rather
    // than the noop default.
    register_global_propagator();

    Registry::default()
        .with(file_layer)
        .with(env_filter(config))
        .with(
            tracing_subscriber::fmt::layer()
                .with_target(true)
                .with_span_events(
                    tracing_subscriber::fmt::format::FmtSpan::NONE,
                ),
        )
        .try_init()
        .map_err(|e| anyhow!("failed to init tracing: {e}"))?;

    tracing::info!(
        service = config.service_name,
        "console tracing initialized (OTLP not configured)"
    );

    Ok(())
}

/// Build a file logging layer that writes to `{log_dir}/cim.log` in
/// append mode. ANSI color codes are disabled to keep the file greppable.
///
/// Returns `Ok(layer)` if the file was successfully opened. The layer is
/// boxed so it can be composed with other layers (e.g. the console fmt
/// layer) by the caller via a single `try_init` call — this avoids the
/// "global subscriber already set" conflict that would arise if file
/// logging called `try_init` separately from the other pipelines.
pub fn make_file_layer(log_dir: &Path) -> Result<FileLayer> {
    std::fs::create_dir_all(log_dir).map_err(|e| {
        anyhow!("failed to create log dir {}: {e}", log_dir.display())
    })?;

    let log_path = log_dir.join(LOG_FILE_NAME);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|e| {
            anyhow!("failed to open log file {}: {e}", log_path.display())
        })?;

    // `std::fs::File` does not implement `MakeWriter` directly in
    // tracing-subscriber 0.3; `Mutex<File>` does and is `Send + Sync`.
    let layer = tracing_subscriber::fmt::layer()
        .with_writer(Mutex::new(file))
        .with_ansi(false)
        .with_target(true)
        .with_level(true)
        .with_thread_ids(false)
        .with_thread_names(false)
        .boxed();

    Ok(layer)
}

/// Initialize file-based logging to `{log_dir}/cim.log`.
///
/// Convenience wrapper that builds a file layer via [`make_file_layer`]
/// and installs it as the global subscriber with `try_init`. Intended for
/// tests and standalone tools. Production code should call
/// [`crate::init_tracing`], which composes the file layer with the
/// console (and optional OTLP) layers.
///
/// Note: `try_init` sets a process-wide global subscriber; calling this
/// function twice (or after another `init_*_tracing` call) in the same
/// process returns an error.
pub fn init_file_logging(log_dir: &Path) -> Result<()> {
    let file_layer = make_file_layer(log_dir)?;

    Registry::default()
        // `FileLayer` is `Box<dyn Layer<Registry>>`, so it MUST be applied
        // directly to `Registry` (innermost), because `Box<dyn Layer<S>>`
        // only implements `Layer<S>`, not `Layer<Layered<..., S>>`.
        .with(file_layer)
        .with(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .try_init()
        .map_err(|e| anyhow!("failed to init file logging: {e}"))?;

    tracing::info!(log_dir = ?log_dir, "file logging initialized");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_layer_writes_log_lines() {
        let dir = tempfile::tempdir().unwrap();
        let layer = make_file_layer(dir.path()).unwrap();

        // `with_default` installs a thread-local dispatch, so this test
        // never touches the process-global subscriber.
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("file-layer-probe");
        });

        let content =
            std::fs::read_to_string(dir.path().join(LOG_FILE_NAME)).unwrap();
        assert!(
            content.contains("file-layer-probe"),
            "log file must capture the event, got: {content}"
        );
    }

    #[test]
    #[should_panic]
    fn make_file_layer_rejects_file_as_dir() {
        // A path that exists as a regular *file* cannot host the log
        // file: create_dir_all fails with "not a directory".
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"").unwrap();
        let _ = make_file_layer(&blocker).unwrap();
    }

    mod otel {
        use super::super::*;

        #[test]
        fn parse_sampler_always_on() {
            assert!(matches!(parse_sampler("always_on"), Sampler::AlwaysOn));
        }

        #[test]
        fn parse_sampler_always_off() {
            assert!(matches!(parse_sampler("always_off"), Sampler::AlwaysOff));
        }

        #[test]
        fn parse_sampler_trace_id_ratio() {
            match parse_sampler("trace_id_ratio:0.1") {
                Sampler::TraceIdRatioBased(r) => {
                    assert!((r - 0.1).abs() < 0.001);
                }
                other => panic!("expected TraceIdRatioBased, got {other:?}"),
            }
        }

        #[test]
        fn parse_sampler_invalid_defaults_to_always_on() {
            assert!(matches!(parse_sampler("garbage"), Sampler::AlwaysOn));
        }

        #[test]
        fn parse_sampler_invalid_ratio_defaults_to_full() {
            match parse_sampler("trace_id_ratio:abc") {
                Sampler::TraceIdRatioBased(r) => {
                    assert!((r - 1.0).abs() < 0.001);
                }
                other => panic!("expected TraceIdRatioBased, got {other:?}"),
            }
        }

        #[test]
        fn build_sampler_wraps_in_parent_based() {
            // ParentBased is opaque; verify it's not the raw inner value.
            assert!(!matches!(
                build_sampler(Some("always_off")),
                Sampler::AlwaysOff
            ));
        }

        #[test]
        fn build_sampler_default_is_parent_based_always_on() {
            assert!(!matches!(build_sampler(None), Sampler::AlwaysOn));
        }

        #[test]
        fn detect_protocol_grpc_scheme_forces_grpc() {
            assert_eq!(
                detect_protocol("grpc://collector.example:4317"),
                OtlpProtocol::Grpc
            );
            assert_eq!(
                detect_protocol("grpc://collector.example:443"),
                OtlpProtocol::Grpc
            );
        }

        #[test]
        fn detect_protocol_https_scheme_uses_grpc() {
            assert_eq!(
                detect_protocol("https://collector.example:443"),
                OtlpProtocol::Grpc
            );
        }

        #[test]
        fn detect_protocol_http_4317_uses_grpc() {
            assert_eq!(
                detect_protocol("http://collector.example:4317"),
                OtlpProtocol::Grpc
            );
        }

        #[test]
        fn detect_protocol_http_4318_uses_http() {
            assert_eq!(
                detect_protocol("http://collector.example:4318"),
                OtlpProtocol::Http
            );
        }

        #[test]
        fn detect_protocol_http_other_port_uses_http() {
            assert_eq!(
                detect_protocol("http://collector.example:8080"),
                OtlpProtocol::Http
            );
        }

        #[test]
        fn detect_protocol_no_scheme_defaults_to_grpc() {
            assert_eq!(
                detect_protocol("collector.example:4317"),
                OtlpProtocol::Grpc
            );
        }

        #[test]
        fn http_traces_endpoint_appends_signal_path_when_missing() {
            assert_eq!(
                http_traces_endpoint("http://collector:4318"),
                "http://collector:4318/v1/traces"
            );
            assert_eq!(
                http_traces_endpoint("https://collector.example.com/"),
                "https://collector.example.com/v1/traces"
            );
        }

        #[test]
        fn http_traces_endpoint_keeps_explicit_path() {
            assert_eq!(
                http_traces_endpoint("http://collector:4318/otel/v1/traces"),
                "http://collector:4318/otel/v1/traces"
            );
        }
    }
}
