//! Observability primitives for the cim identity server: tracing setup
//! (console, file, OTLP) and W3C TraceContext propagation helpers.
//!
//! The OTLP pipeline is always compiled; the sink is chosen at runtime —
//! `OTLP_ENDPOINT` set → OTLP export, unset → console(+file) output.
//!
//! # Quick start
//!
//! ```no_run
//! use cim_telemetry::{TelemetryConfig, TracerInitResult, init_tracing};
//!
//! // Enable OTLP export by setting OTLP_ENDPOINT before calling this.
//! // Without the env var, falls back to console(+file) output.
//! match init_tracing(&TelemetryConfig::default()).unwrap() {
//!     TracerInitResult::Otlp(provider) => {
//!         // spans are exported to the OTLP collector; keep `provider`
//!         // alive for the duration of the process and call
//!         // `provider.shutdown()` on exit to flush pending spans
//!         let _ = provider;
//!     }
//!     TracerInitResult::Console => {
//!         // tracing-subscriber fmt layer writes to stdout
//!     }
//! }
//! ```
//!
//! Doctests run in their own process, so the global `try_init` above is
//! safe there (and `no_run` skips even that); in production
//! [`init_tracing`] must be called exactly once per process.

pub mod metrics;
pub mod propagation;
pub mod tracer;

pub use propagation::extract_trace_context;
pub use propagation::format_span_id;
pub use propagation::format_trace_id;
pub use propagation::inject_trace_context;
pub use propagation::parse_span_id;
pub use propagation::parse_trace_id;
pub use propagation::parse_trace_state;
pub use propagation::register_global_propagator;
pub use propagation::ExtractedTraceContext;
pub use propagation::InjectedTraceContext;
pub use propagation::TRACEPARENT_HEADER;
pub use propagation::TRACESTATE_HEADER;
pub use tracer::init_file_logging;
pub use tracer::make_file_layer;
pub use tracer::TracerInitResult;
pub use tracer::CIM_LOG_DIR_ENV;
pub use tracer::LOG_FILE_NAME;
pub use tracer::OTLP_ENDPOINT_ENV;

use tracing_subscriber::Layer;

/// Crate-wide `Result` alias — the unified `cim_slo::Error`.
pub use cim_slo::Result;

/// Boxed file logging layer. `Box<dyn Layer<Registry>>` only implements
/// `Layer<Registry>` (not `Layer<Layered<..., Registry>>`), so it must be
/// attached directly to the [`tracing_subscriber::Registry`] — i.e. first
/// in the layer chain.
pub type FileLayer = Box<dyn Layer<tracing_subscriber::Registry> + Send + Sync>;

/// Telemetry initialization inputs.
#[derive(Debug, Clone)]
pub struct TelemetryConfig {
    /// `service.name` resource attribute for OTLP export.
    pub service_name: String,
    /// `EnvFilter` directive string (e.g. `"info"` or `"cim_server=debug"`).
    pub log_level: String,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            service_name: "cim".to_string(),
            log_level: "info".to_string(),
        }
    }
}

/// Initialize tracing with automatic OTLP or console fallback.
///
/// Reads three environment variables:
///
/// - `OTLP_ENDPOINT` — when set, spans are exported to the OTLP
///   collector; the transport (gRPC via tonic or HTTP via reqwest) is
///   auto-selected from the URL scheme.
/// - `OTEL_SAMPLER` — sampler override (`always_on` / `always_off` /
///   `trace_id_ratio:<f64>`, default `ParentBased(AlwaysOn)`).
/// - `CIM_LOG_DIR` — when set, a file layer writing to
///   `{CIM_LOG_DIR}/cim.log` composes alongside the other sinks.
///
/// All layers (file, filter, console, OTLP) install under a single
/// `try_init` call, so every combination composes atomically. When
/// neither OTLP export nor file logging is configured, behavior is
/// plain console output.
///
/// # Errors
///
/// Returns an error when a configured layer cannot be built (e.g. the
/// log file is not writable) or the global subscriber is already set —
/// the function must be called exactly once per process.
pub fn init_tracing(config: &TelemetryConfig) -> Result<TracerInitResult> {
    let file_layer: Option<FileLayer> = std::env::var(tracer::CIM_LOG_DIR_ENV)
        .ok()
        .map(|dir| dir.trim().to_string())
        .filter(|dir| !dir.is_empty())
        .and_then(|dir| {
            let path = std::path::PathBuf::from(dir);
            // A failed file layer must not take the whole pipeline down:
            // warn and continue console-only (existing behavior).
            match tracer::make_file_layer(&path) {
                Ok(layer) => Some(layer),
                Err(e) => {
                    eprintln!("warning: file logging init failed: {e}");
                    None
                }
            }
        });

    // The W3C propagator is installed on every path so the server's HTTP
    // middleware can extract/inject `traceparent` with or without OTLP.
    register_global_propagator();

    if let Some(endpoint) = otlp_endpoint() {
        return tracer::init_otlp_tracing(config, &endpoint, file_layer);
    }

    tracer::init_console_tracing(config, file_layer)?;
    Ok(TracerInitResult::Console)
}

/// Read a non-empty `OTLP_ENDPOINT` (trimmed).
fn otlp_endpoint() -> Option<String> {
    std::env::var(tracer::OTLP_ENDPOINT_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_matches_agreed_defaults() {
        let config = TelemetryConfig::default();
        assert_eq!(config.service_name, "cim");
        assert_eq!(config.log_level, "info");
    }

    #[test]
    fn env_names_are_stable() {
        // Documented in AGENTS.md §1.1 and README.md — changing these is
        // a breaking operational change.
        assert_eq!(OTLP_ENDPOINT_ENV, "OTLP_ENDPOINT");
        assert_eq!(tracer::OTEL_SAMPLER_ENV, "OTEL_SAMPLER");
        assert_eq!(CIM_LOG_DIR_ENV, "CIM_LOG_DIR");
    }
}
