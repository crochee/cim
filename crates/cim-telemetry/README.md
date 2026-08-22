# cim-telemetry

Observability primitives for the cim identity server: tracing setup
(console / file / optional OTLP) and W3C TraceContext propagation helpers.

## OTel Integration

The `otel` cargo feature (default disabled) enables OpenTelemetry tracing
with OTLP export. When the feature is off, the crate compiles with **zero
OTLP export dependencies** and [`init_tracing`] falls back to console-only
output. The OTel core crates (`opentelemetry`, `opentelemetry_sdk`) stay
always-on — the W3C TraceContext propagator they provide is used by
`cim-server` to honor the standard `traceparent` / `tracestate` HTTP
headers regardless of the feature.

### Enabling OTel

```toml
[dependencies]
cim-telemetry = { version = "...", features = ["otel"] }
```

`cim-server` exposes its own `otel` feature that forwards to this one:

```sh
cargo build -p cim-server --features cim-telemetry/otel
# or, from the server crate:
cargo build -p cim-server --features cim-server/otel
```

### OTLP Endpoint Configuration

Set the `OTLP_ENDPOINT` environment variable to point at an OTLP
collector. The transport protocol (gRPC via tonic, or HTTP via reqwest) is
auto-selected from the URL scheme by [`detect_protocol`]:

| Scheme              | Port         | Protocol       | Example                              |
|---------------------|--------------|----------------|--------------------------------------|
| `grpc://`           | any          | gRPC (tonic)   | `grpc://localhost:4317`              |
| `https://`          | any          | gRPC (TLS)     | `https://collector.example.com:4317` |
| `http://`           | `4317`       | gRPC           | `http://localhost:4317`              |
| `http://`           | `4318`/other | HTTP (reqwest) | `http://localhost:4318`              |
| none / other        | any          | gRPC           | `localhost:4317`                     |

If `OTLP_ENDPOINT` is unset or empty, [`init_tracing`] falls back to
console tracing and returns [`TracerInitResult::Console`].

### Sampler Configuration

The `OTEL_SAMPLER` environment variable overrides the sampler at runtime
with one of:

- `always_on` (default)
- `always_off`
- `trace_id_ratio:0.1`

The parsed sampler is wrapped in `ParentBased` so a parent trace's
sampling decision is honored (the SDK default behavior).

### File logging

When `CIM_LOG_DIR` is set, a file layer writing to `{CIM_LOG_DIR}/cim.log`
(append mode, ANSI codes disabled) composes with the console layer — and,
with `otel` + `OTLP_ENDPOINT`, with the OTLP layer. All sinks install
under a single `try_init`, so every combination composes atomically. A
failed file layer (unwritable path) logs a warning and degrades to
console-only rather than failing startup.

### W3C TraceContext propagation

[`propagation`] wraps `opentelemetry_sdk`'s reference
`TraceContextPropagator`:

- [`register_global_propagator`] installs it globally (idempotent);
- [`extract_trace_context`] / [`inject_trace_context`] delegate to it via
  `Extractor` / `Injector` adapters (HTTP adapters live in `cim-server`,
  keeping this crate HTTP-free);
- [`InjectedTraceContext::new_root`] / [`::continuing`] mint W3C-conformant
  ids (UUID v4 backed) for response headers.

## Metrics & probes

HTTP RED metrics (`http_requests_total`,
`http_requests_duration_seconds`) and the Kubernetes probes (`/livez`,
`/readyz`, `/metrics`) live in `cim-server` (`src/health.rs`,
`src/routes.rs`), backed by `prometheus` — the pull-based scraping model
matches the k8s deployment (`chart/cim`). This crate intentionally only
owns the tracing / propagation pipeline.

## Quick start

```rust
use cim_telemetry::{TelemetryConfig, TracerInitResult, init_tracing};

// Enable OTLP export by setting OTLP_ENDPOINT before calling this.
// Without the env var (or without the `otel` feature), falls back to
// console(+file) output.
match init_tracing(&TelemetryConfig::default())? {
    TracerInitResult::Otlp(provider) => {
        // spans are exported to the OTLP collector; keep `provider`
        // alive for the duration of the process and call
        // `provider.shutdown()` on exit to flush pending spans
    }
    TracerInitResult::Console => {
        // tracing-subscriber fmt layer writes to stdout
    }
}
```

[`init_tracing`]: cim_telemetry::init_tracing
[`detect_protocol`]: cim_telemetry::tracer::detect_protocol
[`TracerInitResult`]: cim_telemetry::TracerInitResult
[`propagation`]: cim_telemetry::propagation
[`register_global_propagator`]: cim_telemetry::propagation::register_global_propagator
[`extract_trace_context`]: cim_telemetry::propagation::extract_trace_context
[`inject_trace_context`]: cim_telemetry::propagation::inject_trace_context
[`InjectedTraceContext::new_root`]: cim_telemetry::propagation::InjectedTraceContext::new_root
[`::continuing`]: cim_telemetry::propagation::InjectedTraceContext::continuing
