//! `cim-operator` binary entry point.

use std::process::ExitCode;

use anyhow::{Context, Result};
use cim_operator::{config::OperatorConfig, runtime};
use cim_telemetry::{init_tracing, TelemetryConfig, TracerInitResult};
use tracing::{info, warn};

// Install the rustls process-level crypto provider before any TLS code
// runs. Required by rustls >= 0.22 when no default provider is enabled
// in the build features (kube pulls in `hyper-rustls` which leaves the
// provider selection up to the application).
fn install_rustls_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn main() -> ExitCode {
    install_rustls_crypto_provider();
    match real_main() {
        Ok(()) => ExitCode::from(0),
        Err(e) => {
            eprintln!("cim-operator exited with error: {e:?}");
            ExitCode::from(1)
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn real_main() -> Result<()> {
    // Dev configuration rides a repo-root `.env` (gitignored).
    // `dotenvy::dotenv` only fills unset variables, so real
    // environment / CLI flags still win.
    dotenvy::dotenv().ok();

    let cfg =
        OperatorConfig::from_env().context("could not load operator config")?;

    let telemetry = init_tracing(&TelemetryConfig {
        service_name: "cim-operator".to_string(),
        log_level: cfg.rust_log.clone(),
    })
    .context("could not initialize tracing")?;

    let result = runtime::run(cfg).await;

    if let TracerInitResult::Otlp(provider) = telemetry {
        if let Err(e) = provider.shutdown() {
            warn!("OTLP tracer provider shutdown failed: {e}");
        }
    }

    info!("cim-operator exited cleanly");
    result
}
