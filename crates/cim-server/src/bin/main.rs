use std::{env, net::SocketAddr, sync::Arc};

use anyhow::{Context, Result};
use cim_telemetry::TracerInitResult;
use cim_telemetry::{init_tracing, TelemetryConfig};
use clap::Parser;
use tokio::net::TcpListener;
use tracing::{debug, error, info, warn};

use cim_storage::connection_manager;

use cim_server::{
    load, shutdown_signal, version, App, AppConfig, AppRouter, AppState,
};

#[tokio::main]
async fn main() -> Result<()> {
    // Dev configuration rides a repo-root `.env` (gitignored; see
    // Makefile for the documented keys). `dotenvy::dotenv` only fills
    // unset variables, so real environment / CLI flags still win.
    dotenvy::dotenv().ok();

    let args = env::args().collect::<Vec<_>>();
    let config =
        if args.len() == 3 && (args[1] == "-c" || args[1] == "--config") {
            load(&args[2])?
        } else {
            AppConfig::parse()
        };

    // Initialize tracing via `cim-telemetry` so the OTLP pipeline
    // (OTLP_ENDPOINT / OTEL_SAMPLER) and optional file logging
    // (CIM_LOG_DIR) are wired up; without OTLP the console fmt layer
    // applies, matching the previous inline subscriber setup.
    let telemetry = init_tracing(&TelemetryConfig {
        service_name: "cim-server".to_string(),
        log_level: config.rust_log.clone(),
    })
    .context("could not initialize tracing")?;

    debug!("{:#?}", &config);
    info!("{}", version());
    run_server(config).await?;

    // Flush pending OTLP spans on exit; the console pipeline has no
    // shutdown work.
    if let TracerInitResult::Otlp(provider) = telemetry {
        if let Err(e) = provider.shutdown() {
            warn!("OTLP tracer provider shutdown failed: {e}");
        }
    }
    Ok(())
}

async fn run_server(config: AppConfig) -> Result<()> {
    info!("environment loaded and configuration parsed, initializing Mariadb connection and running migrations...");
    let store = connection_manager(
        &config.database_url,
        config.max_size,
        config.min_idle,
        config.run_migrations,
    )
    .await
    .context("could not initialize the database connection pool")?;

    info!("migrations successfully run, initializing axum server...");

    let app = Arc::new(App::new(store, config.clone())?);

    key_rotate(app.clone());

    let router = AppRouter::build(AppState(app))
        .context("could not initialize application routes")?;
    // Bind on `[::]` (dual-stack): accepts IPv4 and IPv6. WSL2 +
    // Windows browsers resolve `localhost` to `::1` half the time; an
    // IPv4-only `0.0.0.0` bind makes those connections reset.
    let host = format!("[::]:{}", config.port);
    let listener = TcpListener::bind(&host)
        .await
        .context("could not bind to endpoint")?;

    // Announce the probe endpoints once the router is built and the
    // listener is bound: from this point on, `/livez` answers liveness
    // (process serves HTTP) and `/readyz` answers readiness (bootstrap
    // completed before the bind, so the first probe already reports
    // ready). Orchestrators and load balancers should wire these two
    // URLs into their liveness / readiness probe configuration.
    info!(
        host = %host,
        livez = format!("http://{host}/livez"),
        readyz = format!("http://{host}/readyz"),
        metrics = format!("http://{host}/metrics"),
        "listening; probes ready"
    );
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("error while starting API server")?;

    Ok(())
}

fn key_rotate(app: Arc<App>) {
    tokio::spawn(async move {
        info!("start first rotate...");
        if let Err(err) = app.key_rotator.rotate().await {
            error!("{}", err);
        }
        let mut interval =
            tokio::time::interval(tokio::time::Duration::from_secs(60));

        loop {
            tokio::select! {
                _ = interval.tick() => {
                    info!("start rotate...");
                    if let Err(err) = app.key_rotator.rotate().await {
                        error!("{}", err);
                    }
                     info!("end rotate...");
                },
                _ = shutdown_signal() => {
                    break;
                }
            }
        }
        info!("finish rotate...");
    });
}
