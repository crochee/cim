use std::{net::SocketAddr, sync::Arc};

use anyhow::{Context, Result};
use cim_server::{
    load, shutdown_signal, version, App, AppConfig, AppRouter, AppState,
};
use cim_telemetry::{init_tracing, TelemetryConfig, TracerInitResult};
use clap::Parser;
use tokio::net::TcpListener;
use tracing::{debug, info, warn};

use cim_storage::connection_manager;

/// Effective runtime CLI surface.
///
/// Layered on top of `AppConfig`: env vars / config file flow through
/// `AppConfig::parse()` / `load()`. The admin-only entry point was
/// retired when the operator's `cim-ops keys rotate|publish`
/// CronJob took over the rotation lifecycle — `cim-server` no
/// longer ships an in-process admin surface.
#[derive(Parser, Debug)]
#[command(name = "server", author, version, about)]
struct Cli {
    /// Path to an `AppConfig` TOML file (alternative to env vars).
    #[clap(short = 'c', long)]
    config: Option<String>,

    /// Run `sqlx::migrate::Migrator::new(migrations_dir)` against
    /// the connection pool before binding listeners. Local-dev and
    /// the operator-controlled rollout both flip this on; production
    /// stays off because the operator already migrated.
    #[clap(long, env = "RUN_MIGRATIONS", default_value_t = false)]
    run_migrations: bool,

    /// Directory holding `<version>_<label>.{up,down}.sql` files.
    /// Required when `run_migrations` is true.
    #[clap(long, env = "CIM_MIGRATIONS_DIR")]
    migrations_dir: Option<std::path::PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    // Dev configuration rides a repo-root `.env` (gitignored; see
    // Makefile for the documented keys). `dotenvy::dotenv` only fills
    // unset variables, so real environment / CLI flags still win.
    dotenvy::dotenv().ok();

    let cli = Cli::parse();

    // Two entry paths: ad-hoc CLI (env / flags) vs explicit `-c`
    // config file. `AppConfig::parse` honors env for the migration
    // knobs; we override them from the CLI so the same binary gives
    // the same answer whether driven by env or by flags.
    let mut config = if let Some(c) = cli.config.as_deref() {
        load(c)?
    } else {
        AppConfig::parse()
    };
    config.run_migrations = cli.run_migrations;
    config.migrations_dir = cli.migrations_dir.clone();

    let telemetry = init_tracing(&TelemetryConfig {
        service_name: "cim-server".to_string(),
        log_level: config.rust_log.clone(),
    })
    .context("could not initialize tracing")?;

    debug!("{:#?}", &config);
    info!("{}", version());

    let result = run_server(config).await;

    if let TracerInitResult::Otlp(provider) = telemetry {
        if let Err(e) = provider.shutdown() {
            warn!("OTLP tracer provider shutdown failed: {e}");
        }
    }
    result
}

async fn run_server(config: AppConfig) -> Result<()> {
    info!("environment loaded and configuration parsed, initializing Mariadb connection and running migrations...");
    let store = connection_manager(
        &config.database_url,
        config.max_size,
        config.min_idle,
        config.run_migrations,
        config.migrations_dir.as_deref(),
    )
    .await
    .context("could not initialize the database connection pool")?;

    // NOTE: key rotation used to be driven by an in-process
    // `tokio::spawn` loop inside `key_rotate(app.clone())`. It has
    // been removed — the operator's CronJob (running `cim-ops`) is
    // the only driver.
    let app = Arc::new(App::new(store, config.clone())?);

    // cim is itself an OIDC provider: register the self 'cim'
    // oidc_provider row (idempotent) so /authorize, the end-user
    // login page and federation resolution see it before serving.
    cim_server::services::bootstrap::register_self_provider(&AppState(
        app.clone(),
    ))
    .await
    .context("could not register the self oidc provider")?;

    let router = AppRouter::build(AppState(app))
        .context("could not initialize application routes")?;
    let host = format!("[::]:{}", config.port);
    let listener = TcpListener::bind(&host)
        .await
        .context("could not bind to endpoint")?;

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
