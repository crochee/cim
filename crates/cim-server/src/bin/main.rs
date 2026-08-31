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
/// With no arguments the binary serves (layered on `AppConfig`:
/// env vars / config file flow through `AppConfig::parse()` /
/// `load()`). Migrations run **by default** at startup — the
/// `connection_manager` pool applies `sqlx::migrate` against
/// `CIM_MIGRATIONS_DIR` before any listener binds; set
/// `RUN_MIGRATIONS=false` to serve against an already-migrated
/// schema.
///
/// Database backup / restore is deliberately **not** a subcommand:
/// backup / restore Jobs run the official `mariadb` image
/// (`mariadb-dump` / `mariadb`) directly.
///
/// Signing-key rotation is deliberately **not** a subcommand: it
/// runs in-process on every replica
/// (`services::key::spawn_key_rotation`); to rotate immediately,
/// set `key.next_rotation` in the past and any replica's loop picks
/// it up within a check interval.
#[derive(Parser, Debug)]
#[command(name = "server", author, version, about)]
struct Cli {
    /// Path to an `AppConfig` TOML file (alternative to env vars).
    #[clap(short = 'c', long)]
    config: Option<String>,

    /// Run `sqlx::migrate::Migrator::new(migrations_dir)` against
    /// the connection pool before binding listeners. Default on —
    /// the serving Deployment and local dev both rely on the
    /// startup path; `RUN_MIGRATIONS=false` serves against an
    /// already-migrated schema.
    #[clap(long, env = "RUN_MIGRATIONS", default_value_t = true)]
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

    // Optional read-replica pool for read-write separation: management
    // list scans route to it, everything else stays on the primary.
    // Migrations never run against a replica.
    let ro_pool = match &config.database_url_replica {
        Some(url) => Some(
            connection_manager(
                url,
                config.max_size,
                config.min_idle,
                false,
                None,
            )
            .await
            .context("could not initialize the replica pool")?,
        ),
        None => None,
    };

    let app = Arc::new(App::new(store.clone(), ro_pool, config.clone())?);

    // cim is itself an OIDC provider: register the self 'cim'
    // oidc_provider row (idempotent) so /authorize, the end-user
    // login page and federation resolution see it before serving.
    // Wrapped in a MariaDB advisory lock so concurrent replicas
    // booting at once cannot both see an empty table and double-write
    // the provider / signing-key rows (TOCTOU on `list`-then-`put`).
    cim_storage::with_advisory_lock(&store, "cim.bootstrap", 60, async {
        cim_server::services::bootstrap::register_self_provider(&AppState(
            app.clone(),
        ))
        .await
    })
    .await
    .context("could not register the self oidc provider")?;

    // Signing-key rotation lives in-process and is replica-safe:
    // every replica runs the same loop, which re-reads
    // `next_rotation` from the store and rotates under a
    // `next_rotation` compare-and-swap — only one replica's write
    // lands, the others skip. The server holds no JWKS cache, so
    // every replica picks the rotated row up on the next mint/verify
    // (see `services::key::spawn_key_rotation`). In file mode
    // (`signing_key_file`) the operator owns the key lifecycle and
    // the loop is disabled.
    if config.signing_key_file.is_none() {
        cim_server::services::key::spawn_key_rotation(AppState(app.clone()));
    } else {
        tracing::warn!(
            "signing key managed externally (signing_key_file); \
             DB key rotation loop disabled"
        );
    }

    // Expired-row GC: idempotent, safe on every replica (see
    // `services::cleanup`). Bounds the OP protocol tables that grow
    // per login (/authorize, auth codes) and drains terminal refresh
    // sessions after their retention window.
    cim_server::services::cleanup::spawn_cleanup(AppState(app.clone()));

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
