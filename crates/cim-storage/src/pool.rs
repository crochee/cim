use std::path::Path;

use sqlx::{mysql::MySqlPoolOptions, MySqlPool};
use tracing::info;

use cim_slo::Result;

pub async fn connection_manager(
    uri: &str,
    max_size: u32,
    min_idle: u32,
    run_migrations: bool,
    migrations_dir: Option<&Path>,
) -> Result<MySqlPool> {
    let pool = MySqlPoolOptions::new()
        .max_connections(max_size)
        .min_connections(min_idle)
        .connect(uri)
        .await?;

    if run_migrations {
        let dir = migrations_dir.ok_or_else(|| {
            cim_slo::errors::any(std::io::Error::other(
                "RUN_MIGRATIONS=true requires CIM_MIGRATIONS_DIR",
            ))
        })?;
        info!(dir = %dir.display(), "migrations enabled, running");
        let mut migrator = sqlx::migrate::Migrator::new(dir).await?;
        // Match the operator's migration bookkeeping table
        // (`_cim_migrations`, reconcile.md §8.3) instead of sqlx's
        // default `_sqlx_migrations`.
        migrator.dangerous_set_table_name("_cim_migrations");
        migrator.run(&pool).await?;
    }

    Ok(pool)
}

#[cfg(test)]
mod tests {
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    fn unique_empty_dir() -> PathBuf {
        // Per-process monotonic counter + PID/nanos avoids collisions
        // when the test runs in parallel or back-to-back.
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir()
            .join(format!("cim-storage-pool-test-{pid}-{nanos}-{seq}"));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[tokio::test]
    async fn runtime_migrator_empty_dir_yields_no_migrations() {
        let dir = unique_empty_dir();
        let m = sqlx::migrate::Migrator::new(dir.as_path()).await;
        // 空目录：要么 Ok(0 iter)，要么 Err("no migrations found")，
        // 都不 panic 即可。
        if let Ok(migrator) = m {
            assert_eq!(migrator.iter().count(), 0);
        }
    }
}
