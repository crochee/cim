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
        // Multi-replica safety: `GET_LOCK` serializes concurrent
        // starts, so two replicas booting at once cannot run the
        // same migration twice (sqlx tracks applied checksums, but
        // the migration bookkeeping row itself is not created
        // atomically in every backend).
        with_advisory_lock(&pool, "cim.migrate", 120, async {
            let mut migrator = sqlx::migrate::Migrator::new(dir).await?;
            // Match the operator's migration bookkeeping table
            // (`_cim_migrations`, reconcile.md §8.3) instead of sqlx's
            // default `_sqlx_migrations`.
            migrator.dangerous_set_table_name("_cim_migrations");
            migrator.run(&pool).await?;
            Ok(())
        })
        .await?;
    }

    Ok(pool)
}

/// Run `f` while holding the named MariaDB advisory lock.
///
/// `GET_LOCK` is a server-wide lock (independent of the session that
/// holds it), so the guard acquires one dedicated pooled connection
/// for the lock while `f` may use the rest of the pool normally.
/// Concurrent replicas serialize on the same name; callers that fail
/// to acquire within `timeout_secs` get an error instead of a
/// deadlock.
pub async fn with_advisory_lock<T, F>(
    pool: &MySqlPool,
    name: &str,
    timeout_secs: u64,
    f: F,
) -> Result<T>
where
    F: std::future::Future<Output = Result<T>> + Send,
    T: Send,
{
    let mut conn = pool.acquire().await.map_err(cim_slo::errors::any)?;
    let acquired: i32 = sqlx::query_scalar("SELECT GET_LOCK(?, ?)")
        .bind(name)
        .bind(timeout_secs as i32)
        .fetch_one(&mut *conn)
        .await
        .map_err(cim_slo::errors::any)?;
    if acquired != 1 {
        return Err(cim_slo::errors::any(std::io::Error::other(format!(
            "could not acquire advisory lock `{name}` within {timeout_secs}s"
        ))));
    }
    let result = f.await;
    let _ = sqlx::query("SELECT RELEASE_LOCK(?)")
        .bind(name)
        .execute(&mut *conn)
        .await;
    result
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
