//! `cim-ops migrate up` — runs the pre-checks from
//! `docs/operator/reconcile.md` §9.7 then drives
//! `sqlx::migrate::Migrator::run`, and finally re-queries the DB to
//! verify the announced target version was actually applied
//! (reconcile.md §8.3 step 2, implemented inside the CLI so the
//! operator only observes the Job status).
//!
//! Each failure exits with a distinct non-zero status the operator
//! maps to a `MigrationReady=False` reason:
//!
//! | code | reason                  |
//! |------|-------------------------|
//! | 2    | `PRECHECK_TABLE_MISSING`    |
//! | 3    | `PRECHECK_DIRTY_TABLE`      |
//! | 4    | `PRECHECK_FILES_INCOMPLETE` |
//! | 5    | `PRECHECK_STALE_VERSION`    |
//! | 6    | `VERIFY_VERSION_MISMATCH`   |

use std::path::Path;

use sqlx::mysql::MySqlPoolOptions;
use sqlx::MySqlPool;
use tracing::{info, warn};

/// Typed failure carrying the process exit code. `thiserror` Display
/// renders the message; `code()` is consumed by `main.rs`.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct MigrateError {
    code: u8,
    message: String,
}

impl MigrateError {
    fn precheck(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl MigrateError {
    /// Process exit code (2..6, see module docs).
    pub fn code(&self) -> u8 {
        self.code
    }
}

/// Outcome of a `migrate up` invocation: `Ok(0)` on success,
/// `Err(MigrateError)` with a distinct exit code on failure.
pub async fn run_up_async(
    database_url: &str,
    migrations_dir: &Path,
) -> Result<u8, MigrateError> {
    let pool = MySqlPoolOptions::new()
        .max_connections(4)
        .min_connections(1)
        .connect(database_url)
        .await
        .map_err(|e| MigrateError::precheck(1, format!("connect: {e}")))?;

    run_pre_checks(&pool, migrations_dir).await?;

    let mut migrator = sqlx::migrate::Migrator::new(migrations_dir)
        .await
        .map_err(|e| {
            MigrateError::precheck(4, format!("migrator load: {e}"))
        })?;
    // The operator's completion signal (§8.3) and the §9.7 pre-checks
    // query `_cim_migrations`; sqlx defaults to `_sqlx_migrations`,
    // so pin the table name explicitly.
    migrator.dangerous_set_table_name("_cim_migrations");
    migrator.run(&pool).await.map_err(|e| {
        MigrateError::precheck(1, format!("Migrator::run: {e}"))
    })?;

    // §8.3 step 2 — independent DB re-query: the announced target
    // must equal `MAX(_cim_migrations.version)`.
    if let Ok(target_str) = std::env::var("MIGRATE_TARGET_VERSION") {
        let target: i64 = target_str.parse().map_err(|_| {
            MigrateError::precheck(6, "MIGRATE_TARGET_VERSION not numeric")
        })?;
        let max: Option<i64> =
            sqlx::query_scalar("SELECT MAX(version) FROM _cim_migrations")
                .fetch_one(&pool)
                .await
                .map_err(|e| {
                    MigrateError::precheck(6, format!("verify query: {e}"))
                })?;
        if max != Some(target) {
            warn!(target, ?max, "VERIFY_VERSION_MISMATCH");
            return Err(MigrateError::precheck(
                6,
                format!("VERIFY_VERSION_MISMATCH: MAX(version)={max:?}, target={target}"),
            ));
        }
    }

    info!("migrate up: success");
    Ok(0)
}

pub fn run_up(
    database_url: &str,
    migrations_dir: &Path,
) -> Result<u8, MigrateError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| MigrateError::precheck(1, format!("tokio: {e}")))?;
    rt.block_on(run_up_async(database_url, migrations_dir))
}

/// Run the §9.7 pre-checks against the live DB, **before** any DDL.
///
/// Pre-check 1 deviates from a literal read of §9.7.1 in one case:
/// when `_cim_migrations` is absent **and** the database is
/// otherwise empty (a genuinely fresh install), the check passes and
/// `Migrator::run` creates the table itself. The literal reading
/// (always exit 2) would deadlock fresh installs, because the
/// bootstrap Job only creates the `cim` database, not the migration
/// bookkeeping table. On any non-empty schema without the table the
/// check still exits 2, preserving the "don't touch an unknown
/// schema" guarantee.
async fn run_pre_checks(
    pool: &MySqlPool,
    dir: &Path,
) -> Result<(), MigrateError> {
    // 1. Table existence (with the fresh-install carve-out above).
    let table_exists: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM information_schema.tables \
         WHERE table_name = '_cim_migrations' AND table_schema = DATABASE()",
    )
    .fetch_one(pool)
    .await
    .map_err(|e| MigrateError::precheck(2, format!("table check: {e}")))?;
    let mut fresh = false;
    if table_exists == 0 {
        let other_tables: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM information_schema.tables \
             WHERE table_schema = DATABASE()",
        )
        .fetch_one(pool)
        .await
        .map_err(|e| MigrateError::precheck(2, format!("schema check: {e}")))?;
        if other_tables > 0 {
            warn!("PRECHECK_TABLE_MISSING");
            return Err(MigrateError::precheck(
                2,
                "PRECHECK_TABLE_MISSING: _cim_migrations absent on non-empty schema",
            ));
        }
        fresh = true;
        info!(
            "fresh database — _cim_migrations will be created by Migrator::run"
        );
    }

    let migrator = sqlx::migrate::Migrator::new(dir).await.map_err(|e| {
        MigrateError::precheck(4, format!("migrator load: {e}"))
    })?;
    // The migration dir carries both `<v>_<label>.up.sql` and
    // `<v>_<label>.down.sql`; sqlx resolves both, but the DB records
    // only the applied **up** migrations' checksums. Keying the map by
    // version with both would let the down file's checksum shadow the
    // up file's and produce a false PRECHECK_DIRTY_TABLE.
    let expected_checksums: std::collections::BTreeMap<i64, Vec<u8>> = migrator
        .iter()
        .filter(|m| m.migration_type.is_up_migration())
        .map(|m| (m.version, m.checksum.to_vec()))
        .collect();

    // Checks 2–3 read the `_cim_migrations` bookkeeping table. On a
    // genuinely fresh install (table absent, schema empty) the table
    // does not exist yet and `Migrator::run` will create it; skip the
    // table-dependent checks to avoid a spurious 1146 error.
    if fresh {
        return Ok(());
    }

    // 2. Version monotonicity + checksum match.
    let rows: Vec<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT version, checksum FROM _cim_migrations ORDER BY version",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| MigrateError::precheck(3, format!("migrations query: {e}")))?;

    let mut prev: Option<i64> = None;
    for (version, checksum_bytes) in &rows {
        if let Some(p) = prev {
            if *version <= p {
                warn!(version, prev = p, "PRECHECK_DIRTY_TABLE");
                return Err(MigrateError::precheck(
                    3,
                    format!(
                        "PRECHECK_DIRTY_TABLE: version {version} not monotonic"
                    ),
                ));
            }
        }
        prev = Some(*version);

        let expected = expected_checksums.get(version);
        if expected.is_none()
            || expected.unwrap().as_slice() != checksum_bytes.as_slice()
        {
            warn!(version, "PRECHECK_DIRTY_TABLE (checksum mismatch)");
            return Err(MigrateError::precheck(
                3,
                format!("PRECHECK_DIRTY_TABLE: checksum mismatch at version {version}"),
            ));
        }
    }

    // 3. Dir/file completeness: every version recorded in
    // `_cim_migrations` (up to and including MAX) must have a
    // corresponding file in `migrations_dir`. Iterate the recorded
    // versions, not `1..=max` — cim's versions are timestamp-based
    // (`20240108014631`), not sequential integers.
    for (version, _) in &rows {
        if !expected_checksums.contains_key(version) {
            warn!(version, "PRECHECK_FILES_INCOMPLETE");
            return Err(MigrateError::precheck(
                4,
                format!("PRECHECK_FILES_INCOMPLETE: missing file for version {version}"),
            ));
        }
    }

    // 4. Pending-target sanity: the announced target must not be
    // strictly less than MAX(version) currently applied. The equality
    // case (`target == max`) means the DB is already at the announced
    // version — treat as success so the operator does not loop on
    // reapply of an idempotent migration.
    if let Ok(target_str) = std::env::var("MIGRATE_TARGET_VERSION") {
        if let Ok(target) = target_str.parse::<i64>() {
            let max = rows.last().map(|(v, _)| *v).unwrap_or(0);
            if target < max {
                warn!(target, max, "PRECHECK_STALE_VERSION");
                return Err(MigrateError::precheck(
                    5,
                    format!(
                        "PRECHECK_STALE_VERSION: target {target} < max {max}"
                    ),
                ));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::MigrateError;
    use tempfile::TempDir;

    /// Empty dir → `Migrator::new` errors with "no migrations found"
    /// (or yields an empty set); the contract we lock in is that
    /// constructing a Migrator from an empty dir never panics.
    #[test]
    fn pre_check_smoke_against_empty_dir_does_not_panic() {
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let result =
            rt.block_on(async { sqlx::migrate::Migrator::new(path).await });
        if let Ok(migrator) = result {
            assert_eq!(migrator.iter().count(), 0);
        }
    }

    #[test]
    fn migrate_error_carries_exit_code() {
        let e = MigrateError::precheck(4, "PRECHECK_FILES_INCOMPLETE");
        assert_eq!(e.code(), 4);
        assert!(e.to_string().contains("PRECHECK_FILES_INCOMPLETE"));
    }
}
