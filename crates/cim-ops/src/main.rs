//! `cim-ops` — single-binary CLI that backs the operator's
//! migration + key-rotation + DB-dump / DB-restore lifecycle.
//!
//! Subcommands (clap `Subcommand` derive):
//!
//! - `migrate up` — runs the four pre-checks from
//!   `docs/operator/reconcile.md` §9.7 then drives
//!   `sqlx::migrate::Migrator::run`. Each pre-check exits with a
//!   distinct non-zero status (2..5) so the operator can map the
//!   failure to a `MigrationReady=False` reason code.
//! - `keys rotate` — drives `cim_storage::KeysImpl::put` to write a
//!   fresh signing key into the `key` table. `cim-server` reads the
//!   same row on every token issuance — no publish step, no JWKS
//!   file, no operator webhook.
//! - `db dump` / `db restore` — shells out to `mariadb-dump` / `mariadb`
//!   for backup / restore of the live database.

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tracing::info;

mod cmd;

#[derive(Parser, Debug)]
#[command(name = "cim-ops", author, version, about)]
struct Cli {
    #[clap(subcommand)]
    cmd: OpsCommand,
}

#[derive(Subcommand, Debug)]
enum OpsCommand {
    /// Migration driver. Runs the pre-checks (§9.7) then applies
    /// pending migrations.
    Migrate {
        #[clap(subcommand)]
        cmd: MigrateCmd,
    },
    /// Key rotation driver. Owns the `Keys` row — cim-server reads
    /// the same row on every token issuance, so there is no separate
    /// "publish" step.
    Keys {
        #[clap(subcommand)]
        cmd: KeysCmd,
    },
    /// MySQL/MariaDB backup / restore shims that shell out to
    /// `mariadb-dump` / `mariadb`.
    Db {
        #[clap(subcommand)]
        cmd: DbCmd,
    },
}

#[derive(Subcommand, Debug)]
enum MigrateCmd {
    /// Apply pending migrations; refuses to touch the schema if any
    /// pre-check (§9.7) fails.
    Up {
        /// MySQL/MariaDB connection string.
        #[clap(long, env = "DATABASE_URL")]
        database_url: String,
        /// Directory holding `<version>_<label>.up.sql` files.
        #[clap(long, env = "CIM_MIGRATIONS_DIR")]
        migrations_dir: std::path::PathBuf,
    },
}
#[derive(Subcommand, Debug)]
enum KeysCmd {
    /// Run the in-DB rotation. Writes the new signing material to the
    /// `key` table and exits. cim-server picks up the new key on its
    /// next `/oauth2/token` request.
    Rotate {
        #[clap(long, env = "DATABASE_URL")]
        database_url: String,
    },
}

#[derive(Subcommand, Debug)]
enum DbCmd {
    /// Spawn `mariadb-dump` and write its stdout to `--out`.
    Dump {
        #[clap(long, env = "DATABASE_URL")]
        database_url: String,
        #[clap(long)]
        out: std::path::PathBuf,
    },
    /// Spawn `mariadb` with stdin redirected from `--in`.
    Restore {
        #[clap(long, env = "DATABASE_URL")]
        database_url: String,
        #[clap(long)]
        r#in: std::path::PathBuf,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.cmd {
        // `migrate up` carries typed exit codes (2..6) the operator
        // maps to `MigrationReady=False` reasons (reconcile.md §9.7).
        OpsCommand::Migrate { cmd } => match cmd {
            MigrateCmd::Up {
                database_url,
                migrations_dir,
            } => match cmd::migrate::run_up(&database_url, &migrations_dir) {
                Ok(code) => ExitCode::from(code),
                Err(e) => {
                    eprintln!("cim-ops migrate up: {e}");
                    ExitCode::from(e.code())
                }
            },
        },
        OpsCommand::Keys { cmd } => finish(match cmd {
            KeysCmd::Rotate { database_url } => {
                cmd::keys::run_rotate(&database_url)
            }
        }),
        OpsCommand::Db { cmd } => finish(match cmd {
            DbCmd::Dump { database_url, out } => {
                cmd::db::run_dump(&database_url, &out)
            }
            DbCmd::Restore { database_url, r#in } => {
                cmd::db::run_restore(&database_url, &r#in)
            }
        }),
    }
}

/// Generic exit path for commands that exit 0 on success / 1 on any
/// failure.
fn finish(result: anyhow::Result<u8>) -> ExitCode {
    match result {
        Ok(code) => {
            info!(?code, "cim-ops finished");
            ExitCode::from(code)
        }
        Err(e) => {
            eprintln!("cim-ops exited with error: {e:?}");
            ExitCode::from(1)
        }
    }
}
