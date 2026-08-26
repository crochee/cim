//! `cim-ops db dump | db restore` — shell out to `mariadb-dump` /
//! `mariadb` for backup / restore of the live database.
//!
//! Both commands parse `DATABASE_URL` with a small inline parser
//! (sqlx 0.9 exposes `MySqlConnectOptions::from_url` but the
//! `password` field is `pub(crate)`). The mysql client tools must
//! be present on PATH (`mariadb-dump` and `mariadb` ship together
//! in `mariadb-client`).
//!
//! On any failure (spawn, child non-zero exit, URL parse) the
//! command exits non-zero. The operator catches this on the Job
//! status and emits `Warning BackupFailed` or
//! `Warning RestoreFailed`.

use std::path::Path;
use std::process::Stdio;

use anyhow::{anyhow, Context as _, Result};
use regex::Regex;
use tracing::{info, warn};

#[derive(Debug)]
struct DbUrlParts {
    user: String,
    password: Option<String>,
    host: String,
    port: u16,
    database: Option<String>,
}

/// Parse `mysql://user:password@host:port/db` into its components.
/// Password may be URL-encoded; port defaults to 3306 when absent.
fn parse_mysql_url(url: &str) -> Result<DbUrlParts> {
    // Lazy-static keeps the compiled regex around for subsequent calls.
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r"^mysql://(?P<user>[^:]+)(?::(?P<password>[^@]*))?@(?P<host>[^:/]+)(?::(?P<port>\d+))?(?:/(?P<database>[^?]+))?",
        )
        .expect("static regex")
    });

    let caps = re
        .captures(url)
        .ok_or_else(|| anyhow!("could not parse DATABASE_URL: {url}"))?;

    let user = caps
        .name("user")
        .ok_or_else(|| anyhow!("DATABASE_URL missing user"))?
        .as_str()
        .to_string();
    let password = caps.name("password").map(|m| m.as_str().to_string());
    let host = caps
        .name("host")
        .ok_or_else(|| anyhow!("DATABASE_URL missing host"))?
        .as_str()
        .to_string();
    let port = caps
        .name("port")
        .map(|m| m.as_str().parse::<u16>())
        .transpose()
        .context("invalid port in DATABASE_URL")?
        .unwrap_or(3306);
    let database = caps.name("database").map(|m| m.as_str().to_string());

    Ok(DbUrlParts {
        user,
        password,
        host,
        port,
        database,
    })
}

pub fn run_dump(database_url: &str, out: &Path) -> Result<u8> {
    let parts = parse_mysql_url(database_url)
        .with_context(|| format!("invalid DATABASE_URL: {database_url}"))?;

    let mut cmd = std::process::Command::new("mariadb-dump");
    cmd.arg("--protocol=tcp")
        .arg(format!("-h{}", parts.host))
        .arg("-P")
        .arg(parts.port.to_string())
        .arg("-u")
        .arg(&parts.user);
    if let Some(pw) = &parts.password {
        cmd.arg(format!("-p{pw}"));
    }
    if let Some(database) = &parts.database {
        cmd.arg(database);
    }
    let out_file = std::fs::File::create(out)
        .with_context(|| format!("could not create {}", out.display()))?;
    cmd.stdout(Stdio::from(out_file));

    info!(host = %parts.host, db = ?parts.database, out = %out.display(), "db dump starting");
    let status = cmd
        .status()
        .context("could not spawn mariadb-dump (is it on PATH?)")?;
    if !status.success() {
        warn!(?status, "mariadb-dump failed");
        std::process::exit(1);
    }
    Ok(0)
}

pub fn run_restore(database_url: &str, in_path: &Path) -> Result<u8> {
    let parts = parse_mysql_url(database_url)
        .with_context(|| format!("invalid DATABASE_URL: {database_url}"))?;

    let mut cmd = std::process::Command::new("mariadb");
    cmd.arg(format!("-h{}", parts.host))
        .arg("-P")
        .arg(parts.port.to_string())
        .arg("-u")
        .arg(&parts.user);
    if let Some(pw) = &parts.password {
        cmd.arg(format!("-p{pw}"));
    }
    if let Some(database) = &parts.database {
        cmd.arg(database);
    }
    let in_file = std::fs::File::open(in_path)
        .with_context(|| format!("could not open {}", in_path.display()))?;
    cmd.stdin(Stdio::from(in_file));

    info!(host = %parts.host, db = ?parts.database, r#in = %in_path.display(), "db restore starting");
    let status = cmd
        .status()
        .context("could not spawn mariadb (is it on PATH?)")?;
    if !status.success() {
        warn!(?status, "mariadb failed");
        std::process::exit(1);
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parse_succeeds_for_canonical_mysql_url() {
        let parts =
            parse_mysql_url("mysql://root:secret@localhost:3306/cim").unwrap();
        assert_eq!(parts.user, "root");
        assert_eq!(parts.password.as_deref(), Some("secret"));
        assert_eq!(parts.host, "localhost");
        assert_eq!(parts.port, 3306);
        assert_eq!(parts.database.as_deref(), Some("cim"));
    }

    #[test]
    fn url_parse_defaults_port_to_3306() {
        let parts = parse_mysql_url("mysql://root@localhost/cim").unwrap();
        assert_eq!(parts.port, 3306);
        assert!(parts.password.is_none());
    }

    #[test]
    fn url_parse_rejects_garbage() {
        assert!(parse_mysql_url("not-a-url").is_err());
    }
}
