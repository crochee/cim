//! `~/.cim/config.toml` — server URL, OAuth client credentials, and the
//! cached session. Environment variables (`CIM_SERVER`, `CIM_CLIENT_ID`,
//! `CIM_CLIENT_SECRET`) override the file.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use chrono::DateTime;
use serde::{Deserialize, Serialize};

use cim_client::SessionState;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StoredSession {
    pub access_token: String,
    pub refresh_token: Option<String>,
    /// Unix seconds.
    pub expires_at: i64,
    pub subject: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub session: Option<StoredSession>,
}

impl Config {
    /// Effective server URL: env override first, then file.
    pub fn effective_server(&self) -> String {
        std::env::var("CIM_SERVER")
            .ok()
            .filter(|value| !value.is_empty())
            .or_else(|| {
                let configured = self.server.trim();
                (!configured.is_empty()).then(|| configured.to_string())
            })
            .unwrap_or_else(|| "http://localhost:30050".to_string())
    }

    pub fn effective_client_id(&self) -> Option<String> {
        env_override("CIM_CLIENT_ID").or_else(|| self.client_id.clone())
    }

    pub fn effective_client_secret(&self) -> Option<String> {
        env_override("CIM_CLIENT_SECRET").or_else(|| self.client_secret.clone())
    }

    pub fn to_session_state(&self) -> Option<SessionState> {
        self.session.as_ref().map(|stored| SessionState {
            access_token: stored.access_token.clone(),
            refresh_token: stored.refresh_token.clone(),
            expires_at: DateTime::from_timestamp(stored.expires_at, 0)
                .unwrap_or(DateTime::UNIX_EPOCH),
            subject: stored.subject.clone(),
        })
    }
}

fn env_override(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|value| !value.is_empty())
}

pub fn config_path() -> Result<PathBuf> {
    let home =
        dirs::home_dir().context("could not determine the home directory")?;
    Ok(home.join(".cim").join("config.toml"))
}

pub fn load() -> Result<Config> {
    let path = config_path()?;
    if !path.exists() {
        return Ok(Config::default());
    }
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("could not read {}", path.display()))?;
    toml::from_str(&raw)
        .with_context(|| format!("could not parse {}", path.display()))
}

pub fn save(config: &Config) -> Result<()> {
    let path = config_path()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| {
            format!("could not create {}", parent.display())
        })?;
    }
    restrict_permissions(&path)?;
    let raw =
        toml::to_string_pretty(config).context("could not serialize config")?;
    fs::write(&path, raw)
        .with_context(|| format!("could not write {}", path.display()))
}

/// The file carries bearer + refresh tokens; keep it owner-only.
fn restrict_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            let mut permissions = fs::metadata(path)?.permissions();
            permissions.set_mode(0o600);
            fs::set_permissions(path, permissions)?;
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}
