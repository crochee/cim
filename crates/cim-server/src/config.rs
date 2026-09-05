use std::{fs, ops::RangeInclusive};

use anyhow::{Context, Result};
use clap::Parser;
use serde::Deserialize;

#[derive(Parser, Debug, Clone, Deserialize)]
#[command(name = "server")]
#[command(author, version, about, long_about = None)]
pub struct AppConfig {
    #[clap(long)]
    #[arg(short = 'c')]
    #[serde(default)]
    pub config: Option<String>,
    #[clap(long, env)]
    pub database_url: String,
    #[clap(long, env)]
    #[arg(default_value_t = 50)]
    #[serde(default = "default_max_size")]
    pub max_size: u32,
    #[clap(long, env)]
    #[arg(default_value_t = 30)]
    #[serde(default = "default_min_idle")]
    pub min_idle: u32,
    /// Optional read-replica database URL. When set, management
    /// list/scanner queries (`list` on identity / authz / audit
    /// stores) are routed to this pool while point reads, writes and
    /// all OIDC session traffic stay on the primary — read-write
    /// separation for high-traffic deployments. When unset, every
    /// query uses the primary.
    #[clap(long, env = "DATABASE_URL_REPLICA")]
    #[serde(default)]
    pub database_url_replica: Option<String>,
    /// Apply `sqlx::migrate` against `migrations_dir` before
    /// binding listeners. Default on — the serving Deployment and
    /// local dev both rely on the startup migration path; set
    /// `RUN_MIGRATIONS=false` to serve against an
    /// already-migrated schema.
    #[clap(long, env)]
    #[arg(default_value_t = true)]
    #[serde(default = "default_true")]
    pub run_migrations: bool,
    #[clap(long, env)]
    #[arg(default_value_t = String::from("server=info"))]
    #[serde(default = "default_rust_log")]
    pub rust_log: String,
    #[clap(long, env)]
    #[arg(value_parser = port_in_range,short = 'p', default_value_t = 30050)]
    #[serde(default = "default_port")]
    pub port: u16,
    #[clap(long, env)]
    pub cors_origin: String,
    #[clap(long, env)]
    #[arg(default_value_t = 512)]
    #[serde(default = "default_cache_size")]
    pub cache_size: usize,
    #[clap(long, env)]
    #[arg(default_value_t = String::from("0.0.0.0"))]
    #[serde(default = "default_issuer")]
    pub issuer: String,
    /// Stable external base URL (scheme + host, no trailing slash),
    /// e.g. `https://id.example.com`. When set, the OIDC issuer,
    /// discovery endpoints and access-token `iss` claim all derive
    /// from it — required behind a load balancer so every replica
    /// mints and advertises the SAME identity regardless of the pod
    /// address. When unset, falls back to
    /// `http://{issuer}:{port}` (single-instance / local dev).
    #[clap(long, env = "CIM_PUBLIC_BASE_URL")]
    #[serde(default)]
    pub public_base_url: Option<String>,
    /// Allow RFC 1918 private addresses for external IdP discovery /
    /// JWKS fetches (RFC 7523 federation). Default off: the server
    /// refuses to follow an `oidc_provider` issuer that resolves to
    /// loopback, link-local, private or documentation ranges (SSRF
    /// guard). Cluster-internal IdPs behind private pod/service
    /// addresses need this set — loopback / link-local / metadata
    /// ranges stay blocked either way.
    #[clap(long, env = "CIM_FEDERATION_ALLOW_PRIVATE_IPS")]
    #[serde(default)]
    pub federation_allow_private_ips: bool,
    /// Path to an externally-managed signing key (a private JWK JSON,
    /// e.g. mounted from a Kubernetes Secret). When set, the server
    /// signs and advertises exactly this key: the DB `key` row is not
    /// created, the in-process rotation loop is disabled, and the
    /// operator owns the key lifecycle (rotate by replacing the file
    /// and restarting; keep retired public keys in the file's JWKS
    /// set for verification continuity). When unset, the DB-backed
    /// cim-ops rotation path is used.
    #[clap(long, env = "CIM_SIGNING_KEY_FILE")]
    #[serde(default)]
    pub signing_key_file: Option<String>,
    #[clap(long, env)]
    #[arg(default_value_t = 900)]
    #[serde(default = "default_expiration")]
    /// User access-token TTL in seconds (default 15min). Short TTLs are
    /// the stateless revocation mitigation: with 15min, a revoked
    /// refresh-token kills the session within at most one TTL (clients
    /// should refresh ~1min before expiry).
    pub expiration: i64,
    /// Federation / STS session credential TTL (seconds; 1h default,
    /// 1-12h per the IAM baseline).
    #[clap(long, env)]
    #[arg(default_value_t = 3600)]
    #[serde(default = "default_expiration")]
    pub sts_ttl: i64,
    /// Service / machine token TTL (seconds; 15-30min per the IAM
    /// baseline). Applied by the `client_credentials` grant — the
    /// unified machine-credential surface (`/v1/internal/token` was
    /// retired).
    #[clap(long, env)]
    #[arg(default_value_t = 1800)]
    #[serde(default = "default_expiration")]
    pub machine_token_ttl: i64,
    /// Absolute lifetime for refresh tokens (seconds). 0 disables.
    /// Per the IAM baseline refresh tokens have an absolute ceiling of
    /// 7-30 days; default 7d.
    #[clap(long, env)]
    #[arg(default_value_t = 60*60*24*7)]
    #[serde(default = "default_absolute_lifetime")]
    pub absolute_lifetime: i64,
    #[clap(long, env)]
    #[arg(default_value_t = 60*60*24*30*2)]
    #[serde(default = "default_not_used")]
    pub valid_if_not_used_for: i64,
    #[clap(long, env)]
    #[arg(default_value_t = 0)]
    #[serde(default = "default_time")]
    pub reuse_interval: i64,
    #[clap(long, env)]
    #[arg(default_value_t = true)]
    #[serde(default = "default_rotate")]
    pub rotate_refresh_tokens: bool,
    /// Authorization code TTL (seconds). 5 min per OAuth 2.1 / IAM
    /// baseline; default 300.
    #[clap(long, env)]
    #[arg(default_value_t = 300)]
    #[serde(default = "default_auth_code_ttl")]
    pub auth_code_ttl: i64,
    /// Require PKCE on the authorization-code grant and reject plain.
    /// Default true (OAuth 2.1 §4.1.1, OIDC draft).
    #[clap(long, env)]
    #[arg(default_value_t = true)]
    #[serde(default = "default_true")]
    pub require_pkce: bool,
    /// Accept `http://localhost[:<port>]` redirect_uris without an
    /// exact match in the client registration. Default false (dev only).
    #[clap(long, env)]
    #[arg(default_value_t = false)]
    #[serde(default)]
    pub allow_localhost_redirect: bool,
    /// Require `aud` validation on RFC 7523 federation assertions.
    /// Providers without a configured `audience` are rejected. The IAM
    /// baseline mandates aud matching this system's client id.
    #[clap(long, env)]
    #[arg(default_value_t = true)]
    #[serde(default = "default_true")]
    pub require_aud: bool,
    /// Trust client-supplied proxy headers (X-Real-IP,
    /// X-Forwarded-Host) for the authorization context. Default
    /// false: those headers are client-controlled and must not feed
    /// ABAC conditions (client_ip / host) unless a known proxy sits
    /// in front and overwrites them.
    #[clap(long, env)]
    #[arg(default_value_t = false)]
    #[serde(default)]
    pub trust_proxy: bool,
    /// Login brute-force gate: max failed password attempts per
    /// (username, client ip) per fixed window. Shared across replicas
    /// through MariaDB, so scaling out does not multiply the budget.
    /// `0` disables the gate.
    #[clap(long, env = "LOGIN_MAX_ATTEMPTS")]
    #[arg(default_value_t = 10)]
    #[serde(default = "default_login_max_attempts")]
    pub login_max_attempts: u32,
    /// Fixed window (seconds) for [`AppConfig::login_max_attempts`].
    #[clap(long, env = "LOGIN_RATE_WINDOW_SECS")]
    #[arg(default_value_t = 300)]
    #[serde(default = "default_login_window")]
    pub login_rate_window_secs: i64,
    /// Retention (seconds) for terminal refresh sessions and
    /// completed auth requests before the cleanup loop purges them.
    #[clap(long, env = "SESSION_RETENTION_SECS")]
    #[arg(default_value_t = 60*60*24*30)]
    #[serde(default = "default_session_retention")]
    pub session_retention_secs: i64,
    /// Runtime directory for `.sql` migration files. Required when
    /// `run_migrations = true` (the default); set
    /// `RUN_MIGRATIONS=false` to serve without it. Fed by the
    /// `CIM_MIGRATIONS_DIR` env var / `--migrations-dir` CLI flag.
    #[clap(long, env = "CIM_MIGRATIONS_DIR")]
    #[serde(default)]
    pub migrations_dir: Option<std::path::PathBuf>,
    /// SMTP relay URL for outbound mail, e.g.
    /// `smtps://user:pass@smtp.example.com:465`. Optional: when
    /// unset (or `mail_from` unset), one-time reset/invite codes are
    /// returned in the API response instead (documented dev /
    /// self-host mode).
    #[clap(long, env = "SMTP_URL")]
    #[serde(default)]
    pub smtp_url: Option<String>,
    /// Envelope From address for outbound mail, e.g.
    /// `cim <noreply@example.com>`. Only meaningful together with
    /// `smtp_url`.
    #[clap(long, env = "MAIL_FROM")]
    #[serde(default)]
    pub mail_from: Option<String>,
}

fn default_rust_log() -> String {
    String::from("server=info")
}

impl AppConfig {
    /// The externally visible base URL (no trailing slash): the
    /// operator-provided [`AppConfig::public_base_url`] when set
    /// (multi-replica / load-balanced deployments), else the legacy
    /// `http://{issuer}:{port}` composition for single-instance runs.
    /// The OIDC issuer, discovery endpoints and the access-token
    /// `iss` claim all derive from this so every replica advertises
    /// one identity.
    pub fn base_url(&self) -> String {
        self.public_base_url
            .clone()
            .unwrap_or_else(|| format!("http://{}:{}", self.issuer, self.port))
    }
}

fn default_issuer() -> String {
    String::from("0.0.0.0")
}

fn default_port() -> u16 {
    30050
}

fn default_max_size() -> u32 {
    50
}
fn default_min_idle() -> u32 {
    30
}

fn default_cache_size() -> usize {
    512
}

fn default_expiration() -> i64 {
    900
}

fn default_time() -> i64 {
    0
}

fn default_not_used() -> i64 {
    60 * 60 * 24 * 30 * 2
}

fn default_absolute_lifetime() -> i64 {
    60 * 60 * 24 * 7
}

fn default_auth_code_ttl() -> i64 {
    300
}

fn default_login_max_attempts() -> u32 {
    10
}

fn default_login_window() -> i64 {
    300
}

fn default_session_retention() -> i64 {
    60 * 60 * 24 * 30
}

fn default_true() -> bool {
    true
}

fn default_rotate() -> bool {
    true
}

#[cfg(test)]
impl AppConfig {
    pub fn test_default() -> Self {
        Self {
            database_url: String::new(),
            cors_origin: "*".to_string(),
            config: None,
            max_size: 1,
            min_idle: 1,
            database_url_replica: None,
            run_migrations: false,
            rust_log: default_rust_log(),
            port: 30050,
            cache_size: 1,
            issuer: default_issuer(),
            public_base_url: None,
            federation_allow_private_ips: false,
            signing_key_file: None,
            expiration: default_expiration(),
            sts_ttl: default_expiration(),
            machine_token_ttl: 1800,
            absolute_lifetime: default_absolute_lifetime(),
            valid_if_not_used_for: default_not_used(),
            reuse_interval: 0,
            rotate_refresh_tokens: default_rotate(),
            auth_code_ttl: default_auth_code_ttl(),
            require_pkce: true,
            allow_localhost_redirect: false,
            require_aud: true,
            trust_proxy: false,
            login_max_attempts: default_login_max_attempts(),
            login_rate_window_secs: default_login_window(),
            session_retention_secs: default_session_retention(),
            migrations_dir: None,
            smtp_url: None,
            mail_from: None,
        }
    }
}

const PORT_RANGE: RangeInclusive<usize> = 1..=65535;

fn port_in_range(s: &str) -> Result<u16, String> {
    let port: usize = s
        .parse()
        .map_err(|_| format!("`{s}` isn't a port number"))?;
    if PORT_RANGE.contains(&port) {
        Ok(port as u16)
    } else {
        Err(format!(
            "port not in range {}-{}",
            PORT_RANGE.start(),
            PORT_RANGE.end()
        ))
    }
}

pub fn load(cfg: &str) -> Result<AppConfig> {
    let content =
        fs::read_to_string(cfg).context("could not read config file")?;
    toml::from_str(&content).context("could not parse config file")
}
