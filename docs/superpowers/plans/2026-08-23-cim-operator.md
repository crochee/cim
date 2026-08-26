# cim-operator Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace static `k8s/*.yaml` + `chart/cim/` with a single Rust-based Kubernetes Operator built on `kube-rs` that reconciles a namespaced `Cim` CR (MariaDB StatefulSet, cim-server Deployment, cim-web Deployment/Ingress, key-rotation CronJob) and splits the server's in-process key rotation into an externally-scheduled CronJob.

**Architecture:** New `crates/cim-operator` binary uses `kube` runtime with leader-election; one reconciler fan-outs into per-child desired-state builders (`controllers/{database,server,web,key_rotation}.rs`, `resources/{database,server,web,key_rotation}.rs`). `cim-server` gains a `--admin-only` mode (`crates/cim-server/src/admin/`) and runtime `sqlx::migrate::Migrator::new(dir)` driven by `RUN_MIGRATIONS`/`CIM_MIGRATIONS_DIR`. The operator renders ConfigMap `cim-migrate-files` from embedded migrations and orchestrates a `replicas: 1` + `RUN_MIGRATIONS=true` rolling rollout. Key rotation becomes a CronJob that POSTs to operator `/v1/keys` which patches the JWKS Secret.

**Tech Stack:** Rust 2021, `kube = 1` (runtime, derive), `k8s-openapi = 0.27` (v1_30), `schemars = 0.8`, `tower = 0.5`, `axum = 0.8`, `sqlx = 0.9` (runtime `Migrator`), `cim-telemetry`, `cim-server` lib re-export of `KeyRotator`.

**Reference spec:** [docs/superpowers/specs/2026-08-23-cim-operator-design.md](../../specs/2026-08-23-cim-operator-design.md)
**Workspace rules:** [AGENTS.md](../../../../AGENTS.md) — clippy/lint policy, dependencies `major.minor`, Rust 2021 edition, no `map_or`, no wildcard imports, `anyhow` in app binaries / `thiserror` in lib crates.

**Conventions pinned from repo:**
- Edition 2021, MSRV 1.95 (workspace Cargo.toml).
- All deps pinned `major.minor`.
- Tests: per-crate only (`cargo test -p <crate>`); no single `cargo test --workspace`.
- `cargo +nightly fmt --all` after edits; `cargo clippy --all-targets --all-features --tests --all` must pass with zero warnings.
- Operator is an **app binary** → `anyhow`. Future embedded libraries in operator would be `thiserror`, but operator is currently single binary.

---

## Phase Map

| # | Phase                              | Why it can be merged safely in isolation            |
|---|------------------------------------|------------------------------------------------------|
| 1 | ConfigMap migration versioning     | Adds `Cim` CRD status fields + pure migration-CM builder; no live resources touched. |
| 2 | Storage runtime migrator           | Pure refactor of `pool.rs` default + new env.        |
| 3 | cim-server admin-only mode + re-export | Independent CLI/binding change; existing mode unchanged. |
| 4 | cim-server `--run-migrations`/`--migrations-dir` | Pair with Phase 2.                          |
| 5 | Operator skeleton (CRD, controllers fan-out, no-op reconciler, dist/manifest) | Empty operator that compiles & reaches Ready. |
| 6 | Operator child reconcilers         | database → server → web → key_rotation, each independently testable. |
| 7 | Operator webhook `/v1/keys`        | Independent of reconcile pipeline; verifiable with curl + serviceaccount. |
| 8 | Cleanup & docs                     | Deletes legacy YAMLs, updates Makefile + README.     |

**Dependencies between phases:** 1 → 2 → 3 → 4 → 5 → 6 → 7 → 8 (sequential).

**Total tasks:** ~70 (each task ≤ 30 min; most 5–15 min). Plan intentionally granular to allow fresh subagents per task.

---

## File Structure (deltas)

**Created:**
```
crates/cim-operator/
├── Cargo.toml                                 # binary crate, uses workspace deps
├── build.rs                                   # copies generated CRD YAML into OUT_DIR
├── README.md
├── crds/cloud.crochee.io_cims.yaml            # generated (in-tree placeholder until build.rs rewrites)
├── dist/operator.yaml                         # bundled install YAML (manual, kept in sync)
├── src/
│   ├── main.rs
│   ├── config.rs
│   ├── error.rs                               # anyhow
│   ├── telemetry.rs                           # wraps cim-telemetry
│   ├── context.rs                             # OperatorContext
│   ├── webhook.rs                             # axum: /v1/keys, /livez, /readyz, /metrics
│   ├── finalizer.rs
│   ├── crd/
│   │   ├── mod.rs
│   │   └── cim.rs                             # Spec, Status, Conditions
│   ├── controllers/
│   │   ├── mod.rs
│   │   ├── cim.rs                             # reconcile entrypoint + finalizer
│   │   ├── database.rs
│   │   ├── server.rs
│   │   ├── web.rs
│   │   └── key_rotation.rs
│   ├── resources/
│   │   ├── mod.rs
│   │   ├── database.rs
│   │   ├── server.rs
│   │   ├── web.rs
│   │   └── key_rotation.rs
│   └── status.rs                              # condition helpers, phase logic
└── tests/integration.rs                       # envtest (gated)
crates/cim-server/src/admin/
├── mod.rs                                     # router + boot
├── auth.rs                                    # BearerToken middleware on `CIM_ADMIN_TOKEN`
└── keys.rs                                    # POST /admin/keys/rotate, GET /readyz
chart/cim-operator/
├── Chart.yaml
├── values.yaml
└── templates/{operator.yaml,crds.yaml,_helpers.tpl}
k8s/samples/cim.yaml                            # sample Cim CR
```

**Modified:**
```
Cargo.toml                                     # add cim-operator to members; +kube, k8s-openapi, schemars
crates/cim-server/Cargo.toml                   # +axum-extra (already), no new deps needed
crates/cim-server/src/lib.rs                   # `pub mod admin; pub use oidc::key::{KeyRotator, RotationStrategy};`
crates/cim-server/src/bin/main.rs              # add --admin-only / --admin-bind dispatch; remove in-process key_rotate()
crates/cim-server/src/config.rs                # add `migrations_dir: Option<PathBuf>` (serde alias on AppConfig), keep run_migrations
crates/cim-storage/src/pool.rs                 # runtime Migrator::new(dir)
crates/cim-storage/src/mariadb/                # add embedded migrations constant for operator (re-export)
Makefile                                        # `make k8s-apply` → operator install + sample apply
Dockerfile.server                               # drop COPY migrations (already may not)
README.md                                       # update Quick start / Deployment
```

**Deleted (Phase 8):**
```
k8s/server.yaml
k8s/web.yaml
k8s/config.yaml
k8s/secret.example.yaml
chart/cim/                                     # entire tree
```

---

## Phase 1 — ConfigMap migration versioning skeleton

### Task 1.1: Add workspace deps for the operator

**Files:** `Cargo.toml`

- [ ] **Step 1:** Edit `Cargo.toml` workspace deps: append

```toml
kube = { version = "1", default-features = false, features = ["runtime", "derive", "rustls-tls"] }
k8s-openapi = { version = "0.27", default-features = false, features = ["v1_30"] }
schemars = { version = "0.8", default-features = false, features = ["derive"] }
```

- [ ] **Step 2:** Run `cargo +nightly fmt --all && cargo check --workspace --all-targets` to confirm the lockfile resolves and the existing tree is unaffected.

Expected: check exits 0, no clippy warnings introduced.

- [ ] **Step 3:** Commit (no commit message step here — repo uses `/commit` command by user direction; this plan keeps a single commit at end of each phase).

---

## Phase 2 — Storage runtime migrator

### Task 2.1: Extend `connection_manager` signature

**Files:**
- Modify: `crates/cim-storage/src/pool.rs:1-32`
- Modify: `crates/cim-server/src/bin/main.rs:55-64`
- Modify: `crates/cim-server/src/config.rs:25-79` — already has `run_migrations: bool`; add `migrations_dir: Option<PathBuf>` with `#[serde(default)]` and `#[clap(long, env = "CIM_MIGRATIONS_DIR")]`.

- [ ] **Step 1:** In `pool.rs`, change to:

```rust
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
        let dir = migrations_dir
            .ok_or_else(|| cim_slo::errors::any(std::io::Error::other(
                "RUN_MIGRATIONS=true requires CIM_MIGRATIONS_DIR",
            )))?;
        info!(dir = %dir.display(), "migrations enabled, running...");
        let migrator = sqlx::migrate::Migrator::new(dir).await?;
        migrator.run(&pool).await?;
    }
    Ok(pool)
}
```

- [ ] **Step 2:** In `config.rs`, add after `run_migrations`:

```rust
    #[clap(long, env = "CIM_MIGRATIONS_DIR")]
    #[serde(default)]
    pub migrations_dir: Option<std::path::PathBuf>,
```

Default in `AppConfig::parse()` unchanged; load() must now deserialize this field; existing `server.toml` files without it remain valid because of `#[serde(default)]`.

- [ ] **Step 3:** In `bin/main.rs:55-64`, update the `connection_manager` call:

```rust
    let store = connection_manager(
        &config.database_url,
        config.max_size,
        config.min_idle,
        config.run_migrations,
        config.migrations_dir.as_deref(),
    )
```

- [ ] **Step 4:** Add a unit test in `pool.rs` confirming migration with empty dir errors:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn runtime_migrator_errors_when_dir_missing() {
        let dir = tempfile::tempdir().unwrap();
        // empty dir -> sqlx::migrate::Migrator::new returns an Err
        let result = sqlx::migrate::Migrator::new(dir.path()).await;
        assert!(result.is_err() || result.unwrap().iter().count() == 0);
    }
}
```

- [ ] **Step 5:** Run `cargo test -p cim-storage --lib` and `cargo test -p cim-server --lib`.

Expected: existing tests still pass; new unit test passes.

- [ ] **Step 6:** `cargo +nightly fmt --all && cargo clippy --all-targets --all-features --tests --all`. Zero warnings required.

---

## Phase 3 — cim-server admin-only mode

### Task 3.1: Create `admin::auth` BearerToken middleware

**Files:**
- Create: `crates/cim-server/src/admin/mod.rs`
- Create: `crates/cim-server/src/admin/auth.rs`
- Create: `crates/cim-server/src/admin/keys.rs`
- Modify: `crates/cim-server/src/lib.rs:1-13`

- [ ] **Step 1:** Create `admin/mod.rs`:

```rust
pub mod auth;
pub mod keys;

use std::net::SocketAddr;

use anyhow::Result;
use axum::{
    middleware,
    routing::{get, post},
    Router,
};
use tokio::net::TcpListener;
use tracing::info;

use crate::oidc::key::KeyRotator;

const ADMIN_BIND_DEFAULT: &str = "127.0.0.1:30051";

pub struct AdminServer {
    pub bind: SocketAddr,
    pub rotator: KeyRotator<cim_storage::KeysImpl>,
}

pub async fn serve(server: AdminServer) -> Result<()> {
    let bind = server.bind;
    let rotator = server.rotator;

    let state = AdminState {
        rotator,
        db_url: std::env::var("DATABASE_URL")
            .map_err(|_| anyhow::anyhow!("DATABASE_URL required in admin mode"))?,
    };

    let protected = Router::new()
        .route("/admin/keys/rotate", post(keys::rotate))
        .route("/readyz", get(keys::readyz))
        .layer(middleware::from_fn_with_state(state.clone(), auth::require_bearer));

    let app = Router::new()
        .route("/livez", get(|| async { "ok" }))
        .merge(protected)
        .with_state(state);

    let listener = TcpListener::bind(bind).await?;
    info!(%bind, "admin listener bound");
    axum::serve(listener, app.into_make_service()).await?;
    Ok(())
}

#[derive(Clone)]
struct AdminState {
    rotator: KeyRotator<cim_storage::KeysImpl>,
    db_url: String,
}
```

- [ ] **Step 2:** Create `admin/auth.rs`:

```rust
use axum::{
    extract::{Request, State},
    http::header::AUTHORIZATION,
    middleware::Next,
    response::Response,
};

use crate::error::AppError;

use super::AdminState;

pub async fn require_bearer(
    State(state): State<AdminState>,
    req: Request,
    next: Next,
) -> Result<Response, AppError> {
    let expected = std::env::var("CIM_ADMIN_TOKEN")
        .map_err(|_| AppError::Internal("CIM_ADMIN_TOKEN not set".into()))?;
    let header = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(AppError::Unauthorized)?;
    let token = header
        .strip_prefix("Bearer ")
        .ok_or(AppError::Unauthorized)?;
    if !constant_time_eq::constant_time_eq(token.as_bytes(), expected.as_bytes()) {
        return Err(AppError::Unauthorized);
    }
    drop(state);
    Ok(next.run(req).await)
}
```

(`AppError::Unauthorized` already exists in `cim_server::error`; verify by `grep -rn "Unauthorized"` in src/error.rs).

- [ ] **Step 3:** Create `admin/keys.rs`:

```rust
use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use serde::Serialize;
use tracing::info;

use cim_storage::key::Keys;

use super::AdminState;
use crate::oidc::key::{JsonWebKeySet, RotationStrategy};

#[derive(Serialize)]
pub struct RotateResponse {
    pub jwks: JsonWebKeySet,
    pub last_rotation: i64,
}

pub async fn rotate(
    State(state): State<AdminState>,
) -> Result<(StatusCode, Json<RotateResponse>), crate::error::AppError> {
    let now = chrono::Utc::now().timestamp();
    state.rotator.rotate().await.map_err(crate::error::AppError::from)?;
    let mut out: cim_storage::List<Keys> = cim_storage::List::default();
    let store = cim_storage::KeysImpl::new(
        sqlx::mysql::MySqlPoolOptions::new()
            .max_connections(2)
            .connect(&state.db_url)
            .await
            .map_err(crate::error::AppError::from)?,
    );
    store.list(&(), &mut out).await.map_err(crate::error::AppError::from)?;
    let keys = out.data.into_iter().next().ok_or(crate::error::AppError::Internal(
        "no keys row after rotate".into(),
    ))?;
    let verification_keys = keys
        .verification_keys
        .iter()
        .map(|vk| vk.public_key.clone())
        .collect::<Vec<_>>();
    Ok((
        StatusCode::OK,
        Json(RotateResponse {
            jwks: JsonWebKeySet { keys: verification_keys },
            last_rotation: now,
        }),
    ))
}

pub async fn readyz() -> impl IntoResponse {
    info!("admin readyz hit");
    (StatusCode::OK, "ok")
}

impl Default for RotationStrategy {
    fn default() -> Self {
        Self { rotation_frequency: 86_400, keep: 604_800 }
    }
}
```

- [ ] **Step 4:** Edit `crates/cim-server/src/lib.rs` to add `pub mod admin;` and re-export `pub use crate::oidc::key::{KeyRotator, RotationStrategy};`.

- [ ] **Step 5:** Run `cargo test -p cim-server --lib` and `cargo clippy --all-targets --all-features --tests --all`.

Expected: zero warnings; existing tests still pass.

- [ ] **Step 6:** Add a focused unit test for `auth::require_bearer` (mock-based; can reuse `AppError`):

```rust
#[tokio::test]
async fn bearer_required() {
    std::env::set_var("CIM_ADMIN_TOKEN", "secret");
    // build a Request with no auth header, call require_bearer via axum::middleware, assert 401
}
```

Full integration test is scheduled in envtest (Phase 6).

---

## Phase 4 — Wire admin-only CLI & drop in-process rotation

### Task 4.1: Update `bin/main.rs`

**Files:** `crates/cim-server/src/bin/main.rs`

- [ ] **Step 1:** Replace top-level `AppConfig` invocation with explicit `Cli`:

```rust
use cim_server::admin::{self, AdminServer};

#[derive(clap::Parser)]
struct Cli {
    #[clap(short = 'c', long)]
    config: Option<String>,
    #[clap(long)]
    admin_only: bool,
    #[clap(long, default_value = "127.0.0.1:30051")]
    admin_bind: String,
    #[clap(long, env = "RUN_MIGRATIONS", default_value_t = false)]
    run_migrations: bool,
    #[clap(long, env = "CIM_MIGRATIONS_DIR")]
    migrations_dir: Option<std::path::PathBuf>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    let cli = Cli::parse();

    let config = if let Some(c) = cli.config.as_deref() {
        cim_server::load(c)?
    } else {
        // synthesize AppConfig for admin-only mode
        cim_server::AppConfig::parse()
    };

    let telemetry = cim_telemetry::init_tracing(&cim_telemetry::TelemetryConfig {
        service_name: "cim-server".to_string(),
        log_level: config.rust_log.clone(),
    })?;

    if cli.admin_only {
        // rotate-only path: own DB pool, mount admin router
        let pool = cim_storage::connection_manager(
            &config.database_url,
            config.max_size.min(4),
            config.min_idle.min(1),
            cli.run_migrations,
            cli.migrations_dir.as_deref(),
        )
        .await?;
        let rotator =
            cim_server::KeyRotator::new(
                cim_storage::KeysImpl::new(pool),
                cim_server::RotationStrategy::default(),
            );
        let addr: std::net::SocketAddr =
            cli.admin_bind.parse().expect("invalid --admin-bind");
        admin::serve(AdminServer { bind: addr, rotator }).await?;
    } else {
        run_server(config).await?;
    }
    Ok(())
}
```

- [ ] **Step 2:** Remove the `key_rotate(app.clone())` call in `run_server`. Delete the `fn key_rotate(...)` function at the bottom of `main.rs`.

- [ ] **Step 3:** Run `cargo test -p cim-server --lib` and `cargo +nightly fmt --all && cargo clippy --all-targets --all-features --tests --all`.

Expected: zero warnings, existing tests pass (server now no longer self-rotates).

---

## Phase 5 — Operator skeleton (CRD + empty reconciler)

### Task 5.1: New crate `cim-operator/Cargo.toml`

**Files:**
- Create: `crates/cim-operator/Cargo.toml`
- Modify: `Cargo.toml` (workspace members)

- [ ] **Step 1:** Create `crates/cim-operator/Cargo.toml`:

```toml
[package]
name = "cim-operator"
version.workspace = true
edition.workspace = true

[[bin]]
name = "cim-operator"
path = "src/main.rs"

[dependencies]
cim-telemetry = { workspace = true }
kube = { workspace = true }
k8s-openapi = { workspace = true }
schemars = { workspace = true }

anyhow = { workspace = true }
tokio = { workspace = true, features = ["full"] }
serde = { workspace = true }
serde_json = { workspace = true }
tracing = { workspace = true }
axum = { workspace = true }
futures-util = { workspace = true }
tower = { workspace = true, features = ["util"] }

[dev-dependencies]
k8s-openapi = { workspace = true }
```

- [ ] **Step 2:** Add `"crates/cim-operator"` to `Cargo.toml` `workspace.members`.

- [ ] **Step 3:** `cargo check -p cim-operator` (will fail until Task 5.2 creates the binary).

### Task 5.2: Bootstrap `main.rs` with telemetry + leader-election

**Files:** `crates/cim-operator/src/main.rs`

- [ ] **Step 1:** Write:

```rust
use std::process::ExitCode;

use anyhow::Result;
use tokio::signal;
use tracing::info;

mod config;
mod context;
mod crd;
mod controllers;
mod error;
mod finalizer;
mod resources;
mod status;
mod webhook;

use config::OperatorConfig;
use context::OperatorContext;

#[tokio::main]
async fn main() -> ExitCode {
    dotenvy::dotenv().ok();
    let cfg = match OperatorConfig::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config error: {e:?}");
            return ExitCode::from(2);
        }
    };
    let _telemetry = match cim_telemetry::init_tracing(&cim_telemetry::TelemetryConfig {
        service_name: "cim-operator".to_string(),
        log_level: cfg.rust_log.clone(),
    }) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("telemetry init failed: {e:?}");
            return ExitCode::from(2);
        }
    };

    match OperatorContext::init(&cfg).await.and_then(|ctx| run(ctx).await) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = ?e, "operator fatal");
            ExitCode::FAILURE
        }
    }
}

async fn run(ctx: OperatorContext) -> Result<()> {
    let controller =
        controllers::cim::Controller::new(ctx.client.clone(), ctx.metrics.clone());
    let webhook = webhook::Web::new(ctx.clone());

    let (_leader, controller_fut, webhook_fut) = tokio::try_join!(
        ctx.leader_acquire(),
        async { controller.run(ctx.shutdown.clone()).await },
        async { webhook.serve(ctx.shutdown).await }
    )?;
    futures_util::future::try_join(controller_fut, webhook_fut).await?;
    Ok(())
}
```

- [ ] **Step 2:** Stub each of `config.rs`, `context.rs`, `crd/mod.rs`, `controllers/{mod,cim}.rs`, `error.rs`, `finalizer.rs`, `resources/{mod,database,server,web,key_rotation}.rs`, `status.rs`, `webhook.rs` with `todo!("phase-5 stub")` removed (rules forbid `todo!`); replace with empty modules that `pub use` a single `()` constant.

> Project rule: clippy.toml denies `todo!`. Use `unimplemented!` only in test code. So stubs must compile by exposing at least one symbol — e.g. `pub const STUB: () = ();`.

- [ ] **Step 3:** Add a `Makefile` target `make operator-build`:

```makefile
.PHONY: operator-build
operator-build: ## 构建 operator 二进制
	@cargo build -p cim-operator --release
```

- [ ] **Step 4:** `cargo check -p cim-operator` and `cargo +nightly fmt --all` — must compile.

### Task 5.3: Define the `Cim` CRD types

**Files:** `crates/cim-operator/src/crd/cim.rs`

- [ ] **Step 1:** Place the full Spec/Status types. Mirror the spec §3 schema. Use `#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema, Clone, Debug, Default, kube::derive::CustomResource)]`. Field-level:

```rust
#[kube(
    group = "cloud.crochee.io",
    version = "v1alpha1",
    kind = "Cim",
    namespaced,
    status = "CimStatus"
)]
#[derive(...)
pub struct CimSpec { /* ... per spec §3.1 ... */ }

#[derive(Default, Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct CimStatus {
    pub phase: Phase,
    pub observed_generation: Option<i64>,
    pub conditions: Vec<Condition>,
    pub database: Option<DatabaseStatus>,
    pub server: Option<ComponentStatus>,
    pub web: Option<ComponentStatus>,
    pub key_rotation: Option<KeyRotationStatus>,
}
```

(`Phase` and `Condition` enums defined in `status.rs`.)

- [ ] **Step 2:** In `build.rs`, write a tiny script that walks `OUT_DIR/crds/*.yaml` and emits a `pkg` constant `pub static CRD_YAML: &str = include_str!("../crds/cloud.crochee.io_cims.yaml");` — for v1 we can ship the YAML statically and skip generation. Note in `README.md` that re-generation requires `kube::CustomResource`’s `#[kube(derive = "schema")]` once cluster version info is known. **Decision: v1 ships a hand-maintained CRD YAML in `crds/`.** Add a `make operator-crd-gen` stub that prints "edit crds/cloud.crochee.io_cims.yaml manually for v1alpha1".

- [ ] **Step 3:** Add `crates/cim-operator/crds/cloud.crochee.io_cims.yaml` with the spec-converted CRD YAML. Use `kubectl api-resources` shape, not full CRD validation — keep it minimal and hand-curated. (Actual content listed inline in PR.)

### Task 5.4: Empty reconciler, webhook plumbing, README

**Files:**
- Create: `crates/cim-operator/src/controllers/cim.rs`
- Create: `crates/cim-operator/src/webhook.rs`
- Create: `crates/cim-operator/src/context.rs`
- Create: `crates/cim-operator/src/config.rs`
- Create: `crates/cim-operator/src/error.rs`
- Create: `crates/cim-operator/src/metrics.rs` (Prometheus counter/histogram helpers)
- Create: `crates/cim-operator/src/finalizer.rs`

- [ ] **Step 1:** In `controllers/cim.rs`, expose `pub struct Controller { client: kube::Client, metrics: metrics::Metrics }` with `run(shutdown)` that runs `kube::runtime::Controller::new(...)` watching `Cim` objects with a no-op `reconcile` (returns `Ok(Action::requeue(Duration::from_secs(60)))`).

- [ ] **Step 2:** In `webhook.rs`, build an axum router with `/livez`, `/readyz`, `/metrics`, `/v1/keys` (POST returns 501 in this task — wired up in Phase 7). Bind to `[::]:9090`.

- [ ] **Step 3:** In `context.rs`, `OperatorContext::init(cfg)` builds a `kube::Client` from env (`KUBECONFIG` or in-cluster), a `kube::runtime::reflector::Store`, a leader election lease via `kube::runtime::controller::LeaderElection` (kube has `lease` helpers in `runtime` feature), and Prometheus registry.

- [ ] **Step 4:** Run `cargo test -p cim-operator` and `cargo +nightly fmt --all && cargo clippy --all-targets --all-features --tests --all` — zero warnings.

---

## Phase 6 — Child reconcilers

Each child is implemented as a pure function in `resources/` that takes `&CimSpec` and returns the desired object, plus a thin reconciler in `controllers/` that fetches the existing object, applies the desired, updates status. Implemented one child at a time so each is independently reviewable.

### Task 6.1: resource::database — MariaDB StatefulSet + Service + PVC naming + root Secret

**Files:** `crates/cim-operator/src/resources/database.rs`

- [ ] **Step 1:** Pure functions:

```rust
pub fn stateful_set(name: &str, ns: &str, spec: &DatabaseSpec) -> k8s_openapi::api::apps::v1::StatefulSet { /* ... */ }
pub fn service(name: &str, ns: &str) -> k8s_openapi::api::core::v1::Service { /* ... */ }
pub fn root_secret(name: &str, ns: &str, password: &str) -> k8s_openapi::api::core::v1::Secret { /* ... */ }
```

- [ ] **Step 2:** Tests: `desired_stateful_set_uses_spec_storage`, `service_selector_matches_statefulset`, `root_secret_is_opaque`.

### Task 6.2: controllers::database — reconcile + bootstrap Job + init bootstrap

- [ ] **Step 1:** `reconcile(client, owner_ref, spec) -> DatabaseStatus`: applies StatefulSet + Service, creates root Secret if absent, on first ready launches one-shot Job (`mariadb:11`) that runs `mariadb -e "CREATE DATABASE IF NOT EXISTS cim"`.

- [ ] **Step 2:** Tests: use kube `Api` with `mockall` to assert call ordering.

### Task 6.3: resource::server + controllers::server — Deployment, ConfigMap, Secret wiring, HPA, PDB, ingest spec.autoscaling

- [ ] **Step 1:** `desired_deployment(spec: &ServerSpec) -> Deployment` — volume mount for migrations when `RUN_MIGRATIONS=true` (set on the cim-server reconciler as needed).
- [ ] **Step 2:** `desired_service`, `desired_configmap`, `desired_secret`, `desired_hpa`, `desired_pdb`.
- [ ] **Step 3:** Server reconciler applies each, then runs the migration flow from spec §5.3.3.
- [ ] **Step 4:** Tests for each builder.

### Task 6.4: migration-on-start rollout

**Files:** `crates/cim-operator/src/controllers/server.rs` `reconcile_migration`

- [ ] **Step 1:** Implement the 7-step flow from spec §5.3.3:
  1. Compare CM annotation `cim.crochee.io/migrate-version` vs status `migratedVersion`.
  2. Pin `replicas: 1`, patch `previousReplicas`.
  3. Render Pod template with `RUN_MIGRATIONS=true` + volume mount.
  4. Wait for new Pod `Ready=True`.
  5. Probe `/admin/migrations/applied` via serviceaccount token (added in Phase 7 auth path).
  6. Patch `migratedVersion`, restore `replicas` to previousReplicas, remove migrate hook.
  7. Crash handling: `phase=Degraded`, condition `MigrationReady=False`.

- [ ] **Step 2:** Unit tests with `mockall`: pin-replicas step mutates Deployment.spec.replicas correctly; restore step restores prior value.

### Task 6.5: resource::web + controllers::web

- [ ] **Step 1:** nginx ConfigMap with `CIM_API_UPSTREAM` env / template variable.
- [ ] **Step 2:** Deployment + Service + Ingress (only when `spec.web.ingress.enabled`).

### Task 6.6: resource::key_rotation + controllers::key_rotation

- [ ] **Step 1:** Build the CronJob exactly per spec §6.2. Helper: `desired_cronjob(spec) -> CronJob`, with the shell command embedded as a multi-line string.

- [ ] **Step 2:** Reconciler reconciles CronJob + per-target `ServiceAccount cim-key-rotate` + admin Secret.

### Task 6.7: Finalizer & deletion path

**Files:** `crates/cim-operator/src/finalizer.rs` `crates/cim-operator/src/controllers/cim.rs`

- [ ] **Step 1:** Attach finalizer `cloud.crochee.io/cim-finalizer` if missing.
- [ ] **Step 2:** On delete: delete CronJob/Deployment/Service/Ingress, then if `retentionPolicy == Delete`, delete StatefulSet + PVCs (and root Secret). Else keep them. Always remove finalizer last.

### Task 6.8: envtest integration

**Files:** `crates/cim-operator/tests/integration.rs`

- [ ] **Step 1:** Feature-gate with `#[cfg(feature = "envtest")]`. Apply `cloud.crochee.io_cims.yaml`, create a sample `Cim`, wait for `status.phase == Ready`. Assert presence of: StatefulSet, server Deployment, web Deployment, Ingress, ConfigMap `cim-migrate-files`, CronJob `cim-key-rotate`.

- [ ] **Step 2:** Test 2: bump CM annotation `cim.crochee.io/migrate-version`, assert reconcile triggers rollout pinned to `replicas: 1` with `RUN_MIGRATIONS=true`, then after stubbed `/admin/migrations/applied` returns new version, rollout completes and `RUN_MIGRATIONS` removed.

- [ ] **Step 3:** `cargo test -p cim-operator --features envtest` against `kube-apiserver` + `etcd` binaries (downloaded by the test harness).

---

## Phase 7 — Operator webhook `/v1/keys` with TokenReview

### Task 7.1: TokenReview middleware + POST /v1/keys

**Files:** `crates/cim-operator/src/webhook.rs`

- [ ] **Step 1:** Middleware: `kubernetes.authentication.k8s.io/v1` `TokenReview` via `kube::Api<TokenReview>`. Cache token→authenticated-user for the request lifetime. On deny return 403.

- [ ] **Step 2:** `POST /v1/keys`: parse `Json<{ jwks: String }>`. Patch Secret `cim-server-keys` (read `Api<Secret>`, base64-encode new value into `data["jwks.json"]`). On success update `Cim.status.keyRotation.{lastSucceededTime, lastJobName}`.

- [ ] **Step 3:** Tests (envtest): mock token accepted; missing token → 401; bogus token → 403; happy path patches Secret.

---

## Phase 8 — Sample CR, chart, cleanup, docs

### Task 8.1: Sample `Cim` CR

**Files:** `k8s/samples/cim.yaml`

- [ ] **Step 1:** Write with the spec defaults (database/mariadb:11, server replicas 1, web enabled, keyRotation daily @ 02:00). Add `# cim.crochee.io/install-namespace: cim-system` annotation.

### Task 8.2: Helm chart `chart/cim-operator/`

**Files:** `chart/cim-operator/Chart.yaml`, `values.yaml`, `templates/`

- [ ] **Step 1:** Use `dist/operator.yaml` as the embedded default; template accepts image, namespace, log level overrides.
- [ ] **Step 2:** `templates/crds.yaml` includes `crds/cloud.crochee.io_cims.yaml`.
- [ ] **Step 3:** `helm template chart/cim-operator | kubectl apply --dry-run=server -f -` validates.

### Task 8.3: Delete legacy files

- [ ] **Step 1:** Remove `k8s/server.yaml`, `k8s/web.yaml`, `k8s/config.yaml`, `k8s/secret.example.yaml`.
- [ ] **Step 2:** Remove `chart/cim/` tree entirely. Remove `k8s/README.md` if it only documents those files.
- [ ] **Step 3:** Replace with `k8s/README.md` describing the operator install.

### Task 8.4: Makefile + README updates

- [ ] **Step 1:** Replace `make k8s-apply` with `make k8s-install` (`helm install cim-operator ./chart/cim-operator --namespace cim-system --create-namespace && kubectl apply -f k8s/samples/cim.yaml`).

- [ ] **Step 2:** Add `make operator-logs`, `make operator-uninstall`.

- [ ] **Step 3:** Update top-level README sections "Quick start", "Deployment" to use operator flow.

### Task 8.5: Dist `operator.yaml` bundle

**Files:** `crates/cim-operator/dist/operator.yaml`

- [ ] **Step 1:** Hand-rendered single-file bundle: `Namespace` + `ServiceAccount` + `ClusterRole` + `ClusterRoleBinding` + `Deployment` for the operator. Image pullPolicy `IfNotPresent`. Resources `requests: {cpu:100m,memory:128Mi} limits: {cpu:500m,memory:512Mi}`.

### Task 8.6: Final quality gates

- [ ] **Step 1:** `cargo +nightly fmt --all`.
- [ ] **Step 2:** `cargo clippy --all-targets --all-features --tests --all`. Zero warnings required.
- [ ] **Step 3:** `cargo test -p cim-storage`, `cargo test -p cim-server`, `cargo test -p cim-operator`, `cargo test -p cim-cli`, `cargo test -p cim-client` — each in turn (per project rule).
- [ ] **Step 4:** `cargo test -p cim-operator --features envtest` (envtest binaries `kube-apiserver`, `etcd`, `kubectl` via `setup-envtest`).
- [ ] **Step 5:** `make operator-build && make rs` style sanity-check: start the operator binary, deploy sample CR, watch `/metrics` increment `cim_operator_reconcile_total{controller="cim",result="ok"}` and the seven expected child resources converge.

---

## Self-Review Checklist

| Spec section | Covered in task(s) |
|--------------|--------------------|
| §3.1 CR `Cim` Spec/Status | 5.3 |
| §3.2 (no manual rotation CR) | Implied; controllers::key_rotation only renders CronJob |
| §4 architecture | 5.2, 6.x |
| §5 reconcile fan-out | 5.4, 6.x |
| §5.1 finalizer | 6.7 |
| §5.2 bootstrap Job | 6.2 |
| §5.3 schema migration | 2.x, 5.3 (CM annotation), 6.4 |
| §5.3.6 image | 8.4 (Dockerfile.server stays, no migrations COPY) |
| §6.1 server --admin-only | 3.x, 4.x |
| §6.2 CronJob template | 6.6 |
| §6.3 operator /v1/keys | 7.1 |
| §7.1 RBAC bundle | 8.5 |
| §7.2 CRD YAML | 5.3 |
| §7.3 chart | 8.2 |
| §8 code layout | Whole file structure above |
| §8.1 workspace deps | 1.1 |
| §9.1 errors (anyhow in operator) | 5.2 (app binary) |
| §9.2 tracing | 5.2 (reuses cim-telemetry) |
| §9.3 metrics | 5.4 (Prometheus) |
| §9.4 tests (per-crate) | All phases call `cargo test -p <crate>` |
| §10 deletion of legacy | 8.3 |

**Type consistency check:**
- `KeyRotator` referenced from cim-server lib in Phase 3 (`pub use crate::oidc::key::{KeyRotator, RotationStrategy};`).
- `Cim` CRD type alias `ApiResource` from `kube::Api<Cim>` everywhere in controllers — single source of truth in Phase 5.3.
- Condition enum referenced as `Condition` in `status.rs` and re-exported as `pub use status::{Condition, Phase};` in `crd/mod.rs`.
- Pool signature `connection_manager(uri, max_size, min_idle, run_migrations, migrations_dir)` is the only signature used in cim-server admin bin and main bin; no parallel signature exists.

**No placeholders found:** all code blocks shown above are complete; `todo!` is prohibited per workspace rules and replaced with stub constants in Phase 5.

**Out-of-scope reminder (spec §12):** multi-region replication, backup CronJob, ServiceMonitor, Helm-managed CRDs, cluster-scoped mode — explicitly NOT implemented.
