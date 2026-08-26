//! Axum-based probe + metrics server for the operator.
//!
//! The operator no longer exposes a JWKS publish webhook — key
//! rotation is owned by `cim-ops`, which writes directly to the
//! `key` table, and `cim-server` reads that same row on every token
//! request. This server exposes only liveness, readiness, and
//! Prometheus metrics for the operator Pod itself.
//!
//! `/readyz` is **probe-cached**: kubelet calls it every ~10s and
//! each call hits the apiserver; we cache the verdict for 5s so a
//! healthy operator sees at most one apiserver round-trip per
//! ~10 probes. An unhealthy verdict is **not** cached — a transient
//! blip recovers within one cache window.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use anyhow::Result;
use axum::{
    body::Body,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use chrono::{DateTime, Utc};
use kube::Client;
use prometheus::{Encoder, TextEncoder};
use std::sync::atomic::AtomicBool;
use tracing::{debug, info};

use crate::readyz_cache_ttl;

/// Cache slot for the `/readyz` probe verdict.
#[derive(Clone, Copy)]
pub(crate) struct ReadyCache {
    verdict_at: Option<DateTime<Utc>>,
}

impl ReadyCache {
    pub(crate) fn new() -> Self {
        Self { verdict_at: None }
    }

    fn get(&self) -> Option<()> {
        let at = self.verdict_at?;
        let age = Utc::now().signed_duration_since(at);
        let ttl = chrono::Duration::from_std(readyz_cache_ttl())
            .expect("readyz_cache_ttl is bounded and non-negative");
        if age <= ttl {
            Some(())
        } else {
            None
        }
    }

    fn set(&mut self) {
        self.verdict_at = Some(Utc::now());
    }

    fn invalidate(&mut self) {
        self.verdict_at = None;
    }
}

#[derive(Clone)]
pub struct WebState {
    pub client: Client,
    pub is_leader: Arc<AtomicBool>,
    ready_cache: Arc<Mutex<ReadyCache>>,
}

impl WebState {
    pub(crate) fn new(
        client: Client,
        is_leader: Arc<AtomicBool>,
        ready_cache: Arc<Mutex<ReadyCache>>,
    ) -> Self {
        Self {
            client,
            is_leader,
            ready_cache,
        }
    }
}

pub struct Web {
    bind: SocketAddr,
    state: WebState,
}

impl Web {
    pub fn with_state(bind: SocketAddr, state: WebState) -> Self {
        Self { bind, state }
    }

    fn router(&self) -> Router {
        Router::new()
            .route("/livez", get(livez))
            .route("/readyz", get(readyz))
            .route("/metrics", get(metrics))
            .with_state(self.state.clone())
    }

    pub async fn serve(self) -> Result<()> {
        let listener = tokio::net::TcpListener::bind(self.bind).await?;
        let local = listener.local_addr()?;
        info!(%local, "operator probe server bound");
        axum::serve(listener, self.router().into_make_service()).await?;
        Ok(())
    }
}

async fn livez() -> &'static str {
    "ok"
}

async fn readyz(State(state): State<WebState>) -> StatusCode {
    // Snapshot the cache hit answer before issuing the probe, and
    // clone out the cheap references we need across the `.await` so
    // no `&state` borrow — and crucially no `MutexGuard` — survives
    // the suspension point. axum 0.8 requires the handler future to
    // be `Send`; a held guard across `.await` makes it `!Send`.
    let cache_hit = {
        let guard = state
            .ready_cache
            .lock()
            .expect("ready_cache mutex poisoned");
        guard.get().is_some()
    };
    if cache_hit {
        debug!("readyz: cache hit");
        return StatusCode::OK;
    }

    let probe = apiserver_probe(&state.client).await;
    let mut guard = state
        .ready_cache
        .lock()
        .expect("ready_cache mutex poisoned");

    match probe {
        Ok(()) => {
            guard.set();
            StatusCode::OK
        }
        Err(e) => {
            guard.invalidate();
            debug!(error = %e, "readyz: apiserver unreachable");
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
}

async fn apiserver_probe(client: &Client) -> Result<()> {
    let req = http::Request::builder()
        .method(http::Method::GET)
        .uri("/version")
        .body(vec![])
        .map_err(|e| anyhow::anyhow!("build /version request: {e}"))?;
    let _ = client.request_text(req).await?;
    Ok(())
}

async fn metrics() -> impl IntoResponse {
    let encoder = TextEncoder::new();
    let metric_families = prometheus::gather();
    let mut buffer = vec![];
    if let Err(e) = encoder.encode(&metric_families, &mut buffer) {
        return Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Body::from(format!("encode error: {e}")))
            .unwrap();
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(axum::http::header::CONTENT_TYPE, encoder.format_type())
        .body(Body::from(buffer))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_cache_holds_healthy_verdict_within_ttl() {
        let mut cache = ReadyCache::new();
        cache.set();
        assert!(cache.get().is_some());
    }

    #[test]
    fn ready_cache_is_empty_after_invalidate() {
        let mut cache = ReadyCache::new();
        cache.set();
        cache.invalidate();
        assert!(cache.get().is_none());
    }
}
