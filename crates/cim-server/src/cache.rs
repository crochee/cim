//! Minimal process-local, single-value TTL cache.
//!
//! Both the JWKS (`AccessToken`) and the self-provider audience are
//! values that rotate rarely but must converge across replicas. A TTL
//! cache bounds the staleness window — callers that cannot afford a
//! missed rotation (a freshly rotated signing key) recover through
//! [`TtlCache::force_reload`] and retry once.

use std::{
    future::Future,
    sync::Mutex,
    time::{Duration, Instant},
};

/// One cached value plus its insertion time. `get_or_load` serves the
/// cached value until `ttl` elapses, then runs `loader` once and
/// stores the result; `force_reload` always runs `loader` — the
/// unknown-`kid` escape hatch for key rotation.
pub struct TtlCache<T> {
    ttl: Duration,
    inner: Mutex<Option<(Instant, T)>>,
}

impl<T> TtlCache<T> {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            inner: Mutex::new(None),
        }
    }
}

impl<T: Clone> TtlCache<T> {
    /// Cached value while fresh; otherwise `loader`'s result, stored
    /// for `ttl`. A failed load leaves the previous value in place.
    pub async fn get_or_load<F, Fut, E>(&self, loader: F) -> Result<T, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        if let Some((at, value)) = &*self.inner.lock().expect("ttl cache lock")
        {
            if at.elapsed() < self.ttl {
                return Ok(value.clone());
            }
        }
        self.store(loader).await
    }

    /// Always run `loader` and store its result, regardless of TTL.
    pub async fn force_reload<F, Fut, E>(&self, loader: F) -> Result<T, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        self.store(loader).await
    }

    async fn store<F, Fut, E>(&self, loader: F) -> Result<T, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        let value = loader().await?;
        *self.inner.lock().expect("ttl cache lock") =
            Some((Instant::now(), value.clone()));
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test]
    async fn get_or_load_caches_until_ttl_expires() {
        let cache = TtlCache::new(Duration::from_millis(50));
        let calls = AtomicUsize::new(0);
        let loader = || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok::<_, ()>("v".to_owned())
        };

        assert_eq!(cache.get_or_load(loader).await.unwrap(), "v");
        // Fresh hit: the loader is not run again.
        assert_eq!(cache.get_or_load(loader).await.unwrap(), "v");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // After the TTL elapses the loader runs once more.
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(cache.get_or_load(loader).await.unwrap(), "v");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn force_reload_runs_the_loader_immediately() {
        let cache = TtlCache::new(Duration::from_secs(60));
        let calls = AtomicUsize::new(0);
        let loader = || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok::<_, ()>("v".to_owned())
        };

        cache.get_or_load(loader).await.unwrap();
        cache.force_reload(loader).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn failed_load_propagates_and_is_not_cached() {
        let cache = TtlCache::new(Duration::from_secs(60));
        let err = cache.get_or_load(|| async { Err::<String, ()>(()) }).await;
        assert!(err.is_err());

        // Nothing was cached by the failed attempt: the next load runs.
        let calls = AtomicUsize::new(0);
        let loader = || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok::<_, ()>("v".to_owned())
        };
        cache.get_or_load(loader).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
