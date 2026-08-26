//! Prometheus metric vectors owned by the operator.
//!
//! `Default` registers globally with the default [`prometheus`] registry
//! (the same one the webhook router scrapes). Callers should hold the
//! [`Metrics`] in an `Arc` and share it across the reconciler.
//!
//! Only `reconcile_total{kind,result}` is incremented in production
//! (see `controller::cim::apply`); additional vectors that were wired
//! but never driven have been removed.

use prometheus::{IntCounterVec, Opts, Registry};

/// Owned set of operator metric vectors.
#[derive(Debug, Clone)]
pub struct Metrics {
    /// `cim_operator_reconcile_total{kind,result}` — total reconciles.
    pub reconcile_total: IntCounterVec,
}

impl Metrics {
    /// Register every metric vector on the given registry.
    ///
    /// # Panics
    ///
    /// Panics if `reconcile_total` is already registered on the
    /// registry. Tests should pass a fresh [`Registry`] to avoid
    /// colliding with other tests.
    pub fn register_on(registry: &Registry) -> Self {
        let reconcile_total = IntCounterVec::new(
            Opts::new(
                "cim_operator_reconcile_total",
                "Total number of reconciliations performed, labeled \
                 by kind and result.",
            ),
            &["kind", "result"],
        )
        .expect("reconcile_total");

        registry
            .register(Box::new(reconcile_total.clone()))
            .expect("register reconcile_total");

        Self { reconcile_total }
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::register_on(prometheus::default_registry())
    }
}

#[cfg(test)]
mod tests {
    use prometheus::Encoder;

    use super::*;

    #[test]
    fn default_registers_without_collision() {
        // Two `Default::default()` calls on the same default registry
        // would panic on collision — this guards against accidental
        // double-init.
        let _first = Metrics::default();
        // Subsequent default() calls would panic if a previous test
        // in the same process already registered the counter — we use
        // a fresh registry here to avoid poisoning the global one.
        let registry = Registry::new();
        let m = Metrics::register_on(&registry);

        // Touch the counter so it shows up in the encoded output.
        m.reconcile_total.with_label_values(&["Cim", "ok"]).inc();

        let mut buf = vec![];
        prometheus::TextEncoder::new()
            .encode(&registry.gather(), &mut buf)
            .unwrap();
        let text = String::from_utf8(buf).unwrap();

        assert!(text.contains("cim_operator_reconcile_total"));
    }
}
