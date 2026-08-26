//! Finalizer string used by the `Cim` controller.
//!
//! Adding [`CIM_FINALIZER`] to a `Cim` tells the API server the
//! operator must process the deletion explicitly. The actual
//! cleanup hook lives under [`crate::controllers`] and is wired
//! in [`crate::controller::cim`].

/// Stable identifier — DO NOT rename without bumping the CRD
/// generation strategy and a migration of existing resources.
pub const CIM_FINALIZER: &str = "cloud.crochee.io/cim-finalizer";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finalizer_name_is_stable() {
        assert_eq!(CIM_FINALIZER, "cloud.crochee.io/cim-finalizer");
    }
}
