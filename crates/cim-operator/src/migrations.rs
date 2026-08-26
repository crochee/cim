//! Canonical cim-storage migration set, embedded at build time by
//! [`build.rs`](crate::build) from `crates/cim-storage/migrations`.
//!
//! The operator renders `ConfigMap <cr>-cim-migrate-files` from
//! [`MIGRATION_FILES`]; [`MAX_VERSION`] becomes the ConfigMap's
//! `cim.crochee.io/migrate-version` annotation (reconcile.md §7).

include!(concat!(env!("OUT_DIR"), "/migrations_generated.rs"));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_set_is_sorted_and_has_versions() {
        assert!(!MIGRATION_FILES.is_empty());
        let mut prev = i64::MIN;
        for (name, content) in MIGRATION_FILES {
            assert!(name.ends_with(".sql"));
            assert!(!content.is_empty());
            let version: i64 = name.split('_').next().unwrap().parse().unwrap();
            // `.up.sql` and `.down.sql` share the same numeric version
            // prefix, so `>=` (not strict `>`) is required once
            // build.rs groups up-before-down within each version.
            assert!(version >= prev, "unsorted: {name}");
            prev = version;
        }
        assert_eq!(MAX_VERSION, prev);
    }
}
