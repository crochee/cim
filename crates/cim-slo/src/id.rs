//! Entity id formats (see docs/id-design.md for the full design review).
//!
//! Dual-track scheme:
//!
//! - **Snowflake (sonyflake) u64** for accumulating entity tables — stored
//!   as `BIGINT UNSIGNED` primary keys (time-ordered → InnoDB appends at
//!   the rightmost leaf; the 8-byte PK stays out of secondary-index
//!   bloat), surfaced as decimal strings at the API edge.
//! - **UUID v4 strings** for short-lived protocol objects and opaque
//!   credentials (`auth_request`, `auth_code`, token values, `jti`) where
//!   unguessability matters and rows are garbage-collected, so the random
//!   insert pattern costs nothing (RFC 9562 §8).
//!
//! Entity primary keys are never migrated to CHAR(36) UUID v4: RFC 9562
//! §2.1 calls the B-tree impact of non-time-ordered ids "dramatic", and
//! every secondary index embeds the PK (MySQL manual §17.6.2.1).

use chrono::{TimeZone, Utc};
use sonyflake::{Error, Sonyflake};
use uuid::Uuid;

lazy_static::lazy_static! {
    static ref SF: Sonyflake = Sonyflake::builder().start_time(Utc.with_ymd_and_hms(2020, 1, 1,0, 0, 0).unwrap()).finalize().unwrap();
}

/// Maximum decimal digits of a u64 (20 — `u64::MAX` itself needs
/// twenty). The cap exists to reject overlong digit runs before
/// `parse`, keeping the parser's domain identical to the storage
/// layer's strict `parse::<u64>()` on `BIGINT UNSIGNED` columns.
const SNOWFLAKE_MAX_DIGITS: usize = 20;

/// Mint the next snowflake (sonyflake) id.
pub fn next_id() -> Result<u64, Error> {
    SF.next_id().map(|id| id.to_u64())
}

/// Parse a canonical snowflake decimal id string: 1–20 ASCII digits
/// (leading zeros tolerated; signs/whitespace rejected). Returns `None`
/// for anything else, including every uuid form.
pub fn snowflake_id(id: &str) -> Option<u64> {
    if id.is_empty()
        || id.len() > SNOWFLAKE_MAX_DIGITS
        || !id.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    id.parse::<u64>().ok()
}

/// Whether `id` is a valid id string in either supported format:
/// a snowflake decimal string or a UUID v4.
///
/// This is the canonical format contract for ids crossing the API: both
/// formats are first-class id strings system-wide. Storage narrows per
/// table kind — snowflake-keyed tables can only ever match decimal ids
/// (see [`snowflake_id`]), protocol tables hold uuid v4 rows.
pub fn is_valid_id(id: &str) -> bool {
    snowflake_id(id).is_some()
        || matches!(Uuid::parse_str(id), Ok(u) if u.get_version_num() == 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_id_test() {
        assert!(next_id().is_ok());
    }

    #[test]
    fn snowflake_id_parses_canonical_decimals() {
        assert_eq!(snowflake_id("0"), Some(0));
        assert_eq!(snowflake_id("42"), Some(42));
        assert_eq!(
            snowflake_id("618457268301000007"),
            Some(618_457_268_301_000_007),
        );
        assert_eq!(snowflake_id(&u64::MAX.to_string()), Some(u64::MAX));
        assert_eq!(
            snowflake_id(&(u64::MAX >> 1).to_string()),
            Some(u64::MAX >> 1),
        );
    }

    #[test]
    fn snowflake_id_rejects_non_canonical_forms() {
        assert_eq!(snowflake_id(""), None);
        // 20 digits: overflow.
        assert_eq!(snowflake_id("18446744073709551616"), None);
        assert_eq!(snowflake_id("+42"), None);
        assert_eq!(snowflake_id(" 42"), None);
        assert_eq!(snowflake_id("f81d4fae-7dec-4d0a-a765-00a0c91e6bf6"), None);
    }

    #[test]
    fn snowflake_strings_are_valid_ids() {
        assert!(is_valid_id("0"));
        assert!(is_valid_id("42"));
        assert!(is_valid_id("618457268301000007"));
        assert!(is_valid_id(&u64::MAX.to_string()));
    }

    #[test]
    fn uuid_v4_strings_are_valid_ids() {
        assert!(is_valid_id("f81d4fae-7dec-4d0a-a765-00a0c91e6bf6"));
        assert!(is_valid_id(&Uuid::new_v4().to_string()));
    }

    #[test]
    fn other_uuid_versions_are_rejected() {
        // v1 (time-based) and v7 (time-ordered) are outside the contract.
        assert!(!is_valid_id("f81d4fae-7dec-11d0-a765-00a0c91e6bf6"));
        assert!(!is_valid_id("018f6a1c-7e0b-7a26-8a1a-3c2d4e5f6a7b"));
    }

    #[test]
    fn malformed_ids_are_rejected() {
        assert!(!is_valid_id(""));
        assert!(!is_valid_id("12abc"));
        assert!(!is_valid_id("f81d4fae-7dec-4d0a-a765"));
        assert!(!is_valid_id("not-an-id"));
        assert!(!is_valid_id(" 42"));
    }
}
