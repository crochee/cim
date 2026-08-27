use argon2::{Config, ThreadMode, Variant, Version};
use rand::distr::SampleString;

use crate::{errors, Result};

/// Cost parameters. Deliberately NOT encoded in the stored envelope:
/// a DB leak gives an attacker a hex blob, not "this is argon2id v=19
/// with m=19456 t=2 p=1". Pinning these in code means rotating them
/// requires a code change AND a re-issue of all credentials — by
/// design, since the previous parameter choice is no longer a secret.
const COST_MEM_KIB: u32 = 19_456;
const COST_TIME: u32 = 2;
const COST_LANES: u32 = 1;
const SALT_LEN: usize = 16;
const HASH_LEN: usize = 32;

/// Internal envelope version byte. Bumped on any cost parameter or
/// scheme change. Older envelopes are detected by length alone.
const ENVELOPE_VERSION: u8 = 0x01;

/// Opaque envelope layout (binary, hex-encoded on disk):
///
///   `version(1) || salt(16) || hash(32)` → 49 bytes → 98 hex chars
///
/// Looks like a random hex token at rest. No algorithm name, no
/// parameter block, no PHC prefix. The only hint of structure is the
/// length, which is uniform across the column.
const ENVELOPE_BYTES: usize = 1 + SALT_LEN + HASH_LEN;

/// Length of `encrypt()`'s hex output, in characters. Service-layer
/// callers use this to validate a row holds a cim password envelope
/// without depending on any algorithm-disclosing prefix.
pub const ENVELOPE_HEX_LEN: usize = ENVELOPE_BYTES * 2;

/// Hash a password under a server-side pepper. Returns a hex string
/// that carries no hint of the underlying scheme.
pub fn encrypt(password: &str, secret: &str) -> Result<String> {
    // cim-slo doesn't pull in rand_core's `RngCore`; SampleString is
    // what the rest of the crate uses. 16 base62 chars = 95 bits of
    // entropy — plenty for argon2.
    let salt =
        rand::distr::Alphanumeric.sample_string(&mut rand::rng(), SALT_LEN);
    let salt_bytes = salt.as_bytes();

    let cfg = Config {
        ad: &[],
        hash_length: HASH_LEN as u32,
        lanes: COST_LANES,
        mem_cost: COST_MEM_KIB,
        secret: secret.as_bytes(),
        thread_mode: ThreadMode::Sequential,
        time_cost: COST_TIME,
        variant: Variant::Argon2id,
        version: Version::Version13,
    };
    let hash = argon2::hash_raw(password.as_bytes(), salt_bytes, &cfg)
        .map_err(errors::any)?;

    let mut envelope = [0u8; ENVELOPE_BYTES];
    envelope[0] = ENVELOPE_VERSION;
    envelope[1..1 + SALT_LEN].copy_from_slice(salt_bytes);
    envelope[1 + SALT_LEN..].copy_from_slice(&hash);

    Ok(hex(&envelope))
}

/// Verify a password against an opaque envelope. Wrong format returns
/// `Ok(false)` (not `Err`) so callers can treat any mismatch uniformly
/// as "invalid credential".
pub fn verify(encoded: &str, pwd: &str, secret: &str) -> Result<bool> {
    let bytes = match hex_decode(encoded) {
        Some(b) => b,
        None => return Ok(false),
    };
    if bytes.len() != ENVELOPE_BYTES {
        return Ok(false);
    }
    if bytes[0] != ENVELOPE_VERSION {
        return Ok(false);
    }
    let salt = &bytes[1..1 + SALT_LEN];
    let stored_hash = &bytes[1 + SALT_LEN..];

    let cfg = Config {
        ad: &[],
        hash_length: HASH_LEN as u32,
        lanes: COST_LANES,
        mem_cost: COST_MEM_KIB,
        secret: secret.as_bytes(),
        thread_mode: ThreadMode::Sequential,
        time_cost: COST_TIME,
        variant: Variant::Argon2id,
        version: Version::Version13,
    };
    argon2::verify_raw(pwd.as_bytes(), salt, stored_hash, &cfg)
        .map_err(errors::any)
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_verify_roundtrip() {
        let password = String::from("ag1234567890123456789");
        let secret = "pepper";
        let h = encrypt(&password, secret).unwrap();
        // 1 + 16 + 32 = 49 bytes → 98 hex chars. No `$`, no `argon`.
        assert_eq!(h.len(), 98);
        assert!(!h.starts_with('$'));
        assert!(!h.to_ascii_lowercase().contains("argon"));
        assert!(verify(&h, &password, secret).unwrap());
    }

    #[test]
    fn verify_rejects_wrong_password() {
        let h = encrypt("correct-horse-battery-staple", "pepper").unwrap();
        assert!(!verify(&h, "wrong-password", "pepper").unwrap());
    }

    #[test]
    fn verify_rejects_wrong_pepper() {
        let h = encrypt("correct-horse", "pepper-a").unwrap();
        // Different pepper → hash diverges → verify fails.
        assert!(!verify(&h, "correct-horse", "pepper-b").unwrap());
    }

    #[test]
    fn verify_rejects_malformed_envelope() {
        assert!(!verify("", "anything", "").unwrap());
        assert!(!verify("deadbeef", "anything", "").unwrap());
        assert!(!verify(&"ab".repeat(98), "anything", "").unwrap());
        assert!(!verify("not-hex-string", "anything", "").unwrap());
        // Legacy PHC strings must NOT decode as our envelope.
        let legacy = "$argon2id$v=19$m=19456,t=2,p=1$\
                     c2FsdA$\
                     c29tZWhhc2g";
        assert!(!verify(legacy, "any", "").unwrap());
    }

    #[test]
    fn envelope_does_not_leak_algorithm_name() {
        let h = encrypt("anything", "").unwrap();
        assert!(!h.starts_with('$'));
        assert!(!h.to_ascii_lowercase().contains("argon"));
        assert!(!h.to_ascii_lowercase().contains("id"));
        assert!(!h.to_ascii_lowercase().contains("v=19"));
    }
}
