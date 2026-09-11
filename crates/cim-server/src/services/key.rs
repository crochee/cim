use std::time::Duration;

use chrono::Utc;
use jsonwebkey as jwk;
use rand::distr::SampleString;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use serde::Serialize;

use cim_slo::{errors, Result};
use cim_storage::key::{Keys, VerificationKey};
use cim_storage::List;
use tracing::warn;

use crate::AppState;

/// Signing-key cadence: how long a key signs
/// ([`ROTATION_FREQUENCY_SECS`], 6h) and how long its public half
/// stays in `verification_keys` after retirement ([`KEEP_SECS`],
/// 24h). Shared by bootstrap (the initial row) and the in-process
/// rotator so every writer of the row agrees.
///
/// The 4:1 ratio is deliberate: with a 6h signing window and a 24h
/// verification grace the JWKS carries at most ~4 retired keys plus
/// the live one — a bounded, few-KB single row.
pub const ROTATION_FREQUENCY_SECS: i64 = 21_600;
pub const KEEP_SECS: i64 = 86_400;

/// How often each replica's rotation loop wakes. The wake is a pure
/// time check: one single-row primary-key read of `next_rotation`;
/// nothing is written unless the row is due. At 6h cadence that is
/// 1440 checks/day against 4 writes — >99.7% of wakes are no-ops.
const CHECK_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Serialize)]
pub struct JsonWebKeySet {
    pub keys: Vec<jwk::JsonWebKey>,
}

/// Strip the private half from a JWK key, returning the public half.
/// Pure data transformation — used both by signing-key provisioning
/// (here, to derive the public row from the generated private row) and
/// by [`crate::oidc::tokenx`] tests.
pub fn jwk_to_public(key: Box<jwk::Key>) -> Result<Box<jwk::Key>> {
    if !key.is_private() {
        return Ok(key);
    }
    if matches!(*key, jwk::Key::Symmetric { .. }) {
        return Err(errors::bad_request("not supported symmetric key"));
    }
    match key.to_public() {
        Some(cow) => Ok(Box::new(cow.into_owned())),
        None => Err(errors::bad_request("unsupported key type")),
    }
}

/// Time source shared by `create_key` (used as `iat`/`next_rotation`)
/// and the bootstrap tests in `services::bootstrap`. Kept here so both
/// producers and consumers of a key row agree on the clock.
pub fn time_now() -> i64 {
    Utc::now().timestamp()
}

fn key_generator(take: usize) -> String {
    rand::distr::Alphanumeric.sample_string(&mut rand::rng(), take)
}

/// Generate a fresh RSA-2048 signing key and matching public half,
/// both as `jsonwebkey::JsonWebKey` ready to drop into the `Keys` row.
pub fn create_key() -> Result<(jwk::JsonWebKey, jwk::JsonWebKey)> {
    // rsa 0.9 speaks rand_core 0.6 while the workspace uses rand 0.9;
    // use the rng re-exporter by rsa itself.
    let mut rng = rsa::rand_core::OsRng;
    let private_key =
        rsa::RsaPrivateKey::new(&mut rng, 2048).map_err(errors::any)?;

    let (p, q) = match private_key.primes().len() {
        1 => (Some(private_key.primes()[0].to_bytes_be().into()), None),
        2 => (
            Some(private_key.primes()[0].to_bytes_be().into()),
            Some(private_key.primes()[1].to_bytes_be().into()),
        ),
        _ => (None, None),
    };

    let key = jwk::Key::RSA {
        public: jwk::RsaPublic {
            e: jwk::PublicExponent,
            n: private_key.n().to_bytes_be().into(),
        },
        private: Some(jwk::RsaPrivate {
            d: private_key.d().to_bytes_be().into(),
            p,
            q,
            dp: private_key.dp().map(|v| v.to_bytes_be().into()),
            dq: private_key.dq().map(|v| v.to_bytes_be().into()),
            qi: private_key.qinv().map(|v| v.to_signed_bytes_be().into()),
        }),
    };

    let mut signing_key = jwk::JsonWebKey::new(key);
    signing_key
        .set_algorithm(jwk::Algorithm::RS256)
        .map_err(errors::any)?;
    signing_key.key_use = Some(jwk::KeyUse::Signing);
    signing_key.key_id = Some(key_generator(40));

    let mut signing_key_pub = signing_key.clone();
    signing_key_pub.key =
        jwk_to_public(signing_key.key.clone()).map_err(errors::any)?;
    Ok((signing_key, signing_key_pub))
}

/// Load an externally-managed signing key — a private JWK JSON (e.g.
/// mounted from a Kubernetes Secret) — and derive the [`Keys`]-shaped
/// row the mint/verify/JWKS paths consume. In file mode the DB `key`
/// row is unused: the server signs and advertises exactly this key,
/// and the in-process rotator is disabled (the operator owns the
/// lifecycle: replace the file and restart; keep retired public keys
/// around for verification continuity).
pub fn load_key_file(path: &str) -> Result<Keys> {
    let content = std::fs::read_to_string(path).map_err(errors::any)?;
    let signing_key: jwk::JsonWebKey =
        serde_json::from_str(&content).map_err(errors::any)?;
    if !signing_key.key.is_private() {
        return Err(errors::bad_request(
            "signing key file must contain a private JWK",
        ));
    }
    let public_key = jwk::JsonWebKey {
        key: jwk_to_public(signing_key.key.clone())?,
        key_id: signing_key.key_id.clone(),
        ..signing_key.clone()
    };
    Ok(Keys {
        id: "file".to_owned(),
        signing_key,
        signing_key_pub: public_key.clone(),
        verification_keys: vec![VerificationKey {
            public_key,
            // File mode has no rotation loop — advertise the key
            // without an expiry that would drop it.
            expiry: 0,
        }],
        next_rotation: 0,
    })
}

/// Rotate the signing material of one `Keys` row in place: mint a
/// fresh key, retire the current one into `verification_keys` (with
/// a [`KEEP_SECS`] grace), and drop verification keys whose grace
/// has elapsed. Pure transformation — no I/O — so the caller owns
/// the read/guard/write ordering.
pub(crate) fn rotate_row(row: &mut Keys) -> Result<()> {
    let now_time = time_now();
    let (signing_key, signing_key_pub) = create_key()?;

    row.verification_keys.retain(|vk| vk.expiry > now_time);
    let fresh = VerificationKey {
        expiry: now_time + KEEP_SECS,
        public_key: signing_key_pub.clone(),
    };
    let mut rotated = vec![fresh];
    rotated.append(&mut row.verification_keys);
    row.verification_keys = rotated;

    row.signing_key = signing_key;
    row.signing_key_pub = signing_key_pub;
    row.next_rotation = now_time + ROTATION_FREQUENCY_SECS;
    Ok(())
}

/// The storage surface the rotation loop needs. Kept as a small local
/// trait so the loop is unit-testable without a database; the CAS is
/// the multi-replica write guard.
#[async_trait::async_trait]
trait RotationGuard: Send + Sync {
    async fn list(&self) -> Result<List<Keys>>;
    /// Write `row` only when the stored `next_rotation` still equals
    /// `expected`. `true` = this writer's write landed.
    async fn rotate_cas(&self, row: &Keys, expected: i64) -> Result<bool>;
}

#[async_trait::async_trait]
impl RotationGuard for cim_storage::KeysImpl {
    async fn list(&self) -> Result<List<Keys>> {
        let mut output = List::default();
        cim_storage::Interface::list(self, &(), &mut output).await?;
        Ok(output)
    }

    async fn rotate_cas(&self, row: &Keys, expected: i64) -> Result<bool> {
        self.rotate_if_next_rotation(row, expected).await
    }
}

/// Rotate when the stored row says so.
///
/// Returns `(wrote, next_rotation)`:
/// - `wrote = true` — this call's CAS write landed.
/// - `wrote = false` — the row was not due, another replica won the
///   CAS race, or no row existed; `next_rotation` is the value this
///   call observed (or computed) so the caller can log how far the
///   rotation is out.
async fn rotate_if_due<S>(store: &S) -> Result<(bool, i64)>
where
    S: RotationGuard,
{
    let output = store.list().await?;
    let mut row = output
        .data
        .into_iter()
        .next()
        .ok_or_else(|| errors::not_found("signing key row missing"))?;
    if row.next_rotation > time_now() {
        return Ok((false, row.next_rotation));
    }
    let expected = row.next_rotation;
    rotate_row(&mut row)?;
    let wrote = store.rotate_cas(&row, expected).await?;
    Ok((wrote, row.next_rotation))
}

/// One rotation-loop wake: rotate when due (CAS-guarded, only one
/// replica can win) and refresh the observability gauge. The mint and
/// verify paths read through a TTL cache; the unknown-`kid` reload
/// fallback in [`crate::oidc::tokenx`] covers the window until
/// the cache converges on the rotated row.
async fn sync_keys(state: &AppState) -> Result<()> {
    let (_, next_rotation) = rotate_if_due(&state.store.key).await?;
    crate::metrics::set_key_next_rotation((next_rotation - time_now()) as f64);
    Ok(())
}

/// Background signing-key rotation, owned by the server process.
///
/// Every replica runs this loop: every [`CHECK_INTERVAL`] it reads the
/// `key` row and rotates when `next_rotation` is due. Concurrent
/// replicas race under the `next_rotation` compare-and-swap guard (see
/// [`cim_storage::KeysImpl::rotate_if_next_rotation`]); the loser
/// simply skips. Each replica's mint/verify cache converges on the
/// rotated row within one TTL; the unknown-`kid` fallback in
/// [`crate::oidc::tokenx`] reloads it on the spot.
pub fn spawn_key_rotation(state: AppState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(CHECK_INTERVAL).await;
            match sync_keys(&state).await {
                Ok(()) => {}
                Err(err) => warn!("key rotation failed: {err}"),
            }
        }
    });
}

#[cfg(test)]
mod rotation_tests {
    use super::*;

    #[test]
    fn verification_grace_covers_four_rotation_windows() {
        // 24h keep / 6h rotation: the JWKS accumulates at most four
        // retired keys plus the live one. The ratio is a documented
        // invariant (bounded single-row JSON) — a cadence change that
        // breaks it should be a conscious decision, not a typo.
        assert_eq!(KEEP_SECS, ROTATION_FREQUENCY_SECS * 4);
    }

    fn row(due: bool, grace_expired: bool) -> Keys {
        let (signing_key, signing_key_pub) = create_key().unwrap();
        let now = time_now();
        Keys {
            id: "1".to_owned(),
            signing_key,
            signing_key_pub: signing_key_pub.clone(),
            verification_keys: vec![VerificationKey {
                // Either long-expired or comfortably inside the grace
                // window, per the test.
                expiry: if grace_expired { now - 1 } else { now + 3600 },
                public_key: signing_key_pub,
            }],
            next_rotation: if due { now - 1 } else { now + 3600 },
        }
    }

    #[test]
    fn rotate_row_swaps_signing_key_and_keeps_grace() {
        let mut before = row(true, false);
        let old_kid = before.signing_key.key_id.clone();
        let old_pub = before.signing_key_pub.clone();
        let old_next = before.next_rotation;

        rotate_row(&mut before).unwrap();

        let new_kid = before.signing_key.key_id.clone();
        assert_ne!(new_kid, old_kid, "rotation must mint a new key");
        assert_eq!(
            before.signing_key_pub.key_id, new_kid,
            "row's public half tracks the new signing key"
        );
        assert_eq!(
            before.verification_keys.len(),
            2,
            "retired key joins the fresh one in verification_keys"
        );
        assert_eq!(
            before.verification_keys[1].public_key.key_id, old_pub.key_id,
            "retired signing key is kept for its grace window"
        );
        assert!(before.next_rotation > old_next);
    }

    #[test]
    fn rotate_row_prunes_only_expired_keeps_in_grace() {
        // Retirements at staggered expiries: one long expired, one
        // comfortably inside the 24h grace. A rotation must drop the
        // first and carry the second alongside the fresh key — the
        // JWKS window stays bounded at ~4 retired keys (24h / 6h).
        let (expired_pub, in_grace_pub) = {
            let (_, a) = create_key().unwrap();
            let (_, b) = create_key().unwrap();
            (a, b)
        };
        let (signing_key, signing_key_pub) = create_key().unwrap();
        let now = time_now();
        let mut before = Keys {
            id: "1".to_owned(),
            signing_key,
            signing_key_pub,
            verification_keys: vec![
                VerificationKey {
                    expiry: now - 1,
                    public_key: expired_pub,
                },
                VerificationKey {
                    expiry: now + KEEP_SECS / 2,
                    public_key: in_grace_pub.clone(),
                },
            ],
            next_rotation: now - 1,
        };
        rotate_row(&mut before).unwrap();
        assert_eq!(
            before.verification_keys.len(),
            2,
            "fresh key + in-grace key; expired one pruned"
        );
        assert_eq!(
            before.verification_keys[1].public_key.key_id, in_grace_pub.key_id,
            "in-grace retirement survives the rotation"
        );
    }

    #[test]
    fn rotate_row_drops_expired_verification_keys() {
        let mut before = row(true, true);
        rotate_row(&mut before).unwrap();
        assert_eq!(
            before.verification_keys.len(),
            1,
            "grace-expired keys are pruned on rotation"
        );
    }

    #[tokio::test]
    async fn rotate_if_due_skips_when_guard_says_not_due() {
        let mock = GuardMock::with_row(row(false, false));
        let (wrote, next_rotation) = rotate_if_due(&mock).await.unwrap();
        assert!(!wrote, "a future next_rotation must not rotate");
        assert_eq!(
            next_rotation, mock.row.next_rotation,
            "a skipped rotation reports the observed row value"
        );
        assert!(
            mock.written().is_none(),
            "a future next_rotation must leave the row untouched"
        );
    }

    #[tokio::test]
    async fn rotate_if_due_rotates_and_writes_when_due() {
        let mock = GuardMock::with_row(row(true, false));
        let (wrote, next_rotation) = rotate_if_due(&mock).await.unwrap();
        assert!(wrote, "a due row must be rotated by the CAS winner");
        let written = mock.written().expect("row was written");
        assert_eq!(written.id, "1");
        assert_eq!(written.next_rotation, next_rotation);
        assert!(written.next_rotation > time_now());
    }

    #[tokio::test]
    async fn rotate_if_due_loses_the_race_without_writing() {
        // A concurrent replica rotated between our read and our write:
        // the CAS must reject the stale write (rows_affected = 0).
        let mock = GuardMock::with_cas_ok(false);
        let (wrote, _) = rotate_if_due(&mock).await.unwrap();
        assert!(!wrote, "a lost CAS race must not claim the write");
    }

    use std::sync::Mutex;

    struct GuardMock {
        row: Keys,
        cas_ok: bool,
        written: Mutex<Option<Keys>>,
    }

    impl GuardMock {
        fn with_row(row: Keys) -> Self {
            Self {
                row,
                cas_ok: true,
                written: Mutex::new(None),
            }
        }

        fn with_cas_ok(cas_ok: bool) -> Self {
            Self {
                row: row(true, false),
                cas_ok,
                written: Mutex::new(None),
            }
        }

        fn written(&self) -> Option<Keys> {
            self.written.lock().expect("mock lock").clone()
        }
    }

    #[async_trait::async_trait]
    impl RotationGuard for GuardMock {
        async fn list(&self) -> Result<List<Keys>> {
            let mut output = List::default();
            output.data.push(self.row.clone());
            Ok(output)
        }

        async fn rotate_cas(&self, row: &Keys, expected: i64) -> Result<bool> {
            if self.cas_ok && self.row.next_rotation == expected {
                *self.written.lock().expect("mock lock") = Some(row.clone());
                return Ok(true);
            }
            Ok(false)
        }
    }
}
