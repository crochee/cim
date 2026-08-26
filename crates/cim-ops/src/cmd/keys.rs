//! `cim-ops keys rotate`.
//!
//! Key rotation is owned by ops, not cim-server. The server signs and
//! verifies tokens by reading the `Keys` row on every request — it
//! never holds a rotator, never reloads a file, and never accepts a
//! publish webhook. `cim-ops keys rotate` is the single writer of that
//! row, driven from a Kubernetes CronJob on a fixed cadence.
//!
//! Exit 0 on success (or a no-op due to the `next_rotation` guard),
//! non-zero on DB error.

use anyhow::{Context as _, Result};
use chrono::Utc;
use jsonwebkey as jwk;
use rand::distr::SampleString;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};

use sqlx::mysql::MySqlPoolOptions;
use tracing::info;

use cim_slo::{errors, next_id, Result as SloResult};
use cim_storage::{
    key::{Keys, VerificationKey},
    Interface, KeysImpl, List,
};

mod defaults {
    pub const ROTATION_FREQUENCY_SECS: i64 = 86_400;
    pub const KEEP_SECS: i64 = 604_800;
}

/// Run `cim-ops keys rotate --database-url ...`. Exit 0 on success,
/// non-zero on DB error.
pub fn run_rotate(database_url: &str) -> Result<u8> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("could not build tokio runtime")?;
    rt.block_on(rotate_async(database_url))
}

async fn rotate_async(database_url: &str) -> Result<u8> {
    let pool = MySqlPoolOptions::new()
        .max_connections(4)
        .min_connections(1)
        .connect(database_url)
        .await
        .context("could not connect to MySQL/MariaDB")?;
    let keys = KeysImpl::new(pool);
    rotate_once(&keys).await?;
    info!("keys rotate: complete");
    Ok(0)
}

async fn rotate_once(keys: &KeysImpl) -> SloResult<()> {
    let mut output: List<Keys> = List::default();
    keys.list(&(), &mut output).await?;

    if output.data.is_empty() {
        // No signing material yet: bootstrap the row with a brand new
        // RSA signing key.
        let (signing_key, signing_key_pub) = create_key()?;
        let now_time = now();
        let new = Keys {
            id: next_id().map_err(errors::any)?.to_string(),
            signing_key,
            signing_key_pub: signing_key_pub.clone(),
            verification_keys: vec![VerificationKey {
                expiry: now_time + defaults::KEEP_SECS,
                public_key: signing_key_pub,
            }],
            next_rotation: now_time + defaults::ROTATION_FREQUENCY_SECS,
        };
        return keys.put(&new).await;
    }

    let mut row = output.data.remove(0);
    if row.next_rotation > now() {
        // Another `cim-ops keys rotate` instance (cluster-wide racing
        // CronJobs, a manual replay, retry after timeout) already
        // produced a fresher row. Honor the row's own cadence.
        info!("skipping key rotation: next_rotation is in the future");
        return Ok(());
    }
    rotate_existing(&mut row)?;
    keys.put(&row).await
}

fn rotate_existing(nk: &mut Keys) -> SloResult<()> {
    let now_time = now();
    if nk.next_rotation > now_time {
        return Err(errors::any(std::io::Error::other(
            "keys already rotated by another cim-ops invocation",
        )));
    }
    let (signing_key, signing_key_pub) = create_key()?;

    // Drop verification keys whose grace window has elapsed.
    nk.verification_keys.retain(|vk| vk.expiry > now_time);

    // Prepend the new public key so /jwks and `verification_keys`
    // match the order used during signing.
    let fresh = VerificationKey {
        expiry: now_time + defaults::KEEP_SECS,
        public_key: signing_key_pub.clone(),
    };
    let mut new_keys = vec![fresh];
    new_keys.append(&mut nk.verification_keys);
    nk.verification_keys = new_keys;

    nk.signing_key = signing_key;
    nk.signing_key_pub = signing_key_pub;
    nk.next_rotation = now_time + defaults::ROTATION_FREQUENCY_SECS;
    Ok(())
}

fn now() -> i64 {
    Utc::now().timestamp()
}

fn key_generator(take: usize) -> String {
    rand::distr::Alphanumeric.sample_string(&mut rand::rng(), take)
}

/// Generate a fresh RSA-2048 signing key and matching public half,
/// both as `jsonwebkey::JsonWebKey` ready to drop into the `Keys`
/// row. Key rotation is owned by ops, so this is the only place
/// outside cim-server that builds a `Keys` row; the public-half
/// conversion is inlined here rather than calling back into cim-server
/// to keep the rotate path dependency-free of the server lib.
fn create_key() -> SloResult<(jwk::JsonWebKey, jwk::JsonWebKey)> {
    // rsa 0.9 speaks rand_core 0.6 while the workspace uses rand 0.9;
    // use the rng re-exported by rsa itself.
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
    signing_key_pub.key = strip_private_parts(signing_key.key.clone());
    Ok((signing_key, signing_key_pub))
}

/// Strip the private components off a `jsonwebkey::Key`, producing
/// the same public-only representation that `cim_server::oidc::
/// jwk_to_public` returned before rotation was extracted out of
/// cim-server. Kept here so the on-the-wire `/jwks` output and the
/// `Keys.verification_keys[0].public_key` field stay byte-identical.
fn strip_private_parts(key: Box<jwk::Key>) -> Box<jwk::Key> {
    let mut k = key;
    if let jwk::Key::RSA { private, .. } = &mut *k {
        *private = None;
    }
    k
}
