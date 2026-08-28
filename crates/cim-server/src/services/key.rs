use chrono::Utc;
use jsonwebkey as jwk;
use rand::distr::SampleString;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use serde::Serialize;

use cim_slo::{errors, Result};

#[derive(Debug, Serialize)]
pub struct JsonWebKeySet {
    pub keys: Vec<jwk::JsonWebKey>,
}

/// Strip the private half from a JWK key, returning the public half.
/// Pure data transformation — used both by signing-key provisioning
/// (here, to derive the public row from the generated private row) and
/// by [`crate::oidc::token::tokenx`] tests.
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
