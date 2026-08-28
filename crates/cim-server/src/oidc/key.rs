use chrono::Utc;
use jsonwebkey as jwk;
use rand::distr::SampleString;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use serde::Serialize;
use tracing::info;

use cim_slo::{errors, next_id, Result};
use cim_storage::{
    key::{Keys, VerificationKey},
    Interface, List,
};

use super::jwk_to_public;

#[derive(Debug, Serialize)]
pub struct JsonWebKeySet {
    pub keys: Vec<jwk::JsonWebKey>,
}

/// Initial-key defaults, mirroring `cim-ops` (`ROTATION_FREQUENCY_SECS` /
/// `KEEP_SECS`) so the bootstrap row and a later scheduled rotation
/// agree on cadence and verification grace.
const ROTATION_FREQUENCY_SECS: i64 = 86_400;
const KEEP_SECS: i64 = 604_800;

fn time_now() -> i64 {
    Utc::now().timestamp()
}

fn key_generator(take: usize) -> String {
    rand::distr::Alphanumeric.sample_string(&mut rand::rng(), take)
}

/// Generate a fresh RSA-2048 signing key and matching public half,
/// both as `jsonwebkey::JsonWebKey` ready to drop into the `Keys` row.
fn create_key() -> Result<(jwk::JsonWebKey, jwk::JsonWebKey)> {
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
    signing_key_pub.key =
        jwk_to_public(signing_key.key.clone()).map_err(errors::any)?;
    Ok((signing_key, signing_key_pub))
}

/// Bootstrap-only signing-key provisioning: when the `Keys` table is
/// empty, write the initial RSA-2048 row so the OIDC provider can sign
/// tokens from the very first request.
///
/// This deliberately never touches an existing row — scheduled rotation
/// (re-key cadence, `next_rotation` churn, verification-key pruning)
/// stays owned by `cim-ops keys rotate`, driven by the operator's
/// CronJob. This is the empty-table branch of that same pipeline.
pub async fn ensure_initial_key<S>(store: &S) -> Result<()>
where
    S: Interface<T = Keys, L = ()>,
{
    let mut output: List<Keys> = List::default();
    store.list(&(), &mut output).await?;

    if !output.data.is_empty() {
        return Ok(());
    }

    let (signing_key, signing_key_pub) = create_key()?;
    let now_time = time_now();
    let row = Keys {
        id: next_id().map_err(errors::any)?.to_string(),
        signing_key,
        signing_key_pub: signing_key_pub.clone(),
        verification_keys: vec![VerificationKey {
            expiry: now_time + KEEP_SECS,
            public_key: signing_key_pub,
        }],
        next_rotation: now_time + ROTATION_FREQUENCY_SECS,
    };
    store.put(&row).await?;
    info!("initial signing key created");
    Ok(())
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use mockall::mock;

    use super::*;

    mock! {
        pub KeyStore {
            fn list(&self, opts: &(), output: &mut List<Keys>) -> Result<()>;
            fn put(&self, input: &Keys) -> Result<()>;
        }
    }

    #[async_trait]
    impl Interface for MockKeyStore {
        type T = Keys;
        type L = ();
        async fn put(&self, input: &Self::T) -> Result<()> {
            self.put(input)
        }
        async fn delete(&self, _input: &Self::T) -> Result<()> {
            unimplemented!()
        }
        async fn get(&self, _output: &mut Self::T) -> Result<()> {
            unimplemented!()
        }
        async fn list(
            &self,
            opts: &Self::L,
            output: &mut List<Self::T>,
        ) -> Result<()> {
            self.list(opts, output)
        }
    }

    #[tokio::test]
    async fn ensure_initial_key_creates_when_table_empty() {
        let mut store = MockKeyStore::new();
        store.expect_list().returning(|_, output| {
            output.data = Vec::new();
            output.total = 0;
            Ok(())
        });
        store
            .expect_put()
            .withf(|k: &Keys| {
                k.signing_key.key_id.is_some()
                    && k.signing_key_pub.key_id.is_some()
                    && k.verification_keys.len() == 1
                    && k.next_rotation
                        > time_now() + ROTATION_FREQUENCY_SECS - 2
                    && k.verification_keys[0].expiry > time_now()
            })
            .returning(|_| Ok(()));

        ensure_initial_key(&store)
            .await
            .expect("initial key creation should succeed");
    }

    #[tokio::test]
    async fn ensure_initial_key_skips_existing_row() {
        let (signing_key, signing_key_pub) = create_key().unwrap();
        let mut store = MockKeyStore::new();
        store.expect_list().returning(move |_, output| {
            output.data = vec![Keys {
                id: "1".to_string(),
                signing_key: signing_key.clone(),
                signing_key_pub: signing_key_pub.clone(),
                verification_keys: vec![VerificationKey {
                    expiry: time_now() + KEEP_SECS,
                    public_key: signing_key_pub.clone(),
                }],
                next_rotation: time_now() + ROTATION_FREQUENCY_SECS,
            }];
            output.total = 1;
            Ok(())
        });
        store.expect_put().never();

        ensure_initial_key(&store)
            .await
            .expect("existing key should be left untouched");
    }
}
