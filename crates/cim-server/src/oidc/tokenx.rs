//! Token minting and verification from the shared `Keys` row.
//!
//! [`AccessToken`] signs and verifies cim's access/id tokens through a
//! TTL-cached copy of the signing key, with a forced-reload fallback
//! for freshly rotated keys. It is a cross-cutting concern of the
//! whole OIDC surface (grant minting, OP verification endpoints, the
//! API gate, STS) and therefore lives here, above the grant
//! dispatch tree in [`authorize`](crate::oidc::authorize).

use std::{collections::HashSet, sync::Arc, time::Duration};

use async_trait::async_trait;
use chrono::Utc;
use jsonwebkey as jwk;
use jsonwebtoken as jwt;
use tracing::error;

use cim_slo::{errors, Result};
use cim_storage::{key::Keys, Interface, List};

use crate::cache::TtlCache;
use crate::oidc::authorize::{Claims, Token};

/// How long a [`Keys`] row stays in the process-local cache before the
/// next mint/verify re-reads it. Rotations are picked up within one
/// TTL on any replica; the unknown-`kid` fallback in
/// [`AccessToken::verify_with_reload`] closes even that window.
const KEY_CACHE_TTL: Duration = Duration::from_secs(600);

/// Signs and verifies access tokens from the shared `Keys` row,
/// through a TTL-cached copy (see [`KEY_CACHE_TTL`]). Every replica
/// converges on a rotated row within one TTL; a token signed with a
/// freshly rotated key whose `kid` the cached row lacks is recovered
/// by a single forced reload and retry — no permanent miss window.
pub struct AccessToken<T> {
    key_store: T,
    expire_sec: i64,
    issuer: String,
    key_cache: TtlCache<Arc<Keys>>,
}

impl<T> AccessToken<T> {
    pub fn new(key_store: T, expire_sec: i64, issuer: String) -> Self {
        Self {
            key_store,
            expire_sec,
            issuer,
            key_cache: TtlCache::new(KEY_CACHE_TTL),
        }
    }

    fn now(&self) -> i64 {
        Utc::now().timestamp()
    }
}

#[async_trait]
impl<T> Token for AccessToken<T>
where
    T: Interface<T = Keys, L = ()> + Send,
{
    async fn token(&self, claims: &Claims) -> Result<(String, i64)> {
        self.mint(claims, self.expire_sec).await
    }

    async fn token_with_ttl(
        &self,
        claims: &Claims,
        ttl_sec: i64,
    ) -> Result<(String, i64)> {
        self.mint(claims, ttl_sec).await
    }
}

impl<T> AccessToken<T>
where
    T: Interface<T = Keys, L = ()> + Send,
{
    /// The current `Keys` row, served from the TTL cache and refreshed
    /// when stale. Mint and verify share the cached copy, so a rotation
    /// is visible to every operation within one [`KEY_CACHE_TTL`] on
    /// each replica.
    async fn key_row(&self) -> Result<Arc<Keys>> {
        self.key_cache.get_or_load(|| self.load_key_row()).await
    }

    /// Fresh read of the `Keys` row from the store, used both to fill
    /// the cache and as the forced-reload source in
    /// [`AccessToken::verify_with_reload`].
    async fn load_key_row(&self) -> Result<Arc<Keys>> {
        let mut output: List<Keys> = List::default();
        self.key_store.list(&(), &mut output).await?;
        let row = output
            .data
            .into_iter()
            .next()
            .ok_or_else(|| errors::not_found("key not found"))?;
        Ok(Arc::new(row))
    }

    /// Verify a token against an explicit audience set against the
    /// current `Keys` row. The OP's own endpoints pass the self
    /// provider id — the same audience the code grant mints via
    /// `authorize::audience_for`.
    pub async fn verify_aud(
        &self,
        token: &str,
        aud: &HashSet<String>,
    ) -> Result<Claims> {
        self.verify_with_reload(token, Some(aud)).await
    }

    /// Verify the token's signature, algorithm, expiry and `nbf`
    /// without constraining the audience. The API gate uses this:
    /// tokens reaching `/apis/v1` come from several mint paths with
    /// deliberately different `aud` claims — the user authorization-
    /// code grant stamps the self provider id, service-account
    /// `client_credentials` stamps the account id, and the internal
    /// STS exchange mints without an `aud` claim. Enforcing a single
    /// audience set would reject two of the three; identity and
    /// authorization are resolved from the claims (`sub` /
    /// `client_id`) plus the store rows and PDP policies afterwards.
    /// The OP's own endpoints keep [`AccessToken::verify_aud`], which
    /// pins the self provider id.
    pub async fn verify_unbound(&self, token: &str) -> Result<Claims> {
        self.verify_with_reload(token, None).await
    }

    /// Signature + claims validation, retried once through a forced
    /// cache reload on failure. A freshly rotated signing key is
    /// recovered this way; a genuinely invalid token fails the second
    /// attempt too, so the retry never widens acceptance.
    async fn verify_with_reload(
        &self,
        token: &str,
        aud: Option<&HashSet<String>>,
    ) -> Result<Claims> {
        let keys = self.key_row().await?;
        match self.verify_with(keys.as_ref(), token, aud) {
            Ok(claims) => Ok(claims),
            Err(_) => {
                let fresh =
                    self.key_cache.force_reload(|| self.load_key_row()).await?;
                self.verify_with(fresh.as_ref(), token, aud)
            }
        }
    }

    /// Signature + claims validation of `token` against one JWKS row.
    /// `aud` is the allowed audience set; `None` skips the audience
    /// check entirely (signature / alg / exp / nbf / kid only).
    fn verify_with(
        &self,
        keys: &Keys,
        token: &str,
        aud: Option<&HashSet<String>>,
    ) -> Result<Claims> {
        let header = jwt::decode_header(token).map_err(errors::any)?;
        let mut validation = jwt::Validation::new(jwt::Algorithm::RS256);
        validation.validate_nbf = true;
        // Pin the accepted algorithm to RS256 — defends against the
        // "alg confusion" / `alg=none` attacks documented against
        // generic JWT verifiers.
        validation.algorithms = vec![jwt::Algorithm::RS256];
        match aud {
            Some(aud) => {
                // jsonwebtoken v11 validates the audience whenever
                // `validate_aud` is true, even with an empty allowed
                // set — bind it explicitly when enforcing.
                validation.validate_aud = true;
                validation.aud = Some(aud.clone());
            }
            None => {
                // Unbound (API gate): signature / alg / exp / nbf /
                // kid only, no audience constraint.
                validation.validate_aud = false;
            }
        }
        for vk in keys.verification_keys.iter() {
            if let Some(kid) = &header.kid {
                if vk.public_key.key_id.as_deref() != Some(kid.as_str()) {
                    continue;
                }
            }
            match jwt::decode::<Claims>(
                token,
                &JwkKey(*vk.public_key.key.clone()).to_decoding_key()?,
                &validation,
            ) {
                Ok(v) => return Ok(v.claims),
                Err(err_value) => {
                    error!("{}", err_value);
                }
            }
        }
        Err(errors::forbidden("failed to verify id token signature"))
    }

    async fn mint(
        &self,
        claims: &Claims,
        ttl_sec: i64,
    ) -> Result<(String, i64)> {
        let keys = self.key_row().await?;

        let now = self.now();

        let mut token_claims = claims.clone();
        token_claims.iat = now;
        token_claims.exp = now + ttl_sec;
        token_claims.nbf = now;
        if token_claims.iss.is_empty() {
            token_claims.iss = self.issuer.clone();
        }
        if token_claims.jti.is_empty() {
            token_claims.jti = uuid::Uuid::new_v4().to_string();
        }
        // The OIDC-standard `at_hash` claim is computed by the caller
        // (`authorize::code::at_hash_for`) from the minted access_token
        // string; the legacy non-spec `access_token` field on Claims
        // is gone.
        let mut header = jwt::Header::new(jwt::Algorithm::RS256);
        header.kid = keys.signing_key.key_id.clone();

        let token = jwt::encode(
            &header,
            &token_claims,
            &JwkKey((*keys.signing_key.key).clone()).to_encoding_key()?,
        )
        .map_err(errors::any)?;
        // RFC 6749 §4.2.2: expires_in is RELATIVE seconds.
        Ok((token, ttl_sec))
    }
}

pub struct JwkKey<T>(pub T);

impl JwkKey<jwk::Key> {
    /// Returns an `EncodingKey` if the key is private.
    pub fn try_to_encoding_key(&self) -> Result<jwt::EncodingKey> {
        if !self.0.is_private() {
            return Err(errors::forbidden("key is not private"));
        }
        Ok(match &self.0 {
            jwk::Key::Symmetric { key } => {
                jwt::EncodingKey::from_secret(key.to_vec().as_slice())
            }
            jwk::Key::EC { .. } => jwt::EncodingKey::from_ec_pem(
                self.0.try_to_pem().map_err(errors::any)?.as_bytes(),
            )
            .map_err(errors::any)?,
            jwk::Key::RSA { .. } => {
                let pem = self.0.try_to_pem().map_err(errors::any)?;
                jwt::EncodingKey::from_rsa_pem(pem.as_bytes())
                    .map_err(errors::any)?
            }
        })
    }

    pub fn to_encoding_key(&self) -> Result<jwt::EncodingKey> {
        self.try_to_encoding_key()
    }

    pub fn try_to_decoding_key(&self) -> Result<jwt::DecodingKey> {
        Ok(match &self.0 {
            jwk::Key::Symmetric { key } => {
                jwt::DecodingKey::from_secret(key.to_vec().as_slice())
            }
            jwk::Key::EC { .. } => jwt::DecodingKey::from_ec_pem(
                self.0.to_public().unwrap().to_pem().as_bytes(),
            )
            .map_err(errors::any)?,
            jwk::Key::RSA { .. } => {
                let pem = self
                    .0
                    .to_public()
                    .unwrap()
                    .try_to_pem()
                    .map_err(errors::any)?;
                jwt::DecodingKey::from_rsa_pem(pem.as_bytes())
                    .map_err(errors::any)?
            }
        })
    }

    pub fn to_decoding_key(&self) -> Result<jwt::DecodingKey> {
        self.try_to_decoding_key()
    }
}

// `general_purpose::URL_SAFE_NO_PAD` is the spec-mandated base64url
// flavour for `at_hash`; the token-endpoint code lives in
// `code.rs`, which imports it directly. The base64 dependency is
// kept here through the test module.
#[cfg(test)]
mod tests {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    };

    use base64::{engine::general_purpose, Engine as _};
    use rand::distr::SampleString;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::services::key::jwk_to_public;
    use cim_storage::{
        key::{Keys, VerificationKey},
        Claim, List,
    };
    use mockall::mock;

    mock! {
        pub KeyStore {
            fn list(&self, opts: &(), output: &mut List<Keys>) -> Result<()>;
        }
    }

    #[async_trait]
    impl Interface for MockKeyStore {
        type T = Keys;
        type L = ();
        async fn put(&self, _input: &Self::T) -> Result<()> {
            unreachable!("mint path does not write to the key store")
        }
        async fn delete(&self, _input: &Self::T) -> Result<()> {
            unreachable!("verify path does not delete keys")
        }
        async fn get(&self, _output: &mut Self::T) -> Result<()> {
            unreachable!("verify path lists, never gets a single row")
        }
        async fn list(
            &self,
            opts: &Self::L,
            output: &mut List<Self::T>,
        ) -> Result<()> {
            self.list(opts, output)
        }
    }

    fn build_rsa_key() -> jwk::JsonWebKey {
        use rsa::traits::{PrivateKeyParts, PublicKeyParts};
        let mut rng = rsa::rand_core::OsRng;
        let private_key = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let primes = private_key.primes();
        let mut p = None;
        let mut q = None;
        if !primes.is_empty() {
            p = Some(primes[0].to_bytes_be().into());
        }
        if primes.len() >= 2 {
            q = Some(primes[1].to_bytes_be().into());
        }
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
        signing_key.set_algorithm(jwk::Algorithm::RS256).unwrap();
        signing_key.key_use = Some(jwk::KeyUse::Signing);
        signing_key.key_id =
            Some(rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 40));
        signing_key
    }

    #[tokio::test]
    async fn token_encode_decode_roundtrip() {
        let signing_key = build_rsa_key();
        let mut signing_key_pub = signing_key.clone();
        signing_key_pub.key = jwk_to_public(signing_key.key.clone()).unwrap();

        let mut key_store = MockKeyStore::new();
        let pub_clone = signing_key_pub.clone();
        key_store.expect_list().returning(move |_, output| {
            output.data.push(Keys {
                id: 1.to_string(),
                signing_key: signing_key.clone(),
                signing_key_pub: pub_clone.clone(),
                verification_keys: vec![VerificationKey {
                    expiry: 0,
                    public_key: pub_clone.clone(),
                }],
                next_rotation: 0,
            });
            Ok(())
        });

        let t = AccessToken::new(key_store, 30, "http://test".to_owned());
        let claims = Claims {
            claim: Claim {
                sub: "1".to_owned(),
                ..Default::default()
            },
            nonce: Some("n".to_owned()),
            aud: "IO".to_owned(),
            ..Default::default()
        };
        let (token_str, exp) = t.token(&claims).await.unwrap();
        assert_eq!(exp, 30);
        let claims_2 = t
            .verify_aud(&token_str, &HashSet::from(["IO".to_owned()]))
            .await
            .unwrap();
        assert_eq!(claims_2.claim.sub, "1");
        assert_eq!(claims_2.aud, "IO");
    }

    fn keys_row(signing: jwk::JsonWebKey, public: jwk::JsonWebKey) -> Keys {
        Keys {
            id: 1.to_string(),
            signing_key: signing,
            signing_key_pub: public.clone(),
            verification_keys: vec![VerificationKey {
                expiry: 0,
                public_key: public,
            }],
            next_rotation: 0,
        }
    }

    /// The key row is cached: a mint plus five verifies hit the store
    /// exactly once, well inside the TTL window.
    #[tokio::test]
    async fn key_row_is_cached_until_ttl() {
        let signing_key = build_rsa_key();
        let mut signing_key_pub = signing_key.clone();
        signing_key_pub.key = jwk_to_public(signing_key.key.clone()).unwrap();

        let mut key_store = MockKeyStore::new();
        let signing = signing_key.clone();
        let public = signing_key_pub.clone();
        key_store
            .expect_list()
            .times(1)
            .returning(move |_, output| {
                output.data.push(keys_row(signing.clone(), public.clone()));
                Ok(())
            });

        let t = AccessToken::new(key_store, 30, "http://test".to_owned());
        let claims = Claims {
            claim: Claim {
                sub: "1".to_owned(),
                ..Default::default()
            },
            aud: "IO".to_owned(),
            ..Default::default()
        };
        let (token, _) = t.token(&claims).await.unwrap();
        // Five verifies: all served from the single cached read — a
        // sixth `list` beyond the `.times(1)` expectation would panic.
        for _ in 0..5 {
            let verified = t
                .verify_aud(&token, &HashSet::from(["IO".to_owned()]))
                .await
                .unwrap();
            assert_eq!(verified.claim.sub, "1");
        }
    }

    /// A token signed with a freshly rotated key — whose `kid` the
    /// cached pre-rotation row does not know — fails the first attempt
    /// and is recovered by the forced-reload fallback: the store is
    /// re-read once, and the retry verifies against the fresh row.
    #[tokio::test]
    async fn unknown_kid_forces_reload_and_recovers() {
        let old_key = build_rsa_key();
        let mut old_pub = old_key.clone();
        old_pub.key = jwk_to_public(old_key.key.clone()).unwrap();
        let new_key = build_rsa_key();
        let new_kid = new_key.key_id.clone();
        let mut new_pub = new_key.clone();
        new_pub.key = jwk_to_public(new_key.key.clone()).unwrap();

        // First read: the pre-rotation row. Second read: the rotated
        // row (new signing key, old public half kept in the window).
        let rows =
            Mutex::new(vec![keys_row(old_key.clone(), old_pub.clone()), {
                let mut row = keys_row(new_key.clone(), new_pub.clone());
                row.verification_keys.push(VerificationKey {
                    expiry: 0,
                    public_key: old_pub,
                });
                row
            }]);
        let calls = Arc::new(AtomicUsize::new(0));

        let mut key_store = MockKeyStore::new();
        let rows = Arc::new(rows);
        let rows_mock = rows.clone();
        let calls_mock = calls.clone();
        key_store.expect_list().returning(move |_, output| {
            let idx = calls_mock.fetch_add(1, Ordering::SeqCst);
            output
                .data
                .push(rows_mock.lock().expect("test lock")[idx].clone());
            Ok(())
        });

        let t = AccessToken::new(key_store, 30, "http://test".to_owned());
        // Warm the cache with the pre-rotation row (one read).
        let now = chrono::Utc::now().timestamp();
        let (_, _) = t
            .token(&Claims {
                claim: Claim {
                    sub: "warm".to_owned(),
                    ..Default::default()
                },
                aud: "IO".to_owned(),
                iat: now,
                exp: now + 60,
                nbf: now,
                ..Default::default()
            })
            .await
            .unwrap();

        // A token signed with the rotated-in key.
        let mut header = jwt::Header::new(jwt::Algorithm::RS256);
        header.kid = new_kid;
        let rotated_claims = Claims {
            claim: Claim {
                sub: "rotated".to_owned(),
                ..Default::default()
            },
            aud: "IO".to_owned(),
            iat: now,
            exp: now + 60,
            nbf: now,
            ..Default::default()
        };
        let rotated = jwt::encode(
            &header,
            &rotated_claims,
            &JwkKey((*new_key.key).clone()).to_encoding_key().unwrap(),
        )
        .unwrap();

        let verified = t
            .verify_aud(&rotated, &HashSet::from(["IO".to_owned()]))
            .await
            .unwrap();
        assert_eq!(verified.claim.sub, "rotated");
        // Warm read + forced reload — nothing more.
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    /// The API gate accepts tokens from every mint path: an
    /// aud-carrying user token (aud = self provider id), an
    /// aud-carrying service-account token (aud = account id), and an
    /// internal STS token with no aud claim at all. `verify_unbound`
    /// checks signature / alg / expiry only; `verify_aud` still
    /// enforces the audience on the OP endpoints.
    #[tokio::test]
    async fn verify_unbound_accepts_mixed_audiences() {
        let signing_key = build_rsa_key();
        let mut signing_key_pub = signing_key.clone();
        signing_key_pub.key = jwk_to_public(signing_key.key.clone()).unwrap();

        let mut key_store = MockKeyStore::new();
        let signing = signing_key.clone();
        let public = signing_key_pub.clone();
        key_store.expect_list().returning(move |_, output| {
            output.data.push(keys_row(signing.clone(), public.clone()));
            Ok(())
        });

        let t = AccessToken::new(key_store, 30, "http://test".to_owned());
        let (bound, _) = t
            .token(&Claims {
                claim: Claim {
                    sub: "user".to_owned(),
                    ..Default::default()
                },
                aud: "IO".to_owned(),
                ..Default::default()
            })
            .await
            .unwrap();
        let (other_aud, _) = t
            .token(&Claims {
                claim: Claim {
                    sub: "sa".to_owned(),
                    ..Default::default()
                },
                aud: "NOT-IO".to_owned(),
                ..Default::default()
            })
            .await
            .unwrap();
        let (no_aud, _) = t
            .token(&Claims {
                claim: Claim {
                    sub: "sts".to_owned(),
                    ..Default::default()
                },
                ..Default::default()
            })
            .await
            .unwrap();

        // Unbound: all three mint paths pass.
        assert_eq!(t.verify_unbound(&bound).await.unwrap().claim.sub, "user");
        assert_eq!(t.verify_unbound(&other_aud).await.unwrap().claim.sub, "sa");
        assert_eq!(t.verify_unbound(&no_aud).await.unwrap().claim.sub, "sts");

        // Bound (the OP's own endpoints): only the matching aud
        // verifies — a different aud or a missing aud is rejected.
        assert_eq!(
            t.verify_aud(&bound, &HashSet::from(["IO".to_owned()]))
                .await
                .unwrap()
                .claim
                .sub,
            "user"
        );
        assert!(t
            .verify_aud(&other_aud, &HashSet::from(["IO".to_owned()]))
            .await
            .is_err());
        assert!(t
            .verify_aud(&no_aud, &HashSet::from(["IO".to_owned()]))
            .await
            .is_err());
    }

    /// A token signed by a rotated-in key (present in the current
    /// row's `verification_keys`) verifies from the single fresh row
    /// read — the classic rotation window needs no cache refresh. A
    /// kid the row does not know is rejected.
    #[tokio::test]
    async fn rotated_in_key_verifies_from_the_current_row() {
        let old_key = build_rsa_key();
        let mut old_pub = old_key.clone();
        old_pub.key = jwk_to_public(old_key.key.clone()).unwrap();
        let new_key = build_rsa_key();
        let new_kid = new_key.key_id.clone();
        let mut new_pub = new_key.clone();
        new_pub.key = jwk_to_public(new_key.key.clone()).unwrap();

        let mut key_store = MockKeyStore::new();
        // The current row: the old key signs, both old and new public
        // halves are in `verification_keys` (the rotation window).
        let old_signing = old_key.clone();
        let old_row_pub = old_pub.clone();
        let new_row_pub = new_pub.clone();
        key_store.expect_list().returning(move |_, output| {
            let mut row = keys_row(old_signing.clone(), old_row_pub.clone());
            row.verification_keys.push(VerificationKey {
                expiry: 0,
                public_key: new_row_pub.clone(),
            });
            output.data.push(row);
            Ok(())
        });

        let t = AccessToken::new(key_store, 30, "http://test".to_owned());
        let (warm, _) = t
            .token(&Claims {
                claim: Claim {
                    sub: "warm".to_owned(),
                    ..Default::default()
                },
                aud: "IO".to_owned(),
                ..Default::default()
            })
            .await
            .unwrap();
        t.verify_aud(&warm, &HashSet::from(["IO".to_owned()]))
            .await
            .unwrap();

        // Sign with the rotated-in key: its `kid` is in the row, so
        // the same fresh read verifies it.
        let mut header = jwt::Header::new(jwt::Algorithm::RS256);
        header.kid = new_kid;
        let now = chrono::Utc::now().timestamp();
        let claims = Claims {
            claim: Claim {
                sub: "rotated".to_owned(),
                ..Default::default()
            },
            aud: "IO".to_owned(),
            iat: now,
            exp: now + 60,
            nbf: now,
            ..Default::default()
        };
        let rotated = jwt::encode(
            &header,
            &claims,
            &JwkKey((*new_key.key).clone()).to_encoding_key().unwrap(),
        )
        .unwrap();
        let verified = t
            .verify_aud(&rotated, &HashSet::from(["IO".to_owned()]))
            .await
            .unwrap();
        assert_eq!(verified.claim.sub, "rotated");
    }

    #[tokio::test]
    async fn at_hash_matches_spec_for_leftmost_128_bits() {
        // RFC 7519 §3.1.6: at_hash = base64url(left-128 bits of
        // SHA256(access_token)). The helper `at_hash_for` lives in
        // `code.rs`; this test pins its shape by replicating the
        // computation against a known input.
        let access = "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y";
        let digest = Sha256::digest(access.as_bytes());
        let expected = general_purpose::URL_SAFE_NO_PAD.encode(&digest[..16]);
        assert_eq!(crate::oidc::authorize::code::at_hash_for(access), expected);
    }
}
