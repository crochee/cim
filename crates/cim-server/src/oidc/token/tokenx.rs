use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use jsonwebkey as jwk;
use jsonwebtoken as jwt;
use tokio::sync::RwLock;
use tracing::error;

use cim_slo::{errors, Result};
use cim_storage::{key::Keys, Interface, List};

use super::{Claims, Token};

/// How long a cached JWKS row is served before the next mint/verify
/// refreshes it. Purely a rotation-visibility bound: the active
/// signing key stays valid across a rotation (old public keys remain
/// in `verification_keys`), and an unknown `kid` forces an immediate
/// refresh regardless of TTL.
const KEYS_TTL: Duration = Duration::from_secs(600);

pub struct AccessToken<T> {
    key_store: T,
    expire_sec: i64,
    aud: HashSet<String>,
    issuer: String,
    /// Cached JWKS row (signing key + verification set). Reads
    /// dominate — every token mint and every verify (the hot path of
    /// `/token` and `/userinfo`) — while the writer is the in-process
    /// rotator, which refreshes the cache on each rotation. The cache
    /// also refreshes on TTL expiry, on an unknown `kid`, or when a
    /// verify fails; steady-state traffic never touches the store.
    keys: RwLock<Option<(Arc<Keys>, Instant)>>,
}

impl<T> AccessToken<T> {
    pub fn new(
        key_store: T,
        expire_sec: i64,
        aud: HashSet<String>,
        issuer: String,
    ) -> Self {
        Self {
            key_store,
            expire_sec,
            aud,
            issuer,
            keys: RwLock::new(None),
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

    async fn verify(&self, token: &str) -> Result<Claims> {
        if self.aud.is_empty() {
            // RFC 7519 §4.1.3 requires an `aud` claim on JWTs in
            // practice (and RFC 9068 makes it mandatory for access
            // tokens); refusing to verify a token without audience
            // binding is the safer default.
            return Err(errors::forbidden(
                "OP constructed without an audience set; refusing to verify",
            ));
        }
        self.verify_aud(token, &self.aud).await
    }
}

impl<T> AccessToken<T>
where
    T: Interface<T = Keys, L = ()> + Send,
{
    /// Cached JWKS row, reloaded when absent or past
    /// [`KEYS_TTL`]. Concurrent callers may race a reload; a
    /// duplicate `list` is harmless, so no write-lock queueing.
    async fn keys_cached(&self) -> Result<Arc<Keys>> {
        if let Some((keys, at)) = self.keys.read().await.as_ref() {
            if at.elapsed() < KEYS_TTL {
                return Ok(keys.clone());
            }
        }
        self.keys_reload().await
    }

    /// Drop the JWKS cache and reload on the next access. The
    /// in-process rotator calls this right after writing a rotated
    /// row, so signing switches to the new key immediately — no TTL
    /// window, no unknown-`kid` retry.
    pub async fn refresh_cache(&self) -> Result<()> {
        self.keys_reload().await.map(|_| ())
    }

    /// `next_rotation` of the cached row, without touching the store.
    /// `None` when the cache is empty. The rotation loop compares this
    /// against the shared row each wake to converge caches across
    /// replicas (see [`crate::services::key::sync_keys`]).
    pub async fn cached_next_rotation(&self) -> Option<i64> {
        self.keys
            .read()
            .await
            .as_ref()
            .map(|(keys, _)| keys.next_rotation)
    }

    /// Force a reload from the key store and replace the cache.
    async fn keys_reload(&self) -> Result<Arc<Keys>> {
        let mut output: List<Keys> = List::default();
        self.key_store.list(&(), &mut output).await?;
        let keys = Arc::new(
            output
                .data
                .into_iter()
                .next()
                .ok_or_else(|| errors::not_found("key not found"))?,
        );
        *self.keys.write().await = Some((keys.clone(), Instant::now()));
        Ok(keys)
    }

    /// Verify a token against an explicit audience set. Served from
    /// the JWKS cache; an unknown `kid` (a rotation just happened) or
    /// a failed verification refreshes the cache once and retries
    /// before giving up. The OP's own endpoints pass the self
    /// provider id — the same audience the code grant mints via
    /// `provider::audience_for`.
    pub async fn verify_aud(
        &self,
        token: &str,
        aud: &HashSet<String>,
    ) -> Result<Claims> {
        let mut keys = self.keys_cached().await?;
        let header = jwt::decode_header(token).map_err(errors::any)?;
        if let Some(kid) = &header.kid {
            let known = keys.verification_keys.iter().any(|vk| {
                vk.public_key.key_id.as_deref() == Some(kid.as_str())
            });
            if !known {
                keys = self.keys_reload().await?;
            }
        }
        match self.verify_with(&keys, token, Some(aud)) {
            Ok(claims) => Ok(claims),
            Err(first) => {
                let reloaded = self.keys_reload().await?;
                self.verify_with(&reloaded, token, Some(aud)).or(Err(first))
            }
        }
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
        let mut keys = self.keys_cached().await?;
        let header = jwt::decode_header(token).map_err(errors::any)?;
        if let Some(kid) = &header.kid {
            let known = keys.verification_keys.iter().any(|vk| {
                vk.public_key.key_id.as_deref() == Some(kid.as_str())
            });
            if !known {
                keys = self.keys_reload().await?;
            }
        }
        match self.verify_with(&keys, token, None) {
            Ok(claims) => Ok(claims),
            Err(first) => {
                let reloaded = self.keys_reload().await?;
                self.verify_with(&reloaded, token, None).or(Err(first))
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
        let keys = self.keys_cached().await?;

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
        // (`token::code::at_hash_for`) from the minted access_token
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

        let t = AccessToken::new(
            key_store,
            30,
            HashSet::from(["IO".to_owned()]),
            "http://test".to_owned(),
        );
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
        let claims_2 = t.verify(&token_str).await.unwrap();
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

    /// The hot path (every verify after the first mint) is served
    /// from the JWKS cache — the key store is listed exactly once.
    #[tokio::test]
    async fn steady_state_verifies_without_touching_the_key_store() {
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

        let t = AccessToken::new(
            key_store,
            30,
            HashSet::from(["IO".to_owned()]),
            "http://test".to_owned(),
        );
        let claims = Claims {
            claim: Claim {
                sub: "1".to_owned(),
                ..Default::default()
            },
            aud: "IO".to_owned(),
            ..Default::default()
        };
        let (token, _) = t.token(&claims).await.unwrap();
        // Five verifies on the hot path: a second `list` would
        // exceed the `.times(1)` expectation above and panic.
        for _ in 0..5 {
            let verified = t.verify(&token).await.unwrap();
            assert_eq!(verified.claim.sub, "1");
        }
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

        let t = AccessToken::new(
            key_store,
            30,
            HashSet::from(["IO".to_owned()]),
            "http://test".to_owned(),
        );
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

    /// A token signed by a rotated-in key (unknown `kid` in the
    /// cache) triggers exactly one refresh and then verifies.
    #[tokio::test]
    async fn unknown_kid_refreshes_the_cache_once_and_verifies() {
        let old_key = build_rsa_key();
        let mut old_pub = old_key.clone();
        old_pub.key = jwk_to_public(old_key.key.clone()).unwrap();
        let new_key = build_rsa_key();
        let new_kid = new_key.key_id.clone();
        let mut new_pub = new_key.clone();
        new_pub.key = jwk_to_public(new_key.key.clone()).unwrap();

        let mut key_store = MockKeyStore::new();
        // First load: only the old key is known.
        let old_row_old = old_key.clone();
        let old_row_pub = old_pub.clone();
        key_store
            .expect_list()
            .times(1)
            .returning(move |_, output| {
                output
                    .data
                    .push(keys_row(old_row_old.clone(), old_row_pub.clone()));
                Ok(())
            });
        // Refresh after the unknown-kid miss: the new key signs,
        // both keys verify (the classic rotation window).
        let new_row = new_key.clone();
        let new_row_pub = new_pub.clone();
        let old_row2_pub = old_pub.clone();
        key_store
            .expect_list()
            .times(1)
            .returning(move |_, output| {
                let mut row = keys_row(new_row.clone(), new_row_pub.clone());
                row.verification_keys.push(VerificationKey {
                    expiry: 0,
                    public_key: old_row2_pub.clone(),
                });
                output.data.push(row);
                Ok(())
            });

        let t = AccessToken::new(
            key_store,
            30,
            HashSet::from(["IO".to_owned()]),
            "http://test".to_owned(),
        );
        // Warm the cache with the old key (one list).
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
        t.verify(&warm).await.unwrap();

        // Sign directly with the rotated-in key (its `kid` is not in
        // the cache yet).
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
        let verified = t.verify(&rotated).await.unwrap();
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
        assert_eq!(crate::oidc::token::code::at_hash_for(access), expected);
    }
}
