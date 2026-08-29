use std::collections::HashSet;

use async_trait::async_trait;
use chrono::Utc;
use jsonwebkey as jwk;
use jsonwebtoken as jwt;
use tracing::error;

use cim_slo::{errors, Result};
use cim_storage::{key::Keys, Interface, List};

use super::{Claims, Token};

pub struct AccessToken<T> {
    key_store: T,
    expire_sec: i64,
    aud: HashSet<String>,
    issuer: String,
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
        let mut output: List<Keys> = List::default();
        self.key_store.list(&(), &mut output).await?;
        if output.data.is_empty() {
            return Err(errors::not_found("key not found"));
        }
        let keys = output.data.remove(0);

        let header = jwt::decode_header(token).map_err(errors::any)?;
        let mut validation = jwt::Validation::new(jwt::Algorithm::RS256);
        validation.validate_nbf = true;
        // Pin the accepted algorithm to RS256 — defends against the
        // "alg confusion" / `alg=none` attacks documented against
        // generic JWT verifiers.
        validation.algorithms = vec![jwt::Algorithm::RS256];
        if self.aud.is_empty() {
            // RFC 7519 §4.1.3 requires an `aud` claim on JWTs in
            // practice (and RFC 9068 makes it mandatory for access
            // tokens); refusing to verify a token without audience
            // binding is the safer default.
            return Err(errors::forbidden(
                "OP constructed without an audience set; refusing to verify",
            ));
        } else {
            validation.aud = Some(self.aud.clone());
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
}

impl<T> AccessToken<T>
where
    T: Interface<T = Keys, L = ()> + Send,
{
    async fn mint(
        &self,
        claims: &Claims,
        ttl_sec: i64,
    ) -> Result<(String, i64)> {
        let mut output: List<Keys> = List::default();
        self.key_store.list(&(), &mut output).await?;
        if output.data.is_empty() {
            return Err(errors::not_found("key not found"));
        }
        let keys = output.data.remove(0);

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
            &JwkKey(*keys.signing_key.key).to_encoding_key()?,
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
