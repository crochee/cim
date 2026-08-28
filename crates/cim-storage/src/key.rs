use std::sync::LazyLock;

use jsonwebkey as jwk;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize, PartialEq, Clone, utoipa::ToSchema)]
pub struct Keys {
    pub id: String,
    #[schema(format = Binary, value_type = String)]
    pub signing_key: jwk::JsonWebKey,
    #[schema(format = Binary, value_type = String)]
    pub signing_key_pub: jwk::JsonWebKey,
    pub verification_keys: Vec<VerificationKey>,
    pub next_rotation: i64,
}

// The `Default` impls below exist ONLY to satisfy the storage
// `Interface` trait's `T: Default` bound — no construction site ever
// reads them (every `Keys` row is built with real material). The
// shared placeholder keeps them inert: no fresh crypto material is
// minted per call, which used to be a silent side effect here.
static PLACEHOLDER_KEY: LazyLock<jwk::JsonWebKey> =
    LazyLock::new(|| jwk::JsonWebKey::new(jwk::Key::generate_p256()));

impl Default for Keys {
    fn default() -> Self {
        Self {
            id: String::new(),
            signing_key: PLACEHOLDER_KEY.clone(),
            signing_key_pub: PLACEHOLDER_KEY.clone(),
            verification_keys: vec![],
            next_rotation: 0,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Clone, utoipa::ToSchema)]
pub struct VerificationKey {
    #[schema(format = Binary, value_type = String)]
    pub public_key: jwk::JsonWebKey,
    pub expiry: i64,
}

impl Default for VerificationKey {
    fn default() -> Self {
        Self {
            public_key: PLACEHOLDER_KEY.clone(),
            expiry: 0,
        }
    }
}
