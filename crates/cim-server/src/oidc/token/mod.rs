pub mod client_credentials;
pub mod code;
pub mod exchange;
pub mod password;
pub mod refresh;
pub mod tokenx;

use async_trait::async_trait;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use cim_slo::{errors, next_id, Result};
use cim_storage::{
    client, offlinesession, refresh_token, Claim, Interface, List,
};

pub use tokenx::AccessToken;

#[async_trait]
pub trait Token {
    async fn token(&self, claims: &Claims) -> Result<(String, i64)>;
    /// Like [`Token::token`] but with an explicit lifetime in seconds
    /// (STS exchange caps tokens at the subject token's remaining life).
    async fn token_with_ttl(
        &self,
        claims: &Claims,
        _ttl_sec: i64,
    ) -> Result<(String, i64)> {
        self.token(claims).await
    }
    async fn verify(&self, token: &str) -> Result<Claims>;
}

/// Hard restrictions carried by STS-exchanged tokens (a3s restricted
/// tokens). Restrictions only ever narrow what the subject could do:
/// normal policy evaluation still applies on top of them.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Restriction {
    /// Token is only valid inside these account subtrees (account ids).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<String>,
    /// Allowed `resource:action1,actionN` patterns, e.g.
    /// `crn:iam:user:get,update` or `crn:iam:*:*`. Empty = no narrowing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Claims {
    pub aud: String, // Optional. Audience
    pub exp: i64, // Required (validate_exp defaults to true in validation). Expiration time (as UTC timestamp)
    pub nbf: i64, // Optional. Not Before (as UTC timestamp)
    pub iss: String, // Optional. Issuer

    /// Unique token id, used for STS revocation.
    #[serde(default)]
    pub jti: String,

    /// Present when the token identifies an OAuth client (service
    /// principal) instead of a user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,

    /// Roles granted directly by the token (federation / STS); resolved
    /// by the PDP without a principal lookup.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// Actor chain (RFC 8693 `act`): set on exchanged tokens to the
    /// subject that requested the exchange.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<String>,

    /// STS restrictions (see [`Restriction`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restriction: Option<Restriction>,

    pub nonce: String,
    pub access_token: Option<String>,

    #[serde(flatten)]
    pub claim: Claim,
}

#[derive(Debug, Clone, Deserialize, Default, Serialize)]
pub struct ClaimRefreshToken {
    pub refresh_id: String,
    pub token: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    /// RFC 8693 token exchange: type of the issued token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_token_type: Option<String>,
}

pub const GRANT_TYPE_AUTHORIZATION_CODE: &str = "authorization_code";
pub const GRANT_TYPE_REFRESH_TOKEN: &str = "refresh_token";
pub const GRANT_TYPE_PASSWORD: &str = "password";
pub const GRANT_TYPE_CLIENT_CREDENTIALS: &str = "client_credentials";
pub const GRANT_TYPE_TOKEN_EXCHANGE: &str =
    "urn:ietf:params:oauth:grant-type:token-exchange";
/// RFC 7523 assertion grant (federation, AssumeRoleWithOIDC).
pub const GRANT_TYPE_JWT_BEARER: &str =
    "urn:ietf:params:oauth:grant-type:jwt-bearer";

pub async fn get_client_and_valid<C: Interface<T = client::Client>>(
    client_store: &C,
    client_id: &str,
    client_secret: &str,
) -> Result<client::Client> {
    let mut client = client::Client {
        id: client_id.to_string(),
        ..Default::default()
    };
    client_store.get(&mut client).await?;

    // produced by `cim_slo::crypto::password::encrypt`. The envelope
    // is a fixed-length hex blob; we check its shape rather than any
    // algorithm prefix so DB rows do not advertise the underlying
    // scheme. Plaintext is rejected at the storage layer if it ever
    // gets that far, so reaching here implies the row was hashed.
    if client.secret.len() != cim_slo::crypto::password::ENVELOPE_HEX_LEN {
        return Err(errors::forbidden("invalid client secret"));
    }
    let ok =
        cim_slo::crypto::password::verify(&client.secret, client_secret, "")?;
    if !ok {
        return Err(errors::forbidden("invalid client secret"));
    }
    Ok(client)
}

pub struct RefreshTokenHandler<'a, R, O> {
    pub refresh_token_store: &'a R,
    pub offline_session_store: &'a O,
}

impl<R, O> RefreshTokenHandler<'_, R, O>
where
    R: Interface<T = refresh_token::RefreshToken>,
    O: Interface<
        T = offlinesession::OfflineSession,
        L = offlinesession::ListParams,
    >,
{
    pub async fn handle(
        &self,
        scopes: Vec<String>,
        client_id: &str,
        nonce: &str,
        claim: &Claim,
        connector_id: &str,
        connector_data: Option<Box<RawValue>>,
    ) -> Result<String> {
        let refresh_token = refresh_token::RefreshToken {
            id: next_id().map_err(errors::any)?.to_string(),
            client_id: client_id.to_string(),
            scopes: scopes.clone(),
            nonce: nonce.to_string(),
            token: uuid::Uuid::new_v4().to_string(),
            claim: claim.clone(),
            connector_id: connector_id.to_string(),
            connector_data: connector_data.clone(),
            last_used_at: Utc::now().naive_utc(),
            ..Default::default()
        };
        let refresh_token_value = serde_json::to_string(&ClaimRefreshToken {
            refresh_id: refresh_token.id.clone(),
            token: refresh_token.token.clone(),
        })
        .map_err(errors::any)?;

        self.refresh_token_store.put(&refresh_token).await?;
        match self.handle_offline(&refresh_token, &refresh_token.id).await {
            Ok(Some(token_ref_id)) => {
                let refresh_token = refresh_token::RefreshToken {
                    id: token_ref_id,
                    ..Default::default()
                };
                self.refresh_token_store.delete(&refresh_token).await?;
            }
            Err(err) => {
                tracing::error!("failed to handle offline session: {}", err);
                let refresh_token = refresh_token::RefreshToken {
                    id: refresh_token.id.clone(),
                    ..Default::default()
                };
                self.refresh_token_store.delete(&refresh_token).await?;
                return Err(err);
            }
            _ => {}
        }
        Ok(refresh_token_value)
    }
    async fn handle_offline(
        &self,
        refresh_token: &refresh_token::RefreshToken,
        id: &str,
    ) -> Result<Option<String>> {
        let token_ref = offlinesession::RefreshTokenRef {
            id: id.to_owned(),
            client_id: refresh_token.client_id.clone(),
            created_at: refresh_token.created_at,
            last_used_at: refresh_token.last_used_at,
        };
        let mut token_ref_id = None;
        let mut sessions = List::default();
        self.offline_session_store
            .list(
                &offlinesession::ListParams {
                    user_id: Some(refresh_token.claim.sub.clone()),
                    conn_id: Some(refresh_token.connector_id.clone()),
                    pagination: cim_storage::Pagination {
                        count_disable: true,
                        ..Default::default()
                    },
                },
                &mut sessions,
            )
            .await?;
        if sessions.data.is_empty() {
            let mut offline_session = offlinesession::OfflineSession {
                id: next_id().map_err(errors::any)?.to_string(),
                user_id: refresh_token.claim.sub.clone(),
                conn_id: refresh_token.connector_id.clone(),
                connector_data: refresh_token.connector_data.clone(),
                ..Default::default()
            };
            offline_session
                .refresh
                .insert(token_ref.client_id.clone(), token_ref);

            self.offline_session_store.put(&offline_session).await?;
        } else {
            let mut session = sessions.data.remove(0);
            if let Some(old_session) =
                session.refresh.get_mut(&token_ref.client_id)
            {
                token_ref_id = Some(old_session.id.clone());
            }
            session
                .refresh
                .insert(token_ref.client_id.clone(), token_ref);
            session.connector_data = refresh_token.connector_data.clone();
            self.offline_session_store.put(&session).await?;
        }

        Ok(token_ref_id)
    }
}
