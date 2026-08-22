use serde::Deserialize;

use cim_slo::Result;
use cim_storage::client;

use crate::oidc::token::{self, Token};

#[derive(Debug, Deserialize)]
pub struct ClientCredentialsGrantOpts {
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    /// Accepted for OAuth2 compatibility; this server is claims/ABAC
    /// driven, so scopes carry no authorization meaning here.
    #[serde(default)]
    pub _scope: Option<String>,
}

/// OAuth2 client credentials grant: mints a service-principal JWT for an
/// OAuth client. The token subject is the client id (`client_id` claim
/// set), so ABAC policies can target services exactly like users via
/// direct policy bindings.
pub struct ClientCredentialsGrant<'a, T> {
    pub token_creator: &'a T,
}

impl<T: Token> ClientCredentialsGrant<'_, T> {
    pub async fn grant(
        &self,
        client_value: &client::Client,
        _opts: &ClientCredentialsGrantOpts,
    ) -> Result<token::TokenResponse> {
        let claims = token::Claims {
            claim: cim_storage::Claim {
                sub: client_value.id.clone(),
                ..Default::default()
            },
            client_id: Some(client_value.id.clone()),
            ..Default::default()
        };
        let (access_token, expires_in) =
            self.token_creator.token(&claims).await?;

        Ok(token::TokenResponse {
            access_token,
            token_type: "bearer".to_owned(),
            expires_in: Some(expires_in),
            refresh_token: None,
            id_token: None,
            scopes: None,
            issued_token_type: None,
        })
    }
}
