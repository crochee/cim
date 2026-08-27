use axum::extract::Request;
use axum_extra::headers::{authorization::Credentials, Authorization};
use http::header;
use serde::Deserialize;

use cim_slo::{crypto::password::verify, errors, Result};
use cim_storage::{
    client, offlinesession, refresh_token, user, Interface, WatchInterface,
};

use crate::oidc::{token, valid_scope};

#[derive(Debug, Deserialize)]
pub struct PasswordGrantOptions {
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,

    pub scope: String,
    pub nonce: String,
    pub username: String,
    pub password: String,
}

pub struct PasswordGrant<'a, C, T, R, O, U> {
    pub client_store: &'a C,
    pub token_creator: &'a T,
    pub refresh_token_store: &'a R,
    pub offline_session_store: &'a O,
    pub user_store: &'a U,
}

impl<C, T, R, O, U> PasswordGrant<'_, C, T, R, O, U>
where
    C: Interface<T = client::Client>,
    T: token::Token,
    R: Interface<T = refresh_token::RefreshToken>,
    O: Interface<
        T = offlinesession::OfflineSession,
        L = offlinesession::ListParams,
    >,
    U: WatchInterface<T = user::User> + Send + Sync + Clone + 'static,
{
    pub async fn grant(
        &self,
        client_value: &client::Client,
        opts: &PasswordGrantOptions,
    ) -> Result<token::TokenResponse> {
        let scopes: Vec<String> = opts
            .scope
            .split_whitespace()
            .map(|x| x.to_owned())
            .collect();
        let audience =
            valid_scope(self.client_store, &client_value.id, &scopes).await?;
        // Self-aud the token to the calling client when no cross-client
        // audience scope was requested. Resource servers can then reject
        // any token that doesn't list them in `aud`, closing the
        // mix-up attack window that `aud = ""` would otherwise open.
        let aud = if audience.is_empty() {
            client_value.id.clone()
        } else if audience.len() == 1 {
            audience[0].clone()
        } else {
            serde_json::to_string(&audience).map_err(errors::any)?
        };

        // Inline password authentication — Basic header carries the
        // username/password; argon2 PHC check against the user's stored
        // hash produces the Claim that drives token issuance.
        let mut req: http::Request<()> = Request::default();
        let headers = req.headers_mut();
        let Authorization(ab) =
            Authorization::basic(&opts.username, &opts.password);
        headers.insert(header::AUTHORIZATION, ab.encode());

        let hv = req
            .headers()
            .get(header::AUTHORIZATION)
            .ok_or(errors::unauthorized())?;
        let info = axum_extra::headers::authorization::Basic::decode(hv)
            .ok_or(errors::unauthorized())?;
        let mut user_row = user::User {
            id: info.username().to_string(),
            ..Default::default()
        };
        self.user_store.get(&mut user_row).await?;
        if user_row.status == 0 {
            return Err(errors::forbidden("user is disabled"));
        }
        if !verify(
            &user_row.password.unwrap_or_default(),
            info.password(),
            &user_row.secret.unwrap_or_default(),
        )? {
            return Err(errors::not_found("user"));
        };
        let claim = cim_storage::Claim {
            sub: user_row.id,
            opts: user_row.claim,
        };

        let mut claims = token::Claims {
            claim,
            nonce: opts.nonce.clone(),
            aud,
            ..Default::default()
        };
        let (access_token, _) = self.token_creator.token(&claims).await?;
        claims.access_token = Some(access_token.clone());
        let (id_token, expires_in) = self.token_creator.token(&claims).await?;

        let mut refresh_token_value = None;
        if scopes.contains(&"offline_access".to_string()) {
            let rt = token::RefreshTokenHandler {
                refresh_token_store: self.refresh_token_store,
                offline_session_store: self.offline_session_store,
            };
            refresh_token_value = Some(
                rt.handle(
                    scopes.clone(),
                    &client_value.id,
                    &opts.nonce,
                    &claims.claim,
                )
                .await?,
            );
        }
        Ok(token::TokenResponse {
            access_token,
            token_type: "bearer".to_owned(),
            expires_in: Some(expires_in),
            refresh_token: refresh_token_value,
            id_token: Some(id_token),
            scopes: Some(scopes),
            issued_token_type: None,
        })
    }
}
