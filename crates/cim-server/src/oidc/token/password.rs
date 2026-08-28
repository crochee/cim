use axum::extract::Request;
use axum_extra::headers::authorization::{Authorization, Basic, Credentials};
use http::header;
use serde::Deserialize;

use cim_slo::{crypto::password::verify, errors, Result};
use cim_storage::{
    offlinesession, refresh_token, user, Interface, WatchInterface,
};

use crate::oidc::{password::dummy_verify, token, valid_scope};

#[derive(Debug, Deserialize)]
pub struct PasswordGrantOptions {
    pub scope: String,
    pub nonce: String,
    pub username: String,
    pub password: String,
}

pub struct PasswordGrant<'a, T, R, O, U> {
    pub token_creator: &'a T,
    pub refresh_token_store: &'a R,
    pub offline_session_store: &'a O,
    pub user_store: &'a U,
}

impl<T, R, O, U> PasswordGrant<'_, T, R, O, U>
where
    T: token::Token,
    R: Interface<T = refresh_token::RefreshToken>,
    O: Interface<
        T = offlinesession::OfflineSession,
        L = offlinesession::ListParams,
    >,
    U: WatchInterface<T = user::User> + Send + Sync + Clone + 'static,
{
    /// `client_id` is the relying-party label the issued tokens and
    /// refresh sessions are bound to — with the client registry
    /// retired that is the self provider id (name = 'cim').
    pub async fn grant(
        &self,
        client_id: &str,
        opts: &PasswordGrantOptions,
    ) -> Result<token::TokenResponse> {
        let scopes: Vec<String> = opts
            .scope
            .split_whitespace()
            .map(|x| x.to_owned())
            .collect();
        let audience = valid_scope(client_id, &scopes).await?;
        let aud = match audience.len() {
            0 => client_id.to_string(),
            1 => audience[0].clone(),
            _ => serde_json::to_string(&audience).map_err(errors::any)?,
        };

        // Inline password authentication — Basic header carries the
        // username/password; argon2 PHC check against the user's stored
        // hash produces the Claim that drives token issuance.
        let mut req: http::Request<()> = Request::default();
        let Authorization(ab) =
            Authorization::basic(&opts.username, &opts.password);
        req.headers_mut().insert(header::AUTHORIZATION, ab.encode());
        let hv = req
            .headers()
            .get(header::AUTHORIZATION)
            .ok_or(errors::unauthorized())?;
        let info = Basic::decode(hv).ok_or(errors::unauthorized())?;

        let mut user_row = user::User {
            id: info.username().to_string(),
            ..Default::default()
        };
        // Anti-enumeration (CIM-006): unknown user, disabled user and
        // bad password are indistinguishable on the wire — one
        // status, one message — and every failure path pays the same
        // argon2 cost as a real verify.
        if self.user_store.get(&mut user_row).await.is_err() {
            dummy_verify(info.password());
            return Err(errors::unauthorized());
        }
        if user_row.status == 0 {
            dummy_verify(info.password());
            return Err(errors::unauthorized());
        }
        if !verify(
            &user_row.password.unwrap_or_default(),
            info.password(),
            &user_row.secret.unwrap_or_default(),
        )? {
            return Err(errors::unauthorized());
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
                    client_id,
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
