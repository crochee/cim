//! Validated extractor wrappers.
//!
//! Every extractor failure path — query-string deserialization,
//! JSON/form body deserialization, path-parameter
//! deserialization, schema-level `validator::Validate` — rejects
//! through [`crate::error::AppError`] so the flat
//! `{"code","message"}` envelope covers the whole surface (the
//! bare axum extractors would otherwise answer with a plain-text
//! body the front-end SDK cannot parse).
//!
//! - [`Valid<T>`] — validated query parameters (also usable as a
//!   body wrapper via [`Valid<Json<T>>`] / [`Valid<Form<T>>`]).
//! - [`ValidPath<T>`] — path parameters (no `Validate` bound:
//!   path params are `String` / tuples, which don't impl
//!   `Validate`).
//! - [`ListWatch<T>`] — list/watch query switch (`?watch=true` serves
//!   the collection as an SSE stream).
//!
//! Rejection mapping lives in `crate::error`
//! (`From<*Rejection> for AppError`), mirroring the
//! synthia-server `AppJson` / `AppQuery` / `AppPath` wrappers.

use std::{
    net::{IpAddr, SocketAddr},
    ops::Deref,
};

use crate::error::AppError;
use crate::AppState;
use axum::{
    extract::{
        ConnectInfo, FromRef, FromRequest, FromRequestParts, Path, Query,
        Request,
    },
    Form, Json,
};
use cim_slo::errors;
use http::{header, request::Parts};
use serde::{de::DeserializeOwned, Deserialize};
use validator::Validate;

/// Validated query-parameter extractor. Rejects malformed query
/// strings through [`AppError`] (code `1010006`) and runs
/// `validator::Validate` after deserialization.
pub struct Valid<T>(pub T);

impl<S, T> FromRequestParts<S> for Valid<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Validate,
{
    type Rejection = AppError;
    async fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let Query(value) = Query::<T>::from_request_parts(parts, state)
            .await
            .map_err(AppError::from)?;
        value.validate()?;
        Ok(Self(value))
    }
}

/// Validated JSON-body extractor. Rejects malformed bodies through
/// [`AppError`] and runs `validator::Validate` after
/// deserialization.
impl<S, T> FromRequest<S> for Valid<Json<T>>
where
    S: Send + Sync,
    T: DeserializeOwned + Validate,
{
    type Rejection = AppError;
    async fn from_request(
        req: Request,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let value = Json::<T>::from_request(req, state)
            .await
            .map_err(AppError::from)?;
        value.deref().validate()?;
        Ok(Self(value))
    }
}

/// Validated form-body extractor. Rejects malformed forms through
/// [`AppError`] and runs `validator::Validate` after
/// deserialization.
impl<S, T> FromRequest<S> for Valid<Form<T>>
where
    S: Send + Sync,
    T: DeserializeOwned + Validate,
{
    type Rejection = AppError;
    async fn from_request(
        req: Request,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let value = Form::<T>::from_request(req, state)
            .await
            .map_err(AppError::from)?;
        value.deref().validate()?;
        Ok(Self(value))
    }
}

/// Path-parameter extractor that rejects through [`AppError`]
/// (code `1010006`), keeping the flat envelope for malformed path
/// parameters. No `Validate` bound — path params are `String` /
/// tuples, which don't impl `Validate`.
pub struct ValidPath<T>(pub T);

impl<S, T> FromRequestParts<S> for ValidPath<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = AppError;
    async fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let Path(value) = Path::<T>::from_request_parts(parts, state)
            .await
            .map_err(AppError::from)?;
        Ok(Self(value))
    }
}

#[derive(Deserialize, Validate)]
pub struct ListWatchParam<T> {
    pub watch: Option<bool>,
    #[serde(flatten)]
    pub param: T,
}

pub enum ListWatch<T> {
    List(T),
    Watch(T),
}

impl<T> ListWatch<T> {
    pub fn param(&self) -> Option<&T> {
        match self {
            Self::List(v) | Self::Watch(v) => Some(v),
        }
    }

    pub fn param_mut(&mut self) -> Option<&mut T> {
        match self {
            Self::List(v) | Self::Watch(v) => Some(v),
        }
    }
}

impl<S, T> FromRequestParts<S> for ListWatch<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Validate + Send,
{
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let Valid(param) =
            Valid::<ListWatchParam<T>>::from_request_parts(parts, state)
                .await?;
        if param.watch.unwrap_or_default() {
            return Ok(Self::Watch(param.param));
        }
        Ok(Self::List(param.param))
    }
}

pub struct Host {
    pub host: String,
}

impl<S> FromRequestParts<S> for Host
where
    S: Send + Sync,
{
    type Rejection = AppError;
    async fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        // Derive the host from headers the ROUTER controls. Referer
        // is fully client-chosen and used to lead here — feeding it
        // into the reserved `host` policy context let any caller
        // satisfy host-based ABAC conditions by header injection.
        let host = if let Some(host) = parts.headers.get(header::HOST) {
            host.to_str().unwrap_or_default().to_string()
        } else {
            parts
                .headers
                .get("X-Forwarded-Host")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string()
        };
        Ok(Self { host })
    }
}

pub struct ClientIp {
    pub ip: IpAddr,
}

impl<S> FromRequestParts<S> for ClientIp
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = AppError;
    async fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        // X-Real-IP is client-controlled; it may only feed the
        // reserved `client_ip` policy context when the deployment
        // sits behind a trusted proxy that overwrites it
        // (TRUST_PROXY=1). Otherwise the socket peer is the only
        // trustworthy source.
        let app = AppState::from_ref(state);
        let ip = if app.config.trust_proxy {
            parts.headers.get("X-Real-IP").and_then(|real_ip| {
                let value = real_ip.to_str().unwrap_or_default();
                let first = match value.find(',') {
                    Some(idx) => &value[..idx],
                    None => value,
                };
                first.parse().ok()
            })
        } else {
            None
        };
        let ip = match ip {
            Some(v) => v,
            None => {
                let v = ConnectInfo::<SocketAddr>::from_request_parts(
                    parts, &state,
                )
                .await
                .map_err(errors::any)?;
                v.ip()
            }
        };

        Ok(Self { ip })
    }
}
