//! Askama HTML rendering adapter for axum responses.
//!
//! Moved here from `cim-slo` when the library became
//! transport-agnostic: an `IntoResponse` impl belongs with the
//! server's response layer, next to [`crate::error::AppError`].

use askama::Template;
use axum::response::{IntoResponse, Response};

use crate::error::AppError;

/// Wrap an askama [`Template`] so it renders into an `Html`
/// response. Render failures surface through the standard
/// error envelope ([`AppError`]).
pub struct HtmlTemplate<T>(pub T);

impl<T> IntoResponse for HtmlTemplate<T>
where
    T: Template,
{
    fn into_response(self) -> Response {
        match self.0.render() {
            Ok(html) => axum::response::Html(html).into_response(),
            Err(err) => {
                AppError::from(cim_slo::errors::any(err)).into_response()
            }
        }
    }
}
