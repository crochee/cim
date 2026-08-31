//! Cross-cutting error types for the cim workspace.
//!
//! Defines the single [`Error`] enum used by every workspace
//! member that depends on `cim-slo`. The enum is a plain
//! `thiserror` enum (see [`error`]): one variant per failure
//! mode with pure payload fields, `Display` generated from the
//! per-variant format strings, and `source()` routed through the
//! `#[from]` / `#[source]` payload fields.
//!
//! The module is transport-agnostic: the HTTP envelope mapping
//! (`AppCode`, status table, `IntoResponse`) lives in `cim-server`
//! (`cim_server::error`), mirroring the synthia-core /
//! synthia-server split. The wire code for each variant is owned
//! by the server boundary, not here.
//!
//! # High-frequency constructors
//!
//! The free functions below ([`any`], [`not_found`],
//! [`forbidden`], [`unauthorized`], [`bad_request`]) are thin
//! wrappers over the [`Error`] helper constructors, kept as
//! functions because the storage / server layers route hundreds
//! of call sites through them. They preserve their historical
//! `&impl ToString` signatures.
//!
//! [`error`]: self

mod error;

pub use error::Error;

/// Wrap a foreign error as the source of an opaque internal
/// error. The original error stays reachable through
/// `Error::source()` for logging and `anyhow` chain rendering.
pub fn any<E: std::error::Error + Send + Sync + 'static>(err: E) -> Error {
    Error::Internal {
        message: err.to_string(),
        source: Some(Box::new(err)),
    }
}

/// Convenience constructor for an [`Error::NotFound`].
///
/// Accepts anything that can render to a string — `&str`,
/// `String`, `&String`, etc. — by reference, so callers do not have
/// to move owned values just to build an error.
pub fn not_found<S: ToString + ?Sized>(err: &S) -> Error {
    Error::not_found(err.to_string())
}

/// Convenience constructor for an [`Error::Forbidden`].
pub fn forbidden<S: ToString + ?Sized>(err: &S) -> Error {
    Error::forbidden(err.to_string())
}

/// Convenience constructor for an [`Error::Unauthorized`]. The
/// message is fixed — authentication failures carry no detail by
/// design.
pub fn unauthorized() -> Error {
    Error::unauthorized("authentication required")
}

/// Convenience constructor for an [`Error::BadRequest`].
pub fn bad_request<S: ToString + ?Sized>(err: &S) -> Error {
    Error::bad_request(err.to_string())
}

/// Convenience constructor for an [`Error::Conflict`].
pub fn conflict<S: ToString + ?Sized>(err: &S) -> Error {
    Error::conflict(err.to_string())
}

/// Convenience constructor for an [`Error::TooManyRequests`].
pub fn too_many_requests<S: ToString + ?Sized>(err: &S) -> Error {
    Error::too_many_requests(err.to_string())
}
