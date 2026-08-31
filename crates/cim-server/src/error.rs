//! HTTP boundary for `cim_slo::errors::Error` — the single error
//! definition source for the whole workspace.
//!
//! The server owns **no error variants of its own**. Every error
//! raised anywhere in the stack is a [`cim_slo::errors::Error`];
//! this module is the transport adapter that turns one into an
//! HTTP response — the same split as synthia-core / synthia-server:
//!
//! - The domain error (`cim-slo`) stays transport-agnostic.
//! - The web layer (this module) owns the wire mapping: one
//!   `From<cim_slo::errors::Error> for AppError` impl with an
//!   inline per-variant `(status, code)` arm, plus the
//!   [`IntoResponse`] adapter ([`AppError`]).
//!
//! # `AppError`
//!
//! The boundary error type. Holds the full source chain
//! (`anyhow::Error` wrapping the original
//! `cim_slo::errors::Error`), the resolved HTTP status, the wire
//! code, the human-facing message, and an optional KV context map
//! (request id, variant payload fields, … — operator-facing;
//! never crosses the wire).
//!
//! Build directly with [`AppError::new`] when you need explicit
//! control, or rely on the `From<cim_slo::errors::Error>` /
//! `From<std::io::Error>` impls for `?` to wrap domain errors
//! automatically.
//!
//! # Wire envelope (flat)
//!
//! ```json
//! { "code": "1010002", "message": "not found: user 42" }
//! ```
//!
//! `message` is the error's full `Display` output (the
//! thiserror-generated, prefix-included message — the domain enum
//! carries no operator context, so there is nothing to strip).
//! The `source` chain never crosses the wire; it is logged via
//! `tracing::error!` when the response is produced (operator-only
//! detail). The numeric `code` contract (`1010001`..`1010006`) is
//! consumed by `cim-client` and the TypeScript SDK.

use std::collections::HashMap;

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use cim_slo::errors::{self, Error};
use serde_json::json;

/// HTTP boundary error wrapping the single core error type
/// [`cim_slo::errors::Error`].
///
/// Carries the full source chain via [`anyhow::Error`] so the
/// original cause stays reachable for logging. Constructors
/// ([`AppError::new`], [`AppError::with_code`],
/// [`AppError::with_message`], [`AppError::with_context`],
/// [`AppError::merge_context`]) are fluent and chainable for
/// use in `map_err` blocks.
#[derive(Debug)]
pub struct AppError {
    /// HTTP status the response will carry.
    pub status_code: StatusCode,
    /// Original error chain (wraps the original
    /// `cim_slo::errors::Error` for core failures, or any foreign
    /// error for `From<std::io::Error>` / etc.).
    pub source: anyhow::Error,
    /// Stable wire code (numeric cim contract, e.g. `"1010002"`).
    pub code: &'static str,
    /// Human-facing message that crosses the wire in the envelope.
    pub message: String,
    /// Operator-facing KV context (request id, variant payload
    /// fields, …). Never crosses the wire — logged via
    /// `tracing::error!`.
    pub context: HashMap<String, String>,
}

/// Structured log record emitted by [`AppError::into_response`] for
/// one failed request — the "对内详尽" half of the contract, lifted
/// out of the logging macros so it can be tested deterministically
/// (see [`AppError::log_record`]).
///
/// `level` is [`tracing::Level::ERROR`] for server faults (5xx) and
/// [`tracing::Level::WARN`] for routine client failures (4xx); the
/// fields carry the wire code, the human message, the operator
/// context and the rendered anyhow source chain. The response path
/// turns this into one `tracing::error!` / `tracing::warn!` record.
#[derive(Debug, PartialEq)]
pub(crate) struct ErrorLogRecord {
    pub level: tracing::Level,
    pub status_code: u16,
    pub code: &'static str,
    pub message: String,
    pub context: HashMap<String, String>,
    pub source_chain: String,
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl AppError {
    /// Wrap an error source at a specific HTTP status. The wire
    /// code defaults to `1010001` (`AppCode::Internal`) — refine
    /// via [`AppError::with_code`] when the caller has a more
    /// specific domain code. The message defaults to
    /// `source.to_string()`.
    pub fn new(
        status_code: StatusCode,
        source: impl Into<anyhow::Error>,
    ) -> Self {
        let source = source.into();
        let message = source.to_string();
        Self {
            status_code,
            source,
            code: AppCode::Internal.as_str(),
            message,
            context: HashMap::new(),
        }
    }

    /// Override the wire code. Returns `self` for fluent chaining.
    #[must_use]
    pub fn with_code(mut self, code: &'static str) -> Self {
        self.code = code;
        self
    }

    /// Override the message. Returns `self` for fluent chaining.
    #[must_use]
    pub fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = message.into();
        self
    }

    /// Add a single KV entry to the operator-facing context map.
    /// Returns `self` for fluent chaining.
    #[must_use]
    pub fn with_context(
        mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.context.insert(key.into(), value.into());
        self
    }

    /// Merge another KV map into the operator-facing context.
    /// Existing keys are overwritten (last writer wins).
    /// Returns `self` for fluent chaining.
    #[must_use]
    pub fn merge_context(mut self, other: HashMap<String, String>) -> Self {
        self.context.extend(other);
        self
    }

    /// Build the structured log record for this error: level (ERROR
    /// on 5xx, WARN on 4xx), wire code, message, context and the
    /// rendered anyhow source chain.
    ///
    /// Pure — no I/O, no tracing. [`AppError::into_response`] emits
    /// the record through the appropriate `tracing::` macro; tests
    /// assert on the record itself instead of capturing logs, which
    /// is deterministic under the concurrent test suite (macro
    /// capture races tracing's global callsite interest cache and
    /// can drop events emitted by other threads' subscribers).
    pub(crate) fn log_record(&self) -> ErrorLogRecord {
        // anyhow's `chain()` walks `std::error::Error::source`; the
        // operator-only half of the contract renders each cause
        // (skipping the top error, which is `message` already) as
        // the anyhow-style "Caused by:\n    0: ..." tree.
        let source_chain = {
            let mut chain = String::new();
            for (n, cause) in self.source.chain().skip(1).enumerate() {
                if n == 0 {
                    chain.push_str("Caused by:");
                }
                chain.push_str(&format!("\n    {n}: {cause}"));
            }
            chain
        };
        let level = if self.status_code.is_server_error() {
            tracing::Level::ERROR
        } else {
            tracing::Level::WARN
        };
        ErrorLogRecord {
            level,
            status_code: self.status_code.as_u16(),
            code: self.code,
            message: self.message.clone(),
            context: self.context.clone(),
            source_chain,
        }
    }
}

impl From<Error> for AppError {
    /// Wrap a domain error. Resolves the HTTP status and the wire
    /// code inline from the variant — no helper table. The
    /// human-facing message comes from the thiserror-generated
    /// variant Display. Variant-specific payload fields (status,
    /// policy, template, io kind, …) are folded into the
    /// operator-facing `context` map so they show up in the
    /// `tracing::error!` log line without going on the wire.
    ///
    /// A future variant addition touches exactly one site: add an
    /// arm with its `(status, code)` pair (or let it fall through
    /// to the opaque 500 / `1010001` default); the message comes
    /// for free from `Display`.
    fn from(err: Error) -> Self {
        let message = err.to_string();
        let mut context: HashMap<String, String> = HashMap::new();
        let (status_code, code) = match &err {
            Error::NotFound { .. } => {
                (StatusCode::NOT_FOUND, AppCode::NotFound.as_str())
            }
            Error::Unauthorized { .. } => {
                (StatusCode::UNAUTHORIZED, AppCode::Unauthorized.as_str())
            }
            Error::Forbidden { .. } => {
                (StatusCode::FORBIDDEN, AppCode::Forbidden.as_str())
            }
            Error::Validation { .. } => (
                StatusCode::UNPROCESSABLE_ENTITY,
                AppCode::Validates.as_str(),
            ),
            Error::BadRequest { .. } => {
                (StatusCode::BAD_REQUEST, AppCode::BadRequest.as_str())
            }
            // Duplicate natural key (unique constraint hit) — the
            // request collides with existing state, surface 409 so
            // callers can distinguish "you sent something wrong" from
            // "this already exists".
            Error::Conflict { .. } => {
                (StatusCode::CONFLICT, AppCode::Conflict.as_str())
            }
            Error::TooManyRequests { .. } => (
                StatusCode::TOO_MANY_REQUESTS,
                AppCode::TooManyRequests.as_str(),
            ),
            // `Parse` / `Transport` / `Encode` are the cross-cutting
            // SDK failure categories that surface from foreign
            // `From` impls (e.g. `serde_json::Error`,
            // `reqwest::Error`); they map onto the canonical
            // `bad_request` envelope so handlers can `?` straight
            // on those foreign errors.
            Error::Parse { .. }
            | Error::Transport { .. }
            | Error::Encode { .. }
            | Error::InvalidBase { .. }
            | Error::UnexpectedBody { .. } => {
                (StatusCode::BAD_REQUEST, AppCode::BadRequest.as_str())
            }
            // SDK-facing variants: fold payload into context.
            Error::Api {
                status,
                code: api_code,
                ..
            } => {
                context.insert("status".into(), status.to_string());
                context.insert("api_code".into(), api_code.clone());
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    AppCode::Internal.as_str(),
                )
            }
            Error::StatementDenied { policy } => {
                context.insert("policy".into(), policy.clone());
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    AppCode::Internal.as_str(),
                )
            }
            Error::UnknownConditionType { condition } => {
                context.insert("condition".into(), condition.clone());
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    AppCode::Internal.as_str(),
                )
            }
            Error::ParseCondition { condition, .. } => {
                context.insert("condition".into(), (*condition).to_string());
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    AppCode::Internal.as_str(),
                )
            }
            Error::UnbalancedBraces { template } => {
                context.insert("template".into(), template.clone());
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    AppCode::Internal.as_str(),
                )
            }
            Error::MissingIndex { index, idx } => {
                context.insert("index".into(), index.to_string());
                context.insert("idx".into(), format!("{idx:?}"));
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    AppCode::Internal.as_str(),
                )
            }
            Error::InvalidRange {
                start,
                end,
                template,
            } => {
                context.insert("start".into(), start.to_string());
                context.insert("end".into(), end.to_string());
                context.insert("template".into(), template.clone());
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    AppCode::Internal.as_str(),
                )
            }
            Error::InvalidRangeToEnd { start, template } => {
                context.insert("start".into(), start.to_string());
                context.insert("template".into(), template.clone());
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    AppCode::Internal.as_str(),
                )
            }
            Error::OtlpExporter { protocol, .. } => {
                context.insert("protocol".into(), (*protocol).to_string());
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    AppCode::Internal.as_str(),
                )
            }
            Error::CreateLogDir { path, .. }
            | Error::OpenLogFile { path, .. } => {
                context.insert("path".into(), path.clone());
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    AppCode::Internal.as_str(),
                )
            }
            Error::Io { inner } => {
                context.insert("io_kind".into(), format!("{:?}", inner.kind()));
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    AppCode::Internal.as_str(),
                )
            }
            // Everything without transport-specific semantics →
            // opaque 500 / `1010001`.
            _ => (
                StatusCode::INTERNAL_SERVER_ERROR,
                AppCode::Internal.as_str(),
            ),
        };
        Self {
            status_code,
            source: anyhow::Error::new(err),
            code,
            message,
            context,
        }
    }
}

/// Foreign `std::io::Error` — classify by the OS error kind so
/// callers keep their transport-specific semantics (mirrors
/// synthia-server `From<std::io::Error> for AppError`).
impl From<std::io::Error> for AppError {
    fn from(err: std::io::Error) -> Self {
        Self::from(match err.kind() {
            std::io::ErrorKind::NotFound => Error::not_found(err.to_string()),
            std::io::ErrorKind::PermissionDenied => {
                Error::forbidden(err.to_string())
            }
            std::io::ErrorKind::TimedOut => Error::bad_request(err.to_string()),
            _ => errors::any(err),
        })
    }
}

/// Foreign `serde_json::Error` — collapse into the typed
/// `Parse` variant so the wire envelope reports the canonical
/// `bad_request` status (mirrors synthia-server's
/// `From<serde_json::Error> for AppError`).
impl From<serde_json::Error> for AppError {
    fn from(err: serde_json::Error) -> Self {
        Self::from(Error::from(err))
    }
}

/// Delegates to `cim-slo`'s own classifier — the classification
/// source stays in the library; this only lets extractor bodies
/// `?` on `validator::ValidationErrors` directly. The message is
/// the flattened `field: message` summary (see
/// `From<validator::ValidationErrors> for cim_slo::errors::Error`).
impl From<validator::ValidationErrors> for AppError {
    fn from(err: validator::ValidationErrors) -> Self {
        Self::from(Error::from(err))
    }
}

/// Machine-readable wire code returned in the JSON envelope. The
/// wire format is a string of digits — the same format
/// `cim-client` and the TypeScript SDK parse on the receiving
/// end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AppCode {
    /// Catch-all foreign-error wrapper. Opaque to clients.
    Internal,
    /// The requested resource was not found.
    NotFound,
    /// The caller failed to authenticate.
    Unauthorized,
    /// The request payload failed schema-level validation.
    Validates,
    /// The caller is authenticated but not allowed to perform the
    /// requested action.
    Forbidden,
    /// The request was malformed for some other reason.
    BadRequest,
    /// The request conflicts with existing state (duplicate key).
    Conflict,
    /// The caller exhausted a rate limit.
    TooManyRequests,
}

impl AppCode {
    /// Stable wire-format string used by the JSON envelope and
    /// parsed by `cim-client`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Internal => "1010001",
            Self::NotFound => "1010002",
            Self::Unauthorized => "1010003",
            Self::Validates => "1010004",
            Self::Forbidden => "1010005",
            Self::BadRequest => "1010006",
            Self::Conflict => "1010007",
            Self::TooManyRequests => "1010008",
        }
    }
}

impl std::fmt::Display for AppCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        // "对外友好、对内详尽": the middleware `TraceLayer` only
        // records status + latency — the error payload itself is
        // consumed here and would otherwise never reach the logs.
        // Emit one structured record per failed request with the
        // full internal detail (wire code, context, source chain).
        //
        // Routine client failures (4xx) log at WARN so they don't
        // page anyone; server faults (5xx) log at ERROR. (Two
        // branches because `tracing::event!` needs a const level
        // for its static callsite.)
        let record = self.log_record();
        if record.level == tracing::Level::ERROR {
            tracing::error!(
                status_code = record.status_code,
                code = record.code,
                message = %record.message,
                context = ?record.context,
                source = %record.source_chain,
                "request failed"
            );
        } else {
            tracing::warn!(
                status_code = record.status_code,
                code = record.code,
                message = %record.message,
                context = ?record.context,
                source = %record.source_chain,
                "request failed"
            );
        }

        let payload = json!({
            "code": record.code,
            "message": record.message,
        });

        (self.status_code, Json(payload)).into_response()
    }
}

// -----------------------------------------------------------------------------
// Extractor rejection mapping
//
// axum's `Json` / `Query` / `Form` / `Path` extractors fail with
// their own `*Rejection` types, whose default `IntoResponse` is a
// plain-text body. The front-end SDK parser only understands the
// flat `{"code","message"}` envelope, so the `Valid` /
// `ValidPath` wrappers (`crate::valid`) map every rejection
// through `AppError` with the canonical `1010006` code.
// -----------------------------------------------------------------------------

impl From<axum::extract::rejection::JsonRejection> for AppError {
    fn from(err: axum::extract::rejection::JsonRejection) -> Self {
        let status = err.status();
        let message = err.body_text();
        Self::new(status, err)
            .with_code(AppCode::BadRequest.as_str())
            .with_message(message)
    }
}

impl From<axum::extract::rejection::QueryRejection> for AppError {
    fn from(err: axum::extract::rejection::QueryRejection) -> Self {
        let status = err.status();
        let message = err.body_text();
        Self::new(status, err)
            .with_code(AppCode::BadRequest.as_str())
            .with_message(message)
    }
}

impl From<axum::extract::rejection::FormRejection> for AppError {
    fn from(err: axum::extract::rejection::FormRejection) -> Self {
        let status = err.status();
        let message = err.body_text();
        Self::new(status, err)
            .with_code(AppCode::BadRequest.as_str())
            .with_message(message)
    }
}

impl From<axum::extract::rejection::PathRejection> for AppError {
    fn from(err: axum::extract::rejection::PathRejection) -> Self {
        let status = err.status();
        let message = err.body_text();
        Self::new(status, err)
            .with_code(AppCode::BadRequest.as_str())
            .with_message(message)
    }
}

/// Crate-wide `Result` alias for HTTP handlers and extractors.
/// The default error is the [`AppError`] transport adapter; `?`
/// on any `cim_slo::errors::Error` wraps automatically via
/// [`From`].
pub type Result<T, E = AppError> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use validator::Validate;

    use super::*;

    async fn body_json(response: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body is collectable");
        serde_json::from_slice(&bytes).expect("body is valid JSON")
    }

    #[test]
    fn app_code_wire_format_is_stable() {
        assert_eq!(AppCode::Internal.as_str(), "1010001");
        assert_eq!(AppCode::NotFound.as_str(), "1010002");
        assert_eq!(AppCode::Unauthorized.as_str(), "1010003");
        assert_eq!(AppCode::Validates.as_str(), "1010004");
        assert_eq!(AppCode::Forbidden.as_str(), "1010005");
        assert_eq!(AppCode::BadRequest.as_str(), "1010006");
        assert_eq!(AppCode::Internal.to_string(), "1010001");
    }

    #[test]
    fn from_core_error_populates_status_code_message() {
        let err = AppError::from(Error::validation("limit must be > 0"));
        assert_eq!(err.status_code, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(err.code, "1010004");
        assert_eq!(err.message, "validation error: limit must be > 0");
        assert!(err.context.is_empty());
    }

    #[test]
    fn context_populated_for_variant_payloads() {
        // SDK `Api` payload folds into the operator context.
        let app = AppError::from(Error::api(429, "1010003", "expired"));
        assert_eq!(app.context.get("status").map(String::as_str), Some("429"));
        assert_eq!(
            app.context.get("api_code").map(String::as_str),
            Some("1010003")
        );

        let app = AppError::from(Error::Io {
            inner: std::io::Error::other("x"),
        });
        assert_eq!(
            app.context.get("io_kind").map(String::as_str),
            Some("Other")
        );

        let app =
            AppError::from(Error::invalid_range(1, 5, String::from("abc")));
        assert_eq!(
            app.context.get("template").map(String::as_str),
            Some("abc")
        );
    }

    #[test]
    fn builder_methods_are_chainable() {
        let err = AppError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            anyhow::anyhow!("base"),
        )
        .with_code(AppCode::Internal.as_str())
        .with_message("human text")
        .with_context("request_id", "abc-123");
        assert_eq!(err.status_code, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(err.code, "1010001");
        assert_eq!(err.message, "human text");
        assert_eq!(
            err.context.get("request_id").map(String::as_str),
            Some("abc-123")
        );
    }

    #[test]
    fn from_io_error_classifies_by_kind() {
        let err = AppError::from(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "missing",
        ));
        assert_eq!(err.status_code, StatusCode::NOT_FOUND);
        assert_eq!(err.code, "1010002");

        let err = AppError::from(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "no",
        ));
        assert_eq!(err.status_code, StatusCode::FORBIDDEN);
        assert_eq!(err.code, "1010005");

        let err = AppError::from(std::io::Error::other("boom"));
        assert_eq!(err.status_code, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(err.code, "1010001");
    }

    #[test]
    fn from_serde_json_error_maps_to_bad_request() {
        let err = AppError::from(
            serde_json::from_str::<serde_json::Value>("{bad").unwrap_err(),
        );
        assert_eq!(err.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "1010006");
    }

    /// Wire envelope from a typed `NotFound` carries the canonical
    /// `1010002` code and the full Display message.
    #[tokio::test]
    async fn renders_code_and_message_envelope() {
        let response = AppError::from(cim_slo::errors::not_found("user 42"))
            .into_response();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let json = body_json(response).await;
        assert_eq!(json["code"], "1010002");
        assert_eq!(json["message"], "not found: user 42");
    }

    #[tokio::test]
    async fn internal_maps_to_500_and_keeps_source_chain() {
        let response =
            AppError::from(cim_slo::errors::any(std::io::Error::other("boom")))
                .into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let json = body_json(response).await;
        assert_eq!(json["code"], "1010001");
        assert_eq!(json["message"], "internal error: boom");
    }

    #[tokio::test]
    async fn forbidden_and_bad_request_envelopes() {
        let response =
            AppError::from(cim_slo::errors::forbidden("no")).into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response =
            AppError::from(cim_slo::errors::bad_request("no")).into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn validation_errors_flatten_to_envelope() {
        #[derive(validator::Validate)]
        struct Req {
            #[validate(length(min = 5))]
            name: String,
        }
        let errors = Req { name: "ab".into() }.validate().unwrap_err();
        let response = AppError::from(errors).into_response();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let json = body_json(response).await;
        assert_eq!(json["code"], "1010004");
        assert_eq!(json["message"], "validation error: name: length");
    }

    /// 5xx failures log at ERROR carrying the wire code, the message,
    /// the structured context, and the full source chain — the
    /// "对内详尽" half of the contract; the wire envelope stays
    /// minimal.
    ///
    /// Asserted on [`AppError::log_record`] rather than captured
    /// logs: `tracing::warn!` / `error!` consult a global per-callsite
    /// interest cache, and concurrent tests registering other
    /// subscribers can flip it to `never`, dropping the event before
    /// a thread-local capturing subscriber sees it — that race made
    /// the old capture-based test flaky in the full suite.
    #[test]
    fn server_fault_logs_full_detail_at_error_level() {
        let record =
            AppError::from(cim_slo::errors::any(std::io::Error::other("boom")))
                .log_record();
        assert_eq!(record.level, tracing::Level::ERROR);
        assert_eq!(record.status_code, 500);
        assert_eq!(record.code, "1010001");
        assert!(record.message.contains("boom"));
        assert!(
            record.source_chain.contains("Caused by:"),
            "source chain missing: {}",
            record.source_chain
        );
        assert!(
            record.source_chain.contains("0: boom"),
            "inner error missing: {}",
            record.source_chain
        );
    }

    /// Routine 4xx failures log at WARN, not ERROR.
    #[test]
    fn client_failure_logs_at_warn_level() {
        let record =
            AppError::from(cim_slo::errors::not_found("user 42")).log_record();
        assert_eq!(record.level, tracing::Level::WARN);
        assert_eq!(record.status_code, 404);
        assert_eq!(record.code, "1010002");
    }
}
