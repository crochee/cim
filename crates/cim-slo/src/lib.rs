pub mod crypto;
pub mod errors;
mod id;
pub mod regexp;

/// Crate-wide `Result` alias. Default error is [`errors::Error`].
pub type Result<T, E = errors::Error> = core::result::Result<T, E>;

pub use id::{is_valid_id, next_id, snowflake_id};
