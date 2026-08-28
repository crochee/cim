//! STS surface: session admin (refresh-token + federation sessions),
//! trusted external OIDC providers (federation) and the internal
//! service token endpoint. Token revocation lives on the refresh-token
//! row itself (`revoked_at`) via the session admin DELETE / RFC 7009
//! `/revoke` — there is no separate revocations resource anymore.

pub mod internal;
pub mod oidc_providers;
pub mod sessions;
