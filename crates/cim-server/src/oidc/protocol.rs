//! OIDC/OAuth2 protocol vocabulary — single source of truth shared by
//! the OP router, the discovery document, the end-user login page, and
//! every grant handler. Centralising the strings here keeps the
//! `/.well-known/openid-configuration` document, the route table, and
//! the grant-type dispatch in lock-step: a rename or addition touches
//! exactly one place and `make clippy` flags the drift.

/// Name of the self-registered `oidc_provider` row that represents cim
/// acting as its own OIDC provider (see
/// `services::bootstrap::register_self_provider`). The OP's own
/// discovery document is composed from the server config at request
/// time (`crate::oidc::provider::discovery`), never stored on the row.
pub const SELF_PROVIDER_NAME: &str = "cim";

// ---- endpoints (paths under the OP issuer) ----------------------------

/// `/.well-known/openid-configuration`
pub const DISCOVERY_PATH: &str = "/.well-known/openid-configuration";
/// `/authorize`
pub const AUTHORIZE_PATH: &str = "/authorize";
/// `/token` — every OAuth grant (`authorization_code`, `refresh_token`,
/// `client_credentials`, `urn:ietf:params:oauth:grant-type:jwt-bearer`)
/// is served from here.
pub const TOKEN_PATH: &str = "/token";
/// `/jwks`
pub const JWKS_PATH: &str = "/jwks";
/// `/userinfo`
pub const USERINFO_PATH: &str = "/userinfo";
/// `/revoke` (RFC 7009)
pub const REVOKE_PATH: &str = "/revoke";
/// `/introspect` (RFC 7662)
pub const INTROSPECT_PATH: &str = "/introspect";
/// `/end_session` (OIDC Core §5 RP-Initiated Logout)
pub const END_SESSION_PATH: &str = "/end_session";

// ---- scopes ------------------------------------------------------------

pub const SCOPE_OPENID: &str = "openid";
pub const SCOPE_PROFILE: &str = "profile";
pub const SCOPE_EMAIL: &str = "email";
pub const SCOPE_PHONE: &str = "phone";
pub const SCOPE_ADDRESS: &str = "address";
pub const SCOPE_GROUPS: &str = "groups";
pub const SCOPE_OFFLINE_ACCESS: &str = "offline_access";
pub const SCOPE_FEDERATED_ID: &str = "federated:id";

// ---- grant types -------------------------------------------------------

pub const GRANT_TYPE_AUTHORIZATION_CODE: &str = "authorization_code";
pub const GRANT_TYPE_REFRESH_TOKEN: &str = "refresh_token";
pub const GRANT_TYPE_CLIENT_CREDENTIALS: &str = "client_credentials";
pub const GRANT_TYPE_PASSWORD: &str = "password";
/// RFC 7523 assertion grant (federation, `AssumeRoleWithOIDC`).
pub const GRANT_TYPE_JWT_BEARER: &str =
    "urn:ietf:params:oauth:grant-type:jwt-bearer";
/// RFC 8693 token-exchange grant (cross-account `AssumeRole`).
pub const GRANT_TYPE_TOKEN_EXCHANGE: &str =
    "urn:ietf:params:oauth:grant-type:token-exchange";

// ---- token types (RFC 8693 §2.1) --------------------------------------

/// The only token type the OP accepts as a subject / issues as a
/// result of a token exchange.
pub const TOKEN_TYPE_ACCESS_TOKEN: &str =
    "urn:ietf:params:oauth:token-type:access_token";

// ---- PDP actions -------------------------------------------------------

/// The action a role's policy statement must Allow for a subject to
/// assume the role through the token-exchange grant.
pub const ACTION_ASSUME_ROLE: &str = "sts:AssumeRole";

// ---- response types ----------------------------------------------------

pub const RESPONSE_TYPE_CODE: &str = "code";

// ---- PKCE --------------------------------------------------------------

pub const CODE_CHALLENGE_METHOD_PLAIN: &str = "plain";
pub const CODE_CHALLENGE_METHOD_S256: &str = "S256";

// ---- signing & token-endpoint auth -------------------------------------

pub const SIGNING_ALG_RS256: &str = "RS256";
pub const TOKEN_AUTH_CLIENT_SECRET_POST: &str = "client_secret_post";
pub const TOKEN_AUTH_CLIENT_SECRET_BASIC: &str = "client_secret_basic";
pub const TOKEN_AUTH_NONE: &str = "none";

// ---- revocation hints (RFC 7009) ---------------------------------------

pub const REVOKE_HINT_ACCESS_TOKEN: &str = "access_token";
pub const REVOKE_HINT_REFRESH_TOKEN: &str = "refresh_token";
