//! OIDC identity surface.
//!
//! The OP protocol — discovery, authorization code + PKCE, token
//! grants, userinfo — lives in [`provider`]; the browser-facing
//! end-user login ("relying party" side) lives in [`end_user`];
//! access/refresh/id-token issuance lives in [`authorize`].
//!
//! cim is itself an OIDC provider. The OAuth2 client registry was
//! retired: the only relying party is cim's own console/CLI, whose
//! identity in the data model is the self `oidc_provider` row
//! (name = [`protocol::SELF_PROVIDER_NAME`]) registered by the server
//! at startup. The OP protocol storage (auth_request / auth_code /
//! refresh_token / key) is grouped at the bottom of
//! the init schema — see the migration comments.
//!
//! Protocol vocabulary (paths, scopes, grant types, response types,
//! PKCE methods, signing algorithms) lives in [`protocol`] and is the
//! single source of truth shared by the discovery document, the OP
//! router, the end-user login page, and every grant handler.
//!
//! # One surface, one audience
//!
//! The OIDC surface is the **only** authentication boundary —
//! internal callers and external callers authenticate through the
//! same endpoints, and every token they mint carries the same
//! audience — the self provider id, the resource server the API
//! gate protects (RFC 9068 §2):
//!
//! - the in-process cim console goes through `/authorize` →
//!   `/login` → `/token` like any other RP;
//! - service principals (CI/CD jobs, internal microservices)
//!   authenticate against `/token` with `client_credentials`
//!   ([`oidc::protocol::GRANT_TYPE_CLIENT_CREDENTIALS`]);
//! - federated workloads (CI in another cloud, on-prem
//!   integrations) authenticate against `/token` with
//!   `urn:ietf:params:oauth:grant-type:jwt-bearer`
//!   ([`oidc::protocol::GRANT_TYPE_JWT_BEARER`], RFC 7523).
//!
//! There is no `/v1/internal/token` endpoint, no "internal-mode"
//! flag on `/token`, and no privileged bypass on `/userinfo`. The
//! RP-shape of the in-process login (PKCE, single-use auth codes,
//! OIDC `nonce`, `at_hash` on id_tokens, SameSite state cookie on
//! `/login`) is the same one any external RP sees. The single
//! [`authorize::GrantRegistry`] dispatch is how the six grants
//! (authorization_code, refresh_token, client_credentials, password,
//! jwt-bearer, token-exchange) share the same transport — new grants
//! register an impl, not a handler. The token-set issuance they share
//! (access + id `at_hash` pair, rotating refresh session) lives in
//! [`authorize::issue`].
//!
//! # To swap the end-user login
//!
//! Replace the [`end_user`] module: the OP only talks to it through
//! [`end_user::LOGIN_PATH`] and the
//! [`provider::authorize::AuthRequestState`] contract. The in-process
//! `/login` page authenticates against the self 'cim' row only, and
//! the form always posts to cim's own `POST /login/callback`
//! ([`end_user::CALLBACK_PATH`]). External federation providers
//! (the `oidc_provider` rows whose `name` differs from the self
//! 'cim' row) are reached through the `/token` `jwt-bearer` grant,
//! never through the browser login — the password relay to external
//! IdPs was removed (OAuth 2.1 / RFC 9700).
//!
//! # Out of scope (for now)
//!
//! - **Pushed Authorization Requests (PAR, RFC 9126)** — the
//!   `/authorize` endpoint accepts only direct query parameters.
//! - **DPoP (RFC 9449)** — access tokens are bearer-only.
//! - **Dynamic Client Registration (RFC 7591/7592)** — relying
//!   parties are configured out-of-band (the self `oidc_provider`
//!   row, or, for federation, a row registered through the admin
//!   UI).
//! - **Backchannel logout (OIDC Core §5)** — only front-channel
//!   `end_session` is supported today.

pub mod authorize;
pub mod end_user;
pub mod protocol;
pub mod provider;
pub(crate) mod store;
pub mod tokenx;

// Re-export the canonical self-provider name so every consumer in the
// tree (and outside it — `services::bootstrap`,
// `api::authz::oidc_providers`) imports from a single place.
pub use protocol::SELF_PROVIDER_NAME;
