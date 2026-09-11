-- cim consolidated init schema.
--
-- This single migration replaces the previously-incremented sequence
-- (init / platform_flag / mfa / password_reset / oidc_provider_policy_id)
-- whose effects are folded straight into the tables below. It captures
-- the lessons from the design blueprint (RFC 6749 + 7523 + OIDC
-- Core, RBAC + ABAC):
--
--   * every new tenant (`account`) bootstraps in one transaction a
--     same-id user, a default role and a role-assignment row that binds
--     that role to the platform admin policy — see
--     `services::identity::create_account`.
--   * principal <-> role edges live on `role_assignment`
--     (USER / GROUP / SERVICE_ACCOUNT / OIDC_PROVIDER = 1/2/3/5) and
--     role <-> policy edges on the dedicated m:n `role_policy_binding`
--     table; the PDP unions every policy attached to a role.
--   * ABAC subject attributes (`user.attrs`) flow through the PDP
--     context; policy attributes do not (dropped — no consumer).
--   * cim is itself an OIDC provider, so the relying-party slot is
--     the self `oidc_provider` row (name = 'cim') registered by the
--     server at startup; the protocol storage that backs cim acting
--     as an OP — `auth_request`, `auth_code`, `refresh_token`, `key` —
--     is grouped in the self-OP section below. Token revocation lives
--     on the refresh token itself (`revoked_at`), not a jti deny list:
--     access tokens die at their own short expiry.
--   * OIDC federation (RFC 7523): a provider row carries **trust
--     metadata only** (issuer, audience). The trust gate — "whose
--     assertions may assume this role" — lives on the role's policy
--     set, conventionally authored as a `policy` row whose `desc`
--     is `"<provider.name>:policy"` and that is bound to the same
--     role the provider is assigned to. This matches the AWS IAM
--     IdP-trust / Okta app sign-on / SAML RP-metadata model: trust
--     lives on the consumer, not the issuer.
--   * `login_callback_uri` is gone — the password-grant relay to
--     external IdPs was removed (OAuth 2 / RFC 9700 deprecate ROPC):
--     federation is the only flow external rows serve, and the self
--     row always authenticates in-process.
--   * The federation temporary-credential session table (`sts_session`)
--     is gone: RFC 7523 jwt-bearer issues the session JWT directly on
--     the `/token` surface, storing nothing.
--
-- All ids are snowflake-keyed `BIGINT UNSIGNED` to match the Rust
-- decoders. Soft-delete uses a non-zero `deleted` flag; `idx_deleted`
-- indexes every table for the same reason. TEXT fields are kept
-- TEXT only where the value can genuinely exceed InnoDB's 767-byte
-- inline cutoff (large JSON / RSA keys / refresh secret envelopes);
-- the rest are VARCHAR sized to the OIDC spec so they index cleanly
-- and stay on the row.
--
-- Migration consolidation note: this single file supersedes the prior
-- five-version sequence. For an existing install that recorded the
-- old versions in `_cim_migrations` with their old checksums, drop
-- the bookkeeping table (`DROP TABLE _cim_migrations;`) and restart
-- — sqlx rebuilds it from this one file on next boot. Fresh-deploy
-- safe.
SET NAMES utf8mb4;

-- 1. Tenant / Account --------------------------------------------------
--   Accounts are flat tenant containers: no parent/child hierarchy, so
--   no parent_id and no downward policy propagation.
--   `platform` marks the bootstrap account and is written by the very
--   INSERT that creates it (`services::bootstrap::create_user`) — one
--   statement, no follow-up UPDATE, and never derived from the account
--   `name` (a rename must not move the authorization boundary). The
--   update path deliberately cannot write it, so a tenant can never
--   promote itself.
CREATE TABLE `account` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'account id (snowflake)',
    `name` VARCHAR(128) NOT NULL COMMENT 'account display name',
    `desc` VARCHAR(255) NOT NULL DEFAULT '' COMMENT 'account description',
    `platform` TINYINT(1) NOT NULL DEFAULT 0 COMMENT '1 only for the bootstrap platform account; written by the bootstrap insert, never by the update path',
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    UNIQUE `idx_name_deleted` (`name`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'tenant account info';

-- 2. User --------------------------------------------------------------
--   `user.attrs` carries the ABAC subject attributes the PDP reads via
--   `user.*` context keys. `mfa_*` columns come from the former
--   20260830000200_mfa migration: `mfa_secret` is the base32 enrollment
--   (NULL = no enrollment), `mfa_enabled = 1` forces TOTP at sign-in.
CREATE TABLE `user` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'user id (snowflake)',
    `account_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'owning tenant account',
    `desc` VARCHAR(255) NOT NULL DEFAULT '' COMMENT 'user description',
    `email` VARCHAR(255) NULL DEFAULT NULL COMMENT 'email address',
    `email_verified` BOOLEAN NULL DEFAULT NULL COMMENT 'email verified flag',
    `name` VARCHAR(255) NULL DEFAULT NULL COMMENT 'given name',
    `given_name` VARCHAR(255) NULL DEFAULT NULL COMMENT 'given name',
    `family_name` VARCHAR(255) NULL DEFAULT NULL COMMENT 'family name',
    `preferred_username` VARCHAR(255) NULL DEFAULT NULL COMMENT 'preferred username',
    `picture` VARCHAR(255) NULL DEFAULT NULL COMMENT 'picture url',
    `locale` VARCHAR(255) NULL DEFAULT NULL COMMENT 'locale',
    `phone_number` VARCHAR(255) NULL DEFAULT NULL COMMENT 'phone number',
    `phone_number_verified` BOOLEAN NULL DEFAULT NULL COMMENT 'phone number verified flag',
    `address` TEXT NULL DEFAULT NULL COMMENT 'address',
    `credential` TEXT NOT NULL COMMENT 'argon2 PHC envelope (self-contained salt + hash)',
    `mfa_secret` VARCHAR(64) NULL DEFAULT NULL COMMENT 'TOTP base32 secret; NULL = no enrollment',
    `mfa_enabled` TINYINT(1) NOT NULL DEFAULT 0 COMMENT '1 = TOTP required at sign-in',
    `status` TINYINT(4) NOT NULL DEFAULT 1 COMMENT '1 enabled 0 disabled',
    `attrs` LONGTEXT NULL COMMENT 'subject attributes for ABAC (JSON)' CHECK (`attrs` IS NULL OR json_valid(`attrs`)),
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    UNIQUE `idx_account_id_email_deleted` (`account_id`, `email`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'user info';

-- 3. Group -------------------------------------------------------------
CREATE TABLE `group` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'group id',
    `account_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'owning account',
    `name` VARCHAR(255) NOT NULL COMMENT 'user_group name',
    `desc` VARCHAR(255) NOT NULL DEFAULT '' COMMENT 'user_group description',
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    UNIQUE `idx_account_id_name_deleted` (`account_id`, `name`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'group info';

-- 4. User <-> Group pivot ---------------------------------------------
--   `account_id` is denormalised from `group` and authoritative: it is
--   set on write and indexed for tenant-scoped lists.
CREATE TABLE `group_user` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'group_user id',
    `group_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'group id',
    `user_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'user id',
    `account_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'owning account (authoritative — derived from group on write)',
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    UNIQUE `idx_group_id_user_id_deleted` (`group_id`, `user_id`, `deleted`) USING BTREE,
    INDEX `idx_account_deleted` (`account_id`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'group_user info';

-- 5. Service account (machine credentials) ----------------------------
--   No `attrs` column — kept empty by design, subject attributes for
--   machine identities are not consumed yet.
CREATE TABLE `service_account` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'service account id',
    `account_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'owning tenant account',
    `name` VARCHAR(255) NOT NULL COMMENT 'service name, e.g. inventory-api',
    `desc` VARCHAR(255) NOT NULL DEFAULT '' COMMENT 'description',
    `credential` TEXT NOT NULL COMMENT 'argon2 hash of the client secret (envelope)',
    `credential_version` INT NOT NULL DEFAULT 1 COMMENT 'increments on secret rotation',
    `status` TINYINT(4) NOT NULL DEFAULT 1 COMMENT '1 enabled 0 disabled',
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    UNIQUE `idx_account_id_name_deleted` (`account_id`, `name`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'service account info';

-- 6. Role (RBAC skeleton) ---------------------------------------------
CREATE TABLE `role` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'role id',
    `account_id` BIGINT(20) UNSIGNED NULL COMMENT 'owning account (NULL = platform-global, visible to every account)',
    `name` VARCHAR(255) NOT NULL COMMENT 'role name',
    `desc` VARCHAR(255) NOT NULL DEFAULT '' COMMENT 'role description',
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    UNIQUE `idx_account_id_name_deleted` (`account_id`, `name`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'role info';

-- 7. Policy (ABAC JSON) -----------------------------------------------
--   No `attrs` column — the PDP only reads `user.*` (subject attrs);
--   policy metadata has no consumer in this codebase.
CREATE TABLE `policy` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'policy id',
    `account_id` BIGINT(20) UNSIGNED NULL COMMENT 'account id (NULL = platform-global)',
    `desc` VARCHAR(255) NOT NULL DEFAULT '' COMMENT 'policy description',
    `statement` LONGTEXT NOT NULL COMMENT 'ABAC statements (JSON)' CHECK (json_valid(`statement`)),
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    -- Tenant-scoped list scans (`WHERE account_id IS NULL OR account_id = ?`)
    -- were previously a full table scan; this index keeps the count small.
    INDEX `idx_account_deleted` (`account_id`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'policy info';

-- 8. role_assignment --------------------------------------------------
--   Principal <-> role edges. `principal_type` is USER / GROUP /
--   SERVICE_ACCOUNT / OIDC_PROVIDER (1/2/3/5). `principal_id` is a
--   VARCHAR so the same table carries principals of every type without
--   nullable FK columns. `account_id` is authoritative (derived from
--   the role on write) and keys every tenant-scoped read.
CREATE TABLE `role_assignment` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'assignment id',
    `account_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'owning account (authoritative — derived from role on write)',
    `role_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'role id',
    `principal_type` TINYINT(4) UNSIGNED NOT NULL COMMENT '1 user 2 group 3 service_account 5 oidc_provider',
    `principal_id` VARCHAR(64) NOT NULL COMMENT 'user / group / sa / oidc provider id',
    `condition` LONGTEXT NULL COMMENT 'optional ABAC condition JSON ANDed into statements' CHECK (`condition` IS NULL OR json_valid(`condition`)),
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    UNIQUE `idx_role_principal_deleted` (`role_id`, `principal_type`, `principal_id`, `deleted`) USING BTREE,
    INDEX `idx_account_role` (`account_id`, `role_id`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'principal to role assignment';

-- 8b. role_policy_binding ---------------------------------------------
CREATE TABLE `role_policy_binding` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'binding id',
    `account_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'owning account (denormalised from role)',
    `role_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'role id',
    `policy_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'policy id',
    `condition` LONGTEXT NULL COMMENT 'optional ABAC condition JSON ANDed into statements' CHECK (`condition` IS NULL OR json_valid(`condition`)),
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    UNIQUE `idx_role_policy_deleted` (`role_id`, `policy_id`, `deleted`) USING BTREE,
    INDEX `idx_policy` (`policy_id`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'role to policy binding (m:n)';
-- 9. OIDC trust registry + self provider -----------------------------
--   trust / Okta app sign-on / SAML RP-metadata model: trust lives on
--   the consumer, not the issuer.

CREATE TABLE `oidc_provider` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'oidc provider id',
    `account_id` BIGINT(20) UNSIGNED NULL COMMENT 'owning account (NULL = platform)',
    `name` VARCHAR(255) NOT NULL COMMENT 'provider name (self row: cim)',
    `issuer` VARCHAR(255) NOT NULL COMMENT 'issuer (iss); for the self row this is the OP discovery issuer',
    `audience` VARCHAR(255) NULL DEFAULT NULL COMMENT 'expected aud of assertions',
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    UNIQUE KEY `idx_name` (`name`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'trusted external OIDC provider + self provider';

-- 10. Audit trail (write-once) ---------------------------------------
CREATE TABLE `audit_event` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'audit event id',
    `account_id` BIGINT(20) UNSIGNED NULL COMMENT 'tenant context when known',
    `category` VARCHAR(32) NOT NULL COMMENT 'authn | token | authz | admin',
    `action` VARCHAR(64) NOT NULL COMMENT 'what happened, e.g. password.grant, authz.deny',
    `subject` VARCHAR(255) NOT NULL DEFAULT '' COMMENT 'acting principal',
    `ip` VARCHAR(64) NULL DEFAULT NULL COMMENT 'client ip',
    `detail` LONGTEXT NULL COMMENT 'structured context (JSON)' CHECK (`detail` IS NULL OR json_valid(`detail`)),
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'event time',
    PRIMARY KEY (`id`),
    -- Tenant-scoped trail paging (`WHERE account_id = ?` keyset by id)
    -- and subject attribution over time.
    INDEX `idx_account_id` (`account_id`, `id`) USING BTREE,
    INDEX `idx_category_created` (`category`, `created_at`) USING BTREE,
    INDEX `idx_subject_created` (`subject`, `created_at`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'audit trail (append only)';

-- 11. cim as an OIDC provider (self-OP protocol storage) --------------
--   OP-side state for the self row's own authorization_code /
--   refresh_token / signing-key flows. OIDC field lengths are sized
--   to the spec (state 255 per /authorize validation, code_challenge
--   128 to fit SHA256-base64url with margin, redirect_uri 2048 per
--   the URL spec, nonce 255 per OIDC) so they index cleanly and stay
--   on the row. Token revocation lives on `refresh_token.revoked_at`;
--   access tokens die at their own short expiry.

-- 11.1 auth_request: one row per pending /authorize request. Its
--   `client_id` names the relying party — after the client registry
--   was retired that is the self provider id (name = 'cim'). The
--   authenticated identity is not stamped here — authentication
--   happens when the /callback finalizer mints the auth_code, so
--   `claim` lives on `auth_code` (11.2), not on the pending request.
CREATE TABLE `auth_request` (
    `id` CHAR(36) NOT NULL COMMENT 'auth_request ID',
    `client_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'self oidc provider id (relying party)',
    `scopes` LONGTEXT NOT NULL CHECK (json_valid(`scopes`)),
    `redirect_uri` VARCHAR(2048) NOT NULL COMMENT 'per OIDC redirect_uri (max URL spec)',
    `code_challenge` VARCHAR(128) NOT NULL DEFAULT '' COMMENT 'PKCE challenge (SHA256-base64url = 43 chars)',
    `code_challenge_method` VARCHAR(16) NOT NULL DEFAULT '' COMMENT 'plain | S256',
    `nonce` VARCHAR(255) NOT NULL COMMENT 'OIDC nonce',
    `state` VARCHAR(255) NOT NULL COMMENT '/authorize validates state <= 255 chars',
    `expiry` BIGINT(20) NOT NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    -- `state` equality lookup on every POST /login/callback; a full
    -- VARCHAR index fits within InnoDB's 3072-byte key limit.
    INDEX `idx_state` (`state`) USING BTREE,
    INDEX `idx_expiry` (`expiry`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'self-OP auth_request info';

-- 11.2 auth_code: single-use authorization codes minted by the
--   /callback finalizer and consumed by the authorization_code grant.
CREATE TABLE `auth_code` (
    `id` CHAR(36) NOT NULL COMMENT 'auth_code ID',
    `client_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'self oidc provider id (relying party)',
    `scopes` LONGTEXT NOT NULL CHECK (json_valid(`scopes`)),
    `nonce` VARCHAR(255) NOT NULL COMMENT 'OIDC nonce',
    `redirect_uri` VARCHAR(2048) NOT NULL,
    `code_challenge` VARCHAR(128) NOT NULL DEFAULT '',
    `code_challenge_method` VARCHAR(16) NOT NULL DEFAULT '',
    `claim` LONGTEXT NOT NULL CHECK (json_valid(`claim`)),
    `expiry` BIGINT(20) NOT NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    INDEX `idx_expiry` (`expiry`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'self-OP auth_code info';

-- 11.3 refresh_token: rotating refresh credentials. `revoked_at`
--   non-NULL means the session was revoked (RFC 7009 /revoke or the
--   session admin DELETE) — the refresh grant rejects such rows.
--   `client_id` is the self provider id. `token` and `obsolete_token`
--   are TEXT (uuid v4 fits but TEXT leaves headroom for future
--   formats; never queried by prefix so indexability is irrelevant).
CREATE TABLE `refresh_token` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'refresh_token ID',
    `client_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'self oidc provider id (relying party)',
    `scopes` LONGTEXT NOT NULL CHECK (json_valid(`scopes`)),
    `nonce` VARCHAR(255) NOT NULL COMMENT 'OIDC nonce',
    `token` TEXT NOT NULL DEFAULT '' COMMENT 'live refresh credential',
    `obsolete_token` TEXT NOT NULL DEFAULT '' COMMENT 'previously live token, accepted within the reuse window',
    `claim` LONGTEXT NOT NULL CHECK (json_valid(`claim`)),
    `last_used_at` DATETIME(3) NOT NULL COMMENT 'last used time',
    `revoked_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'revocation time; NULL = session alive',
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    INDEX `idx_client_deleted` (`client_id`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'self-OP refresh_token info';

-- 11.4 key: the OP signing keys. The active signing key is read from
--   this row on every issuance; the in-process rotator owns the
--   writes (6h cadence, 24h verification grace — see
--   `services::key::spawn_key_rotation`).
CREATE TABLE `key` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'key ID',
    `verification_keys` LONGTEXT NOT NULL CHECK (json_valid(`verification_keys`)),
    `signing_key` LONGTEXT NOT NULL CHECK (json_valid(`signing_key`)),
    `signing_key_pub` LONGTEXT NOT NULL CHECK (json_valid(`signing_key_pub`)),
    `next_rotation` BIGINT(20) UNSIGNED NOT NULL,
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'self-OP signing keys';

-- 12. Replica-safe login rate limiter (HA hardening) ----------------
--   One row per (rate-limit subject, fixed window). The `(subject,
--   window_start)` primary key makes the counter update atomic under
--   the InnoDB row lock, so every replica shares one aggregate
--   allowance (an in-process counter would multiply the budget by the
--   replica count). Windows are bounded by the server's
--   `login_rate_window_secs` config; the server's cleanup loop purges
--   stale windows.
CREATE TABLE `login_attempt` (
    `subject` VARCHAR(255) NOT NULL COMMENT 'rate-limit key: normalized username + client ip',
    `window_start` BIGINT(20) NOT NULL COMMENT 'fixed window start (unix seconds)',
    `count` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'attempts recorded in this window',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    PRIMARY KEY (`subject`, `window_start`)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'replica-safe fixed-window login rate limiter';

-- 13. TOTP second-factor challenge (folded in from the former
--   20260830000200_mfa migration). When an MFA-enabled user passes
--   the password step, the login callback does NOT mint the auth code:
--   it stores the authenticated identity's claim here (short-lived,
--   TTL-bound) and renders the challenge page. `POST /login/mfa`
--   verifies the code, deletes the row (one-shot — a replayed POST
--   cannot reuse the challenge), then mints the auth code.
CREATE TABLE `mfa_pending` (
    `id` CHAR(36) NOT NULL COMMENT 'mfa_pending ID (uuid)',
    `user_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'authenticated user awaiting the second factor',
    `claim` LONGTEXT NOT NULL COMMENT 'identity claim from the password leg' CHECK (json_valid(`claim`)),
    `state` VARCHAR(255) NOT NULL COMMENT 'auth_request state this challenge belongs to',
    `expiry` BIGINT(20) NOT NULL COMMENT 'unix seconds; cleanup loop purges expired rows',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    PRIMARY KEY (`id`),
    INDEX `idx_state` (`state`) USING BTREE,
    INDEX `idx_expiry` (`expiry`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'TOTP second-factor challenge pending the login code';

-- 14. One-time password-reset / invitation tokens (folded in from
--   the former 20260830000300_password_reset migration). Self-service
--   password recovery (`POST /apis/v1/password-reset`) and
--   admin-invited users (`POST /apis/v1/users` with `invite: true`)
--   both mint a row here. The client is handed a random uuid v4 code;
--   only its SHA-256 hex digest is stored, so a database leak never
--   yields a usable code (same discipline as `refresh_token`). Rows
--   are single-use: the confirm endpoint claims them with an atomic
--   `consumed_at` stamp, and the cleanup loop purges expired rows.
CREATE TABLE `password_reset` (
    `id` CHAR(36) NOT NULL COMMENT 'uuid v4',
    `user_id` BIGINT(20) UNSIGNED NOT NULL,
    `purpose` VARCHAR(16) NOT NULL COMMENT 'reset | invite',
    `token_hash` CHAR(64) NOT NULL COMMENT 'sha256 hex of the one-time code',
    `expiry` BIGINT(20) NOT NULL COMMENT 'unix seconds',
    `consumed_at` DATETIME(3) NULL DEFAULT NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (`id`),
    INDEX `idx_user` (`user_id`),
    INDEX `idx_expiry` (`expiry`)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'one-time password-reset / invite tokens';