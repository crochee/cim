-- cim consolidated init schema.
--
-- This single migration replaces the previous five-step sequence
-- (init / account_sts / role_discipline_sts / group_user_unsigned /
-- role_assignment_principal_unsigned) and the three follow-up
-- migrations that tightened it (drop oidc discovery columns, drop
-- `login_callback_uri`, drop `sts_session`) — their effects are folded
-- straight into the tables below. It captures the lessons from the
-- new design blueprint (RFC 6749 + 7523 + OIDC Core, RBAC + ABAC):
--
--   * every new tenant (`account`) bootstraps in one transaction
--     a same-id user, a default role and a role-assignment row that
--     binds that role to the platform admin policy — see
--     `services::identity::create_account`.
--   * principal <-> role edges live on `role_assignment`
--     (USER / GROUP / SERVICE_ACCOUNT / OIDC_PROVIDER = 1/2/3/5) and
--     role <-> policy edges on the dedicated m:n `role_policy_binding`
--     table; the PDP unions every policy attached to a role.
--   * ABAC policy attributes (`condition`) live alongside the binding
--     and are ANDed into the matching statement by the PDP.
--   * The OAuth2 client registry has been retired: cim is itself an
--     OIDC provider, so the relying-party slot that used to be filled
--     by `client` rows is now the self `oidc_provider` row
--     (name = 'cim') registered by the server at startup; the
--     protocol storage that backs cim acting as an OP — `auth_request`,
--     `auth_code`, `refresh_token`, `key` — is
--     grouped in the final section below. Token revocation lives on
--     the refresh token itself (`revoked_at`), not a jti deny list:
--     access tokens die at their own short expiry.
--   * The discovery-derived `oidc_provider` columns (endpoint URLs,
--     supported capability lists, `attrs`) are gone: the self 'cim'
--     row's discovery document is composed from the server config on
--     the fly (`crate::oidc::provider::discovery`), external providers
--     are discovered live from their issuer well-known document
--     (`crates/cim-server/src/oidc/authorize/jwt_bearer.rs`). The stored row
--     carries only the `issuer` plus the RP `client_id`/`client_secret`
--     an external IdP needs. `login_callback_uri` is likewise gone —
--     external rows forward credentials to the token endpoint
--     discovered live, and the self row always posts in-process.
--   * The federation temporary-credential session table
--     (`sts_session`) is gone: RFC 7523 jwt-bearer issues the session
--     JWT directly on the `/token` surface, storing nothing.
--
-- The two follow-up migrations that previously tightened the schema
-- (role_assignment.account_id NOT NULL, group_user.account_id +
-- idx_account_deleted) are folded directly into the tables below:
-- `role_assignment.account_id` and `group_user.account_id` are
-- authoritative and NOT NULL from creation.
--
-- The HA-hardening migration (the replica-safe `login_attempt`
-- rate-limit table) is folded in as section 12 below.
--
-- All ids are snowflake-keyed `BIGINT UNSIGNED` to match the Rust
-- decoders. Soft-delete uses a non-zero `deleted` flag; `idx_deleted`
-- indexes every table for the same reason.
SET NAMES utf8mb4;

-- 1. Tenant / Account --------------------------------------------------
--   Accounts are flat tenant containers: there is no parent/child
--   hierarchy, so no parent_id and no downward policy propagation.
CREATE TABLE `account` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'account id (snowflake)',
    `name` VARCHAR(128) NOT NULL COMMENT 'account display name',
    `desc` VARCHAR(255) NOT NULL DEFAULT '' COMMENT 'account description',
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    UNIQUE `idx_name_deleted` (`name`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'tenant account info';

-- 2. User --------------------------------------------------------------
CREATE TABLE `user` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'user id (snowflake)',
    `account_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'owning tenant account',
    `desc` VARCHAR(255) NOT NULL DEFAULT '' COMMENT 'user description',
    `email` VARCHAR(255) NULL DEFAULT NULL COMMENT 'email address',
    `email_verified` BOOLEAN NULL DEFAULT NULL COMMENT 'email verified flag',
    `name` VARCHAR(255) NULL DEFAULT NULL COMMENT 'given name',
    `given_name` VARCHAR(255) NULL DEFAULT NULL COMMENT 'given name',
    `family_name` VARCHAR(255) NULL DEFAULT NULL COMMENT 'family name',
    `middle_name` VARCHAR(255) NULL DEFAULT NULL COMMENT 'middle name',
    `nickname` VARCHAR(255) NULL DEFAULT NULL COMMENT 'nickname',
    `preferred_username` VARCHAR(255) NULL DEFAULT NULL COMMENT 'preferred username',
    `profile` VARCHAR(255) NULL DEFAULT NULL COMMENT 'profile url',
    `picture` VARCHAR(255) NULL DEFAULT NULL COMMENT 'picture url',
    `website` VARCHAR(255) NULL DEFAULT NULL COMMENT 'website url',
    `gender` VARCHAR(10) NULL DEFAULT NULL COMMENT 'gender',
    `birthday` VARCHAR(255) NULL DEFAULT NULL COMMENT 'birthday',
    `birthdate` VARCHAR(255) NULL DEFAULT NULL COMMENT 'birthdate',
    `zoneinfo` VARCHAR(255) NULL DEFAULT NULL COMMENT 'time zone',
    `locale` VARCHAR(255) NULL DEFAULT NULL COMMENT 'locale',
    `phone_number` VARCHAR(255) NULL DEFAULT NULL COMMENT 'phone number',
    `phone_number_verified` BOOLEAN NULL DEFAULT NULL COMMENT 'phone number verified flag',
    `address` TEXT NULL DEFAULT NULL COMMENT 'address',
    `secret` CHAR(64) NOT NULL DEFAULT '' COMMENT 'password secret (envelope, never plaintext)',
    `password` TEXT NOT NULL COMMENT 'argon2 hash of user password',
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

-- 3. User group --------------------------------------------------------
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
--   Machine callers authenticate with `client_id`/`client_secret`
--   against the argon2 credential envelope below. This replaced the
--   retired OAuth client registry: `client_credentials` grant and
--   `/v1/internal/token` both resolve the subject here.
CREATE TABLE `service_account` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'service account id',
    `account_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'owning tenant account',
    `name` VARCHAR(255) NOT NULL COMMENT 'service name, e.g. inventory-api',
    `desc` VARCHAR(255) NOT NULL DEFAULT '' COMMENT 'description',
    `credential` TEXT NOT NULL COMMENT 'argon2 hash of the client secret (envelope)',
    `credential_version` INT NOT NULL DEFAULT 1 COMMENT 'increments on secret rotation',
    `status` TINYINT(4) NOT NULL DEFAULT 1 COMMENT '1 enabled 0 disabled',
    `attrs` LONGTEXT NULL COMMENT 'subject attributes for ABAC (JSON)' CHECK (`attrs` IS NULL OR json_valid(`attrs`)),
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
    `account_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'owning account',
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
CREATE TABLE `policy` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'policy id',
    `account_id` BIGINT(20) UNSIGNED NULL COMMENT 'account id (NULL = platform-global)',
    `desc` VARCHAR(255) NOT NULL DEFAULT '' COMMENT 'policy description',
    `version` VARCHAR(255) NOT NULL DEFAULT 'v1.0.0' COMMENT 'policy version',
    `statement` LONGTEXT NOT NULL COMMENT 'ABAC statements (JSON)' CHECK (json_valid(`statement`)),
    `attrs` LONGTEXT NULL COMMENT 'policy attributes (JSON)' CHECK (`attrs` IS NULL OR json_valid(`attrs`)),
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'policy info';

-- 8. role_assignment --------------------------------------------------
--   Principal <-> role edges. `principal_type` is USER / GROUP /
--   SERVICE_ACCOUNT / OIDC_PROVIDER (1/2/3/5). `principal_id` is a
--   VARCHAR string id (snowflake decimal or uuid v4) so the same table
--   can carry principals of every type without nullable FK columns.
--   `account_id` is authoritative (derived from the role on write) and
--   keys every tenant-scoped read. The role <-> policy edge lives on its
--   own dedicated `role_policy_binding` table; the PDP still unions
--   every policy row attached to a role into the role's effective
--   statement set.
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
    INDEX `idx_principal` (`principal_type`, `principal_id`, `deleted`) USING BTREE,
    INDEX `idx_account_role` (`account_id`, `role_id`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'principal to role assignment';

-- 8b. role_policy_binding ---------------------------------------------
--   The m:n edge between roles and policies. The PDP loads the
--   statement[] of every policy attached to a role, so a role can
--   carry an arbitrary number of policies and a policy can be reused
--   across roles. `account_id` is denormalised from the role so list
--   queries can stay tenant-scoped without a join; `condition` is
--   honoured at evaluation time, same as `role_assignment.condition`.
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
    INDEX `idx_account_role` (`account_id`, `role_id`, `deleted`) USING BTREE,
    INDEX `idx_policy` (`policy_id`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'role to policy binding (m:n)';

-- 9. OIDC trust registry + self provider -----------------------------
--   External IdPs trusted for RFC 7523 jwt-bearer federation live
--   here (assertions verified against the provider's JWKS, then the
--   mapped role's policy decides). The registry also carries cim's
--   OWN provider row — name = 'cim' — registered by the server at
--   startup (see `services::bootstrap::register_self_provider`).
--   `name` is a global unique key.
--
--   The self row's OP discovery metadata is not stored: the
--   `/.well-known/openid-configuration` endpoint composes it from the
--   server config on the fly (`oidc/provider/discovery.rs`), external
--   providers are discovered live from their issuer well-known
--   document (`oidc/authorize/jwt_bearer.rs`). The stored row carries only
--   the `issuer` plus the RP credentials (`client_id`/`client_secret`)
--   cim holds at an external IdP. The self row is never bound to a
--   role, so federation resolution skips it by name.
CREATE TABLE `oidc_provider` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'oidc provider id',
    `account_id` BIGINT(20) UNSIGNED NULL COMMENT 'owning account (NULL = platform)',
    `name` VARCHAR(255) NOT NULL COMMENT 'provider name (self row: cim)',
    `issuer` VARCHAR(255) NOT NULL COMMENT 'issuer (iss); for the self row this is the OP discovery issuer',
    `audience` VARCHAR(255) NULL DEFAULT NULL COMMENT 'expected aud of assertions',
    `client_id` VARCHAR(255) NULL DEFAULT NULL COMMENT 'cim relying-party client id registered at the external IdP',
    `client_secret` VARCHAR(255) NULL DEFAULT NULL COMMENT 'cim relying-party client secret registered at the external IdP (never derivable from discovery)',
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
    INDEX `idx_category_created` (`category`, `created_at`) USING BTREE,
    INDEX `idx_subject_created` (`subject`, `created_at`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'audit trail (append only)';

-- 11. cim as an OIDC provider (self-OP protocol storage) --------------
--   cim is itself an OIDC provider: the console/CLI log in through
--   the OP surface (`/authorize` -> `/login` -> `/callback` -> /token)
--   and the password / refresh grants. The tables below are the
--   protocol storage for that self-OP role — they are written by the
--   OP flows in `oidc/` and have no meaning outside it. There is no
--   separate revocation table: revoking a login session sets
--   `refresh_token.revoked_at` (the refresh grant rejects the row);
--   access tokens carry no server-side kill switch and die at their
--   short expiry.

-- 11.1 auth_request: one row per pending /authorize request. Its
--   `client_id` names the relying party — after the client registry
--   was retired that is the self provider id (name = 'cim'). The
--   authenticated identity is not stamped here — authentication
--   happens when the /callback finalizer mints the auth_code, so
--   `claim` lives on `auth_code` (11.2), not on the pending request.
CREATE TABLE `auth_request` (
    `id` CHAR(36) NOT NULL COMMENT 'auth_request ID',
    `client_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'self oidc provider id (relying party)',
    `response_types` LONGTEXT NOT NULL CHECK (json_valid(`response_types`)),
    `scopes` LONGTEXT NOT NULL CHECK (json_valid(`scopes`)),
    `redirect_uri` TEXT NOT NULL,
    `code_challenge` TEXT NOT NULL DEFAULT '',
    `code_challenge_method` TEXT NOT NULL DEFAULT '',
    `nonce` TEXT NOT NULL,
    `state` VARCHAR(4096),
    `expiry` BIGINT(20) NOT NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    -- The login callback loads the pending request by `state` on every
    -- POST /login/callback; `/authorize` validates state <= 255 chars,
    -- so a 255-char prefix index serves the equality lookup (and stays
    -- inside InnoDB's 3072-byte key limit). `expiry` drives the hourly
    -- purge of expired requests.
    INDEX `idx_state` (`state`(255)) USING BTREE,
    INDEX `idx_expiry` (`expiry`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'self-OP auth_request info';

-- 11.2 auth_code: single-use authorization codes minted by the
--   /callback finalizer and consumed by the authorization_code grant.
--   `client_id` is the same self provider id as the parent
--   auth_request.
CREATE TABLE `auth_code` (
    `id` CHAR(36) NOT NULL COMMENT 'auth_code ID',
    `client_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'self oidc provider id (relying party)',
    `scopes` LONGTEXT NOT NULL CHECK (json_valid(`scopes`)),
    `nonce` TEXT NOT NULL,
    `redirect_uri` TEXT NOT NULL,
    `code_challenge` TEXT NOT NULL DEFAULT '',
    `code_challenge_method` TEXT NOT NULL DEFAULT '',
    `claim` LONGTEXT NOT NULL CHECK (json_valid(`claim`)),
    `expiry` BIGINT(20) NOT NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    -- Drives the hourly purge of expired (never redeemed) codes.
    INDEX `idx_expiry` (`expiry`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'self-OP auth_code info';

-- 11.3 refresh_token: rotating refresh credentials. `revoked_at`
--   non-NULL means the session was revoked (RFC 7009 /revoke or the
--   session admin DELETE) — the refresh grant rejects such rows.
--   `client_id` is the self provider id, matching the offline session
--   map key below.
CREATE TABLE `refresh_token` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'refresh_token ID',
    `client_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'self oidc provider id (relying party)',
    `scopes` LONGTEXT NOT NULL CHECK (json_valid(`scopes`)),
    `nonce` TEXT NOT NULL,
    `token` TEXT NOT NULL DEFAULT '',
    `obsolete_token` TEXT NOT NULL DEFAULT '',
    `claim` LONGTEXT NOT NULL CHECK (json_valid(`claim`)),
    `last_used_at` DATETIME(3) NOT NULL COMMENT 'last used time',
    `revoked_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'revocation time; NULL = session alive',
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    -- Session admin lists refresh sessions per relying party
    -- (`client_id`, `deleted`); the CAS rotate/revoke/get all key on
    -- the id primary key, so only the list needs this.
    INDEX `idx_client_deleted` (`client_id`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'self-OP refresh_token info';

-- 11.4 key: the OP signing keys. The active signing key is read from
--   this row on every issuance; cim-ops owns the writes (rotation),
--   the server only reads.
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
