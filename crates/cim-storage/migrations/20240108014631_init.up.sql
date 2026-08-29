-- cim consolidated init schema.
--
-- This single migration replaces the previous five-step sequence
-- (init / account_sts / role_discipline_sts / group_user_unsigned /
-- role_assignment_principal_unsigned). It captures the lessons from the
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
--
-- The two follow-up migrations that previously tightened the schema
-- (role_assignment.account_id NOT NULL, group_user.account_id +
-- idx_account_deleted) are folded directly into the tables below:
-- `role_assignment.account_id` and `group_user.account_id` are
-- authoritative and NOT NULL from creation.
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
--   The self row's OP discovery metadata (endpoints + supported
--   capability lists, mirroring `OpenIDConfiguration` in
--   `oidc/provider/discovery.rs`) is stored first-class so the
--   `/.well-known/openid-configuration` endpoint serves it straight
--   from the record; `attrs` keeps the full discovery JSON alongside.
--   `login_callback_uri` / `client_id` let an external row act as the
--   browser-login EU: when the user picks the row on the in-process
--   `/login` page, the form's POST handler 302s the browser to
--   `login_callback_uri` (the IdP's authorize / callback endpoint)
--   instead of running the in-process password grant.
--   The end-user login page (end_user.rs) reads this row when
--   rendering. The self row is never bound to a role, so federation
--   resolution skips it by name.
CREATE TABLE `oidc_provider` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'oidc provider id',
    `account_id` BIGINT(20) UNSIGNED NULL COMMENT 'owning account (NULL = platform)',
    `name` VARCHAR(255) NOT NULL COMMENT 'provider name (self row: cim)',
    `issuer` VARCHAR(255) NOT NULL COMMENT 'issuer (iss); for the self row this is the OP discovery issuer',
    `jwks_uri` VARCHAR(255) NULL DEFAULT NULL COMMENT 'override; default from discovery',
    `audience` VARCHAR(255) NULL DEFAULT NULL COMMENT 'expected aud of assertions',
    `login_callback_uri` VARCHAR(2048) NOT NULL DEFAULT '' COMMENT 'login callback URI for the browser-login EU; the `/login` POST handler 302s the browser here when the user picks this row',
    `client_id` VARCHAR(255) NULL DEFAULT NULL COMMENT 'cim relying-party client id registered at the external IdP',
    `authorization_endpoint` VARCHAR(2048) NULL DEFAULT NULL COMMENT 'OP authorization endpoint (self row)',
    `token_endpoint` VARCHAR(2048) NULL DEFAULT NULL COMMENT 'OP token endpoint (self row)',
    `userinfo_endpoint` VARCHAR(2048) NULL DEFAULT NULL COMMENT 'OP userinfo endpoint (self row)',
    `revocation_endpoint` VARCHAR(2048) NULL DEFAULT NULL COMMENT 'OP revocation endpoint (self row)',
    `id_token_signing_alg_values_supported` LONGTEXT NULL CHECK (`id_token_signing_alg_values_supported` IS NULL OR json_valid(`id_token_signing_alg_values_supported`)) COMMENT 'supported id token signing algs (JSON array)',
    `grant_types_supported` LONGTEXT NULL CHECK (`grant_types_supported` IS NULL OR json_valid(`grant_types_supported`)) COMMENT 'supported grant types (JSON array)',
    `subject_types_supported` LONGTEXT NULL CHECK (`subject_types_supported` IS NULL OR json_valid(`subject_types_supported`)) COMMENT 'supported subject types (JSON array)',
    `response_types_supported` LONGTEXT NULL CHECK (`response_types_supported` IS NULL OR json_valid(`response_types_supported`)) COMMENT 'supported response types (JSON array)',
    `scopes_supported` LONGTEXT NULL CHECK (`scopes_supported` IS NULL OR json_valid(`scopes_supported`)) COMMENT 'supported scopes (JSON array)',
    `token_endpoint_auth_methods_supported` LONGTEXT NULL CHECK (`token_endpoint_auth_methods_supported` IS NULL OR json_valid(`token_endpoint_auth_methods_supported`)) COMMENT 'supported token endpoint auth methods (JSON array)',
    `code_challenge_methods_supported` LONGTEXT NULL CHECK (`code_challenge_methods_supported` IS NULL OR json_valid(`code_challenge_methods_supported`)) COMMENT 'supported PKCE code challenge methods (JSON array)',
    `claims_supported` LONGTEXT NULL CHECK (`claims_supported` IS NULL OR json_valid(`claims_supported`)) COMMENT 'supported claims (JSON array)',
    `attrs` LONGTEXT NULL COMMENT 'extra attributes (JSON)' CHECK (`attrs` IS NULL OR json_valid(`attrs`)),
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    UNIQUE KEY `idx_name` (`name`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'trusted external OIDC provider + self provider';

-- 10. STS session (federation temporary credential) ------------------
CREATE TABLE `sts_session` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'sts session id',
    `account_id` BIGINT(20) UNSIGNED NULL COMMENT 'tenant the credentials act in',
    `provider_id` BIGINT(20) UNSIGNED NULL COMMENT 'issuing oidc provider (NULL for direct exchanges)',
    `role_id` BIGINT(20) UNSIGNED NULL COMMENT 'role the session acts through',
    `subject` VARCHAR(255) NOT NULL COMMENT 'external subject (sub claim)',
    `access_key_id` VARCHAR(64) NOT NULL COMMENT 'temporary AccessKeyId',
    `secret_hash` TEXT NOT NULL COMMENT 'argon2 hash of the SecretAccessKey (envelope)',
    `expiry` BIGINT(20) NOT NULL COMMENT 'unix seconds',
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    UNIQUE `idx_access_key_id_deleted` (`access_key_id`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'STS temporary credential session';

-- 11. Audit trail (write-once) ---------------------------------------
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

-- 12. cim as an OIDC provider (self-OP protocol storage) --------------
--   cim is itself an OIDC provider: the console/CLI log in through
--   the OP surface (`/authorize` -> `/login` -> `/callback` -> /token)
--   and the password / refresh grants. The tables below are the
--   protocol storage for that self-OP role — they are written by the
--   OP flows in `oidc/` and have no meaning outside it. There is no
--   separate revocation table: revoking a login session sets
--   `refresh_token.revoked_at` (the refresh grant rejects the row);
--   access tokens carry no server-side kill switch and die at their
--   short expiry.

-- 12.1 auth_request: one row per pending /authorize request. Its
--   `client_id` names the relying party — after the client registry
--   was retired that is the self provider id (name = 'cim').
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
    `claim` LONGTEXT NOT NULL CHECK (json_valid(`claim`)),
    `expiry` BIGINT(20) NOT NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'self-OP auth_request info';

-- 12.2 auth_code: single-use authorization codes minted by the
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
    PRIMARY KEY (`id`)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'self-OP auth_code info';

-- 12.3 refresh_token: rotating refresh credentials. `revoked_at`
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
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'self-OP refresh_token info';

-- 12.4 key: the OP signing keys. The active signing key is read from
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
