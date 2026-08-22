-- Role-discipline refactor (permissions attach ONLY to roles) plus the
-- STS/federation surface: service accounts, trusted OIDC providers,
-- federation sessions, audit trail.

-- policies bind to roles (and nothing else)
CREATE TABLE `policy_role` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
    `policy_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'policy id',
    `role_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'role id',
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    UNIQUE `idx_policy_role_deleted` (`policy_id`, `role_id`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'policy to role attachment';

-- roles are assigned to principals (user / group / service account),
-- optionally constrained by attribute conditions
CREATE TABLE `role_assignment` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
    `role_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'role id',
    `principal_type` TINYINT NOT NULL COMMENT '1 user 2 group 3 service_account',
    `principal_id` VARCHAR(255) NOT NULL COMMENT 'user/group/service-account id',
    `condition` LONGTEXT NULL COMMENT 'extra attribute conditions (JSON, ANDed into policy statements)' CHECK (`condition` IS NULL OR json_valid(`condition`)),
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    UNIQUE `idx_role_principal_deleted` (`role_id`, `principal_type`, `principal_id`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'role assignment to a principal';

-- machine identities for internal service-to-service auth
CREATE TABLE `service_account` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
    `account_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'owning tenant account',
    `name` VARCHAR(255) NOT NULL COMMENT 'service name, e.g. inventory-api',
    `desc` VARCHAR(255) NOT NULL DEFAULT '' COMMENT 'description',
    `credential` TEXT NOT NULL COMMENT 'argon2 hash of the client secret',
    `credential_version` INT NOT NULL DEFAULT 1 COMMENT 'increments on secret rotation',
    `status` TINYINT NOT NULL DEFAULT 1 COMMENT '1 enabled 0 disabled',
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    UNIQUE `idx_account_name_deleted` (`account_id`, `name`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'service account (machine identity)';

-- user lifecycle + ABAC subject attributes
ALTER TABLE `user`
    ADD COLUMN `status` TINYINT NOT NULL DEFAULT 1 COMMENT '1 enabled 0 disabled' AFTER `secret`,
    ADD COLUMN `attrs` LONGTEXT NULL COMMENT 'subject attributes for ABAC (JSON)' CHECK (`attrs` IS NULL OR json_valid(`attrs`));

-- trusted external OIDC identity providers (RFC 7523 federation)
CREATE TABLE `oidc_provider` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
    `account_id` BIGINT(20) UNSIGNED NULL COMMENT 'owning account (NULL = platform)',
    `name` VARCHAR(255) NOT NULL COMMENT 'provider name',
    `issuer` VARCHAR(255) NOT NULL COMMENT 'external IdP issuer (iss)',
    `jwks_uri` VARCHAR(255) NULL COMMENT 'override; default from discovery',
    `audience` VARCHAR(255) NULL COMMENT 'expected aud of assertions',
    `trust_policy` LONGTEXT NOT NULL COMMENT 'statements evaluated against assertion claims' CHECK (json_valid(`trust_policy`)),
    `role_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'role granted when the trust policy allows',
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    UNIQUE `idx_name_deleted` (`name`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'trusted external OIDC provider';

-- federation-issued temporary credentials (STS sessions)
CREATE TABLE `sts_session` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
    `account_id` BIGINT(20) UNSIGNED NULL COMMENT 'tenant the credentials act in',
    `provider_id` BIGINT(20) UNSIGNED NULL COMMENT 'issuing oidc provider (NULL for direct exchanges)',
    `role_id` BIGINT(20) UNSIGNED NULL COMMENT 'role the session acts through',
    `subject` VARCHAR(255) NOT NULL COMMENT 'external subject (sub claim)',
    `access_key_id` VARCHAR(64) NOT NULL COMMENT 'temporary AccessKeyId',
    `secret_hash` TEXT NOT NULL COMMENT 'argon2 hash of the SecretAccessKey',
    `expiry` BIGINT(20) NOT NULL COMMENT 'unix seconds',
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    UNIQUE `idx_access_key_id_deleted` (`access_key_id`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'STS temporary credential session';

-- write-once audit trail (no update/delete path in the API)
CREATE TABLE `audit_event` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
    `account_id` BIGINT(20) UNSIGNED NULL COMMENT 'tenant context when known',
    `category` VARCHAR(32) NOT NULL COMMENT 'authn | token | authz | admin',
    `action` VARCHAR(64) NOT NULL COMMENT 'what happened, e.g. password.grant, authz.deny',
    `subject` VARCHAR(255) NOT NULL DEFAULT '' COMMENT 'acting principal',
    `ip` VARCHAR(64) NULL COMMENT 'client ip',
    `detail` LONGTEXT NULL COMMENT 'structured context (JSON)' CHECK (`detail` IS NULL OR json_valid(`detail`)),
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    PRIMARY KEY (`id`),
    INDEX `idx_category_created` (`category`, `created_at`) USING BTREE,
    INDEX `idx_subject_created` (`subject`, `created_at`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'audit trail (append only)';

-- data migration: role-typed policy bindings carry over directly
INSERT INTO `policy_role` (`policy_id`, `role_id`)
    SELECT `policy_id`, `bindings_id` FROM `policy_binding`
    WHERE `bindings_type` = 3 AND `deleted` = 0;

-- direct user/group policy bindings become a dedicated role per binding
INSERT INTO `role` (`account_id`, `name`, `desc`)
    SELECT p.`account_id`, CONCAT('migrated-', pb.`id`), 'migrated direct policy binding'
    FROM `policy_binding` pb JOIN `policy` p ON p.`id` = pb.`policy_id`
    WHERE pb.`bindings_type` IN (1, 2) AND pb.`deleted` = 0;

INSERT INTO `role_assignment` (`role_id`, `principal_type`, `principal_id`)
    SELECT r.`id`, pb.`bindings_type`, pb.`bindings_id`
    FROM `policy_binding` pb
    JOIN `policy` p ON p.`id` = pb.`policy_id`
    JOIN `role` r ON r.`name` = CONCAT('migrated-', pb.`id`) AND r.`deleted` = 0
        AND r.`account_id` <=> p.`account_id`
    WHERE pb.`bindings_type` IN (1, 2) AND pb.`deleted` = 0;

INSERT INTO `policy_role` (`policy_id`, `role_id`)
    SELECT pb.`policy_id`, r.`id`
    FROM `policy_binding` pb
    JOIN `policy` p ON p.`id` = pb.`policy_id`
    JOIN `role` r ON r.`name` = CONCAT('migrated-', pb.`id`) AND r.`deleted` = 0
        AND r.`account_id` <=> p.`account_id`
    WHERE pb.`bindings_type` IN (1, 2) AND pb.`deleted` = 0;

-- legacy role bindings become role assignments (Application -> service_account)
INSERT INTO `role_assignment` (`role_id`, `principal_type`, `principal_id`)
    SELECT `role_id`, CASE `user_type` WHEN 2 THEN 3 ELSE 1 END, `user_id`
    FROM `role_binding` WHERE `deleted` = 0;

DROP TABLE `policy_binding`;
DROP TABLE `role_binding`;
