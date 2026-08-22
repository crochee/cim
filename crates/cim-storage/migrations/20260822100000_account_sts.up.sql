-- Cloud tenant (account) hierarchy: a3s-style namespace tree.
-- parent_id NULL = root tenant. Policies attached to an account apply
-- to that account and all of its children (downward propagation).
CREATE TABLE `account` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'account id',
    `parent_id` BIGINT(20) UNSIGNED NULL COMMENT 'parent account id, NULL for root tenant',
    `name` VARCHAR(255) NOT NULL COMMENT 'account name',
    `desc` VARCHAR(255) NOT NULL COMMENT 'account description',
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    UNIQUE `idx_name_deleted` (`name`, `deleted`) USING BTREE,
    INDEX `idx_parent_id` (`parent_id`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'tenant account info';

-- STS token revocation: blocks issued tokens by jti until expiration.
CREATE TABLE `revocation` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'revocation id',
    `token_id` VARCHAR(64) NOT NULL COMMENT 'jti of the revoked token',
    `expiration` BIGINT(20) NOT NULL COMMENT 'unix seconds until which the revocation applies',
    `desc` VARCHAR(255) NOT NULL DEFAULT '' COMMENT 'why the token was revoked',
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    INDEX `idx_token_id` (`token_id`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'token revocation info';

-- Backfill: legacy bootstrap accounts were implicit (user.account_id = user.id).
INSERT INTO `account` (`id`, `parent_id`, `name`, `desc`, `created_at`, `updated_at`)
SELECT u.`account_id`, NULL, CONCAT('account-', u.`account_id`), 'migrated implicit account', u.`created_at`, u.`updated_at`
FROM `user` u
WHERE u.`account_id` = u.`id` AND u.`deleted` = 0;
