-- Restores the pre-role-discipline tables (data from policy_role /
-- role_assignment is folded back as type-3 role bindings only; direct
-- user/group attachments are lost — pre-release schema, accepted).
CREATE TABLE `policy_binding` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
    `policy_id` BIGINT(20) NOT NULL COMMENT 'policy id',
    `bindings_type` TINYINT NOT NULL COMMENT 'bindings type 1:user 2:group 3:role',
    `bindings_id` BIGINT(20) NOT NULL COMMENT 'be bindings object id',
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    UNIQUE `idx_policy_id_bindings_type_bindings_id_deleted` (`policy_id`, `bindings_type`, `bindings_id`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'policy binding info';

CREATE TABLE `role_binding` (
    `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
    `role_id` BIGINT(20) NOT NULL COMMENT 'role id',
    `user_type` TINYINT NOT NULL COMMENT 'user type',
    `user_id` VARCHAR(255) NOT NULL COMMENT 'any can use role',
    `deleted` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'soft delete flag',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    `deleted_at` DATETIME(3) NULL DEFAULT NULL COMMENT 'delete time',
    PRIMARY KEY (`id`),
    UNIQUE `idx_role_id_user_type_user_id_deleted` (`role_id`, `user_type`, `user_id`, `deleted`) USING BTREE,
    INDEX `idx_deleted` (`deleted`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'role_binding info';

INSERT INTO `policy_binding` (`policy_id`, `bindings_type`, `bindings_id`)
    SELECT `policy_id`, 3, `role_id` FROM `policy_role` WHERE `deleted` = 0;

INSERT INTO `role_binding` (`role_id`, `user_type`, `user_id`)
    SELECT `role_id`, CASE `principal_type` WHEN 3 THEN 2 ELSE 1 END, `principal_id`
    FROM `role_assignment` WHERE `deleted` = 0 AND `principal_type` <> 2;

DROP TABLE `audit_event`;
DROP TABLE `sts_session`;
DROP TABLE `oidc_provider`;
DROP TABLE `service_account`;
DROP TABLE `role_assignment`;
DROP TABLE `policy_role`;
ALTER TABLE `user` DROP COLUMN `attrs`, DROP COLUMN `status`;
