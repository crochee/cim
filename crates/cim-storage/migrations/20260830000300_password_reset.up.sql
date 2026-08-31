-- One-time password-reset / invitation tokens.
--
-- Self-service password recovery (`POST /apis/v1/password-reset`) and
-- admin-invited users (`POST /apis/v1/users` with `invite: true`) both
-- mint a row here. The client is handed a random uuid v4 code; only
-- its SHA-256 hex digest is stored (`token_hash`), so a database leak
-- never yields a usable code (same discipline as `refresh_token`).
-- Rows are single-use: the confirm endpoint claims them with an atomic
-- `consumed_at` stamp, and the cleanup loop purges expired rows plus
-- consumed rows past the retention window.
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
