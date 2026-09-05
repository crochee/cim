-- TOTP (RFC 6238) multi-factor authentication.
--
-- Two pieces:
--
--   * `user.mfa_secret` / `user.mfa_enabled` — the enrollment. The
--     secret is a base32 TOTP key (never exposed through the API
--     after enrollment); `mfa_enabled = 1` makes the account require
--     a TOTP code at sign-in (both the browser login flow and the
--     `/token` password grant).
--   * `mfa_pending` — the second-factor challenge table for the
--     browser login flow. When an MFA-enabled user passes the
--     password step, the login callback does NOT mint the auth code:
--     it stores the authenticated identity's claim here (short-lived,
--     TTL-bound) and renders the challenge page. `POST /login/mfa`
--     verifies the code, deletes the row (one-shot — a replayed POST
--     cannot reuse the challenge), then mints the auth code. The
--     cleanup loop purges expired rows, same as `auth_request` /
--     `auth_code`.
ALTER TABLE `user`
    ADD COLUMN `mfa_secret` VARCHAR(64) NULL DEFAULT NULL COMMENT 'TOTP base32 secret; NULL = no enrollment',
    ADD COLUMN `mfa_enabled` TINYINT(1) NOT NULL DEFAULT 0 COMMENT '1 = TOTP required at sign-in' AFTER `mfa_secret`;

CREATE TABLE `mfa_pending` (
    `id` CHAR(36) NOT NULL COMMENT 'mfa_pending ID (uuid)',
    `user_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'authenticated user awaiting the second factor',
    `claim` LONGTEXT NOT NULL COMMENT 'identity claim from the password leg' CHECK (json_valid(`claim`)),
    `state` VARCHAR(255) NOT NULL COMMENT 'auth_request state this challenge belongs to',
    `expiry` BIGINT(20) NOT NULL COMMENT 'unix seconds; cleanup loop purges expired rows',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    PRIMARY KEY (`id`),
    -- The /login/mfa handler loads the challenge by state on every
    -- POST; `expiry` drives the hourly purge.
    INDEX `idx_state` (`state`) USING BTREE,
    INDEX `idx_expiry` (`expiry`) USING BTREE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'TOTP second-factor challenge pending the login code';
