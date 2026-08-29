-- HA hardening: replica-safe login rate limiting.
--
-- One row per (rate-limit subject, fixed window). The `(subject,
-- window_start)` primary key makes the counter update atomic under the
-- InnoDB row lock, so every replica shares one aggregate allowance
-- (an in-process counter would multiply the budget by the replica
-- count). Windows are bounded by the server's `login_rate_window_secs`
-- config; the server's cleanup loop purges stale windows.

CREATE TABLE `login_attempt` (
    `subject` VARCHAR(255) NOT NULL COMMENT 'rate-limit key: normalized username + client ip',
    `window_start` BIGINT(20) NOT NULL COMMENT 'fixed window start (unix seconds)',
    `count` BIGINT(20) UNSIGNED NOT NULL DEFAULT '0' COMMENT 'attempts recorded in this window',
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT 'create time',
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3) COMMENT 'update time',
    PRIMARY KEY (`subject`, `window_start`)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_general_ci COMMENT = 'replica-safe fixed-window login rate limiter';
