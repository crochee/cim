-- Explicit platform-account marker.
--
-- The platform boundary used to be inferred as the lowest account id
-- (the bootstrap account); that heuristic misclassifies tenants once
-- the account table outgrows the bounded page scan, and silently
-- promotes the next-oldest account when the bootstrap account is
-- soft-deleted (privilege escalation). The `platform` flag is the
-- single source of truth instead: set once by the bootstrap path,
-- backfilled here for already-bootstrapped installs by the bootstrap
-- account's conventional name.
ALTER TABLE `account`
    ADD COLUMN `platform` TINYINT(1) NOT NULL DEFAULT 0
    COMMENT 'explicit platform-account marker' AFTER `name`;

UPDATE `account`
SET `platform` = 1
WHERE `name` = 'platform' AND `deleted` = 0;
