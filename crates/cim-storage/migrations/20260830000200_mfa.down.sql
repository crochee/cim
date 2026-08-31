DROP TABLE IF EXISTS `mfa_pending`;

ALTER TABLE `user`
    DROP COLUMN `mfa_enabled`,
    DROP COLUMN `mfa_secret`;
