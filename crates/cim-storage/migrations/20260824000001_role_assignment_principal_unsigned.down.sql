-- Revert role_assignment.principal_type to signed TINYINT.
ALTER TABLE `role_assignment`
    MODIFY COLUMN `principal_type` TINYINT(4) NOT NULL COMMENT '1 user 2 group 3 service_account';
