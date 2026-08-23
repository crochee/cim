-- role_assignment.principal_type was created as signed TINYINT in the
-- 20260823000000_role_discipline_sts migration while the Rust decoder
-- reads it as `u8` (sqlx maps u8 to TINYINT UNSIGNED); align the
-- column, mirroring the group_user unsigned fix.
ALTER TABLE `role_assignment`
    MODIFY COLUMN `principal_type` TINYINT(4) UNSIGNED NOT NULL COMMENT '1 user 2 group 3 service_account';
