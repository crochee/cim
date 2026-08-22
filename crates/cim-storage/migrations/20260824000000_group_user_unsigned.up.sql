-- group_user.group_id/user_id were created as signed BIGINT in the
-- init migration while every other id column (and the Rust decoders)
-- is unsigned; align them.
ALTER TABLE `group_user`
    MODIFY COLUMN `group_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'group id',
    MODIFY COLUMN `user_id` BIGINT(20) UNSIGNED NOT NULL COMMENT 'user id';
