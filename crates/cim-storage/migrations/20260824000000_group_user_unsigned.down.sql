ALTER TABLE `group_user`
    MODIFY COLUMN `group_id` BIGINT(20) NOT NULL COMMENT 'group id',
    MODIFY COLUMN `user_id` BIGINT(20) NOT NULL COMMENT 'user id';
