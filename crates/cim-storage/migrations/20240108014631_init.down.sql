-- Reverse the consolidated init schema. Order matters: drop children
-- before parents so no FK keeps the dropped tables alive. The platform
-- marker is a generated column (no data) so no drop needed.
DROP TABLE IF EXISTS `password_reset`;
DROP TABLE IF EXISTS `mfa_pending`;
DROP TABLE IF EXISTS `login_attempt`;
DROP TABLE IF EXISTS `key`;
DROP TABLE IF EXISTS `refresh_token`;
DROP TABLE IF EXISTS `auth_code`;
DROP TABLE IF EXISTS `auth_request`;
DROP TABLE IF EXISTS `audit_event`;
DROP TABLE IF EXISTS `oidc_provider`;
DROP TABLE IF EXISTS `role_assignment`;
DROP TABLE IF EXISTS `role_policy_binding`;
DROP TABLE IF EXISTS `policy`;
DROP TABLE IF EXISTS `role`;
DROP TABLE IF EXISTS `service_account`;
DROP TABLE IF EXISTS `group_user`;
DROP TABLE IF EXISTS `group`;
DROP TABLE IF EXISTS `user`;
DROP TABLE IF EXISTS `account`;