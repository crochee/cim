//! Authorization management: ABAC policies, roles, role assignments,
//! login-session admin, trusted OIDC providers and the all-in-one
//! `/authz` permission check.

pub mod audit;
pub mod check;
pub mod oidc_providers;
pub mod policies;
pub mod role_assignments;
pub mod role_policy_bindings;
pub mod roles;
pub mod sessions;
