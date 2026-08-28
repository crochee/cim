//! Authorization management: ABAC policies, roles, role assignments and
//! the all-in-one `/authz` permission check.

pub mod audit;
pub mod check;
pub mod policies;
pub mod role_assignments;
pub mod role_policy_bindings;
pub mod roles;
