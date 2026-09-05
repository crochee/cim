//! AND composition of multiple conditions over the same context key.
//!
//! The policy model stores at most one [`JsonCondition`] per context
//! key (`Statement.conditions: HashMap<String, JsonCondition>`), but
//! the storage layer can legally attach MORE than one constraint to
//! the same key: a policy statement's own condition, the
//! `role_assignment.condition` that unlocked the role, and the
//! `role_policy_binding.condition` on the role->policy edge. All of
//! them must hold — conditions are conjunctive (AWS IAM / OPA / Cedar
//! semantics). The storage merge wraps colliding conditions in this
//! `And` node instead of silently dropping one, which is what a
//! key-collision `or_insert` merge used to do.

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::condition::{Condition, JsonCondition};
use crate::req::Request;

/// A list of conditions that must ALL evaluate to true against the
/// same request context value. Wire shape (the `options` payload of a
/// `{"type": "And", "options": [...]}` condition): a JSON array of
/// condition objects.
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct And {
    pub conditions: Vec<JsonCondition>,
}

impl Condition for And {
    fn evaluate(&self, input: Box<RawValue>, req: &Request) -> bool {
        // Fail-closed: a nested condition that fails to parse (or
        // evaluates false) fails the whole conjunction.
        self.conditions.iter().all(|condition| {
            condition
                .into()
                .map(|cond| cond.evaluate(input.clone(), req))
                .unwrap_or(false)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use serde_json::json;

    use super::*;
    use crate::condition::JsonCondition;
    use crate::req::Request;

    fn condition(ty: &str, options: serde_json::Value) -> JsonCondition {
        JsonCondition {
            jtype: ty.to_owned(),
            options: serde_json::value::to_raw_value(&options).unwrap(),
        }
    }

    fn request() -> Request {
        let mut context = HashMap::new();
        context.insert(
            "department".to_owned(),
            serde_json::value::to_raw_value(&"engineering").unwrap(),
        );
        Request {
            resource: "crn:iam:user:1".to_owned(),
            action: "get".to_owned(),
            subject: "1".to_owned(),
            context,
        }
    }

    #[test]
    fn all_conditions_must_hold() {
        // StringCmp options: {"values": [{"equal": true, "value": "engineering"}]}
        let eq = condition(
            "StringCmp",
            json!({"values": [{"equal": true, "ignore_case": false, "value": "engineering"}]}),
        );
        let ne = condition(
            "StringCmp",
            json!({"values": [{"equal": false, "ignore_case": false, "value": "sales"}]}),
        );
        let and = And {
            conditions: vec![eq.clone(), ne.clone()],
        };
        let input = request();
        let env = input.context.get("department").unwrap().clone();
        assert!(and.evaluate(env.clone(), &input));
    }

    #[test]
    fn one_failure_fails_the_conjunction() {
        let eq = condition(
            "StringCmp",
            json!({"values": [{"equal": true, "ignore_case": false, "value": "engineering"}]}),
        );
        let bad = condition(
            "StringCmp",
            json!({"values": [{"equal": true, "ignore_case": false, "value": "sales"}]}),
        );
        let and = And {
            conditions: vec![eq, bad],
        };
        let input = request();
        let env = input.context.get("department").unwrap().clone();
        assert!(!and.evaluate(env, &input));
    }
}
