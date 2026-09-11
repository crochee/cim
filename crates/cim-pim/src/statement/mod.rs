use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use validator::Validate;

use crate::condition::JsonCondition;

#[derive(Debug, Deserialize, Serialize, Validate, Clone, utoipa::ToSchema)]
pub struct Statement {
    pub effect: Effect,
    pub subjects: Vec<String>,
    pub actions: Vec<String>,
    pub resources: Vec<String>,
    pub conditions: Option<HashMap<String, JsonCondition>>,
    #[schema(format = Binary, value_type = String)]
    pub meta: Option<Box<RawValue>>,
}
impl Statement {
    /// Rewrite shell-style glob entries into the matcher's regex form.
    ///
    /// The PDP matcher treats `<…>`-delimited entries as regex bodies
    /// and every bare entry as a literal exact match. A bare `*` or
    /// `users/*` therefore matches nothing but the literal string
    /// itself — a silent foot-gun (the wildcard everyone expects is
    /// `<.*>`). This normalizer converts glob entries into their
    /// regex equivalents: `*` → `<.*>`, `crn:iam:user:*` →
    /// `<crn:iam:user:.*>`. Entries already inside `<…>` and
    /// wildcard-free literals are left untouched.
    pub fn normalize_globs(&mut self) {
        for list in [&mut self.subjects, &mut self.actions, &mut self.resources]
        {
            for entry in list.iter_mut() {
                if let Some(regex) = glob_to_regex(entry) {
                    *entry = regex;
                }
            }
        }
    }
}

/// Convert a glob `entry` to its `<…>` regex form, or `None` when the
/// entry is already a regex body or contains no wildcard.
fn glob_to_regex(entry: &str) -> Option<String> {
    if entry.contains('<') || entry.contains('>') || !entry.contains('*') {
        return None;
    }
    let body = entry
        .split('*')
        .map(regex::escape)
        .collect::<Vec<_>>()
        .join(".*");
    Some(format!("<{body}>"))
}

impl Statement {
    pub fn get_start_delimiter(&self) -> char {
        '<'
    }

    pub fn get_end_delimiter(&self) -> char {
        '>'
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn statement(
        subjects: &[&str],
        actions: &[&str],
        resources: &[&str],
    ) -> Statement {
        Statement {
            effect: Effect::Allow,
            subjects: subjects.iter().map(|s| s.to_string()).collect(),
            actions: actions.iter().map(|s| s.to_string()).collect(),
            resources: resources.iter().map(|s| s.to_string()).collect(),
            conditions: None,
            meta: None,
        }
    }

    #[test]
    fn bare_globs_become_regex_bodies() {
        let mut s = statement(
            &["*"],
            &["read", "list*"],
            &["users/*", "crn:iam:user:*"],
        );
        s.normalize_globs();
        assert_eq!(s.subjects, vec!["<.*>".to_owned()]);
        assert_eq!(
            s.actions,
            vec!["read".to_owned(), "<list.*>".to_owned()],
            "wildcard-free literals stay literal"
        );
        assert_eq!(
            s.resources,
            vec!["<users/.*>".to_owned(), "<crn:iam:user:.*>".to_owned()],
            "globs translate to regex with escaped separators"
        );
    }

    #[test]
    fn regex_entries_and_literals_are_untouched() {
        let mut s = statement(
            &["<.*>", "<sa:\\d+>"],
            &["sts:AssumeRole"],
            &["<crn:iam:(user|group):.*>"],
        );
        let before = s.clone();
        s.normalize_globs();
        assert_eq!(
            (s.subjects, s.actions, s.resources),
            (before.subjects, before.actions, before.resources),
            "no globs present — nothing rewrites"
        );
    }

    #[test]
    fn glob_regex_metacharacters_are_escaped() {
        let mut s = statement(&[], &[], &["a.b*"]);
        s.normalize_globs();
        assert_eq!(
            s.resources,
            vec!["<a\\.b.*>".to_owned()],
            "the literal dot must not become a regex any-char"
        );
    }
}

impl PartialEq for Statement {
    fn eq(&self, other: &Self) -> bool {
        if self.effect == other.effect
            && self.subjects == other.subjects
            && self.actions == other.actions
            && self.resources == other.resources
            && self.conditions == other.conditions
        {
            if let (Some(meta1), Some(meta2)) = (&self.meta, &other.meta) {
                return meta1.get() == meta2.get();
            }
        }
        false
    }
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Clone, utoipa::ToSchema)]
pub enum Effect {
    Allow,
    Deny,
}
