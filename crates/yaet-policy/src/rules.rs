//! Default Phase-A2 rule set: allow / deny only (no `ask`, no grants yet).
//!
//! Order matters: the first matching rule wins. Everything not matched is
//! allowed by decide()'s default.

use serde_json::json;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
    Ask,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Ask => "ask",
        }
    }

    /// Unknown decisions are treated as deny (fail closed).
    pub fn parse_rule(value: &str) -> Self {
        match value {
            "allow" => Self::Allow,
            "ask" => Self::Ask,
            _ => Self::Deny,
        }
    }

    pub fn default_reason(self) -> &'static str {
        match self {
            Self::Deny => "Denied by policy.",
            Self::Ask => "Requires approval.",
            Self::Allow => "Allowed by policy.",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub id: String,
    pub decision: Decision,
    pub reason: String,
    pub when: serde_json::Value,
    pub source: Option<String>,
}

pub fn default_rules() -> Vec<Rule> {
    let rule = |id: &str, decision: Decision, reason: &str, when: serde_json::Value| Rule {
        id: id.to_string(),
        decision,
        reason: reason.to_string(),
        when,
        source: Some("builtin".to_string()),
    };
    vec![
        rule(
            "deny-exec-dangerous-command",
            Decision::Deny,
            "The command matches the dangerous-command rules.",
            json!({"verb": "exec", "command": "dangerous"}),
        ),
        rule(
            "deny-files-delete",
            Decision::Deny,
            "File deletion is blocked by the execution policy.",
            json!({"verb": "files.delete"}),
        ),
        rule(
            "deny-files-write-outside-local-scope",
            Decision::Deny,
            "Local writes are restricted to the AI download directory.",
            json!({"effect": "write", "scope": "outside-local"}),
        ),
        rule(
            "deny-session-attach-non-terminal",
            Decision::Deny,
            "Only terminal connectors can hold a persistent agent session.",
            json!({"verb": "session.attach", "target": "non-terminal"}),
        ),
        rule(
            "allow-privilege",
            Decision::Allow,
            "Privilege escalation stays allowed until an ask mechanism exists.",
            json!({"effect": "privilege"}),
        ),
    ]
}
