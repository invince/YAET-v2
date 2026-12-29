//! Pure decision function: decide(action, rules, env) -> Verdict.
//!
//! Grants are consulted after the rule table on purpose: a grant may relax an
//! `ask` (or a no-match) to `allow`, but it can never turn deny into allow.

use serde_json::{json, Map, Value};

use crate::action::Action;
use crate::check::PolicyEnv;
use crate::grants::Grant;
use crate::matcher::matches;
use crate::rules::{Decision, Rule};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub decision: Decision,
    pub policy_id: String,
    pub reason: String,
}

fn grant_for(action: &Action, env: &PolicyEnv) -> Option<Grant> {
    let finder = env.grant_finder.as_ref()?;
    let mut target = Map::new();
    target.insert("tool".into(), json!(action.tool));
    target.insert("verb".into(), json!(action.verb.as_str()));
    target.insert("effect".into(), json!(action.effect.as_str()));
    if let Some(t) = &action.target {
        target.insert("target".into(), json!(t));
    }
    if let Some(r) = &action.resource {
        target.insert("resource".into(), json!(r));
        target.insert("path".into(), json!(r));
    }
    if let Some(v) = &env.profile_id {
        target.insert("profileId".into(), json!(v));
    }
    if let Some(v) = &env.session_id {
        target.insert("sessionId".into(), json!(v));
    }
    if let Some(v) = &env.tunnel_id {
        target.insert("tunnelId".into(), json!(v));
    }
    if let Some(v) = &env.src_ip {
        target.insert("srcIP".into(), json!(v));
    }
    let target = Value::Object(target);
    finder.find(&target)
}

pub fn decide(action: &Action, rules: &[Rule], env: &PolicyEnv) -> Verdict {
    let mut verdict = Verdict {
        decision: Decision::Allow,
        policy_id: "default-allow".into(),
        reason: "No policy rule matched.".into(),
    };
    for rule in rules {
        if !matches(&rule.when, action, env) {
            continue;
        }
        let decision = match rule.decision {
            Decision::Allow => Decision::Allow,
            Decision::Ask => Decision::Ask,
            Decision::Deny => Decision::Deny,
        };
        verdict = Verdict {
            decision,
            policy_id: if rule.id.is_empty() {
                "unnamed-rule".into()
            } else {
                rule.id.clone()
            },
            reason: if rule.reason.is_empty() {
                decision.default_reason().into()
            } else {
                rule.reason.clone()
            },
        };
        break;
    }

    if verdict.decision == Decision::Deny {
        return verdict;
    }
    if verdict.decision == Decision::Ask {
        if let Some(grant) = grant_for(action, env) {
            return Verdict {
                decision: Decision::Allow,
                policy_id: format!("grant:{}", grant.id),
                reason: format!("Grant {} allows this action.", grant.scope),
            };
        }
    }
    verdict
}
