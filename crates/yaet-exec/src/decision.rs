use serde_json::Value;
use yaet_policy::{create_action, Action, Origin, PolicyEnv, PolicyError, Rule, Verdict};

#[derive(Debug, Clone)]
pub struct DecisionOutcome {
    pub action: Action,
    pub verdict: Verdict,
}

pub fn derive_action(
    tool: &str,
    args: &Value,
    source: Option<&str>,
) -> Result<Action, PolicyError> {
    let origin = Origin::new(source.unwrap_or("unknown"));
    create_action(tool, args, Some(&origin))
}

pub fn decide(
    action: Action,
    rules: Option<&[Rule]>,
    env: Option<&PolicyEnv>,
) -> Result<DecisionOutcome, PolicyError> {
    let default_rules = yaet_policy::default_rules();
    let default_env = PolicyEnv::default();
    let rules = rules.unwrap_or(&default_rules);
    let env = env.unwrap_or(&default_env);
    let verdict = yaet_policy::decide(&action, rules, env);
    Ok(DecisionOutcome { action, verdict })
}

pub const AUDIT_UNAVAILABLE_POLICY_ID: &str = "audit-unavailable";
pub const AUDIT_UNAVAILABLE_REASON: &str =
    "The audit log could not be written for a privilege action.";

pub fn audit_unavailable_verdict() -> Verdict {
    Verdict {
        decision: yaet_policy::Decision::Deny,
        policy_id: AUDIT_UNAVAILABLE_POLICY_ID.into(),
        reason: AUDIT_UNAVAILABLE_REASON.into(),
    }
}

pub fn audit_unavailable(action: &Action, ingress_ok: bool, decision_ok: Option<bool>) -> bool {
    (!ingress_ok || decision_ok == Some(false)) && action.effect == yaet_policy::Effect::Privilege
}
