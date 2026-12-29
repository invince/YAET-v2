//! Ask rules for the built-in AI path (legacy settings.ai.safetyRules.mode).
//!
//! The queue is a transport, not a policy engine: whether a call needs a human
//! is still a `decision: 'ask'` rule evaluated by policy/matcher.js. This module
//! is the only place that translates the legacy mode into rules.

use serde_json::{json, Value};

use crate::action::{create_action, Effect, Origin, Verb};
use crate::check::{create_policy_env, PolicyEnv};
use crate::command::CommandRules;
use crate::matcher::matches;
use crate::rules::{default_rules, Decision, Rule};

fn deny_always() -> Vec<Rule> {
    default_rules()
        .into_iter()
        .filter(|r| {
            r.id == "deny-files-write-outside-local-scope"
                || r.id == "deny-session-attach-non-terminal"
        })
        .collect()
}

fn allow_privilege() -> Vec<Rule> {
    default_rules()
        .into_iter()
        .filter(|r| r.id == "allow-privilege")
        .collect()
}

fn ask(id: &str, reason: &str, when: Value) -> Rule {
    Rule {
        id: id.into(),
        decision: Decision::Ask,
        reason: reason.into(),
        when,
        source: Some("builtin".into()),
    }
}

pub fn build_approval_rules(mode: &str) -> Vec<Rule> {
    if mode == "off" {
        return default_rules();
    }
    if mode == "always" {
        let mut rules = deny_always();
        rules.push(ask(
            "ask-everything",
            "Every agent action requires approval in this mode.",
            json!({}),
        ));
        return rules;
    }
    let mut rules = vec![ask(
        "ask-dangerous-command",
        "The command matches the dangerous-command rules.",
        json!({"verb": Verb::Exec.as_str(), "command": "dangerous"}),
    )];
    rules.extend(deny_always());
    rules.push(ask(
        "ask-files-delete",
        "This action deletes files.",
        json!({"effect": Effect::Destructive.as_str()}),
    ));
    rules.push(ask(
        "ask-files-write",
        "This action modifies files.",
        json!({"effect": Effect::Write.as_str()}),
    ));
    rules.push(ask(
        "ask-session-attach",
        "This action opens a remote session.",
        json!({"verb": Verb::SessionAttach.as_str()}),
    ));
    rules.push(ask(
        "ask-session-send",
        "This action sends input to a session.",
        json!({"verb": Verb::SessionSend.as_str()}),
    ));
    rules.extend(allow_privilege());
    rules
}

/// Legacy matcher entry used by ApprovalManager's command-analysis API.
pub fn requires_approval(
    tool_name: &str,
    args: &Value,
    command_rules: Option<&CommandRules>,
    env: Option<&PolicyEnv>,
) -> bool {
    let mode = command_rules.map(|r| r.mode.as_str()).unwrap_or("auto");
    if mode == "off" {
        return false;
    }
    if mode == "always" {
        return true;
    }
    let Ok(action) = create_action(tool_name, args, Some(&Origin::new("ai"))) else {
        return false;
    };
    let default_env = if command_rules.is_some() {
        let mut default_env = create_policy_env();
        default_env.command_rules = command_rules.cloned();
        Some(default_env)
    } else {
        None
    };
    let env = env.or(default_env.as_ref());
    let default_env = PolicyEnv::default();
    let env = env.unwrap_or(&default_env);
    build_approval_rules(mode)
        .iter()
        .any(|rule| rule.decision == Decision::Ask && matches(&rule.when, &action, env))
}
