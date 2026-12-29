//! Execution policy for YAET: action model, matcher, decision, grants,
//! versioned policy.json and the single approval queue.
//!
//! This crate is pure logic: it has no Tauri, Electron or filesystem-watcher
//! dependency, so every rule is testable on its own.

pub mod action;
pub mod approval_queue;
pub mod approval_rules;
pub mod check;
pub mod command;
pub mod decide;
pub mod denial;
pub mod grants;
pub mod matcher;
pub mod policy_config;
pub mod rules;

pub use action::{
    assert_origin, create_action, effect_for_verb, entry_verb, verb_for_tool, Action, Effect,
    Origin, PolicyError, Verb, TOOL_VERBS,
};
pub use approval_queue::{
    AbortSignal, ApprovalEvent, ApprovalEventReceiver, ApprovalOutcome, ApprovalQueue,
    ApprovalRequest, PendingView, DEFAULT_MAX_PENDING, DEFAULT_TIMEOUT_MS,
};
pub use approval_rules::{build_approval_rules, requires_approval};
pub use check::{check_policy, create_policy_env, PolicyCheck, PolicyEnv};
pub use command::{
    command_rules_from_json, is_dangerous_command, sanitize_command_rules, CommandRules,
    DEFAULT_DANGEROUS_COMMANDS, DEFAULT_DANGEROUS_PATTERNS,
};
pub use decide::{decide, Verdict};
pub use denial::{approval_denial_result, hint_for, policy_denial_result};
pub use grants::{
    scope_matches, scopes_for_action, Grant, GrantFinder, GrantStore, StaticGrants,
    DEFAULT_GRANT_TTL_MS, POLICY_GRANTS_FILE,
};
pub use matcher::{is_inside_roots, matches};
pub use policy_config::{
    command_rules_for, effective_rules, migrate_safety_rules, normalize_policy, policy_context_for,
    policy_to_json, strict_policy, Policy, PolicyConfigError, PolicyContext, PolicyDefaults,
    PolicyRule, PolicyStore, POLICY_FILE, POLICY_SCHEMA_VERSION,
};
pub use rules::{default_rules, Decision, Rule};
