//! Declarative policy configuration (`policy.json`).
//!
//! Builtin rules are the factory floor. A file entry with source "builtin" may
//! only override that rule's decision; it cannot delete the rule. User rules
//! are appended after the builtin table.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::action::{Action, Verb};
use crate::check::PolicyEnv;
use crate::command::{sanitize_command_rules, CommandRules};
use crate::rules::{default_rules, Decision, Rule};

pub const POLICY_FILE: &str = "policy.json";
pub const POLICY_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyConfigError {
    pub message: String,
    pub code: &'static str,
}

impl PolicyConfigError {
    pub fn new(message: impl Into<String>, code: &'static str) -> Self {
        Self {
            message: message.into(),
            code,
        }
    }
}

impl std::fmt::Display for PolicyConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for PolicyConfigError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDefaults {
    pub headless: String,
    pub ui: String,
    pub grant_ttl_ms: i64,
    pub audit_retention_days: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PolicyRule {
    pub id: String,
    pub source: String,
    pub since: i64,
    pub when: Value,
    pub decision: Decision,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Policy {
    pub schema_version: u32,
    pub defaults: PolicyDefaults,
    pub acknowledge_risk: bool,
    pub rules: Vec<PolicyRule>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            schema_version: POLICY_SCHEMA_VERSION,
            defaults: PolicyDefaults {
                headless: "deny".into(),
                ui: "ask".into(),
                grant_ttl_ms: 10 * 60 * 1000,
                audit_retention_days: 14,
            },
            acknowledge_risk: false,
            rules: Vec::new(),
        }
    }
}

fn finite_number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(n) => n.as_f64().filter(|v| v.is_finite()),
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                Some(0.0)
            } else {
                t.parse::<f64>().ok().filter(|v| v.is_finite())
            }
        }
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        Value::Null => Some(0.0),
        _ => None,
    }
}

fn normalize_defaults(raw: Option<&Value>) -> PolicyDefaults {
    let base = Policy::default().defaults;
    let obj = raw.and_then(Value::as_object);
    let headless = match obj.and_then(|o| o.get("headless")).and_then(Value::as_str) {
        Some("allow") => "allow".to_string(),
        Some("deny") => "deny".to_string(),
        _ => base.headless,
    };
    let ui = match obj.and_then(|o| o.get("ui")).and_then(Value::as_str) {
        Some("allow") => "allow".to_string(),
        Some("ask") => "ask".to_string(),
        _ => base.ui,
    };
    let grant_ttl_ms = obj
        .and_then(|o| o.get("grantTtlMs"))
        .and_then(finite_number)
        .filter(|v| *v >= 0.0)
        .map(|v| v as i64)
        .unwrap_or(base.grant_ttl_ms);
    let audit_retention_days = obj
        .and_then(|o| o.get("auditRetentionDays"))
        .and_then(finite_number)
        .filter(|v| *v >= 0.0)
        .map(|v| v as i64)
        .unwrap_or(base.audit_retention_days);
    PolicyDefaults {
        headless,
        ui,
        grant_ttl_ms,
        audit_retention_days,
    }
}

fn normalize_rule(raw: &Value, index: usize) -> Result<PolicyRule, PolicyConfigError> {
    let Some(obj) = raw.as_object() else {
        return Err(PolicyConfigError::new(
            format!("policy rule {index} needs a string id"),
            "POLICY_RULE_INVALID",
        ));
    };
    let Some(id) = obj
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Err(PolicyConfigError::new(
            format!("policy rule {index} needs a string id"),
            "POLICY_RULE_INVALID",
        ));
    };
    let source = match obj.get("source").and_then(Value::as_str) {
        Some("builtin") => "builtin",
        Some("grant") => "grant",
        _ => "user",
    };
    let decision = Decision::parse_rule(
        obj.get("decision")
            .and_then(Value::as_str)
            .unwrap_or("deny"),
    );
    let when = obj
        .get("when")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let since = obj
        .get("since")
        .and_then(finite_number)
        .map(|v| v as i64)
        .unwrap_or(1);
    let reason = obj
        .get("reason")
        .and_then(Value::as_str)
        .map(|s| s.to_string());
    Ok(PolicyRule {
        id: id.to_string(),
        source: source.to_string(),
        since,
        when,
        decision,
        reason,
    })
}

fn read_version(data: &Value) -> u32 {
    data.get("schemaVersion")
        .and_then(finite_number)
        .map(|v| v as u32)
        .unwrap_or(POLICY_SCHEMA_VERSION)
}

pub fn normalize_policy(raw: Option<&Value>) -> Result<Policy, PolicyConfigError> {
    let data = match raw {
        None | Some(Value::Null) => json!({}),
        Some(v) if v.is_object() => v.clone(),
        Some(_) => {
            return Err(PolicyConfigError::new(
                "policy.json must be an object",
                "POLICY_INVALID",
            ))
        }
    };
    let version = read_version(&data);
    if version > POLICY_SCHEMA_VERSION {
        return Err(PolicyConfigError::new(
            format!("policy.json schemaVersion {version} is newer than {POLICY_SCHEMA_VERSION}"),
            "POLICY_SCHEMA_TOO_NEW",
        ));
    }
    let defaults = normalize_defaults(data.get("defaults"));
    let acknowledge_risk = data.get("acknowledgeRisk") == Some(&Value::Bool(true));
    if defaults.headless == "allow" && !acknowledge_risk {
        return Err(PolicyConfigError::new(
            "policy.json sets defaults.headless=\"allow\"; set acknowledgeRisk=true to confirm you are disabling the headless guardrail",
            "HEADLESS_ALLOW_REQUIRES_ACK",
        ));
    }
    let mut rules = Vec::new();
    if let Some(items) = data.get("rules").and_then(Value::as_array) {
        for (i, item) in items.iter().enumerate() {
            rules.push(normalize_rule(item, i)?);
        }
    }
    Ok(Policy {
        schema_version: POLICY_SCHEMA_VERSION,
        defaults,
        acknowledge_risk,
        rules,
    })
}

pub fn strict_policy() -> Policy {
    Policy::default()
}

fn engine_rule(rule: &PolicyRule, source: &str) -> Rule {
    let reason = rule
        .reason
        .clone()
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| rule.decision.default_reason().to_string());
    Rule {
        id: rule.id.clone(),
        decision: rule.decision,
        reason,
        when: rule.when.clone(),
        source: Some(source.to_string()),
    }
}

/// Builtin table first (with decision overrides), then user rules.
pub fn effective_rules(policy: &Policy) -> Vec<Rule> {
    let overrides: HashMap<String, Decision> = policy
        .rules
        .iter()
        .filter(|r| r.source == "builtin")
        .map(|r| (r.id.clone(), r.decision))
        .collect();
    let mut out: Vec<Rule> = default_rules()
        .into_iter()
        .map(|mut rule| {
            if let Some(decision) = overrides.get(&rule.id) {
                rule.decision = *decision;
            }
            rule.source = Some("builtin".into());
            rule
        })
        .collect();
    for rule in policy.rules.iter().filter(|r| r.source == "user") {
        out.push(engine_rule(rule, "user"));
    }
    out
}

/// Legacy settings.ai.safetyRules arrays -> command matcher user rules.
pub fn migrate_safety_rules(policy: &Policy, safety_rules: Option<&Value>) -> Policy {
    let mut next = policy.clone();
    let Some(Value::Object(map)) = safety_rules else {
        return next;
    };
    let commands: Vec<String> = map
        .get("dangerousCommands")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default();
    let patterns: Vec<String> = map
        .get("dangerousPatterns")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default();
    let existing: HashSet<String> = next.rules.iter().map(|r| r.id.clone()).collect();
    let mut existing = existing;
    for command in commands {
        let sanitized: String = command
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let id = format!("migrated-command-{sanitized}");
        if existing.contains(&id) {
            continue;
        }
        next.rules.push(PolicyRule {
            id: id.clone(),
            source: "user".into(),
            since: 1,
            when: json!({"verb": "exec", "command": {"basename": command}}),
            decision: Decision::Ask,
            reason: None,
        });
        existing.insert(id);
    }
    for (index, pattern) in patterns.into_iter().enumerate() {
        let id = format!("migrated-pattern-{index}");
        if existing.contains(&id) {
            continue;
        }
        next.rules.push(PolicyRule {
            id: id.clone(),
            source: "user".into(),
            since: 1,
            when: json!({"verb": "exec", "command": {"pattern": pattern}}),
            decision: Decision::Ask,
            reason: None,
        });
        existing.insert(id);
    }
    next
}

/// Command rules for the legacy `command: 'dangerous'` matcher.
///
/// Only `deny` rules may feed the global dangerous list. Folding an `ask` rule
/// into it made that rule unreachable (the builtin deny always won).
pub fn command_rules_for(policy: &Policy) -> CommandRules {
    let defaults = CommandRules::default();
    let mut commands = defaults.dangerous_commands.clone();
    let mut patterns = defaults.dangerous_patterns.clone();
    for rule in &policy.rules {
        if rule.decision != Decision::Deny {
            continue;
        }
        let Some(command) = rule.when.get("command").and_then(Value::as_object) else {
            continue;
        };
        if let Some(basename) = command.get("basename").and_then(Value::as_str) {
            commands.push(basename.to_string());
        }
        if let Some(pattern) = command.get("pattern").and_then(Value::as_str) {
            patterns.push(pattern.to_string());
        }
    }
    sanitize_command_rules(&CommandRules {
        mode: "auto".into(),
        dangerous_commands: commands,
        dangerous_patterns: patterns,
    })
}

pub fn policy_to_json(policy: &Policy) -> Value {
    let rules: Vec<Value> = policy
        .rules
        .iter()
        .map(|rule| {
            let mut obj = serde_json::Map::new();
            obj.insert("id".into(), json!(rule.id));
            obj.insert("source".into(), json!(rule.source));
            obj.insert("since".into(), json!(rule.since));
            obj.insert("when".into(), rule.when.clone());
            obj.insert("decision".into(), json!(rule.decision.as_str()));
            if let Some(reason) = &rule.reason {
                obj.insert("reason".into(), json!(reason));
            }
            Value::Object(obj)
        })
        .collect();
    json!({
        "schemaVersion": policy.schema_version,
        "defaults": {
            "headless": policy.defaults.headless,
            "ui": policy.defaults.ui,
            "grantTtlMs": policy.defaults.grant_ttl_ms,
            "auditRetentionDays": policy.defaults.audit_retention_days,
        },
        "acknowledgeRisk": policy.acknowledge_risk,
        "rules": rules,
    })
}

pub struct PolicyStore {
    config_dir: PathBuf,
    file_name: String,
    policy: Policy,
}

impl PolicyStore {
    pub fn new(config_dir: impl Into<PathBuf>) -> Self {
        Self {
            config_dir: config_dir.into(),
            file_name: POLICY_FILE.into(),
            policy: strict_policy(),
        }
    }

    pub fn with_file(file_path: impl Into<PathBuf>) -> Self {
        let file_path = file_path.into();
        let config_dir = file_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let file_name = file_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| POLICY_FILE.to_string());
        Self {
            config_dir,
            file_name,
            policy: strict_policy(),
        }
    }

    pub fn file_path(&self) -> PathBuf {
        self.config_dir.join(&self.file_name)
    }

    pub fn load(&mut self, safety_rules: Option<&Value>) -> Result<Policy, PolicyConfigError> {
        let store = yaet_core::ConfigStore::new(&self.config_dir);
        let raw = match store.load_json(&self.file_name) {
            Ok(value) => value,
            Err(_) => {
                self.policy = strict_policy();
                return Ok(self.policy.clone());
            }
        };
        let had_raw = raw.is_some();
        let candidate = match raw {
            Some(value) if safety_rules.is_some() => {
                let base = match normalize_policy(Some(&value)) {
                    Ok(p) => p,
                    Err(err) if err.code == "HEADLESS_ALLOW_REQUIRES_ACK" => return Err(err),
                    Err(_) => strict_policy(),
                };
                policy_to_json(&migrate_safety_rules(&base, safety_rules))
            }
            Some(value) => value,
            None => json!({}),
        };
        match normalize_policy(Some(&candidate)) {
            Ok(policy) => {
                let migrated = safety_rules.is_some()
                    && policy.rules.iter().any(|r| r.id.starts_with("migrated-"));
                self.policy = policy;
                if !had_raw || migrated {
                    let _ = self.save(self.policy.clone());
                }
                Ok(self.policy.clone())
            }
            Err(err) if err.code == "HEADLESS_ALLOW_REQUIRES_ACK" => Err(err),
            Err(_) => {
                self.policy = strict_policy();
                Ok(self.policy.clone())
            }
        }
    }

    pub fn save(&mut self, policy: Policy) -> Result<(), PolicyConfigError> {
        let json = policy_to_json(&policy);
        let data = normalize_policy(Some(&json))?;
        self.policy = data;
        let store = yaet_core::ConfigStore::new(&self.config_dir);
        store
            .save_json(&self.file_name, &policy_to_json(&self.policy))
            .map_err(|e| PolicyConfigError::new(e.to_string(), "POLICY_WRITE_FAILED"))
    }

    pub fn get(&self) -> &Policy {
        &self.policy
    }

    pub fn get_defaults(&self) -> &PolicyDefaults {
        &self.policy.defaults
    }

    pub fn get_effective_rules(&self) -> Vec<Rule> {
        effective_rules(&self.policy)
    }

    pub fn get_command_rules(&self) -> CommandRules {
        command_rules_for(&self.policy)
    }
}

#[derive(Debug, Clone)]
pub struct PolicyContext {
    pub rules: Vec<Rule>,
    pub env: PolicyEnv,
}

pub fn policy_context_for(store: &PolicyStore) -> PolicyContext {
    let policy = store.get();
    let mut env = PolicyEnv::default();
    env.policy_defaults = Some(policy.defaults.clone());
    env.policy_acknowledged_risk = policy.acknowledge_risk;
    env.command_rules = Some(command_rules_for(policy));
    PolicyContext {
        rules: effective_rules(policy),
        env,
    }
}

// Keep the error type reachable from the crate root.
pub type ConfigError = PolicyConfigError;

#[allow(dead_code)]
fn _assert_rule_uses_when(action: &Action) -> bool {
    action.verb == Verb::Unknown
}
