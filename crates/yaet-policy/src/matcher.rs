//! Rule matching for the execution policy. Pure: every input comes from the
//! Action and the env bag (home dir, local write roots, command rules...).

use serde_json::Value;
use std::path::{Component, Path, PathBuf};

use crate::action::Action;
use crate::check::PolicyEnv;
use crate::command::{is_dangerous_command, CommandRules};

fn selector_matches(selector: Option<&Value>, actual: Option<&str>) -> bool {
    let Some(selector) = selector else {
        return true;
    };
    if selector.is_null() {
        return true;
    }
    match selector {
        Value::String(expected) => actual == Some(expected.as_str()),
        Value::Array(items) => actual
            .map(|a| items.iter().any(|v| v.as_str() == Some(a)))
            .unwrap_or(false),
        _ => false,
    }
}

fn expand_home(path: &str, home: Option<&Path>) -> String {
    let Some(home) = home else {
        return path.to_string();
    };
    if path == "~" {
        return home.to_string_lossy().into_owned();
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return home.join(rest).to_string_lossy().into_owned();
    }
    path.to_string()
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn absolute_lexical(path: &str) -> PathBuf {
    let p = Path::new(path);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(p)
    };
    normalize_lexical(&joined)
}

pub fn is_inside_roots(resource: Option<&str>, roots: &[PathBuf], home: Option<&Path>) -> bool {
    let Some(resource) = resource else {
        return false;
    };
    let target = absolute_lexical(&expand_home(resource, home));
    for root in roots {
        let base = absolute_lexical(&expand_home(&root.to_string_lossy(), home));
        if target == base || target.starts_with(&base) {
            return true;
        }
    }
    false
}

fn match_scope(scope: Option<&Value>, action: &Action, env: &PolicyEnv) -> bool {
    let Some(scope) = scope else {
        return true;
    };
    if scope.is_null() {
        return true;
    }
    let Some(scope) = scope.as_str() else {
        return false;
    };
    match scope {
        "local" => action.target.as_deref() == Some("local"),
        "remote" => action.target.as_deref() == Some("remote"),
        "inside-local" => {
            action.target.as_deref() == Some("local")
                && is_inside_roots(
                    action.resource.as_deref(),
                    &env.local_write_roots,
                    env.home.as_deref(),
                )
        }
        "outside-local" => {
            if action.target.as_deref() != Some("local") {
                return false;
            }
            !is_inside_roots(
                action.resource.as_deref(),
                &env.local_write_roots,
                env.home.as_deref(),
            )
        }
        _ => false,
    }
}

fn match_command(command: Option<&Value>, action: &Action, env: &PolicyEnv) -> bool {
    let Some(command) = command else {
        return true;
    };
    if command.is_null() {
        return true;
    }
    let text = action.resource.as_deref().unwrap_or("");
    match command {
        Value::String(s) => {
            if s == "dangerous" {
                let default_rules = CommandRules::default();
                let rules = env.command_rules.as_ref().unwrap_or(&default_rules);
                return is_dangerous_command(Some(text), Some(rules));
            }
            text == s
        }
        Value::Object(map) => {
            if let Some(equals) = map.get("equals").and_then(Value::as_str) {
                return text == equals;
            }
            if let Some(basename) = map.get("basename").and_then(Value::as_str) {
                let rules = CommandRules {
                    mode: "auto".into(),
                    dangerous_commands: vec![basename.to_string()],
                    dangerous_patterns: Vec::new(),
                };
                return is_dangerous_command(Some(text), Some(&rules));
            }
            if let Some(pattern) = map.get("pattern").and_then(Value::as_str) {
                return regex::Regex::new(pattern)
                    .map(|re| re.is_match(text))
                    .unwrap_or(false);
            }
            if let Some(any_of) = map.get("anyOf").and_then(Value::as_array) {
                return any_of.iter().any(|v| match_command(Some(v), action, env));
            }
            if map.contains_key("dangerousCommands") || map.contains_key("dangerousPatterns") {
                let rules = CommandRules::from_json(command);
                return is_dangerous_command(Some(text), Some(&rules));
            }
            false
        }
        _ => text == command.to_string(),
    }
}

pub fn matches(when: &Value, action: &Action, env: &PolicyEnv) -> bool {
    let map = match when.as_object() {
        Some(map) => map,
        None => return true,
    };
    if !selector_matches(map.get("effect"), Some(action.effect.as_str())) {
        return false;
    }
    if !selector_matches(map.get("verb"), Some(action.verb.as_str())) {
        return false;
    }
    if !selector_matches(map.get("target"), action.target.as_deref()) {
        return false;
    }
    if !match_scope(map.get("scope"), action, env) {
        return false;
    }
    if !match_command(map.get("command"), action, env) {
        return false;
    }
    true
}
