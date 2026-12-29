//! Command-text analysis for the execution policy.
//!
//! This is the single implementation of the dangerous-command heuristics. It
//! stays user-configurable but is not the security foundation: the policy verbs
//! decide first, this only classifies an `exec` action.

use regex::Regex;

pub const DEFAULT_DANGEROUS_COMMANDS: &[&str] = &[
    "rm",
    "dd",
    "shutdown",
    "reboot",
    "mkfs",
    "fdisk",
    "format",
    "sudo",
    "su",
    "passwd",
    "kill",
    "pkill",
    "systemctl",
];
pub const DEFAULT_DANGEROUS_PATTERNS: &[&str] = &[
    r"rm\s+-rf\s+/",
    r">\s*/dev/sd",
    r"dd\s+if=",
    r"chmod\s+777",
    r"chown\s+[^:]+:",
    r"wget\s+http.*\|\s*bash",
    r"curl\s+http.*\|\s*bash",
];

pub const WRAPPER_COMMANDS: &[&str] = &["sudo", "su", "env", "nohup", "time", "nice"];
pub const MAX_DANGEROUS_PATTERNS: usize = 50;
pub const MAX_PATTERN_LENGTH: usize = 200;
pub const MAX_DANGEROUS_COMMANDS: usize = 100;
pub const NESTED_QUANTIFIER: &str = r"\([^()]*[+*{][^()]*\)[+*{?]";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRules {
    pub mode: String,
    pub dangerous_commands: Vec<String>,
    pub dangerous_patterns: Vec<String>,
}

impl Default for CommandRules {
    fn default() -> Self {
        Self {
            mode: "auto".into(),
            dangerous_commands: DEFAULT_DANGEROUS_COMMANDS
                .iter()
                .map(|s| s.to_string())
                .collect(),
            dangerous_patterns: DEFAULT_DANGEROUS_PATTERNS
                .iter()
                .map(|s| s.to_string())
                .collect(),
        }
    }
}

impl CommandRules {
    pub fn from_json(raw: &serde_json::Value) -> Self {
        match raw {
            serde_json::Value::Object(map) => {
                let mode = map
                    .get("mode")
                    .and_then(|v| v.as_str())
                    .unwrap_or("auto")
                    .to_string();
                let dangerous_commands = map
                    .get("dangerousCommands")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_string())
                            .collect()
                    })
                    .unwrap_or_default();
                let dangerous_patterns = map
                    .get("dangerousPatterns")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_string())
                            .collect()
                    })
                    .unwrap_or_default();
                Self {
                    mode,
                    dangerous_commands,
                    dangerous_patterns,
                }
            }
            _ => Self::default(),
        }
    }
}

/// Compile user-supplied rules once and drop anything invalid / over-long /
/// over-many / ReDoS-shaped.
pub fn sanitize_command_rules(raw: &CommandRules) -> CommandRules {
    let mode = if raw.mode.is_empty() {
        "auto".into()
    } else {
        raw.mode.clone()
    };
    let mut dangerous_commands: Vec<String> = raw
        .dangerous_commands
        .iter()
        .filter(|c| !c.is_empty())
        .take(MAX_DANGEROUS_COMMANDS)
        .cloned()
        .collect();

    let mut patterns: Vec<String> = raw.dangerous_patterns.clone();
    if patterns.len() > MAX_DANGEROUS_PATTERNS {
        patterns.truncate(MAX_DANGEROUS_PATTERNS);
    }
    let nested = Regex::new(NESTED_QUANTIFIER).ok();
    let mut kept = Vec::new();
    for p in patterns {
        if p.is_empty() {
            continue;
        }
        if p.chars().count() > MAX_PATTERN_LENGTH {
            continue;
        }
        if let Some(re) = &nested {
            if re.is_match(&p) {
                continue;
            }
        }
        if Regex::new(&p).is_err() {
            continue;
        }
        kept.push(p);
    }
    patterns = kept;

    // Keep the variable mutable only for symmetry with v1's slice semantics.
    dangerous_commands.truncate(MAX_DANGEROUS_COMMANDS);
    CommandRules {
        mode,
        dangerous_commands,
        dangerous_patterns: patterns,
    }
}

/// True when a shell command string hits a dangerous command word or pattern.
/// Compound lines are judged per segment so `echo hi; rm -rf /` is caught.
pub fn is_dangerous_command(raw_command: Option<&str>, rules: Option<&CommandRules>) -> bool {
    let raw = raw_command.unwrap_or("");
    let cmd = raw.replace(['\u{3000}', '\u{00A0}'], " ");
    let default_rules = CommandRules::default();
    let source = rules.unwrap_or(&default_rules);
    let dangerous = &source.dangerous_commands;

    let compiled: Vec<Regex> = source
        .dangerous_patterns
        .iter()
        .filter_map(|p| Regex::new(p).ok())
        .collect();

    let splitter = Regex::new(r";|\r?\n|&&|\|\|").unwrap();
    for seg in splitter.split(&cmd) {
        let tokens: Vec<&str> = seg.split_whitespace().filter(|t| !t.is_empty()).collect();
        let mut i = 0usize;
        while i < tokens.len() {
            let base = tokens[i].rsplit('/').next().unwrap_or("").to_lowercase();
            if base == "sudo" || base == "su" {
                i += 1;
                while i < tokens.len() && tokens[i].starts_with('-') {
                    let flag = tokens[i].to_lowercase();
                    i += 1;
                    if (flag == "-u" || flag == "--user") && i < tokens.len() {
                        i += 1;
                    }
                }
                if i >= tokens.len() {
                    return true;
                }
                continue;
            }
            if WRAPPER_COMMANDS.contains(&base.as_str()) {
                i += 1;
                continue;
            }
            let env_re = Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*=").unwrap();
            if env_re.is_match(tokens[i]) {
                i += 1;
                continue;
            }
            if dangerous
                .iter()
                .any(|d| base == *d || base.starts_with(&format!("{d}.")))
            {
                return true;
            }
            break;
        }
    }
    for re in compiled {
        if re.is_match(&cmd) {
            return true;
        }
    }
    false
}

pub fn command_rules_from_json(raw: &serde_json::Value) -> CommandRules {
    sanitize_command_rules(&CommandRules::from_json(raw))
}
