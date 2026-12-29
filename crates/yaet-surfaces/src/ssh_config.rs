//! OpenSSH `~/.ssh/config` import/export (roadmap A4), ported from v1.
//! Pure text <-> profile-candidate mapping; IO/crypto stays with the caller.

use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshCandidate {
    pub alias: String,
    pub host_name: String,
    pub user: Option<String>,
    pub port: Option<u32>,
    pub identity_file: Option<String>,
    pub proxy_jump: Option<String>,
}

fn is_concrete_pattern(pattern: &str) -> bool {
    pattern != "*"
        && !pattern.contains('*')
        && !pattern.contains('?')
        && !pattern.starts_with('!')
        && !pattern.is_empty()
}

fn strip_comment(line: &str) -> &str {
    // '#' starts a comment only at line start or after whitespace.
    let bytes = line.as_bytes();
    let mut cut = line.len();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            cut = i;
            break;
        }
    }
    line[..cut].trim()
}

pub fn parse_ssh_config(text: &str) -> Vec<SshCandidate> {
    let mut defaults: Vec<(String, String)> = Vec::new();
    let mut hosts: Vec<(String, Vec<(String, String)>)> = Vec::new();
    let mut current: Option<(Vec<String>, Vec<(String, String)>)> = None;

    let flush = |current: &mut Option<(Vec<String>, Vec<(String, String)>)>,
                 defaults: &mut Vec<(String, String)>,
                 hosts: &mut Vec<(String, Vec<(String, String)>)>| {
        if let Some((patterns, values)) = current.take() {
            if patterns.iter().any(|p| p == "*") {
                for (k, v) in &values {
                    if !defaults.iter().any(|(dk, _)| dk == k) {
                        defaults.push((k.clone(), v.clone()));
                    }
                }
            }
            for pattern in patterns {
                if !is_concrete_pattern(&pattern) {
                    continue;
                }
                if !hosts.iter().any(|(alias, _)| alias == &pattern) {
                    hosts.push((pattern.clone(), Vec::new()));
                }
                if let Some((_, entry)) = hosts.iter_mut().find(|(alias, _)| alias == &pattern) {
                    for (k, v) in &values {
                        if !entry.iter().any(|(ek, _)| ek == k) {
                            entry.push((k.clone(), v.clone()));
                        }
                    }
                }
            }
        }
    };

    for raw_line in text.lines() {
        let line = strip_comment(raw_line);
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = split_option(line) else {
            continue;
        };
        if key == "host" {
            flush(&mut current, &mut defaults, &mut hosts);
            current = Some((
                value.split_whitespace().map(str::to_string).collect(),
                Vec::new(),
            ));
        } else if key == "include" {
            continue;
        } else if let Some((_, values)) = current.as_mut() {
            if !values.iter().any(|(k, _)| k == &key) {
                values.push((key, value));
            }
        } else if !defaults.iter().any(|(k, _)| k == &key) {
            defaults.push((key, value));
        }
    }
    flush(&mut current, &mut defaults, &mut hosts);

    hosts
        .into_iter()
        .map(|(alias, mut values)| {
            for (k, v) in &defaults {
                if !values.iter().any(|(vk, _)| vk == k) {
                    values.push((k.clone(), v.clone()));
                }
            }
            let get = |name: &str| {
                values
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.trim().to_string())
                    .filter(|v| !v.is_empty())
            };
            let host_name = get("hostname").unwrap_or_else(|| alias.clone());
            let port = get("port").and_then(|p| p.parse::<u32>().ok());
            SshCandidate {
                alias,
                host_name,
                user: get("user"),
                port,
                identity_file: get("identityfile"),
                proxy_jump: get("proxyjump"),
            }
        })
        .collect()
}

/// Parse `key value` / `key=value` (keys are case-insensitive).
fn split_option(line: &str) -> Option<(String, String)> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    if i == 0 {
        return None;
    }
    let key = line[..i].to_ascii_lowercase();
    let rest = line[i..].trim_start();
    let rest = rest.strip_prefix('=').map(str::trim_start).unwrap_or(rest);
    if rest.is_empty() {
        return None;
    }
    Some((key, rest.trim().to_string()))
}

/// Render SSH_TERMINAL profiles as OpenSSH Host blocks.
pub fn serialize_ssh_config(profiles: &[Value], jump_name: impl Fn(&str) -> Option<String>) -> String {
    let mut blocks = Vec::new();
    for profile in profiles {
        let sh = profile
            .get("profileData")
            .and_then(|d| d.get("SSH_TERMINAL"))
            .and_then(Value::as_object);
        let Some(sh) = sh else { continue };
        let host = sh.get("host").and_then(Value::as_str).unwrap_or("");
        if host.is_empty() {
            continue;
        }
        let name = profile.get("name").and_then(Value::as_str).unwrap_or("");
        let mut lines = vec![format!("Host {name}"), format!("  HostName {host}")];
        if let Some(port) = sh.get("port").and_then(Value::as_u64) {
            if port > 0 {
                lines.push(format!("  Port {port}"));
            }
        }
        if let Some(user) = sh.get("login").and_then(Value::as_str).filter(|u| !u.is_empty()) {
            lines.push(format!("  User {user}"));
        }
        if let Some(key) = sh.get("privateKey").and_then(Value::as_str) {
            if !key.is_empty() && !key.contains("BEGIN") {
                lines.push(format!("  IdentityFile {key}"));
            }
        }
        if let Some(jump_id) = sh.get("jumperProfileId").and_then(Value::as_str) {
            if let Some(jump) = jump_name(jump_id) {
                lines.push(format!("  ProxyJump {jump}"));
            }
        }
        blocks.push(lines.join("\n"));
    }
    if blocks.is_empty() {
        String::new()
    } else {
        format!("{}\n", blocks.join("\n\n"))
    }
}

/// Convert candidates into v1-schema profile JSON objects (id generated by caller).
pub fn candidate_to_profile(candidate: &SshCandidate, id: &str, jumper_profile_id: Option<&str>) -> Value {
    let mut ssh = serde_json::Map::new();
    ssh.insert("host".into(), json!(candidate.host_name));
    ssh.insert("port".into(), json!(candidate.port.unwrap_or(22)));
    ssh.insert("authType".into(), json!("login"));
    if let Some(user) = &candidate.user {
        ssh.insert("login".into(), json!(user));
    }
    if let Some(key) = &candidate.identity_file {
        ssh.insert("privateKey".into(), json!(key));
    }
    if let Some(jump) = jumper_profile_id {
        ssh.insert("jumperProfileId".into(), json!(jump));
    }
    json!({
        "id": id,
        "name": candidate.alias,
        "comment": "Imported from ~/.ssh/config",
        "icon": "terminal",
        "category": "TERMINAL",
        "profileType": "SSH_TERMINAL",
        "group": "",
        "tags": [],
        "proxyId": "",
        "favoritePaths": [],
        "isNew": true,
        "profileData": { "SSH_TERMINAL": Value::Object(ssh) },
    })
}
