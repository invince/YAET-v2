//! Persistent policy grants.
//!
//! A grant is one approval remembered for a scope + TTL. It can only relax an
//! `ask` to `allow`: a deny from the rule table is a floor and is never
//! overridden. Scope grammar:
//!   profile:<id>#<verb>
//!   session:<id>#<verb>
//!   path:<glob>
//!   tunnel:<id>@<srcIP>

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::action::Action;

pub const POLICY_GRANTS_FILE: &str = "policy.grants.json";
pub const GRANT_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_GRANT_TTL_MS: i64 = 10 * 60 * 1000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Grant {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub policy_id: String,
    #[serde(default)]
    pub issued_at: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub issued_by: String,
    #[serde(default)]
    pub request_id: Option<String>,
}

impl Grant {
    pub fn expires_at_ms(&self) -> Option<i64> {
        to_ms(&Value::String(self.expires_at.clone()))
    }
}

pub trait GrantFinder: Send + Sync {
    fn find(&self, target: &Value) -> Option<Grant>;
}

pub struct StaticGrants(pub Vec<Grant>);

impl GrantFinder for StaticGrants {
    fn find(&self, target: &Value) -> Option<Grant> {
        self.0
            .iter()
            .find(|g| scope_matches(&g.scope, target))
            .cloned()
    }
}

fn to_iso(ms: i64) -> String {
    Utc.timestamp_millis_opt(ms)
        .single()
        .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        .unwrap_or_else(|| Utc.timestamp_millis_opt(0).unwrap().to_rfc3339())
}

fn to_ms(value: &Value) -> Option<i64> {
    match value {
        Value::Number(n) => n.as_f64().filter(|v| v.is_finite()).map(|v| v as i64),
        Value::String(s) => chrono::DateTime::parse_from_rfc3339(s.trim())
            .ok()
            .map(|dt| dt.timestamp_millis()),
        _ => None,
    }
}

fn glob_to_regex(glob: &str) -> regex::Regex {
    let mut out = String::from("^");
    let chars: Vec<char> = glob.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '*' {
            if i + 1 < chars.len() && chars[i + 1] == '*' {
                out.push_str(".*");
                i += 1;
            } else {
                out.push_str("[^/]*");
            }
        } else if ch == '?' {
            out.push_str("[^/]");
        } else if "\\^$+.()|{}[]".contains(ch) {
            out.push('\\');
            out.push(ch);
        } else {
            out.push(ch);
        }
        i += 1;
    }
    out.push('$');
    regex::Regex::new(&out).unwrap_or_else(|_| regex::Regex::new("$^").unwrap())
}

fn split_scope(scope: &str) -> Option<(&str, &str)> {
    let at = scope.find(':')?;
    if at == 0 {
        return None;
    }
    Some((&scope[..at], &scope[at + 1..]))
}

fn as_target(target: &Value) -> Value {
    match target {
        Value::String(s) => json!({ "scope": s, "path": s }),
        other => other.clone(),
    }
}

/// Does a stored grant scope cover this request?
pub fn scope_matches(grant_scope: &str, target: &Value) -> bool {
    let Some((kind, value)) = split_scope(grant_scope) else {
        return false;
    };
    if let Value::String(s) = target {
        if s == grant_scope {
            return true;
        }
    }
    let t = as_target(target);
    if t.get("scopes")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().any(|v| v.as_str() == Some(grant_scope)))
        .unwrap_or(false)
    {
        return true;
    }

    let verb = t
        .get("verb")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty());
    let verb_ok = match verb {
        None => true,
        Some(verb) => match value.rfind('#') {
            Some(_) => value.ends_with(&format!("#{verb}")),
            None => true,
        },
    };

    match kind {
        "profile" => {
            let id = value.split('#').next().unwrap_or("");
            verb_ok
                && t.get("profileId")
                    .and_then(Value::as_str)
                    .map(|v| v == id)
                    .unwrap_or(false)
        }
        "session" => {
            let id = value.split('#').next().unwrap_or("");
            verb_ok
                && t.get("sessionId")
                    .and_then(Value::as_str)
                    .map(|v| v == id)
                    .unwrap_or(false)
        }
        "tunnel" => {
            let (id, ip) = match value.rfind('@') {
                Some(at) => (&value[..at], &value[at + 1..]),
                None => (value, ""),
            };
            let id_ok = t
                .get("tunnelId")
                .and_then(Value::as_str)
                .map(|v| v == id)
                .unwrap_or(false);
            let ip_ok = ip.is_empty() || t.get("srcIP").and_then(Value::as_str).unwrap_or("") == ip;
            id_ok && ip_ok
        }
        "path" => {
            let candidate = t
                .get("path")
                .and_then(Value::as_str)
                .or_else(|| t.get("resource").and_then(Value::as_str));
            match candidate {
                Some(c) => glob_to_regex(value).is_match(c),
                None => false,
            }
        }
        _ => t.get("scope").and_then(Value::as_str) == Some(grant_scope),
    }
}

/// Candidate scopes for an action, used by the decision gate.
pub fn scopes_for_action(
    action: &Action,
    profile_id: Option<&str>,
    session_id: Option<&str>,
    tunnel_id: Option<&str>,
    src_ip: &str,
) -> Vec<String> {
    let mut scopes = Vec::new();
    if let Some(pid) = profile_id {
        scopes.push(format!("profile:{}#{}", pid, action.verb.as_str()));
    }
    if let Some(sid) = session_id {
        scopes.push(format!("session:{}#{}", sid, action.verb.as_str()));
    }
    if let Some(resource) = &action.resource {
        if action.verb.as_str().starts_with("files.") {
            scopes.push(format!("path:{}", resource));
        }
    }
    if let Some(tid) = tunnel_id {
        scopes.push(format!("tunnel:{}@{}", tid, src_ip));
    }
    scopes
}

fn base36(mut value: u64) -> String {
    if value == 0 {
        return "0".into();
    }
    const DIGITS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut out = Vec::new();
    while value > 0 {
        out.push(DIGITS[(value % 36) as usize] as char);
        value /= 36;
    }
    out.iter().rev().collect()
}

type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

pub struct GrantStore {
    file_path: PathBuf,
    now: Clock,
    default_ttl_ms: i64,
    schema_version: u32,
    grants: Vec<Grant>,
}

impl GrantStore {
    pub fn new(file_path: impl Into<PathBuf>) -> Self {
        Self::with_clock(file_path, Arc::new(|| Utc::now().timestamp_millis()))
    }

    pub fn for_config_dir(config_dir: &Path) -> Self {
        Self::new(config_dir.join(POLICY_GRANTS_FILE))
    }

    pub fn with_clock(file_path: impl Into<PathBuf>, now: Clock) -> Self {
        Self {
            file_path: file_path.into(),
            now,
            default_ttl_ms: DEFAULT_GRANT_TTL_MS,
            schema_version: GRANT_SCHEMA_VERSION,
            grants: Vec::new(),
        }
    }

    pub fn file_path(&self) -> &Path {
        &self.file_path
    }

    pub fn grants(&self) -> &[Grant] {
        &self.grants
    }

    fn read_value(&self) -> Option<Value> {
        let raw = fs::read_to_string(&self.file_path).ok()?;
        serde_json::from_str(&raw).ok()
    }

    pub fn load(&mut self) -> Vec<Grant> {
        let Some(data) = self.read_value() else {
            self.grants = Vec::new();
            return Vec::new();
        };
        if !data.is_object() {
            self.grants = Vec::new();
            return Vec::new();
        }
        let version = data
            .get("schemaVersion")
            .and_then(Value::as_u64)
            .unwrap_or(1) as u32;
        if version > self.schema_version {
            self.grants = Vec::new();
            return Vec::new();
        }
        let raw = data
            .get("grants")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let now = (self.now)();
        let mut kept = Vec::new();
        for item in &raw {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let Some(scope) = obj.get("scope").and_then(Value::as_str) else {
                continue;
            };
            let expires_at = obj.get("expiresAt").and_then(to_ms);
            if expires_at.map(|e| e <= now).unwrap_or(true) {
                continue;
            }
            if let Ok(grant) = serde_json::from_value::<Grant>(item.clone()) {
                let mut grant = grant;
                grant.scope = scope.to_string();
                kept.push(grant);
            }
        }
        self.grants = kept;
        if self.grants.len() != raw.len() {
            let _ = self.persist();
        }
        self.grants.clone()
    }

    pub fn list(&mut self) -> Vec<Grant> {
        self.prune_expired();
        self.grants.clone()
    }

    pub fn pending_len(&self) -> usize {
        let now = (self.now)();
        self.grants
            .iter()
            .filter(|g| g.expires_at_ms().map(|e| e > now).unwrap_or(false))
            .count()
    }

    pub fn find(&self, target: &Value) -> Option<Grant> {
        let now = (self.now)();
        for grant in &self.grants {
            let expires_at = grant.expires_at_ms();
            if expires_at.map(|e| e <= now).unwrap_or(true) {
                continue;
            }
            if scope_matches(&grant.scope, target) {
                return Some(grant.clone());
            }
        }
        None
    }

    pub fn find_scope(&self, scope: &str) -> Option<Grant> {
        self.find(&Value::String(scope.to_string()))
    }

    pub fn issue(
        &mut self,
        scope: &str,
        policy_id: Option<&str>,
        ttl_ms: Option<i64>,
        issued_by: Option<&str>,
        request_id: Option<&str>,
    ) -> Option<Grant> {
        let ttl = ttl_ms.unwrap_or(self.default_ttl_ms);
        if scope.is_empty() || ttl <= 0 {
            return None;
        }
        let now = (self.now)();
        let rand_part = base36(rand::random::<u64>());
        let id = format!(
            "g_{}_{}",
            base36(now.max(0) as u64),
            &rand_part[..rand_part.len().min(6)]
        );
        let grant = Grant {
            id,
            scope: scope.to_string(),
            policy_id: policy_id.unwrap_or("grant").to_string(),
            issued_at: to_iso(now),
            expires_at: to_iso(now + ttl),
            issued_by: issued_by.unwrap_or("user").to_string(),
            request_id: request_id.map(|s| s.to_string()),
        };
        self.grants.push(grant.clone());
        let _ = self.persist();
        Some(grant)
    }

    pub fn revoke(&mut self, id: &str) -> bool {
        let before = self.grants.len();
        self.grants.retain(|g| g.id != id);
        if self.grants.len() == before {
            return false;
        }
        let _ = self.persist();
        true
    }

    pub fn revoke_scope(&mut self, scope: &str) -> usize {
        self.revoke_scope_prefix(scope, true)
    }

    pub fn revoke_scope_prefix(&mut self, prefix: &str, exact: bool) -> usize {
        let before = self.grants.len();
        if exact {
            self.grants.retain(|g| g.scope != prefix);
        } else {
            self.grants.retain(|g| !g.scope.starts_with(prefix));
        }
        let removed = before - self.grants.len();
        if removed > 0 {
            let _ = self.persist();
        }
        removed
    }

    fn prune_expired(&mut self) -> usize {
        let now = (self.now)();
        let before = self.grants.len();
        self.grants
            .retain(|g| g.expires_at_ms().map(|e| e > now).unwrap_or(false));
        before - self.grants.len()
    }

    fn persist(&self) -> Result<(), String> {
        let data = json!({
            "schemaVersion": self.schema_version,
            "grants": self.grants,
        });
        let body = serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?;
        if let Some(parent) = self.file_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let tmp = self.file_path.with_extension("json.tmp");
        fs::write(&tmp, body).map_err(|e| e.to_string())?;
        fs::rename(&tmp, &self.file_path).map_err(|e| e.to_string())?;
        Ok(())
    }
}

impl GrantFinder for GrantStore {
    fn find(&self, target: &Value) -> Option<Grant> {
        GrantStore::find(self, target)
    }
}
