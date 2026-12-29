//! Unified audit trail for every agent tool call.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::OnceLock;

use chrono::{DateTime, Datelike, Local, NaiveDate, SecondsFormat, Utc};
use regex::Regex;
use serde_json::{json, Map, Value};

pub const MAX_ARGS_BYTES: usize = 8 * 1024;
pub const DEFAULT_RETENTION_DAYS: f64 = 14.0;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;
const CLEANUP_INTERVAL_MS: i64 = 60 * 60 * 1000;

static CONSECUTIVE_FAILURES: AtomicU64 = AtomicU64::new(0);
static LAST_CLEANUP_AT: AtomicI64 = AtomicI64::new(0);

fn sensitive_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)password|passphrase|privatekey|secret|token|masterkey|credential|apikey|api_key|sudo_password|auth")
            .expect("valid sensitive key regex")
    })
}

fn inline_credential_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(password|passphrase|token|secret|api[_-]?key)\s*[=:]\s*('[^']*'|"[^"]*"|\S+)"#,
        )
        .expect("valid inline credential regex")
    })
}

fn flag_credential_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(--(?:password|passphrase|token|secret|api[_-]?key)(?:=|\s+))('[^']*'|"[^"]*"|\S+)"#)
            .expect("valid flag credential regex")
    })
}

fn sshpass_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(\bsshpass\b[^|;&\n]*?\s-p\s*)('[^']*'|"[^"]*"|\S+)"#)
            .expect("valid sshpass regex")
    })
}

fn url_credential_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(https?://)([^/\s:@]+):([^@\s/]+)@").expect("valid url credential regex")
    })
}

pub fn is_sensitive_key(key: &str) -> bool {
    sensitive_key_re().is_match(key)
}

pub fn scrub_command(command: Option<&str>) -> Option<String> {
    let command = command?;
    let mut cmd = command.to_string();
    cmd = inline_credential_re()
        .replace_all(&cmd, "${1}=[REDACTED]")
        .into_owned();
    cmd = flag_credential_re()
        .replace_all(&cmd, "${1}[REDACTED]")
        .into_owned();
    cmd = sshpass_re()
        .replace_all(&cmd, "${1}[REDACTED]")
        .into_owned();
    cmd = url_credential_re()
        .replace_all(&cmd, "${1}[REDACTED]:[REDACTED]@")
        .into_owned();
    Some(cmd)
}

pub fn scrub_value(value: &Value) -> Value {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
        Value::String(s) => Value::String(scrub_command(Some(s)).unwrap_or_default()),
        Value::Array(items) => Value::Array(items.iter().map(scrub_value).collect()),
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if is_sensitive_key(k) {
                    out.insert(k.clone(), Value::String("[REDACTED]".into()));
                } else {
                    out.insert(k.clone(), scrub_value(v));
                }
            }
            Value::Object(out)
        }
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

#[derive(Debug, Clone)]
pub struct PreparedArgs {
    pub args: Value,
    pub args_truncated: bool,
    pub args_bytes: usize,
}

pub fn prepare_args(args: Option<&Value>) -> PreparedArgs {
    let scrubbed = match args {
        None | Some(Value::Null) => Value::Null,
        Some(Value::String(s)) => Value::String(scrub_command(Some(s)).unwrap_or_default()),
        Some(other) => scrub_value(other),
    };
    let json = serde_json::to_string(&scrubbed).unwrap_or_else(|_| "\"[unserializable]\"".into());
    let bytes = json.len();
    if bytes <= MAX_ARGS_BYTES {
        PreparedArgs {
            args: scrubbed,
            args_truncated: false,
            args_bytes: bytes,
        }
    } else {
        PreparedArgs {
            args: Value::String(truncate_utf8(&json, MAX_ARGS_BYTES)),
            args_truncated: true,
            args_bytes: bytes,
        }
    }
}

fn value_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|x| x != 0.0).unwrap_or(false),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

fn stringish(v: Option<&Value>) -> Option<String> {
    match v {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            if s.is_empty() {
                None
            } else {
                Some(s.clone())
            }
        }
        Some(other) => Some(other.to_string()),
    }
}

fn first_truthy(args: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(v) = args.get(*key) {
            if value_truthy(v) {
                return stringish(Some(v));
            }
        }
    }
    None
}

pub fn resolve_target(args: Option<&Value>) -> Option<String> {
    let Some(args) = args else { return None };
    let Value::Object(args) = args else {
        return None;
    };
    let profile = first_truthy(args, &["profileId", "profileName", "profile"]);
    let host = first_truthy(args, &["host", "hostname"]);
    let port = args
        .get("port")
        .filter(|v| value_truthy(v))
        .map(|v| v.to_string());
    let suffix = |s: String| match &port {
        Some(p) => format!("{s}:{p}"),
        None => s,
    };
    match (profile, host) {
        (Some(profile), Some(host)) => return Some(suffix(format!("{profile}@{host}"))),
        (Some(profile), None) => return Some(profile),
        (None, Some(host)) => return Some(suffix(host)),
        (None, None) => {}
    }
    if let Some(uri) = first_truthy(args, &["uri"]) {
        return Some(uri);
    }
    if let Some(path) = first_truthy(args, &["path", "filePath", "remotePath", "localPath"]) {
        return Some(path);
    }
    if let Some(cwd) = first_truthy(args, &["cwd"]) {
        return Some(cwd);
    }
    if let Some(tunnel) = first_truthy(args, &["tunnelId"]) {
        return Some(format!("tunnel:{tunnel}"));
    }
    if let Some(pid) = args.get("pid").filter(|v| !v.is_null()) {
        return Some(format!("pid:{}", stringish(Some(pid)).unwrap_or_default()));
    }
    if let Some(session) = first_truthy(args, &["sessionId"]) {
        return Some(format!("session:{session}"));
    }
    Some("local".into())
}

pub fn resolve_command(args: Option<&Value>) -> Option<String> {
    let Some(Value::Object(args)) = args else {
        return None;
    };
    if let Some(command) = args.get("command").filter(|v| !v.is_null()) {
        let text = match command {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        return scrub_command(Some(&text));
    }
    if let Some(commands) = args.get("commands").filter(|v| !v.is_null()) {
        let text = match commands {
            Value::Array(items) => items
                .iter()
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .collect::<Vec<_>>()
                .join(" && "),
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        return scrub_command(Some(&text));
    }
    None
}

fn own_exit_code(value: Option<&Value>) -> Option<Value> {
    match value {
        Some(Value::Object(map)) if map.contains_key("exitCode") => {
            Some(map.get("exitCode").cloned().unwrap_or(Value::Null))
        }
        _ => None,
    }
}

pub fn resolve_exit_code(result: Option<&Value>, error: Option<&Value>) -> Value {
    if let Some(code) = own_exit_code(result) {
        return code;
    }
    if let Some(code) = own_exit_code(error) {
        return code;
    }
    Value::Null
}

pub fn resolve_ok(result: Option<&Value>, error: Option<&Value>) -> bool {
    if error.is_some() {
        return false;
    }
    match result {
        Some(Value::Object(map)) => {
            if let Some(Value::Bool(ok)) = map.get("ok") {
                return *ok;
            }
            if map.get("isError") == Some(&Value::Bool(true)) {
                return false;
            }
            true
        }
        _ => true,
    }
}

fn env_nonempty(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

pub fn audit_log_dir() -> PathBuf {
    match env_nonempty("YAET_AUDIT_LOG_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => yaet_core::app_config_path(),
    }
}

pub fn day_stamp(now: &DateTime<Local>) -> String {
    format!("{:04}-{:02}-{:02}", now.year(), now.month(), now.day())
}

pub fn audit_log_path_at(now: &DateTime<Local>) -> PathBuf {
    if let Some(path) = env_nonempty("YAET_AUDIT_LOG_PATH") {
        return PathBuf::from(path);
    }
    audit_log_dir().join(format!("audit-{}.log", day_stamp(now)))
}

pub fn audit_log_path() -> PathBuf {
    audit_log_path_at(&Local::now())
}

pub fn retention_days() -> f64 {
    match std::env::var("YAET_AUDIT_RETENTION_DAYS") {
        Err(_) => DEFAULT_RETENTION_DAYS,
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return 0.0;
            }
            match trimmed.parse::<f64>() {
                Ok(n) if n.is_finite() && n >= 0.0 => n,
                _ => DEFAULT_RETENTION_DAYS,
            }
        }
    }
}

pub fn cleanup_old_logs(dir: &Path, retention: f64, now: &DateTime<Local>) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0usize;
    let today = now.date_naive();
    let re = Regex::new(r"^audit-(\d{4})-(\d{2})-(\d{2})\.log$").unwrap();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(caps) = re.captures(&name) else {
            continue;
        };
        let (Some(y), Some(m), Some(d)) = (
            caps.get(1).and_then(|c| c.as_str().parse::<i32>().ok()),
            caps.get(2).and_then(|c| c.as_str().parse::<u32>().ok()),
            caps.get(3).and_then(|c| c.as_str().parse::<u32>().ok()),
        ) else {
            continue;
        };
        let Some(file_day) = NaiveDate::from_ymd_opt(y, m, d) else {
            continue;
        };
        let age_days = (today - file_day).num_days();
        if age_days as f64 >= retention {
            if fs::remove_file(entry.path()).is_ok() {
                removed += 1;
            }
        }
    }
    removed
}

fn maybe_cleanup(now: &DateTime<Local>, dir: &Path) {
    let t = now.timestamp_millis();
    let last = LAST_CLEANUP_AT.load(Ordering::SeqCst);
    if t - last < CLEANUP_INTERVAL_MS {
        return;
    }
    if LAST_CLEANUP_AT
        .compare_exchange(last, t, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        cleanup_old_logs(dir, retention_days(), now);
    }
}

fn append_line(file: &Path, line: &str, now: &DateTime<Local>) -> std::io::Result<()> {
    if let Some(dir) = file.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir)?;
            maybe_cleanup(now, dir);
        }
    }
    let mut handle = OpenOptions::new().create(true).append(true).open(file)?;
    handle.write_all(line.as_bytes())?;
    handle.write_all(b"\n")?;
    Ok(())
}

fn write_entry_impl(entry: &Value, now: &DateTime<Local>) -> bool {
    if std::env::var("YAET_AUDIT_LOG_DISABLE").ok().as_deref() == Some("1") {
        return true;
    }
    let line = match serde_json::to_string(entry) {
        Ok(line) => line,
        Err(_) => return false,
    };
    match append_line(&audit_log_path_at(now), &line, now) {
        Ok(()) => {
            CONSECUTIVE_FAILURES.store(0, Ordering::SeqCst);
            true
        }
        Err(err) => {
            let failures = CONSECUTIVE_FAILURES.fetch_add(1, Ordering::SeqCst) + 1;
            if entry.get("effect").and_then(Value::as_str) == Some("privilege") {
                eprintln!("[audit] privilege entry write failed ({failures}x): {err}");
            }
            false
        }
    }
}

/// Write one audit entry. Returns true on success (or when auditing is
/// disabled), false when the write failed. Never panics.
pub fn write_entry(entry: &Value) -> bool {
    write_entry_impl(entry, &Local::now())
}

pub fn write_entry_at(entry: &Value, now: &DateTime<Local>) -> bool {
    write_entry_impl(entry, now)
}

static REQUEST_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn new_request_id() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hash, Hasher};

    let now = chrono::Utc::now().timestamp_millis().max(0) as u64;
    let seq = REQUEST_SEQ.fetch_add(1, Ordering::SeqCst);
    let mut hasher = RandomState::new().build_hasher();
    now.hash(&mut hasher);
    seq.hash(&mut hasher);
    let suffix = (hasher.finish() & 0xffff_ffff) as u32;
    format!("req_{}_{:08x}", base36(now), suffix)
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

fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn base_entry(phase: &str, now_iso: Option<&str>) -> Map<String, Value> {
    let mut map = Map::new();
    map.insert(
        "ts".into(),
        Value::String(
            now_iso
                .map(|s| s.to_string())
                .unwrap_or_else(now_iso_default),
        ),
    );
    map.insert("phase".into(), json!(phase));
    map
}

fn now_iso_default() -> String {
    now_iso()
}

fn insert_opt(map: &mut Map<String, Value>, key: &str, value: &Option<String>) {
    if let Some(value) = value {
        map.insert(key.to_string(), json!(value));
    }
}

#[derive(Debug, Clone, Default)]
pub struct IngressEntry {
    pub request_id: Option<String>,
    pub parent_request_id: Option<String>,
    pub caller: Option<String>,
    pub agent: Option<String>,
    pub tool: Option<String>,
    pub args: Option<Value>,
    pub target: Option<String>,
    pub verb: Option<String>,
    pub effect: Option<String>,
    pub ts: Option<String>,
}

pub fn record_ingress(entry: &IngressEntry) -> bool {
    record_ingress_at(entry, None)
}

pub fn record_ingress_at(entry: &IngressEntry, ts_now: Option<&str>) -> bool {
    let prepared = prepare_args(entry.args.as_ref());
    let ts = entry.ts.clone().or_else(|| ts_now.map(|s| s.to_string()));
    let mut map = base_entry("ingress", ts.as_deref());
    insert_opt(&mut map, "requestId", &entry.request_id);
    insert_opt(&mut map, "parentRequestId", &entry.parent_request_id);
    insert_opt(&mut map, "caller", &entry.caller);
    insert_opt(&mut map, "agent", &entry.agent);
    map.insert(
        "tool".into(),
        match &entry.tool {
            Some(t) => json!(t),
            None => Value::Null,
        },
    );
    insert_opt(&mut map, "verb", &entry.verb);
    insert_opt(&mut map, "effect", &entry.effect);
    let target = entry
        .target
        .clone()
        .or_else(|| resolve_target(entry.args.as_ref()));
    map.insert(
        "target".into(),
        match target {
            Some(t) => json!(t),
            None => Value::Null,
        },
    );
    map.insert("args".into(), prepared.args);
    map.insert("argsTruncated".into(), json!(prepared.args_truncated));
    if prepared.args_truncated {
        map.insert("argsBytes".into(), json!(prepared.args_bytes));
    }
    write_entry(&Value::Object(map))
}

#[derive(Debug, Clone, Default)]
pub struct DecisionEntry {
    pub request_id: Option<String>,
    pub parent_request_id: Option<String>,
    pub caller: Option<String>,
    pub agent: Option<String>,
    pub tool: Option<String>,
    pub decision: Option<String>,
    pub policy_id: Option<String>,
    pub reason: Option<String>,
    pub verb: Option<String>,
    pub effect: Option<String>,
    pub target: Option<String>,
    pub args: Option<Value>,
}

pub fn record_decision(entry: &DecisionEntry) -> bool {
    let mut map = base_entry("decision", None);
    insert_opt(&mut map, "requestId", &entry.request_id);
    insert_opt(&mut map, "parentRequestId", &entry.parent_request_id);
    insert_opt(&mut map, "caller", &entry.caller);
    insert_opt(&mut map, "agent", &entry.agent);
    insert_opt(&mut map, "tool", &entry.tool);
    insert_opt(&mut map, "decision", &entry.decision);
    insert_opt(&mut map, "policyId", &entry.policy_id);
    insert_opt(&mut map, "reason", &entry.reason);
    insert_opt(&mut map, "verb", &entry.verb);
    insert_opt(&mut map, "effect", &entry.effect);
    insert_opt(&mut map, "target", &entry.target);
    if let Some(args) = &entry.args {
        map.insert("args".into(), prepare_args(Some(args)).args);
    }
    write_entry(&Value::Object(map))
}

#[derive(Debug, Clone, Default)]
pub struct ApprovalEntry {
    pub request_id: Option<String>,
    pub parent_request_id: Option<String>,
    pub caller: Option<String>,
    pub agent: Option<String>,
    pub tool: Option<String>,
    pub decision: Option<String>,
    pub via: Option<String>,
    pub reason: Option<String>,
    pub policy_id: Option<String>,
    pub verb: Option<String>,
    pub effect: Option<String>,
    pub target: Option<String>,
}

pub fn record_approval(entry: &ApprovalEntry) -> bool {
    let mut map = base_entry("approval", None);
    insert_opt(&mut map, "requestId", &entry.request_id);
    insert_opt(&mut map, "parentRequestId", &entry.parent_request_id);
    insert_opt(&mut map, "caller", &entry.caller);
    insert_opt(&mut map, "agent", &entry.agent);
    insert_opt(&mut map, "tool", &entry.tool);
    insert_opt(&mut map, "decision", &entry.decision);
    insert_opt(&mut map, "via", &entry.via);
    insert_opt(&mut map, "reason", &entry.reason);
    insert_opt(&mut map, "policyId", &entry.policy_id);
    insert_opt(&mut map, "verb", &entry.verb);
    insert_opt(&mut map, "effect", &entry.effect);
    insert_opt(&mut map, "target", &entry.target);
    write_entry(&Value::Object(map))
}

#[derive(Debug, Clone, Default)]
pub struct ResultEntry {
    pub request_id: Option<String>,
    pub parent_request_id: Option<String>,
    pub caller: Option<String>,
    pub agent: Option<String>,
    pub tool: Option<String>,
    pub ok: Option<bool>,
    pub exit_code: Option<Value>,
    pub error_code: Option<String>,
    pub duration_ms: Option<i64>,
}

pub fn record_result(entry: &ResultEntry) -> bool {
    let mut map = base_entry("result", None);
    insert_opt(&mut map, "requestId", &entry.request_id);
    insert_opt(&mut map, "parentRequestId", &entry.parent_request_id);
    insert_opt(&mut map, "caller", &entry.caller);
    insert_opt(&mut map, "agent", &entry.agent);
    insert_opt(&mut map, "tool", &entry.tool);
    if let Some(ok) = entry.ok {
        map.insert("ok".into(), json!(ok));
    }
    if let Some(exit_code) = &entry.exit_code {
        map.insert("exitCode".into(), exit_code.clone());
    }
    insert_opt(&mut map, "errorCode", &entry.error_code);
    if let Some(duration) = entry.duration_ms {
        map.insert("durationMs".into(), json!(duration));
    }
    write_entry(&Value::Object(map))
}

pub fn record_capability_deny(
    plugin_id: Option<&str>,
    surface: Option<&str>,
    name: Option<&str>,
    code: Option<&str>,
    message: Option<&str>,
) -> bool {
    let id = plugin_id.unwrap_or("unknown");
    record_decision(&DecisionEntry {
        caller: Some(format!("plugin:{id}")),
        tool: Some(format!("plugin:{id}")),
        decision: Some("deny".into()),
        policy_id: Some(code.unwrap_or("PLUGIN_CHANNEL_DENIED").to_string()),
        reason: message.map(|m| m.to_string()),
        verb: surface.map(|s| s.to_string()),
        target: Some(id.to_string()),
        args: Some(json!({"name": name})),
        ..Default::default()
    })
}

pub fn get_audit_health() -> u64 {
    CONSECUTIVE_FAILURES.load(Ordering::SeqCst)
}

/// Legacy single-line writer kept for callers that are not policy-wrapped.
pub fn audit_tool_call(
    tool: &str,
    args: Option<&Value>,
    result: Option<&Value>,
    error: Option<&Value>,
) -> bool {
    if std::env::var("YAET_AUDIT_LOG_DISABLE").ok().as_deref() == Some("1") {
        return true;
    }
    let entry = json!({
        "ts": now_iso(),
        "tool": tool,
        "target": resolve_target(args),
        "command": resolve_command(args),
        "exitCode": resolve_exit_code(result, error),
        "ok": resolve_ok(result, error),
    });
    let line = match serde_json::to_string(&entry) {
        Ok(line) => line,
        Err(_) => return false,
    };
    let now = Local::now();
    append_line(&audit_log_path_at(&now), &line, &now).is_ok()
}

#[allow(dead_code)]
fn _assert_constant() -> i64 {
    DAY_MS
}
