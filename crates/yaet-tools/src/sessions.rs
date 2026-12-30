//! Stateful PTY sessions for `session_attach` / `session_send` / `session_read`
//! / `session_close` / `session_list`.
//!
//! Mirrors v1 `runtime/session/sessionAttach.js`: a process-wide registry with
//! bounded output buffers, byte-offset reads, idle-until-quiet waits, and both
//! local PTY and SSH PTY backends.

use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};
use yaet_connectors::{
    LocalPty, PtyOptions, SerialConfig, SerialEvent, SerialPty, SshClient, SshConfig, SshPty,
    SshPtyEvent, SshPtyOptions, TelnetConfig, TelnetEvent, TelnetPty,
};
use yaet_core::KnownHosts;

use crate::context::{
    find_profile_by_ref, resolve_agent_profile_config, resolve_agent_serial_profile_config,
    resolve_agent_telnet_profile_config, ToolContext,
};
use crate::error::ToolError;

const DEFAULT_ROWS: u32 = 24;
const DEFAULT_COLS: u32 = 80;
const DEFAULT_ATTACH_WAIT_MS: u64 = 1000;
const DEFAULT_SEND_WAIT_MS: u64 = 1000;
const DEFAULT_READ_WAIT_MS: u64 = 0;
const DEFAULT_IDLE_MS: u64 = 400;
const MAX_TRACKED_SESSIONS: usize = 50;
const CLOSED_RETENTION_MS: u64 = 60 * 60 * 1000;
const DEFAULT_MAX_BUFFER_BYTES: usize = 1024 * 1024;
const POLL_INTERVAL_MS: u64 = 50;

static NEXT_SESSION_SEQ: AtomicU64 = AtomicU64::new(0);

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn env_max_buffer_bytes() -> usize {
    std::env::var("YAET_MCP_SESSION_MAX_BUFFER_BYTES")
        .ok()
        .and_then(|raw| raw.trim().parse::<f64>().ok())
        .filter(|n| n.is_finite() && *n > 0.0)
        .map(|n| n.floor() as usize)
        .unwrap_or(DEFAULT_MAX_BUFFER_BYTES)
}

fn new_session_id(target: &str) -> String {
    let seq = NEXT_SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{target}-{:x}-{seq:x}", now_ms())
}

fn parse_positive_u32(value: Option<&Value>, fallback: u32, max: u32) -> u32 {
    let Some(value) = value else { return fallback };
    let n = match value {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    };
    match n {
        Some(n) if n.is_finite() && n > 0.0 => (n.floor() as u32).clamp(1, max),
        _ => fallback,
    }
}

fn parse_wait_ms(value: Option<&Value>, fallback: u64) -> u64 {
    let Some(value) = value else { return fallback };
    let n = match value {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    };
    match n {
        Some(n) if n.is_finite() && n >= 0.0 => {
            ((n.min(300.0) * 1000.0).floor()) as u64
        }
        _ => fallback,
    }
}

fn parse_idle_ms(value: Option<&Value>, fallback: u64) -> u64 {
    let Some(value) = value else { return fallback };
    let n = match value {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    };
    match n {
        Some(n) if n.is_finite() && n >= 0.0 => (n.floor() as u64).min(10_000),
        _ => fallback,
    }
}

fn parse_non_negative(value: &Value) -> Option<u64> {
    match value {
        Value::Number(n) => {
            let v = n.as_f64()?;
            if v.is_finite() && v >= 0.0 && v.fract() == 0.0 {
                Some(v as u64)
            } else {
                None
            }
        }
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

struct SessionState {
    chunks: VecDeque<Vec<u8>>,
    buffer_bytes: usize,
    base_offset: u64,
    output_bytes: u64,
    dropped_bytes: u64,
    last_offset: u64,
    last_output_at_ms: u64,
    last_output_instant: Instant,
    created_at: u64,
    ended_at: Option<u64>,
    closed: bool,
    closing: bool,
    exit_code: Option<i64>,
    exit_signal: Option<String>,
    last_error: Option<String>,
    max_buffer_bytes: usize,
    reader_done: bool,
    child_done: bool,
}

impl SessionState {
    fn new(max_buffer_bytes: usize) -> Self {
        let now = now_ms();
        Self {
            chunks: VecDeque::new(),
            buffer_bytes: 0,
            base_offset: 0,
            output_bytes: 0,
            dropped_bytes: 0,
            last_offset: 0,
            last_output_at_ms: now,
            last_output_instant: Instant::now(),
            created_at: now,
            ended_at: None,
            closed: false,
            closing: false,
            exit_code: None,
            exit_signal: None,
            last_error: None,
            max_buffer_bytes,
            reader_done: false,
            child_done: false,
        }
    }
}

#[derive(Default)]
struct SessionMeta {
    profile_id: Option<String>,
    profile_name: Option<String>,
    host: Option<String>,
    port: Option<u32>,
    username: Option<String>,
}

enum SessionBackend {
    Local { pty: Arc<Mutex<LocalPty>> },
    Ssh { pty: SshPty },
    Telnet { pty: TelnetPty },
    Serial { pty: SerialPty },
}

struct SessionEntry {
    id: String,
    target: String,
    meta: SessionMeta,
    shared: Arc<Mutex<SessionState>>,
    backend: SessionBackend,
}

impl SessionEntry {
    fn write(&self, data: &[u8]) -> Result<bool, String> {
        match &self.backend {
            SessionBackend::Local { pty } => {
                let mut guard = pty.lock().map_err(|_| "local PTY poisoned".to_string())?;
                match guard.write(data) {
                    Ok(()) => Ok(true),
                    Err(err) => Ok(err.kind() != std::io::ErrorKind::BrokenPipe),
                }
            }
            SessionBackend::Ssh { pty } => Ok(pty.write(data.to_vec())),
            SessionBackend::Telnet { pty } => Ok(pty.write(data.to_vec())),
            SessionBackend::Serial { pty } => Ok(pty.write(data.to_vec())),
        }
    }

    fn close_backend(&self) {
        match &self.backend {
            SessionBackend::Local { pty } => {
                if let Ok(mut guard) = pty.lock() {
                    guard.kill();
                }
            }
            SessionBackend::Ssh { pty } => pty.close(),
            SessionBackend::Telnet { pty } => pty.close(),
            SessionBackend::Serial { pty } => pty.close(),
        }
    }
}

fn lock_state(shared: &Arc<Mutex<SessionState>>) -> std::sync::MutexGuard<'_, SessionState> {
    match shared.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn append_output(shared: &Arc<Mutex<SessionState>>, bytes: Vec<u8>) {
    if bytes.is_empty() {
        return;
    }
    let mut st = lock_state(shared);
    let len = bytes.len();
    st.chunks.push_back(bytes);
    st.buffer_bytes += len;
    st.output_bytes += len as u64;
    st.last_output_at_ms = now_ms();
    st.last_output_instant = Instant::now();

    let mut overflow = st.buffer_bytes.saturating_sub(st.max_buffer_bytes);
    while overflow > 0 && !st.chunks.is_empty() {
        let first_len = st.chunks.front().map(Vec::len).unwrap_or(0);
        if first_len <= overflow {
            if st.chunks.pop_front().is_some() {
                st.base_offset += first_len as u64;
                st.buffer_bytes -= first_len;
                st.dropped_bytes += first_len as u64;
                overflow -= first_len;
            }
        } else {
            if let Some(front) = st.chunks.front_mut() {
                let remaining = front.split_off(overflow);
                *front = remaining;
            }
            st.base_offset += overflow as u64;
            st.buffer_bytes -= overflow;
            st.dropped_bytes += overflow as u64;
            overflow = 0;
        }
    }
}

fn buffered_text(st: &SessionState) -> Vec<u8> {
    let mut out = Vec::with_capacity(st.buffer_bytes);
    for chunk in &st.chunks {
        out.extend_from_slice(chunk);
    }
    out
}

fn fail_session(
    code: &str,
    error: impl Into<String>,
    hint: Option<&str>,
    extra: &[(&str, Value)],
) -> Value {
    let mut map = Map::new();
    map.insert("ok".into(), json!(false));
    map.insert("exitCode".into(), Value::Null);
    map.insert("stdout".into(), json!(""));
    map.insert("stderr".into(), json!(""));
    map.insert("truncated".into(), json!(false));
    map.insert("totalBytes".into(), json!(0));
    map.insert("code".into(), json!(code));
    map.insert("error".into(), json!(error.into()));
    if let Some(hint) = hint {
        map.insert("hint".into(), json!(hint));
    }
    for (key, value) in extra {
        map.insert((*key).into(), value.clone());
    }
    Value::Object(map)
}

fn hint_for_code(code: &str) -> Option<&'static str> {
    match code {
        "HOST_KEY_UNKNOWN" | "HOST_KEY_CHANGED" => {
            Some("Pin or approve the SSH host key via yaet_known_hosts before attaching.")
        }
        "LOCAL_TERMINAL_FAILED" => {
            Some("Check terminalExec/cwd and PTY availability on this host.")
        }
        "AUTHENTICATION_FAILED" => {
            Some("Check YAET profile credentials, secret, or SSH password/privateKey.")
        }
        "MASTER_KEY_UNAVAILABLE" | "MASTER_KEY_MISSING" => {
            Some("Configure the YAET master key before resolving profiles in headless mode.")
        }
        "PROFILE_NOT_FOUND" => Some("Call yaet_profiles first and use the returned profileId."),
        "CONNECT_TIMEOUT" => Some("Increase waitSeconds or verify the SSH endpoint is reachable."),
        "SSH_RUNTIME_UNAVAILABLE" => Some("SSH terminal runtime is unavailable in this process."),
        _ => Some("Check target, network, and shell availability."),
    }
}

fn classify_session_error(code: &str, message: String, extra: &[(&str, Value)]) -> Value {
    let mapped = match code {
        "TIMEOUT" => "CONNECT_TIMEOUT",
        "" => {
            let lower = message.to_ascii_lowercase();
            if lower.contains("host key") && (lower.contains("changed") || lower.contains("man-in-the-middle")) {
                "HOST_KEY_CHANGED"
            } else if lower.contains("host key") || lower.contains("known_hosts") {
                "HOST_KEY_UNKNOWN"
            } else if lower.contains("authentication") {
                "AUTHENTICATION_FAILED"
            } else if lower.contains("master key") {
                "MASTER_KEY_UNAVAILABLE"
            } else if lower.contains("profile") && lower.contains("not found") {
                "PROFILE_NOT_FOUND"
            } else if lower.contains("timed out") {
                "CONNECT_TIMEOUT"
            } else {
                "SESSION_ATTACH_FAILED"
            }
        }
        other => other,
    };
    fail_session(mapped, message, hint_for_code(mapped), extra)
}

fn public_fields(entry: &SessionEntry, st: &SessionState) -> Map<String, Value> {
    let mut map = Map::new();
    map.insert("sessionId".into(), json!(entry.id));
    map.insert("target".into(), json!(entry.target));
    map.insert("running".into(), json!(!st.closed && !st.closing));
    map.insert("closed".into(), json!(st.closed));
    map.insert("createdAt".into(), json!(st.created_at));
    map.insert(
        "endedAt".into(),
        match st.ended_at {
            Some(v) => json!(v),
            None => Value::Null,
        },
    );
    map.insert(
        "exitCode".into(),
        match st.exit_code {
            Some(v) => json!(v),
            None => Value::Null,
        },
    );
    map.insert(
        "exitSignal".into(),
        match &st.exit_signal {
            Some(v) => json!(v),
            None => Value::Null,
        },
    );
    map.insert("lastOutputAt".into(), json!(st.last_output_at_ms));
    map.insert("nextOffset".into(), json!(st.last_offset));
    map.insert("capturedBytes".into(), json!(st.output_bytes));
    if let Some(err) = &st.last_error {
        map.insert("lastError".into(), json!(err));
    }
    if let Some(v) = &entry.meta.profile_id {
        map.insert("profileId".into(), json!(v));
    }
    if let Some(v) = &entry.meta.profile_name {
        map.insert("profileName".into(), json!(v));
    }
    if let Some(v) = &entry.meta.host {
        map.insert("host".into(), json!(v));
    }
    if let Some(v) = entry.meta.port {
        map.insert("port".into(), json!(v));
    }
    if let Some(v) = &entry.meta.username {
        map.insert("username".into(), json!(v));
    }
    map
}

struct ReadOutput {
    stdout: String,
    offset: u64,
    next_offset: u64,
    truncated: bool,
    dropped: bool,
    requested_offset: u64,
    total_bytes: u64,
}

fn read_output(st: &SessionState, requested: u64, limit: u64, cap: usize) -> ReadOutput {
    let start = st.base_offset.max(requested.min(st.output_bytes));
    let relative = (start - st.base_offset) as usize;
    let combined = buffered_text(st);
    let slice = if relative <= combined.len() {
        &combined[relative..]
    } else {
        &[]
    };
    let limit = limit.min(cap as u64) as usize;
    let take = limit.min(slice.len());
    let truncated = slice.len() > take;
    let mut text = String::from_utf8_lossy(&slice[..take]).into_owned();
    if truncated && text.ends_with('\u{FFFD}') {
        text.pop();
    }
    let returned = text.as_bytes().len() as u64;
    ReadOutput {
        stdout: text,
        offset: start,
        next_offset: start + returned,
        truncated,
        dropped: requested < st.base_offset,
        requested_offset: requested,
        total_bytes: st.output_bytes,
    }
}

struct WaitResult {
    idle: bool,
    timed_out: bool,
    closed: bool,
    output_delta: u64,
}

async fn wait_for_output(
    entry: &SessionEntry,
    wait_ms: u64,
    idle_ms: u64,
    start_bytes: u64,
) -> WaitResult {
    let elapsed_ms = |start: Instant| start.elapsed().as_millis() as u64;
    if wait_ms == 0 {
        let delta = {
            let st = lock_state(&entry.shared);
            st.output_bytes.saturating_sub(start_bytes)
        };
        return WaitResult {
            idle: false,
            timed_out: false,
            closed: false,
            output_delta: delta,
        };
    }
    let started = Instant::now();
    let poll = if idle_ms == 0 {
        POLL_INTERVAL_MS
    } else {
        ((idle_ms + 1) / 2).clamp(1, POLL_INTERVAL_MS)
    };
    loop {
        let (closed, has_new, quiet_ms, output_bytes) = {
            let st = lock_state(&entry.shared);
            (
                st.closed,
                st.output_bytes > start_bytes,
                st.last_output_instant.elapsed().as_millis() as u64,
                st.output_bytes,
            )
        };
        let delta = output_bytes.saturating_sub(start_bytes);
        if closed {
            return WaitResult {
                idle: false,
                timed_out: false,
                closed: true,
                output_delta: delta,
            };
        }
        if has_new && quiet_ms >= idle_ms {
            return WaitResult {
                idle: true,
                timed_out: false,
                closed: false,
                output_delta: delta,
            };
        }
        if elapsed_ms(started) >= wait_ms {
            return WaitResult {
                idle: false,
                timed_out: true,
                closed: false,
                output_delta: delta,
            };
        }
        tokio::time::sleep(Duration::from_millis(poll)).await;
    }
}

fn output_result(
    entry: &SessionEntry,
    read: &ReadOutput,
    status: &str,
    wait_ms: u64,
    idle_ms: u64,
    max_output_bytes: usize,
    extra: &[(&str, Value)],
) -> Value {
    let st = lock_state(&entry.shared);
    let mut map = Map::new();
    map.insert("ok".into(), json!(true));
    map.insert(
        "code".into(),
        json!(if status == "closed" { "SESSION_CLOSED" } else { "OK" }),
    );
    map.insert(
        "exitCode".into(),
        match st.exit_code {
            Some(v) => json!(v),
            None => Value::Null,
        },
    );
    for (k, v) in public_fields(entry, &st) {
        map.insert(k, v);
    }
    map.insert("offset".into(), json!(read.offset));
    map.insert("nextOffset".into(), json!(read.next_offset));
    map.insert("stdout".into(), json!(read.stdout));
    map.insert("stderr".into(), json!(""));
    map.insert("truncated".into(), json!(read.truncated));
    map.insert("dropped".into(), json!(read.dropped));
    map.insert("totalBytes".into(), json!(read.total_bytes));
    map.insert("capturedBytes".into(), json!(st.output_bytes));
    map.insert("waitSeconds".into(), json!(wait_ms as f64 / 1000.0));
    map.insert("idleMs".into(), json!(idle_ms));
    for (k, v) in extra {
        map.insert((*k).into(), v.clone());
    }
    if read.dropped {
        map.insert(
            "hint".into(),
            json!(format!(
                "Oldest PTY output was evicted before offset {}; read resumed at offset {}.",
                read.requested_offset, read.offset
            )),
        );
    } else if read.truncated {
        map.insert(
            "hint".into(),
            json!(format!(
                "Output capped at {max_output_bytes} bytes. Read the remainder with offset {}.",
                read.next_offset
            )),
        );
    }
    Value::Object(map)
}

pub struct SessionRegistry {
    sessions: Mutex<HashMap<String, Arc<SessionEntry>>>,
    max_tracked: usize,
    retention: Duration,
    max_buffer_bytes: usize,
}

impl SessionRegistry {
    pub fn new(max_tracked: usize, retention: Duration, max_buffer_bytes: usize) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            max_tracked,
            retention,
            max_buffer_bytes,
        }
    }

    pub fn from_env() -> Self {
        Self::new(
            MAX_TRACKED_SESSIONS,
            Duration::from_millis(CLOSED_RETENTION_MS),
            env_max_buffer_bytes(),
        )
    }

    fn lock_sessions(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<SessionEntry>>> {
        match self.sessions.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn prune_locked(&self, sessions: &mut HashMap<String, Arc<SessionEntry>>) {
        let now = now_ms();
        let expired: Vec<String> = sessions
            .iter()
            .filter_map(|(id, entry)| {
                let st = lock_state(&entry.shared);
                if !st.closed {
                    return None;
                }
                let ended = st.ended_at.unwrap_or(st.created_at);
                let age = Duration::from_millis(now.saturating_sub(ended));
                (age >= self.retention).then(|| id.clone())
            })
            .collect();
        for id in expired {
            if let Some(entry) = sessions.remove(&id) {
                entry.close_backend();
            }
        }
        while sessions.len() >= self.max_tracked {
            let oldest = sessions
                .iter()
                .filter_map(|(id, entry)| {
                    let st = lock_state(&entry.shared);
                    if !st.closed {
                        return None;
                    }
                    Some((id.clone(), st.ended_at.unwrap_or(st.created_at)))
                })
                .min_by_key(|(_, ts)| *ts)
                .map(|(id, _)| id);
            let Some(id) = oldest else { break };
            if let Some(entry) = sessions.remove(&id) {
                entry.close_backend();
            }
        }
    }

    pub async fn attach(
        &self,
        ctx: &ToolContext,
        args: &Value,
    ) -> Result<Value, ToolError> {
        let explicit_target = match args.get("target").and_then(Value::as_str) {
            Some(t) if !t.is_empty() => Some(t.to_ascii_lowercase()),
            _ => None,
        };
        let has_profile = args
            .get("profileId")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
            || args
                .get("profileName")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
        let (target, backend) = match explicit_target.as_deref() {
            Some("ssh") => ("ssh", "ssh"),
            Some("local") => ("local", "local"),
            Some("telnet") => ("telnet", "telnet"),
            Some("serial") => ("serial", "serial"),
            Some("profile") => {
                if !has_profile {
                    return Ok(fail_session(
                        "PROFILE_ID_REQUIRED",
                        "Missing profileId for target \"profile\"",
                        Some("Call yaet_profiles first."),
                        &[],
                    ));
                }
                let profiles = match ctx.load_profiles() {
                    Ok(profiles) => profiles,
                    Err(err) => {
                        return Ok(classify_session_error(&err.code, err.message, &[]))
                    }
                };
                let reference = args
                    .get("profileId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        args.get("profileName")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or("");
                let profile = match find_profile_by_ref(reference, &profiles, false) {
                    Ok(profile) => profile,
                    Err(err) => return Ok(classify_session_error(&err.code, err.message, &[])),
                };
                match profile.profile_type.as_str() {
                    "TELNET_TERMINAL" => ("profile", "telnet"),
                    "SERIAL_TERMINAL" => ("profile", "serial"),
                    "SSH_TERMINAL" => ("profile", "ssh"),
                    other => {
                        return Ok(fail_session(
                            "TARGET_UNSUPPORTED",
                            format!(
                                "target \"profile\" is not supported for profile type '{other}'"
                            ),
                            Some("Use an SSH, Telnet or Serial profile, or target \"ssh\"/\"local\"/\"telnet\"/\"serial\"."),
                            &[],
                        ))
                    }
                }
            }
            Some(other) => {
                return Ok(fail_session(
                    "TARGET_INVALID",
                    format!("Unsupported target: {other}"),
                    Some("Use target \"ssh\", \"local\", \"telnet\", \"serial\", or \"profile\"."),
                    &[],
                ))
            }
            None => {
                if has_profile {
                    ("ssh", "ssh")
                } else {
                    ("local", "local")
                }
            }
        };

        let rows = parse_positive_u32(args.get("rows"), DEFAULT_ROWS, 4096);
        let cols = parse_positive_u32(args.get("cols"), DEFAULT_COLS, 4096);
        let wait_ms = parse_wait_ms(args.get("waitSeconds"), DEFAULT_ATTACH_WAIT_MS);
        let idle_ms = parse_idle_ms(args.get("idleMs"), DEFAULT_IDLE_MS);

        {
            let mut sessions = self.lock_sessions();
            self.prune_locked(&mut sessions);
            if sessions.len() >= self.max_tracked {
                return Ok(fail_session(
                    "SESSION_LIMIT_REACHED",
                    format!(
                        "Maximum {} PTY sessions are already open",
                        self.max_tracked
                    ),
                    Some("Close an old session with session_close before attaching."),
                    &[],
                ));
            }
        }

        let session_id = new_session_id(target);
        let shared = Arc::new(Mutex::new(SessionState::new(self.max_buffer_bytes)));
        let max_output_bytes = ctx.effective_max_output_bytes();

        let entry: Arc<SessionEntry> = match backend {
            "local" => {
                let cwd = match args.get("cwd").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    Some(raw) => {
                        let candidate = std::path::PathBuf::from(raw);
                        let absolute = if candidate.is_absolute() {
                            candidate
                        } else {
                            std::env::current_dir()
                                .unwrap_or_else(|_| std::path::PathBuf::from("."))
                                .join(candidate)
                        };
                        match std::fs::metadata(&absolute) {
                            Ok(meta) if meta.is_dir() => Some(absolute),
                            Ok(_) => {
                                return Ok(fail_session(
                                    "CWD_NOT_DIRECTORY",
                                    format!("cwd is not a directory: {}", absolute.display()),
                                    None,
                                    &[],
                                ))
                            }
                            Err(_) => {
                                return Ok(fail_session(
                                    "CWD_NOT_FOUND",
                                    format!("cwd does not exist: {}", absolute.display()),
                                    None,
                                    &[],
                                ))
                            }
                        }
                    }
                    None => None,
                };
                let terminal_exec = args
                    .get("terminalExec")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let spawned = match LocalPty::spawn(&PtyOptions {
                    exec: terminal_exec,
                    cwd: cwd.map(|p| p.to_string_lossy().into_owned()),
                    cols: cols as u16,
                    rows: rows as u16,
                    env: Vec::new(),
                }) {
                    Ok(spawned) => spawned,
                    Err(err) => {
                        return Ok(fail_session(
                            "LOCAL_TERMINAL_FAILED",
                            err.to_string(),
                            hint_for_code("LOCAL_TERMINAL_FAILED"),
                            &[("sessionId", json!(session_id)), ("target", json!(target))],
                        ))
                    }
                };
                let mut reader = spawned.reader;
                let mut child = spawned.child;
                let pty = Arc::new(Mutex::new(spawned.pty));
                let entry = Arc::new(SessionEntry {
                    id: session_id.clone(),
                    target: target.to_string(),
                    meta: SessionMeta::default(),
                    shared: Arc::clone(&shared),
                    backend: SessionBackend::Local { pty },
                });

                let reader_shared = Arc::clone(&shared);
                std::thread::spawn(move || {
                    let mut buf = [0u8; 8192];
                    loop {
                        match reader.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => append_output(&reader_shared, buf[..n].to_vec()),
                            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(err) => {
                                let mut st = lock_state(&reader_shared);
                                st.last_error = Some(err.to_string());
                                break;
                            }
                        }
                    }
                    let mut st = lock_state(&reader_shared);
                    st.reader_done = true;
                    if st.child_done && !st.closed {
                        st.closed = true;
                        st.ended_at = Some(now_ms());
                    }
                });

                let child_shared = Arc::clone(&shared);
                std::thread::spawn(move || {
                    let result = child.wait();
                    let mut st = lock_state(&child_shared);
                    match result {
                        Ok(status) => st.exit_code = Some(status.exit_code() as i64),
                        Err(err) => st.last_error = Some(err.to_string()),
                    }
                    st.child_done = true;
                    if st.reader_done && !st.closed {
                        st.closed = true;
                        st.ended_at = Some(now_ms());
                    }
                });
                entry
            }
            "ssh" => {
                let resolved = match resolve_agent_profile_config(args, ctx) {
                    Ok(config) => config,
                    Err(err) => {
                        let code = err.code.clone();
                        return Ok(classify_session_error(
                            &code,
                            err.message,
                            &[("sessionId", json!(session_id)), ("target", json!(target))],
                        ));
                    }
                };
                let meta = SessionMeta {
                    profile_id: Some(resolved.profile_id.clone()),
                    profile_name: Some(resolved.profile_name.clone()),
                    host: Some(resolved.host.clone()),
                    port: Some(resolved.port),
                    username: Some(resolved.username.clone()),
                };
                let profile_label = resolved.label();
                let ssh_config = SshConfig {
                    profile_id: resolved.profile_id,
                    host: resolved.host,
                    port: resolved.port,
                    username: resolved.username,
                    password: resolved.password,
                    private_key: resolved.private_key,
                    passphrase: resolved.passphrase,
                    profile_label: Some(profile_label),
                    proxy: resolved.proxy,
                    jumper: resolved.jumper,
                };
                let client = SshClient::new(ssh_config, KnownHosts::new(&ctx.config_dir));
                let init_cmd = args
                    .get("initCmd")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let options = SshPtyOptions {
                    term: "xterm-256color".to_string(),
                    cols,
                    rows,
                    init_path: None,
                    init_cmd,
                };
                let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<Result<SshPty, yaet_connectors::SshError>>();
                let thread_shared = Arc::clone(&shared);
                std::thread::spawn(move || {
                    let rt = match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(rt) => rt,
                        Err(err) => {
                            let _ = ready_tx.send(Err(yaet_connectors::SshError {
                                code: "SESSION_ATTACH_FAILED".to_string(),
                                message: err.to_string(),
                                details: None,
                            }));
                            return;
                        }
                    };
                    rt.block_on(async move {
                        let connection = match client.connect().await {
                            Ok(connection) => std::sync::Arc::new(connection),
                            Err(err) => {
                                let _ = ready_tx.send(Err(err));
                                return;
                            }
                        };
                        let (ev_tx, mut ev_rx) =
                            tokio::sync::mpsc::unbounded_channel::<SshPtyEvent>();
                        let pty = match connection.open_pty(options, ev_tx).await {
                            Ok(pty) => pty,
                            Err(err) => {
                                let _ = ready_tx.send(Err(err));
                                connection.close().await;
                                return;
                            }
                        };
                        if ready_tx.send(Ok(pty)).is_err() {
                            connection.close().await;
                            return;
                        }
                        while let Some(event) = ev_rx.recv().await {
                            match event {
                                SshPtyEvent::Data(data) => {
                                    append_output(&thread_shared, data);
                                }
                                SshPtyEvent::Exit { exit_code, signal } => {
                                    let mut st = lock_state(&thread_shared);
                                    st.exit_code = exit_code.map(|v| v as i64);
                                    st.exit_signal = signal;
                                    st.closed = true;
                                    if st.ended_at.is_none() {
                                        st.ended_at = Some(now_ms());
                                    }
                                    break;
                                }
                            }
                        }
                        {
                            let mut st = lock_state(&thread_shared);
                            if !st.closed {
                                st.closed = true;
                                if st.ended_at.is_none() {
                                    st.ended_at = Some(now_ms());
                                }
                            }
                        }
                        connection.close().await;
                    });
                });
                let pty = match ready_rx.await {
                    Ok(Ok(pty)) => pty,
                    Ok(Err(err)) => {
                        return Ok(classify_session_error(
                            &err.code,
                            err.message,
                            &[("sessionId", json!(session_id)), ("target", json!(target))],
                        ))
                    }
                    Err(_) => {
                        return Ok(fail_session(
                            "SESSION_ATTACH_FAILED",
                            "SSH PTY thread terminated during startup",
                            hint_for_code("SESSION_ATTACH_FAILED"),
                            &[("sessionId", json!(session_id)), ("target", json!(target))],
                        ))
                    }
                };
                Arc::new(SessionEntry {
                    id: session_id.clone(),
                    target: target.to_string(),
                    meta,
                    shared: Arc::clone(&shared),
                    backend: SessionBackend::Ssh { pty },
                })
            }
            "telnet" => {
                let resolved = match resolve_agent_telnet_profile_config(args, ctx) {
                    Ok(config) => config,
                    Err(err) => {
                        let code = err.code.clone();
                        return Ok(classify_session_error(
                            &code,
                            err.message,
                            &[("sessionId", json!(session_id)), ("target", json!(target))],
                        ));
                    }
                };
                let meta = SessionMeta {
                    profile_id: Some(resolved.profile_id.clone()),
                    profile_name: Some(resolved.profile_name.clone()),
                    host: Some(resolved.host.clone()),
                    port: Some(resolved.port),
                    username: resolved.username.clone(),
                };
                let config = TelnetConfig {
                    host: resolved.host,
                    port: resolved.port,
                    username: resolved.username,
                    password: resolved.password,
                    proxy: resolved.proxy,
                    cols: cols as u16,
                    rows: rows as u16,
                };
                let (ready_tx, ready_rx) =
                    tokio::sync::oneshot::channel::<Result<TelnetPty, yaet_connectors::TelnetError>>();
                let thread_shared = Arc::clone(&shared);
                std::thread::spawn(move || {
                    let rt = match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(rt) => rt,
                        Err(err) => {
                            let _ = ready_tx.send(Err(yaet_connectors::TelnetError::new(
                                "SESSION_ATTACH_FAILED",
                                err.to_string(),
                            )));
                            return;
                        }
                    };
                    rt.block_on(async move {
                        let (ev_tx, mut ev_rx) =
                            tokio::sync::mpsc::unbounded_channel::<TelnetEvent>();
                        let pty = match TelnetPty::connect(config, ev_tx).await {
                            Ok(pty) => pty,
                            Err(err) => {
                                let _ = ready_tx.send(Err(err));
                                return;
                            }
                        };
                        if ready_tx.send(Ok(pty)).is_err() {
                            return;
                        }
                        while let Some(event) = ev_rx.recv().await {
                            match event {
                                TelnetEvent::Data(data) => {
                                    append_output(&thread_shared, data);
                                }
                                TelnetEvent::Disconnect { error, .. } => {
                                    let mut st = lock_state(&thread_shared);
                                    if let Some(error) = error {
                                        st.last_error = Some(error);
                                    }
                                    st.closed = true;
                                    if st.ended_at.is_none() {
                                        st.ended_at = Some(now_ms());
                                    }
                                    break;
                                }
                            }
                        }
                        let mut st = lock_state(&thread_shared);
                        if !st.closed {
                            st.closed = true;
                        }
                        if st.ended_at.is_none() {
                            st.ended_at = Some(now_ms());
                        }
                    });
                });
                let pty = match ready_rx.await {
                    Ok(Ok(pty)) => pty,
                    Ok(Err(err)) => {
                        return Ok(classify_session_error(
                            &err.code,
                            err.message,
                            &[("sessionId", json!(session_id)), ("target", json!(target))],
                        ))
                    }
                    Err(_) => {
                        return Ok(fail_session(
                            "SESSION_ATTACH_FAILED",
                            "Telnet session thread terminated during startup",
                            hint_for_code("SESSION_ATTACH_FAILED"),
                            &[("sessionId", json!(session_id)), ("target", json!(target))],
                        ))
                    }
                };
                Arc::new(SessionEntry {
                    id: session_id.clone(),
                    target: target.to_string(),
                    meta,
                    shared: Arc::clone(&shared),
                    backend: SessionBackend::Telnet { pty },
                })
            }
            "serial" => {
                let resolved = match resolve_agent_serial_profile_config(args, ctx) {
                    Ok(config) => config,
                    Err(err) => {
                        let code = err.code.clone();
                        return Ok(classify_session_error(
                            &code,
                            err.message,
                            &[("sessionId", json!(session_id)), ("target", json!(target))],
                        ));
                    }
                };
                let meta = SessionMeta {
                    profile_id: Some(resolved.profile_id.clone()),
                    profile_name: Some(resolved.profile_name.clone()),
                    host: Some(resolved.path.clone()),
                    port: None,
                    username: None,
                };
                let config = SerialConfig {
                    path: resolved.path,
                    baud_rate: resolved.baud_rate,
                    data_bits: resolved.data_bits,
                    stop_bits: resolved.stop_bits,
                    parity: resolved.parity,
                    rtscts: resolved.rtscts,
                    xon: resolved.xon,
                    xoff: resolved.xoff,
                };
                let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<SerialEvent>();
                let pty = match SerialPty::open(config, ev_tx) {
                    Ok(pty) => pty,
                    Err(err) => {
                        return Ok(classify_session_error(
                            &err.code,
                            err.message,
                            &[("sessionId", json!(session_id)), ("target", json!(target))],
                        ))
                    }
                };
                let thread_shared = Arc::clone(&shared);
                std::thread::spawn(move || {
                    while let Some(event) = ev_rx.blocking_recv() {
                        match event {
                            SerialEvent::Data(data) => append_output(&thread_shared, data),
                            SerialEvent::Disconnect { error } => {
                                let mut st = lock_state(&thread_shared);
                                if let Some(error) = error {
                                    st.last_error = Some(error);
                                }
                                st.closed = true;
                                if st.ended_at.is_none() {
                                    st.ended_at = Some(now_ms());
                                }
                                break;
                            }
                        }
                    }
                    let mut st = lock_state(&thread_shared);
                    if !st.closed {
                        st.closed = true;
                    }
                    if st.ended_at.is_none() {
                        st.ended_at = Some(now_ms());
                    }
                });
                Arc::new(SessionEntry {
                    id: session_id.clone(),
                    target: target.to_string(),
                    meta,
                    shared: Arc::clone(&shared),
                    backend: SessionBackend::Serial { pty },
                })
            }
            _ => unreachable!(),
        };

        {
            let mut sessions = self.lock_sessions();
            sessions.insert(session_id.clone(), Arc::clone(&entry));
        }

        if backend == "local" {
            if let Some(init_cmd) = args
                .get("initCmd")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let line = format!("{}\n", init_cmd.replace(['\r', '\n'], ""));
                if !matches!(entry.write(line.as_bytes()), Ok(true)) {
                    let mut st = lock_state(&shared);
                    st.closed = true;
                    st.ended_at = Some(now_ms());
                    st.last_error = Some("PTY write returned false".into());
                }
            }
        }
        if let Some(command) = args
            .get("command")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            let line = format!("{}\n", command.replace(['\r', '\n'], ""));
            if !matches!(entry.write(line.as_bytes()), Ok(true)) {
                let mut st = lock_state(&shared);
                st.closed = true;
                st.ended_at = Some(now_ms());
                st.last_error = Some("PTY write returned false".into());
            }
        }

        let waited = wait_for_output(&entry, wait_ms, idle_ms, 0).await;
        let read = {
            let mut st = lock_state(&shared);
            let read = read_output(&st, st.last_offset, max_output_bytes as u64, max_output_bytes);
            st.last_offset = read.next_offset;
            read
        };
        let status = if waited.closed { "closed" } else { "open" };
        Ok(output_result(
            &entry,
            &read,
            status,
            wait_ms,
            idle_ms,
            max_output_bytes,
            &[
                ("rows", json!(rows)),
                ("cols", json!(cols)),
                ("idle", json!(waited.idle)),
                ("timedOut", json!(waited.timed_out)),
            ],
        ))
    }

    pub async fn send(
        &self,
        ctx: &ToolContext,
        args: &Value,
    ) -> Result<Value, ToolError> {
        let Some(session_id) = args
            .get("sessionId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return Ok(fail_session(
                "SESSION_ID_REQUIRED",
                "Missing sessionId",
                Some("Call session_attach first."),
                &[],
            ));
        };
        let input = match args.get("input") {
            Some(Value::Null) | None => {
                return Ok(fail_session(
                    "INPUT_REQUIRED",
                    "Missing input",
                    Some("Provide input text, or use session_read to observe output."),
                    &[("sessionId", json!(session_id))],
                ))
            }
            Some(Value::String(s)) => s.clone(),
            Some(other) => other.to_string(),
        };
        let entry = {
            let sessions = self.lock_sessions();
            sessions.get(session_id).cloned()
        };
        let Some(entry) = entry else {
            return Ok(fail_session(
                "SESSION_NOT_FOUND",
                format!("Session not found: {session_id}"),
                Some("Call session_list to see tracked sessions."),
                &[("sessionId", json!(session_id))],
            ));
        };
        {
            let st = lock_state(&entry.shared);
            if st.closed {
                return Ok(fail_session(
                    "SESSION_CLOSED",
                    format!("Session is closed: {session_id}"),
                    Some("Call session_close or open a new session."),
                    &[("sessionId", json!(session_id))],
                ));
            }
        }
        let raw = args.get("raw").and_then(Value::as_bool).unwrap_or(false);
        let enter_false = args
            .get("enter")
            .and_then(Value::as_bool)
            .is_some_and(|v| !v);
        let text = if raw || enter_false {
            input
        } else {
            format!("{input}\n")
        };
        let wait_ms = parse_wait_ms(args.get("waitSeconds"), DEFAULT_SEND_WAIT_MS);
        let idle_ms = parse_idle_ms(args.get("idleMs"), DEFAULT_IDLE_MS);
        let start_bytes = {
            let st = lock_state(&entry.shared);
            st.output_bytes
        };
        let written = match entry.write(text.as_bytes()) {
            Ok(written) => written,
            Err(err) => {
                let mut st = lock_state(&entry.shared);
                st.closed = true;
                st.ended_at = Some(now_ms());
                st.last_error.get_or_insert(err);
                false
            }
        };
        if !written {
            let last_error = {
                let mut st = lock_state(&entry.shared);
                if !st.closed {
                    st.closed = true;
                    st.ended_at = Some(now_ms());
                }
                st.last_error
                    .get_or_insert_with(|| "PTY write returned false".to_string())
                    .clone()
            };
            return Ok(fail_session(
                "SESSION_CLOSED",
                format!("Session is not writable: {session_id}"),
                Some(&last_error),
                &[("sessionId", json!(session_id))],
            ));
        }
        let waited = wait_for_output(&entry, wait_ms, idle_ms, start_bytes).await;
        let max_output_bytes = ctx.effective_max_output_bytes();
        let read = {
            let mut st = lock_state(&entry.shared);
            let offset = st.last_offset;
            let read = read_output(&st, offset, max_output_bytes as u64, max_output_bytes);
            st.last_offset = read.next_offset;
            read
        };
        let status = if waited.closed { "closed" } else { "send" };
        let st_closed = {
            let st = lock_state(&entry.shared);
            st.closed
        };
        Ok(output_result(
            &entry,
            &read,
            status,
            wait_ms,
            idle_ms,
            max_output_bytes,
            &[
                ("idle", json!(waited.idle)),
                ("timedOut", json!(waited.timed_out)),
                ("outputBytes", json!(waited.output_delta)),
                ("closed", json!(st_closed)),
            ],
        ))
    }

    pub async fn read(
        &self,
        ctx: &ToolContext,
        args: &Value,
    ) -> Result<Value, ToolError> {
        let Some(session_id) = args
            .get("sessionId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return Ok(fail_session(
                "SESSION_ID_REQUIRED",
                "Missing sessionId",
                Some("Call session_attach first."),
                &[],
            ));
        };
        let entry = {
            let sessions = self.lock_sessions();
            sessions.get(session_id).cloned()
        };
        let Some(entry) = entry else {
            return Ok(fail_session(
                "SESSION_NOT_FOUND",
                format!("Session not found: {session_id}"),
                Some("Call session_list to see tracked sessions."),
                &[("sessionId", json!(session_id))],
            ));
        };

        if let Some(last_n_value) = args.get("lastN").filter(|v| !v.is_null()) {
            let n = last_n_value
                .as_f64()
                .or_else(|| last_n_value.as_str().and_then(|s| s.parse::<f64>().ok()))
                .filter(|v| v.is_finite() && *v > 0.0)
                .unwrap_or(50.0)
                .clamp(1.0, 1000.0) as usize;
            let st = lock_state(&entry.shared);
            let bytes = buffered_text(&st);
            let full = String::from_utf8_lossy(&bytes);
            let lines: Vec<&str> = full
                .split('\n')
                .map(|line| line.strip_suffix('\r').unwrap_or(line))
                .collect();
            let start = lines.len().saturating_sub(n);
            let stdout = lines[start..].join("\n");
            let mut map = Map::new();
            map.insert("ok".into(), json!(true));
            map.insert("exitCode".into(), Value::Null);
            map.insert("stdout".into(), json!(stdout));
            map.insert("stderr".into(), json!(""));
            map.insert("truncated".into(), json!(false));
            map.insert("totalBytes".into(), json!(stdout.len()));
            for (k, v) in public_fields(&entry, &st) {
                map.insert(k, v);
            }
            return Ok(Value::Object(map));
        }

        let wait_ms = parse_wait_ms(args.get("waitSeconds"), DEFAULT_READ_WAIT_MS);
        let idle_ms = parse_idle_ms(args.get("idleMs"), DEFAULT_IDLE_MS);
        let offset = match args.get("offset").filter(|v| !v.is_null()) {
            Some(v) => parse_non_negative(v).unwrap_or(0),
            None => {
                let st = lock_state(&entry.shared);
                st.last_offset
            }
        };
        let max_output_bytes = ctx.effective_max_output_bytes();
        let limit = match args.get("limitBytes").filter(|v| !v.is_null()) {
            Some(v) => parse_non_negative(v).unwrap_or(max_output_bytes as u64),
            None => max_output_bytes as u64,
        };
        let start_bytes = {
            let st = lock_state(&entry.shared);
            st.output_bytes
        };
        let waited = wait_for_output(&entry, wait_ms, idle_ms, start_bytes).await;
        let read = {
            let mut st = lock_state(&entry.shared);
            let read = read_output(&st, offset, limit, max_output_bytes);
            st.last_offset = read.next_offset;
            read
        };
        let status = if waited.closed { "closed" } else { "read" };
        Ok(output_result(
            &entry,
            &read,
            status,
            wait_ms,
            idle_ms,
            max_output_bytes,
            &[
                ("idle", json!(waited.idle)),
                ("timedOut", json!(waited.timed_out)),
                ("outputBytes", json!(waited.output_delta)),
                ("closed", json!(waited.closed)),
            ],
        ))
    }

    pub async fn close(
        &self,
        ctx: &ToolContext,
        args: &Value,
    ) -> Result<Value, ToolError> {
        let Some(session_id) = args
            .get("sessionId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return Ok(fail_session(
                "SESSION_ID_REQUIRED",
                "Missing sessionId",
                Some("Call session_attach first."),
                &[],
            ));
        };
        let entry = {
            let mut sessions = self.lock_sessions();
            sessions.remove(session_id)
        };
        let Some(entry) = entry else {
            return Ok(fail_session(
                "SESSION_NOT_FOUND",
                format!("Session not found: {session_id}"),
                Some("Call session_list to see tracked sessions."),
                &[("sessionId", json!(session_id))],
            ));
        };
        let max_output_bytes = ctx.effective_max_output_bytes();
        let read = {
            let mut st = lock_state(&entry.shared);
            let offset = st.last_offset;
            let read = read_output(&st, offset, max_output_bytes as u64, max_output_bytes);
            st.last_offset = read.next_offset;
            read
        };
        {
            let mut st = lock_state(&entry.shared);
            st.closing = true;
        }
        entry.close_backend();
        let st = {
            let mut st = lock_state(&entry.shared);
            st.closed = true;
            if st.ended_at.is_none() {
                st.ended_at = Some(now_ms());
            }
            st
        };
        let mut map = Map::new();
        map.insert("ok".into(), json!(true));
        map.insert("code".into(), json!("OK"));
        map.insert("exitCode".into(), Value::Null);
        for (k, v) in public_fields(&entry, &st) {
            map.insert(k, v);
        }
        map.insert("closed".into(), json!(true));
        map.insert("offset".into(), json!(read.offset));
        map.insert("nextOffset".into(), json!(read.next_offset));
        map.insert("stdout".into(), json!(read.stdout));
        map.insert("stderr".into(), json!(""));
        map.insert("truncated".into(), json!(read.truncated));
        map.insert("dropped".into(), json!(read.dropped));
        map.insert("totalBytes".into(), json!(read.total_bytes));
        map.insert("capturedBytes".into(), json!(st.output_bytes));
        Ok(Value::Object(map))
    }

    pub fn list(&self) -> Value {
        let mut sessions = self.lock_sessions();
        self.prune_locked(&mut sessions);
        let mut list = Vec::new();
        for entry in sessions.values() {
            let st = lock_state(&entry.shared);
            list.push(Value::Object(public_fields(entry, &st)));
        }
        json!({
            "ok": true,
            "code": "OK",
            "count": list.len(),
            "sessions": list,
        })
    }
}

static GLOBAL_SESSIONS: LazyLock<SessionRegistry> = LazyLock::new(SessionRegistry::from_env);

pub fn global() -> &'static SessionRegistry {
    &GLOBAL_SESSIONS
}
