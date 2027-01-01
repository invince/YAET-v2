//! External plugin sidecar runtime: one plugin = one executable process,
//! communicating over stdio with line-delimited JSON-RPC.
//!
//! Wire format (version 1):
//!   host -> child
//!     {"t":"init","protocolVersion","pluginId","manifest","configDir","allowedCapabilities":[...]}
//!     {"t":"call","id","kind":"invoke|send","channel","data"}
//!     {"t":"cap.result","id","ok","value","error"}
//!   child -> host
//!     {"t":"ready"}
//!     {"t":"fatal","error":{code,message}}
//!     {"t":"log","level","parts":[...]}
//!     {"t":"call.result","id","ok","value","error"}
//!     {"t":"cap","id","cap","method","args":[...]}
//!     {"t":"event","channel","data"}
//!
//! The host answers capability requests (`log.write`, `settings.get`,
//! `platform.get`, `secrets.list`, `secrets.findOne`, `webContents.send`) and
//! never forwards raw host memory or credentials.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::manifest::PluginManifest;

pub const PROTOCOL_VERSION: u32 = 1;
pub const DEFAULT_READY_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_CALL_TIMEOUT_MS: u64 = 30_000;

#[derive(Debug, Clone)]
pub struct SidecarError {
    pub code: String,
    pub message: String,
}

impl SidecarError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for SidecarError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for SidecarError {}

/// Host-side hooks the sidecar may call through capabilities.
pub trait CapabilityHost: Send + Sync {
    fn log(&self, level: &str, parts: &[Value]);
    fn settings(&self) -> Value {
        json!({})
    }
    fn platform(&self) -> Value {
        json!({})
    }
    fn secrets(&self, secret_types: &[String]) -> Vec<Value> {
        let _ = secret_types;
        Vec::new()
    }
    fn emit(&self, channel: &str, data: &Value) -> Result<(), SidecarError> {
        let _ = (channel, data);
        Err(SidecarError::new(
            "PLUGIN_CAPABILITY_UNAVAILABLE",
            "event emission is not available in this host",
        ))
    }
}

pub struct NoopHost;

impl CapabilityHost for NoopHost {
    fn log(&self, _level: &str, _parts: &[Value]) {}
}

struct PendingEntry {
    result: Option<Result<Value, SidecarError>>,
}

struct ReadyState {
    ready: bool,
    error: Option<SidecarError>,
}

struct Shared {
    pending: Mutex<HashMap<String, PendingEntry>>,
    ready: Mutex<ReadyState>,
    ready_cv: Condvar,
    alive: AtomicBool,
    next_id: AtomicU64,
    stderr_tail: Mutex<String>,
    stdin: Mutex<Option<ChildStdin>>,
    events: Mutex<Vec<(String, Value)>>,
}

impl Shared {
    fn write(&self, message: &Value) -> Result<(), SidecarError> {
        let mut guard = self
            .stdin
            .lock()
            .map_err(|_| SidecarError::new("PLUGIN_RUNTIME_START_FAILED", "stdin poisoned"))?;
        let Some(stdin) = guard.as_mut() else {
            return Err(SidecarError::new(
                "PLUGIN_RUNTIME_EXITED",
                "plugin sidecar is not running",
            ));
        };
        let line = serde_json::to_string(message)
            .map_err(|err| SidecarError::new("PLUGIN_RUNTIME_START_FAILED", err.to_string()))?;
        stdin
            .write_all(line.as_bytes())
            .and_then(|_| stdin.write_all(b"\n"))
            .and_then(|_| stdin.flush())
            .map_err(|err| SidecarError::new("PLUGIN_RUNTIME_EXITED", err.to_string()))
    }
}

pub struct SidecarRuntime {
    child: Mutex<Option<Child>>,
    shared: Arc<Shared>,
    plugin_id: String,
    request_timeout: Duration,
}

impl SidecarRuntime {
    /// Spawn the sidecar for `manifest` at `plugin_dir` with `executable`.
    pub fn start(
        plugin_id: &str,
        manifest: &PluginManifest,
        plugin_dir: &std::path::Path,
        executable: &std::path::Path,
        host: Arc<dyn CapabilityHost>,
        ready_timeout: Duration,
    ) -> Result<Self, SidecarError> {
        let mut command = Command::new(executable);
        command
            .current_dir(plugin_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_remove("YAET_MASTER_KEY")
            .env_remove("YAET_MASTER_KEY_FILE");
        // AppImage's AppRun (linuxdeploy gtk/python hooks) points PYTHONHOME /
        // PYTHONPATH / PERLLIB / LD_LIBRARY_PATH at its own mount, where no
        // python stdlib lives. A sidecar is an ordinary system executable —
        // the WebDAV example is `#!/usr/bin/env python3` — and inheriting those
        // makes python abort before it can print `ready`, which surfaces as
        // PLUGIN_RUNTIME_START_FAILED "plugin sidecar exited before ready".
        // Spawn plugins with the same environment a shell would see.
        for var in [
            "PYTHONHOME",
            "PYTHONPATH",
            "PERLLIB",
            "PERL5LIB",
            "LD_LIBRARY_PATH",
            "LD_PRELOAD",
            "GDK_PIXBUF_MODULE_FILE",
            "GTK_IM_MODULE_FILE",
            "GTK_DATA_PREFIX",
            "GTK_EXE_PREFIX",
            "GTK_PATH",
            "GSETTINGS_SCHEMA_DIR",
            "XDG_DATA_DIRS",
            "APPDIR",
            "APPIMAGE",
            "ARGV0",
            "OWD",
        ] {
            command.env_remove(var);
        }
        if let Some(backend) = &manifest.backend {
            command.args(&backend.arguments);
        }
        let mut child = command
            .spawn()
            .map_err(|err| SidecarError::new("PLUGIN_RUNTIME_START_FAILED", err.to_string()))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| SidecarError::new("PLUGIN_RUNTIME_START_FAILED", "no stdin pipe"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| SidecarError::new("PLUGIN_RUNTIME_START_FAILED", "no stdout pipe"))?;
        let stderr = child.stderr.take();

        let shared = Arc::new(Shared {
            pending: Mutex::new(HashMap::new()),
            ready: Mutex::new(ReadyState {
                ready: false,
                error: None,
            }),
            ready_cv: Condvar::new(),
            alive: AtomicBool::new(true),
            next_id: AtomicU64::new(1),
            stderr_tail: Mutex::new(String::new()),
            stdin: Mutex::new(Some(stdin)),
            events: Mutex::new(Vec::new()),
        });

        if let Some(stderr) = stderr {
            let tail = Arc::clone(&shared);
            std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    if let Ok(mut guard) = tail.stderr_tail.lock() {
                        guard.push_str(&line);
                        guard.push('\n');
                        let excess = guard.len().saturating_sub(4096);
                        if excess > 0 {
                            guard.drain(..excess);
                        }
                    }
                }
            });
        }

        let init = json!({
            "t": "init",
            "protocolVersion": PROTOCOL_VERSION,
            "pluginId": plugin_id,
            "manifest": serde_json::to_value(manifest).unwrap_or(Value::Null),
            "configDir": yaet_core::app_config_path().to_string_lossy(),
            "allowedCapabilities": [
                "log.write", "settings.get", "platform.get",
                "secrets.list", "secrets.findOne", "webContents.send"
            ],
        });
        shared.write(&init)?;

        let reader_shared = Arc::clone(&shared);
        let reader_plugin_id = plugin_id.to_string();
        let secret_types = manifest.secret_types.clone();
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
                    continue;
                };
                handle_message(
                    &reader_shared,
                    &reader_plugin_id,
                    &secret_types,
                    host.as_ref(),
                    &msg,
                );
            }
            reader_shared.alive.store(false, Ordering::SeqCst);
            if let Ok(mut pending) = reader_shared.pending.lock() {
                for (_, entry) in pending.iter_mut() {
                    if entry.result.is_none() {
                        entry.result = Some(Err(SidecarError::new(
                            "PLUGIN_RUNTIME_EXITED",
                            "plugin sidecar exited",
                        )));
                    }
                }
            }
            if let Ok(mut ready) = reader_shared.ready.lock() {
                if !ready.ready && ready.error.is_none() {
                    ready.error = Some(SidecarError::new(
                        "PLUGIN_RUNTIME_START_FAILED",
                        "plugin sidecar exited before ready",
                    ));
                }
            }
            reader_shared.ready_cv.notify_all();
        });

        let runtime = Self {
            child: Mutex::new(Some(child)),
            shared: Arc::clone(&shared),
            plugin_id: plugin_id.to_string(),
            request_timeout: Duration::from_millis(DEFAULT_CALL_TIMEOUT_MS),
        };
        runtime.wait_for_ready(ready_timeout)?;
        Ok(runtime)
    }

    fn wait_for_ready(&self, timeout: Duration) -> Result<(), SidecarError> {
        let mut state = self
            .shared
            .ready
            .lock()
            .map_err(|_| SidecarError::new("PLUGIN_RUNTIME_START_FAILED", "ready state poisoned"))?;
        let deadline = Instant::now() + timeout;
        loop {
            if state.ready {
                return Ok(());
            }
            if let Some(err) = &state.error {
                return Err(err.clone());
            }
            let now = Instant::now();
            if now >= deadline {
                let tail = self
                    .shared
                    .stderr_tail
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                let suffix = if tail.trim().is_empty() {
                    String::new()
                } else {
                    format!(" (stderr: {})", tail.trim())
                };
                return Err(SidecarError::new(
                    "PLUGIN_RUNTIME_TIMEOUT",
                    format!(
                        "Plugin '{}' did not become ready within {}ms{}",
                        self.plugin_id,
                        timeout.as_millis(),
                        suffix
                    ),
                ));
            }
            let (guard, _) = self
                .shared
                .ready_cv
                .wait_timeout(state, deadline - now)
                .map_err(|_| SidecarError::new("PLUGIN_RUNTIME_START_FAILED", "ready state poisoned"))?;
            state = guard;
        }
    }

    pub fn is_alive(&self) -> bool {
        if !self.shared.alive.load(Ordering::SeqCst) {
            return false;
        }
        let mut guard = match self.child.lock() {
            Ok(g) => g,
            Err(_) => return false,
        };
        let Some(child) = guard.as_mut() else {
            return false;
        };
        match child.try_wait() {
            Ok(None) => true,
            Ok(Some(_)) => {
                self.shared.alive.store(false, Ordering::SeqCst);
                false
            }
            Err(_) => false,
        }
    }

    /// Call a declared channel. The caller (host) is responsible for the
    /// channel gate before calling this.
    pub fn call(&self, kind: &str, channel: &str, data: Value) -> Result<Value, SidecarError> {
        if !self.is_alive() {
            return Err(SidecarError::new(
                "PLUGIN_RUNTIME_EXITED",
                "plugin sidecar is not running",
            ));
        }
        let id = format!("c{}", self.shared.next_id.fetch_add(1, Ordering::SeqCst));
        {
            let mut pending = self
                .shared
                .pending
                .lock()
                .map_err(|_| SidecarError::new("PLUGIN_RUNTIME_EXITED", "pending poisoned"))?;
            pending.insert(id.clone(), PendingEntry { result: None });
        }
        let request = json!({
            "t": "call",
            "id": id,
            "kind": kind,
            "channel": channel,
            "data": data,
        });
        if let Err(err) = self.shared.write(&request) {
            if let Ok(mut pending) = self.shared.pending.lock() {
                pending.remove(&id);
            }
            return Err(err);
        }
        let deadline = Instant::now() + self.request_timeout;
        loop {
            let mut pending = self
                .shared
                .pending
                .lock()
                .map_err(|_| SidecarError::new("PLUGIN_RUNTIME_EXITED", "pending poisoned"))?;
            if let Some(entry) = pending.get_mut(&id) {
                if let Some(result) = entry.result.take() {
                    pending.remove(&id);
                    return result;
                }
            } else {
                return Err(SidecarError::new(
                    "PLUGIN_RUNTIME_EXITED",
                    "plugin sidecar exited",
                ));
            }
            if Instant::now() >= deadline {
                pending.remove(&id);
                return Err(SidecarError::new(
                    "PLUGIN_CALL_TIMEOUT",
                    format!("Plugin call timed out: {channel}"),
                ));
            }
            drop(pending);
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Events the sidecar pushed through `webContents.send` since the last drain.
    pub fn take_events(&self) -> Vec<(String, Value)> {
        match self.shared.events.lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(_) => Vec::new(),
        }
    }

    pub fn stop(&self) {
        self.shared.alive.store(false, Ordering::SeqCst);
        if let Ok(mut stdin) = self.shared.stdin.lock() {
            if let Some(mut pipe) = stdin.take() {
                let _ = pipe.flush();
            }
        }
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        self.shared.ready_cv.notify_all();
    }
}

impl Drop for SidecarRuntime {
    fn drop(&mut self) {
        self.stop();
    }
}

fn handle_message(
    shared: &Arc<Shared>,
    plugin_id: &str,
    secret_types: &[String],
    host: &dyn CapabilityHost,
    msg: &Value,
) {
    match msg.get("t").and_then(Value::as_str).unwrap_or("") {
        "ready" => {
            if let Ok(mut state) = shared.ready.lock() {
                state.ready = true;
                state.error = None;
            }
            shared.ready_cv.notify_all();
        }
        "fatal" => {
            let err = parse_error(msg.get("error"));
            if let Ok(mut state) = shared.ready.lock() {
                state.error = Some(err);
            }
            shared.ready_cv.notify_all();
        }
        "log" => {
            let level = msg.get("level").and_then(Value::as_str).unwrap_or("info");
            let parts: Vec<Value> = msg
                .get("parts")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            host.log(level, &parts);
        }
        "call.result" => {
            let id = msg.get("id").and_then(Value::as_str).unwrap_or("").to_string();
            let ok = msg.get("ok").and_then(Value::as_bool).unwrap_or(false);
            let result = if ok {
                Ok(msg.get("value").cloned().unwrap_or(Value::Null))
            } else {
                Err(parse_error(msg.get("error")))
            };
            if let Ok(mut pending) = shared.pending.lock() {
                if let Some(entry) = pending.get_mut(&id) {
                    entry.result = Some(result);
                }
            }
        }
        "cap" => {
            let id = msg.get("id").cloned().unwrap_or(Value::Null);
            let cap = msg.get("cap").and_then(Value::as_str).unwrap_or("");
            let args = msg
                .get("args")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let outcome = run_capability(plugin_id, secret_types, host, cap, &args);
            let reply = match outcome {
                Ok(value) => json!({"t":"cap.result","id":id,"ok":true,"value":value}),
                Err(err) => json!({
                    "t":"cap.result","id":id,"ok":false,
                    "error":{"code":err.code,"message":err.message}
                }),
            };
            let _ = shared.write(&reply);
        }
        "event" => {
            let channel = msg.get("channel").and_then(Value::as_str).unwrap_or("");
            let data = msg.get("data").cloned().unwrap_or(Value::Null);
            if !channel.is_empty() {
                if let Ok(mut events) = shared.events.lock() {
                    events.push((channel.to_string(), data));
                }
            }
        }
        _ => {}
    }
}

fn parse_error(value: Option<&Value>) -> SidecarError {
    match value {
        Some(Value::Object(map)) => SidecarError::new(
            map.get("code").and_then(Value::as_str).unwrap_or("PLUGIN_CALL_FAILED"),
            map.get("message").and_then(Value::as_str).unwrap_or("plugin call failed"),
        ),
        Some(Value::String(s)) => SidecarError::new("PLUGIN_CALL_FAILED", s.clone()),
        _ => SidecarError::new("PLUGIN_CALL_FAILED", "plugin call failed"),
    }
}

/// Filter a secret list by the manifest's `secretTypes` (case-insensitive).
fn filtered_secrets(secrets: Vec<Value>, secret_types: &[String]) -> Vec<Value> {
    secrets
        .into_iter()
        .filter(|secret| {
            let ty = secret
                .get("secretType")
                .or_else(|| secret.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_uppercase();
            secret_types.iter().any(|allowed| allowed.to_uppercase() == ty)
        })
        .collect()
}

fn run_capability(
    plugin_id: &str,
    secret_types: &[String],
    host: &dyn CapabilityHost,
    cap: &str,
    args: &[Value],
) -> Result<Value, SidecarError> {
    match cap {
        "log.write" => {
            let level = args.first().and_then(Value::as_str).unwrap_or("info");
            let parts = args
                .get(1)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            host.log(level, &parts);
            Ok(Value::Null)
        }
        "settings.get" => Ok(host.settings()),
        "platform.get" => Ok(host.platform()),
        "secrets.list" => {
            let secrets = filtered_secrets(host.secrets(secret_types), secret_types);
            Ok(json!({ "secrets": secrets }))
        }
        "secrets.findOne" => {
            let query = args.first().cloned().unwrap_or(json!({}));
            let secrets = filtered_secrets(host.secrets(secret_types), secret_types);
            let found = secrets.into_iter().find(|secret| {
                query
                    .get("id")
                    .and_then(Value::as_str)
                    .map(|id| secret.get("id").and_then(Value::as_str) == Some(id))
                    .unwrap_or(false)
                    || query
                        .get("name")
                        .and_then(Value::as_str)
                        .map(|name| secret.get("name").and_then(Value::as_str) == Some(name))
                        .unwrap_or(false)
            });
            Ok(json!({ "secret": found }))
        }
        "webContents.send" => {
            let channel = args.first().and_then(Value::as_str).unwrap_or("");
            let data = args.get(1).cloned().unwrap_or(Value::Null);
            host.emit(channel, &data)?;
            Ok(Value::Null)
        }
        other => {
            let _ = plugin_id;
            Err(SidecarError::new(
                "PLUGIN_CAPABILITY_UNKNOWN",
                format!("Unknown plugin capability: {other}"),
            ))
        }
    }
}
