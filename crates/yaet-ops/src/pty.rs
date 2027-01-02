//! Terminal (PTY) session ops for local / SSH / Telnet / serial terminals.
//!
//! Mirrors v1 `runtime/ops/sessions`: profile resolution, credential lookup,
//! session bookkeeping, output forwarding and recording live here; the Tauri
//! layer only adapts the `Channel<PtyEvent>` and the state handle.

use std::collections::HashMap;
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use base64::Engine;
use serde::Serialize;
use serde_json::{json, Value};
use yaet_connectors::{
    list_serial_ports, LocalPty, PtyOptions,
    SerialConfig, SerialEvent, SerialPty, SshClient, SshConfig, SshConnection, SshPty,
    SshPtyEvent, SshPtyOptions, TelnetConfig, TelnetEvent, TelnetPty, TrustedHostKey,
};
use yaet_core::{KnownHosts, YaetEnv};
use yaet_keyring::resolve_master_key;
use yaet_session::SessionRecorderRegistry;
use yaet_tools::{
    resolve_serial_profile_by_ref, resolve_ssh_profile_by_ref, resolve_telnet_profile_by_ref,
    resolve_winrm_profile_by_ref, ToolContext,
};

use crate::{SshCommandError, TrustOnceInput};

#[derive(Clone, Default)]
pub struct PtyState {
    sessions: Arc<Mutex<HashMap<String, PtyEntry>>>,
}

struct PtyEntry {
    kind: PtyKind,
    connection: Option<Arc<SshConnection>>,
    metrics: Mutex<MetricsCpuState>,
}

#[derive(Default)]
struct MetricsCpuState {
    last: Option<(u64, u64)>,
}

enum PtyKind {
    Local(Mutex<LocalPty>),
    Ssh(SshPty),
    Telnet(TelnetPty),
    Serial(SerialPty),
    Winrm(WinrmPty),
}

/// WinRM has no PTY: this is a line-mode terminal. Keystrokes are echoed and
/// buffered here, and each Enter runs the line as a PowerShell pipeline in a
/// persistent PSRP runspace (so `cd`/variables survive) and writes the output
/// back (see `open_winrm`).
struct WinrmPty {
    input: tokio::sync::mpsc::UnboundedSender<String>,
}

impl WinrmPty {
    fn write(&self, data: &[u8]) -> bool {
        self.input
            .send(String::from_utf8_lossy(data).into_owned())
            .is_ok()
    }
    fn close(&self) {}
}

/// Terminal output needs CRLF; WinRM returns LF or CRLF.
pub fn winrm_term_text(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\n', "\r\n")
}

#[derive(Clone, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum PtyEvent {
    Data { data: String },
    Exit { code: Option<u32> },
    Error { message: String },
}

pub type EventSink = Arc<dyn Fn(PtyEvent) + Send + Sync>;

fn context() -> ToolContext {
    let env = YaetEnv::detect();
    let keyring = yaet_keyring::Keyring::new(yaet_core::app_config_path(), env);
    let master = resolve_master_key(None, Some(&keyring)).ok().map(|r| r.key);
    let mut ctx = ToolContext::new(yaet_core::app_config_path(), env);
    if let Some(key) = master.filter(|k| !k.is_empty()) {
        ctx = ctx.with_master_key(key);
    }
    ctx
}

fn ensure_free(state: &PtyState, id: &str) -> Result<(), SshCommandError> {
    if state
        .sessions
        .lock()
        .map_err(|_| SshCommandError::plain("INTERNAL", "pty state poisoned"))?
        .contains_key(id)
    {
        return Err(SshCommandError::plain(
            "PTY_ALREADY_OPEN",
            format!("pty session '{id}' already exists"),
        ));
    }
    Ok(())
}

fn remove_session(state: &PtyState, id: &str) -> Option<PtyEntry> {
    state.sessions.lock().ok().and_then(|mut map| map.remove(id))
}

pub fn open_local(
    state: &PtyState,
    recorder: &Arc<SessionRecorderRegistry>,
    id: String,
    cols: u16,
    rows: u16,
    exec: Option<String>,
    cwd: Option<String>,
    on_event: EventSink,
) -> Result<(), SshCommandError> {
    ensure_free(state, &id)?;

    let spawned = LocalPty::spawn(&PtyOptions {
        exec,
        cwd,
        cols,
        rows,
        env: Vec::new(),
    })
    .map_err(|e| SshCommandError::plain("PTY_ERROR", e.to_string()))?;

    let reader = spawned.reader;
    let child = spawned.child;
    let pty = spawned.pty;

    state
        .sessions
        .lock()
        .map_err(|_| SshCommandError::plain("INTERNAL", "pty state poisoned"))?
        .insert(
            id.clone(),
            PtyEntry {
                kind: PtyKind::Local(Mutex::new(pty)),
                connection: None,
                metrics: Mutex::new(MetricsCpuState::default()),
            },
        );

    let run_state = state.clone();
    let thread_id = id.clone();
    let recorder_registry = Arc::clone(recorder);
    thread::spawn(move || {
        let mut reader = reader;
        let mut child = child;
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let text = String::from_utf8_lossy(&buf[..n]);
                    recorder_registry.output(&thread_id, &text);
                    let data = base64::engine::general_purpose::STANDARD.encode(&buf[..n]);
                    on_event(PtyEvent::Data { data });
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    on_event(PtyEvent::Error {
                        message: err.to_string(),
                    });
                    break;
                }
            }
        }

        let code = match child.wait() {
            Ok(status) => Some(status.exit_code()),
            Err(_) => None,
        };
        on_event(PtyEvent::Exit { code });
        remove_session(&run_state, &thread_id);
    });

    Ok(())
}

pub fn write(state: &PtyState, id: &str, data: String) -> Result<(), String> {
    let sessions = state.sessions.lock().map_err(|_| "pty state poisoned".to_string())?;
    let entry = sessions.get(id).ok_or_else(|| format!("pty session '{id}' not found"))?;
    match &entry.kind {
        PtyKind::Local(pty) => {
            let mut pty = pty.lock().map_err(|_| "pty session poisoned".to_string())?;
            pty.write(data.as_bytes()).map_err(|e| format!("pty write failed: {e}"))
        }
        PtyKind::Ssh(pty) => {
            if pty.write(data.into_bytes()) { Ok(()) } else { Err("ssh pty write failed".into()) }
        }
        PtyKind::Telnet(pty) => {
            if pty.write(data.into_bytes()) { Ok(()) } else { Err("telnet pty write failed".into()) }
        }
        PtyKind::Serial(pty) => {
            if pty.write(data.into_bytes()) { Ok(()) } else { Err("serial pty write failed".into()) }
        }
        PtyKind::Winrm(pty) => {
            if pty.write(data.as_bytes()) { Ok(()) } else { Err("winrm pty write failed".into()) }
        }
    }
}

pub fn resize(state: &PtyState, id: &str, cols: u16, rows: u16) -> Result<(), String> {
    let sessions = state.sessions.lock().map_err(|_| "pty state poisoned".to_string())?;
    let entry = sessions.get(id).ok_or_else(|| format!("pty session '{id}' not found"))?;
    match &entry.kind {
        PtyKind::Local(pty) => {
            let pty = pty.lock().map_err(|_| "pty session poisoned".to_string())?;
            pty.resize(cols, rows).map_err(String::from)
        }
        PtyKind::Ssh(pty) => {
            if pty.resize(cols as u32, rows as u32) { Ok(()) } else { Err("ssh pty resize failed".into()) }
        }
        // Telnet, serial and WinRM have no PTY resize; v1 treated resize as a no-op.
        PtyKind::Telnet(_) | PtyKind::Serial(_) | PtyKind::Winrm(_) => Ok(()),
    }
}

pub fn close(
    state: &PtyState,
    recorder: &Arc<SessionRecorderRegistry>,
    id: &str,
) -> Result<bool, String> {
    recorder.stop(id);
    let removed = {
        let mut sessions = state.sessions.lock().map_err(|_| "pty state poisoned".to_string())?;
        sessions.remove(id)
    };
    match removed {
        Some(entry) => {
            match entry.kind {
                PtyKind::Local(pty) => {
                    if let Ok(mut pty) = pty.lock() { pty.kill(); }
                }
                PtyKind::Ssh(pty) => pty.close(),
                PtyKind::Telnet(pty) => pty.close(),
                PtyKind::Serial(pty) => pty.close(),
                PtyKind::Winrm(pty) => pty.close(),
            }
            if let Some(connection) = entry.connection {
                tokio::spawn(async move { connection.close().await; });
            }
            Ok(true)
        }
        None => Ok(false),
    }
}

pub async fn open_ssh(
    state: &PtyState,
    recorder: &Arc<SessionRecorderRegistry>,
    id: String,
    profile_id: Option<String>,
    profile_name: Option<String>,
    cols: u16,
    rows: u16,
    init_path: Option<String>,
    init_cmd: Option<String>,
    trust_once: Option<TrustOnceInput>,
    on_event: EventSink,
) -> Result<(), SshCommandError> {
    ensure_free(state, &id)?;
    let ctx = context();
    let reference = profile_id
        .clone()
        .filter(|s| !s.is_empty())
        .or(profile_name.clone().filter(|s| !s.is_empty()))
        .ok_or_else(|| {
            SshCommandError::plain("PROFILE_REQUIRED", "provide profileId or profileName")
        })?;
    let by_id = profile_id.as_deref().map(|s| !s.is_empty()).unwrap_or(false);
    let config = resolve_ssh_profile_by_ref(&reference, by_id, &ctx)
        .map_err(|e| SshCommandError::plain(e.code, e.message))?;
    let ssh_config = SshConfig {
        profile_id: config.profile_id.clone(),
        host: config.host.clone(),
        port: config.port,
        username: config.username.clone(),
        password: config.password.clone(),
        private_key: config.private_key.clone(),
        passphrase: config.passphrase.clone(),
        profile_label: Some(config.label()),
        proxy: config.proxy.clone(),
        jumper: config.jumper.clone(),
    };
    let mut client = SshClient::new(ssh_config, KnownHosts::new(&ctx.config_dir));
    if let Some(trusted) = trust_once {
        let host = trusted
            .host
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| config.host.clone());
        let port = trusted.port.unwrap_or(config.port);
        client = client.with_trust_once(TrustedHostKey {
            host,
            port,
            key_type: trusted.key_type,
            base64: trusted.base64,
        });
    }
    let connection = Arc::new(client.connect().await.map_err(SshCommandError::from_ssh)?);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let pty = connection
        .open_pty(
            SshPtyOptions {
                term: "xterm-256color".into(),
                cols: cols.max(1) as u32,
                rows: rows.max(1) as u32,
                init_path,
                init_cmd,
            },
            tx,
        )
        .await
        .map_err(SshCommandError::from_ssh)?;
    state
        .sessions
        .lock()
        .map_err(|_| SshCommandError::plain("INTERNAL", "pty state poisoned"))?
        .insert(
            id.clone(),
            PtyEntry {
                kind: PtyKind::Ssh(pty),
                connection: Some(Arc::clone(&connection)),
                metrics: Mutex::new(MetricsCpuState::default()),
            },
        );
    let run_state = state.clone();
    let thread_id = id.clone();
    let recorder_registry = Arc::clone(recorder);
    tokio::spawn(async move {
        let mut exit_code: Option<u32> = None;
        while let Some(event) = rx.recv().await {
            match event {
                SshPtyEvent::Data(data) => {
                    let text = String::from_utf8_lossy(&data);
                    recorder_registry.output(&thread_id, &text);
                    let data = base64::engine::general_purpose::STANDARD.encode(&data);
                    on_event(PtyEvent::Data { data });
                }
                SshPtyEvent::Exit { exit_code: code, signal: _ } => {
                    exit_code = code;
                    break;
                }
            }
        }
        recorder_registry.stop(&thread_id);
        on_event(PtyEvent::Exit { code: exit_code });
        if let Some(entry) = remove_session(&run_state, &thread_id) {
            if let Some(connection) = entry.connection {
                connection.close().await;
            }
        }
    });
    Ok(())
}

pub async fn open_telnet(
    state: &PtyState,
    recorder: &Arc<SessionRecorderRegistry>,
    id: String,
    profile_id: Option<String>,
    profile_name: Option<String>,
    cols: u16,
    rows: u16,
    on_event: EventSink,
) -> Result<(), SshCommandError> {
    ensure_free(state, &id)?;
    let ctx = context();
    let reference = profile_id
        .clone()
        .filter(|s| !s.is_empty())
        .or(profile_name.clone().filter(|s| !s.is_empty()))
        .ok_or_else(|| {
            SshCommandError::plain("PROFILE_REQUIRED", "provide profileId or profileName")
        })?;
    let config = resolve_telnet_profile_by_ref(&reference, &ctx)
        .map_err(|e| SshCommandError::plain(e.code, e.message))?;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<TelnetEvent>();
    let pty = TelnetPty::connect(
        TelnetConfig {
            host: config.host,
            port: config.port,
            username: config.username,
            password: config.password,
            proxy: config.proxy,
            cols: cols.max(1),
            rows: rows.max(1),
        },
        tx,
    )
    .await
    .map_err(|e| SshCommandError::plain(e.code, e.message))?;
    state
        .sessions
        .lock()
        .map_err(|_| SshCommandError::plain("INTERNAL", "pty state poisoned"))?
        .insert(
            id.clone(),
            PtyEntry {
                kind: PtyKind::Telnet(pty),
                connection: None,
                metrics: Mutex::new(MetricsCpuState::default()),
            },
        );
    let run_state = state.clone();
    let thread_id = id.clone();
    let recorder_registry = Arc::clone(recorder);
    tokio::spawn(async move {
        let mut had_error = false;
        while let Some(event) = rx.recv().await {
            match event {
                TelnetEvent::Data(data) => {
                    let text = String::from_utf8_lossy(&data);
                    recorder_registry.output(&thread_id, &text);
                    let data = base64::engine::general_purpose::STANDARD.encode(&data);
                    on_event(PtyEvent::Data { data });
                }
                TelnetEvent::Disconnect { code, error } => {
                    if let Some(message) = error {
                        had_error = true;
                        on_event(PtyEvent::Error { message });
                    } else if code == "TELNET_CONNECTION_ERROR" {
                        had_error = true;
                    }
                    break;
                }
            }
        }
        recorder_registry.stop(&thread_id);
        on_event(PtyEvent::Exit {
            code: if had_error { Some(1) } else { Some(0) },
        });
        remove_session(&run_state, &thread_id);
    });
    Ok(())
}

pub async fn open_serial(
    state: &PtyState,
    recorder: &Arc<SessionRecorderRegistry>,
    id: String,
    profile_id: Option<String>,
    profile_name: Option<String>,
    _cols: u16,
    _rows: u16,
    on_event: EventSink,
) -> Result<(), SshCommandError> {
    ensure_free(state, &id)?;
    let ctx = context();
    let reference = profile_id
        .clone()
        .filter(|s| !s.is_empty())
        .or(profile_name.clone().filter(|s| !s.is_empty()))
        .ok_or_else(|| {
            SshCommandError::plain("PROFILE_REQUIRED", "provide profileId or profileName")
        })?;
    let config = resolve_serial_profile_by_ref(&reference, &ctx)
        .map_err(|e| SshCommandError::plain(e.code, e.message))?;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<SerialEvent>();
    let pty = SerialPty::open(
        SerialConfig {
            path: config.path,
            baud_rate: config.baud_rate,
            data_bits: config.data_bits,
            stop_bits: config.stop_bits,
            parity: config.parity,
            rtscts: config.rtscts,
            xon: config.xon,
            xoff: config.xoff,
        },
        tx,
    )
    .map_err(|e| SshCommandError::plain(e.code, e.message))?;
    state
        .sessions
        .lock()
        .map_err(|_| SshCommandError::plain("INTERNAL", "pty state poisoned"))?
        .insert(
            id.clone(),
            PtyEntry {
                kind: PtyKind::Serial(pty),
                connection: None,
                metrics: Mutex::new(MetricsCpuState::default()),
            },
        );
    let run_state = state.clone();
    let thread_id = id.clone();
    let recorder_registry = Arc::clone(recorder);
    tokio::spawn(async move {
        let mut had_error = false;
        while let Some(event) = rx.recv().await {
            match event {
                SerialEvent::Data(data) => {
                    let text = String::from_utf8_lossy(&data);
                    recorder_registry.output(&thread_id, &text);
                    let data = base64::engine::general_purpose::STANDARD.encode(&data);
                    on_event(PtyEvent::Data { data });
                }
                SerialEvent::Disconnect { error } => {
                    if let Some(message) = error {
                        had_error = true;
                        on_event(PtyEvent::Error { message });
                    }
                    break;
                }
            }
        }
        recorder_registry.stop(&thread_id);
        on_event(PtyEvent::Exit {
            code: if had_error { Some(1) } else { Some(0) },
        });
        remove_session(&run_state, &thread_id);
    });
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SerialPortEntry {
    pub path: String,
    pub manufacturer: String,
    pub friendly_name: String,
}

pub fn list_serial_ports_entries() -> Vec<SerialPortEntry> {
    list_serial_ports()
        .into_iter()
        .map(|p| SerialPortEntry {
            path: p.path,
            manufacturer: p.manufacturer,
            friendly_name: p.friendly_name,
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct SshMetrics {
    pub cpu: Option<f64>,
    pub mem: Option<f64>,
    pub disk: Option<f64>,
}

const SSH_METRICS_COMMAND: &str = "awk '/^cpu /{print}' /proc/stat; awk '/^MemTotal:|^MemAvailable:|^MemFree:|^Buffers:|^Cached:/{print}' /proc/meminfo; df -P / 2>/dev/null | tail -n 1";

/// Parse the `/proc/stat` + `/proc/meminfo` + `df -P /` text collected over
/// an SSH exec channel. Pure so the CPU delta, memory fallback and disk math
/// are testable without a remote host.
pub fn parse_ssh_metrics_output(
    stdout: &str,
    prev_cpu: Option<(u64, u64)>,
) -> (SshMetrics, Option<(u64, u64)>) {
    let mut cpu: Option<f64> = None;
    let mut mem: Option<f64> = None;
    let mut disk: Option<f64> = None;
    let mut cpu_raw: Option<(u64, u64)> = None;
    let mut mem_total: u64 = 0;
    let mut mem_available: u64 = 0;
    let mut mem_free: u64 = 0;
    let mut mem_buffers: u64 = 0;
    let mut mem_cached: u64 = 0;
    let number = |line: &str| -> u64 {
        line.split_whitespace()
            .find_map(|part| part.parse::<u64>().ok())
            .unwrap_or(0)
    };
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("cpu ") {
            let nums: Vec<u64> = trimmed
                .split_whitespace()
                .skip(1)
                .filter_map(|n| n.parse::<u64>().ok())
                .collect();
            if nums.len() >= 4 {
                let idle = nums[3] + nums.get(4).copied().unwrap_or(0);
                let total: u64 = nums.iter().take(8).sum();
                if total > 0 {
                    cpu_raw = Some((idle, total));
                }
            }
        } else if trimmed.starts_with("MemTotal:") {
            mem_total = number(trimmed);
        } else if trimmed.starts_with("MemAvailable:") {
            mem_available = number(trimmed);
        } else if trimmed.starts_with("MemFree:") {
            mem_free = number(trimmed);
        } else if trimmed.starts_with("Buffers:") {
            mem_buffers = number(trimmed);
        } else if trimmed.starts_with("Cached:") {
            mem_cached = number(trimmed);
        }
    }
    if mem_total > 0 {
        let avail = if mem_available > 0 {
            mem_available
        } else {
            mem_free + mem_buffers + mem_cached
        };
        mem = Some(
            (((mem_total.saturating_sub(avail)) as f64 / mem_total as f64) * 100.0)
                .clamp(0.0, 100.0),
        );
    }
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 6 && parts[4].ends_with('%') {
            let total_kb = parts[1].parse::<u64>().unwrap_or(0);
            let used_kb = parts[2].parse::<u64>().unwrap_or(0);
            if total_kb > 0 {
                disk = Some(((used_kb as f64 / total_kb as f64) * 100.0).clamp(0.0, 100.0));
                break;
            }
        }
    }
    if let Some((idle, total)) = cpu_raw {
        if let Some((prev_idle, prev_total)) = prev_cpu {
            let d_total = total.saturating_sub(prev_total);
            let d_idle = idle.saturating_sub(prev_idle);
            if d_total > 0 {
                cpu = Some(((1.0 - d_idle as f64 / d_total as f64) * 100.0).clamp(0.0, 100.0));
            }
        }
    }
    (SshMetrics { cpu, mem, disk }, cpu_raw)
}

/// Execute the metrics probe over an existing SSH connection and return the
/// sample plus the raw CPU counters to feed into the next poll.
pub async fn collect_ssh_metrics(
    connection: &SshConnection,
    prev_cpu: Option<(u64, u64)>,
) -> Result<(SshMetrics, Option<(u64, u64)>), String> {
    let output = connection
        .exec_with(SSH_METRICS_COMMAND, Duration::from_secs(5), 64 * 1024)
        .await
        .map_err(|e| format!("{}: {}", e.code, e.message))?;
    let stdout = String::from_utf8_lossy(&output.stdout.data);
    Ok(parse_ssh_metrics_output(&stdout, prev_cpu))
}

pub async fn ssh_metrics(state: &PtyState, id: &str) -> Result<Value, String> {
    let (connection, cpu_prev) = {
        let sessions = state.sessions.lock().map_err(|_| "pty state poisoned".to_string())?;
        let entry = sessions.get(id).ok_or_else(|| format!("pty session '{id}' not found"))?;
        let connection = entry
            .connection
            .clone()
            .ok_or_else(|| "session is not an SSH session".to_string())?;
        let prev = entry.metrics.lock().ok().and_then(|m| m.last);
        (connection, prev)
    };
    let (metrics, cpu_raw) = collect_ssh_metrics(&connection, cpu_prev).await?;
    if let Some(raw) = cpu_raw {
        if let Ok(sessions) = state.sessions.lock() {
            if let Some(entry) = sessions.get(id) {
                if let Ok(mut m) = entry.metrics.lock() {
                    m.last = Some(raw);
                }
            }
        }
    }
    Ok(json!({ "ok": true, "metrics": metrics }))
}

#[cfg(test)]
mod metrics_error_tests {
    use super::*;
    use yaet_session::SessionRecorderRegistry;

    #[tokio::test]
    async fn ssh_metrics_rejects_missing_and_non_ssh_sessions() {
        let state = PtyState::default();
        let err = ssh_metrics(&state, "missing").await.unwrap_err();
        assert!(err.contains("not found"), "{err}");

        let dir = tempfile::tempdir().unwrap();
        let recorder = Arc::new(SessionRecorderRegistry::new(dir.path()));
        if let Err(e) = open_local(
            &state,
            &recorder,
            "local-1".into(),
            80,
            24,
            Some("/bin/sh".into()),
            None,
            Arc::new(|_| {}),
        ) {
            panic!("open_local failed: {}: {}", e.code, e.message);
        }
        let err = ssh_metrics(&state, "local-1").await.unwrap_err();
        assert_eq!(err, "session is not an SSH session");
        let _ = close(&state, &recorder, "local-1");
    }
}

/// Flatten a PSRP pipeline result (all output-bearing streams) into terminal
/// text, LF-normalised to CRLF.
fn psrp_result_text(result: &psrp_rs::PipelineResult) -> String {
    let mut text = String::new();
    for values in [
        &result.output,
        &result.errors,
        &result.warnings,
        &result.verbose,
        &result.debug,
        &result.information,
    ] {
        for value in values {
            text.push_str(&winrm_term_text(&value.to_string()));
            if !text.ends_with("\r\n") {
                text.push_str("\r\n");
            }
        }
    }
    if text.is_empty() && matches!(result.state, psrp_rs::PipelineState::Failed) {
        text.push_str("(pipeline failed)\r\n");
    }
    text
}

/// Open a line-mode WinRM terminal backed by one persistent PSRP runspace:
/// each line is a PowerShell pipeline in the same session, so `cd` and
/// variables persist. Ctrl+C clears the line, Ctrl+D disconnects.
pub async fn open_winrm(
    state: &PtyState,
    recorder: &Arc<SessionRecorderRegistry>,
    id: String,
    profile_id: Option<String>,
    profile_name: Option<String>,
    _cols: u16,
    _rows: u16,
    on_event: EventSink,
) -> Result<(), SshCommandError> {
    ensure_free(state, &id)?;
    let ctx = context();
    let reference = profile_id
        .clone()
        .filter(|s| !s.is_empty())
        .or(profile_name.clone().filter(|s| !s.is_empty()))
        .ok_or_else(|| {
            SshCommandError::plain("PROFILE_REQUIRED", "provide profileId or profileName")
        })?;
    let config = resolve_winrm_profile_by_ref(&reference, &ctx)
        .map_err(|e| SshCommandError::plain(e.code, e.message))?;
    let host = config.host.trim().to_string();
    if host.is_empty() {
        return Err(SshCommandError::plain(
            "WINRM_CONNECTION_ERROR",
            "WinRM host is required",
        ));
    }
    let port = if config.port == 0 {
        if config.use_https { 5986 } else { 5985 }
    } else {
        config.port
    };
    let mut winrm_cfg = psrp_rs::WinrmConfig::default();
    winrm_cfg.port = Some(port as u16);
    winrm_cfg.use_tls = config.use_https;
    winrm_cfg.accept_invalid_certs = config.use_https;
    let credentials = psrp_rs::WinrmCredentials::new(&config.username, &config.password, "");
    let client = psrp_rs::WinrmClient::new(winrm_cfg, credentials).map_err(|e| {
        SshCommandError::plain(
            "WINRM_CONNECTION_ERROR",
            format!("WinRM client init failed: {e}"),
        )
    })?;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    state
        .sessions
        .lock()
        .map_err(|_| SshCommandError::plain("INTERNAL", "pty state poisoned"))?
        .insert(
            id.clone(),
            PtyEntry {
                kind: PtyKind::Winrm(WinrmPty { input: tx }),
                connection: None,
                metrics: Mutex::new(MetricsCpuState::default()),
            },
        );

    let label = config.label();
    let target = format!("{}:{}", config.host, port);
    let run_state = state.clone();
    let thread_id = id.clone();
    let recorder_registry = Arc::clone(recorder);
    tokio::spawn(async move {
        let mut had_error = false;
        let push = |text: &str| {
            recorder_registry.output(&thread_id, text);
            on_event(PtyEvent::Data {
                data: base64::engine::general_purpose::STANDARD.encode(text.as_bytes()),
            });
        };
        push(&format!(
            "WinRM PowerShell (PSRP) -> {label} ({target})\r\nEach line runs in one persistent PowerShell session (cd and variables persist). Ctrl+C clears the line, Ctrl+D disconnects.\r\n"
        ));
        let mut pool = match psrp_rs::RunspacePoolBuilder::new()
            .open_winrm(&client, &host)
            .await
        {
            Ok(pool) => pool,
            Err(err) => {
                push(&format!("WinRM PSRP open failed: {err}\r\n"));
                recorder_registry.stop(&thread_id);
                on_event(PtyEvent::Exit { code: Some(1) });
                remove_session(&run_state, &thread_id);
                return;
            }
        };
        push("PS> ");
        let mut line = String::new();
        let mut after_cr = false;
        let mut quit = false;
        while let Some(chunk) = rx.recv().await {
            for ch in chunk.chars() {
                if after_cr && ch == '\n' {
                    after_cr = false;
                    continue;
                }
                after_cr = false;
                match ch {
                    '\r' | '\n' => {
                        if ch == '\r' {
                            after_cr = true;
                        }
                        push("\r\n");
                        let command = line.trim().to_string();
                        line.clear();
                        if !command.is_empty() {
                            match psrp_rs::Pipeline::new(command.clone())
                                .run_all_streams(&mut pool)
                                .await
                            {
                                Ok(result) => {
                                    let text = psrp_result_text(&result);
                                    if !text.is_empty() {
                                        push(&text);
                                    }
                                }
                                Err(err) => {
                                    had_error = true;
                                    push(&format!("{err}\r\n"));
                                }
                            }
                        }
                        push("PS> ");
                    }
                    '\x7f' | '\x08' => {
                        if line.pop().is_some() {
                            push("\x08 \x08");
                        }
                    }
                    '\x03' => {
                        line.clear();
                        push("^C\r\nPS> ");
                    }
                    '\x04' => quit = true,
                    c if (c as u32) >= 0x20 => {
                        line.push(c);
                        push(&c.to_string());
                    }
                    _ => {}
                }
                if quit {
                    break;
                }
            }
            if quit {
                break;
            }
        }
        let _ = pool.close().await;
        push("\r\n");
        recorder_registry.stop(&thread_id);
        on_event(PtyEvent::Exit {
            code: Some(if had_error { 1 } else { 0 }),
        });
        remove_session(&run_state, &thread_id);
    });
    Ok(())
}
