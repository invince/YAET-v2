//! GUI SSH tunnel manager (local / remote / dynamic SOCKS5).
//!
//! Only tunnel ids cross the IPC boundary; rules, credentials, proxies and
//! jumpers are re-read from the encrypted config server-side on every start.
//! Public remote forwards (0.0.0.0) ask the user before accepting each
//! inbound connection via the same policy approval event as v1; timeout or
//! approval failure rejects the channel (fail closed).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter};
use tokio::sync::oneshot;
use yaet_connectors::{
    RemoteForwardApproval, RemoteForwardApprover, SshClient, SshConnection, Socks5Forward,
};
use yaet_core::KnownHosts;
use yaet_tools::resolve_tunnel_by_id;

use crate::support::{current_context, event_name};

const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);
const TRUST_TTL: Duration = Duration::from_secs(600);
const MAX_RECONNECT_ATTEMPTS: u32 = 10;
const RECONNECT_DELAYS: [Duration; 3] = [
    Duration::from_secs(5),
    Duration::from_secs(15),
    Duration::from_secs(30),
];
static REQUEST_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub struct TunnelState {
    inner: Arc<TunnelInner>,
}

#[derive(Default)]
struct TunnelInner {
    entries: Mutex<HashMap<String, TunnelEntry>>,
    pending_approvals: Mutex<HashMap<String, oneshot::Sender<TunnelApprovalOutcome>>>,
    trust: Mutex<HashMap<String, Instant>>,
}

impl Default for TunnelState {
    fn default() -> Self {
        Self {
            inner: Arc::new(TunnelInner::default()),
        }
    }
}

struct TunnelEntry {
    snapshot: TunnelSnapshot,
    active: Option<ActiveForward>,
}

enum ActiveForward {
    Local {
        forward: yaet_connectors::LocalPortForward,
        connection: Arc<SshConnection>,
    },
    Dynamic {
        forward: Socks5Forward,
        connection: Arc<SshConnection>,
    },
    Remote {
        connection: Arc<SshConnection>,
        remote_bind: String,
        bound_port: u32,
    },
}

impl ActiveForward {
    fn connection(&self) -> &Arc<SshConnection> {
        match self {
            Self::Local { connection, .. }
            | Self::Dynamic { connection, .. }
            | Self::Remote { connection, .. } => connection,
        }
    }
}

#[derive(Clone)]
struct TunnelApprovalOutcome {
    approved: bool,
    trust_source: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelSnapshot {
    tunnel_id: String,
    profile_id: String,
    profile_name: String,
    tunnel_name: String,
    rule: Value,
    status: String,
    error: String,
    bytes_up: u64,
    bytes_down: u64,
    started_at: i64,
    actual_local_port: u32,
    reconnect_attempt: u32,
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl TunnelInner {
    fn snapshot_list(&self) -> Vec<TunnelSnapshot> {
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let mut list: Vec<TunnelSnapshot> = guard.values().map(|e| e.snapshot.clone()).collect();
        list.sort_by(|a, b| a.tunnel_id.cmp(&b.tunnel_id));
        list
    }

    fn emit(&self, app: &AppHandle) {
        let list = self.snapshot_list();
        let _ = app.emit(&event_name("tunnels.status-changed"), list);
    }


    fn update_snapshot<F: FnOnce(&mut TunnelSnapshot)>(&self, tunnel_id: &str, f: F) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get_mut(tunnel_id) {
            f(&mut entry.snapshot);
            match &entry.active {
                Some(ActiveForward::Local { forward, .. }) => {
                    entry.snapshot.bytes_up = forward.bytes_up.load(Ordering::Relaxed);
                    entry.snapshot.bytes_down = forward.bytes_down.load(Ordering::Relaxed);
                }
                Some(ActiveForward::Dynamic { forward, .. }) => {
                    entry.snapshot.bytes_up = forward.bytes_up.load(Ordering::Relaxed);
                    entry.snapshot.bytes_down = forward.bytes_down.load(Ordering::Relaxed);
                }
                _ => {}
            }
        }
    }
}

fn ssh_client_for(
    ctx: &yaet_tools::ToolContext,
    config: &yaet_connectors::SshConfig,
    approver: Option<RemoteForwardApprover>,
) -> SshClient {
    let mut client = SshClient::new(config.clone(), KnownHosts::new(&ctx.config_dir));
    if let Some(approver) = approver {
        client = client.with_remote_forward_approver(approver);
    }
    client
}

fn make_approver(
    app: AppHandle,
    inner: Arc<TunnelInner>,
    tunnel_id: String,
    tunnel_name: String,
    dst_port: u32,
) -> RemoteForwardApprover {
    Arc::new(move |request: RemoteForwardApproval| {
        let app = app.clone();
        let inner = Arc::clone(&inner);
        let tunnel_id = tunnel_id.clone();
        let tunnel_name = tunnel_name.clone();
        Box::pin(async move {
            let src_ip = request.originator_address.clone();
            let trust_key = format!("tunnel:{tunnel_id}@{src_ip}");
            if let Ok(mut trusts) = inner.trust.lock() {
                if let Some(expires) = trusts.get(&trust_key) {
                    if Instant::now() < *expires {
                        return true;
                    }
                    trusts.remove(&trust_key);
                }
            }
            let request_id = format!(
                "tunnel-{}-{}-{}",
                tunnel_id,
                now_millis(),
                REQUEST_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let (tx, rx) = oneshot::channel();
            if let Ok(mut map) = inner.pending_approvals.lock() {
                map.insert(request_id.clone(), tx);
            } else {
                return false;
            }
            let _ = app.emit(
                &event_name("policy.approval-pending"),
                json!({
                    "kind": "tunnel",
                    "requestId": request_id,
                    "tunnelId": tunnel_id,
                    "tunnelName": tunnel_name,
                    "srcIP": src_ip,
                    "srcPort": request.originator_port,
                    "dstPort": dst_port,
                }),
            );
            let outcome = tokio::time::timeout(APPROVAL_TIMEOUT, rx)
                .await
                .ok()
                .and_then(|r| r.ok());
            if let Ok(mut map) = inner.pending_approvals.lock() {
                map.remove(&request_id);
            }
            match outcome {
                Some(result) if result.approved => {
                    if result.trust_source {
                        if let Ok(mut trusts) = inner.trust.lock() {
                            trusts.insert(trust_key, Instant::now() + TRUST_TTL);
                        }
                    }
                    true
                }
                _ => false,
            }
        })
    })
}

pub fn resolve_approval(
    state: &TunnelState,
    request_id: String,
    approved: bool,
    trust_source: bool,
) -> bool {
    let sender = state
        .inner
        .pending_approvals
        .lock()
        .ok()
        .and_then(|mut map| map.remove(&request_id));
    if let Some(tx) = sender {
        let _ = tx.send(TunnelApprovalOutcome {
            approved,
            trust_source,
        });
        true
    } else {
        false
    }
}

pub fn list(state: &TunnelState) -> Vec<TunnelSnapshot> {
    state.inner.snapshot_list()
}

fn snapshot_from_resolved(resolved: &yaet_tools::ResolvedTunnel) -> TunnelSnapshot {
    let rule = serde_json::to_value(&resolved.rule).unwrap_or(Value::Null);
    TunnelSnapshot {
        tunnel_id: resolved.tunnel_id.clone(),
        profile_id: resolved.profile_id.clone(),
        profile_name: resolved.profile_name.clone(),
        tunnel_name: resolved.tunnel_name.clone(),
        rule,
        status: "starting".into(),
        error: String::new(),
        bytes_up: 0,
        bytes_down: 0,
        started_at: now_millis(),
        actual_local_port: 0,
        reconnect_attempt: 0,
    }
}

/// Establish the forwarding for a tunnel, updating the stored snapshot.
async fn establish(
    inner: &Arc<TunnelInner>,
    app: &AppHandle,
    tunnel_id: &str,
    reconnect_attempt: u32,
) -> Result<TunnelSnapshot, String> {
    let ctx = current_context();
    let resolved =
        resolve_tunnel_by_id(tunnel_id, &ctx).map_err(|e| format!("{}: {}", e.code, e.message))?;
    let rule = resolved.rule.clone();
    let public_bind = rule.remote_bind == "0.0.0.0";
    let snapshot = snapshot_from_resolved(&resolved);
    {
        let mut guard = inner.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get_mut(tunnel_id) {
            entry.snapshot = snapshot.clone();
            entry.snapshot.status = "starting".into();
            entry.snapshot.reconnect_attempt = reconnect_attempt;
        } else {
            guard.insert(
                tunnel_id.to_string(),
                TunnelEntry {
                    snapshot: snapshot.clone(),
                    active: None,
                },
            );
        }
    }
    inner.emit(app);

    let result: Result<(ActiveForward, u32), String> = match rule.tunnel_type.as_str() {
        "local" => {
            let client = ssh_client_for(&ctx, &resolved.ssh_config, None);
            let connection = Arc::new(
                client
                    .connect()
                    .await
                    .map_err(|e| format!("{}: {}", e.code, e.message))?,
            );
            let bind_host = if rule.bind_host.is_empty() {
                "127.0.0.1"
            } else {
                rule.bind_host.as_str()
            };
            match connection
                .forward_local(bind_host, rule.local_port as u16, &rule.remote_host, rule.remote_port)
                .await
            {
                Ok(forward) => {
                    let port = forward.local_addr.port() as u32;
                    Ok((ActiveForward::Local { forward, connection }, port))
                }
                Err(err) => {
                    connection.close().await;
                    Err(format!("{}: {}", err.code, err.message))
                }
            }
        }
        "dynamic" => {
            let client = ssh_client_for(&ctx, &resolved.ssh_config, None);
            let connection = Arc::new(
                client
                    .connect()
                    .await
                    .map_err(|e| format!("{}: {}", e.code, e.message))?,
            );
            let bind_host = if rule.bind_host.is_empty() {
                "127.0.0.1"
            } else {
                rule.bind_host.as_str()
            };
            match connection.start_socks5(bind_host, rule.local_port as u16).await {
                Ok(forward) => {
                    let port = forward.local_addr.port() as u32;
                    Ok((ActiveForward::Dynamic { forward, connection }, port))
                }
                Err(err) => {
                    connection.close().await;
                    Err(format!("{}: {}", err.code, err.message))
                }
            }
        }
        "remote" => {
            let approver = if public_bind {
                Some(make_approver(
                    app.clone(),
                    Arc::clone(inner),
                    tunnel_id.to_string(),
                    resolved.tunnel_name.clone(),
                    rule.remote_port,
                ))
            } else {
                None
            };
            let client = ssh_client_for(&ctx, &resolved.ssh_config, approver);
            let connection = Arc::new(
                client
                    .connect()
                    .await
                    .map_err(|e| format!("{}: {}", e.code, e.message))?,
            );
            let remote_bind = if rule.remote_bind.is_empty() {
                "127.0.0.1"
            } else {
                rule.remote_bind.as_str()
            };
            let local_host = if rule.bind_host.is_empty() {
                "127.0.0.1"
            } else {
                rule.bind_host.as_str()
            };
            match connection
                .forward_remote(
                    remote_bind,
                    rule.remote_port,
                    local_host,
                    rule.local_port as u16,
                )
                .await
            {
                Ok(forward) => {
                    let bound = forward.bound_port;
                    Ok((
                        ActiveForward::Remote {
                            connection,
                            remote_bind: remote_bind.to_string(),
                            bound_port: bound,
                        },
                        bound,
                    ))
                }
                Err(err) => {
                    connection.close().await;
                    Err(format!("{}: {}", err.code, err.message))
                }
            }
        }
        other => Err(format!("unknown tunnel type '{other}'")),
    };

    match result {
        Ok((active, actual_port)) => {
            let mut guard = inner.entries.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.get_mut(tunnel_id) {
                entry.active = Some(active);
                entry.snapshot.status = "active".into();
                entry.snapshot.error.clear();
                entry.snapshot.actual_local_port = actual_port;
                entry.snapshot.started_at = now_millis();
                entry.snapshot.reconnect_attempt = reconnect_attempt;
                let snap = entry.snapshot.clone();
                drop(guard);
                inner.emit(app);
                Ok(snap)
            } else {
                Err("tunnel entry vanished".into())
            }
        }
        Err(message) => {
            inner.update_snapshot(tunnel_id, |snap| {
                snap.error = message.clone();
                snap.reconnect_attempt = reconnect_attempt;
            });
            Err(message)
        }
    }
}

fn spawn_supervisor(state: &TunnelState, app: AppHandle, tunnel_id: String) {
    let inner = Arc::clone(&state.inner);
    tauri::async_runtime::spawn(async move {
        'supervise: loop {
            // Wait for the active connection to drop (or the tunnel to stop).
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let alive = {
                    let guard = inner.entries.lock().unwrap_or_else(|e| e.into_inner());
                    match guard.get(&tunnel_id) {
                        Some(entry) if entry.snapshot.status == "active" => entry
                            .active
                            .as_ref()
                            .map(|active| active.connection().is_alive()),
                        _ => None,
                    }
                };
                if alive == Some(true) {
                    continue;
                }
                if alive.is_none() {
                    return; // stopped by user or removed
                }
                break;
            }
            // Connection dropped: reconnect with backoff, aborting if user stopped.
            let mut attempt: u32 = 0;
            loop {
                let still_wanted = {
                    let guard = inner.entries.lock().unwrap_or_else(|e| e.into_inner());
                    guard
                        .get(&tunnel_id)
                        .map(|e| e.snapshot.status != "stopped")
                        .unwrap_or(false)
                };
                if !still_wanted {
                    return;
                }
                attempt += 1;
                if attempt > MAX_RECONNECT_ATTEMPTS {
                    inner.update_snapshot(&tunnel_id, |snap| {
                        snap.status = "error".into();
                        snap.error = format!(
                            "connection lost — gave up after {MAX_RECONNECT_ATTEMPTS} reconnect attempts"
                        );
                    });
                    let taken = {
                        let mut guard = inner.entries.lock().unwrap_or_else(|e| e.into_inner());
                        guard.get_mut(&tunnel_id).and_then(|e| e.active.take())
                    };
                    teardown_active(taken).await;
                    inner.emit(&app);
                    return;
                }
                // Release the dead forwarding before retrying.
                let taken = {
                    let mut guard = inner.entries.lock().unwrap_or_else(|e| e.into_inner());
                    guard.get_mut(&tunnel_id).and_then(|e| e.active.take())
                };
                teardown_active(taken).await;
                let delay = RECONNECT_DELAYS
                    [(attempt as usize - 1).min(RECONNECT_DELAYS.len() - 1)];
                inner.update_snapshot(&tunnel_id, |snap| {
                    snap.status = "reconnecting".into();
                    snap.error = format!(
                        "connection lost — retry {attempt}/{MAX_RECONNECT_ATTEMPTS} in {}s",
                        delay.as_secs()
                    );
                    snap.reconnect_attempt = attempt;
                });
                inner.emit(&app);
                tokio::time::sleep(delay).await;
                let still_wanted = {
                    let guard = inner.entries.lock().unwrap_or_else(|e| e.into_inner());
                    guard
                        .get(&tunnel_id)
                        .map(|e| e.snapshot.status == "reconnecting")
                        .unwrap_or(false)
                };
                if !still_wanted {
                    return;
                }
                match establish(&inner, &app, &tunnel_id, attempt).await {
                    Ok(_) => continue 'supervise,
                    Err(err) => {
                        inner.update_snapshot(&tunnel_id, |snap| {
                            snap.status = "reconnecting".into();
                            snap.error = err;
                        });
                        inner.emit(&app);
                    }
                }
            }
        }
    });
}

async fn teardown_active(active: Option<ActiveForward>) {
    match active {
        Some(ActiveForward::Local {
            forward,
            connection,
        }) => {
            forward.close();
            connection.close().await;
        }
        Some(ActiveForward::Dynamic {
            forward,
            connection,
        }) => {
            forward.close();
            connection.close().await;
        }
        Some(ActiveForward::Remote {
            connection,
            remote_bind,
            bound_port,
        }) => {
            connection.cancel_remote_forward(&remote_bind, bound_port).await;
            connection.close().await;
        }
        None => {}
    }
}

pub async fn start(
    state: &TunnelState,
    app: AppHandle,
    tunnel_id: String,
) -> Result<TunnelSnapshot, String> {
    // Idempotent while active/starting/reconnecting.
    {
        let guard = state.inner.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get(&tunnel_id) {
            if matches!(
                entry.snapshot.status.as_str(),
                "active" | "starting" | "reconnecting"
            ) {
                return Ok(entry.snapshot.clone());
            }
        }
    }
    stop(state, tunnel_id.clone()).await;

    match establish(&state.inner, &app, &tunnel_id, 0).await {
        Ok(snapshot) => {
            spawn_supervisor(state, app, tunnel_id);
            Ok(snapshot)
        }
        Err(message) => {
            state.inner.update_snapshot(&tunnel_id, |snap| {
                snap.status = "error".into();
                snap.error = message.clone();
            });
            state.inner.emit(&app);
            Err(message)
        }
    }
}

pub async fn stop(state: &TunnelState, tunnel_id: String) -> bool {
    let removed = {
        let mut guard = state
            .inner
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match guard.get_mut(&tunnel_id) {
            Some(entry) => entry.active.take(),
            None => None,
        }
    };
    teardown_active(removed).await;
    if let Ok(mut trust) = state.inner.trust.lock() {
        trust.retain(|key, _| !key.starts_with(&format!("tunnel:{tunnel_id}@")));
    }
    let exists = {
        let mut guard = state
            .inner
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get_mut(&tunnel_id) {
            entry.snapshot.status = "stopped".into();
            entry.snapshot.error.clear();
            true
        } else {
            false
        }
    };
    exists
}

pub async fn stop_all(state: &TunnelState) -> bool {
    let ids: Vec<String> = {
        let guard = state
            .inner
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.keys().cloned().collect()
    };
    for id in ids {
        stop(state, id).await;
    }
    true
}
