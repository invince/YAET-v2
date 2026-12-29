use std::collections::HashMap;
use std::io::Read;
use std::sync::Mutex;
use std::thread;

use base64::Engine;
use serde::Serialize;
use tauri::ipc::Channel;
use tauri::{AppHandle, Manager, State};
use yaet_connectors::{LocalPty, PtyOptions, SshClient, SshConfig, SshError, SshPty, SshPtyEvent, SshPtyOptions, TrustedHostKey};
use yaet_keyring::resolve_master_key;
use yaet_tools::{resolve_ssh_profile_by_ref, ToolContext};
use yaet_core::{KnownHosts, YaetEnv};

#[derive(Default)]
struct PtyState {
    sessions: Mutex<HashMap<String, PtyEntry>>,
}

struct PtyEntry {
    kind: PtyKind,
}

enum PtyKind {
    Local(Mutex<LocalPty>),
    Ssh(SshPty),
}

#[derive(Clone, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum PtyEvent {
    Data { data: String },
    Exit { code: Option<u32> },
    Error { message: String },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HostKeyDetails {
    status: String,
    leg: String,
    host: String,
    port: u32,
    key_type: String,
    base64: String,
    sha256: String,
    md5: String,
    randomart: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SshCommandError {
    code: String,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<HostKeyDetails>,
}

impl SshCommandError {
    fn plain(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            details: None,
        }
    }

    fn from_ssh(err: SshError) -> Self {
        let details = err.details.as_ref().map(|failure| HostKeyDetails {
            status: failure.status.as_str().to_string(),
            leg: failure.leg.clone(),
            host: failure.host.clone(),
            port: failure.port,
            key_type: failure.key_type.clone(),
            base64: failure.base64.clone(),
            sha256: failure.sha256.clone(),
            md5: failure.md5.clone(),
            randomart: yaet_core::randomart(&failure.base64, &failure.key_type),
        });
        Self {
            code: err.code,
            message: err.message,
            details,
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrustOnceInput {
    host: Option<String>,
    port: Option<u32>,
    key_type: String,
    base64: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KnownHostEntry {
    host: String,
    port: u32,
    key_type: String,
    base64: String,
    sha256: String,
    md5: String,
    randomart: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppInfo {
    name: &'static str,
    version: &'static str,
    platform: &'static str,
    arch: &'static str,
    config_dir: String,
    api_port: u16,
}

fn node_platform() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        "windows" => "win32",
        other => other,
    }
}

#[tauri::command]
fn open_devtools(app: AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        window.open_devtools();
    }
}

#[tauri::command]
fn app_info() -> AppInfo {
    AppInfo {
        name: "YAET",
        version: env!("CARGO_PKG_VERSION"),
        platform: node_platform(),
        arch: std::env::consts::ARCH,
        config_dir: yaet_core::app_config_path().to_string_lossy().into_owned(),
        api_port: 13012,
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SshProfileInfo {
    id: String,
    name: String,
    host: String,
    port: u32,
    username: String,
}

fn current_keyring() -> yaet_keyring::Keyring {
    let env = YaetEnv::detect();
    yaet_keyring::Keyring::new(yaet_core::app_config_path(), env)
}

#[tauri::command]
fn masterkey_exists() -> Result<bool, String> {
    let keyring = current_keyring();
    Ok(keyring.get_master_key().map_err(|e| e.to_string())?.filter(|k| !k.is_empty()).is_some())
}

#[tauri::command]
fn masterkey_save(key: String) -> Result<(), String> {
    if key.is_empty() { return Err("Master key cannot be empty".into()); }
    current_keyring().set_master_key(&key).map_err(|e| e.to_string())
}

#[tauri::command]
fn masterkey_match(key: String) -> Result<bool, String> {
    let keyring = current_keyring();
    let existing = keyring.get_master_key().map_err(|e| e.to_string())?;
    Ok(existing.as_deref() == Some(key.as_str()))
}

#[tauri::command]
fn masterkey_delete() -> Result<(), String> {
    current_keyring().delete_master_key().map_err(|e| e.to_string())
}

#[tauri::command]
fn crypto_encrypt(plaintext: String) -> Result<String, String> {
    let env = YaetEnv::detect();
    let keyring = yaet_keyring::Keyring::new(yaet_core::app_config_path(), env);
    let master = resolve_master_key(None, Some(&keyring)).map_err(|e| e.to_string())?.key;
    // Mirror v1: stamp schemaVersion on JSON object payloads before encrypting.
    let payload = match serde_json::from_str::<serde_json::Value>(&plaintext) {
        Ok(mut value) if value.is_object() => {
            yaet_core::stamp_schema_version(&mut value, yaet_core::CONFIG_SCHEMA_VERSION);
            serde_json::to_string(&value).unwrap_or(plaintext)
        }
        _ => plaintext,
    };
    yaet_cipher::encrypt_string(&payload, &master).map_err(|e| format!("{}: {}", e.code(), e))
}

#[tauri::command]
fn crypto_decrypt(ciphertext: String) -> Result<String, String> {
    let env = YaetEnv::detect();
    let keyring = yaet_keyring::Keyring::new(yaet_core::app_config_path(), env);
    let master = resolve_master_key(None, Some(&keyring)).map_err(|e| e.to_string())?.key;
    yaet_cipher::decrypt_string(ciphertext.trim(), &master).map_err(|e| format!("{}: {}", e.code(), e))
}

#[tauri::command]
fn masterkey_change(
    old_password: String,
    new_password: String,
) -> Result<serde_json::Value, String> {
    if new_password.is_empty() {
        return Ok(serde_json::json!({"ok": false, "reason": "empty-new"}));
    }
    let keyring = current_keyring();
    let old_key = keyring.get_master_key().map_err(|e| e.to_string())?;
    let Some(old_key) = old_key.filter(|k| !k.is_empty()) else {
        return Ok(serde_json::json!({"ok": false, "reason": "no-key"}));
    };
    if old_key != old_password {
        return Ok(serde_json::json!({"ok": false, "reason": "mismatch"}));
    }
    let store = yaet_core::ConfigStore::new(yaet_core::app_config_path());
    let encrypted_files = [
        yaet_core::PROFILES_JSON,
        yaet_core::SECRETS_JSON,
        yaet_core::PROXIES_JSON,
        yaet_core::CLOUD_JSON,
        yaet_core::TUNNELS_JSON,
    ];
    // Pass 1: prove every existing encrypted file opens with the old key.
    let mut ciphertexts = Vec::new();
    for file in encrypted_files {
        let ct = match store.load_text(file) {
            Ok(Some(ct)) => ct,
            Ok(None) => continue,
            Err(e) => return Ok(serde_json::json!({"ok": false, "reason": "decrypt-failed", "file": file, "error": e.to_string()})),
        };
        let ct = ct.trim().to_string();
        if ct.is_empty() {
            continue;
        }
        if yaet_cipher::decrypt_string(&ct, &old_key).is_err() {
            return Ok(serde_json::json!({"ok": false, "reason": "decrypt-failed", "file": file}));
        }
        ciphertexts.push((file, ct));
    }
    // Pass 2: wrap every payload with the new key, then read back before writing.
    let mut rewrapped = Vec::new();
    for (file, ct) in ciphertexts {
        match yaet_cipher::rewrap_string(&ct, &old_key, &new_password) {
            Ok(new_ct) => {
                if yaet_cipher::decrypt_string(&new_ct, &new_password).is_err() {
                    return Ok(serde_json::json!({"ok": false, "reason": "rewrap-failed", "file": file}));
                }
                rewrapped.push((file, new_ct));
            }
            Err(_) => return Ok(serde_json::json!({"ok": false, "reason": "rewrap-failed", "file": file})),
        }
    }
    keyring.set_master_key(&new_password).map_err(|e| e.to_string())?;
    for (file, new_ct) in rewrapped {
        store.save_text(file, &new_ct).map_err(|e| e.to_string())?;
        update_manifest(file);
    }
    Ok(serde_json::json!({"ok": true}))
}

fn config_file(name: &str) -> Result<(&'static str, bool), String> {
    match name {
        "settings" => Ok(("settings.json", false)),
        "profiles" => Ok(("profiles.json", true)),
        "secrets" => Ok(("secrets.json", true)),
        "cloud" => Ok(("cloud.json", true)),
        "proxies" => Ok(("proxies.json", true)),
        "tunnels" => Ok(("tunnels.json", true)),
        _ => Err(format!("Unknown config '{name}'")),
    }
}

fn update_manifest(file_name: &str) {
    let store = yaet_core::ConfigStore::new(yaet_core::app_config_path());
    let mut manifest = store
        .load_json(yaet_core::MANIFEST_JSON)
        .ok()
        .flatten()
        .unwrap_or_else(|| serde_json::json!({"data": []}));
    let Some(data) = manifest.get_mut("data").and_then(|v| v.as_array_mut()) else {
        manifest = serde_json::json!({"data": []});
        if let Some(data) = manifest.get_mut("data").and_then(|v| v.as_array_mut()) {
            data.push(serde_json::Value::String(file_name.to_string()));
        }
        let _ = store.save_json(yaet_core::MANIFEST_JSON, &manifest);
        return;
    };
    let name = serde_json::Value::String(file_name.to_string());
    if !data.iter().any(|v| v == &name) {
        data.push(name);
    }
    let _ = store.save_json(yaet_core::MANIFEST_JSON, &manifest);
}

#[tauri::command]
fn config_get(name: String) -> Result<serde_json::Value, String> {
    let (file, encrypted) = config_file(&name)?;
    let store = yaet_core::ConfigStore::new(yaet_core::app_config_path());
    if encrypted {
        // Encrypted configs are returned as the raw encrypted string; the v1
        // frontend decrypts them client-side with the master key.
        match store.load_text(file).map_err(|e| e.to_string())? {
            Some(text) => {
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    Ok(serde_json::Value::Null)
                } else {
                    Ok(serde_json::Value::String(trimmed.to_string()))
                }
            }
            None => Ok(serde_json::Value::Null),
        }
    } else {
        match store.load_json(file).map_err(|e| e.to_string())? {
            Some(value) => Ok(value),
            None => Ok(serde_json::Value::Null),
        }
    }
}

#[tauri::command]
fn config_save(name: String, data: serde_json::Value) -> Result<(), String> {
    let (file, encrypted) = config_file(&name)?;
    let store = yaet_core::ConfigStore::new(yaet_core::app_config_path());
    if encrypted {
        let payload = match data {
            serde_json::Value::String(text) => text,
            other => serde_json::to_string(&other).map_err(|e| e.to_string())?,
        };
        store.save_text(file, &payload).map_err(|e| e.to_string())?;
    } else {
        let mut payload = data;
        if payload.is_object() {
            yaet_core::stamp_schema_version(&mut payload, yaet_core::CONFIG_SCHEMA_VERSION);
        }
        store.save_json(file, &payload).map_err(|e| e.to_string())?;
    }
    update_manifest(file);
    Ok(())
}

#[tauri::command]
fn known_hosts_list() -> Result<Vec<KnownHostEntry>, String> {
    let hosts = KnownHosts::new(yaet_core::app_config_path());
    let entries = hosts.list().map_err(|e| e.to_string())?;
    Ok(entries
        .into_iter()
        .map(|e| KnownHostEntry {
            host: e.host,
            port: e.port,
            key_type: e.key_type,
            base64: e.base64,
            sha256: e.sha256,
            md5: e.md5,
            randomart: e.randomart,
        })
        .collect())
}

#[tauri::command]
fn known_hosts_add(
    host: String,
    port: Option<u32>,
    key_type: String,
    base64: String,
) -> Result<(), String> {
    let hosts = KnownHosts::new(yaet_core::app_config_path());
    hosts
        .add(&host, port, &key_type, &base64, "")
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn known_hosts_remove(
    host: Option<String>,
    port: Option<u32>,
    key_type: Option<String>,
) -> Result<usize, String> {
    let hosts = KnownHosts::new(yaet_core::app_config_path());
    hosts
        .remove(host.as_deref(), port, key_type.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn profiles_list_ssh() -> Result<Vec<SshProfileInfo>, String> {
    let env = YaetEnv::detect();
    let keyring = yaet_keyring::Keyring::new(yaet_core::app_config_path(), env);
    let master = resolve_master_key(None, Some(&keyring)).ok().map(|r| r.key);
    let mut ctx = ToolContext::new(yaet_core::app_config_path(), env);
    if let Some(key) = master.filter(|k| !k.is_empty()) { ctx = ctx.with_master_key(key); }
    let profiles = ctx.load_profiles().map_err(|e| format!("{}: {}", e.code, e.message))?;
    let mut out = Vec::new();
    for p in profiles {
        let Some(ssh) = p.profile_data.get("SSH_TERMINAL").and_then(|v| v.as_object()) else { continue; };
        let host = ssh.get("host").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if host.is_empty() { continue; }
        out.push(SshProfileInfo {
            id: p.id,
            name: p.name,
            host,
            port: ssh.get("port").and_then(|v| v.as_u64()).unwrap_or(22) as u32,
            username: ssh.get("login").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        });
    }
    Ok(out)
}

#[tauri::command]
fn pty_open(
    id: String,
    cols: u16,
    rows: u16,
    exec: Option<String>,
    cwd: Option<String>,
    on_event: Channel<PtyEvent>,
    state: State<'_, PtyState>,
    app: AppHandle,
) -> Result<(), String> {
    if state
        .sessions
        .lock()
        .map_err(|_| "pty state poisoned".to_string())?
        .contains_key(&id)
    {
        return Err(format!("pty session '{id}' already exists"));
    }

    let spawned = LocalPty::spawn(&PtyOptions {
        exec,
        cwd,
        cols,
        rows,
        env: Vec::new(),
    })
    .map_err(String::from)?;

    let reader = spawned.reader;
    let child = spawned.child;
    let pty = spawned.pty;

    state
        .sessions
        .lock()
        .map_err(|_| "pty state poisoned".to_string())?
        .insert(
            id.clone(),
            PtyEntry {
                kind: PtyKind::Local(Mutex::new(pty)),
            },
        );

    let event_channel = on_event.clone();
    let exit_channel = on_event;
    let thread_id = id.clone();
    thread::spawn(move || {
        let mut reader = reader;
        let mut child = child;
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let data = base64::engine::general_purpose::STANDARD.encode(&buf[..n]);
                    if event_channel.send(PtyEvent::Data { data }).is_err() {
                        break;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    let _ = event_channel.send(PtyEvent::Error {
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
        let _ = exit_channel.send(PtyEvent::Exit { code });

        if let Some(state) = app.try_state::<PtyState>() {
            if let Ok(mut sessions) = state.sessions.lock() {
                sessions.remove(&thread_id);
            }
        }
    });

    Ok(())
}

#[tauri::command]
fn pty_write(id: String, data: String, state: State<'_, PtyState>) -> Result<(), String> {
    let sessions = state.sessions.lock().map_err(|_| "pty state poisoned".to_string())?;
    let entry = sessions.get(&id).ok_or_else(|| format!("pty session '{id}' not found"))?;
    match &entry.kind {
        PtyKind::Local(pty) => {
            let mut pty = pty.lock().map_err(|_| "pty session poisoned".to_string())?;
            pty.write(data.as_bytes()).map_err(|e| format!("pty write failed: {e}"))
        }
        PtyKind::Ssh(pty) => {
            if pty.write(data.into_bytes()) { Ok(()) } else { Err("ssh pty write failed".into()) }
        }
    }
}

#[tauri::command]
fn pty_resize(id: String, cols: u16, rows: u16, state: State<'_, PtyState>) -> Result<(), String> {
    let sessions = state.sessions.lock().map_err(|_| "pty state poisoned".to_string())?;
    let entry = sessions.get(&id).ok_or_else(|| format!("pty session '{id}' not found"))?;
    match &entry.kind {
        PtyKind::Local(pty) => {
            let pty = pty.lock().map_err(|_| "pty session poisoned".to_string())?;
            pty.resize(cols, rows).map_err(String::from)
        }
        PtyKind::Ssh(pty) => {
            if pty.resize(cols as u32, rows as u32) { Ok(()) } else { Err("ssh pty resize failed".into()) }
        }
    }
}

#[tauri::command]
fn pty_close(id: String, state: State<'_, PtyState>) -> Result<bool, String> {
    let mut sessions = state
        .sessions
        .lock()
        .map_err(|_| "pty state poisoned".to_string())?;
    match sessions.remove(&id) {
        Some(entry) => {
            match entry.kind {
                PtyKind::Local(pty) => {
                    if let Ok(mut pty) = pty.lock() { pty.kill(); }
                }
                PtyKind::Ssh(pty) => pty.close(),
            }
            Ok(true)
        }
        None => Ok(false),
    }
}

#[tauri::command]
async fn ssh_pty_open(
    id: String,
    profile_id: Option<String>,
    profile_name: Option<String>,
    cols: u16,
    rows: u16,
    init_path: Option<String>,
    init_cmd: Option<String>,
    trust_once: Option<TrustOnceInput>,
    on_event: Channel<PtyEvent>,
    state: State<'_, PtyState>,
    app: AppHandle,
) -> Result<(), SshCommandError> {
    if state
        .sessions
        .lock()
        .map_err(|_| SshCommandError::plain("INTERNAL", "pty state poisoned"))?
        .contains_key(&id)
    {
        return Err(SshCommandError::plain(
            "PTY_ALREADY_OPEN",
            format!("pty session '{id}' already exists"),
        ));
    }
    let env = YaetEnv::detect();
    let keyring = yaet_keyring::Keyring::new(yaet_core::app_config_path(), env);
    let master = resolve_master_key(None, Some(&keyring)).ok().map(|r| r.key);
    let mut ctx = ToolContext::new(yaet_core::app_config_path(), env);
    if let Some(key) = master.filter(|k| !k.is_empty()) {
        ctx = ctx.with_master_key(key);
    }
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
    let connection = std::sync::Arc::new(client.connect().await.map_err(SshCommandError::from_ssh)?);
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
        .insert(id.clone(), PtyEntry { kind: PtyKind::Ssh(pty) });
    let event_channel = on_event.clone();
    let exit_channel = on_event;
    let thread_id = id.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(event) = rx.recv().await {
            match event {
                SshPtyEvent::Data(data) => {
                    let data = base64::engine::general_purpose::STANDARD.encode(&data);
                    if event_channel.send(PtyEvent::Data { data }).is_err() {
                        break;
                    }
                }
                SshPtyEvent::Exit { exit_code, signal: _ } => {
                    let _ = exit_channel.send(PtyEvent::Exit { code: exit_code });
                    break;
                }
            }
        }
        if let Some(state) = app.try_state::<PtyState>() {
            if let Ok(mut sessions) = state.sessions.lock() {
                sessions.remove(&thread_id);
            }
        }
    });
    Ok(())
}

pub fn run() {
    tauri::Builder::default()
        .manage(PtyState::default())
        .invoke_handler(tauri::generate_handler![
            app_info,
            open_devtools,
            masterkey_exists,
            masterkey_save,
            masterkey_match,
            masterkey_delete,
            masterkey_change,
            crypto_encrypt,
            crypto_decrypt,
            config_get,
            config_save,
            known_hosts_list,
            known_hosts_add,
            known_hosts_remove,
            profiles_list_ssh,
            pty_open,
            ssh_pty_open,
            pty_write,
            pty_resize,
            pty_close
        ])
        .run(tauri::generate_context!())
        .expect("error while running YAET");
}
