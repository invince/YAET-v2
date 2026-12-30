#![recursion_limit = "256"]

#[macro_use]
pub mod ai_commands;

pub mod approval_bridge;
pub mod audit;
pub mod file_explorer;
pub mod support;
pub mod tunnels;
pub mod rdp;
pub mod vnc;

/// CLI subcommands handled by `yaet_surfaces::cli::run` instead of launching the GUI.
/// No args (or unknown args) fall through to the Tauri GUI.
pub fn is_cli_subcommand(args: &[String]) -> bool {
    matches!(
        args.first().map(|s| s.as_str()),
        Some(
            "mcp"
                | "acp"
                | "doctor"
                | "masterkey"
                | "known-hosts"
                | "profiles"
                | "replay"
                | "cloud"
                | "--help"
                | "-h"
        )
    )
}

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use base64::Engine;
use crate::ai_commands::{ai_fetch_models, ai_send_chat, ai_send_chat_stream, ai_read_context_file, ai_send_with_tools, acp_send, acp_fetch_models, acp_close};
use serde::Serialize;
use tauri::ipc::Channel;
use tauri::{AppHandle, Emitter, Manager, State};
use yaet_connectors::{list_serial_ports, LocalPty, PtyOptions, SerialConfig, SerialEvent, SerialPty, SshClient, SshConfig, SshConnection, SshError, SshPty, SshPtyEvent, SshPtyOptions, TelnetConfig, TelnetEvent, TelnetPty, TrustedHostKey};
use yaet_keyring::resolve_master_key;
use yaet_tools::{resolve_serial_profile_by_ref, resolve_ssh_profile_by_ref, resolve_telnet_profile_by_ref, ToolContext};
use yaet_core::{KnownHosts, YaetEnv};
use yaet_session::SessionRecorderRegistry;
use serde_json::{json, Value};

#[derive(Default)]
struct PtyState {
    sessions: Mutex<HashMap<String, PtyEntry>>,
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
}

struct RecorderState {
    registry: Arc<SessionRecorderRegistry>,
}

struct LocalFileState {
    watchers: Mutex<HashMap<String, Arc<AtomicBool>>>,
}

impl Default for LocalFileState {
    fn default() -> Self {
        Self {
            watchers: Mutex::new(HashMap::new()),
        }
    }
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
pub struct SshCommandError {
    pub(crate) code: String,
    pub(crate) message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<HostKeyDetails>,
}

impl SshCommandError {
    pub fn plain(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            details: None,
        }
    }

    pub fn from_ssh(err: SshError) -> Self {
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
pub struct TrustOnceInput {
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

#[derive(Serialize, Default)]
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

fn open_devtools_inner(app: AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        window.open_devtools();
    }
}

#[tauri::command]
async fn open_devtools(app: AppHandle) -> Result<(), String> {
    crate::audit::run_command::<_, _, (), String>(
        "open-devtools",
        serde_json::json!({}),
        move || async move { Ok::<(), String>(open_devtools_inner(app)) },
    )
    .await
}



fn app_info_inner() -> AppInfo {
    AppInfo {
        name: "YAET2",
        version: env!("CARGO_PKG_VERSION"),
        platform: node_platform(),
        arch: std::env::consts::ARCH,
        config_dir: yaet_core::app_config_path().to_string_lossy().into_owned(),
        api_port: 13012,
    }
}

#[tauri::command]
async fn app_info() -> Result<AppInfo, String> {
    crate::audit::run_command::<_, _, AppInfo, String>(
        "app.info",
        serde_json::json!({}),
        move || async move { Ok(app_info_inner()) },
    )
    .await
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

fn masterkey_exists_inner() -> Result<bool, String> {
    let keyring = current_keyring();
    Ok(keyring.get_master_key().map_err(|e| e.to_string())?.filter(|k| !k.is_empty()).is_some())
}

#[tauri::command]
async fn masterkey_exists() -> Result<bool, String> {
    crate::audit::run_command::<_, _, bool, String>(
        "masterkey.exists",
        serde_json::json!({}),
        move || async move { masterkey_exists_inner() },
    )
    .await
}



fn masterkey_save_inner(key: String) -> Result<(), String> {
    if key.is_empty() { return Err("Master key cannot be empty".into()); }
    current_keyring().set_master_key(&key).map_err(|e| e.to_string())
}

#[tauri::command]
async fn masterkey_save(key: String) -> Result<(), String> {
    crate::audit::run_command::<_, _, (), String>(
        "masterkey.save",
        serde_json::json!({}),
        move || async move { masterkey_save_inner(key) },
    )
    .await
}



fn masterkey_match_inner(key: String) -> Result<bool, String> {
    let keyring = current_keyring();
    let existing = keyring.get_master_key().map_err(|e| e.to_string())?;
    Ok(existing.as_deref() == Some(key.as_str()))
}

#[tauri::command]
async fn masterkey_match(key: String) -> Result<bool, String> {
    crate::audit::run_command::<_, _, bool, String>(
        "masterkey.match",
        serde_json::json!({}),
        move || async move { masterkey_match_inner(key) },
    )
    .await
}



fn masterkey_delete_inner() -> Result<(), String> {
    current_keyring().delete_master_key().map_err(|e| e.to_string())
}

#[tauri::command]
async fn masterkey_delete() -> Result<(), String> {
    crate::audit::run_command::<_, _, (), String>(
        "masterkey.delete",
        serde_json::json!({}),
        move || async move { masterkey_delete_inner() },
    )
    .await
}



fn crypto_encrypt_inner(plaintext: String) -> Result<String, String> {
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
async fn crypto_encrypt(plaintext: String) -> Result<String, String> {
    crate::audit::run_command::<_, _, String, String>(
        "crypto.encrypt",
        serde_json::json!({}),
        move || async move { crypto_encrypt_inner(plaintext) },
    )
    .await
}



fn crypto_decrypt_inner(ciphertext: String) -> Result<String, String> {
    let env = YaetEnv::detect();
    let keyring = yaet_keyring::Keyring::new(yaet_core::app_config_path(), env);
    let master = resolve_master_key(None, Some(&keyring)).map_err(|e| e.to_string())?.key;
    yaet_cipher::decrypt_string(ciphertext.trim(), &master).map_err(|e| format!("{}: {}", e.code(), e))
}

#[tauri::command]
async fn crypto_decrypt(ciphertext: String) -> Result<String, String> {
    crate::audit::run_command::<_, _, String, String>(
        "crypto.decrypt",
        serde_json::json!({}),
        move || async move { crypto_decrypt_inner(ciphertext) },
    )
    .await
}



fn masterkey_change_inner(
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

#[tauri::command]
async fn masterkey_change(
    old_password: String,
    new_password: String,
) -> Result<serde_json::Value, String> {
    crate::audit::run_command::<_, _, serde_json::Value, String>(
        "masterkey.change",
        serde_json::json!({}),
        move || async move { masterkey_change_inner(old_password, new_password) },
    )
    .await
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

fn config_get_inner(name: String) -> Result<serde_json::Value, String> {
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
async fn config_get(name: String) -> Result<serde_json::Value, String> {
    crate::audit::run_command::<_, _, serde_json::Value, String>(
        "config.get",
        serde_json::json!({ "name": name }),
        move || async move { config_get_inner(name) },
    )
    .await
}



fn config_save_inner(name: String, data: serde_json::Value) -> Result<(), String> {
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
async fn config_save(name: String, data: serde_json::Value) -> Result<(), String> {
    crate::audit::run_command::<_, _, (), String>(
        "config.save",
        serde_json::json!({ "name": name }),
        move || async move { config_save_inner(name, data) },
    )
    .await
}



fn known_hosts_list_inner() -> Result<Vec<KnownHostEntry>, String> {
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
async fn known_hosts_list() -> Result<Vec<KnownHostEntry>, String> {
    crate::audit::run_command::<_, _, Vec<KnownHostEntry>, String>(
        "known-hosts.list",
        serde_json::json!({}),
        move || async move { known_hosts_list_inner() },
    )
    .await
}



fn known_hosts_add_inner(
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
async fn known_hosts_add(
    host: String,
    port: Option<u32>,
    key_type: String,
    base64: String,
) -> Result<(), String> {
    crate::audit::run_command::<_, _, (), String>(
        "known-hosts.add",
        serde_json::json!({ "host": host, "port": port, "key_type": key_type }),
        move || async move { known_hosts_add_inner(host, port, key_type, base64) },
    )
    .await
}



fn known_hosts_remove_inner(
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
async fn known_hosts_remove(
    host: Option<String>,
    port: Option<u32>,
    key_type: Option<String>,
) -> Result<usize, String> {
    crate::audit::run_command::<_, _, usize, String>(
        "known-hosts.remove",
        serde_json::json!({ "host": host, "port": port, "key_type": key_type }),
        move || async move { known_hosts_remove_inner(host, port, key_type) },
    )
    .await
}



async fn known_hosts_import_inner() -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let picked = pick_file("Import OpenSSH known_hosts");
        let Some(path) = picked else {
            return Ok(serde_json::json!({"added": 0, "skipped": 0, "file": null}));
        };
        let hosts = KnownHosts::new(yaet_core::app_config_path());
        let counts = hosts
            .import_open_ssh(Path::new(&path))
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "added": counts.added,
            "skipped": counts.skipped,
            "file": path,
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn known_hosts_import() -> Result<serde_json::Value, String> {
    crate::audit::run_command::<_, _, serde_json::Value, String>(
        "known-hosts.import",
        serde_json::json!({}),
        move || async move { known_hosts_import_inner().await },
    )
    .await
}



fn pick_file(title: &str) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        for (program, args) in [
            ("zenity", vec!["--file-selection", &format!("--title={title}")]),
            ("kdialog", vec!["--getopenfilename", ".", title]),
        ] {
            if let Ok(output) = Command::new(program).args(&args).output() {
                if output.status.success() {
                    let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    if !path.is_empty() {
                        return Some(path);
                    }
                }
                return None;
            }
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        let script = format!(
            "POSIX path of (choose file with prompt \"{}\" default location \"\")",
            title.replace('"', "")
        );
        let output = Command::new("osascript").args(["-e", &script]).output().ok()?;
        if output.status.success() {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !path.is_empty() {
                return Some(path);
            }
        }
        None
    }
    #[cfg(target_os = "windows")]
    {
        let output = Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; if ($d.ShowDialog() -eq 'OK') { $d.FileName }",
            ])
            .output()
            .ok()?;
        if output.status.success() {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !path.is_empty() {
                return Some(path);
            }
        }
        None
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = title;
        None
    }
}

fn profiles_list_ssh_inner() -> Result<Vec<SshProfileInfo>, String> {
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
async fn profiles_list_ssh() -> Result<Vec<SshProfileInfo>, String> {
    crate::audit::run_command::<_, _, Vec<SshProfileInfo>, String>(
        "profiles.list-ssh",
        serde_json::json!({}),
        move || async move { profiles_list_ssh_inner() },
    )
    .await
}



fn pty_open_inner(
    id: String,
    cols: u16,
    rows: u16,
    exec: Option<String>,
    cwd: Option<String>,
    on_event: Channel<PtyEvent>,
    state: State<'_, PtyState>,
    recorder: State<'_, RecorderState>,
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
                connection: None,
                metrics: Mutex::new(MetricsCpuState::default()),
            },
        );

    let event_channel = on_event.clone();
    let exit_channel = on_event;
    let thread_id = id.clone();
    let recorder_registry = Arc::clone(&recorder.registry);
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
async fn pty_open(
    id: String,
    cols: u16,
    rows: u16,
    exec: Option<String>,
    cwd: Option<String>,
    on_event: Channel<PtyEvent>,
    state: State<'_, PtyState>,
    recorder: State<'_, RecorderState>,
    app: AppHandle,
) -> Result<(), String> {
    crate::audit::run_command::<_, _, (), String>(
        "terminal.open",
        serde_json::json!({ "id": id, "cols": cols, "rows": rows, "exec": exec, "cwd": cwd }),
        move || async move { pty_open_inner(id, cols, rows, exec, cwd, on_event, state, recorder, app) },
    )
    .await
}



#[tauri::command]
fn pty_write(
    id: String,
    data: String,
    state: State<'_, PtyState>,
    recorder: State<'_, RecorderState>,
) -> Result<(), String> {
    recorder.registry.input(&id, &data);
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
        PtyKind::Telnet(pty) => {
            if pty.write(data.into_bytes()) { Ok(()) } else { Err("telnet pty write failed".into()) }
        }
        PtyKind::Serial(pty) => {
            if pty.write(data.into_bytes()) { Ok(()) } else { Err("serial pty write failed".into()) }
        }
    }
}

#[tauri::command]
fn pty_resize(
    id: String,
    cols: u16,
    rows: u16,
    state: State<'_, PtyState>,
    recorder: State<'_, RecorderState>,
) -> Result<(), String> {
    recorder.registry.resize(&id, cols as u32, rows as u32);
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
        // Telnet and serial have no PTY resize; v1 treated resize as a no-op.
        PtyKind::Telnet(_) | PtyKind::Serial(_) => Ok(()),
    }
}

fn pty_close_inner(
    id: String,
    state: State<'_, PtyState>,
    recorder: State<'_, RecorderState>,
) -> Result<bool, String> {
    recorder.registry.stop(&id);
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
                PtyKind::Telnet(pty) => pty.close(),
                PtyKind::Serial(pty) => pty.close(),
            }
            if let Some(connection) = entry.connection {
                tauri::async_runtime::spawn(async move { connection.close().await; });
            }
            Ok(true)
        }
        None => Ok(false),
    }
}

#[tauri::command]
async fn pty_close(
    id: String,
    state: State<'_, PtyState>,
    recorder: State<'_, RecorderState>,
) -> Result<bool, String> {
    crate::audit::run_command::<_, _, bool, String>(
        "terminal.close",
        serde_json::json!({ "id": id }),
        move || async move { pty_close_inner(id, state, recorder) },
    )
    .await
}



async fn ssh_pty_open_inner(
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
    recorder: State<'_, RecorderState>,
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
        .insert(
            id.clone(),
            PtyEntry {
                kind: PtyKind::Ssh(pty),
                connection: Some(Arc::clone(&connection)),
                metrics: Mutex::new(MetricsCpuState::default()),
            },
        );
    let event_channel = on_event.clone();
    let exit_channel = on_event;
    let thread_id = id.clone();
    let recorder_registry = Arc::clone(&recorder.registry);
    tauri::async_runtime::spawn(async move {
        let mut exit_code: Option<u32> = None;
        while let Some(event) = rx.recv().await {
            match event {
                SshPtyEvent::Data(data) => {
                    let text = String::from_utf8_lossy(&data);
                    recorder_registry.output(&thread_id, &text);
                    let data = base64::engine::general_purpose::STANDARD.encode(&data);
                    if event_channel.send(PtyEvent::Data { data }).is_err() {
                        break;
                    }
                }
                SshPtyEvent::Exit { exit_code: code, signal: _ } => {
                    exit_code = code;
                    break;
                }
            }
        }
        recorder_registry.stop(&thread_id);
        let _ = exit_channel.send(PtyEvent::Exit { code: exit_code });
        if let Some(state) = app.try_state::<PtyState>() {
            let connection = {
                if let Ok(mut sessions) = state.sessions.lock() {
                    sessions.remove(&thread_id).and_then(|entry| entry.connection)
                } else {
                    None
                }
            };
            if let Some(connection) = connection {
                connection.close().await;
            }
        }
    });
    Ok(())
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
    recorder: State<'_, RecorderState>,
    app: AppHandle,
) -> Result<(), SshCommandError> {
    crate::audit::run_command::<_, _, (), SshCommandError>(
        "session.open.terminal.ssh",
        serde_json::json!({ "id": id, "profile_id": profile_id, "profile_name": profile_name, "cols": cols, "rows": rows, "init_path": init_path, "init_cmd": init_cmd }),
        move || async move { ssh_pty_open_inner(id, profile_id, profile_name, cols, rows, init_path, init_cmd, trust_once, on_event, state, recorder, app).await },
    )
    .await
}




async fn telnet_pty_open_inner(
    id: String,
    profile_id: Option<String>,
    profile_name: Option<String>,
    cols: u16,
    rows: u16,
    on_event: Channel<PtyEvent>,
    state: State<'_, PtyState>,
    recorder: State<'_, RecorderState>,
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
    let event_channel = on_event.clone();
    let exit_channel = on_event;
    let thread_id = id.clone();
    let recorder_registry = Arc::clone(&recorder.registry);
    tauri::async_runtime::spawn(async move {
        let mut had_error = false;
        while let Some(event) = rx.recv().await {
            match event {
                TelnetEvent::Data(data) => {
                    let text = String::from_utf8_lossy(&data);
                    recorder_registry.output(&thread_id, &text);
                    let data = base64::engine::general_purpose::STANDARD.encode(&data);
                    if event_channel.send(PtyEvent::Data { data }).is_err() {
                        break;
                    }
                }
                TelnetEvent::Disconnect { code, error } => {
                    if let Some(message) = error {
                        had_error = true;
                        let _ = event_channel.send(PtyEvent::Error { message });
                    } else if code == "TELNET_CONNECTION_ERROR" {
                        had_error = true;
                    }
                    break;
                }
            }
        }
        recorder_registry.stop(&thread_id);
        let _ = exit_channel.send(PtyEvent::Exit {
            code: if had_error { Some(1) } else { Some(0) },
        });
        if let Some(state) = app.try_state::<PtyState>() {
            if let Ok(mut sessions) = state.sessions.lock() {
                sessions.remove(&thread_id);
            }
        }
    });
    Ok(())
}

#[tauri::command]
async fn telnet_pty_open(
    id: String,
    profile_id: Option<String>,
    profile_name: Option<String>,
    cols: u16,
    rows: u16,
    on_event: Channel<PtyEvent>,
    state: State<'_, PtyState>,
    recorder: State<'_, RecorderState>,
    app: AppHandle,
) -> Result<(), SshCommandError> {
    crate::audit::run_command::<_, _, (), SshCommandError>(
        "session.open.terminal.telnet",
        serde_json::json!({ "id": id, "profile_id": profile_id, "profile_name": profile_name, "cols": cols, "rows": rows }),
        move || async move { telnet_pty_open_inner(id, profile_id, profile_name, cols, rows, on_event, state, recorder, app).await },
    )
    .await
}



#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SerialPortEntry {
    path: String,
    manufacturer: String,
    friendly_name: String,
}

fn serial_list_ports_inner() -> Vec<SerialPortEntry> {
    list_serial_ports()
        .into_iter()
        .map(|p| SerialPortEntry {
            path: p.path,
            manufacturer: p.manufacturer,
            friendly_name: p.friendly_name,
        })
        .collect()
}

#[tauri::command]
async fn serial_list_ports() -> Result<Vec<SerialPortEntry>, String> {
    crate::audit::run_command::<_, _, Vec<SerialPortEntry>, String>(
        "serial.list-ports",
        serde_json::json!({}),
        move || async move { Ok(serial_list_ports_inner()) },
    )
    .await
}



async fn serial_pty_open_inner(
    id: String,
    profile_id: Option<String>,
    profile_name: Option<String>,
    cols: u16,
    rows: u16,
    on_event: Channel<PtyEvent>,
    state: State<'_, PtyState>,
    recorder: State<'_, RecorderState>,
    app: AppHandle,
) -> Result<(), SshCommandError> {
    let _ = (cols, rows);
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
    let event_channel = on_event.clone();
    let exit_channel = on_event;
    let thread_id = id.clone();
    let recorder_registry = Arc::clone(&recorder.registry);
    tauri::async_runtime::spawn(async move {
        let mut had_error = false;
        while let Some(event) = rx.recv().await {
            match event {
                SerialEvent::Data(data) => {
                    let text = String::from_utf8_lossy(&data);
                    recorder_registry.output(&thread_id, &text);
                    let data = base64::engine::general_purpose::STANDARD.encode(&data);
                    if event_channel.send(PtyEvent::Data { data }).is_err() {
                        break;
                    }
                }
                SerialEvent::Disconnect { error } => {
                    if let Some(message) = error {
                        had_error = true;
                        let _ = event_channel.send(PtyEvent::Error { message });
                    }
                    break;
                }
            }
        }
        recorder_registry.stop(&thread_id);
        let _ = exit_channel.send(PtyEvent::Exit {
            code: if had_error { Some(1) } else { Some(0) },
        });
        if let Some(state) = app.try_state::<PtyState>() {
            if let Ok(mut sessions) = state.sessions.lock() {
                sessions.remove(&thread_id);
            }
        }
    });
    Ok(())
}

#[tauri::command]
async fn serial_pty_open(
    id: String,
    profile_id: Option<String>,
    profile_name: Option<String>,
    cols: u16,
    rows: u16,
    on_event: Channel<PtyEvent>,
    state: State<'_, PtyState>,
    recorder: State<'_, RecorderState>,
    app: AppHandle,
) -> Result<(), SshCommandError> {
    crate::audit::run_command::<_, _, (), SshCommandError>(
        "session.open.terminal.serial",
        serde_json::json!({ "id": id, "profile_id": profile_id, "profile_name": profile_name, "cols": cols, "rows": rows }),
        move || async move { serial_pty_open_inner(id, profile_id, profile_name, cols, rows, on_event, state, recorder, app).await },
    )
    .await
}



#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RecordStartResult {
    recording: bool,
    file: String,
}

fn recording_disabled() -> bool {
    let Ok(Some(settings)) = yaet_core::ConfigStore::new(yaet_core::app_config_path()).load_json("settings.json") else {
        return false;
    };
    settings
        .get("terminal")
        .and_then(|t| t.get("recordingEnabled"))
        .and_then(|v| v.as_bool())
        == Some(false)
}

fn session_record_start_inner(
    id: String,
    cols: Option<u32>,
    rows: Option<u32>,
    title: Option<String>,
    recorder: State<'_, RecorderState>,
) -> Result<RecordStartResult, String> {
    if id.is_empty() {
        return Err("id is required".into());
    }
    if recording_disabled() {
        return Err("RECORDING_DISABLED: Terminal recording is disabled in settings.".into());
    }
    let path = recorder
        .registry
        .start(&id, cols.unwrap_or(80).max(1), rows.unwrap_or(24).max(1), title.as_deref().unwrap_or(""))?;
    let file = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned());
    Ok(RecordStartResult { recording: true, file })
}

#[tauri::command]
async fn session_record_start(
    id: String,
    cols: Option<u32>,
    rows: Option<u32>,
    title: Option<String>,
    recorder: State<'_, RecorderState>,
) -> Result<RecordStartResult, String> {
    crate::audit::run_command::<_, _, RecordStartResult, String>(
        "session.record.start",
        serde_json::json!({ "id": id, "cols": cols, "rows": rows, "title": title }),
        move || async move { session_record_start_inner(id, cols, rows, title, recorder) },
    )
    .await
}



fn session_record_stop_inner(
    id: String,
    recorder: State<'_, RecorderState>,
) -> Value {
    let path = recorder.registry.stop(&id);
    json!({
        "recording": false,
        "file": path.as_ref().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()),
        "path": path.map(|p| p.to_string_lossy().into_owned()),
    })
}

#[tauri::command]
async fn session_record_stop(
    id: String,
    recorder: State<'_, RecorderState>,
) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "session.record.stop",
        serde_json::json!({ "id": id }),
        move || async move { Ok(session_record_stop_inner(id, recorder)) },
    )
    .await
}



fn session_record_status_inner(id: String, recorder: State<'_, RecorderState>) -> Value {
    json!({ "recording": recorder.registry.is_recording(&id) })
}

#[tauri::command]
async fn session_record_status(id: String, recorder: State<'_, RecorderState>) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "session.record.status",
        serde_json::json!({ "id": id }),
        move || async move { Ok(session_record_status_inner(id, recorder)) },
    )
    .await
}



fn get_api_token_inner() -> String {
    "tauri-bridge".into()
}

#[tauri::command]
async fn get_api_token() -> Result<String, String> {
    crate::audit::run_command::<_, _, String, String>(
        "get-api-token",
        serde_json::json!({}),
        move || async move { Ok(get_api_token_inner()) },
    )
    .await
}



fn known_hosts_import_picked_inner(file_path: String) -> Result<Value, String> {
    let hosts = KnownHosts::new(yaet_core::app_config_path());
    let counts = hosts
        .import_open_ssh(Path::new(&file_path))
        .map_err(|e| e.to_string())?;
    Ok(json!({
        "added": counts.added,
        "skipped": counts.skipped,
        "file": file_path,
    }))
}

#[tauri::command]
async fn known_hosts_import_picked(file_path: String) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "known-hosts.import-picked",
        serde_json::json!({ "file_path": file_path }),
        move || async move { known_hosts_import_picked_inner(file_path) },
    )
    .await
}



async fn file_explorer_register_inner(
    id: String,
    profile_id: String,
    trust_once: Option<TrustOnceInput>,
    state: State<'_, file_explorer::FileExplorerState>,
) -> Result<(), SshCommandError> {
    file_explorer::register(&state, id, profile_id, trust_once).await
}

#[tauri::command]
async fn file_explorer_register(
    id: String,
    profile_id: String,
    trust_once: Option<TrustOnceInput>,
    state: State<'_, file_explorer::FileExplorerState>,
) -> Result<(), SshCommandError> {
    crate::audit::run_command::<_, _, (), SshCommandError>(
        "file-explorer.register",
        serde_json::json!({ "id": id, "profile_id": profile_id }),
        move || async move { file_explorer_register_inner(id, profile_id, trust_once, state).await },
    )
    .await
}



async fn file_explorer_register_ftp_inner(
    id: String,
    profile_id: String,
    state: State<'_, file_explorer::FileExplorerState>,
) -> Result<(), SshCommandError> {
    file_explorer::register_ftp(&state, id, profile_id).await
}

#[tauri::command]
async fn file_explorer_register_ftp(
    id: String,
    profile_id: String,
    state: State<'_, file_explorer::FileExplorerState>,
) -> Result<(), SshCommandError> {
    crate::audit::run_command::<_, _, (), SshCommandError>(
        "file-explorer.register-ftp",
        serde_json::json!({ "id": id, "profile_id": profile_id }),
        move || async move { file_explorer_register_ftp_inner(id, profile_id, state).await },
    )
    .await
}



async fn vnc_open_inner(app: AppHandle, id: String, host: String, port: u16, state: State<'_, vnc::VncState>) -> Result<u16, String> {
    vnc::open_vnc(app, &state, id, host, port).await
}

#[tauri::command]
async fn vnc_open(app: AppHandle, id: String, host: String, port: u16, state: State<'_, vnc::VncState>) -> Result<u16, String> {
    crate::audit::run_command::<_, _, u16, String>(
        "session.open.rd.vnc",
        serde_json::json!({ "id": id, "host": host, "port": port }),
        move || async move { vnc_open_inner(app, id, host, port, state).await },
    )
    .await
}



fn vnc_close_inner(id: String, state: State<'_, vnc::VncState>) -> bool {
    vnc::close_vnc(&state, &id)
}

#[tauri::command]
async fn vnc_close(id: String, state: State<'_, vnc::VncState>) -> Result<bool, String> {
    crate::audit::run_command::<_, _, bool, String>(
        "session.close.rd.vnc",
        serde_json::json!({ "id": id }),
        move || async move { Ok(vnc_close_inner(id, state)) },
    )
    .await
}



async fn rdp_open_inner(app: AppHandle, id: String, host: String, port: u16, state: State<'_, rdp::RdpState>) -> Result<u16, String> {
    rdp::open_rdp(app, &state, id, host, port).await
}

#[tauri::command]
async fn rdp_open(app: AppHandle, id: String, host: String, port: u16, state: State<'_, rdp::RdpState>) -> Result<u16, String> {
    crate::audit::run_command::<_, _, u16, String>(
        "session.open.rd.rdp",
        serde_json::json!({ "id": id, "host": host, "port": port }),
        move || async move { rdp_open_inner(app, id, host, port, state).await },
    )
    .await
}



fn rdp_close_inner(id: String, state: State<'_, rdp::RdpState>) -> bool {
    rdp::close_rdp(&state, &id)
}

#[tauri::command]
async fn rdp_close(id: String, state: State<'_, rdp::RdpState>) -> Result<bool, String> {
    crate::audit::run_command::<_, _, bool, String>(
        "session.close.rd.rdp",
        serde_json::json!({ "id": id }),
        move || async move { Ok(rdp_close_inner(id, state)) },
    )
    .await
}



async fn file_explorer_register_samba_inner(
    id: String,
    profile_id: String,
    state: State<'_, file_explorer::FileExplorerState>,
) -> Result<(), SshCommandError> {
    file_explorer::register_samba(&state, id, profile_id).await
}

#[tauri::command]
async fn file_explorer_register_samba(
    id: String,
    profile_id: String,
    state: State<'_, file_explorer::FileExplorerState>,
) -> Result<(), SshCommandError> {
    crate::audit::run_command::<_, _, (), SshCommandError>(
        "file-explorer.register-samba",
        serde_json::json!({ "id": id, "profile_id": profile_id }),
        move || async move { file_explorer_register_samba_inner(id, profile_id, state).await },
    )
    .await
}



async fn file_explorer_close_inner(
    id: String,
    state: State<'_, file_explorer::FileExplorerState>,
) -> Result<bool, String> {
    Ok(file_explorer::close(&state, &id).await)
}

#[tauri::command]
async fn file_explorer_close(
    id: String,
    state: State<'_, file_explorer::FileExplorerState>,
) -> Result<bool, String> {
    crate::audit::run_command::<_, _, bool, String>(
        "file-explorer.close",
        serde_json::json!({ "id": id }),
        move || async move { file_explorer_close_inner(id, state).await },
    )
    .await
}



async fn file_explorer_op_inner(
    id: String,
    action: String,
    path: String,
    target_path: Option<String>,
    name: Option<String>,
    new_name: Option<String>,
    names: Option<Vec<String>>,
    items: Option<Vec<Value>>,
    search_string: Option<String>,
    case_sensitive: Option<bool>,
    show_hidden_items: Option<bool>,
    state: State<'_, file_explorer::FileExplorerState>,
) -> Result<Value, String> {
    let req = file_explorer::OpRequest {
        action,
        path,
        target_path,
        name,
        new_name,
        names: names.unwrap_or_default(),
        items: items.unwrap_or_default(),
        search_string,
        case_sensitive: case_sensitive.unwrap_or(false),
        show_hidden_items: show_hidden_items.unwrap_or(false),
    };
    file_explorer::op(&state, &id, req).await
}

#[tauri::command]
async fn file_explorer_op(
    id: String,
    action: String,
    path: String,
    target_path: Option<String>,
    name: Option<String>,
    new_name: Option<String>,
    names: Option<Vec<String>>,
    items: Option<Vec<Value>>,
    search_string: Option<String>,
    case_sensitive: Option<bool>,
    show_hidden_items: Option<bool>,
    state: State<'_, file_explorer::FileExplorerState>,
) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "file-explorer.op",
        serde_json::json!({ "id": id, "action": action, "path": path, "target_path": target_path, "name": name, "new_name": new_name, "search_string": search_string, "case_sensitive": case_sensitive }),
        move || async move { file_explorer_op_inner(id, action, path, target_path, name, new_name, names, items, search_string, case_sensitive, show_hidden_items, state).await },
    )
    .await
}



async fn file_explorer_upload_inner(
    id: String,
    path: String,
    filename: String,
    data_base64: String,
    overwrite: Option<bool>,
    state: State<'_, file_explorer::FileExplorerState>,
) -> Result<Value, String> {
    file_explorer::upload(&state, &id, &path, &filename, &data_base64, overwrite.unwrap_or(false)).await
}

#[tauri::command]
async fn file_explorer_upload(
    id: String,
    path: String,
    filename: String,
    data_base64: String,
    overwrite: Option<bool>,
    state: State<'_, file_explorer::FileExplorerState>,
) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "file-explorer.upload",
        serde_json::json!({ "id": id, "path": path, "filename": filename, "overwrite": overwrite }),
        move || async move { file_explorer_upload_inner(id, path, filename, data_base64, overwrite, state).await },
    )
    .await
}



async fn file_explorer_download_inner(
    id: String,
    path: String,
    names: Vec<String>,
    state: State<'_, file_explorer::FileExplorerState>,
) -> Result<Value, String> {
    file_explorer::download(&state, &id, &path, &names).await
}

#[tauri::command]
async fn file_explorer_download(
    id: String,
    path: String,
    names: Vec<String>,
    state: State<'_, file_explorer::FileExplorerState>,
) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "file-explorer.download",
        serde_json::json!({ "id": id, "path": path, "names": names }),
        move || async move { file_explorer_download_inner(id, path, names, state).await },
    )
    .await
}



fn tunnels_list_inner(state: State<'_, tunnels::TunnelState>) -> Vec<tunnels::TunnelSnapshot> {
    tunnels::list(&state)
}

#[tauri::command]
async fn tunnels_list(state: State<'_, tunnels::TunnelState>) -> Result<Vec<tunnels::TunnelSnapshot>, String> {
    crate::audit::run_command::<_, _, Vec<tunnels::TunnelSnapshot>, String>(
        "tunnels.list",
        serde_json::json!({}),
        move || async move { Ok(tunnels_list_inner(state)) },
    )
    .await
}



async fn tunnels_start_inner(
    tunnel_id: String,
    state: State<'_, tunnels::TunnelState>,
    app: AppHandle,
) -> Result<tunnels::TunnelSnapshot, String> {
    tunnels::start(&state, app, tunnel_id).await
}

#[tauri::command]
async fn tunnels_start(
    tunnel_id: String,
    state: State<'_, tunnels::TunnelState>,
    app: AppHandle,
) -> Result<tunnels::TunnelSnapshot, String> {
    crate::audit::run_command::<_, _, tunnels::TunnelSnapshot, String>(
        "tunnels.start",
        serde_json::json!({ "tunnel_id": tunnel_id }),
        move || async move { tunnels_start_inner(tunnel_id, state, app).await },
    )
    .await
}



async fn tunnels_stop_inner(tunnel_id: String, state: State<'_, tunnels::TunnelState>) -> Result<bool, String> {
    Ok(tunnels::stop(&state, tunnel_id).await)
}

#[tauri::command]
async fn tunnels_stop(tunnel_id: String, state: State<'_, tunnels::TunnelState>) -> Result<bool, String> {
    crate::audit::run_command::<_, _, bool, String>(
        "tunnels.stop",
        serde_json::json!({ "tunnel_id": tunnel_id }),
        move || async move { tunnels_stop_inner(tunnel_id, state).await },
    )
    .await
}



async fn tunnels_stop_all_inner(state: State<'_, tunnels::TunnelState>) -> Result<bool, String> {
    Ok(tunnels::stop_all(&state).await)
}

#[tauri::command]
async fn tunnels_stop_all(state: State<'_, tunnels::TunnelState>) -> Result<bool, String> {
    crate::audit::run_command::<_, _, bool, String>(
        "tunnels.stop-all",
        serde_json::json!({}),
        move || async move { tunnels_stop_all_inner(state).await },
    )
    .await
}



fn tunnels_resolve_approval_inner(
    request_id: String,
    approved: bool,
    trust_source: Option<bool>,
    state: State<'_, tunnels::TunnelState>,
    approval_state: State<'_, std::sync::Arc<approval_bridge::ApprovalBridgeState>>,
    app: AppHandle,
) -> bool {
    let trust = trust_source.unwrap_or(false);
    let tunnel_handled =
        tunnels::resolve_approval(&state, request_id.clone(), approved, trust);
    let tool_handled = approval_state.resolve(&request_id, approved, trust);
    if tunnel_handled {
        state_emit(&app, &state);
    }
    tunnel_handled || tool_handled
}

#[tauri::command]
async fn tunnels_resolve_approval(
    request_id: String,
    approved: bool,
    trust_source: Option<bool>,
    state: State<'_, tunnels::TunnelState>,
    approval_state: State<'_, std::sync::Arc<approval_bridge::ApprovalBridgeState>>,
    app: AppHandle,
) -> Result<bool, String> {
    crate::audit::run_command::<_, _, bool, String>(
        "tunnels.resolve-approval",
        serde_json::json!({ "request_id": request_id, "approved": approved, "trust_source": trust_source }),
        move || async move { Ok(tunnels_resolve_approval_inner(request_id, approved, trust_source, state, approval_state, app)) },
    )
    .await
}



fn state_emit(app: &AppHandle, state: &tunnels::TunnelState) {
    let _ = app.emit(
        &support::event_name("tunnels.status-changed"),
        tunnels::list(state),
    );
}

async fn ssh_metrics_inner(
    id: String,
    state: State<'_, PtyState>,
) -> Result<Value, String> {
    let (connection, cpu_prev) = {
        let sessions = state.sessions.lock().map_err(|_| "pty state poisoned".to_string())?;
        let entry = sessions.get(&id).ok_or_else(|| format!("pty session '{id}' not found"))?;
        let connection = entry
            .connection
            .clone()
            .ok_or_else(|| "session is not an SSH session".to_string())?;
        let prev = entry.metrics.lock().ok().and_then(|m| m.last);
        (connection, prev)
    };
    let command = "awk '/^cpu /{print}' /proc/stat; awk '/^MemTotal:|^MemAvailable:|^MemFree:|^Buffers:|^Cached:/{print}' /proc/meminfo; df -P / 2>/dev/null | tail -n 1";
    let output = connection
        .exec_with(command, Duration::from_secs(5), 64 * 1024)
        .await
        .map_err(|e| format!("{}: {}", e.code, e.message))?;
    let stdout = String::from_utf8_lossy(&output.stdout.data);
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
        mem = Some((((mem_total.saturating_sub(avail)) as f64 / mem_total as f64) * 100.0).clamp(0.0, 100.0));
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
        if let Some((prev_idle, prev_total)) = cpu_prev {
            let d_total = total.saturating_sub(prev_total);
            let d_idle = idle.saturating_sub(prev_idle);
            if d_total > 0 {
                cpu = Some(((1.0 - d_idle as f64 / d_total as f64) * 100.0).clamp(0.0, 100.0));
            }
        }
        if let Ok(sessions) = state.sessions.lock() {
            if let Some(entry) = sessions.get(&id) {
                if let Ok(mut m) = entry.metrics.lock() {
                    m.last = Some((idle, total));
                }
            }
        }
    }
    Ok(json!({ "ok": true, "metrics": { "cpu": cpu, "mem": mem, "disk": disk } }))
}

#[tauri::command]
async fn ssh_metrics(
    id: String,
    state: State<'_, PtyState>,
) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "ssh.metrics",
        serde_json::json!({ "id": id }),
        move || async move { ssh_metrics_inner(id, state).await },
    )
    .await
}



fn local_file_save_temp_inner(
    filename: String,
    buffer: Vec<u8>,
    folder: Option<String>,
) -> Value {
    let safe_folder = folder
        .filter(|f| !f.is_empty() && f.len() <= 32 && f.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .unwrap_or_else(|| "misc".into());
    let base_name = Path::new(&filename)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if base_name.is_empty() {
        return json!({"success": false, "error": "Invalid filename"});
    }
    let temp_root = std::env::temp_dir().join("yaet").join(&safe_folder);
    if let Err(err) = std::fs::create_dir_all(&temp_root) {
        return json!({"success": false, "error": err.to_string()});
    }
    let target = temp_root.join(&base_name);
    match std::fs::write(&target, &buffer) {
        Ok(()) => json!({"success": true, "path": target.to_string_lossy()}),
        Err(err) => json!({"success": false, "error": err.to_string()}),
    }
}

#[tauri::command]
async fn local_file_save_temp(
    filename: String,
    buffer: Vec<u8>,
    folder: Option<String>,
) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "local-file.save-temp",
        serde_json::json!({ "filename": filename, "folder": folder }),
        move || async move { Ok(local_file_save_temp_inner(filename, buffer, folder)) },
    )
    .await
}



fn local_file_open_inner(file_path: String) -> Value {
    let path = PathBuf::from(&file_path);
    if !path.exists() {
        return json!({"success": false, "error": "File not found"});
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()).map(|e| e.to_lowercase()) {
        if matches!(ext.as_str(), "exe" | "bat" | "cmd" | "com" | "msi" | "lnk" | "ps1" | "vbs" | "jar" | "app") {
            return json!({"success": false, "error": "Refused to open executable file type"});
        }
    }
    #[cfg(target_os = "linux")]
    let result = {
        let _ = &file_path;
        let mut cmd = Command::new("xdg-open");
        cmd.arg(&path);
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        cmd.spawn().map(|_| ()).map_err(|e| e.to_string())
    };
    #[cfg(target_os = "macos")]
    let result = Command::new("open").arg(&path).spawn().map(|_| ()).map_err(|e| e.to_string());
    #[cfg(target_os = "windows")]
    let result = Command::new("rundll32").args(["url.dll,FileProtocolHandler"]).arg(&path).spawn().map(|_| ()).map_err(|e| e.to_string());
    match result {
        Ok(()) => json!({"success": true}),
        Err(err) => json!({"success": false, "error": err}),
    }
}

#[tauri::command]
async fn local_file_open(file_path: String) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "local-file.open",
        serde_json::json!({ "file_path": file_path }),
        move || async move { Ok(local_file_open_inner(file_path)) },
    )
    .await
}



fn local_file_read_inner(file_path: String) -> Value {
    let path = PathBuf::from(&file_path);
    match std::fs::metadata(&path) {
        Ok(meta) if !meta.is_file() => json!({"success": false, "error": "Not a file"}),
        Ok(meta) if meta.len() > 2 * 1024 * 1024 => json!({
            "success": false,
            "error": format!("File too large ({} bytes > {})", meta.len(), 2 * 1024 * 1024)
        }),
        Ok(_) => match std::fs::read_to_string(&path) {
            Ok(content) => json!({"success": true, "content": content}),
            Err(err) => json!({"success": false, "error": err.to_string()}),
        },
        Err(err) => json!({"success": false, "error": err.to_string()}),
    }
}

#[tauri::command]
async fn local_file_read(file_path: String) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "local-file.read",
        serde_json::json!({ "file_path": file_path }),
        move || async move { Ok(local_file_read_inner(file_path)) },
    )
    .await
}



fn local_file_watch_inner(
    file_path: String,
    state: State<'_, LocalFileState>,
    app: AppHandle,
) -> Value {
    let mut watchers = match state.watchers.lock() {
        Ok(w) => w,
        Err(_) => return json!({"success": false, "error": "watcher state poisoned"}),
    };
    if watchers.contains_key(&file_path) {
        return json!({"success": true});
    }
    if watchers.len() >= 20 {
        if let Some(oldest) = watchers.keys().next().cloned() {
            if let Some(flag) = watchers.remove(&oldest) {
                flag.store(false, Ordering::Relaxed);
            }
        }
    }
    let flag = Arc::new(AtomicBool::new(true));
    watchers.insert(file_path.clone(), Arc::clone(&flag));
    drop(watchers);
    let path = PathBuf::from(&file_path);
    let mut last_signature: Option<(u64, Option<std::time::SystemTime>)> = None;
    tauri::async_runtime::spawn(async move {
        while flag.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(700));
            if !flag.load(Ordering::Relaxed) {
                break;
            }
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            let signature = (meta.len(), meta.modified().ok());
            if let Some(previous) = last_signature {
                if previous != signature {
                    let _ = app.emit(&support::event_name("local-file.changed"), file_path.clone());
                }
            }
            last_signature = Some(signature);
        }
    });
    json!({"success": true})
}

#[tauri::command]
async fn local_file_watch(
    file_path: String,
    state: State<'_, LocalFileState>,
    app: AppHandle,
) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "local-file.watch",
        serde_json::json!({ "file_path": file_path }),
        move || async move { Ok(local_file_watch_inner(file_path, state, app)) },
    )
    .await
}



fn local_file_unwatch_inner(file_path: String, state: State<'_, LocalFileState>) -> Value {
    if let Ok(mut watchers) = state.watchers.lock() {
        if let Some(flag) = watchers.remove(&file_path) {
            flag.store(false, Ordering::Relaxed);
        }
    }
    json!({"success": true})
}

#[tauri::command]
async fn local_file_unwatch(file_path: String, state: State<'_, LocalFileState>) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "local-file.unwatch",
        serde_json::json!({ "file_path": file_path }),
        move || async move { Ok(local_file_unwatch_inner(file_path, state)) },
    )
    .await
}



fn open_native_url_inner(url: String) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        Command::new("xdg-open").arg(&url).spawn().map_err(|e| e.to_string())?;
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open").arg(&url).spawn().map_err(|e| e.to_string())?;
    }
    #[cfg(target_os = "windows")]
    {
        Command::new("rundll32").args(["url.dll,FileProtocolHandler", &url]).spawn().map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
async fn open_native_url(url: String) -> Result<(), String> {
    crate::audit::run_command::<_, _, (), String>(
        "open-url",
        serde_json::json!({ "url": url }),
        move || async move { open_native_url_inner(url) },
    )
    .await
}



pub fn run() {
    let recorder = RecorderState {
        registry: Arc::new(SessionRecorderRegistry::new(
            yaet_core::app_config_path().join("recordings"),
        )),
    };
    tauri::Builder::default()
        .manage(PtyState::default())
        .manage(recorder)
        .manage(LocalFileState::default())
        .manage(file_explorer::FileExplorerState::default())
        .manage(vnc::VncState::default())
        .manage(rdp::RdpState::default())
        .manage(tunnels::TunnelState::default())
        .manage(std::sync::Arc::new(approval_bridge::ApprovalBridgeState::default()))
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
            ai_fetch_models,
            ai_send_chat,
            ai_send_chat_stream,
            ai_read_context_file,
            ai_send_with_tools,
            acp_send,
            acp_fetch_models,
            acp_close,
            known_hosts_list,
            known_hosts_add,
            known_hosts_remove,
            profiles_list_ssh,
            pty_open,
            ssh_pty_open,
            telnet_pty_open,
            serial_pty_open,
            serial_list_ports,
            pty_write,
            pty_resize,
            pty_close,
            session_record_start,
            session_record_stop,
            session_record_status,
            get_api_token,
            known_hosts_import,
            known_hosts_import_picked,
            file_explorer_register,
            file_explorer_register_ftp,
            file_explorer_register_samba,
            vnc_open,
            vnc_close,
            rdp_open,
            rdp_close,
            file_explorer_close,
            file_explorer_op,
            file_explorer_upload,
            file_explorer_download,
            tunnels_list,
            tunnels_start,
            tunnels_stop,
            tunnels_stop_all,
            tunnels_resolve_approval,
            ssh_metrics,
            local_file_save_temp,
            local_file_open,
            local_file_read,
            local_file_watch,
            local_file_unwatch,
            open_native_url
        ])
        .run(tauri::generate_context!())
        .expect("error while running YAET2");
}

#[cfg(test)]
mod cli_entry_tests {
    use super::is_cli_subcommand;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn routes_headless_subcommands() {
        for cmd in [
            "mcp",
            "acp",
            "doctor",
            "masterkey",
            "known-hosts",
            "profiles",
            "replay",
            "cloud",
            "--help",
            "-h",
        ] {
            assert!(is_cli_subcommand(&args(&[cmd])), "{cmd} should route to CLI");
        }
    }

    #[test]
    fn gui_mode_for_no_args_or_unknown() {
        assert!(!is_cli_subcommand(&args(&[])));
        assert!(!is_cli_subcommand(&args(&["--some-tauri-flag"])));
        assert!(!is_cli_subcommand(&args(&["unknown"])));
    }
}
