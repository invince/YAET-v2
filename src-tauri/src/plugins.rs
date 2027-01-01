//! Tauri adapter for the plugin host (`yaet-plugin`).
//!
//! Thin layer: resolves the config dir, injects the host capabilities
//! (settings / platform / filtered secrets / event emission), wraps every
//! command in the audit lifecycle and forwards sidecar events to the renderer.
//! All discovery, integrity, channel-gating and process management lives in
//! `yaet-plugin`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager};

use yaet_plugin::{
    CapabilityHost, FrameSessions, PluginHost, SidecarError,
};

#[derive(Clone)]
pub struct PluginRuntimeState {
    pub host: Arc<PluginHost>,
    pub frames: Arc<FrameSessions>,
}

impl PluginRuntimeState {
    pub fn new(app: AppHandle) -> Self {
        let config_dir = yaet_core::app_config_path();
        let bundled_manifest: Value =
            serde_json::from_str(include_str!("../../front/plugins/generated-plugin-manifest.json"))
                .unwrap_or(Value::Null);
        let idle_reap = read_idle_reap();
        let managed = Arc::new(ManagedPluginHost {
            app: app.clone(),
            secrets_cache: Mutex::new(None),
        });
        // Bundled plugins come from the generated manifest below, never from a
        // directory. Passing `<config>/plugins` as the bundled dir too made
        // discover() treat every installed external plugin as bundled: no
        // enable toggle in Settings → 插件, `source: "bundled"` in the merged
        // manifest, so the renderer never registered it as an external plugin
        // and its profile type (WEBDAV_FILE_EXPLORER / S3_FILE_EXPLORER) was
        // missing from the "新建配置" type dropdown.
        let host = PluginHost::new(
            config_dir.join("plugins-bundled"),
            config_dir.join("plugins"),
        )
        .with_host(managed)
        .with_bundled_manifest(&bundled_manifest)
        .with_idle_reap(idle_reap)
        .with_log_sink(Arc::new(|level, parts| {
            let text: Vec<String> = parts
                .iter()
                .map(|p| match p {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .collect();
            eprintln!("[plugin][{level}] {}", text.join(" "));
        }));
        host.discover();
        Self {
            host: Arc::new(host),
            frames: Arc::new(FrameSessions::default()),
        }
    }
}

fn read_idle_reap() -> Option<u64> {
    let store = yaet_core::ConfigStore::new(yaet_core::app_config_path());
    let settings = store.load_json(yaet_core::SETTINGS_JSON).ok().flatten()?;
    let raw = settings
        .get("general")
        .and_then(|g| g.get("pluginIdleReapSeconds"))
        .cloned();
    match raw {
        Some(Value::Number(n)) => Some(n.as_u64().unwrap_or(300)),
        Some(Value::String(s)) => s.trim().parse::<u64>().ok(),
        _ => Some(yaet_plugin::host::DEFAULT_IDLE_REAP_SECONDS),
    }
}

struct ManagedPluginHost {
    app: AppHandle,
    secrets_cache: Mutex<Option<Vec<Value>>>,
}

impl ManagedPluginHost {
    fn load_secrets(&self) -> Vec<Value> {
        if let Ok(guard) = self.secrets_cache.lock() {
            if let Some(cached) = guard.as_ref() {
                return cached.clone();
            }
        }
        let values = load_decrypted_secrets();
        if let Ok(mut guard) = self.secrets_cache.lock() {
            *guard = Some(values.clone());
        }
        values
    }
}

fn load_decrypted_secrets() -> Vec<Value> {
    let store = yaet_core::ConfigStore::new(yaet_core::app_config_path());
    let Ok(Some(raw)) = store.load_text(yaet_core::SECRETS_JSON) else {
        return Vec::new();
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let env = yaet_core::YaetEnv::detect();
    let keyring = yaet_keyring::Keyring::new(yaet_core::app_config_path(), env);
    let Ok(resolved) = yaet_keyring::resolve_master_key(None, Some(&keyring)) else {
        return Vec::new();
    };
    if resolved.key.is_empty() {
        return Vec::new();
    }
    let Ok(plain) = yaet_cipher::decrypt_string(trimmed, &resolved.key) else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<Value>(&plain) else {
        return Vec::new();
    };
    value
        .get("secrets")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

impl CapabilityHost for ManagedPluginHost {
    fn log(&self, level: &str, parts: &[Value]) {
        let text: Vec<String> = parts
            .iter()
            .map(|p| match p {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect();
        eprintln!("[plugin][{level}] {}", text.join(" "));
    }

    fn settings(&self) -> Value {
        let store = yaet_core::ConfigStore::new(yaet_core::app_config_path());
        store
            .load_json(yaet_core::SETTINGS_JSON)
            .ok()
            .flatten()
            .unwrap_or(Value::Null)
    }

    fn platform(&self) -> Value {
        json!({
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "platform": std::env::consts::OS,
        })
    }

    fn secrets(&self, _secret_types: &[String]) -> Vec<Value> {
        self.load_secrets()
    }

    fn emit(&self, channel: &str, data: &Value) -> Result<(), SidecarError> {
        let _ = self
            .app
            .emit(&crate::support::event_name(channel), data.clone());
        Ok(())
    }
}

fn examples_dir(app: &AppHandle) -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("YAET_EXT_PLUGINS_DIR") {
        let path = PathBuf::from(dir);
        if path.is_dir() {
            return Some(path);
        }
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    // Bundled resources (AppImage / deb / dmg / NSIS): bundle.resources maps
    // ../ext-plugins-example -> ext-plugins-example inside the resource dir.
    if let Ok(res) = app.path().resource_dir() {
        candidates.push(res.join("ext-plugins-example"));
    }
    // Dev checkout: src-tauri/../ext-plugins-example
    candidates.push(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("ext-plugins-example"),
    );
    // Unpacked/manual install next to the executable.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("ext-plugins-example"));
            candidates.push(
                dir.join("..")
                    .join("lib")
                    .join(env!("CARGO_PKG_NAME"))
                    .join("ext-plugins-example"),
            );
        }
    }
    candidates.into_iter().find(|p| p.is_dir())
}

fn discover_examples(app: &AppHandle, host: &PluginHost) -> Vec<Value> {
    let Some(dir) = examples_dir(app) else {
        return Vec::new();
    };
    let external_dir = host.external_dir();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(path.join("manifest.json")) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let Some(id) = manifest.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
            continue;
        };
        out.push(json!({
            "id": id,
            "name": manifest.get("name").and_then(Value::as_str).unwrap_or(id),
            "version": manifest.get("version").and_then(Value::as_str).unwrap_or(""),
            "description": manifest.get("description").and_then(Value::as_str).unwrap_or(""),
            "category": manifest.get("category").and_then(Value::as_str).unwrap_or(""),
            "profileType": manifest.get("profileType").and_then(Value::as_str).unwrap_or(""),
            "icon": manifest.get("icon").and_then(Value::as_str).unwrap_or("extension"),
            "installed": external_dir.join(id).exists(),
        }));
    }
    out.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    out
}

fn copy_dir_recursive(src: &Path, dest: &Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        let target = std::fs::read_link(src)?;
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, dest)?;
        return Ok(());
    }
    if meta.is_dir() {
        std::fs::create_dir_all(dest)?;
        for entry in std::fs::read_dir(src)? {
            let entry = entry?;
            copy_dir_recursive(&entry.path(), &dest.join(entry.file_name()))?;
        }
        return Ok(());
    }
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::copy(src, dest)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        let _ = std::fs::set_permissions(dest, std::fs::Permissions::from_mode(mode));
    }
    Ok(())
}

fn state(app: &AppHandle) -> Result<PluginRuntimeState, String> {
    app.try_state::<PluginRuntimeState>()
        .map(|s| s.inner().clone())
        .ok_or_else(|| "plugin runtime state missing".to_string())
}

fn emit_events(app: &AppHandle, state: &PluginRuntimeState, plugin_id: &str) {
    for (channel, data) in state.host.take_events(plugin_id) {
        let _ = app.emit(&crate::support::event_name(&channel), data);
    }
}

pub fn plugins_list_inner(state: &PluginRuntimeState) -> Value {
    serde_json::to_value(state.host.list()).unwrap_or(Value::Array(Vec::new()))
}

#[tauri::command]
pub async fn plugins_list(app: AppHandle) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "plugins.list",
        json!({}),
        move || async move {
            let state = state(&app)?;
            Ok(plugins_list_inner(&state))
        },
    )
    .await
}

#[tauri::command]
pub async fn plugins_get_merged_manifest(app: AppHandle) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "plugins.getMergedManifest",
        json!({}),
        move || async move {
            let state = state(&app)?;
            let mut manifest = state.host.merged_manifest();
            // Sidecar frames subscribe to declared `on` channels; include them.
            let external_channels: Vec<(String, Vec<Value>)> = ["send", "invoke", "on"]
                .iter()
                .map(|key| {
                    let mut items = Vec::new();
                    if let Some(plugins) = manifest.get("plugins").and_then(Value::as_object) {
                        for plugin in plugins.values() {
                            if plugin.get("source").and_then(Value::as_str) != Some("external") {
                                continue;
                            }
                            if let Some(list) = plugin
                                .get("ipcChannels")
                                .and_then(|c| c.get(*key))
                                .and_then(Value::as_array)
                            {
                                for ch in list {
                                    if !items.contains(ch) {
                                        items.push(ch.clone());
                                    }
                                }
                            }
                        }
                    }
                    ((*key).to_string(), items)
                })
                .collect();
            if let Some(ipc) = manifest.get_mut("ipc").and_then(Value::as_object_mut) {
                for (key, extra) in external_channels {
                    let mut items: Vec<Value> = ipc
                        .get(&key)
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    for ch in extra {
                        if !items.contains(&ch) {
                            items.push(ch);
                        }
                    }
                    ipc.insert(key, Value::Array(items));
                }
            }
            Ok(manifest)
        },
    )
    .await
}

#[tauri::command]
pub async fn plugins_get_external_dir(app: AppHandle) -> Result<String, String> {
    crate::audit::run_command::<_, _, String, String>(
        "plugins.getExternalDir",
        json!({}),
        move || async move {
            let state = state(&app)?;
            Ok(state.host.external_dir().to_string_lossy().into_owned())
        },
    )
    .await
}

#[tauri::command]
pub async fn plugins_read_frontend(app: AppHandle, plugin_id: String) -> Result<Option<String>, String> {
    crate::audit::run_command::<_, _, Option<String>, String>(
        "plugins.readFrontend",
        json!({ "plugin_id": plugin_id }),
        move || async move {
            let state = state(&app)?;
            match state.host.read_verified_frontend(&plugin_id) {
                yaet_plugin::FrontendRead::Ok { code, .. } => Ok(Some(code)),
                yaet_plugin::FrontendRead::Err { .. } => Ok(None),
            }
        },
    )
    .await
}

#[tauri::command]
pub async fn plugins_frame_session(app: AppHandle, plugin_id: String) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "plugins.frameSession",
        json!({ "plugin_id": plugin_id }),
        move || async move {
            let state = state(&app)?;
            let is_known = state.host.list().into_iter().any(|p| {
                p.id == plugin_id && p.source == "external" && p.enabled
            });
            if plugin_id.is_empty()
                || plugin_id.len() > 64
                || !plugin_id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                || !is_known
            {
                return Ok(Value::Null);
            }
            let (url, token) = state.frames.issue(&plugin_id);
            Ok(json!({ "url": url, "token": token }))
        },
    )
    .await
}

#[tauri::command]
pub async fn plugins_reload_external(app: AppHandle) -> Result<(), String> {
    crate::audit::run_command::<_, _, (), String>(
        "plugins.reloadExternal",
        json!({}),
        move || async move {
            let state = state(&app)?;
            state.host.reload_external();
            Ok(())
        },
    )
    .await
}

#[tauri::command]
pub async fn plugins_enable(app: AppHandle, plugin_id: String) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "plugins.enable",
        json!({ "plugin_id": plugin_id }),
        move || async move {
            let state = state(&app)?;
            Ok(state.host.enable(&plugin_id))
        },
    )
    .await
}

#[tauri::command]
pub async fn plugins_disable(app: AppHandle, plugin_id: String) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "plugins.disable",
        json!({ "plugin_id": plugin_id }),
        move || async move {
            let state = state(&app)?;
            Ok(state.host.disable(&plugin_id))
        },
    )
    .await
}

#[tauri::command]
pub async fn plugins_list_examples(app: AppHandle) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "plugins.listExamples",
        json!({}),
        move || async move {
            let state = state(&app)?;
            Ok(Value::Array(discover_examples(&app, &state.host)))
        },
    )
    .await
}

#[tauri::command]
pub async fn plugins_install_examples(app: AppHandle, ids: Vec<String>) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "plugins.installExamples",
        json!({ "ids": ids }),
        move || async move {
            let state = state(&app)?;
            let Some(src_dir) = examples_dir(&app) else {
                return Ok(json!({ "installed": [] }));
            };
            let examples = discover_examples(&app, &state.host);
            let external = state.host.external_dir().to_path_buf();
            let _ = std::fs::create_dir_all(&external);
            let mut installed = Vec::new();
            for id in ids {
                let Some(example) = examples.iter().find(|e| e["id"] == id) else {
                    continue;
                };
                let dest = external.join(&id);
                if dest.exists() {
                    installed.push(json!({ "id": id, "ok": true, "alreadyInstalled": true }));
                    continue;
                }
                match copy_dir_recursive(&src_dir.join(&id), &dest) {
                    Ok(()) => {
                        let _ = example;
                        installed.push(json!({ "id": id, "ok": true }));
                    }
                    Err(err) => installed.push(json!({ "id": id, "ok": false, "error": err.to_string() })),
                }
            }
            state.host.reload_external();
            Ok(json!({ "installed": installed }))
        },
    )
    .await
}

/// `plugins.rpc`: the gate + sidecar call. Audit records only the routing
/// metadata (never the plugin payload).
#[tauri::command]
pub async fn plugins_rpc(app: AppHandle, request: Value) -> Result<Value, String> {
    let plugin_id = request
        .get("pluginId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let kind = request
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("invoke")
        .to_string();
    let channel = request.get("channel").cloned().unwrap_or(Value::Null);
    crate::audit::run_command::<_, _, Value, String>(
        "plugins.rpc",
        json!({ "pluginId": plugin_id, "kind": kind, "channel": channel }),
        move || async move {
            let state = state(&app)?;
            let data = request.get("data").cloned().unwrap_or(Value::Null);
            let result = state.host.rpc(&plugin_id, &kind, &channel, data);
            if result.get("ok").and_then(Value::as_bool) != Some(true) {
                let code = result
                    .pointer("/error/code")
                    .and_then(Value::as_str)
                    .unwrap_or("PLUGIN_CHANNEL_DENIED");
                let message = result
                    .pointer("/error/message")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let channel_name = channel.as_str().unwrap_or("");
                yaet_exec::record_plugin_deny(
                    Some(&plugin_id),
                    Some("channel"),
                    Some(&format!("{kind}:{channel_name}")),
                    Some(code),
                    Some(message),
                );
            }
            emit_events(&app, &state, &plugin_id);
            Ok(result)
        },
    )
    .await
}

#[tauri::command]
pub async fn plugins_rpc_send(app: AppHandle, request: Value) -> Result<Value, String> {
    let plugin_id = request
        .get("pluginId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let kind = request
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("send")
        .to_string();
    let channel = request.get("channel").cloned().unwrap_or(Value::Null);
    crate::audit::run_command::<_, _, Value, String>(
        "plugins.rpcSend",
        json!({ "pluginId": plugin_id, "kind": kind, "channel": channel }),
        move || async move {
            let state = state(&app)?;
            let data = request.get("data").cloned().unwrap_or(Value::Null);
            let result = state.host.rpc(&plugin_id, &kind, &channel, data);
            if result.get("ok").and_then(Value::as_bool) != Some(true) {
                let code = result
                    .pointer("/error/code")
                    .and_then(Value::as_str)
                    .unwrap_or("PLUGIN_CHANNEL_DENIED");
                let message = result
                    .pointer("/error/message")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let channel_name = channel.as_str().unwrap_or("");
                yaet_exec::record_plugin_deny(
                    Some(&plugin_id),
                    Some("channel"),
                    Some(&format!("{kind}:{channel_name}")),
                    Some(code),
                    Some(message),
                );
            }
            emit_events(&app, &state, &plugin_id);
            Ok(result)
        },
    )
    .await
}

/// Reject requests for an external plugin's frontend when its code is not the
/// pinned one, or when the plugin is not an enabled external plugin. Wired into
/// the `yaet-plugin://` protocol handler.
pub fn serve_frontend(app: &AppHandle, plugin_id: &str, file: &str) -> Option<(String, Vec<u8>)> {
    let state = app.try_state::<PluginRuntimeState>()?;
    let enabled_external = state
        .host
        .list()
        .into_iter()
        .any(|p| p.id == plugin_id && p.source == "external" && p.enabled);
    if !enabled_external {
        return None;
    }
    match file {
        "index.html" => Some((
            "text/html; charset=utf-8".to_string(),
            PLUGIN_SHELL.as_bytes().to_vec(),
        )),
        "client.js" => Some((
            "text/javascript; charset=utf-8".to_string(),
            include_bytes!("../../front/src/app/plugin/frame-client.js").to_vec(),
        )),
        "plugin.js" => match state.host.read_verified_frontend(plugin_id) {
            yaet_plugin::FrontendRead::Ok { code, .. } => {
                Some(("text/javascript; charset=utf-8".to_string(), code.into_bytes()))
            }
            yaet_plugin::FrontendRead::Err { .. } => None,
        },
        _ => None,
    }
}

pub const PLUGIN_SHELL: &str = r#"<!doctype html><html><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src data: blob: 'self'; font-src data:; connect-src ws://localhost:* ws://127.0.0.1:*">
<style>html,body{margin:0;height:100%;background:transparent;overflow:hidden}</style>
</head><body>
<script src="./plugin.js"></script>
<script src="./client.js"></script>
</body></html>"#;
