//! External plugin host: discovery, enabled list, integrity, lazy sidecar
//! lifecycle, idle reap, `plugins.rpc` gate and `yaet-plugin://` frontend
//! reading.
//!
//! Mirrors the v1 PluginManager surface that the renderer and IPC layer use,
//! with each external plugin backend being a v2 sidecar executable instead of
//! a Node child.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::channels::check_channel;
use crate::manifest::{
    manifest_hash, sha256_hex, FrontendInfo, IpcChannels, PluginManifest,
};
use crate::sidecar::{
    CapabilityHost, NoopHost, SidecarError, SidecarRuntime, DEFAULT_READY_TIMEOUT_MS,
};

pub const DEFAULT_IDLE_REAP_SECONDS: u64 = 300;
const PLUGIN_ID_RE: &str = r"^[A-Za-z0-9_-]{1,64}$";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginSource {
    Bundled,
    External,
}

impl PluginSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bundled => "bundled",
            Self::External => "external",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub category: String,
    pub profile_type: String,
    pub enabled: bool,
    pub loaded: bool,
    pub source: &'static str,
    pub sandboxed: bool,
}

#[derive(Debug, Clone)]
pub enum FrontendRead {
    Ok { code: String, pinned: bool },
    Err { reason: &'static str },
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
struct EnabledEntry {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    hash: Option<String>,
    #[serde(rename = "codeHash", default)]
    code_hash: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MergedPlugin {
    pub name: String,
    pub version: String,
    pub category: String,
    pub profile_type: String,
    pub source: &'static str,
    #[serde(rename = "openNewTab")]
    pub open_new_tab: bool,
    #[serde(rename = "frontendEntry")]
    pub frontend_entry: String,
    pub frontend: FrontendInfo,
    #[serde(rename = "ipcChannels")]
    pub ipc_channels: IpcChannels,
    #[serde(rename = "supportedAuthTypes")]
    pub supported_auth_types: Vec<String>,
    #[serde(rename = "secretTypes")]
    pub secret_types: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PluginState {
    pub manifest: PluginManifest,
    pub source: PluginSource,
    pub dir: PathBuf,
    pub enabled: bool,
    pub loaded: bool,
}

#[derive(Debug, Clone)]
struct BundledEntry {
    id: String,
    name: String,
    version: String,
    description: Option<String>,
    category: String,
    profile_type: String,
    open_new_tab: bool,
    frontend_entry: String,
    frontend: FrontendInfo,
    ipc: IpcChannels,
    supported_auth_types: Vec<String>,
    secret_types: Vec<String>,
}

struct RuntimeSlot {
    runtime: Option<Arc<SidecarRuntime>>,
    last_activity: Instant,
}

pub struct PluginHost {
    bundled_dir: PathBuf,
    external_dir: PathBuf,
    enabled_path: PathBuf,
    plugins: Mutex<HashMap<String, PluginState>>,
    runtimes: Mutex<HashMap<String, RuntimeSlot>>,
    enabled_entries: Mutex<HashMap<String, EnabledEntry>>,
    host: Arc<dyn CapabilityHost>,
    ready_timeout: Duration,
    idle_reap: Option<Duration>,
    log_sink: Option<Arc<dyn Fn(&str, &[Value]) + Send + Sync>>,
    bundled_entries: Vec<BundledEntry>,
}

impl PluginHost {
    pub fn new(bundled_dir: impl Into<PathBuf>, external_dir: impl Into<PathBuf>) -> Self {
        let external_dir = external_dir.into();
        let enabled_path = external_dir.join("enabled.json");
        let host = Self {
            bundled_dir: bundled_dir.into(),
            external_dir,
            enabled_path,
            plugins: Mutex::new(HashMap::new()),
            runtimes: Mutex::new(HashMap::new()),
            enabled_entries: Mutex::new(HashMap::new()),
            host: Arc::new(NoopHost),
            ready_timeout: Duration::from_millis(DEFAULT_READY_TIMEOUT_MS),
            idle_reap: Some(Duration::from_secs(DEFAULT_IDLE_REAP_SECONDS)),
            log_sink: None,
            bundled_entries: Vec::new(),
        };
        host.reload_enabled();
        host
    }

    /// Attach the compiled-in bundled plugin metadata (the 10 v2 bundled plugins
    /// whose backends are Rust crates). Accepted in the generated manifest shape
    /// (`{ plugins: { id: {...} } }`) so both the renderer and the host agree.
    pub fn with_bundled_manifest(mut self, manifest: &Value) -> Self {
        let mut entries = Vec::new();
        let Some(plugins) = manifest.get("plugins").and_then(Value::as_object) else {
            self.bundled_entries = entries;
            return self;
        };
        for (id, value) in plugins {
            let source = value.get("source").and_then(Value::as_str).unwrap_or("bundled");
            if source != "bundled" {
                continue;
            }
            let parse_channels = |key: &str| -> Vec<String> {
                value
                    .get("ipcChannels")
                    .and_then(|c| c.get(key))
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                    .unwrap_or_default()
            };
            let frontend = value.get("frontend").cloned().unwrap_or(Value::Null);
            entries.push(BundledEntry {
                id: id.clone(),
                name: value.get("name").and_then(Value::as_str).unwrap_or(id).to_string(),
                version: value.get("version").and_then(Value::as_str).unwrap_or("").to_string(),
                description: value.get("description").and_then(Value::as_str).map(str::to_string),
                category: value.get("category").and_then(Value::as_str).unwrap_or("").to_string(),
                profile_type: value.get("profileType").and_then(Value::as_str).unwrap_or("").to_string(),
                open_new_tab: value.get("openNewTab").and_then(Value::as_bool).unwrap_or(true),
                frontend_entry: value
                    .get("frontendEntry")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                frontend: FrontendInfo {
                    entry: frontend.get("entry").and_then(Value::as_str).unwrap_or("").to_string(),
                    profile_form_element: frontend
                        .get("profileFormElement")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    session_element: frontend
                        .get("sessionElement")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                },
                ipc: IpcChannels {
                    send: parse_channels("send"),
                    invoke: parse_channels("invoke"),
                    on: parse_channels("on"),
                },
                supported_auth_types: value
                    .get("supportedAuthTypes")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                    .unwrap_or_default(),
                secret_types: value
                    .get("secretTypes")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                    .unwrap_or_default(),
            });
        }
        entries.sort_by(|a, b| a.id.cmp(&b.id));
        self.bundled_entries = entries;
        self
    }

    pub fn with_host(mut self, host: Arc<dyn CapabilityHost>) -> Self {
        self.host = host;
        self
    }

    pub fn with_log_sink(mut self, sink: Arc<dyn Fn(&str, &[Value]) + Send + Sync>) -> Self {
        self.log_sink = Some(sink);
        self
    }

    pub fn with_ready_timeout(mut self, timeout: Duration) -> Self {
        self.ready_timeout = timeout;
        self
    }

    pub fn with_idle_reap(mut self, seconds: Option<u64>) -> Self {
        self.idle_reap = seconds
            .filter(|s| *s > 0)
            .map(Duration::from_secs);
        self
    }

    pub fn bundled_dir(&self) -> &Path {
        &self.bundled_dir
    }

    pub fn external_dir(&self) -> &Path {
        &self.external_dir
    }

    fn log(&self, level: &str, parts: &[Value]) {
        if let Some(sink) = &self.log_sink {
            sink(level, parts);
        }
    }

    fn reload_enabled(&self) {
        let mut map = HashMap::new();
        if let Ok(raw) = std::fs::read_to_string(&self.enabled_path) {
            if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&raw) {
                for (id, value) in obj {
                    match value {
                        Value::Bool(true) => {
                            map.insert(
                                id,
                                EnabledEntry {
                                    enabled: Some(true),
                                    ..Default::default()
                                },
                            );
                        }
                        Value::Object(_) => {
                            if let Ok(entry) = serde_json::from_value::<EnabledEntry>(value) {
                                if entry.enabled != Some(false) {
                                    map.insert(id, entry);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        if let Ok(mut guard) = self.enabled_entries.lock() {
            *guard = map;
        }
    }

    fn save_enabled(&self) -> Result<(), String> {
        let entries = self.enabled_entries.lock().map_err(|_| "enabled list poisoned".to_string())?;
        let mut obj = Map::new();
        for (id, entry) in entries.iter() {
            let mut value = Map::new();
            value.insert("enabled".into(), json!(entry.enabled.unwrap_or(true)));
            if let Some(hash) = &entry.hash {
                value.insert("hash".into(), json!(hash));
            }
            if let Some(code) = &entry.code_hash {
                value.insert("codeHash".into(), json!(code));
            }
            obj.insert(id.clone(), Value::Object(value));
        }
        if let Some(parent) = self.enabled_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let body = serde_json::to_string_pretty(&Value::Object(obj)).unwrap_or_else(|_| "{}".into());
        std::fs::write(&self.enabled_path, body).map_err(|err| err.to_string())
    }

    /// Scan the bundled and external directories. External plugins are disabled
    /// unless enabled.json enables them; id conflicts with bundled plugins are
    /// skipped; tampered external manifests are skipped.
    pub fn discover(&self) {
        let mut plugins = self
            .plugins
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Drop previously discovered entries (external list is re-read).
        plugins.clear();
        let bundled = self.bundled_dir.clone();
        let external_dir = self.external_dir.clone();
        let enabled_entries = self
            .enabled_entries
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let mut scan = |dir: &Path, source: PluginSource| {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            let mut dirs: Vec<_> = entries.filter_map(Result::ok).collect();
            dirs.sort_by_key(|e| e.file_name());
            for entry in dirs {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') {
                    continue;
                }
                let plugin_dir = entry.path();
                if !plugin_dir.is_dir() {
                    continue;
                }
                let manifest_path = plugin_dir.join("manifest.json");
                let Ok(raw) = std::fs::read(&manifest_path) else {
                    continue;
                };
                let Ok(value) = serde_json::from_slice::<Value>(&raw) else {
                    self.log("warn", &[json!(format!("[PluginHost] invalid manifest in {name}"))]);
                    continue;
                };
                let Ok(mut manifest) = serde_json::from_value::<PluginManifest>(value.clone()) else {
                    continue;
                };
                if manifest.id.is_empty() || manifest.category.is_empty() || manifest.profile_type.is_empty() {
                    self.log("warn", &[json!(format!("[PluginHost] invalid manifest in {name}, skipping"))]);
                    continue;
                }
                if source == PluginSource::External {
                    if let Some(existing) = plugins.get(&manifest.id) {
                        let existing_source: PluginSource = existing.source;
                        if existing_source == PluginSource::Bundled {
                            self.log(
                                "warn",
                                &[json!(format!(
                                    "[PluginHost] External plugin \"{}\" blocked — id conflicts with bundled plugin",
                                    manifest.id
                                ))],
                            );
                            continue;
                        }
                    }
                    let enabled = enabled_entries
                        .get(&manifest.id)
                        .map(|e| e.enabled.unwrap_or(true))
                        .unwrap_or(false);
                    manifest.enabled = Some(enabled);
                    // Manifest integrity: hash pinned at enable time.
                    if let Some(expected) = enabled_entries.get(&manifest.id).and_then(|e| e.hash.clone()) {
                        let mut for_hash = value.clone();
                        if let Some(obj) = for_hash.as_object_mut() {
                            obj.insert("enabled".into(), json!(enabled));
                        }
                        let actual = manifest_hash(&for_hash);
                        if actual != expected {
                            self.log(
                                "error",
                                &[json!(format!(
                                    "[PluginHost] External plugin \"{}\" manifest hash mismatch — possible tampering",
                                    manifest.id
                                ))],
                            );
                            continue;
                        }
                    }
                    if !enabled {
                        self.log(
                            "info",
                            &[json!(format!(
                                "[PluginHost] External plugin \"{}\" is not enabled — skipping",
                                manifest.id
                            ))],
                        );
                    }
                } else {
                    manifest.enabled = Some(manifest.enabled_or_default());
                    // Bundled hash warning only (dev trees may differ).
                    if let Ok(hashes_raw) = std::fs::read_to_string(dir.join("manifest-hashes.json")) {
                        if let Ok(Value::Object(hashes)) = serde_json::from_str::<Value>(&hashes_raw) {
                            if let Some(expected) = hashes.get(&manifest.id).and_then(Value::as_str) {
                                if manifest_hash(&value) != expected {
                                    self.log(
                                        "warn",
                                        &[json!(format!(
                                            "[PluginHost] Bundled plugin \"{}\" manifest hash mismatch — possible tampering",
                                            manifest.id
                                        ))],
                                    );
                                }
                            }
                        }
                    }
                }
                let enabled = manifest.enabled_or_default();
                plugins.insert(
                    manifest.id.clone(),
                    PluginState {
                        manifest,
                        source,
                        dir: plugin_dir,
                        enabled,
                        loaded: false,
                    },
                );
            }
        };
        // `src-tauri` wires both paths; when they are the same directory the
        // bundled pass would own every installed plugin (source "bundled",
        // no enable gate, never registered as an external profile type).
        if bundled != external_dir {
            scan(&bundled, PluginSource::Bundled);
        }
        scan(&external_dir, PluginSource::External);
    }

    pub fn reload_external(&self) {
        self.reload_enabled();
        self.stop_all_external();
        self.discover();
    }

    pub fn list(&self) -> Vec<PluginInfo> {
        let plugins = self.plugins.lock().unwrap_or_else(|e| e.into_inner());
        let runtimes = self.runtimes.lock().unwrap_or_else(|e| e.into_inner());
        let mut list: Vec<PluginInfo> = self
            .bundled_entries
            .iter()
            .map(|entry| PluginInfo {
                id: entry.id.clone(),
                name: entry.name.clone(),
                version: entry.version.clone(),
                description: entry.description.clone(),
                category: entry.category.clone(),
                profile_type: entry.profile_type.clone(),
                enabled: true,
                loaded: true,
                source: "bundled",
                sandboxed: false,
            })
            .collect();
        list.extend(plugins.values().map(|state| PluginInfo {
            id: state.manifest.id.clone(),
            name: state.manifest.name.clone(),
            version: state.manifest.version.clone(),
            description: state.manifest.description.clone(),
            category: state.manifest.category.clone(),
            profile_type: state.manifest.profile_type.clone(),
            enabled: state.enabled,
            loaded: runtimes
                .get(&state.manifest.id)
                .map(|slot| slot.runtime.is_some())
                .unwrap_or(state.loaded),
            source: state.source.as_str(),
            sandboxed: state.source == PluginSource::External,
        }));
        list.sort_by(|a, b| a.id.cmp(&b.id));
        list
    }

    pub fn get(&self, plugin_id: &str) -> Option<PluginState> {
        self.plugins
            .lock()
            .ok()
            .and_then(|g| g.get(plugin_id).cloned())
    }

    /// Merged manifest for the renderer's plugin loader.
    pub fn merged_manifest(&self) -> Value {
        let plugins = self.plugins.lock().unwrap_or_else(|e| e.into_inner());
        let mut merged = Map::new();
        let mut ipc_send: Vec<String> = Vec::new();
        let mut ipc_invoke: Vec<String> = Vec::new();
        let mut ipc_on: Vec<String> = Vec::new();
        for entry in &self.bundled_entries {
            merged.insert(
                entry.id.clone(),
                json!({
                    "name": entry.name,
                    "version": entry.version,
                    "category": entry.category,
                    "profileType": entry.profile_type,
                    "source": "bundled",
                    "openNewTab": entry.open_new_tab,
                    "frontendEntry": entry.frontend_entry,
                    "frontend": {
                        "entry": entry.frontend.entry,
                        "profileFormElement": entry.frontend.profile_form_element,
                        "sessionElement": entry.frontend.session_element,
                    },
                    "ipcChannels": {
                        "send": entry.ipc.send,
                        "invoke": entry.ipc.invoke,
                        "on": entry.ipc.on,
                    },
                    "supportedAuthTypes": entry.supported_auth_types,
                    "secretTypes": entry.secret_types,
                }),
            );
            for c in &entry.ipc.send {
                if !ipc_send.contains(c) {
                    ipc_send.push(c.clone());
                }
            }
            for c in &entry.ipc.invoke {
                if !ipc_invoke.contains(c) {
                    ipc_invoke.push(c.clone());
                }
            }
            for c in &entry.ipc.on {
                if !ipc_on.contains(c) {
                    ipc_on.push(c.clone());
                }
            }
        }
        for (id, state) in plugins.iter() {
            if !state.enabled {
                continue;
            }
            let manifest = &state.manifest;
            let frontend_entry = if frontend_relative(&state.dir, &manifest.frontend.entry).is_some() {
                frontend_relative(&state.dir, &manifest.frontend.entry).unwrap_or_default()
            } else {
                String::new()
            };
            let entry = json!({
                "name": manifest.name,
                "version": manifest.version,
                "category": manifest.category,
                "profileType": manifest.profile_type,
                "source": state.source.as_str(),
                "openNewTab": manifest.open_new_tab.unwrap_or(true),
                "frontendEntry": frontend_entry,
                "frontend": {
                    "entry": manifest.frontend.entry,
                    "profileFormElement": manifest.frontend.profile_form_element,
                    "sessionElement": manifest.frontend.session_element,
                },
                "ipcChannels": {
                    "send": manifest.ipc.send,
                    "invoke": manifest.ipc.invoke,
                    "on": manifest.ipc.on,
                },
                "supportedAuthTypes": manifest.supported_auth_types,
                "secretTypes": manifest.secret_types,
            });
            merged.insert(id.clone(), entry);
            for c in &manifest.ipc.send {
                if !ipc_send.contains(c) {
                    ipc_send.push(c.clone());
                }
            }
            for c in &manifest.ipc.invoke {
                if !ipc_invoke.contains(c) {
                    ipc_invoke.push(c.clone());
                }
            }
            for c in &manifest.ipc.on {
                if !ipc_on.contains(c) {
                    ipc_on.push(c.clone());
                }
            }
        }
        json!({
            "version": 1,
            "plugins": Value::Object(merged),
            "ipc": {
                "send": ipc_send,
                "invoke": ipc_invoke,
                "on": ipc_on,
            }
        })
    }

    /// Union of bundled plugin channels (app-document allowlist). External
    /// plugin channels never enter the app document.
    pub fn bundled_ipc_channels(&self) -> IpcChannels {
        let plugins = self.plugins.lock().unwrap_or_else(|e| e.into_inner());
        let mut channels = IpcChannels::default();
        let push_unique = |list: &mut Vec<String>, items: &[String]| {
            for item in items {
                if !list.contains(item) {
                    list.push(item.clone());
                }
            }
        };
        for entry in &self.bundled_entries {
            push_unique(&mut channels.send, &entry.ipc.send);
            push_unique(&mut channels.invoke, &entry.ipc.invoke);
            push_unique(&mut channels.on, &entry.ipc.on);
        }
        for state in plugins.values() {
            if state.source != PluginSource::Bundled || !state.enabled {
                continue;
            }
            push_unique(&mut channels.send, &state.manifest.ipc.send);
            push_unique(&mut channels.invoke, &state.manifest.ipc.invoke);
            push_unique(&mut channels.on, &state.manifest.ipc.on);
        }
        channels
    }

    /// Bundled plugins are declared metadata; the `plugins.enable/disable` API
    /// only ever toggles external installs.
    pub fn is_bundled(&self, plugin_id: &str) -> bool {
        self.bundled_entries.iter().any(|e| e.id == plugin_id)
    }

    /// Enable an external plugin, pinning its manifest hash and frontend hash
    /// (trust is granted at this moment).
    pub fn enable(&self, plugin_id: &str) -> Value {
        if self.is_bundled(plugin_id) {
            return json!({ "ok": false, "reason": "not-external" });
        }
        let state = match self.get(plugin_id) {
            Some(s) => s,
            None => return json!({ "ok": false, "reason": "unknown-plugin" }),
        };
        if state.source != PluginSource::External {
            return json!({ "ok": false, "reason": "not-external" });
        }
        let raw = std::fs::read(state.dir.join("manifest.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
        let hash = raw.as_ref().map(|value| {
            let mut value = value.clone();
            if let Some(obj) = value.as_object_mut() {
                obj.insert("enabled".into(), json!(true));
            }
            manifest_hash(&value)
        });
        let code_path = state.dir.join("frontend").join("index.js");
        let code_hash = std::fs::read(&code_path).ok().map(|bytes| sha256_hex(&bytes));
        if let Ok(mut entries) = self.enabled_entries.lock() {
            entries.insert(
                plugin_id.to_string(),
                EnabledEntry {
                    enabled: Some(true),
                    hash,
                    code_hash,
                },
            );
        }
        self.save_enabled().ok();
        self.reload_external();
        json!({ "ok": true })
    }

    pub fn disable(&self, plugin_id: &str) -> Value {
        if self.is_bundled(plugin_id) {
            return json!({ "ok": false, "reason": "not-external" });
        }
        let state = match self.get(plugin_id) {
            Some(s) => s,
            None => return json!({ "ok": false, "reason": "unknown-plugin" }),
        };
        if state.source != PluginSource::External {
            return json!({ "ok": false, "reason": "not-external" });
        }
        if let Ok(mut entries) = self.enabled_entries.lock() {
            entries.remove(plugin_id);
        }
        self.save_enabled().ok();
        self.stop_plugin(plugin_id);
        self.reload_external();
        json!({ "ok": true })
    }

    /// Read the hash-verified external plugin frontend code.
    pub fn read_verified_frontend(&self, plugin_id: &str) -> FrontendRead {
        if !is_valid_plugin_id(plugin_id) {
            return FrontendRead::Err { reason: "bad-id" };
        }
        let state = match self.get(plugin_id) {
            Some(s) if s.source == PluginSource::External => s,
            _ => return FrontendRead::Err { reason: "unknown" },
        };
        let file = state.dir.join("frontend").join("index.js");
        let Ok(code) = std::fs::read_to_string(&file) else {
            return FrontendRead::Err { reason: "missing" };
        };
        let actual = sha256_hex(code.as_bytes());
        let pinned = self
            .enabled_entries
            .lock()
            .ok()
            .and_then(|g| g.get(plugin_id).and_then(|e| e.code_hash.clone()));
        match pinned {
            Some(expected) if expected == actual => FrontendRead::Ok {
                code,
                pinned: false,
            },
            Some(_) => FrontendRead::Err { reason: "mismatch" },
            None => {
                if let Ok(mut entries) = self.enabled_entries.lock() {
                    if let Some(entry) = entries.get_mut(plugin_id) {
                        entry.code_hash = Some(actual);
                    } else {
                        entries.insert(
                            plugin_id.to_string(),
                            EnabledEntry {
                                enabled: Some(true),
                                hash: None,
                                code_hash: Some(actual),
                            },
                        );
                    }
                }
                self.save_enabled().ok();
                FrontendRead::Ok {
                    code,
                    pinned: true,
                }
            }
        }
    }

    /// Sidecar executable for an external plugin (manifest.backend.entry, or
    /// `backend/sidecar`), contained inside the plugin directory.
    pub fn resolve_executable(&self, state: &PluginState) -> Option<PathBuf> {
        let entry = state
            .manifest
            .backend
            .as_ref()
            .and_then(|b| b.entry.clone())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "backend/sidecar".to_string());
        let candidate = Path::new(&entry);
        if candidate.is_absolute() {
            return None;
        }
        let base = state.dir.canonicalize().ok()?;
        let resolved = state.dir.join(candidate);
        let resolved = resolved.canonicalize().ok()?;
        if resolved != base && !resolved.starts_with(&base) {
            return None;
        }
        if resolved.is_dir() {
            return None;
        }
        Some(resolved)
    }

    fn prune_idle_locked(
        active: &mut HashMap<String, RuntimeSlot>,
        idle_reap: Option<Duration>,
    ) {
        let Some(threshold) = idle_reap else {
            return;
        };
        let now = Instant::now();
        let expired: Vec<String> = active
            .iter()
            .filter_map(|(id, slot)| {
                if slot.runtime.is_none() {
                    return None;
                }
                let elapsed = now.saturating_duration_since(slot.last_activity);
                (elapsed >= threshold).then(|| id.clone())
            })
            .collect();
        for id in expired {
            if let Some(slot) = active.get_mut(&id) {
                if let Some(runtime) = slot.runtime.take() {
                    runtime.stop();
                }
            }
        }
    }

    pub fn prune_idle(&self) {
        if let Ok(mut runtimes) = self.runtimes.lock() {
            Self::prune_idle_locked(&mut runtimes, self.idle_reap);
        }
    }

    fn ensure_runtime(&self, plugin_id: &str) -> Result<Arc<SidecarRuntime>, SidecarError> {
        if let Ok(mut runtimes) = self.runtimes.lock() {
            Self::prune_idle_locked(&mut runtimes, self.idle_reap);
        }
        let state = self
            .get(plugin_id)
            .ok_or_else(|| SidecarError::new("PLUGIN_UNKNOWN", format!("Plugin '{plugin_id}' is not installed.")))?;
        if state.source != PluginSource::External || !state.enabled {
            return Err(SidecarError::new(
                "PLUGIN_UNKNOWN",
                format!("Plugin '{plugin_id}' is not an enabled external plugin."),
            ));
        }
        // The bundled plugin rows are metadata for the renderer; the sidecar
        // hosts only what `discover()` actually found on disk.
        let real = self
            .plugins
            .lock()
            .map(|g| g.contains_key(plugin_id))
            .unwrap_or(false);
        if !real {
            return Err(SidecarError::new(
                "PLUGIN_UNKNOWN",
                format!("Plugin '{plugin_id}' is not an enabled external plugin."),
            ));
        }
        {
            let mut runtimes = self
                .runtimes
                .lock()
                .map_err(|_| SidecarError::new("PLUGIN_RUNTIME_START_FAILED", "runtimes poisoned"))?;
            if let Some(slot) = runtimes.get_mut(plugin_id) {
                if let Some(runtime) = slot.runtime.as_ref() {
                    if runtime.is_alive() {
                        slot.last_activity = Instant::now();
                        return Ok(Arc::clone(runtime));
                    }
                    slot.runtime = None;
                }
            }
        }
        let executable = self.resolve_executable(&state).ok_or_else(|| {
            SidecarError::new(
                "PLUGIN_RUNTIME_START_FAILED",
                format!("Plugin '{plugin_id}' has no sidecar executable inside its directory"),
            )
        })?;
        let runtime = Arc::new(SidecarRuntime::start(
            plugin_id,
            &state.manifest,
            &state.dir,
            &executable,
            Arc::clone(&self.host),
            self.ready_timeout,
        )?);
        let mut runtimes = self
            .runtimes
            .lock()
            .map_err(|_| SidecarError::new("PLUGIN_RUNTIME_START_FAILED", "runtimes poisoned"))?;
        runtimes.insert(
            plugin_id.to_string(),
            RuntimeSlot {
                runtime: Some(Arc::clone(&runtime)),
                last_activity: Instant::now(),
            },
        );
        Ok(runtime)
    }

    /// `plugins.rpc`: validate the plugin and channel against the manifest and
    /// the crown-jewel/effect gates, then forward to the sidecar.
    pub fn rpc(&self, plugin_id: &str, kind: &str, channel: &Value, data: Value) -> Value {
        let state = self.get(plugin_id);
        let manifest = state.as_ref().map(|s| &s.manifest);
        let verdict = check_channel(plugin_id, manifest, kind, channel);
        if !verdict.ok {
            return json!({
                "ok": false,
                "error": { "code": verdict.code, "message": verdict.message }
            });
        }
        let state = match state {
            Some(s) => s,
            None => {
                return json!({
                    "ok": false,
                    "error": { "code": "PLUGIN_UNKNOWN", "message": "No plugin was supplied." }
                })
            }
        };
        if state.source != PluginSource::External {
            return json!({
                "ok": false,
                "error": {
                    "code": "PLUGIN_UNKNOWN",
                    "message": format!("Plugin '{plugin_id}' is not an installed external plugin.")
                }
            });
        }
        if !state.enabled {
            return json!({
                "ok": false,
                "error": {
                    "code": "PLUGIN_UNKNOWN",
                    "message": format!("Plugin '{plugin_id}' is disabled.")
                }
            });
        }
        let channel_name = channel.as_str().unwrap_or("");
        let runtime = match self.ensure_runtime(plugin_id) {
            Ok(runtime) => runtime,
            Err(err) => {
                return json!({
                    "ok": false,
                    "error": { "code": err.code, "message": err.message }
                })
            }
        };
        if let Ok(mut runtimes) = self.runtimes.lock() {
            if let Some(slot) = runtimes.get_mut(plugin_id) {
                slot.last_activity = Instant::now();
            }
        }
        match runtime.call(kind, channel_name, data) {
            Ok(value) => {
                if let Ok(mut runtimes) = self.runtimes.lock() {
                    if let Some(slot) = runtimes.get_mut(plugin_id) {
                        slot.last_activity = Instant::now();
                    }
                }
                json!({ "ok": true, "data": if value.is_null() { Value::Null } else { value } })
            }
            Err(err) => {
                // A crashed sidecar is dropped so the next call forks a fresh one.
                if err.code == "PLUGIN_RUNTIME_EXITED" {
                    self.stop_plugin(plugin_id);
                }
                json!({
                    "ok": false,
                    "error": { "code": err.code, "message": err.message }
                })
            }
        }
    }

    /// Events pushed by a plugin sidecar since the last drain.
    pub fn take_events(&self, plugin_id: &str) -> Vec<(String, Value)> {
        let runtime = self
            .runtimes
            .lock()
            .ok()
            .and_then(|g| g.get(plugin_id).and_then(|s| s.runtime.clone()));
        runtime.map(|r| r.take_events()).unwrap_or_default()
    }

    pub fn stop_plugin(&self, plugin_id: &str) {
        let removed = self
            .runtimes
            .lock()
            .ok()
            .and_then(|mut g| g.remove(plugin_id));
        if let Some(slot) = removed {
            if let Some(runtime) = slot.runtime {
                runtime.stop();
            }
        }
    }

    pub fn stop_all_external(&self) {
        let ids: Vec<String> = self
            .runtimes
            .lock()
            .map(|g| g.keys().cloned().collect())
            .unwrap_or_default();
        for id in ids {
            self.stop_plugin(&id);
        }
    }

    pub fn stop_all(&self) {
        self.stop_all_external();
    }
}

fn is_valid_plugin_id(id: &str) -> bool {
    Regex::new(PLUGIN_ID_RE)
        .map(|re| re.is_match(id))
        .unwrap_or(false)
}

/// Frontend entry relative to the project root, matching v1 `writeMergedManifest`
/// (`plugins/<id>/frontend/...`). Only used for informational metadata; the
/// external bundle is served by the custom protocol by plugin id.
fn frontend_relative(plugin_dir: &Path, entry: &str) -> Option<String> {
    if entry.trim().is_empty() {
        return None;
    }
    let full = plugin_dir.join(entry);
    let plugins_root = plugin_dir.parent()?;
    let rel = full.strip_prefix(plugins_root.parent()?).ok()?;
    Some(rel.to_string_lossy().replace('\\', "/"))
}

/// `yaet-plugin://` frame sessions: token -> plugin id, bounded.
pub struct FrameSessions {
    sessions: Mutex<HashMap<String, String>>,
    order: Mutex<Vec<String>>,
}

pub const MAX_FRAME_SESSIONS: usize = 200;

impl Default for FrameSessions {
    fn default() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            order: Mutex::new(Vec::new()),
        }
    }
}

impl FrameSessions {
    pub fn issue(&self, plugin_id: &str) -> (String, String) {
        let token = random_token(16);
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.insert(token.clone(), plugin_id.to_string());
        }
        if let Ok(mut order) = self.order.lock() {
            order.push(token.clone());
            while order.len() > MAX_FRAME_SESSIONS {
                let oldest = order.remove(0);
                if let Ok(mut sessions) = self.sessions.lock() {
                    sessions.remove(&oldest);
                }
            }
        }
        let url = format!("yaet-plugin://{plugin_id}/{token}/index.html");
        (url, token)
    }

    pub fn plugin_for(&self, token: &str, plugin_id: &str) -> bool {
        self.sessions
            .lock()
            .map(|s| s.get(token).map(|p| p == plugin_id).unwrap_or(false))
            .unwrap_or(false)
    }
}

fn random_token(bytes: usize) -> String {
    use std::io::Read;
    let mut buf = vec![0u8; bytes];
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        let _ = file.read_exact(&mut buf);
    } else {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut hasher = Sha256::new();
        hasher.update(nanos.to_le_bytes());
        buf = hasher.finalize()[..bytes.min(32)].to_vec();
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}
