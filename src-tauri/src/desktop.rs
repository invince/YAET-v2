//! Desktop integration: tray, application menu, global shortcut, notifications
//! and auto-update, mirroring v1 Electron `electronMain.js` / `terminalNotify.js`
//! / `autoUpdater.js` / `ui/menu.js`.
//!
//! Everything here is Tauri glue; the webhook/update decisions are emitted so
//! the frontend (settings / notification toast) can react.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_notification::NotificationExt;

/// Runtime flag: whether closing the window hides to the tray (true) or quits.
#[derive(Default)]
pub struct DesktopState {
    pub close_to_tray: AtomicBool,
    pub tray_enabled: AtomicBool,
}

pub fn config_dir() -> PathBuf {
    yaet_core::app_config_path()
}

fn read_settings() -> Value {
    fs::read_to_string(config_dir().join(yaet_core::SETTINGS_JSON))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or(Value::Null)
}

pub fn read_webhook_url() -> Option<String> {
    let settings = read_settings();
    let url = settings
        .get("terminal")
        .and_then(|t| t.get("completionNotifyWebhookUrl"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if url.is_empty() {
        None
    } else {
        Some(url)
    }
}

pub fn notify_payload(payload: &Value) -> Value {
    let text: String = payload
        .get("text")
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .take(500)
        .collect();
    let title: String = payload
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("YAET")
        .chars()
        .take(200)
        .collect();
    let session: String = payload
        .get("session")
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .take(200)
        .collect();
    json!({ "title": title, "text": text, "session": session })
}

fn webhook_enabled() -> bool {
    let settings = read_settings();
    settings
        .get("terminal")
        .and_then(|t| t.get("completionNotifyMode"))
        .and_then(Value::as_str)
        .is_some_and(|mode| mode == "toast" || mode == "full")
}

/// `terminal.notify`: OS notification + optional webhook POST (URL from
/// user settings, never from the renderer payload).
pub async fn terminal_notify(app: &AppHandle, payload: Value) -> Value {
    let clean = notify_payload(&payload);
    let title = clean["title"].as_str().unwrap_or("YAET").to_string();
    let text = clean["text"].as_str().unwrap_or("").to_string();
    let session = clean["session"].as_str().unwrap_or("").to_string();

    let mut os_notified = false;
    let body = if text.is_empty() { session.clone() } else { text.clone() };
    match app.notification().builder().title(&title).body(&body).show() {
        Ok(()) => os_notified = true,
        Err(err) => {
            eprintln!("[terminal-notify] OS notification failed: {err}");
        }
    }

    let mut webhook_sent = false;
    if webhook_enabled() {
        if let Some(url) = read_webhook_url() {
            let body = json!({
                "source": "yaet-terminal",
                "title": title,
                "text": text,
                "session": session,
                "ts": now_iso(),
            });
            match reqwest::Client::new().post(&url).json(&body).send().await {
                Ok(res) => webhook_sent = res.status().is_success(),
                Err(err) => eprintln!("[terminal-notify] webhook POST failed: {err}"),
            }
        }
    }
    json!({ "ok": true, "osNotified": os_notified, "webhookSent": webhook_sent })
}

fn now_iso() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs();
    format!("1970-01-01T00:00:00Z+{secs}")
}

/// Build the application menu: a minimal File/View/Help menu (v1 disables the
/// menu bar in production; keeping a small one gives reload/devtools/quit).
pub fn build_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let reload = MenuItem::with_id(app, "reload", "Reload", true, None::<&str>)?;
    let devtools = MenuItem::with_id(app, "devtools", "Toggle DevTools", true, None::<&str>)?;
    let check_updates = MenuItem::with_id(app, "check-updates", "Check for Updates…", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    Menu::with_items(
        app,
        &[
            &quit,
            &sep,
            &reload,
            &devtools,
            &check_updates,
        ],
    )
}

/// Build the tray icon + menu: Show / Hide / Quit.
pub fn build_tray(app: &AppHandle) -> tauri::Result<tauri::tray::TrayIcon<tauri::Wry>> {
    use tauri::menu::{Menu, MenuItem};
    let show = MenuItem::with_id(app, "tray-show", "Show YAET2", true, None::<&str>)?;
    let hide = MenuItem::with_id(app, "tray-hide", "Hide", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "tray-quit", "Quit", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &hide, &quit])?;
    let mut builder = tauri::tray::TrayIconBuilder::with_id("yaet-tray")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .tooltip("YAET2 — Yet Another Endpoint Toolkit")
        .on_menu_event(|app, event| match event.id.as_ref() {
            "tray-show" => show_main_window(app),
            "tray-hide" => hide_main_window(app),
            "tray-quit" => {
                if let Some(state) = app.try_state::<Arc<DesktopState>>() {
                    state.close_to_tray.store(false, Ordering::SeqCst);
                }
                app.exit(0);
            }
            _ => {}
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

pub fn hide_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.hide();
    }
}

/// Open DevTools on the main window. Compiled out in release builds, where
/// Tauri does not expose `open_devtools`.
pub fn open_devtools_window(app: &AppHandle) {
    #[cfg(debug_assertions)]
    {
        if !tauri::is_dev() {
            return;
        }
        if let Some(window) = app.get_webview_window("main") {
            window.open_devtools();
        }
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = app;
    }
}

pub fn handle_menu_event(app: &AppHandle, id: &str) {
    match id {
        "quit" => app.exit(0),
        "reload" => {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.eval("window.location.reload()");
            }
        }
        "devtools" => open_devtools_window(app),
        "check-updates" => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                let _ = check_for_updates(&app, false).await;
            });
        }
        "tray-show" => show_main_window(app),
        "tray-hide" => hide_main_window(app),
        "tray-quit" => {
            if let Some(state) = app.try_state::<Arc<DesktopState>>() {
                state.close_to_tray.store(false, Ordering::SeqCst);
            }
            app.exit(0);
        }
        _ => {}
    }
}

/// Register global shortcuts (currently only a summon/hide toggle) if the
/// settings have one configured under `general.globalShortcut`.
pub fn register_global_shortcut(app: &AppHandle) -> Result<(), String> {
    use tauri_plugin_global_shortcut::GlobalShortcutExt;
    let settings = read_settings();
    let shortcut = settings
        .get("general")
        .and_then(|g| g.get("globalShortcut"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if shortcut.is_empty() {
        return Ok(());
    }
    app.global_shortcut()
        .on_shortcut(shortcut.as_str(), |app, _shortcut, event| {
            if event.state == tauri_plugin_global_shortcut::ShortcutState::Pressed {
                if let Some(window) = app.get_webview_window("main") {
                    let visible = window.is_visible().unwrap_or(true);
                    if visible {
                        let _ = window.hide();
                    } else {
                        let _ = window.show();
                        let _ = window.set_focus();
                    }
                }
            }
        })
        .map_err(|e| e.to_string())
}

fn updater_builder_has_no_pubkey(_app: &AppHandle) -> bool {
    // `tauri.conf.json` ships with empty pubkey/endpoints until a release
    // signing key exists; `updater_builder().build()` succeeds with an empty
    // pubkey and only fails at check time, so report it up front.
    let raw = include_str!("../tauri.conf.json");
    let value: Value = serde_json::from_str(raw).unwrap_or(Value::Null);
    value
        .pointer("/plugins/updater/pubkey")
        .and_then(Value::as_str)
        .map(|s| s.trim().is_empty())
        .unwrap_or(true)
}

/// Update channel + check. Mirrors v1 autoUpdater: channel from
/// `general.updateChannel` (`stable`/`beta`), auto-check on start when
/// `general.autoUpdate` is true and this is not a dev build.
pub async fn check_for_updates(app: &AppHandle, manual: bool) -> Value {
    use tauri_plugin_updater::UpdaterExt;
    let settings = read_settings();
    let channel = settings
        .get("general")
        .and_then(|g| g.get("updateChannel"))
        .and_then(Value::as_str)
        .unwrap_or("stable")
        .to_string();
    let auto = settings
        .get("general")
        .and_then(|g| g.get("autoUpdate"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if !manual && !auto {
        return json!({"checked": false, "reason": "auto-update disabled"});
    }
    let updater = match app.updater_builder().build() {
        Ok(updater) => updater,
        Err(err) => {
            return json!({"checked": false, "error": err.to_string(), "channel": channel});
        }
    };
    if updater_builder_has_no_pubkey(app) {
        return json!({"checked": false, "error": "updater is not configured (no signing pubkey)", "channel": channel});
    }
    match updater.check().await {
        Ok(Some(update)) => {
            let version = update.version.clone();
            let _ = app.emit(
                "updater://update-available",
                json!({"version": version, "channel": channel}),
            );
            json!({"checked": true, "available": true, "version": version, "channel": channel})
        }
        Ok(None) => json!({"checked": true, "available": false, "channel": channel}),
        Err(err) => json!({"checked": false, "error": err.to_string(), "channel": channel}),
    }
}
