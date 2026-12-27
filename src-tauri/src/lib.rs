use std::collections::HashMap;
use std::io::Read;
use std::sync::Mutex;
use std::thread;

use base64::Engine;
use serde::Serialize;
use tauri::ipc::Channel;
use tauri::{AppHandle, Manager, State};
use yaet_connectors::{LocalPty, PtyOptions};

#[derive(Default)]
struct PtyState {
    sessions: Mutex<HashMap<String, PtyEntry>>,
}

struct PtyEntry {
    pty: Mutex<LocalPty>,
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

    let mut spawned = LocalPty::spawn(&PtyOptions {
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
                pty: Mutex::new(pty),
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

fn with_session<T>(
    state: &State<'_, PtyState>,
    id: &str,
    f: impl FnOnce(&mut LocalPty) -> Result<T, String>,
) -> Result<T, String> {
    let sessions = state
        .sessions
        .lock()
        .map_err(|_| "pty state poisoned".to_string())?;
    let entry = sessions
        .get(id)
        .ok_or_else(|| format!("pty session '{id}' not found"))?;
    let mut pty = entry
        .pty
        .lock()
        .map_err(|_| "pty session poisoned".to_string())?;
    f(&mut pty)
}

#[tauri::command]
fn pty_write(id: String, data: String, state: State<'_, PtyState>) -> Result<(), String> {
    with_session(&state, &id, |pty| {
        pty.write(data.as_bytes())
            .map_err(|e| format!("pty write failed: {e}"))
    })
}

#[tauri::command]
fn pty_resize(id: String, cols: u16, rows: u16, state: State<'_, PtyState>) -> Result<(), String> {
    with_session(&state, &id, |pty| {
        pty.resize(cols, rows).map_err(String::from)
    })
}

#[tauri::command]
fn pty_close(id: String, state: State<'_, PtyState>) -> Result<bool, String> {
    let mut sessions = state
        .sessions
        .lock()
        .map_err(|_| "pty state poisoned".to_string())?;
    match sessions.remove(&id) {
        Some(entry) => {
            if let Ok(mut pty) = entry.pty.lock() {
                pty.kill();
            }
            Ok(true)
        }
        None => Ok(false),
    }
}

pub fn run() {
    tauri::Builder::default()
        .manage(PtyState::default())
        .invoke_handler(tauri::generate_handler![
            app_info, pty_open, pty_write, pty_resize, pty_close
        ])
        .run(tauri::generate_context!())
        .expect("error while running YAET");
}
