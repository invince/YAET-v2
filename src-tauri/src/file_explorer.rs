//! SFTP/SCP file-explorer sessions for the GUI.
//!
//! The renderer only names a saved profile (`profileId`) and its own session
//! id. Connection parameters, secrets, proxy and jumper are resolved server
//! side from the encrypted config, matching the v1 fileExplorerBackendFactory
//! contract shape returned to the generic Angular file list.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::Engine;
use serde::Serialize;
use serde_json::{json, Value};
use yaet_connectors::{join_remote_path, RemoteMetadata, SshClient, SshConfig, SshConnection, SshError};
use yaet_core::KnownHosts;
use yaet_tools::resolve_ssh_profile_by_ref;

use crate::support::current_context;
use crate::SshCommandError;

pub struct FileSession {
    connection: Arc<SshConnection>,
    sftp: yaet_connectors::SftpClient,
}

#[derive(Default)]
pub struct FileExplorerState {
    sessions: Mutex<HashMap<String, Arc<FileSession>>>,
}

fn err_string(err: SshError) -> String {
    format!("{}: {}", err.code, err.message)
}

fn get_session(state: &FileExplorerState, id: &str) -> Result<Arc<FileSession>, String> {
    state
        .sessions
        .lock()
        .map_err(|_| "file explorer state poisoned".to_string())?
        .get(id)
        .cloned()
        .ok_or_else(|| format!("file explorer session '{id}' not found"))
}

pub async fn register(
    state: &FileExplorerState,
    id: String,
    profile_id: String,
    trust_once: Option<crate::TrustOnceInput>,
) -> Result<(), SshCommandError> {
    if state
        .sessions
        .lock()
        .map_err(|_| SshCommandError::plain("INTERNAL", "file explorer state poisoned"))?
        .contains_key(&id)
    {
        return Err(SshCommandError::plain(
            "SESSION_ALREADY_OPEN",
            format!("file explorer session '{id}' already open"),
        ));
    }
    let ctx = current_context();
    let profile = resolve_ssh_profile_by_ref(&profile_id, true, &ctx)
        .map_err(|e| SshCommandError::plain(e.code, e.message))?;
    let ssh_config = SshConfig {
        profile_id: profile.profile_id.clone(),
        host: profile.host.clone(),
        port: profile.port,
        username: profile.username.clone(),
        password: profile.password.clone(),
        private_key: profile.private_key.clone(),
        passphrase: profile.passphrase.clone(),
        profile_label: Some(profile.label()),
        proxy: profile.proxy.clone(),
        jumper: profile.jumper.clone(),
    };
    let mut client = SshClient::new(ssh_config, KnownHosts::new(&ctx.config_dir));
    if let Some(trusted) = trust_once {
        let host = trusted
            .host
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| profile.host.clone());
        let port = trusted.port.unwrap_or(profile.port);
        client = client.with_trust_once(yaet_connectors::TrustedHostKey {
            host,
            port,
            key_type: trusted.key_type,
            base64: trusted.base64,
        });
    }
    let connection = Arc::new(
        client
            .connect()
            .await
            .map_err(SshCommandError::from_ssh)?,
    );
    let sftp = connection
        .open_sftp()
        .await
        .map_err(SshCommandError::from_ssh)?;
    state
        .sessions
        .lock()
        .map_err(|_| SshCommandError::plain("INTERNAL", "file explorer state poisoned"))?
        .insert(
            id,
            Arc::new(FileSession {
                connection,
                sftp,
            }),
        );
    Ok(())
}

pub async fn close(state: &FileExplorerState, id: &str) -> bool {
    let removed = state
        .sessions
        .lock()
        .ok()
        .and_then(|mut map| map.remove(id));
    if let Some(session) = removed {
        session.sftp.close().await;
        session.connection.close().await;
        true
    } else {
        false
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FileItemOut {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    is_file: bool,
    size: u64,
    date_modified: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    permission: Option<String>,
}

fn file_item(name: String, meta: &RemoteMetadata) -> FileItemOut {
    let permission = if meta.mode != 0 {
        Some(format!("{:04o}", meta.mode & 0o7777))
    } else {
        None
    };
    FileItemOut {
        name,
        kind: if meta.is_directory { "folder" } else { "file" }.to_string(),
        is_file: !meta.is_directory,
        size: meta.size,
        date_modified: meta.mtime.map(|m| m as i64 * 1000).unwrap_or(0),
        permission,
    }
}

async fn list_files(session: &FileSession, path: &str) -> Result<Vec<FileItemOut>, String> {
    let path = normalize_remote_path(path);
    let entries = session.sftp.list_dir(&path).await.map_err(err_string)?;
    let mut out: Vec<FileItemOut> = entries
        .into_iter()
        .map(|entry| file_item(entry.name, &entry.metadata))
        .collect();
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(out)
}

pub fn normalize_remote_path(input: &str) -> String {
    let raw = input.trim();
    if raw.is_empty() {
        return "/".into();
    }
    let absolute = raw.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            if !out.is_empty() {
                out.pop();
            } else if !absolute {
                out.push("..");
            }
            continue;
        }
        out.push(segment);
    }
    if absolute {
        if out.is_empty() {
            "/".into()
        } else {
            format!("/{}", out.join("/"))
        }
    } else if out.is_empty() {
        ".".into()
    } else {
        out.join("/")
    }
}

fn remote_dir(input: &str) -> String {
    let normalized = normalize_remote_path(input);
    if !normalized.starts_with('/') {
        return normalized;
    }
    if normalized == "/" {
        return "/".into();
    }
    normalized.trim_end_matches('/').to_string()
}

fn join_path(dir: &str, name: &str) -> String {
    join_remote_path(&remote_dir(dir), name.trim_start_matches('/'))
}

async fn avoid_duplicate(session: &FileSession, path: &str) -> String {
    if session.sftp.stat(path).await.is_err() {
        return path.to_string();
    }
    let (dir, base) = match path.rsplit_once('/') {
        Some((dir, base)) if !base.is_empty() => {
            let dir = if dir.is_empty() { "/" } else { dir };
            (dir.to_string(), base)
        }
        _ => (remote_dir(&path), path.rsplit('/').next().unwrap_or(path)),
    };
    let (stem, ext) = match base.rfind('.') {
        Some(idx) if idx > 0 => (&base[..idx], &base[idx..]),
        _ => (base, ""),
    };
    for idx in 1..10_000u32 {
        let candidate = join_path(&dir, &format!("{stem}_{idx}{ext}"));
        if session.sftp.stat(&candidate).await.is_err() {
            return candidate;
        }
    }
    format!("{path}.copy")
}

async fn copy_directory(session: &FileSession, source: &str, target: &str) -> Result<(), String> {
    session.sftp.create_dir(target).await.map_err(err_string)?;
    let entries = session.sftp.list_dir(source).await.map_err(err_string)?;
    for entry in entries {
        let src = join_remote_path(source, &entry.name);
        let dst = join_remote_path(target, &entry.name);
        if entry.metadata.is_directory {
            Box::pin(copy_directory(session, &src, &dst)).await?;
        } else {
            session.sftp.copy_file(&src, &dst).await.map_err(err_string)?;
        }
    }
    Ok(())
}

async fn remove_any(session: &FileSession, path: &str) -> Result<(), String> {
    let meta = session.sftp.stat(path).await.map_err(err_string)?;
    if meta.is_directory {
        session
            .sftp
            .remove_dir_recursive(path)
            .await
            .map_err(err_string)
    } else {
        session.sftp.remove_file(path).await.map_err(err_string)
    }
}

async fn copy_any(session: &FileSession, source: &str, target: &str) -> Result<(), String> {
    let meta = session.sftp.stat(source).await.map_err(err_string)?;
    if meta.is_directory {
        copy_directory(session, source, target).await
    } else {
        session.sftp.copy_file(source, target).await.map_err(err_string)
    }
}

async fn move_any(session: &FileSession, source: &str, target: &str) -> Result<(), String> {
    copy_any(session, source, target).await?;
    remove_any(session, source).await
}

pub struct OpRequest {
    pub action: String,
    pub path: String,
    pub target_path: Option<String>,
    pub name: Option<String>,
    pub new_name: Option<String>,
    pub names: Vec<String>,
    pub items: Vec<Value>,
    pub search_string: Option<String>,
    pub case_sensitive: bool,
    pub show_hidden_items: bool,
}

pub async fn op(
    state: &FileExplorerState,
    id: &str,
    req: OpRequest,
) -> Result<Value, String> {
    let session = get_session(state, id)?;
    let path = normalize_remote_path(&req.path);
    match req.action.as_str() {
        "read" => {
            let files = list_files(&session, &path).await?;
            Ok(json!({ "cwd": { "name": path, "type": "folder" }, "files": files }))
        }
        "search" => {
            let needle = req.search_string.unwrap_or_default().to_lowercase();
            let files = list_files(&session, &path)
                .await?
                .into_iter()
                .filter(|entry| {
                    let hidden = entry.name.starts_with('.');
                    (req.show_hidden_items || !hidden)
                        && (if req.case_sensitive {
                            entry.name.contains(&needle)
                        } else {
                            entry.name.to_lowercase().contains(&needle)
                        })
                })
                .collect::<Vec<_>>();
            Ok(json!({ "cwd": { "name": path, "type": "folder" }, "files": files }))
        }
        "create" => {
            let name = req.name.unwrap_or_default();
            let new_path = join_path(&path, &name);
            if session.sftp.stat(&new_path).await.is_ok() {
                return Ok(json!({
                    "cwd": { "name": new_path, "type": "folder" },
                    "files": [],
                    "error": { "code": 416, "message": "folder already exists" }
                }));
            }
            session.sftp.create_dir(&new_path).await.map_err(err_string)?;
            Ok(json!({ "cwd": { "name": new_path, "type": "folder" }, "files": [] }))
        }
        "delete" => {
            for item in &req.items {
                let name = item.get("name").and_then(Value::as_str).unwrap_or("");
                if name.is_empty() {
                    continue;
                }
                remove_any(&session, &join_path(&path, name)).await?;
            }
            let files = list_files(&session, &path).await?;
            Ok(json!({ "cwd": { "name": path, "type": "folder" }, "files": files }))
        }
        "rename" => {
            let name = req.name.unwrap_or_default();
            let new_name = req.new_name.unwrap_or_default();
            session
                .sftp
                .rename(&join_path(&path, &name), &join_path(&path, &new_name))
                .await
                .map_err(err_string)?;
            let files = list_files(&session, &path).await?;
            Ok(json!({ "cwd": { "name": path, "type": "folder" }, "files": files }))
        }
        "copy" => {
            let target = normalize_remote_path(req.target_path.as_deref().unwrap_or("/"));
            for name in &req.names {
                let source = join_path(&path, name);
                let desired = join_path(&target, name);
                let dst = avoid_duplicate(&session, &desired).await;
                copy_any(&session, &source, &dst).await?;
            }
            let files = list_files(&session, &target).await?;
            Ok(json!({ "cwd": { "name": target, "type": "folder" }, "files": files }))
        }
        "move" => {
            let target = normalize_remote_path(req.target_path.as_deref().unwrap_or("/"));
            let source_dir = remote_dir(&path);
            let target_dir = remote_dir(&target);
            if source_dir != target_dir {
                for name in &req.names {
                    let source = join_path(&path, name);
                    let desired = join_path(&target, name);
                    let dst = avoid_duplicate(&session, &desired).await;
                    move_any(&session, &source, &dst).await?;
                }
            }
            let files = list_files(&session, &target).await?;
            Ok(json!({ "cwd": { "name": target, "type": "folder" }, "files": files }))
        }
        other => Err(format!("Unknown action: {other}")),
    }
}

pub async fn upload(
    state: &FileExplorerState,
    id: &str,
    path: &str,
    filename: &str,
    data_base64: &str,
    overwrite: bool,
) -> Result<Value, String> {
    let session = get_session(state, id)?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(data_base64)
        .map_err(|e| format!("invalid upload encoding: {e}"))?;
    if filename.contains('/') || filename.contains('\\') || filename.is_empty() {
        return Err("invalid filename".into());
    }
    let dir = remote_dir(path);
    let mut remote_path = join_path(&dir, filename);
    if !overwrite {
        if let Ok(meta) = session.sftp.stat(&remote_path).await {
            if meta.is_directory {
                return Err(format!("'{remote_path}' is a directory"));
            }
            remote_path = avoid_duplicate(&session, &remote_path).await;
        }
    }
    session
        .sftp
        .write_file(&remote_path, &bytes, overwrite)
        .await
        .map_err(err_string)?;
    Ok(json!({ "success": true, "message": format!("File uploaded to {remote_path}"), "path": remote_path }))
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = if crc & 1 != 0 { 0xEDB8_8320 } else { 0 };
            crc = (crc >> 1) ^ mask;
        }
    }
    !crc
}

/// Minimal stored (uncompressed) ZIP writer for multi-file downloads.
pub fn build_zip(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let name_bytes = name.as_bytes();
        let size = data.len() as u32;
        // Local file header
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 names
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);
        // Central directory record
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let central_offset = out.len() as u32;
    let central_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

pub async fn download(
    state: &FileExplorerState,
    id: &str,
    path: &str,
    names: &[String],
) -> Result<Value, String> {
    let session = get_session(state, id)?;
    if names.is_empty() {
        return Err("no files selected".into());
    }
    let max_bytes: usize = 512 * 1024 * 1024;
    if names.len() == 1 {
        let full = join_path(path, &names[0]);
        let bytes = session.sftp.read_all(&full, max_bytes).await.map_err(err_string)?;
        return Ok(json!({
            "filename": names[0],
            "mime": "application/octet-stream",
            "data": base64::engine::general_purpose::STANDARD.encode(bytes),
        }));
    }
    let mut entries = Vec::new();
    for name in names {
        let full = join_path(path, name);
        match session.sftp.read_all(&full, max_bytes).await {
            Ok(bytes) => entries.push((name.clone(), bytes)),
            Err(err) => return Err(format!("Failed to download {full}: {}", err.message)),
        }
    }
    let zip = build_zip(&entries);
    Ok(json!({
        "filename": "download.zip",
        "mime": "application/zip",
        "data": base64::engine::general_purpose::STANDARD.encode(zip),
    }))
}
