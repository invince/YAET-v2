//! File-explorer sessions for the GUI (SFTP/SCP and FTP/FTPS).
//!
//! The renderer only names a saved profile (`profileId`) and its own session
//! id. Connection parameters, secrets, proxy and jumper are resolved server
//! side from the encrypted config.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::Engine;
use serde::Serialize;
use serde_json::{json, Value};
use yaet_connectors::{join_remote_path, RemoteMetadata, SshClient, SshConfig, SshConnection, SshError};
use yaet_core::KnownHosts;
use yaet_tools::{resolve_ftp_profile_by_ref, resolve_ssh_profile_by_ref};

use crate::support::current_context;
use crate::{SshCommandError, TrustOnceInput};

pub enum FileSession {
    Sftp {
        connection: Arc<SshConnection>,
        sftp: yaet_connectors::SftpClient,
    },
    Ftp {
        config: yaet_connectors::FtpConfig,
    },
    Smb {
        config: yaet_connectors::SmbConfig,
    },
}

#[derive(Default)]
pub struct FileExplorerState {
    sessions: Mutex<HashMap<String, Arc<FileSession>>>,
}

fn err_string(err: SshError) -> String {
    format!("{}: {}", err.code, err.message)
}

fn ftp_err_string(err: yaet_connectors::FtpError) -> String {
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
    trust_once: Option<TrustOnceInput>,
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
            Arc::new(FileSession::Sftp { connection, sftp }),
        );
    Ok(())
}

pub async fn register_ftp(
    state: &FileExplorerState,
    id: String,
    profile_id: String,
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
    let profile = resolve_ftp_profile_by_ref(&profile_id, &ctx)
        .map_err(|e| SshCommandError::plain(e.code, e.message))?;
    let config = yaet_connectors::FtpConfig {
        host: profile.host,
        port: profile.port as u16,
        username: profile.username,
        password: profile.password,
        secured: profile.secured,
    };
    // Validate by connecting once.
    let session = yaet_connectors::FtpSession::connect(&config)
        .await
        .map_err(|e| SshCommandError::plain(e.code, e.message))?;
    session.quit().await;
    state
        .sessions
        .lock()
        .map_err(|_| SshCommandError::plain("INTERNAL", "file explorer state poisoned"))?
        .insert(id, Arc::new(FileSession::Ftp { config }));
    Ok(())
}

pub async fn register_samba(
    state: &FileExplorerState,
    id: String,
    profile_id: String,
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
    let profile = yaet_tools::resolve_samba_profile_by_ref(&profile_id, &ctx)
        .map_err(|e| SshCommandError::plain(e.code, e.message))?;
    let config = yaet_connectors::SmbConfig {
        host: profile.host,
        port: profile.port as u16,
        share: profile.share,
        username: profile.username,
        password: profile.password,
        domain: profile.domain,
    };
    let session = yaet_connectors::SmbSession::connect(&config)
        .await
        .map_err(|e| SshCommandError::plain(e.code, e.message))?;
    session.disconnect().await;
    state
        .sessions
        .lock()
        .map_err(|_| SshCommandError::plain("INTERNAL", "file explorer state poisoned"))?
        .insert(id, Arc::new(FileSession::Smb { config }));
    Ok(())
}

pub async fn close(state: &FileExplorerState, id: &str) -> bool {
    let removed = state
        .sessions
        .lock()
        .ok()
        .and_then(|mut map| map.remove(id));
    if let Some(session) = removed {
        if let FileSession::Sftp { connection, sftp } = session.as_ref() {
            sftp.close().await;
            connection.close().await;
        }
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

fn ftp_file_item(name: String, is_directory: bool, size: u64, modified_ms: Option<i64>) -> FileItemOut {
    FileItemOut {
        name,
        kind: if is_directory { "folder" } else { "file" }.to_string(),
        is_file: !is_directory,
        size,
        date_modified: modified_ms.unwrap_or(0),
        permission: None,
    }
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
        if out.is_empty() { "/".into() } else { format!("/{}", out.join("/")) }
    } else if out.is_empty() {
        ".".into()
    } else {
        out.join("/")
    }
}

fn remote_dir(input: &str) -> String {
    let normalized = normalize_remote_path(input);
    if !normalized.starts_with('/') { return normalized; }
    if normalized == "/" { return "/".into(); }
    normalized.trim_end_matches('/').to_string()
}

fn join_path(dir: &str, name: &str) -> String {
    join_remote_path(&remote_dir(dir), name.trim_start_matches('/'))
}

async fn ftp_connect(config: &yaet_connectors::FtpConfig) -> Result<yaet_connectors::FtpSession, String> {
    yaet_connectors::FtpSession::connect(config).await.map_err(ftp_err_string)
}

async fn sftp_avoid_duplicate(sftp: &yaet_connectors::SftpClient, path: &str) -> String {
    if sftp.stat(path).await.is_err() { return path.to_string(); }
    let (dir, base) = match path.rsplit_once('/') {
        Some((dir, base)) if !base.is_empty() => { let dir = if dir.is_empty() { "/" } else { dir }; (dir.to_string(), base) }
        _ => (remote_dir(path), path.rsplit('/').next().unwrap_or(path)),
    };
    let (stem, ext) = match base.rfind('.') { Some(idx) if idx > 0 => (&base[..idx], &base[idx..]), _ => (base, "") };
    for idx in 1..10_000u32 {
        let candidate = join_path(&dir, &format!("{stem}_{idx}{ext}"));
        if sftp.stat(&candidate).await.is_err() { return candidate; }
    }
    format!("{path}.copy")
}

async fn ftp_avoid_duplicate(ftp: &mut yaet_connectors::FtpSession, path: &str) -> Result<String, String> {
    let dir = remote_dir(path);
    let base = path.rsplit('/').next().unwrap_or(path).to_string();
    let exists = ftp.exists(&dir, &base).await.map_err(ftp_err_string)?;
    if !exists { return Ok(path.to_string()); }
    let (stem, ext) = match base.rfind('.') { Some(idx) if idx > 0 => (base[..idx].to_string(), base[idx..].to_string()), _ => (base.clone(), String::new()) };
    for idx in 1..10_000u32 {
        let candidate_name = format!("{stem}_{idx}{ext}");
        let candidate = join_path(&dir, &candidate_name);
        let exists = ftp.exists(&dir, &candidate_name).await.map_err(ftp_err_string)?;
        if !exists { return Ok(candidate); }
    }
    Ok(format!("{path}.copy"))
}

async fn copy_directory(sftp: &yaet_connectors::SftpClient, source: &str, target: &str) -> Result<(), String> {
    sftp.create_dir(target).await.map_err(err_string)?;
    let entries = sftp.list_dir(source).await.map_err(err_string)?;
    for entry in entries {
        let src = join_remote_path(source, &entry.name);
        let dst = join_remote_path(target, &entry.name);
        if entry.metadata.is_directory { Box::pin(copy_directory(sftp, &src, &dst)).await?; }
        else { sftp.copy_file(&src, &dst).await.map_err(err_string)?; }
    }
    Ok(())
}

async fn remove_any_sftp(sftp: &yaet_connectors::SftpClient, path: &str) -> Result<(), String> {
    let meta = sftp.stat(path).await.map_err(err_string)?;
    if meta.is_directory { sftp.remove_dir_recursive(path).await.map_err(err_string) }
    else { sftp.remove_file(path).await.map_err(err_string) }
}

async fn copy_any_sftp(sftp: &yaet_connectors::SftpClient, source: &str, target: &str) -> Result<(), String> {
    let meta = sftp.stat(source).await.map_err(err_string)?;
    if meta.is_directory { copy_directory(sftp, source, target).await }
    else { sftp.copy_file(source, target).await.map_err(err_string) }
}

async fn move_any_sftp(sftp: &yaet_connectors::SftpClient, source: &str, target: &str) -> Result<(), String> {
    copy_any_sftp(sftp, source, target).await?;
    remove_any_sftp(sftp, source).await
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

pub async fn op(state: &FileExplorerState, id: &str, req: OpRequest) -> Result<Value, String> {
    let session = get_session(state, id)?;
    let path = normalize_remote_path(&req.path);
    match session.as_ref() {
        FileSession::Sftp { sftp, .. } => op_sftp(sftp, &path, req).await,
        FileSession::Ftp { config } => op_ftp(config, &path, req).await,
        FileSession::Smb { config } => op_smb(config, &path, req).await,
    }
}

async fn op_sftp(sftp: &yaet_connectors::SftpClient, path: &str, req: OpRequest) -> Result<Value, String> {
    match req.action.as_str() {
        "read" => {
            let files = {
                let entries = sftp.list_dir(path).await.map_err(err_string)?;
                let mut out: Vec<FileItemOut> = entries.into_iter().map(|entry| file_item(entry.name, &entry.metadata)).collect();
                out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
                out
            };
            Ok(json!({ "cwd": { "name": path, "type": "folder" }, "files": files }))
        }
        "search" => {
            let needle = req.search_string.unwrap_or_default().to_lowercase();
            let entries = sftp.list_dir(path).await.map_err(err_string)?;
            let mut files: Vec<FileItemOut> = entries.into_iter().map(|entry| file_item(entry.name, &entry.metadata)).collect();
            files.retain(|entry| {
                let hidden = entry.name.starts_with('.');
                (req.show_hidden_items || !hidden) && (if req.case_sensitive { entry.name.contains(&needle) } else { entry.name.to_lowercase().contains(&needle) })
            });
            files.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
            Ok(json!({ "cwd": { "name": path, "type": "folder" }, "files": files }))
        }
        "create" => {
            let name = req.name.unwrap_or_default();
            let new_path = join_path(path, &name);
            if sftp.stat(&new_path).await.is_ok() {
                return Ok(json!({ "cwd": { "name": new_path, "type": "folder" }, "files": [], "error": { "code": 416, "message": "folder already exists" } }));
            }
            sftp.create_dir(&new_path).await.map_err(err_string)?;
            Ok(json!({ "cwd": { "name": new_path, "type": "folder" }, "files": [] }))
        }
        "delete" => {
            for item in &req.items {
                let name = item.get("name").and_then(Value::as_str).unwrap_or("");
                if name.is_empty() { continue; }
                remove_any_sftp(sftp, &join_path(path, name)).await?;
            }
            let entries = sftp.list_dir(path).await.map_err(err_string)?;
            let mut files: Vec<FileItemOut> = entries.into_iter().map(|entry| file_item(entry.name, &entry.metadata)).collect();
            files.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
            Ok(json!({ "cwd": { "name": path, "type": "folder" }, "files": files }))
        }
        "rename" => {
            let name = req.name.unwrap_or_default();
            let new_name = req.new_name.unwrap_or_default();
            sftp.rename(&join_path(path, &name), &join_path(path, &new_name)).await.map_err(err_string)?;
            let entries = sftp.list_dir(path).await.map_err(err_string)?;
            let mut files: Vec<FileItemOut> = entries.into_iter().map(|entry| file_item(entry.name, &entry.metadata)).collect();
            files.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
            Ok(json!({ "cwd": { "name": path, "type": "folder" }, "files": files }))
        }
        "copy" => {
            let target = normalize_remote_path(req.target_path.as_deref().unwrap_or("/"));
            for name in &req.names {
                let source = join_path(path, name);
                let desired = join_path(&target, name);
                let dst = sftp_avoid_duplicate(sftp, &desired).await;
                copy_any_sftp(sftp, &source, &dst).await?;
            }
            let entries = sftp.list_dir(&target).await.map_err(err_string)?;
            let mut files: Vec<FileItemOut> = entries.into_iter().map(|entry| file_item(entry.name, &entry.metadata)).collect();
            files.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
            Ok(json!({ "cwd": { "name": target, "type": "folder" }, "files": files }))
        }
        "move" => {
            let target = normalize_remote_path(req.target_path.as_deref().unwrap_or("/"));
            let source_dir = remote_dir(path);
            let target_dir = remote_dir(&target);
            if source_dir != target_dir {
                for name in &req.names {
                    let source = join_path(path, name);
                    let desired = join_path(&target, name);
                    let dst = sftp_avoid_duplicate(sftp, &desired).await;
                    move_any_sftp(sftp, &source, &dst).await?;
                }
            }
            let entries = sftp.list_dir(&target).await.map_err(err_string)?;
            let mut files: Vec<FileItemOut> = entries.into_iter().map(|entry| file_item(entry.name, &entry.metadata)).collect();
            files.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
            Ok(json!({ "cwd": { "name": target, "type": "folder" }, "files": files }))
        }
        other => Err(format!("Unknown action: {other}")),
    }
}

fn ftp_join(parent: &str, name: &str) -> String { join_path(parent, name) }

async fn op_ftp(config: &yaet_connectors::FtpConfig, path: &str, req: OpRequest) -> Result<Value, String> {
    let mut ftp = ftp_connect(config).await?;
    let result = async {
        match req.action.as_str() {
            "read" => {
                let mut out = ftp.list(path).await.map_err(ftp_err_string)?.into_iter().map(|e| ftp_file_item(e.name, e.is_directory, e.size, e.modified_ms)).collect::<Vec<_>>();
                out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
                Ok(json!({ "cwd": { "name": path, "type": "folder" }, "files": out }))
            }
            "search" => {
                let needle = req.search_string.unwrap_or_default();
                let mut out = ftp.list(path).await.map_err(ftp_err_string)?.into_iter().filter(|e| {
                    let hidden = e.name.starts_with('.');
                    if !req.show_hidden_items && hidden { return false; }
                    let hay = if req.case_sensitive { e.name.clone() } else { e.name.to_lowercase() };
                    let nee = if req.case_sensitive { needle.clone() } else { needle.to_lowercase() };
                    hay.contains(&nee)
                }).map(|e| ftp_file_item(e.name, e.is_directory, e.size, e.modified_ms)).collect::<Vec<_>>();
                out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
                Ok(json!({ "cwd": { "name": path, "type": "folder" }, "files": out }))
            }
            "create" => {
                let name = req.name.unwrap_or_default();
                let new_path = ftp_join(path, &name);
                let parent = remote_dir(path);
                let exists = ftp.exists(&parent, &name).await.map_err(ftp_err_string)?;
                if exists {
                    return Ok(json!({ "cwd": { "name": new_path, "type": "folder" }, "files": [], "error": { "code": 416, "message": "folder already exists" } }));
                }
                ftp.mkdir(&new_path).await.map_err(ftp_err_string)?;
                Ok(json!({ "cwd": { "name": new_path, "type": "folder" }, "files": [] }))
            }
            "delete" => {
                for item in &req.items {
                    let name = item.get("name").and_then(Value::as_str).unwrap_or("");
                    if name.is_empty() { continue; }
                    let abs = ftp_join(path, name);
                    let is_folder = item.get("type").and_then(Value::as_str) == Some("folder") || item.get("isFile").and_then(Value::as_bool) == Some(false);
                    if is_folder { ftp.remove_dir(&abs).await.map_err(ftp_err_string)?; }
                    else { ftp.remove_file(&abs).await.map_err(ftp_err_string)?; }
                }
                let mut out = ftp.list(path).await.map_err(ftp_err_string)?.into_iter().map(|e| ftp_file_item(e.name, e.is_directory, e.size, e.modified_ms)).collect::<Vec<_>>();
                out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
                Ok(json!({ "cwd": { "name": path, "type": "folder" }, "files": out }))
            }
            "rename" => {
                let name = req.name.unwrap_or_default();
                let new_name = req.new_name.unwrap_or_default();
                ftp.rename(&ftp_join(path, &name), &ftp_join(path, &new_name)).await.map_err(ftp_err_string)?;
                let mut out = ftp.list(path).await.map_err(ftp_err_string)?.into_iter().map(|e| ftp_file_item(e.name, e.is_directory, e.size, e.modified_ms)).collect::<Vec<_>>();
                out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
                Ok(json!({ "cwd": { "name": path, "type": "folder" }, "files": out }))
            }
            "copy" => {
                let target = normalize_remote_path(req.target_path.as_deref().unwrap_or("/"));
                for name in &req.names {
                    let src = ftp_join(path, name);
                    let desired = ftp_join(&target, name);
                    let dst = ftp_avoid_duplicate(&mut ftp, &desired).await?;
                    let bytes = ftp.read_file(&src).await.map_err(ftp_err_string)?;
                    ftp.write_file(&dst, &bytes).await.map_err(ftp_err_string)?;
                }
                let mut out = ftp.list(&target).await.map_err(ftp_err_string)?.into_iter().map(|e| ftp_file_item(e.name, e.is_directory, e.size, e.modified_ms)).collect::<Vec<_>>();
                out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
                Ok(json!({ "cwd": { "name": target, "type": "folder" }, "files": out }))
            }
            "move" => {
                let target = normalize_remote_path(req.target_path.as_deref().unwrap_or("/"));
                for name in &req.names {
                    let src = ftp_join(path, name);
                    let desired = ftp_join(&target, name);
                    let dst = ftp_avoid_duplicate(&mut ftp, &desired).await?;
                    if ftp.rename(&src, &dst).await.is_err() {
                        let bytes = ftp.read_file(&src).await.map_err(ftp_err_string)?;
                        ftp.write_file(&dst, &bytes).await.map_err(ftp_err_string)?;
                        ftp.remove_file(&src).await.map_err(ftp_err_string)?;
                    }
                }
                let mut out = ftp.list(&target).await.map_err(ftp_err_string)?.into_iter().map(|e| ftp_file_item(e.name, e.is_directory, e.size, e.modified_ms)).collect::<Vec<_>>();
                out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
                Ok(json!({ "cwd": { "name": target, "type": "folder" }, "files": out }))
            }
            other => Err(format!("Unknown action: {other}")),
        }
    }.await;
    ftp.quit().await;
    result
}

fn smb_norm(path:&str)->String { let p=path.trim().replace('\\',"/"); let p=p.trim_start_matches('/').trim_end_matches('/'); if p=="." {String::new()} else {p.to_string()} }
fn smb_join(dir:&str,name:&str)->String { let d=smb_norm(dir); let n=name.trim_matches('/').trim_matches('\\'); if d.is_empty(){n.to_string()} else {format!("{d}/{n}")} }

async fn op_smb(config: &yaet_connectors::SmbConfig, path: &str, req: OpRequest) -> Result<Value, String> {
    let mut smb = yaet_connectors::SmbSession::connect(config).await.map_err(|e| format!("{}: {}", e.code, e.message))?;
    let p = smb_norm(path);
    let res: Result<Value, String> = async {
        match req.action.as_str() {
            "read" => {
                let mut out = smb.list(&p).await.map_err(|e| format!("{}: {}", e.code, e.message))?.into_iter().map(|e| ftp_file_item(e.name, e.is_directory, e.size, e.modified_ms)).collect::<Vec<_>>();
                out.sort_by(|a,b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
                Ok(json!({"cwd":{"name":p,"type":"folder"},"files":out}))
            }
            "search" => {
                let needle=req.search_string.unwrap_or_default();
                let mut out=smb.list(&p).await.map_err(|e| format!("{}: {}", e.code, e.message))?.into_iter().filter(|e|{ let hidden=e.name.starts_with('.'); if !req.show_hidden_items && hidden {return false;} let hay=if req.case_sensitive{e.name.clone()} else {e.name.to_lowercase()}; let nee=if req.case_sensitive{needle.clone()} else {needle.to_lowercase()}; hay.contains(&nee)}).map(|e| ftp_file_item(e.name,e.is_directory,e.size,e.modified_ms)).collect::<Vec<_>>();
                out.sort_by(|a,b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
                Ok(json!({"cwd":{"name":p,"type":"folder"},"files":out}))
            }
            "create" => {
                let name=req.name.unwrap_or_default(); let new_path=smb_join(&p,&name);
                if smb.exists(&new_path).await.map_err(|e| format!("{}: {}", e.code, e.message))? { return Ok(json!({"cwd":{"name":new_path,"type":"folder"},"files":[],"error":{"code":416,"message":"folder already exists"}})); }
                smb.mkdir(&new_path).await.map_err(|e| format!("{}: {}", e.code, e.message))?;
                Ok(json!({"cwd":{"name":new_path,"type":"folder"},"files":[]}))
            }
            "delete" => {
                for item in &req.items { let name=item.get("name").and_then(Value::as_str).unwrap_or(""); if name.is_empty(){continue;} let abs=smb_join(&p,name); let is_folder=item.get("type").and_then(Value::as_str)==Some("folder") || item.get("isFile").and_then(Value::as_bool)==Some(false); if is_folder { smb.remove_any_recursive(&abs).await.map_err(|e| format!("{}: {}", e.code, e.message))?; } else { smb.delete_file(&abs).await.map_err(|e| format!("{}: {}", e.code, e.message))?; } }
                let mut out=smb.list(&p).await.map_err(|e| format!("{}: {}", e.code, e.message))?.into_iter().map(|e| ftp_file_item(e.name,e.is_directory,e.size,e.modified_ms)).collect::<Vec<_>>(); out.sort_by(|a,b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
                Ok(json!({"cwd":{"name":p,"type":"folder"},"files":out}))
            }
            "rename" => {
                let name=req.name.unwrap_or_default(); let new_name=req.new_name.unwrap_or_default();
                smb.rename(&smb_join(&p,&name), &smb_join(&p,&new_name)).await.map_err(|e| format!("{}: {}", e.code, e.message))?;
                let mut out=smb.list(&p).await.map_err(|e| format!("{}: {}", e.code, e.message))?.into_iter().map(|e| ftp_file_item(e.name,e.is_directory,e.size,e.modified_ms)).collect::<Vec<_>>(); out.sort_by(|a,b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
                Ok(json!({"cwd":{"name":p,"type":"folder"},"files":out}))
            }
            "copy" => {
                let target=smb_norm(req.target_path.as_deref().unwrap_or(""));
                for name in &req.names { let src=smb_join(&p,name); let mut dst=smb_join(&target,name); if smb.exists(&dst).await.map_err(|e| format!("{}: {}", e.code, e.message))? { let base=name.rsplit_once('.').map(|(s,e)|(s.to_string(),format!(".{e}"))).unwrap_or((name.to_string(),String::new())); for idx in 1..10000u32 { let cand=smb_join(&target,&format!("{}_{}{}",base.0,idx,base.1)); if !smb.exists(&cand).await.map_err(|e| format!("{}: {}", e.code, e.message))? { dst=cand; break; } } } smb.copy_any_recursive(&src,&dst).await.map_err(|e| format!("{}: {}", e.code, e.message))?; }
                let mut out=smb.list(&target).await.map_err(|e| format!("{}: {}", e.code, e.message))?.into_iter().map(|e| ftp_file_item(e.name,e.is_directory,e.size,e.modified_ms)).collect::<Vec<_>>(); out.sort_by(|a,b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
                Ok(json!({"cwd":{"name":target,"type":"folder"},"files":out}))
            }
            "move" => {
                let target=smb_norm(req.target_path.as_deref().unwrap_or(""));
                for name in &req.names { let src=smb_join(&p,name); let mut dst=smb_join(&target,name); if smb.exists(&dst).await.map_err(|e| format!("{}: {}", e.code, e.message))? { let base=name.rsplit_once('.').map(|(s,e)|(s.to_string(),format!(".{e}"))).unwrap_or((name.to_string(),String::new())); for idx in 1..10000u32 { let cand=smb_join(&target,&format!("{}_{}{}",base.0,idx,base.1)); if !smb.exists(&cand).await.map_err(|e| format!("{}: {}", e.code, e.message))? { dst=cand; break; } } } if smb.rename(&src,&dst).await.is_err() { smb.copy_any_recursive(&src,&dst).await.map_err(|e| format!("{}: {}", e.code, e.message))?; smb.remove_any_recursive(&src).await.map_err(|e| format!("{}: {}", e.code, e.message))?; } }
                let mut out=smb.list(&target).await.map_err(|e| format!("{}: {}", e.code, e.message))?.into_iter().map(|e| ftp_file_item(e.name,e.is_directory,e.size,e.modified_ms)).collect::<Vec<_>>(); out.sort_by(|a,b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
                Ok(json!({"cwd":{"name":target,"type":"folder"},"files":out}))
            }
            other => Err(format!("Unknown action: {other}")),
        }
    }.await;
    smb.disconnect().await;
    res
}

pub async fn upload(state: &FileExplorerState, id: &str, path: &str, filename: &str, data_base64: &str, overwrite: bool) -> Result<Value, String> {
    let session = get_session(state, id)?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(data_base64)
        .map_err(|e| format!("invalid upload encoding: {e}"))?;
    if filename.contains('/') || filename.contains('\\') || filename.is_empty() { return Err("invalid filename".into()); }
    let dir = remote_dir(path);
    let mut remote_path = join_path(&dir, filename);
    match session.as_ref() {
        FileSession::Sftp { sftp, .. } => {
            if !overwrite {
                if let Ok(meta) = sftp.stat(&remote_path).await {
                    if meta.is_directory { return Err(format!("'{remote_path}' is a directory")); }
                    remote_path = sftp_avoid_duplicate(sftp, &remote_path).await;
                }
            }
            sftp.write_file(&remote_path, &bytes, overwrite).await.map_err(err_string)?;
        }
        FileSession::Ftp { config } => {
            let mut ftp = ftp_connect(config).await?;
            if !overwrite {
                let exists = ftp.exists(&dir, filename).await.map_err(ftp_err_string)?;
                if exists { remote_path = ftp_avoid_duplicate(&mut ftp, &remote_path).await?; }
            }
            ftp.write_file(&remote_path, &bytes).await.map_err(ftp_err_string)?;
            ftp.quit().await;
        }
        FileSession::Smb { config } => {
            let mut smb = yaet_connectors::SmbSession::connect(config).await.map_err(|e| format!("{}: {}", e.code, e.message))?;
            let mut target = remote_path.clone();
            if !overwrite && smb.exists(&target).await.map_err(|e| format!("{}: {}", e.code, e.message))? {
                // simple duplicate
                let base = filename.rsplit_once('.').map(|(s,e)| (s.to_string(), format!(".{e}"))).unwrap_or((filename.to_string(), String::new()));
                for idx in 1..10000u32 { let cand = join_path(&dir, &format!("{}_{}{}", base.0, idx, base.1)); if !smb.exists(&cand).await.map_err(|e| format!("{}: {}", e.code, e.message))? { target = cand; break; } }
            }
            smb.write_file(&target, &bytes).await.map_err(|e| format!("{}: {}", e.code, e.message))?;
            smb.disconnect().await;
            remote_path = target;
        }
    }
    Ok(json!({ "success": true, "message": format!("File uploaded to {remote_path}"), "path": remote_path }))
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 { let mask = if crc & 1 != 0 { 0xEDB8_8320 } else { 0 }; crc = (crc >> 1) ^ mask; }
    }
    !crc
}

pub fn build_zip(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let name_bytes = name.as_bytes();
        let size = data.len() as u32;
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);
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

pub async fn download(state: &FileExplorerState, id: &str, path: &str, names: &[String]) -> Result<Value, String> {
    let session = get_session(state, id)?;
    if names.is_empty() { return Err("no files selected".into()); }
    let max_bytes: usize = 512 * 1024 * 1024;
    if names.len() == 1 {
        let full = join_path(path, &names[0]);
        let bytes = match session.as_ref() {
            FileSession::Sftp { sftp, .. } => sftp.read_all(&full, max_bytes).await.map_err(err_string)?,
            FileSession::Ftp { config } => {
                let mut ftp = ftp_connect(config).await?;
                let b = ftp.read_file(&full).await.map_err(ftp_err_string)?;
                ftp.quit().await;
                b
            }
            FileSession::Smb { config } => {
                let mut smb = yaet_connectors::SmbSession::connect(config).await.map_err(|e| format!("{}: {}", e.code, e.message))?;
                let b = smb.read_file(&full).await.map_err(|e| format!("{}: {}", e.code, e.message))?;
                smb.disconnect().await;
                b
            }
        };
        return Ok(json!({
            "filename": names[0],
            "mime": "application/octet-stream",
            "data": base64::engine::general_purpose::STANDARD.encode(bytes),
        }));
    }
    let mut entries = Vec::new();
    for name in names {
        let full = join_path(path, name);
        let bytes = match session.as_ref() {
            FileSession::Sftp { sftp, .. } => sftp.read_all(&full, max_bytes).await.map_err(|err| format!("Failed to download {full}: {}", err.message))?,
            FileSession::Ftp { config } => {
                let mut ftp = ftp_connect(config).await?;
                let b = ftp.read_file(&full).await.map_err(|err| format!("Failed to download {full}: {}", err.message))?;
                ftp.quit().await;
                b
            }
            FileSession::Smb { config } => {
                let mut smb = yaet_connectors::SmbSession::connect(config).await.map_err(|e| format!("Failed to download {full}: {}: {}", e.code, e.message))?;
                let b = smb.read_file(&full).await.map_err(|e| format!("Failed to download {full}: {}: {}", e.code, e.message))?;
                smb.disconnect().await;
                b
            }
        };
        entries.push((name.clone(), bytes));
    }
    let zip = build_zip(&entries);
    Ok(json!({
        "filename": "download.zip",
        "mime": "application/zip",
        "data": base64::engine::general_purpose::STANDARD.encode(zip),
    }))
}
