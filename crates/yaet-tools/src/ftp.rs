//! FTP/FTPS file operations (agent tools), mirroring v1 builtin-ai `ftp_*` handlers.

use serde_json::{json, Value};
use yaet_connectors::{FtpConfig, FtpSession};

use crate::context::{resolve_agent_ftp_profile_config, ResolvedFtpConfig, ToolContext};
use crate::error::ToolError;

fn ftp_config(cfg: &ResolvedFtpConfig) -> FtpConfig {
    FtpConfig {
        host: cfg.host.clone(),
        port: cfg.port as u16,
        username: cfg.username.clone(),
        password: cfg.password.clone(),
        secured: cfg.secured,
    }
}

fn ok_files(files: Vec<Value>) -> Value {
    json!({ "files": files })
}

fn file_item(name: &str, is_dir: bool, size: u64, modified_ms: Option<i64>) -> Value {
    json!({
        "name": name,
        "type": if is_dir { "folder" } else { "file" },
        "isFile": !is_dir,
        "size": size,
        "dateModified": modified_ms.map(|ms| {
            // v1 returns JS Date-ish string; ISO is readable and stable.
            chrono_like(ms)
        }),
    })
}

fn chrono_like(ms: i64) -> String {
    // Minimal ISO-8601 UTC without pulling chrono.
    let secs = ms.div_euclid(1000);
    let rem_ms = ms.rem_euclid(1000) as u32;
    // days since epoch
    let days = secs.div_euclid(86400);
    let sod = secs.rem_euclid(86400) as u32;
    let (year, month, day) = civil_from_days(days);
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{rem_ms:03}Z")
}

fn civil_from_days(days_since_epoch: i64) -> (i64, i64, i64) {
    // Algorithm from Howard Hinnant (public domain).
    let z = days_since_epoch + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as i64;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as i64;
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m, d)
}

fn join_raw(parent: &str, name: &str) -> String {
    // v1 semantics: delete/rename do `${pathParam}${name}` (raw concatenation).
    format!("{parent}{name}")
}

fn parent_dir(path: &str) -> String {
    let p = path.trim_end_matches('/');
    match p.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => p[..=i].to_string(),
    }
}

fn base_name(path: &str) -> String {
    let p = path.trim_end_matches('/');
    match p.rfind('/') {
        Some(i) => p[i + 1..].to_string(),
        None => p.to_string(),
    }
}

fn split_name(name: &str) -> (String, String) {
    match name.rfind('.') {
        Some(i) if i > 0 => (name[..i].to_string(), name[i..].to_string()),
        _ => (name.to_string(), String::new()),
    }
}

async fn avoid_duplicate_name(session: &mut FtpSession, target: &str) -> Result<String, ToolError> {
    let dir = parent_dir(target);
    let name = base_name(target);
    let exists = session
        .exists(&dir, &name)
        .await
        .map_err(|e| ToolError::new(e.code, e.message))?;
    if !exists {
        return Ok(target.to_string());
    }
    let (base, ext) = split_name(&name);
    for idx in 1..10_000u32 {
        let candidate_name = format!("{base}_{idx}{ext}");
        let candidate = if dir == "/" { format!("/{candidate_name}") } else { format!("{dir}{candidate_name}") };
        let exists = session
            .exists(&dir, &candidate_name)
            .await
            .map_err(|e| ToolError::new(e.code, e.message))?;
        if !exists {
            return Ok(candidate);
        }
    }
    Ok(format!("{target}.copy"))
}

fn list_to_json(entries: Vec<yaet_connectors::FtpEntry>) -> Vec<Value> {
    entries
        .into_iter()
        .filter(|e| e.name != "." && e.name != "..")
        .map(|e| file_item(&e.name, e.is_directory, e.size, e.modified_ms))
        .collect()
}

pub async fn ftp_list_files(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let resolved = resolve_agent_ftp_profile_config(args, ctx)?;
    let path = args.get("path").and_then(Value::as_str).unwrap_or("/");
    let mut session = FtpSession::connect(&ftp_config(&resolved))
        .await
        .map_err(|e| ToolError::new(e.code, e.message))?;
    let entries = session
        .list(path)
        .await
        .map_err(|e| ToolError::new(e.code, e.message))?;
    let files = list_to_json(entries);
    session.quit().await;
    Ok(ok_files(files))
}

pub async fn ftp_read_file(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let resolved = resolve_agent_ftp_profile_config(args, ctx)?;
    let path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| ToolError::new("MISSING_PATH", "Missing path"))?;
    let max_bytes = args
        .get("maxBytes")
        .and_then(Value::as_u64)
        .unwrap_or(256 * 1024) as usize;
    let mut session = FtpSession::connect(&ftp_config(&resolved))
        .await
        .map_err(|e| ToolError::new(e.code, e.message))?;
    let bytes = session
        .read_file(path)
        .await
        .map_err(|e| ToolError::new(e.code, e.message))?;
    session.quit().await;
    let total = bytes.len();
    let truncated = total > max_bytes;
    let slice = if truncated { &bytes[..max_bytes] } else { &bytes[..] };
    let content = String::from_utf8_lossy(slice).into_owned();
    Ok(json!({
        "content": content,
        "truncated": truncated,
        "totalBytes": total,
        "path": path,
    }))
}

pub async fn ftp_write_file(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let resolved = resolve_agent_ftp_profile_config(args, ctx)?;
    let path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| ToolError::new("MISSING_PATH", "Missing path"))?;
    let content = args
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or("");
    let overwrite = args.get("overwrite").and_then(Value::as_bool).unwrap_or(true);
    let mut session = FtpSession::connect(&ftp_config(&resolved))
        .await
        .map_err(|e| ToolError::new(e.code, e.message))?;
    let mut target = path.to_string();
    if !overwrite {
        target = avoid_duplicate_name(&mut session, path).await?;
    }
    session
        .write_file(&target, content.as_bytes())
        .await
        .map_err(|e| ToolError::new(e.code, e.message))?;
    session.quit().await;
    Ok(json!({ "path": target, "ok": true }))
}

pub async fn ftp_delete_files(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let resolved = resolve_agent_ftp_profile_config(args, ctx)?;
    let path_param = args.get("path").and_then(Value::as_str).unwrap_or("/");
    let items = args.get("items").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut session = FtpSession::connect(&ftp_config(&resolved))
        .await
        .map_err(|e| ToolError::new(e.code, e.message))?;
    for item in &items {
        let name = item.get("name").and_then(Value::as_str).unwrap_or("");
        if name.is_empty() { continue; }
        let abs = join_raw(path_param, name);
        let is_folder = item.get("type").and_then(Value::as_str) == Some("folder");
        let res = if is_folder {
            session.remove_dir(&abs).await
        } else {
            session.remove_file(&abs).await
        };
        res.map_err(|e| ToolError::new(e.code, e.message))?;
    }
    let entries = session.list(path_param).await.map_err(|e| ToolError::new(e.code, e.message))?;
    let files = list_to_json(entries);
    session.quit().await;
    Ok(ok_files(files))
}

pub async fn ftp_rename_file(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let resolved = resolve_agent_ftp_profile_config(args, ctx)?;
    let path_param = args.get("path").and_then(Value::as_str).unwrap_or("");
    let name = args.get("name").and_then(Value::as_str).unwrap_or("");
    let new_name = args.get("newName").and_then(Value::as_str).unwrap_or("");
    let mut session = FtpSession::connect(&ftp_config(&resolved))
        .await
        .map_err(|e| ToolError::new(e.code, e.message))?;
    session
        .rename(&join_raw(path_param, name), &join_raw(path_param, new_name))
        .await
        .map_err(|e| ToolError::new(e.code, e.message))?;
    let entries = session.list(path_param).await.map_err(|e| ToolError::new(e.code, e.message))?;
    let files = list_to_json(entries);
    session.quit().await;
    Ok(ok_files(files))
}

pub async fn ftp_copy_files(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let resolved = resolve_agent_ftp_profile_config(args, ctx)?;
    let path_param = args.get("path").and_then(Value::as_str).unwrap_or("");
    let target_path = args.get("targetPath").and_then(Value::as_str).unwrap_or("");
    let names = args.get("names").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut session = FtpSession::connect(&ftp_config(&resolved))
        .await
        .map_err(|e| ToolError::new(e.code, e.message))?;
    for name_val in &names {
        let Some(name) = name_val.as_str() else { continue };
        let src = join_raw(path_param, name);
        let dst = avoid_duplicate_name(&mut session, &join_raw(target_path, name)).await?;
        let bytes = session.read_file(&src).await.map_err(|e| ToolError::new(e.code, e.message))?;
        session.write_file(&dst, &bytes).await.map_err(|e| ToolError::new(e.code, e.message))?;
    }
    let entries = session.list(target_path).await.map_err(|e| ToolError::new(e.code, e.message))?;
    let files = list_to_json(entries);
    session.quit().await;
    Ok(ok_files(files))
}

pub async fn ftp_move_files(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let resolved = resolve_agent_ftp_profile_config(args, ctx)?;
    let path_param = args.get("path").and_then(Value::as_str).unwrap_or("");
    let target_path = args.get("targetPath").and_then(Value::as_str).unwrap_or("");
    let names = args.get("names").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut session = FtpSession::connect(&ftp_config(&resolved))
        .await
        .map_err(|e| ToolError::new(e.code, e.message))?;
    for name_val in &names {
        let Some(name) = name_val.as_str() else { continue };
        let src = join_raw(path_param, name);
        let dst = avoid_duplicate_name(&mut session, &join_raw(target_path, name)).await?;
        let rename_res = session.rename(&src, &dst).await;
        if rename_res.is_err() {
            let bytes = session.read_file(&src).await.map_err(|e| ToolError::new(e.code, e.message))?;
            session.write_file(&dst, &bytes).await.map_err(|e| ToolError::new(e.code, e.message))?;
            session.remove_file(&src).await.map_err(|e| ToolError::new(e.code, e.message))?;
        }
    }
    let entries = session.list(target_path).await.map_err(|e| ToolError::new(e.code, e.message))?;
    let files = list_to_json(entries);
    session.quit().await;
    Ok(ok_files(files))
}

pub async fn ftp_create_folder(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let resolved = resolve_agent_ftp_profile_config(args, ctx)?;
    let path_param = args.get("path").and_then(Value::as_str).unwrap_or("");
    let name = args.get("name").and_then(Value::as_str).unwrap_or("");
    let new_path = join_raw(path_param, name);
    let mut session = FtpSession::connect(&ftp_config(&resolved))
        .await
        .map_err(|e| ToolError::new(e.code, e.message))?;
    let dir = parent_dir(&new_path);
    let base = base_name(&new_path);
    if session.exists(&dir, &base).await.map_err(|e| ToolError::new(e.code, e.message))? {
        session.quit().await;
        return Ok(json!({
            "cwd": { "name": new_path, "type": "folder" },
            "files": [],
            "error": { "code": 416, "message": "folder already exists" }
        }));
    }
    session.mkdir(&new_path).await.map_err(|e| ToolError::new(e.code, e.message))?;
    let entries = session.list(&new_path).await.map_err(|e| ToolError::new(e.code, e.message))?;
    let files = list_to_json(entries);
    session.quit().await;
    Ok(json!({ "cwd": { "name": new_path, "type": "folder" }, "files": files }))
}

pub async fn ftp_search_files(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let resolved = resolve_agent_ftp_profile_config(args, ctx)?;
    let path = args.get("path").and_then(Value::as_str).unwrap_or("/");
    let needle = args.get("searchString").and_then(Value::as_str).unwrap_or("");
    let case_sensitive = args.get("caseSensitive").and_then(Value::as_bool).unwrap_or(false);
    let show_hidden = args.get("showHiddenItems").and_then(Value::as_bool).unwrap_or(false);
    let mut session = FtpSession::connect(&ftp_config(&resolved))
        .await
        .map_err(|e| ToolError::new(e.code, e.message))?;
    let entries = session.list(path).await.map_err(|e| ToolError::new(e.code, e.message))?;
    session.quit().await;
    // wildcard * support like v1 (escape regex then replace \* with .*)
    let pattern = regex_like(needle, case_sensitive);
    let files: Vec<Value> = entries
        .into_iter()
        .filter(|e| {
            let hidden = e.name.starts_with('.');
            if !show_hidden && hidden { return false; }
            pattern_matches(&pattern, &e.name, case_sensitive)
        })
        .map(|e| json!({
            "name": e.name,
            "type": if e.is_directory { "folder" } else { "file" },
            "size": e.size,
            "modifyTime": e.modified_ms.map(chrono_like),
        }))
        .collect();
    Ok(ok_files(files))
}

fn regex_like(needle: &str, case_sensitive: bool) -> String {
    // very small wildcard matcher: only '*' supported like v1.
    let mut out = String::new();
    for ch in needle.chars() {
        match ch {
            '*' => out.push_str(".*"),
            '.' | '+' | '?' | '^' | '$' | '{' | '}' | '(' | ')' | '|' | '[' | ']' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    if case_sensitive { out } else { out }
}

fn pattern_matches(pattern: &str, name: &str, case_sensitive: bool) -> bool {
    // Simple contains/wildcard match without regex crate. Handles '*' only.
    if pattern.is_empty() { return true; }
    if !pattern.contains(".*") {
        let hay = if case_sensitive { name.to_string() } else { name.to_lowercase() };
        let nee = if case_sensitive { pattern.to_string() } else { pattern.to_lowercase() };
        return hay.contains(&nee);
    }
    // split by .* and ensure ordered containment
    let parts: Vec<&str> = pattern.split(".*").collect();
    let hay = if case_sensitive { name.to_string() } else { name.to_lowercase() };
    let mut pos = 0usize;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() { continue; }
        let nee = if case_sensitive { (*part).to_string() } else { part.to_lowercase() };
        if let Some(found) = hay[pos..].find(&nee) {
            if i == 0 && !pattern.starts_with(".*") && found != 0 {
                return false;
            }
            pos += found + nee.len();
        } else {
            return false;
        }
    }
    if !pattern.ends_with(".*") {
        if let Some(last) = parts.last().filter(|s| !s.is_empty()) {
            let nee = if case_sensitive { (*last).to_string() } else { last.to_lowercase() };
            return hay.ends_with(&nee);
        }
    }
    true
}

pub async fn ftp_download_file(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    // agent-facing: return bytes as base64 for a single file (UI uses separate endpoint).
    let resolved = resolve_agent_ftp_profile_config(args, ctx)?;
    let path = args.get("path").and_then(Value::as_str).ok_or_else(|| ToolError::new("MISSING_PATH", "Missing path"))?;
    let mut session = FtpSession::connect(&ftp_config(&resolved)).await.map_err(|e| ToolError::new(e.code, e.message))?;
    let bytes = session.read_file(path).await.map_err(|e| ToolError::new(e.code, e.message))?;
    session.quit().await;
    use base64::Engine;
    Ok(json!({
        "filename": base_name(path),
        "dataBase64": base64::engine::general_purpose::STANDARD.encode(bytes),
        "mime": "application/octet-stream",
    }))
}
