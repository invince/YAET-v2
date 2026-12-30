//! SMB/Samba file operations (agent tools), mirroring v1 builtin-ai `samba_*` handlers.

use serde_json::{json, Value};
use yaet_connectors::{SmbConfig, SmbSession};

use crate::context::{resolve_agent_samba_profile_config, ResolvedSambaConfig, ToolContext};
use crate::error::ToolError;

fn cfg(resolved: &ResolvedSambaConfig) -> SmbConfig {
    SmbConfig {
        host: resolved.host.clone(),
        port: resolved.port as u16,
        share: resolved.share.clone(),
        username: resolved.username.clone(),
        password: resolved.password.clone(),
        domain: resolved.domain.clone(),
    }
}

fn file_item(name: &str, is_dir: bool, size: u64, modified_ms: Option<i64>) -> Value {
    json!({ "name": name, "type": if is_dir { "folder" } else { "file" }, "isFile": !is_dir, "size": size, "dateModified": modified_ms })
}

fn list_to_json(entries: Vec<yaet_connectors::SmbEntry>) -> Vec<Value> {
    entries.into_iter().filter(|e| e.name != "." && e.name != "..").map(|e| file_item(&e.name, e.is_directory, e.size, e.modified_ms)).collect()
}

fn normalize(path: &str) -> String {
    let p = path.trim().replace('\\', "/");
    let p = p.trim_start_matches('/').trim_end_matches('/').to_string();
    if p == "." { String::new() } else { p }
}
fn join(dir: &str, name: &str) -> String {
    let dir = normalize(dir);
    let name = name.trim_matches('/').trim_matches('\\');
    if dir.is_empty() { name.to_string() } else { format!("{dir}/{name}") }
}
fn parent_dir(path: &str) -> String {
    let p = normalize(path);
    match p.rfind('/') { Some(i) => p[..i].to_string(), None => String::new() }
}
fn base_name(path: &str) -> String {
    let p = normalize(path);
    match p.rfind('/') { Some(i) => p[i+1..].to_string(), None => p }
}
fn split_name(name: &str) -> (String,String) {
    match name.rfind('.') { Some(i) if i>0 => (name[..i].to_string(), name[i..].to_string()), _ => (name.to_string(), String::new()) }
}

async fn avoid_duplicate(session: &mut SmbSession, path: &str) -> Result<String, ToolError> {
    let path = normalize(path);
    if !session.exists(&path).await.map_err(|e| ToolError::new(e.code,e.message))? { return Ok(path); }
    let dir = parent_dir(&path); let name = base_name(&path); let (stem,ext)=split_name(&name);
    for idx in 1..10_000u32 { let cand = join(&dir, &format!("{stem}_{idx}{ext}")); if !session.exists(&cand).await.map_err(|e| ToolError::new(e.code,e.message))? { return Ok(cand);} }
    Ok(format!("{path}.copy"))
}

async fn connect(ctx:&ToolContext, args:&Value) -> Result<(SmbSession, ResolvedSambaConfig), ToolError> {
    let resolved = resolve_agent_samba_profile_config(args, ctx)?;
    let session = SmbSession::connect(&cfg(&resolved)).await.map_err(|e| ToolError::new(e.code,e.message))?;
    Ok((session, resolved))
}

pub async fn samba_list_files(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let (mut s, _) = connect(ctx,args).await?;
    let path = normalize(args.get("path").and_then(Value::as_str).unwrap_or(""));
    let entries = s.list(&path).await.map_err(|e| ToolError::new(e.code,e.message))?;
    s.disconnect().await;
    Ok(json!({"files": list_to_json(entries)}))
}
pub async fn samba_read_file(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let (mut s, _) = connect(ctx,args).await?;
    let path = normalize(args.get("path").and_then(Value::as_str).ok_or_else(|| ToolError::new("MISSING_PATH","Missing path"))?);
    let max_bytes = args.get("maxBytes").and_then(Value::as_u64).unwrap_or(256*1024) as usize;
    let bytes = s.read_file(&path).await.map_err(|e| ToolError::new(e.code,e.message))?;
    s.disconnect().await;
    let total = bytes.len(); let truncated = total>max_bytes; let slice = if truncated { &bytes[..max_bytes] } else { &bytes[..] };
    Ok(json!({"content": String::from_utf8_lossy(slice).into_owned(), "truncated": truncated, "totalBytes": total, "path": path}))
}
pub async fn samba_write_file(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let (mut s, _) = connect(ctx,args).await?;
    let path = normalize(args.get("path").and_then(Value::as_str).ok_or_else(|| ToolError::new("MISSING_PATH","Missing path"))?);
    let content = args.get("content").and_then(Value::as_str).unwrap_or("");
    let overwrite = args.get("overwrite").and_then(Value::as_bool).unwrap_or(true);
    let mut target = path.clone();
    if !overwrite { target = avoid_duplicate(&mut s, &path).await?; }
    s.write_file(&target, content.as_bytes()).await.map_err(|e| ToolError::new(e.code,e.message))?;
    s.disconnect().await;
    Ok(json!({"path": target, "ok": true}))
}
pub async fn samba_delete_files(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let (mut s, _) = connect(ctx,args).await?;
    let path = normalize(args.get("path").and_then(Value::as_str).unwrap_or(""));
    let items = args.get("items").and_then(Value::as_array).cloned().unwrap_or_default();
    for item in &items {
        let name = item.get("name").and_then(Value::as_str).unwrap_or(""); if name.is_empty(){continue;}
        let abs = join(&path,name);
        let is_folder = item.get("type").and_then(Value::as_str)==Some("folder");
        if is_folder { s.remove_any_recursive(&abs).await.map_err(|e| ToolError::new(e.code,e.message))?; }
        else { s.delete_file(&abs).await.map_err(|e| ToolError::new(e.code,e.message))?; }
    }
    let entries = s.list(&path).await.map_err(|e| ToolError::new(e.code,e.message))?; s.disconnect().await;
    Ok(json!({"files": list_to_json(entries)}))
}
pub async fn samba_rename_file(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let (mut s, _) = connect(ctx,args).await?;
    let path = normalize(args.get("path").and_then(Value::as_str).unwrap_or(""));
    let name = args.get("name").and_then(Value::as_str).unwrap_or("");
    let new_name = args.get("newName").and_then(Value::as_str).unwrap_or("");
    s.rename(&join(&path,name), &join(&path,new_name)).await.map_err(|e| ToolError::new(e.code,e.message))?;
    let entries = s.list(&path).await.map_err(|e| ToolError::new(e.code,e.message))?; s.disconnect().await;
    Ok(json!({"files": list_to_json(entries)}))
}
pub async fn samba_copy_files(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let (mut s, _) = connect(ctx,args).await?;
    let path = normalize(args.get("path").and_then(Value::as_str).unwrap_or(""));
    let target = normalize(args.get("targetPath").and_then(Value::as_str).unwrap_or(""));
    let names = args.get("names").and_then(Value::as_array).cloned().unwrap_or_default();
    for n in &names { let Some(name)=n.as_str() else {continue;}; let src=join(&path,name); let dst=avoid_duplicate(&mut s,&join(&target,name)).await?; s.copy_any_recursive(&src,&dst).await.map_err(|e| ToolError::new(e.code,e.message))?; }
    let entries = s.list(&target).await.map_err(|e| ToolError::new(e.code,e.message))?; s.disconnect().await;
    Ok(json!({"files": list_to_json(entries)}))
}
pub async fn samba_move_files(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let (mut s, _) = connect(ctx,args).await?;
    let path = normalize(args.get("path").and_then(Value::as_str).unwrap_or(""));
    let target = normalize(args.get("targetPath").and_then(Value::as_str).unwrap_or(""));
    let names = args.get("names").and_then(Value::as_array).cloned().unwrap_or_default();
    for n in &names { let Some(name)=n.as_str() else {continue;}; let src=join(&path,name); let dst=avoid_duplicate(&mut s,&join(&target,name)).await?;
        if s.rename(&src,&dst).await.is_err() { s.copy_any_recursive(&src,&dst).await.map_err(|e| ToolError::new(e.code,e.message))?; s.remove_any_recursive(&src).await.map_err(|e| ToolError::new(e.code,e.message))?; }
    }
    let entries = s.list(&target).await.map_err(|e| ToolError::new(e.code,e.message))?; s.disconnect().await;
    Ok(json!({"files": list_to_json(entries)}))
}
pub async fn samba_create_folder(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let (mut s, _) = connect(ctx,args).await?;
    let path = normalize(args.get("path").and_then(Value::as_str).unwrap_or(""));
    let name = args.get("name").and_then(Value::as_str).unwrap_or("");
    let new_path = join(&path,name);
    if s.exists(&new_path).await.map_err(|e| ToolError::new(e.code,e.message))? { s.disconnect().await; return Ok(json!({"cwd":{"name":new_path,"type":"folder"},"files":[],"error":{"code":416,"message":"folder already exists"}})); }
    s.mkdir(&new_path).await.map_err(|e| ToolError::new(e.code,e.message))?;
    let entries = s.list(&new_path).await.map_err(|e| ToolError::new(e.code,e.message))?; s.disconnect().await;
    Ok(json!({"cwd":{"name":new_path,"type":"folder"}, "files": list_to_json(entries)}))
}
pub async fn samba_search_files(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let (mut s, _) = connect(ctx,args).await?;
    let path = normalize(args.get("path").and_then(Value::as_str).unwrap_or(""));
    let needle = args.get("searchString").and_then(Value::as_str).unwrap_or("");
    let case_sensitive = args.get("caseSensitive").and_then(Value::as_bool).unwrap_or(false);
    let show_hidden = args.get("showHiddenItems").and_then(Value::as_bool).unwrap_or(false);
    let entries = s.list(&path).await.map_err(|e| ToolError::new(e.code,e.message))?; s.disconnect().await;
    let hay_needle = if case_sensitive { needle.to_string() } else { needle.to_lowercase() };
    let files: Vec<Value> = entries.into_iter().filter(|e| {
        if !show_hidden && e.name.starts_with('.') { return false; }
        let hay = if case_sensitive { e.name.clone() } else { e.name.to_lowercase() };
        if hay_needle.contains('*') { wildcard_match(&hay, &hay_needle) } else { hay.contains(&hay_needle) }
    }).map(|e| json!({"name": e.name, "type": if e.is_directory {"folder"} else {"file"}, "size": e.size, "modifyTime": e.modified_ms})).collect();
    Ok(json!({"files": files}))
}
fn wildcard_match(hay:&str, pat:&str) -> bool {
    // only * wildcard
    let parts: Vec<&str> = pat.split('*').collect();
    if parts.len()==1 { return hay.contains(pat); }
    let mut pos=0usize;
    for (i,part) in parts.iter().enumerate() { if part.is_empty(){continue;} if let Some(found)=hay[pos..].find(part) { if i==0 && !pat.starts_with('*') && found!=0 {return false;} pos += found+part.len(); } else {return false;} }
    if !pat.ends_with('*') { if let Some(last)=parts.last().filter(|p|!p.is_empty()) { return hay.ends_with(last); } }
    true
}
pub async fn samba_download_file(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let (mut s, _) = connect(ctx,args).await?;
    let path = normalize(args.get("path").and_then(Value::as_str).ok_or_else(|| ToolError::new("MISSING_PATH","Missing path"))?);
    let bytes = s.read_file(&path).await.map_err(|e| ToolError::new(e.code,e.message))?; s.disconnect().await;
    use base64::Engine;
    Ok(json!({"filename": base_name(&path), "dataBase64": base64::engine::general_purpose::STANDARD.encode(bytes), "mime": "application/octet-stream"}))
}
