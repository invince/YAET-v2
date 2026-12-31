use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use yaet_connectors::{
    build_sudo_command, run_pooled, HostKeyProbe, RemoteMetadata, SftpClient, SshClient, SshConfig,
    SshConnection, SshError,
};
use yaet_core::{HostKeyStatus, KnownHosts};

use crate::context::{ResolvedSshConfig, ToolContext};
use crate::error::ToolError;

const SAFE_CHMOD_MODES: &[&str] = &[
    "400", "444", "500", "550", "555", "600", "640", "644", "660", "664", "700", "750", "755",
    "770", "775",
];

fn ssh_client(ctx: &ToolContext, config: &ResolvedSshConfig) -> SshClient {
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
    SshClient::new(ssh_config, KnownHosts::new(&ctx.config_dir))
}

fn failure_envelope(error: &SshError) -> Value {
    json!({
        "ok": false,
        "exitCode": Value::Null,
        "stdout": "",
        "stderr": error.message,
        "truncated": false,
        "totalBytes": 0,
        "error": error.message,
        "code": error.code,
    })
}

fn timeout_seconds(args: &Value, default: f64) -> f64 {
    args.get("timeoutSeconds")
        .and_then(Value::as_f64)
        .filter(|value| value.is_finite() && *value > 0.0)
        .unwrap_or(default)
        .max(1.0)
}

fn timeout_message(seconds: f64) -> String {
    if seconds.fract() == 0.0 {
        format!(
            "Command timed out after {}s and was terminated",
            seconds as i64
        )
    } else {
        format!("Command timed out after {seconds}s and was terminated")
    }
}

fn trim_truncated_text(bytes: &[u8], limit: usize) -> (String, bool, usize) {
    let total = bytes.len();
    let capped = total > limit;
    let slice = if capped { &bytes[..limit] } else { bytes };
    let mut end = slice.len();
    let mut text = String::from_utf8_lossy(slice).into_owned();
    while end > 0 && text.ends_with('\u{FFFD}') {
        end -= 1;
        text = String::from_utf8_lossy(&slice[..end]).into_owned();
    }
    (text, capped, total)
}

fn build_exec_envelope(output: yaet_connectors::ExecOutput, cap: usize, capture: &str) -> Value {
    let stdout_total = output.stdout.total_bytes;
    let stderr_total = output.stderr.total_bytes;
    let (stdout, out_capped, _) = trim_truncated_text(&output.stdout.data, cap);
    let (stderr, err_capped, _) = trim_truncated_text(&output.stderr.data, cap);
    let truncated = out_capped || err_capped;
    let total_bytes = stdout_total + stderr_total;
    let mut value = json!({
        "ok": true,
        "exitCode": output.exit_code,
        "stdout": stdout,
        "stderr": stderr,
        "truncated": truncated,
        "totalBytes": total_bytes,
    });
    if truncated {
        value["hint"] = json!(
            "Output capped at the per-stream byte limit. Narrow the command (grep/tail) or redirect output to a file."
        );
    }
    if capture == "disk" {
        if let Ok(output_id) = crate::local::write_spill(&output.stdout.data, &output.stderr.data) {
            let file_bytes = output.stdout.data.len() + output.stderr.data.len();
            value["outputId"] = json!(output_id);
            value["spillBytes"] = json!(file_bytes);
            value["hint"] = json!(format!(
                "Full output was spilled to disk ({file_bytes} bytes). Page it with exec_read({{ outputId: \"{output_id}\", offset, limitBytes }})."
            ));
        }
    }
    value
}

fn is_sudo_password_required(stderr: &str) -> bool {
    let lower = stderr.to_lowercase();
    lower.contains("sudo:")
        && (lower.contains("password")
            || lower.contains("tty")
            || lower.contains("terminal")
            || lower.contains("askpass"))
}

pub async fn ssh_execute(
    ctx: &ToolContext,
    config: &ResolvedSshConfig,
    args: &Value,
) -> Result<Value, ToolError> {
    let command = args.get("command").and_then(Value::as_str).unwrap_or("");
    if command.is_empty() {
        return Err(ToolError::new("MISSING_COMMAND", "Missing command"));
    }
    let timeout_secs = timeout_seconds(args, 30.0);
    let capture = args
        .get("capture")
        .and_then(Value::as_str)
        .unwrap_or("truncate");
    let cap = ctx.effective_max_output_bytes();
    let connector_cap = if capture == "disk" {
        cap.max(32 * 1024 * 1024)
    } else {
        cap
    };
    let client = ssh_client(ctx, config);
    let command = command.to_string();
    let timeout_duration = Duration::from_secs_f64(timeout_secs);
    let result = run_pooled(&ctx.ssh_pool(), &client, |connection| {
        let command = command.clone();
        async move {
            connection
                .exec_with(&command, timeout_duration, connector_cap)
                .await
        }
    })
    .await;
    match result {
        Err(err) if err.code == "TIMEOUT" => Ok(json!({
            "ok": false,
            "exitCode": Value::Null,
            "stdout": "",
            "stderr": timeout_message(timeout_secs),
            "truncated": false,
            "totalBytes": 0,
            "error": timeout_message(timeout_secs),
            "code": "TIMEOUT",
            "hint": "Partial output up to the moment of the kill is included. Raise timeoutSeconds for long commands, or use exec_detach for background work.",
        })),
        Err(err) => Ok(failure_envelope(&err)),
        Ok(output) => Ok(build_exec_envelope(output, cap, capture)),
    }
}

pub async fn ssh_sudo_execute(
    ctx: &ToolContext,
    config: &ResolvedSshConfig,
    args: &Value,
) -> Result<Value, ToolError> {
    let command = args.get("command").and_then(Value::as_str).unwrap_or("");
    if command.is_empty() {
        return Err(ToolError::new("MISSING_COMMAND", "Missing command"));
    }
    let timeout_secs = timeout_seconds(args, 30.0);
    let capture = args
        .get("capture")
        .and_then(Value::as_str)
        .unwrap_or("truncate");
    let cap = ctx.effective_max_output_bytes();
    let connector_cap = if capture == "disk" {
        cap.max(32 * 1024 * 1024)
    } else {
        cap
    };
    let client = ssh_client(ctx, config);
    let sudo_command = build_sudo_command(command, config.password.as_deref());
    let timeout_duration = Duration::from_secs_f64(timeout_secs);
    let result = run_pooled(&ctx.ssh_pool(), &client, |connection| {
        let sudo_command = sudo_command.clone();
        async move {
            connection
                .exec_with(&sudo_command, timeout_duration, connector_cap)
                .await
        }
    })
    .await;
    match result {
        Err(err) if err.code == "TIMEOUT" => Ok(json!({
            "ok": false,
            "exitCode": Value::Null,
            "stdout": "",
            "stderr": timeout_message(timeout_secs),
            "truncated": false,
            "totalBytes": 0,
            "error": timeout_message(timeout_secs),
            "code": "TIMEOUT",
            "hint": "Partial output up to the moment of the kill is included. Raise timeoutSeconds for long commands, or use exec_detach for background work.",
        })),
        Err(err) => Ok(failure_envelope(&err)),
        Ok(output) => {
            let mut envelope = build_exec_envelope(output, cap, capture);
            let stderr = envelope
                .get("stderr")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let non_zero = envelope
                .get("exitCode")
                .and_then(Value::as_i64)
                .map(|code| code != 0)
                .unwrap_or(true);
            if config
                .password
                .as_deref()
                .map_or(true, |password| password.is_empty())
                && non_zero
                && is_sudo_password_required(&stderr)
            {
                let message = format!(
                    "Profile '{}' has no stored password for sudo",
                    config.label()
                );
                envelope["ok"] = json!(false);
                envelope["code"] = json!("SUDO_PASSWORD_MISSING");
                envelope["error"] = json!(message);
                envelope["hint"] = json!(
                    "NOPASSWD sudo works without a stored password. Otherwise configure the YAET profile with a login password that is also valid for sudo."
                );
            }
            Ok(envelope)
        }
    }
}

pub fn normalize_remote_path(input: &str) -> String {
    if input.is_empty() {
        return "/".to_string();
    }
    let absolute = input.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for segment in input.split('/') {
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
            "/".to_string()
        } else {
            format!("/{}", out.join("/"))
        }
    } else if out.is_empty() {
        ".".to_string()
    } else {
        out.join("/")
    }
}

pub fn remote_parent_dir(input: &str) -> String {
    let normalized = normalize_remote_path(input);
    if normalized == "/" {
        return "/".to_string();
    }
    let absolute = normalized.starts_with('/');
    let mut segments: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
    segments.pop();
    if absolute {
        if segments.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", segments.join("/"))
        }
    } else if segments.is_empty() {
        ".".to_string()
    } else {
        segments.join("/")
    }
}

pub fn remote_base_name(input: &str) -> String {
    normalize_remote_path(input)
        .split('/')
        .filter(|s| !s.is_empty())
        .next_back()
        .unwrap_or("")
        .to_string()
}

fn join_remote(dir: &str, name: &str) -> String {
    let base = name.trim_start_matches('/');
    if base.is_empty() {
        return normalize_remote_path(dir);
    }
    let dir = normalize_remote_path(dir);
    if dir == "/" {
        format!("/{base}")
    } else if dir == "." {
        base.to_string()
    } else {
        format!("{dir}/{base}")
    }
}

fn sftp_failure(code: &str, message: impl Into<String>, extra: Value) -> Value {
    let mut value = json!({
        "ok": false,
        "code": code,
        "error": message.into(),
    });
    if let (Some(dst), Some(extra_obj)) = (value.as_object_mut(), extra.as_object()) {
        for (key, val) in extra_obj {
            dst.insert(key.clone(), val.clone());
        }
    }
    value
}

fn required_absolute_path(value: Option<&Value>) -> Result<String, Value> {
    let Some(raw) = value.and_then(Value::as_str).filter(|s| !s.is_empty()) else {
        return Err(sftp_failure(
            "PATH_REQUIRED",
            "A remote path is required",
            json!({}),
        ));
    };
    let normalized = normalize_remote_path(raw);
    if !normalized.starts_with('/') {
        return Err(sftp_failure(
            "PATH_NOT_ABSOLUTE",
            format!("Remote path '{normalized}' must start with /"),
            json!({
                "path": normalized,
                "hint": "Pass an absolute remote path such as /tmp/file.txt.",
            }),
        ));
    }
    Ok(normalized)
}

fn entry_from_metadata(path: &str, metadata: &RemoteMetadata) -> Value {
    json!({
        "path": path,
        "parent": remote_parent_dir(path),
        "name": remote_base_name(path),
        "type": if metadata.is_directory { "directory" } else { "file" },
        "size": metadata.size,
        "mode": metadata.mode,
        "modifyTime": metadata.mtime.unwrap_or(0),
        "isDirectory": metadata.is_directory,
        "isFile": metadata.is_file && !metadata.is_directory,
        "isSymbolicLink": metadata.is_symlink,
    })
}

fn normalize_chmod_mode(value: Option<&Value>) -> Result<(String, u32), Value> {
    let raw = value.and_then(Value::as_str).unwrap_or("").trim();
    let raw = raw
        .strip_prefix("0o")
        .or_else(|| raw.strip_prefix("0O"))
        .unwrap_or(raw);
    if raw.len() < 3 || raw.len() > 4 || !raw.chars().all(|c| ('0'..='7').contains(&c)) {
        return Err(sftp_failure(
            "CHMOD_MODE_INVALID",
            "Mode must be a 3-4 digit octal permission such as '644' or '0755'",
            json!({}),
        ));
    }
    let decimal = u32::from_str_radix(raw, 8).unwrap_or(0);
    let mode = format!("{decimal:o}");
    if !SAFE_CHMOD_MODES.contains(&mode.as_str()) {
        return Err(sftp_failure(
            "CHMOD_MODE_NOT_ALLOWED",
            format!("Mode '{mode}' is not in the safe chmod whitelist"),
            json!({
                "mode": mode,
                "allowed": SAFE_CHMOD_MODES,
                "hint": "Use conservative file/dir modes such as 600, 644, 700, or 755. Avoid world-writable modes like 666 or 777.",
            }),
        ));
    }
    Ok((mode, decimal))
}

async fn open_sftp(
    ctx: &ToolContext,
    config: &ResolvedSshConfig,
) -> Result<(SshConnection, SftpClient), SshError> {
    let client = ssh_client(ctx, config);
    let connection = client.connect().await?;
    let sftp = match connection.open_sftp().await {
        Ok(sftp) => sftp,
        Err(err) => {
            connection.close().await;
            return Err(err);
        }
    };
    Ok((connection, sftp))
}

async fn stat_or_failure(sftp: &SftpClient, path: &str) -> Result<RemoteMetadata, Value> {
    sftp.stat(path).await.map_err(|err| {
        sftp_failure(
            "PATH_NOT_FOUND",
            format!("Remote path '{path}' was not found"),
            json!({"path": path, "hint": err.message}),
        )
    })
}

async fn ensure_parent_directory(sftp: &SftpClient, path: &str) -> Result<(), Value> {
    let parent = remote_parent_dir(path);
    let metadata = stat_or_failure(sftp, &parent).await.map_err(|err| {
        sftp_failure(
            "PARENT_NOT_FOUND",
            format!("Parent directory '{parent}' was not found"),
            json!({
                "path": path,
                "parent": parent,
                "hint": err.get("hint").cloned().unwrap_or(Value::Null),
            }),
        )
    })?;
    if !metadata.is_directory {
        return Err(sftp_failure(
            "PARENT_NOT_DIRECTORY",
            format!("Parent path '{parent}' is not a directory"),
            json!({"path": path, "parent": parent}),
        ));
    }
    Ok(())
}

pub async fn scp_list_files(ctx: &ToolContext, config: &ResolvedSshConfig, args: &Value) -> Value {
    let raw_path = args.get("path").and_then(Value::as_str).unwrap_or("/");
    let directory = if raw_path.is_empty() {
        "/".to_string()
    } else {
        normalize_remote_path(raw_path)
    };
    let (connection, sftp) = match open_sftp(ctx, config).await {
        Ok(pair) => pair,
        Err(err) => return failure_envelope(&err),
    };
    let entries_result = sftp.list_dir(&directory).await;
    sftp.close().await;
    connection.close().await;
    let entries = match entries_result {
        Ok(entries) => entries,
        Err(err) => {
            return sftp_failure(
                "LIST_FAILED",
                format!("Failed to list '{directory}'"),
                json!({"path": directory, "hint": err.message}),
            )
        }
    };
    let sort = args.get("sort").and_then(Value::as_str).unwrap_or("name");
    let mut files: Vec<Value> = entries
        .into_iter()
        .map(|entry| {
            json!({
                "name": entry.name,
                "type": if entry.metadata.is_directory { "folder" } else { "file" },
                "isFile": !entry.metadata.is_directory,
                "size": entry.metadata.size,
                "dateModified": entry.metadata.mtime.unwrap_or(0),
            })
        })
        .collect();
    match sort {
        "size" => files.sort_by_key(|f| f["size"].as_u64().unwrap_or(0)),
        "mtime" => files.sort_by_key(|f| f["dateModified"].as_u64().unwrap_or(0)),
        _ => files.sort_by(|a, b| {
            a["name"]
                .as_str()
                .unwrap_or("")
                .to_lowercase()
                .cmp(&b["name"].as_str().unwrap_or("").to_lowercase())
        }),
    }
    let total = files.len();
    let offset = args
        .get("offset")
        .and_then(Value::as_f64)
        .unwrap_or(0.0)
        .max(0.0) as usize;
    let limit = match args.get("limit").and_then(Value::as_f64) {
        Some(value) => value.max(0.0) as usize,
        None => 200,
    };
    let page: Vec<Value> = files.into_iter().skip(offset).take(limit).collect();
    json!({
        "ok": true,
        "path": directory,
        "files": page,
        "total": total,
        "offset": offset,
        "limit": limit,
        "truncated": offset + limit < total,
    })
}

async fn looks_binary(
    sftp: &SftpClient,
    path: &str,
    buffer: &[u8],
    start: usize,
    total_bytes: usize,
) -> bool {
    if buffer.contains(&0) {
        return true;
    }
    let probe_length = total_bytes.min(8192);
    if probe_length == 0 {
        return false;
    }
    if start == 0 && buffer.len() >= probe_length {
        return false;
    }
    match sftp.read_range(path, 0, probe_length).await {
        Ok((head, _)) => head.contains(&0),
        Err(_) => false,
    }
}

pub async fn scp_read_file(ctx: &ToolContext, config: &ResolvedSshConfig, args: &Value) -> Value {
    let path = match required_absolute_path(args.get("path")) {
        Ok(path) => path,
        Err(err) => return err,
    };
    let (connection, sftp) = match open_sftp(ctx, config).await {
        Ok(pair) => pair,
        Err(err) => return failure_envelope(&err),
    };
    let result = async {
        let metadata = stat_or_failure(&sftp, &path).await?;
        if metadata.is_directory {
            return Err(sftp_failure(
                "PATH_IS_DIRECTORY",
                format!("Remote path '{path}' is a directory"),
                json!({
                    "path": path,
                    "hint": "Use scp_list_files to list directories.",
                }),
            ));
        }
        let cap = ctx.effective_max_output_bytes();
        let max_bytes = args
            .get("maxBytes")
            .and_then(Value::as_f64)
            .filter(|v| *v > 0.0)
            .map(|v| (v as usize).min(cap))
            .unwrap_or(cap);
        let limit = args
            .get("limit")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map(|v| (v as usize).min(max_bytes))
            .unwrap_or(max_bytes);
        let offset = args
            .get("offset")
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
            .max(0.0) as u64;
        let total_bytes = metadata.size as usize;
        let start = (offset as usize).min(total_bytes);
        let to_read = limit.min(total_bytes.saturating_sub(start));
        let (buffer, _) = sftp.read_range(&path, start as u64, to_read).await.map_err(|err| {
            sftp_failure(
                "READ_FAILED",
                format!("Failed to read '{path}'"),
                json!({"path": path, "hint": err.message}),
            )
        })?;
        let truncated = start + buffer.len() < total_bytes;
        let encoding = args
            .get("encoding")
            .and_then(Value::as_str)
            .unwrap_or("utf8");
        if encoding == "base64" {
            return Ok(json!({
                "ok": true,
                "path": path,
                "offset": start,
                "bytesRead": buffer.len(),
                "totalBytes": total_bytes,
                "truncated": truncated,
                "binary": buffer.contains(&0),
                "encoding": "base64",
                "content": STANDARD.encode(&buffer),
                "hint": if truncated {
                    Value::String(format!(
                        "Read {} of {} bytes from offset {}. Call again with offset={} for the next page.",
                        buffer.len(), total_bytes, start, start + buffer.len()
                    ))
                } else { Value::Null },
            }));
        }
        if looks_binary(&sftp, &path, &buffer, start, total_bytes).await {
            return Ok(json!({
                "ok": true,
                "path": path,
                "offset": start,
                "bytesRead": buffer.len(),
                "totalBytes": total_bytes,
                "truncated": truncated,
                "binary": true,
                "hint": "File looks binary (NUL byte). Use scp_read_file with a byte offset/limit only if you know the format.",
            }));
        }
        let mut value = json!({
            "ok": true,
            "path": path,
            "offset": start,
            "bytesRead": buffer.len(),
            "totalBytes": total_bytes,
            "truncated": truncated,
            "binary": false,
            "content": String::from_utf8_lossy(&buffer),
        });
        if truncated {
            value["hint"] = json!(format!(
                "Read {} of {} bytes from offset {}. Call again with offset={} for the next page.",
                buffer.len(), total_bytes, start, start + buffer.len()
            ));
        }
        Ok(value)
    }
    .await;
    sftp.close().await;
    connection.close().await;
    match result {
        Ok(value) | Err(value) => value,
    }
}

pub async fn scp_write_file(ctx: &ToolContext, config: &ResolvedSshConfig, args: &Value) -> Value {
    let path = match required_absolute_path(args.get("path")) {
        Ok(path) => path,
        Err(err) => return err,
    };
    let Some(content) = args.get("content").and_then(Value::as_str) else {
        return sftp_failure(
            "CONTENT_REQUIRED",
            "File content is required",
            json!({"path": path}),
        );
    };
    let encoding = args
        .get("encoding")
        .and_then(Value::as_str)
        .unwrap_or("utf8");
    let buffer = if encoding == "base64" {
        match STANDARD.decode(content) {
            Ok(bytes) => bytes,
            Err(err) => {
                return sftp_failure(
                    "CONTENT_INVALID",
                    "content is not valid base64",
                    json!({"path": path, "hint": err.to_string()}),
                )
            }
        }
    } else {
        content.as_bytes().to_vec()
    };
    let overwrite = args.get("overwrite").and_then(Value::as_bool) == Some(true);
    let mode = match args.get("mode").and_then(Value::as_str) {
        Some(_) => match normalize_chmod_mode(args.get("mode")) {
            Ok((mode, decimal)) => Some((mode, decimal)),
            Err(err) => return err,
        },
        None => None,
    };
    let (connection, sftp) = match open_sftp(ctx, config).await {
        Ok(pair) => pair,
        Err(err) => return failure_envelope(&err),
    };
    let result = async {
        ensure_parent_directory(&sftp, &path).await?;
        let parent = remote_parent_dir(&path);
        let name = remote_base_name(&path);
        let target_stat = sftp.stat(&path).await.ok();
        let mut overwritten = false;
        if let Some(metadata) = &target_stat {
            if metadata.is_directory {
                return Err(sftp_failure(
                    "TARGET_IS_DIRECTORY",
                    format!("Remote path '{path}' is a directory"),
                    json!({"path": path, "parent": parent, "name": name}),
                ));
            }
            if !overwrite {
                return Err(sftp_failure(
                    "FILE_EXISTS",
                    format!("Remote file '{path}' already exists"),
                    json!({
                        "path": path,
                        "parent": parent,
                        "name": name,
                        "hint": "Pass overwrite:true to replace it.",
                    }),
                ));
            }
            overwritten = true;
        }
        sftp.write_file(&path, &buffer, overwrite)
            .await
            .map_err(|err| {
                sftp_failure(
                    "WRITE_FAILED",
                    format!("Failed to write '{path}'"),
                    json!({
                        "path": path,
                        "parent": parent,
                        "name": name,
                        "hint": err.message,
                    }),
                )
            })?;
        let mut response = json!({
            "ok": true,
            "path": path,
            "parent": parent,
            "name": name,
            "bytesWritten": buffer.len(),
            "overwritten": overwritten,
        });
        if let Some((mode_str, decimal)) = mode {
            sftp.chmod(&path, decimal).await.map_err(|err| {
                sftp_failure(
                    "CHMOD_FAILED",
                    format!("Failed to chmod '{path}' to '{mode_str}'"),
                    json!({"path": path, "mode": mode_str, "hint": err.message}),
                )
            })?;
            response["mode"] = json!(mode_str);
        }
        Ok(response)
    }
    .await;
    sftp.close().await;
    connection.close().await;
    match result {
        Ok(value) | Err(value) => value,
    }
}

pub async fn scp_delete_file(ctx: &ToolContext, config: &ResolvedSshConfig, args: &Value) -> Value {
    let target = match args
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        Some(name) => {
            let directory = match required_absolute_path(args.get("path")) {
                Ok(path) => path,
                Err(err) => return err,
            };
            let valid = !name.is_empty()
                && name != "."
                && name != ".."
                && !name.contains('/')
                && !name.contains('\\');
            if !valid {
                return sftp_failure(
                    "NAME_INVALID",
                    "'name' must be a single path segment",
                    json!({
                        "name": name,
                        "hint": "Pass only a file name (no /, \\, . or ..). Use path for the full target.",
                    }),
                );
            }
            join_remote(&directory, name)
        }
        None => match required_absolute_path(args.get("path")) {
            Ok(path) => path,
            Err(err) => return err,
        },
    };
    let (connection, sftp) = match open_sftp(ctx, config).await {
        Ok(pair) => pair,
        Err(err) => return failure_envelope(&err),
    };
    let result = async {
        let metadata = stat_or_failure(&sftp, &target).await?;
        if metadata.is_directory {
            return Err(sftp_failure(
                "PATH_IS_DIRECTORY",
                format!("Remote path '{target}' is a directory"),
                json!({
                    "path": target,
                    "hint": "Use scp_list_files to inspect directories. This tool deletes files only.",
                }),
            ));
        }
        let parent = remote_parent_dir(&target);
        let name = remote_base_name(&target);
        sftp.remove_file(&target).await.map_err(|err| {
            sftp_failure(
                "DELETE_FAILED",
                format!("Failed to delete '{target}'"),
                json!({
                    "path": target,
                    "parent": parent,
                    "name": name,
                    "hint": err.message,
                }),
            )
        })?;
        Ok(json!({
            "ok": true,
            "deleted": {
                "path": target,
                "parent": parent,
                "name": name,
            },
        }))
    }
    .await;
    sftp.close().await;
    connection.close().await;
    match result {
        Ok(value) | Err(value) => value,
    }
}

pub async fn scp_stat(ctx: &ToolContext, config: &ResolvedSshConfig, args: &Value) -> Value {
    let path = match required_absolute_path(args.get("path")) {
        Ok(path) => path,
        Err(err) => return err,
    };
    let (connection, sftp) = match open_sftp(ctx, config).await {
        Ok(pair) => pair,
        Err(err) => return failure_envelope(&err),
    };
    let result = stat_or_failure(&sftp, &path)
        .await
        .map(|metadata| json!({"ok": true, "file": entry_from_metadata(&path, &metadata)}));
    sftp.close().await;
    connection.close().await;
    match result {
        Ok(value) | Err(value) => value,
    }
}

pub async fn scp_rename(ctx: &ToolContext, config: &ResolvedSshConfig, args: &Value) -> Value {
    // Accept v1 aliases: oldPath -> source, newPath -> target.
    let source_arg = args
        .get("source")
        .filter(|v| v.as_str().is_some_and(|s| !s.is_empty()))
        .or_else(|| {
            args.get("oldPath")
                .filter(|v| v.as_str().is_some_and(|s| !s.is_empty()))
        });
    let source = match required_absolute_path(source_arg) {
        Ok(path) => path,
        Err(err) => return err,
    };
    let target_arg = args
        .get("target")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            args.get("newPath")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        });
    let target = if let Some(raw_target) = target_arg {
        match required_absolute_path(Some(&Value::String(raw_target.to_string()))) {
            Ok(path) => path,
            Err(err) => return err,
        }
    } else if let Some(new_name) = args
        .get("newName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        if new_name == "." || new_name == ".." || new_name.contains('/') || new_name.contains('\\')
        {
            return sftp_failure(
                "NAME_INVALID",
                "'newName' must be a single path segment",
                json!({
                    "source": source,
                    "newName": new_name,
                    "hint": "Use target/newPath for a different directory, or pass only the new basename.",
                }),
            );
        }
        join_remote(&remote_parent_dir(&source), new_name)
    } else {
        return sftp_failure(
            "RENAME_TARGET_REQUIRED",
            "Provide absolute target (or newPath) or newName",
            json!({"source": source}),
        );
    };
    if source == target {
        return sftp_failure(
            "TARGET_SAME_AS_SOURCE",
            "Source and target are the same path",
            json!({"source": source, "target": target}),
        );
    }
    let (connection, sftp) = match open_sftp(ctx, config).await {
        Ok(pair) => pair,
        Err(err) => return failure_envelope(&err),
    };
    let result = async {
        let _source_metadata = stat_or_failure(&sftp, &source).await?;
        ensure_parent_directory(&sftp, &target).await?;
        if sftp.stat(&target).await.is_ok() {
            return Err(sftp_failure(
                "TARGET_EXISTS",
                format!("Remote path '{target}' already exists"),
                json!({
                    "source": source,
                    "target": target,
                    "hint": "Delete or choose a different target. scp_rename does not overwrite by default.",
                }),
            ));
        }
        sftp.rename(&source, &target).await.map_err(|err| {
            sftp_failure(
                "RENAME_FAILED",
                format!("Failed to rename '{source}' to '{target}'"),
                json!({"source": source, "target": target, "hint": err.message}),
            )
        })?;
        Ok(json!({
            "ok": true,
            "source": source,
            "target": target,
            "targetParent": remote_parent_dir(&target),
            "targetName": remote_base_name(&target),
            "movedAcrossDirectories": remote_parent_dir(&source) != remote_parent_dir(&target),
        }))
    }
    .await;
    sftp.close().await;
    connection.close().await;
    match result {
        Ok(value) | Err(value) => value,
    }
}

pub async fn scp_mkdir(ctx: &ToolContext, config: &ResolvedSshConfig, args: &Value) -> Value {
    let path = match required_absolute_path(args.get("path")) {
        Ok(path) => path,
        Err(err) => return err,
    };
    if path == "/" {
        return sftp_failure(
            "PATH_IS_ROOT",
            "Remote root directory already exists",
            json!({"path": path}),
        );
    }
    let recursive = args.get("recursive").and_then(Value::as_bool) != Some(false);
    let (connection, sftp) = match open_sftp(ctx, config).await {
        Ok(pair) => pair,
        Err(err) => return failure_envelope(&err),
    };
    let result = async {
        if let Ok(metadata) = sftp.stat(&path).await {
            if metadata.is_directory {
                return Ok(json!({
                    "ok": true,
                    "path": path,
                    "parent": remote_parent_dir(&path),
                    "name": remote_base_name(&path),
                    "created": false,
                }));
            }
            return Err(sftp_failure(
                "MKDIR_FAILED",
                format!("Failed to create directory '{path}'"),
                json!({"path": path, "hint": "Remote path exists and is not a directory"}),
            ));
        }
        if recursive {
            let mut current = String::new();
            for segment in path.split('/').filter(|s| !s.is_empty()) {
                current.push('/');
                current.push_str(segment);
                if sftp.stat(&current).await.is_ok() {
                    continue;
                }
                sftp.create_dir(&current).await.map_err(|err| {
                    sftp_failure(
                        "MKDIR_FAILED",
                        format!("Failed to create directory '{path}'"),
                        json!({"path": path, "hint": err.message}),
                    )
                })?;
            }
        } else if let Err(err) = sftp.create_dir(&path).await {
            if sftp
                .stat(&path)
                .await
                .map(|m| m.is_directory)
                .unwrap_or(false)
            {
                return Ok(json!({
                    "ok": true,
                    "path": path,
                    "parent": remote_parent_dir(&path),
                    "name": remote_base_name(&path),
                    "created": false,
                }));
            }
            return Err(sftp_failure(
                "MKDIR_FAILED",
                format!("Failed to create directory '{path}'"),
                json!({"path": path, "hint": err.message}),
            ));
        }
        Ok(json!({
            "ok": true,
            "path": path,
            "parent": remote_parent_dir(&path),
            "name": remote_base_name(&path),
            "created": true,
        }))
    }
    .await;
    sftp.close().await;
    connection.close().await;
    match result {
        Ok(value) | Err(value) => value,
    }
}

pub async fn scp_chmod(ctx: &ToolContext, config: &ResolvedSshConfig, args: &Value) -> Value {
    let path = match required_absolute_path(args.get("path")) {
        Ok(path) => path,
        Err(err) => return err,
    };
    let mode = match normalize_chmod_mode(args.get("mode")) {
        Ok(mode) => mode,
        Err(err) => {
            let code = err
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("CHMOD_MODE_INVALID");
            if code == "CHMOD_MODE_INVALID" {
                // Keep the validator's message when the mode itself is bad.
                return err;
            }
            return err;
        }
    };
    let (connection, sftp) = match open_sftp(ctx, config).await {
        Ok(pair) => pair,
        Err(err) => return failure_envelope(&err),
    };
    let result = async {
        let mut metadata = stat_or_failure(&sftp, &path).await?;
        let (mode_str, decimal) = mode;
        sftp.chmod(&path, decimal).await.map_err(|err| {
            sftp_failure(
                "CHMOD_FAILED",
                format!("Failed to chmod '{path}' to '{mode_str}'"),
                json!({"path": path, "mode": mode_str, "hint": err.message}),
            )
        })?;
        metadata.mode = decimal;
        Ok(json!({
            "ok": true,
            "path": path,
            "mode": mode_str,
            "file": entry_from_metadata(&path, &metadata),
        }))
    }
    .await;
    sftp.close().await;
    connection.close().await;
    match result {
        Ok(value) | Err(value) => value,
    }
}


fn is_safe_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\\')
}

fn invalid_name_error(name: &str) -> Value {
    sftp_failure(
        "NAME_INVALID",
        "'name' must be a single path segment",
        json!({"name": name, "hint": "Pass only a file/folder name (no /, \\, . or ..)."}),
    )
}

pub async fn scp_delete_files(ctx: &ToolContext, config: &ResolvedSshConfig, args: &Value) -> Value {
    let directory = match required_absolute_path(args.get("path")) {
        Ok(path) => path,
        Err(err) => return err,
    };
    let items = args.get("items").and_then(Value::as_array).cloned().unwrap_or_default();
    if items.is_empty() {
        return sftp_failure("INVALID_ARGUMENTS", "'items' must be a non-empty array", json!({"path": directory}));
    }
    let (connection, sftp) = match open_sftp(ctx, config).await {
        Ok(pair) => pair,
        Err(err) => return failure_envelope(&err),
    };
    let mut deleted = Vec::new();
    let mut errors = Vec::new();
    for item in items {
        let name = item.get("name").and_then(Value::as_str).unwrap_or("");
        if !is_safe_name(name) {
            errors.push(json!({"name": name, "ok": false, "error": "NAME_INVALID"}));
            continue;
        }
        let target = join_remote(&directory, name);
        let is_folder = item.get("type").and_then(Value::as_str) == Some("folder");
        let res = if is_folder {
            sftp.remove_dir_recursive(&target).await
        } else {
            // Try file delete; if it's actually a dir, fall back to recursive.
            match sftp.remove_file(&target).await {
                Ok(()) => Ok(()),
                Err(_) => sftp.remove_dir_recursive(&target).await,
            }
        };
        match res {
            Ok(()) => deleted.push(json!({"name": name, "path": target})),
            Err(err) => errors.push(json!({"name": name, "path": target, "ok": false, "error": err.message})),
        }
    }
    sftp.close().await;
    connection.close().await;
    json!({"ok": errors.is_empty(), "deleted": deleted, "errors": errors, "path": directory})
}

pub async fn scp_rename_file(ctx: &ToolContext, config: &ResolvedSshConfig, args: &Value) -> Value {
    let directory = match required_absolute_path(args.get("path")) {
        Ok(path) => path,
        Err(err) => return err,
    };
    let name = args.get("name").and_then(Value::as_str).unwrap_or("");
    let new_name = args.get("newName").and_then(Value::as_str).unwrap_or("");
    if !is_safe_name(name) { return invalid_name_error(name); }
    if !is_safe_name(new_name) { return invalid_name_error(new_name); }
    let source = join_remote(&directory, name);
    let target = join_remote(&directory, new_name);
    let (connection, sftp) = match open_sftp(ctx, config).await {
        Ok(pair) => pair,
        Err(err) => return failure_envelope(&err),
    };
    let result = sftp.rename(&source, &target).await;
    sftp.close().await;
    connection.close().await;
    match result {
        Ok(()) => json!({"ok": true, "source": source, "target": target, "name": new_name}),
        Err(err) => sftp_failure("RENAME_FAILED", format!("Failed to rename '{source}'"), json!({"source": source, "target": target, "hint": err.message})),
    }
}

pub async fn scp_create_folder(ctx: &ToolContext, config: &ResolvedSshConfig, args: &Value) -> Value {
    let directory = match required_absolute_path(args.get("path")) {
        Ok(path) => path,
        Err(err) => return err,
    };
    let name = args.get("name").and_then(Value::as_str).unwrap_or("");
    if !is_safe_name(name) { return invalid_name_error(name); }
    let target = join_remote(&directory, name);
    let (connection, sftp) = match open_sftp(ctx, config).await {
        Ok(pair) => pair,
        Err(err) => return failure_envelope(&err),
    };
    let result = async {
        match sftp.create_dir(&target).await {
            Ok(()) => {}
            Err(err) => {
                // idempotent if already exists as dir
                if let Ok(meta) = stat_or_failure(&sftp, &target).await {
                    if meta.is_directory {
                        return Ok(json!({"ok": true, "path": target, "created": false, "existed": true}));
                    }
                }
                return Err(sftp_failure("MKDIR_FAILED", format!("Failed to create '{target}'"), json!({"path": target, "hint": err.message})));
            }
        }
        Ok(json!({"ok": true, "path": target, "created": true}))
    }.await;
    sftp.close().await;
    connection.close().await;
    match result { Ok(v) | Err(v) => v }
}

async fn scp_copy_one(sftp: &SftpClient, source: &str, target: &str) -> Result<(), Value> {
    let meta = stat_or_failure(sftp, source).await?;
    if meta.is_directory {
        let _ = sftp.create_dir(target).await; // best effort; may exist
        let entries = sftp.list_dir(source).await.map_err(|err| {
            sftp_failure("COPY_FAILED", format!("Failed to list '{source}'"), json!({"path": source, "hint": err.message}))
        })?;
        for entry in entries {
            let name = entry.name.clone();
            if name == "." || name == ".." { continue; }
            let child_src = join_remote(source, &name);
            let child_dst = join_remote(target, &name);
            Box::pin(scp_copy_one(sftp, &child_src, &child_dst)).await?;
        }
        Ok(())
    } else {
        sftp.copy_file(source, target).await.map_err(|err| {
            sftp_failure("COPY_FAILED", format!("Failed to copy '{source}' to '{target}'"), json!({"source": source, "target": target, "hint": err.message}))
        })
    }
}

pub async fn scp_copy_files(ctx: &ToolContext, config: &ResolvedSshConfig, args: &Value) -> Value {
    let directory = match required_absolute_path(args.get("path")) {
        Ok(path) => path,
        Err(err) => return err,
    };
    let target_dir = match required_absolute_path(args.get("targetPath")) {
        Ok(path) => path,
        Err(err) => return err,
    };
    let names = args.get("names").and_then(Value::as_array).cloned().unwrap_or_default();
    if names.is_empty() {
        return sftp_failure("INVALID_ARGUMENTS", "'names' must be a non-empty array", json!({"path": directory}));
    }
    let (connection, sftp) = match open_sftp(ctx, config).await {
        Ok(pair) => pair,
        Err(err) => return failure_envelope(&err),
    };
    let mut copied = Vec::new();
    let mut errors = Vec::new();
    for n in names {
        let name = n.as_str().unwrap_or("");
        if !is_safe_name(name) { errors.push(json!({"name": name, "ok": false, "error": "NAME_INVALID"})); continue; }
        let source = join_remote(&directory, name);
        let target = join_remote(&target_dir, name);
        match scp_copy_one(&sftp, &source, &target).await {
            Ok(()) => copied.push(json!({"name": name, "source": source, "target": target})),
            Err(err) => errors.push(json!({"name": name, "source": source, "target": target, "ok": false, "error": err})),
        }
    }
    sftp.close().await;
    connection.close().await;
    json!({"ok": errors.is_empty(), "copied": copied, "errors": errors})
}

pub async fn scp_move_files(ctx: &ToolContext, config: &ResolvedSshConfig, args: &Value) -> Value {
    let directory = match required_absolute_path(args.get("path")) {
        Ok(path) => path,
        Err(err) => return err,
    };
    let target_dir = match required_absolute_path(args.get("targetPath")) {
        Ok(path) => path,
        Err(err) => return err,
    };
    let names = args.get("names").and_then(Value::as_array).cloned().unwrap_or_default();
    if names.is_empty() {
        return sftp_failure("INVALID_ARGUMENTS", "'names' must be a non-empty array", json!({"path": directory}));
    }
    let (connection, sftp) = match open_sftp(ctx, config).await {
        Ok(pair) => pair,
        Err(err) => return failure_envelope(&err),
    };
    let mut moved = Vec::new();
    let mut errors = Vec::new();
    for n in names {
        let name = n.as_str().unwrap_or("");
        if !is_safe_name(name) { errors.push(json!({"name": name, "ok": false, "error": "NAME_INVALID"})); continue; }
        let source = join_remote(&directory, name);
        let target = join_remote(&target_dir, name);
        match sftp.rename(&source, &target).await {
            Ok(()) => moved.push(json!({"name": name, "source": source, "target": target})),
            Err(err) => errors.push(json!({"name": name, "source": source, "target": target, "ok": false, "error": err.message})),
        }
    }
    sftp.close().await;
    connection.close().await;
    json!({"ok": errors.is_empty(), "moved": moved, "errors": errors})
}

pub async fn scp_download_file(ctx: &ToolContext, config: &ResolvedSshConfig, args: &Value) -> Value {
    let path = match required_absolute_path(args.get("path")) {
        Ok(path) => path,
        Err(err) => return err,
    };
    let (connection, sftp) = match open_sftp(ctx, config).await {
        Ok(pair) => pair,
        Err(err) => return failure_envelope(&err),
    };
    let result = async {
        let metadata = stat_or_failure(&sftp, &path).await?;
        if metadata.is_directory {
            return Err(sftp_failure("PATH_IS_DIRECTORY", format!("Remote path '{path}' is a directory"), json!({"path": path})));
        }
        let bytes = sftp.read_all(&path, 8 * 1024 * 1024).await.map_err(|err| {
            sftp_failure("READ_FAILED", format!("Failed to read '{path}'"), json!({"path": path, "hint": err.message}))
        })?;
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        Ok(json!({
            "ok": true,
            "path": path,
            "contentBase64": STANDARD.encode(&bytes),
            "bytes": bytes.len(),
            "name": remote_base_name(&path),
        }))
    }.await;
    sftp.close().await;
    connection.close().await;
    match result { Ok(v) | Err(v) => v }
}

fn wildcard_match(pattern: &str, text: &str, case_sensitive: bool) -> bool {
    let (p, t) = if case_sensitive { (pattern.to_string(), text.to_string()) } else { (pattern.to_lowercase(), text.to_lowercase()) };
    // simple '*' wildcard matcher
    let parts: Vec<&str> = p.split('*').collect();
    if parts.len() == 1 { return t == p; }
    let mut pos = 0usize;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() { continue; }
        if let Some(found) = t[pos..].find(part) {
            if i == 0 && found != 0 { return false; }
            pos += found + part.len();
        } else {
            return false;
        }
    }
    if let Some(last) = parts.last() {
        if !last.is_empty() && !t.ends_with(last) { return false; }
    }
    true
}

pub async fn scp_search_files(ctx: &ToolContext, config: &ResolvedSshConfig, args: &Value) -> Value {
    let directory = match required_absolute_path(args.get("path")) {
        Ok(path) => path,
        Err(_) => "/".to_string(),
    };
    let pattern = args.get("searchString").and_then(Value::as_str).unwrap_or("");
    if pattern.is_empty() {
        return sftp_failure("INVALID_ARGUMENTS", "'searchString' is required", json!({"path": directory}));
    }
    let case_sensitive = args.get("caseSensitive").and_then(Value::as_bool).unwrap_or(false);
    let show_hidden = args.get("showHiddenItems").and_then(Value::as_bool).unwrap_or(false);
    let (connection, sftp) = match open_sftp(ctx, config).await {
        Ok(pair) => pair,
        Err(err) => return failure_envelope(&err),
    };
    let mut results: Vec<Value> = Vec::new();
    let mut stack = vec![directory.clone()];
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        if visited > 2000 || results.len() >= 200 { break; }
        let entries = match sftp.list_dir(&dir).await {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries {
            visited += 1;
            let name = entry.name.clone();
            if name == "." || name == ".." { continue; }
            if !show_hidden && name.starts_with('.') { continue; }
            let full_path = join_remote(&dir, &name);
            let is_dir = entry.metadata.is_directory;
            if wildcard_match(pattern, &name, case_sensitive) || (!pattern.contains('*') && {
                let (n, p) = if case_sensitive { (name.clone(), pattern.to_string()) } else { (name.to_lowercase(), pattern.to_lowercase()) };
                n.contains(&p)
            }) {
                results.push(json!({
                    "name": name,
                    "path": full_path,
                    "type": if is_dir { "folder" } else { "file" },
                    "size": entry.metadata.size,
                }));
                if results.len() >= 200 { break; }
            }
            if is_dir {
                stack.push(full_path);
            }
        }
    }
    sftp.close().await;
    connection.close().await;
    json!({"ok": true, "path": directory, "pattern": pattern, "results": results, "count": results.len()})
}

pub fn normalize_fingerprint_bare(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bare = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("sha256:") {
        &trimmed[7..]
    } else {
        trimmed
    };
    Some(bare.trim_end_matches('=').to_string())
}

fn entry_view(info: &yaet_core::KnownHostInfo) -> Value {
    json!({
        "host": info.host,
        "port": info.port,
        "keyType": info.key_type,
        "sha256": info.sha256,
        "md5": info.md5,
    })
}

fn probe_hint(status: HostKeyStatus) -> &'static str {
    if status == HostKeyStatus::Changed {
        "Host key changed — verify the new SHA256 out of band before pinning. Do not pin on an untrusted channel."
    } else {
        "Host key is not pinned. Relay the SHA256 to the human, verify it out of band, then call this tool again with action:\"pin\" and that exact fingerprint."
    }
}

fn probe_entries(store: &KnownHosts, host: &str, port: u32) -> Vec<Value> {
    store
        .list()
        .unwrap_or_default()
        .iter()
        .filter(|entry| entry.host == host && entry.port == port)
        .map(entry_view)
        .collect()
}

pub async fn known_hosts_probe(ctx: &ToolContext, config: &ResolvedSshConfig) -> Value {
    let client = ssh_client(ctx, config);
    let probe: HostKeyProbe = match client.probe_host_key().await {
        Ok(probe) => probe,
        Err(err) => {
            return json!({
                "ok": false,
                "code": err.code,
                "error": err.message,
            })
        }
    };
    let port = config.port;
    if probe.status == HostKeyStatus::Match {
        let entries = probe_entries(client.known_hosts(), &config.host, port);
        return json!({
            "ok": true,
            "status": "MATCH",
            "host": config.host,
            "port": port,
            "entries": entries,
        });
    }
    json!({
        "ok": true,
        "status": probe.status.as_str(),
        "host": probe.host,
        "port": probe.port,
        "keyType": probe.key_type,
        "sha256": probe.sha256,
        "md5": probe.md5,
        "hint": probe_hint(probe.status),
    })
}

pub async fn known_hosts_pin(
    ctx: &ToolContext,
    config: &ResolvedSshConfig,
    wanted: &str,
    comment: &str,
) -> Value {
    let client = ssh_client(ctx, config);
    let probe = match client.probe_host_key().await {
        Ok(probe) => probe,
        Err(err) => {
            return json!({
                "ok": false,
                "code": err.code,
                "error": err.message,
            })
        }
    };
    let wanted_bare = normalize_fingerprint_bare(wanted).unwrap_or_default();
    let port = config.port;
    if probe.status == HostKeyStatus::Match {
        let entries = probe_entries(client.known_hosts(), &config.host, port);
        if let Some(entry) = entries.iter().find(|entry| entry.get("sha256").is_some()) {
            let presented_bare = entry
                .get("sha256")
                .and_then(Value::as_str)
                .and_then(normalize_fingerprint_bare)
                .unwrap_or_default();
            if presented_bare != wanted_bare {
                return json!({
                    "ok": false,
                    "code": "FINGERPRINT_MISMATCH",
                    "expected": wanted,
                    "presented": entry.get("sha256"),
                    "hint": "The server already has a different pinned key. Refusing to overwrite it.",
                });
            }
        }
        return json!({
            "ok": true,
            "status": "ALREADY_PINNED",
            "host": config.host,
            "port": port,
            "entries": entries,
        });
    }
    let presented_bare = normalize_fingerprint_bare(&probe.sha256).unwrap_or_default();
    if presented_bare != wanted_bare {
        return json!({
            "ok": false,
            "code": "FINGERPRINT_MISMATCH",
            "expected": wanted,
            "presented": probe.sha256,
            "hint": "NOT stored. The fingerprint must match the key the server presented.",
        });
    }
    match client.known_hosts().add(
        &probe.host,
        Some(probe.port),
        &probe.key_type,
        &probe.base64,
        if comment.is_empty() {
            "pinned via MCP"
        } else {
            comment
        },
    ) {
        Ok(stored) => json!({
            "ok": true,
            "status": "PINNED",
            "pinned": {
                "host": stored.host,
                "port": stored.port,
                "keyType": stored.key_type,
            },
            "sha256": probe.sha256,
        }),
        Err(err) => json!({
            "ok": false,
            "code": "PIN_FAILED",
            "error": err.to_string(),
        }),
    }
}
