use std::process::Stdio;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::process::Command;
use tokio::time::timeout;

use crate::context::ToolContext;
use crate::error::ToolError;

const DEFAULT_TIMEOUT_SECONDS: f64 = 30.0;

fn truncate_stream(bytes: &[u8], cap: usize) -> (String, bool, usize) {
    let total = bytes.len();
    if total <= cap {
        return (String::from_utf8_lossy(bytes).into_owned(), false, total);
    }
    let mut end = cap;
    let mut text = String::from_utf8_lossy(&bytes[..end]).into_owned();
    while text.ends_with('\u{FFFD}') && end > 0 {
        end -= 1;
        text = String::from_utf8_lossy(&bytes[..end]).into_owned();
    }
    (text, true, total)
}

fn envelope(
    ok: bool,
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
    truncated: bool,
    total_bytes: usize,
) -> Value {
    let mut value = json!({
        "ok": ok,
        "exitCode": exit_code,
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
    value
}

fn failure_envelope(
    error: impl Into<String>,
    code: impl Into<String>,
    hint: Option<&str>,
) -> Value {
    let mut value = envelope(false, None, "", "", false, 0);
    value["error"] = json!(error.into());
    value["code"] = json!(code.into());
    if let Some(hint) = hint {
        value["hint"] = json!(hint);
    }
    value
}

fn shell_command(command: &str) -> Command {
    #[cfg(windows)]
    {
        let mut cmd = Command::new("cmd.exe");
        cmd.arg("/C").arg(command);
        cmd
    }
    #[cfg(not(windows))]
    {
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(command);
        cmd
    }
}

pub async fn local_execute(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let command = args.get("command").and_then(Value::as_str).unwrap_or("");
    if command.is_empty() {
        return Err(ToolError::new("MISSING_COMMAND", "Missing command"));
    }
    let timeout_seconds = args
        .get("timeoutSeconds")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite())
        .map(|v| if v > 0.0 { v } else { DEFAULT_TIMEOUT_SECONDS })
        .unwrap_or(DEFAULT_TIMEOUT_SECONDS);
    let timeout_ms = (timeout_seconds.max(1.0) * 1000.0) as u64;
    let cap = ctx.effective_max_output_bytes();
    let capture = args
        .get("capture")
        .and_then(Value::as_str)
        .unwrap_or("truncate");

    let mut cmd = shell_command(command);
    if let Some(cwd) = args
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty())
    {
        cmd.current_dir(cwd);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            return Ok(failure_envelope(
                err.to_string(),
                err.raw_os_error()
                    .map(|n| format!("OS_ERROR_{n}"))
                    .unwrap_or_else(|| "SPAWN_FAILED".into()),
                None,
            ));
        }
    };

    match timeout(Duration::from_millis(timeout_ms), child.wait_with_output()).await {
        Err(_) => Ok(failure_envelope(
            format!("Command timed out after {timeout_seconds}s and was terminated"),
            "TIMEOUT",
            Some("Partial output up to the moment of the kill is included. Raise timeoutSeconds for long commands, or use exec_detach for background work."),
        )),
        Ok(Err(err)) => Ok(failure_envelope(
            err.to_string(),
            err.raw_os_error()
                .map(|n| format!("OS_ERROR_{n}"))
                .unwrap_or_else(|| "SPAWN_FAILED".into()),
            None,
        )),
        Ok(Ok(output)) => {
            let (out_text, out_trunc, out_total) = truncate_stream(&output.stdout, cap);
            let (err_text, err_trunc, err_total) = truncate_stream(&output.stderr, cap);
            let total = out_total + err_total;
            let truncated = out_trunc || err_trunc;
            let exit_code = output.status.code();
            let mut value = envelope(
                true,
                exit_code,
                &out_text,
                &err_text,
                truncated,
                total,
            );
            if capture == "disk" {
                if let Ok(output_id) = write_spill(&output.stdout, &output.stderr) {
                    let file_bytes = output.stdout.len() + output.stderr.len();
                    value["outputId"] = json!(output_id);
                    value["spillBytes"] = json!(file_bytes);
                    value["hint"] = json!(format!(
                        "Full output was spilled to disk ({file_bytes} bytes). Page it with exec_read({{ outputId: \"{output_id}\", offset, limitBytes }})."
                    ));
                }
            }
            Ok(value)
        }
    }
}

fn spill_dir() -> std::path::PathBuf {
    std::env::temp_dir().join("yaet-v2-spill")
}

pub(crate) fn write_spill(stdout: &[u8], stderr: &[u8]) -> std::io::Result<String> {
    use std::io::Write;
    let dir = spill_dir();
    std::fs::create_dir_all(&dir)?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let id = format!("spill_{}_{}", std::process::id(), nanos);
    let path = dir.join(format!("{id}.json"));
    let body = json!({
        "stdout": String::from_utf8_lossy(stdout),
        "stderr": String::from_utf8_lossy(stderr),
    });
    let mut file = std::fs::File::create(path)?;
    file.write_all(body.to_string().as_bytes())?;
    Ok(id)
}

fn read_spill(
    output_id: &str,
    stream: &str,
    offset: usize,
    limit: usize,
) -> Result<Value, ToolError> {
    if !output_id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ToolError::new("OUTPUT_ID_INVALID", "Invalid outputId"));
    }
    let path = spill_dir().join(format!("{output_id}.json"));
    let raw = std::fs::read_to_string(path)
        .map_err(|_| ToolError::new("OUTPUT_NOT_FOUND", "Spilled output was not found"))?;
    let data: Value = serde_json::from_str(&raw)
        .map_err(|_| ToolError::new("OUTPUT_CORRUPT", "Spilled output is unreadable"))?;
    let text = data.get(stream).and_then(Value::as_str).unwrap_or("");
    let bytes = text.as_bytes();
    let start = offset.min(bytes.len());
    let end = (start + limit).min(bytes.len());
    let chunk = String::from_utf8_lossy(&bytes[start..end]).into_owned();
    Ok(json!({
        "ok": true,
        "outputId": output_id,
        "stream": stream,
        "offset": start,
        "limitBytes": limit,
        "returnedBytes": end - start,
        "totalBytes": bytes.len(),
        "eof": end >= bytes.len(),
        "content": chunk,
    }))
}

pub fn exec_read_unavailable(_args: &Value) -> Result<Value, ToolError> {
    Err(ToolError::new(
        "NOT_IMPLEMENTED",
        "Detached job reading is not available in this build",
    ))
}

pub fn exec_read_output(args: &Value) -> Result<Value, ToolError> {
    let output_id = args.get("outputId").and_then(Value::as_str);
    let pid = args.get("pid");
    if let Some(output_id) = output_id.filter(|s| !s.is_empty()) {
        let stream = args
            .get("stream")
            .and_then(Value::as_str)
            .unwrap_or("stdout");
        let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
        let limit = args
            .get("limitBytes")
            .and_then(Value::as_u64)
            .unwrap_or(64 * 1024) as usize;
        return read_spill(output_id, stream, offset, limit);
    }
    if pid.is_some() {
        return exec_read_unavailable(args);
    }
    Ok(json!({
        "ok": false,
        "code": "READ_TARGET_REQUIRED",
        "error": "Provide either pid or outputId",
        "hint": "Use pid from exec_detach, or outputId from a capture:\"disk\" exec result.",
    }))
}
