use serde_json::{json, Value};
use yaet_connectors::winrm::{WinrmExecConfig, WinrmSession};

use crate::context::{resolve_agent_winrm_profile_config, ToolContext};
use crate::error::ToolError;

pub async fn winrm_execute(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    let resolved = resolve_agent_winrm_profile_config(args, ctx)?;
    let command = args.get("command").and_then(Value::as_str).unwrap_or("");
    if command.is_empty() { return Err(ToolError::new("MISSING_COMMAND", "Missing command")); }
    let session = WinrmSession::connect(&WinrmExecConfig {
        host: resolved.host,
        port: resolved.port as u16,
        username: resolved.username,
        password: resolved.password,
        use_https: resolved.use_https,
    }).map_err(|e| ToolError::new(e.code, e.message))?;
    let out = session.run_powershell(command).await.map_err(|e| ToolError::new(e.code, e.message))?;
    Ok(json!({
        "ok": true,
        "exitCode": out.exit_code,
        "stdout": out.stdout,
        "stderr": out.stderr,
        "truncated": false,
        "totalBytes": out.stdout.len() + out.stderr.len(),
    }))
}
