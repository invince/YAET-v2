//! MCP server (stdio JSON-RPC 2.0) over the shared Rust tool runtime.
//! Protocol behaviour mirrors v1 `adapter/mcp/server.js`: initialize, ping,
//! tools/list, tools/call, resources/list, resources/read, prompts/list,
//! prompts/get, parse-error/unknown-method responses, and no stdout noise.

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::tools::{dispatch, text_of, tool_definitions};
use crate::Runtime;

pub const LATEST_PROTOCOL_VERSION: &str = "2024-11-05";

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

pub async fn handle_request(runtime: &Runtime, request: &Value) -> Option<Value> {
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    if method == "notifications/initialized" || method.starts_with("notifications/") {
        return None;
    }
    match method {
        "initialize" => {
            let version = request
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(LATEST_PROTOCOL_VERSION);
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": version,
                    "capabilities": { "tools": {}, "resources": {}, "prompts": {} },
                    "serverInfo": { "name": "YAET MCP Server", "version": env!("CARGO_PKG_VERSION") },
                }
            }))
        }
        "ping" => Some(json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": tool_definitions(runtime) }
        })),
        "resources/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "resources": resource_list() }
        })),
        "resources/read" => {
            let uri = request.pointer("/params/uri").and_then(Value::as_str);
            Some(match read_resource(runtime, uri) {
                Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
                Err((code, message)) => error_response(id, code, &message),
            })
        }
        "prompts/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "prompts": prompts().into_iter().map(|p| json!({
                "name": p.name,
                "description": p.description,
                "arguments": p.arguments,
            })).collect::<Vec<_>>() }
        })),
        "prompts/get" => Some(match get_prompt(request) {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err((code, message)) => error_response(id, code, &message),
        }),
        "tools/call" => Some(tools_call(runtime, request, id).await),
        other => Some(error_response(id, -32601, &format!("Method not found: {other}"))),
    }
}

async fn tools_call(runtime: &Runtime, request: &Value, id: Value) -> Value {
    let name = request
        .pointer("/params/name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let args = request
        .pointer("/params/arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if name.is_empty() {
        yaet_exec::record_unknown_tool("mcp", None, Some(&args), "MISSING_TOOL_NAME");
        return error_response(id, -32602, "Missing tool name");
    }
    match dispatch(runtime, name, args, "mcp", None).await.value {
        Ok(value) => {
            let is_error = value.get("ok") == Some(&json!(false));
            let mut result = json!({
                "content": [{ "type": "text", "text": text_of(&value) }],
            });
            if is_error {
                result["isError"] = json!(true);
            }
            json!({ "jsonrpc": "2.0", "id": id, "result": result })
        }
        Err(err) => {
            if err.code == "UNKNOWN_TOOL" {
                return error_response(id, -32602, &format!("Unknown tool: {name}"));
            }
            let mut result = json!({
                "content": [{ "type": "text", "text": format!("Error: {}", err.message) }],
                "isError": true,
            });
            if !err.code.is_empty() {
                result["structuredContent"] = json!({ "code": err.code });
                result["data"] = json!({ "code": err.code });
            }
            json!({ "jsonrpc": "2.0", "id": id, "result": result })
        }
    }
}

fn resource_list() -> Vec<Value> {
    vec![
        json!({
            "uri": "yaet://profiles",
            "name": "profiles",
            "description": "YAET connection profile inventory (id, name, type, category). No hosts or credentials — resolve those server-side via profileName.",
        }),
        json!({
            "uri": "yaet://settings/ai",
            "name": "ai-settings",
            "description": "YAET AI assistant settings (mode, model, endpoints). The API token is always redacted.",
        }),
    ]
}

fn read_resource(runtime: &Runtime, uri: Option<&str>) -> Result<Value, (i64, String)> {
    let uri = uri.unwrap_or("");
    match uri {
        "yaet://profiles" => {
            let profiles = yaet_tools::list_ssh_profiles(runtime.registry.context())
                .map_err(|e| (-32603, e.message))?;
            Ok(json!({
                "contents": [{
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": serde_json::to_string_pretty(&profiles).unwrap_or_default(),
                }]
            }))
        }
        "yaet://settings/ai" => {
            let store = yaet_core::ConfigStore::new(yaet_core::app_config_path());
            let Some(settings) = store.load_json(yaet_core::SETTINGS_JSON).ok().flatten() else {
                return Err((
                    -32603,
                    "settings.json not found — open the YAET GUI once to create it".into(),
                ));
            };
            let mut ai = settings.get("ai").cloned().unwrap_or_else(|| json!({}));
            if ai.get("token").and_then(Value::as_str).is_some() {
                ai["token"] = json!("***redacted***");
            }
            Ok(json!({
                "contents": [{
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": serde_json::to_string_pretty(&ai).unwrap_or_default(),
                }]
            }))
        }
        other => Err((-32602, format!("Unknown resource: {other}"))),
    }
}

pub struct PromptDef {
    pub name: &'static str,
    pub description: &'static str,
    pub arguments: Vec<Value>,
    pub messages: Vec<Value>,
}

pub fn prompts() -> Vec<PromptDef> {
    let user = |text: String| json!({ "role": "user", "content": { "type": "text", "text": text } });
    vec![
        PromptDef {
            name: "backup-audit",
            description: "备份巡检 Backup audit: verify YAET stores decrypt, backups exist, and cloud sync is configured.",
            arguments: vec![],
            messages: vec![user([
                "Run a YAET backup audit（备份巡检）:",
                "",
                "1. Call the `yaet_profiles` tool and record how many SSH profiles exist.",
                "2. Read the `yaet://settings/ai` resource (sanity check that settings parse; report mode/model only, never secrets).",
                "3. Ask me whether the OS keyring holds the master key; if this is a headless machine, recommend YAET_MASTER_KEY_FILE instead of YAET_MASTER_KEY.",
                "4. Check local_execute availability and, only with my explicit confirmation, verify that profiles.json / secrets.json decrypt (report OK/FAIL per file, never print decrypted content).",
                "5. Report: profile count, settings health, backup recommendations (Settings → Backup → include profiles+secrets, store the zip off-machine).",
                "",
                "Do NOT print or exfiltrate any credential, token or decrypted secret at any step.",
            ].join("\n"))],
        },
        PromptDef {
            name: "batch-upgrade",
            description: "批量升级 Batch upgrade: run the same maintenance command across multiple SSH profiles, with per-host confirmation.",
            arguments: vec![
                json!({"name": "command", "description": "Maintenance command to run on every target (e.g. \"sudo apt update && sudo apt upgrade -y\").", "required": false}),
                json!({"name": "target", "description": "Profile name prefix filter (e.g. \"prod\"). Empty = all SSH profiles.", "required": false}),
            ],
            messages: Vec::new(),
        },
    ]
}

fn get_prompt(request: &Value) -> Result<Value, (i64, String)> {
    let name = request.pointer("/params/name").and_then(Value::as_str).unwrap_or("");
    let args = request.pointer("/params/arguments").cloned().unwrap_or_else(|| json!({}));
    let prompts = prompts();
    let Some(prompt) = prompts.iter().find(|p| p.name == name) else {
        return Err((-32602, format!("Unknown prompt: {name}")));
    };
    for arg in &prompt.arguments {
        if arg.get("required").and_then(Value::as_bool).unwrap_or(false) {
            let key = arg.get("name").and_then(Value::as_str).unwrap_or("");
            if args.get(key).map(Value::is_null).unwrap_or(true) {
                return Err((
                    -32602,
                    format!("Missing required prompt arguments: {key}"),
                ));
            }
        }
    }
    let messages = if name == "batch-upgrade" {
        let command = args.get("command").and_then(Value::as_str).unwrap_or("<COMMAND>");
        let target = args.get("target").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or("<all SSH profiles>");
        let body = [
            format!("Run a batch upgrade（批量升级）: command `{command}` on {target}."),
            String::new(),
            "1. Call `yaet_profiles` and list the candidate target profiles (apply the prefix filter if one was given).".to_string(),
            "2. Show me the exact host list and the exact command, and WAIT for my explicit confirmation before executing anything.".to_string(),
            "3. After confirmation, run `ssh_execute` per profile SEQUENTIALLY (never in parallel — apt/dnf locks and interleaved sudo prompts break).".to_string(),
            "4. For hosts needing privilege escalation, prefer `ssh_sudo_execute` over embedding passwords in the command.".to_string(),
            "5. Summarize per host: OK / FAILED (with the tail of stderr), and stop the rollout on the first failure unless I say otherwise.".to_string(),
            String::new(),
            "Never print passwords or private keys. Never chain hosts with unreviewed shell metacharacters in the command.".to_string(),
        ].join("\n");
        vec![json!({
            "role": "user",
            "content": { "type": "text", "text": body }
        })]
    } else {
        prompt.messages.clone()
    };
    Ok(json!({ "description": prompt.description, "messages": messages }))
}

pub async fn run_stdio(runtime: &Runtime) -> Result<(), String> {
    let stdin = tokio::io::stdin();
    let mut reader = BufReader::new(stdin).lines();
    let mut stdout = tokio::io::stdout();
    while let Some(line) = reader.next_line().await.map_err(|e| e.to_string())? {
        if line.trim().is_empty() {
            continue;
        }
        let request: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(err) => {
                yaet_exec::record_parse_error("mcp", &err.to_string());
                let response = error_response(Value::Null, -32700, &format!("Parse error: {err}"));
                stdout
                    .write_all(format!("{}\n", response).as_bytes())
                    .await
                    .map_err(|e| e.to_string())?;
                stdout.flush().await.map_err(|e| e.to_string())?;
                continue;
            }
        };
        if request.get("method").and_then(Value::as_str) == Some("notifications/initialized") {
            continue;
        }
        if let Some(response) = handle_request(runtime, &request).await {
            if request.get("id").is_some() {
                stdout
                    .write_all(format!("{}\n", response).as_bytes())
                    .await
                    .map_err(|e| e.to_string())?;
                stdout.flush().await.map_err(|e| e.to_string())?;
            }
        }
    }
    Ok(())
}
