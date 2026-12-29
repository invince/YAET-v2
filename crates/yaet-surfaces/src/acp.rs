//! ACP server (stdio JSON-RPC 2.0) over the same Rust tool runtime.
//! Mirrors v1 `adapter/acp/server.js`: initialize, session/new,
//! session/prompt, session/close, tools/list, tools/call, plus
//! `session/update` chunks for prompt streaming compatibility.

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::tools::{dispatch, text_of, tool_definitions};
use crate::Runtime;

pub const PROMPT_EXCLUDED_TOOLS: [&str; 5] = [
    "session_attach",
    "session_send",
    "session_read",
    "session_close",
    "session_list",
];

#[derive(Clone)]
struct Session {
    cwd: String,
    model: Option<String>,
}

pub struct AcpServer {
    sessions: Mutex<HashMap<String, Session>>,
    seq: std::sync::atomic::AtomicU64,
}

impl Default for AcpServer {
    fn default() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            seq: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

fn create_error(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

impl AcpServer {
    fn new_session_id(&self) -> String {
        let n = self
            .seq
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        format!("acp-session-{now}-{n}")
    }

    pub async fn handle_request(&self, runtime: &Runtime, request: &Value) -> Option<Value> {
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let method = request.get("method").and_then(Value::as_str).unwrap_or("");
        if method == "notifications/initialized" || method.starts_with("notifications/") {
            return None;
        }
        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": 1,
                    "serverCapabilities": { "tools": true, "sessions": true },
                    "serverInfo": { "name": "YAET ACP Server", "version": env!("CARGO_PKG_VERSION") },
                }
            }),
            "session/new" => {
                let session_id = self.new_session_id();
                let cwd = request
                    .pointer("/params/cwd")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        std::env::current_dir()
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_else(|_| ".".into())
                    });
                let model = request
                    .pointer("/params/model")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                if let Ok(mut sessions) = self.sessions.lock() {
                    sessions.insert(session_id.clone(), Session { cwd, model });
                }
                json!({ "jsonrpc": "2.0", "id": id, "result": { "sessionId": session_id } })
            }
            "session/close" => {
                let session_id = request
                    .pointer("/params/sessionId")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if let Ok(mut sessions) = self.sessions.lock() {
                    sessions.remove(session_id);
                }
                json!({ "jsonrpc": "2.0", "id": id, "result": { "closed": true } })
            }
            "session/prompt" => {
                self.session_prompt(runtime, request, id.clone()).await
            }
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tool_definitions(runtime) }
            }),
            "tools/call" => self.tools_call(runtime, request, id.clone()).await,
            other => create_error(id, -32601, &format!("Method not found: {other}")),
        };
        Some(response)
    }

    async fn tools_call(&self, runtime: &Runtime, request: &Value, id: Value) -> Value {
        let name = request
            .pointer("/params/name")
            .and_then(Value::as_str)
            .unwrap_or("");
        let args = request
            .pointer("/params/arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if name.is_empty() {
            yaet_exec::record_unknown_tool("acp", None, Some(&args), "MISSING_TOOL_NAME");
            return create_error(id, -32602, "Unknown tool: ");
        }
        match dispatch(runtime, name, args, "acp").await.value {
            Ok(value) => {
                let is_error = value.get("ok") == Some(&json!(false));
                let mut result = json!({
                    "content": { "type": "text", "text": text_of(&value) },
                });
                if is_error {
                    result["isError"] = json!(true);
                }
                json!({ "jsonrpc": "2.0", "id": id, "result": result })
            }
            Err(err) => {
                let message = if err.code == "UNKNOWN_TOOL" {
                    format!("Unknown tool: {name}")
                } else {
                    format!("Error: {}", err.message)
                };
                let code = if err.code == "UNKNOWN_TOOL" { -32602 } else { 0 };
                if code == -32602 {
                    return create_error(id, -32602, &message);
                }
                let mut result = json!({
                    "content": { "type": "text", "text": message },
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

    async fn session_prompt(&self, runtime: &Runtime, request: &Value, id: Value) -> Value {
        let session_id = request
            .pointer("/params/sessionId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let session = match self.sessions.lock().ok().and_then(|s| s.get(session_id).cloned()) {
            Some(session) => session,
            None => return create_error(id, -32602, "Invalid or missing sessionId"),
        };
        let prompt_text = match request.pointer("/params/prompt") {
            Some(Value::Array(parts)) => parts
                .iter()
                .filter_map(|p| p.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n"),
            Some(Value::String(s)) => s.clone(),
            Some(other) => other.to_string(),
            None => String::new(),
        };
        let model = request
            .pointer("/params/model")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or(session.model);
        let mut accumulated = String::new();
        for tool in runtime.registry.tools() {
            if PROMPT_EXCLUDED_TOOLS.contains(&tool.name) {
                continue;
            }
            let args = json!({ "prompt": prompt_text, "sessionId": session_id, "model": model });
            match dispatch(runtime, tool.name, args, "acp").await.value {
                Ok(value) => {
                    let rendered = if let Some(s) = value.as_str() {
                        s.to_string()
                    } else {
                        serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string())
                    };
                    accumulated.push_str(&format!("\n[Tool: {}]\n{}\n", tool.name, rendered));
                }
                Err(err) => {
                    accumulated.push_str(&format!("\n[Tool: {} Error: {}]\n", tool.name, err.message));
                }
            }
        }
        let final_text = if accumulated.is_empty() {
            "No tools available to process this prompt.".to_string()
        } else {
            accumulated
        };
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "content": { "type": "text", "text": final_text } }
        })
    }
}

pub async fn run_stdio(runtime: &Runtime) -> Result<(), String> {
    let server = AcpServer::default();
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
                yaet_exec::record_parse_error("acp", &err.to_string());
                let response = create_error(Value::Null, -32700, &format!("Parse error: {err}"));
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
        if let Some(response) = server.handle_request(runtime, &request).await {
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
