//! Tauri commands for the AI provider (web mode) and the ACP stdio
//! surface, backed by the `yaet-ai` client and the `yaet-surfaces` runtime.
//!
//! Channel names (frontend `ElectronConstant`):
//! - `ai.fetch-models`, `ai.send-chat`, `ai.send-with-tools`,
//!   `ai.send-chat-stream`, `ai.read-context-file`
//! - `acp.send`, `acp.fetch-models`, `acp.close`
//!
//! Streaming chunks are emitted on `ai.web-chunk` (AI) and `acp.chunk`
//! (ACP). Tool progress for `ai.send-with-tools` goes to `ai.tool-progress`.
//!
//! The tool-dispatch path (ssh pool leases etc.) is not `Send`, so the
//! commands that run tool loops (`ai.send-with-tools`) and the ACP
//! prompt dispatch (`acp.send`) are synchronous commands that drive the
//! async loop on a dedicated runtime via `block_on`.

use std::sync::Arc;

use serde_json::{json, Value};
use tauri::{AppHandle, Emitter};
use yaet_ai::{self, ChatOptions, StreamEvent};
use yaet_exec::ApprovalChannel;
use yaet_surfaces;

const MAX_LOOP_DEPTH: usize = 10;
const MAX_LOOP_TOKENS: usize = 100_000;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn messages_from_value(messages: &Value) -> Result<Vec<Value>, String> {
    match messages {
        Value::Array(items) => Ok(items.clone()),
        _ => Err("messages must be a JSON array".into()),
    }
}

fn tool_definitions_from_runtime(runtime: &yaet_surfaces::Runtime) -> Vec<Value> {
    runtime
        .registry
        .tools()
        .iter()
        .map(|tool| {
            json!({
                "type": "function",
                "function": {
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": tool.input_schema,
                }
            })
        })
        .collect()
}

fn emit_tool_progress(app: &AppHandle, tool_name: &str, args: &Value, entry: Value) {
    let payload = json!({
        "toolName": tool_name,
        "args": args,
        "result": entry.get("result").cloned().unwrap_or(Value::Null),
        "error": entry.get("error").cloned().unwrap_or(Value::Null),
        "ts": now_ms(),
    });
    let _ = app.emit(&crate::support::event_name("ai.tool-progress"), payload);
}

/// The AI function-call loop: call the model with tool definitions, execute
/// each requested tool through the shared runtime (policy/approval via
/// `yaet-exec`), append tool results, and repeat until the model stops
/// calling tools or the depth/token budget is hit.
async fn run_function_loop(
    app: &AppHandle,
    api_url: &str,
    token: &str,
    model: &str,
    mut messages: Vec<Value>,
    tools: Vec<Value>,
    runtime: &yaet_surfaces::Runtime,
    approval: Option<Arc<dyn ApprovalChannel>>,
    mut depth: usize,
) -> Result<Value, String> {
    loop {
        if depth > MAX_LOOP_DEPTH {
            return Ok(json!({
                "choices": [{ "message": { "role": "assistant", "content": "Tool call limit reached. Please refine your request." } }]
            }));
        }
        if yaet_ai::estimate_messages_tokens(&messages) > MAX_LOOP_TOKENS {
            return Ok(json!({
                "choices": [{ "message": { "role": "assistant", "content": "Context budget exceeded. Please start a new chat or narrow the request." } }]
            }));
        }

        let opts = ChatOptions::default();
        let response = yaet_ai::call_chat_with_tools(api_url, token, model, &messages, &tools, opts)
            .await
            .map_err(|e| e.to_string())?;

        let Some(choice) = response.pointer("/choices/0").cloned() else {
            return Err("AI response had no choices".into());
        };
        let Some(message) = choice.get("message").cloned() else {
            return Err("AI response had no message".into());
        };
        let has_tool_calls = message
            .get("tool_calls")
            .and_then(Value::as_array)
            .map(|a| !a.is_empty())
            .unwrap_or(false);
        if !has_tool_calls {
            return Ok(response);
        }

        // The model asked for tools: remember its message, run the tools,
        // and loop. Tool results become `role: "tool"` messages.
        messages.push(message.clone());
        if let Some(calls) = message.get("tool_calls").and_then(Value::as_array) {
            for call in calls {
                let tool_name = call
                    .pointer("/function/name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let args_str = call
                    .pointer("/function/arguments")
                    .and_then(Value::as_str)
                    .unwrap_or("{}");
                let args: Value = serde_json::from_str(args_str).unwrap_or(json!({}));
                let tool_call_id = call
                    .pointer("/id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                // The dispatch outcome: a successful tool result, or an
                // error object when the tool failed / was denied.
                let outcome = match yaet_surfaces::tools::dispatch(
                    runtime,
                    &tool_name,
                    args.clone(),
                    "ai",
                    approval.clone(),
                )
                .await
                .value
                {
                    Ok(value) => json!({ "result": value }),
                    Err(err) => json!({ "error": err.message }),
                };
                emit_tool_progress(app, &tool_name, &args, outcome.clone());
                messages.push(json!({
                    "role": "tool",
                    "tool_call_id": tool_call_id,
                    "content": serde_json::to_string(&outcome).unwrap_or_default(),
                }));
            }
        }
        depth += 1;
    }
}

pub async fn fetch_models_command(api_url: String, token: String) -> Result<Vec<String>, String> {
    let models = yaet_ai::fetch_models(&api_url, &token, ChatOptions::default())
        .await
        .map_err(|e| e.to_string())?;
    Ok(models)
}

pub async fn send_chat_command(
    api_url: String,
    token: String,
    model: String,
    messages: Value,
) -> Result<Value, String> {
    let messages = messages_from_value(&messages)?;
    let response = yaet_ai::call_chat(
        &api_url,
        &token,
        &model,
        &messages,
        ChatOptions::default(),
    )
    .await
    .map_err(|e| e.to_string())?;
    Ok(response)
}

pub async fn send_chat_stream_command(
    app: AppHandle,
    api_url: String,
    token: String,
    model: String,
    messages: Value,
) -> Result<Value, String> {
    let messages = messages_from_value(&messages)?;
    let emitter_app = app.clone();
    let result = yaet_ai::call_chat_stream(
        &api_url,
        &token,
        &model,
        &messages,
        ChatOptions::default(),
        move |event: StreamEvent| {
            let payload = serde_json::to_value(&event).unwrap_or(Value::Null);
            let _ = emitter_app.emit(&crate::support::event_name("ai.web-chunk"), payload);
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    Ok(result)
}

pub fn read_context_file_command(file_path: String) -> Value {
    let path = std::path::PathBuf::from(&file_path);
    if !path.exists() {
        return json!({"success": false, "error": "File not found"});
    }
    match std::fs::read(&path) {
        Ok(bytes) => {
            let len = bytes.len();
            let max = 64 * 1024;
            let text = String::from_utf8_lossy(&bytes).into_owned();
            let truncated = text.len() > max;
            let content = if truncated {
                text[..max].to_string()
            } else {
                text
            };
            json!({
                "success": true,
                "content": content,
                "truncated": truncated,
                "bytes": len,
            })
        }
        Err(err) => json!({"success": false, "error": err.to_string()}),
    }
}

fn ai_provider_settings() -> Option<(String, String)> {
    let store = yaet_core::ConfigStore::new(yaet_core::app_config_path());
    let settings = store.load_json(yaet_core::SETTINGS_JSON).ok().flatten()?;
    let ai = settings.get("ai")?.as_object()?;
    let api_url = ai.get("apiUrl").and_then(Value::as_str)?.to_string();
    let token = ai.get("token").and_then(Value::as_str)?.to_string();
    if api_url.is_empty() || token.is_empty() {
        return None;
    }
    Some((api_url, token))
}

async fn ai_fetch_models_inner(api_url: String, token: String) -> Result<Vec<String>, String> {
    fetch_models_command(api_url, token).await
}

#[tauri::command]
pub async fn ai_fetch_models(api_url: String, token: String) -> Result<Vec<String>, String> {
    crate::audit::run_command::<_, _, Vec<String>, String>(
        "ai.fetch-models",
        serde_json::json!({ "api_url": api_url }),
        move || async move { ai_fetch_models_inner(api_url, token).await },
    )
    .await
}



async fn ai_send_chat_inner(
    api_url: String,
    token: String,
    model: String,
    messages: Value,
    chat_session_id: Option<String>,
) -> Result<Value, String> {
    let _ = chat_session_id;
    send_chat_command(api_url, token, model, messages).await
}

#[tauri::command]
pub async fn ai_send_chat(
    api_url: String,
    token: String,
    model: String,
    messages: Value,
    chat_session_id: Option<String>,
) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "ai.send-chat",
        serde_json::json!({ "model": model, "chat_session_id": chat_session_id }),
        move || async move { ai_send_chat_inner(api_url, token, model, messages, chat_session_id).await },
    )
    .await
}



async fn ai_send_chat_stream_inner(
    app: AppHandle,
    api_url: String,
    token: String,
    model: String,
    messages: Value,
    chat_session_id: Option<String>,
) -> Result<Value, String> {
    let _ = chat_session_id;
    send_chat_stream_command(app, api_url, token, model, messages).await
}

#[tauri::command]
pub async fn ai_send_chat_stream(
    app: AppHandle,
    api_url: String,
    token: String,
    model: String,
    messages: Value,
    chat_session_id: Option<String>,
) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "ai.send-chat-stream",
        serde_json::json!({ "model": model, "chat_session_id": chat_session_id }),
        move || async move { ai_send_chat_stream_inner(app, api_url, token, model, messages, chat_session_id).await },
    )
    .await
}



fn ai_read_context_file_inner(file_path: String) -> Value {
    read_context_file_command(file_path)
}

#[tauri::command]
pub async fn ai_read_context_file(file_path: String) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "ai.read-context-file",
        serde_json::json!({ "file_path": file_path }),
        move || async move { Ok(ai_read_context_file_inner(file_path)) },
    )
    .await
}



fn ai_send_with_tools_inner(
    app: AppHandle,
    approval_state: tauri::State<'_, Arc<crate::approval_bridge::ApprovalBridgeState>>,
    api_url: String,
    token: String,
    model: String,
    messages: Value,
    cross_session_access: bool,
    use_context: bool,
    chat_session_id: Option<String>,
    active_tab_id: Option<String>,
) -> Result<Value, String> {
    // cross_session_access / use_context / chat_session_id / active_tab_id
    // are accepted for frontend compatibility; tool execution goes through
    // the shared runtime (policy + grants), which already enforces the
    // cross-session and context-file rules per tool.
    let _ = (
        &cross_session_access,
        &use_context,
        &chat_session_id,
        &active_tab_id,
    );
    let messages = messages_from_value(&messages)?;
    let runtime = yaet_surfaces::load_runtime().map_err(|e| e)?;
    let tools = tool_definitions_from_runtime(&runtime);
    let approval: Option<Arc<dyn ApprovalChannel>> = Some(Arc::new(
        crate::approval_bridge::TauriApprovalChannel::new(
            app.clone(),
            approval_state.inner().clone(),
            yaet_core::app_config_path(),
        ),
    ));
    // The tool-dispatch path is not Send; drive the loop on a dedicated
    // runtime and block until it finishes.
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let app = app.clone();
    rt.block_on(run_function_loop(
        &app,
        &api_url,
        &token,
        &model,
        messages,
        tools,
        &runtime,
        approval,
        0,
    ))
}

#[tauri::command]
pub async fn ai_send_with_tools(
    app: AppHandle,
    approval_state: tauri::State<'_, Arc<crate::approval_bridge::ApprovalBridgeState>>,
    api_url: String,
    token: String,
    model: String,
    messages: Value,
    cross_session_access: bool,
    use_context: bool,
    chat_session_id: Option<String>,
    active_tab_id: Option<String>,
) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "ai.send-with-tools",
        serde_json::json!({ "model": model, "cross_session_access": cross_session_access, "use_context": use_context, "chat_session_id": chat_session_id, "active_tab_id": active_tab_id }),
        move || async move { ai_send_with_tools_inner(app, approval_state, api_url, token, model, messages, cross_session_access, use_context, chat_session_id, active_tab_id) },
    )
    .await
}



fn prompt_text_from_messages(messages: &Value) -> String {
    match messages {
        Value::Array(items) => items
            .iter()
            .filter_map(|m| {
                match m {
                    Value::String(s) => Some(s.clone()),
                    Value::Object(obj) => match obj.get("content") {
                        Some(Value::String(s)) => Some(s.clone()),
                        Some(Value::Array(parts)) => Some(
                            parts
                                .iter()
                                .filter_map(|p| {
                                    p.get("text")
                                        .and_then(Value::as_str)
                                        .map(str::to_string)
                                })
                                .collect::<Vec<_>>()
                                .join("\n"),
                        ),
                        _ => None,
                    },
                    _ => None,
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

fn acp_send_inner(
    app: AppHandle,
    command: String,
    args: String,
    model: String,
    messages: Value,
) -> Result<String, String> {
    let _ = (&command, &args, &model);
    let runtime = yaet_surfaces::load_runtime().map_err(|e| e)?;
    let server = yaet_surfaces::acp::AcpServer::default();
    let prompt_text = prompt_text_from_messages(&messages);

    // Serve the ACP protocol in-process for this request: initialize,
    // session/new, session/prompt (the messages become the prompt).
    // The tool dispatch inside session/prompt is not Send; drive the
    // request sequence on a dedicated runtime.
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let result = rt.block_on(async move {
        let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}});
        let resp = match server.handle_request(&runtime, &init).await {
            Some(r) => r,
            None => return Err("no response".into()),
        };
        if resp.get("error").is_some() {
            return Err(
                resp["error"]["message"]
                    .as_str()
                    .unwrap_or("acp initialize failed")
                    .to_string(),
            );
        }
        let new = json!({"jsonrpc":"2.0","id":2,"method":"session/new","params":{}});
        let resp = match server.handle_request(&runtime, &new).await {
            Some(r) => r,
            None => return Err("no response".into()),
        };
        let Some(session_id) = resp
            .pointer("/result/sessionId")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            return Err("acp session/new returned no sessionId".into());
        };
        let prompt_req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/prompt",
            "params": { "sessionId": session_id, "prompt": prompt_text.clone() }
        });
        let resp = match server.handle_request(&runtime, &prompt_req).await {
            Some(r) => r,
            None => return Err("no response".into()),
        };
        resp.pointer("/result/content/text")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| "acp session/prompt returned no text".to_string())
    });
    let text = result.map_err(|e| e)?;
    // The frontend ACP chunk listener expects {full, done} to settle.
    let app = app.clone();
    let payload = json!({"full": text, "done": true});
    let _ = app.emit(&crate::support::event_name("acp.chunk"), payload);
    Ok(text)
}

#[tauri::command]
pub async fn acp_send(
    app: AppHandle,
    command: String,
    args: String,
    model: String,
    messages: Value,
) -> Result<String, String> {
    crate::audit::run_command::<_, _, String, String>(
        "acp.send",
        serde_json::json!({ "command": command, "model": model }),
        move || async move { acp_send_inner(app, command, args, model, messages) },
    )
    .await
}



async fn acp_fetch_models_inner(command: String, args: String) -> Result<Vec<String>, String> {
    let _ = (&command, &args);
    let Some((api_url, token)) = ai_provider_settings() else {
        return Ok(Vec::new());
    };
    let models = yaet_ai::fetch_models(&api_url, &token, ChatOptions::default())
        .await
        .map_err(|e| e.to_string())?;
    Ok(models)
}

#[tauri::command]
pub async fn acp_fetch_models(command: String, args: String) -> Result<Vec<String>, String> {
    crate::audit::run_command::<_, _, Vec<String>, String>(
        "acp.fetch-models",
        serde_json::json!({ "command": command }),
        move || async move { acp_fetch_models_inner(command, args).await },
    )
    .await
}



fn acp_close_inner(command: String, args: String, model: String) -> Result<Value, String> {
    let _ = (&command, &args, &model);
    Ok(json!({}))
}

#[tauri::command]
pub async fn acp_close(command: String, args: String, model: String) -> Result<Value, String> {
    crate::audit::run_command::<_, _, Value, String>(
        "acp.close",
        serde_json::json!({ "command": command, "model": model }),
        move || async move { acp_close_inner(command, args, model) },
    )
    .await
}


