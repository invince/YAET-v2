//! Built-in AI chat surface: provider calls, the tool-calling function loop and
//! the in-process ACP prompt bridge.
//!
//! Mirrors v1 `adapter/ai/` (chat + functionLoop). Lives in `yaet-surfaces` so
//! the GUI (`src-tauri/ai_commands.rs`) and any headless caller share one
//! implementation; the Tauri layer only adapts app events and approval.

use std::sync::Arc;

use serde_json::{json, Value};
use yaet_ai::{ChatOptions, StreamEvent};
use yaet_exec::ApprovalChannel;

use crate::tools::dispatch;
use crate::Runtime;

pub const MAX_LOOP_DEPTH: usize = 10;
pub const MAX_LOOP_TOKENS: usize = 100_000;

pub fn messages_from_value(messages: &Value) -> Result<Vec<Value>, String> {
    match messages {
        Value::Array(items) => Ok(items.clone()),
        _ => Err("messages must be a JSON array".into()),
    }
}

pub fn tool_definitions_from_runtime(runtime: &Runtime) -> Vec<Value> {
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

pub async fn fetch_models(api_url: &str, token: &str) -> Result<Vec<String>, String> {
    yaet_ai::fetch_models(api_url, token, ChatOptions::default())
        .await
        .map_err(|e| e.to_string())
}

pub async fn send_chat(
    api_url: &str,
    token: &str,
    model: &str,
    messages: Value,
) -> Result<Value, String> {
    let messages = messages_from_value(&messages)?;
    yaet_ai::call_chat(api_url, token, model, &messages, ChatOptions::default())
        .await
        .map_err(|e| e.to_string())
}

pub async fn send_chat_stream<F>(
    api_url: &str,
    token: &str,
    model: &str,
    messages: Value,
    on_chunk: F,
) -> Result<Value, String>
where
    F: FnMut(StreamEvent) + Send + 'static,
{
    let messages = messages_from_value(&messages)?;
    yaet_ai::call_chat_stream(
        api_url,
        token,
        model,
        &messages,
        ChatOptions::default(),
        on_chunk,
    )
    .await
    .map_err(|e| e.to_string())
}

pub fn read_context_file(file_path: &str) -> Value {
    let path = std::path::PathBuf::from(file_path);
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

/// The AI function-call loop: call the model with tool definitions, execute
/// each requested tool through the shared runtime (policy/approval via
/// `yaet-exec`), append tool results, and repeat until the model stops
/// calling tools or the depth/token budget is hit.
///
/// `on_tool_progress(tool_name, args, outcome)` lets the caller surface
/// progress (the GUI emits `ai.tool-progress`).
pub async fn run_function_loop<F>(
    api_url: &str,
    token: &str,
    model: &str,
    messages: Vec<Value>,
    tools: Vec<Value>,
    runtime: &Runtime,
    approval: Option<Arc<dyn ApprovalChannel>>,
    mut depth: usize,
    mut on_tool_progress: F,
) -> Result<Value, String>
where
    F: FnMut(&str, &Value, &Value),
{
    let mut messages = messages;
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

        let response = yaet_ai::call_chat_with_tools(
            api_url,
            token,
            model,
            &messages,
            &tools,
            ChatOptions::default(),
        )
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
                let outcome = match dispatch(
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
                on_tool_progress(&tool_name, &args, &outcome);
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

pub fn prompt_text_from_messages(messages: &Value) -> String {
    match messages {
        Value::Array(items) => items
            .iter()
            .filter_map(|m| match m {
                Value::String(s) => Some(s.clone()),
                Value::Object(obj) => match obj.get("content") {
                    Some(Value::String(s)) => Some(s.clone()),
                    Some(Value::Array(parts)) => Some(
                        parts
                            .iter()
                            .filter_map(|p| p.get("text").and_then(Value::as_str).map(str::to_string))
                            .collect::<Vec<_>>()
                            .join("\n"),
                    ),
                    _ => None,
                },
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// Run one ACP prompt in-process: initialize → session/new → session/prompt,
/// returning the assistant text. The tool dispatch inside session/prompt is
/// not `Send`, so the caller drives this on a dedicated runtime.
pub async fn run_acp_prompt(runtime: &Runtime, messages: &Value) -> Result<String, String> {
    let server = crate::acp::AcpServer::default();
    let prompt_text = prompt_text_from_messages(messages);
    let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}});
    let resp = server
        .handle_request(runtime, &init)
        .await
        .ok_or_else(|| "no response".to_string())?;
    if resp.get("error").is_some() {
        return Err(
            resp["error"]["message"]
                .as_str()
                .unwrap_or("acp initialize failed")
                .to_string(),
        );
    }
    let new = json!({"jsonrpc":"2.0","id":2,"method":"session/new","params":{}});
    let resp = server
        .handle_request(runtime, &new)
        .await
        .ok_or_else(|| "no response".to_string())?;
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
        "params": { "sessionId": session_id, "prompt": prompt_text }
    });
    let resp = server
        .handle_request(runtime, &prompt_req)
        .await
        .ok_or_else(|| "no response".to_string())?;
    resp.pointer("/result/content/text")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| "acp session/prompt returned no text".to_string())
}
