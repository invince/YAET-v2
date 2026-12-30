//! Tauri commands for the AI provider (web mode) and the ACP stdio surface.
//!
//! The chat logic — provider calls, the tool-calling function loop and the
//! in-process ACP prompt bridge — lives in `yaet_surfaces::ai_chat` so the GUI
//! and any headless caller share one implementation. This file is the thin
//! adapter: it resolves the provider settings, injects the Tauri approval
//! channel, emits events (`ai.web-chunk`, `ai.tool-progress`, `acp.chunk`) and
//! wraps each command in the IPC audit lifecycle.
//!
//! Channel names (frontend `ElectronConstant`):
//! - `ai.fetch-models`, `ai.send-chat`, `ai.send-with-tools`,
//!   `ai.send-chat-stream`, `ai.read-context-file`
//! - `acp.send`, `acp.fetch-models`, `acp.close`
//!
//! The tool-dispatch path (ssh pool leases etc.) is not `Send`, so the
//! commands that run tool loops (`ai.send-with-tools`) and the ACP prompt
//! dispatch (`acp.send`) are synchronous commands that drive the async loop on
//! a dedicated runtime via `block_on`.

use std::sync::Arc;

use serde_json::{json, Value};
use tauri::{AppHandle, Emitter};
use yaet_exec::ApprovalChannel;
use yaet_surfaces::ai_chat;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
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

pub async fn fetch_models_command(api_url: String, token: String) -> Result<Vec<String>, String> {
    ai_chat::fetch_models(&api_url, &token).await
}

pub async fn send_chat_command(
    api_url: String,
    token: String,
    model: String,
    messages: Value,
) -> Result<Value, String> {
    ai_chat::send_chat(&api_url, &token, &model, messages).await
}

pub async fn send_chat_stream_command(
    app: AppHandle,
    api_url: String,
    token: String,
    model: String,
    messages: Value,
) -> Result<Value, String> {
    let emitter_app = app.clone();
    ai_chat::send_chat_stream(&api_url, &token, &model, messages, move |event| {
        let payload = serde_json::to_value(&event).unwrap_or(Value::Null);
        let _ = emitter_app.emit(&crate::support::event_name("ai.web-chunk"), payload);
    })
    .await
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
    ai_chat::read_context_file(&file_path)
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
    let messages = ai_chat::messages_from_value(&messages)?;
    let runtime = yaet_surfaces::load_runtime()?;
    let tools = ai_chat::tool_definitions_from_runtime(&runtime);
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
    rt.block_on(ai_chat::run_function_loop(
        &api_url,
        &token,
        &model,
        messages,
        tools,
        &runtime,
        approval,
        0,
        |tool_name, args, outcome| {
            emit_tool_progress(&app, tool_name, args, outcome.clone());
        },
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

fn acp_send_inner(
    app: AppHandle,
    command: String,
    args: String,
    model: String,
    messages: Value,
) -> Result<String, String> {
    let _ = (&command, &args, &model);
    let runtime = yaet_surfaces::load_runtime()?;
    // The tool dispatch inside session/prompt is not Send; drive the
    // request sequence on a dedicated runtime.
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let text = rt.block_on(ai_chat::run_acp_prompt(&runtime, &messages))?;
    // The frontend ACP chunk listener expects {full, done} to settle.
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
    ai_chat::fetch_models(&api_url, &token).await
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
