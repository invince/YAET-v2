//! OpenAI-compatible AI provider client: model listing, chat and streaming
//! chat (SSE).
//!
//! Mirrors v1 `adapter/ai/aiClient.js` + `adapter/ai/functionLoop.js`:
//! - `stream_options` retry (some servers reject the field)
//! - SSE `data:` parsing, `[DONE]`, usage-only final chunks, buffered JSON fallback
//! - idle + total stream timeouts
//! - abort via a cancellation token (Stop button / switching chats)

use std::time::Duration;

use futures_util::StreamExt;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::watch;

#[derive(Debug, thiserror::Error)]
pub enum AiError {
    #[error("Cancelled by user")]
    Cancelled,
    #[error("AI request timed out after {0}ms")]
    Timeout(u64),
    #[error("AI API error ({status}): {message}")]
    Api { status: u16, message: String },
    #[error("Failed to parse AI response: {0}")]
    Parse(String),
    #[error("{0}")]
    Other(String),
}

impl AiError {
    pub fn is_cancelled(&self) -> bool {
        matches!(self, Self::Cancelled)
    }
}

#[derive(Debug, Clone)]
pub struct CancelToken {
    cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    tx: watch::Sender<bool>,
}

impl CancelToken {
    pub fn new() -> Self {
        let (tx, _) = watch::channel(false);
        Self {
            cancelled: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            tx,
        }
    }
    pub fn cancel(&self) {
        self.cancelled
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = self.tx.send(true);
    }
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(std::sync::atomic::Ordering::SeqCst)
    }
    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let mut rx = self.tx.subscribe();
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return;
            }
        }
    }
}

impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}

/// Event emitted by a streaming chat call, matching v1 `ai.web-chunk`
/// payloads (`chunk`, `full`, `done`, `usage`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StreamEvent {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chunk: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub full: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub done: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<TokenUsage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct TokenUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
}

#[derive(Debug, Clone)]
pub struct ChatOptions {
    pub timeout_ms: u64,
    pub cancel: Option<CancelToken>,
}

impl Default for ChatOptions {
    fn default() -> Self {
        Self {
            timeout_ms: 120_000,
            cancel: None,
        }
    }
}

fn api_base(api_url: &str) -> String {
    api_url.trim().trim_end_matches('/').to_string()
}

fn models_url(api_url: &str) -> String {
    let base = api_base(api_url);
    if base.ends_with("/models") {
        base
    } else {
        format!("{base}/models")
    }
}

fn chat_url(api_url: &str) -> String {
    format!("{}/chat/completions", api_base(api_url))
}

fn parse_error_body(status: u16, body: &str) -> AiError {
    let message = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("error")
                .and_then(|e| e.get("message").and_then(Value::as_str).map(str::to_string)
                    .or_else(|| e.as_str().map(str::to_string)))
        })
        .unwrap_or_else(|| {
            let trimmed = body.trim();
            if trimmed.is_empty() {
                format!("HTTP {status}")
            } else {
                trimmed.chars().take(300).collect()
            }
        });
    AiError::Api { status, message }
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

/// GET `<apiUrl>/models` → model ids.
pub async fn fetch_models(
    api_url: &str,
    token: &str,
    opts: ChatOptions,
) -> Result<Vec<String>, AiError> {
    let client = Client::builder()
        .build()
        .map_err(|e| AiError::Other(e.to_string()))?;
    let request = client
        .get(models_url(api_url))
        .header("Authorization", bearer(token))
        .timeout(Duration::from_millis(opts.timeout_ms.max(1000)));
    let response = tokio::select! {
        _ = cancel_future(&opts.cancel) => return Err(AiError::Cancelled),
        res = request.send() => res.map_err(map_reqwest_timeout(opts.timeout_ms))?,
    };
    let status = response.status().as_u16();
    let text = response.text().await.map_err(|e| AiError::Other(e.to_string()))?;
    if !(200..300).contains(&status) {
        return Err(parse_error_body(status, &text));
    }
    let value: Value = serde_json::from_str(&text).map_err(|e| AiError::Parse(e.to_string()))?;
    let items = value.get("data").and_then(Value::as_array).cloned().unwrap_or_default();
    Ok(items
        .into_iter()
        .filter_map(|m| {
            m.get("id")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| m.as_str().map(str::to_string))
        })
        .collect())
}

async fn cancel_future(cancel: &Option<CancelToken>) {
    match cancel {
        Some(token) => token.cancelled().await,
        None => std::future::pending::<()>().await,
    }
}

fn map_reqwest_timeout(timeout_ms: u64) -> impl FnOnce(reqwest::Error) -> AiError {
    move |err| {
        if err.is_timeout() {
            AiError::Timeout(timeout_ms)
        } else {
            AiError::Other(err.to_string())
        }
    }
}

/// POST `<apiUrl>/chat/completions` (non-streaming).
pub async fn call_chat(
    api_url: &str,
    token: &str,
    model: &str,
    messages: &[Value],
    opts: ChatOptions,
) -> Result<Value, AiError> {
    let body = json!({ "model": model, "messages": messages });
    post_json(api_url, token, &body, opts).await
}

/// POST `<apiUrl>/chat/completions` with tool definitions.
pub async fn call_chat_with_tools(
    api_url: &str,
    token: &str,
    model: &str,
    messages: &[Value],
    tools: &[Value],
    opts: ChatOptions,
) -> Result<Value, AiError> {
    let body = json!({
        "model": model,
        "messages": messages,
        "tools": tools,
        "tool_choice": "auto",
    });
    post_json(api_url, token, &body, opts).await
}

async fn post_json(
    api_url: &str,
    token: &str,
    body: &Value,
    opts: ChatOptions,
) -> Result<Value, AiError> {
    let client = Client::builder()
        .build()
        .map_err(|e| AiError::Other(e.to_string()))?;
    let payload = serde_json::to_string(body).map_err(|e| AiError::Other(e.to_string()))?;
    let request = client
        .post(chat_url(api_url))
        .header("Authorization", bearer(token))
        .header("Content-Type", "application/json")
        .timeout(Duration::from_millis(opts.timeout_ms.max(1000)))
        .body(payload);
    let response = tokio::select! {
        _ = cancel_future(&opts.cancel) => return Err(AiError::Cancelled),
        res = request.send() => res.map_err(map_reqwest_timeout(opts.timeout_ms))?,
    };
    let status = response.status().as_u16();
    let text = response.text().await.map_err(|e| AiError::Other(e.to_string()))?;
    if !(200..300).contains(&status) {
        return Err(parse_error_body(status, &text));
    }
    serde_json::from_str(&text)
        .map_err(|e| AiError::Parse(format!("{e}. Raw: {}", text.chars().take(200).collect::<String>())))
}

/// Streaming chat (OpenAI-compatible `stream: true` SSE). Calls `on_event`
/// with `chunk` deltas, a terminal `done`, and optional `usage`. Resolves with
/// `{ content }` when the stream ends. Servers that ignore `stream` and return
/// buffered JSON are handled as a single `full` + `done`.
pub async fn call_chat_stream<F>(
    api_url: &str,
    token: &str,
    model: &str,
    messages: &[Value],
    opts: ChatOptions,
    mut on_event: F,
) -> Result<Value, AiError>
where
    F: FnMut(StreamEvent),
{
    match call_chat_stream_attempt(api_url, token, model, messages, &opts, &mut on_event, true).await {
        Ok(v) => Ok(v),
        Err(err) => {
            if opts.cancel.as_ref().map(|c| c.is_cancelled()).unwrap_or(false) {
                return Err(err);
            }
            if let AiError::Api { message, .. } = &err {
                if message.to_lowercase().contains("stream_options") {
                    return call_chat_stream_attempt(api_url, token, model, messages, &opts, &mut on_event, false).await;
                }
            }
            Err(err)
        }
    }
}

async fn call_chat_stream_attempt<F>(
    api_url: &str,
    token: &str,
    model: &str,
    messages: &[Value],
    opts: &ChatOptions,
    on_event: &mut F,
    with_stream_options: bool,
) -> Result<Value, AiError>
where
    F: FnMut(StreamEvent),
{
    let idle_ms = opts.timeout_ms.max(15_000);
    let max_total_ms = (idle_ms * 4).max(300_000);
    let mut body = json!({ "model": model, "messages": messages, "stream": true });
    if with_stream_options {
        body["stream_options"] = json!({ "include_usage": true });
    }
    let client = Client::builder()
        .build()
        .map_err(|e| AiError::Other(e.to_string()))?;
    let payload = serde_json::to_string(&body).map_err(|e| AiError::Other(e.to_string()))?;
    let request = client
        .post(chat_url(api_url))
        .header("Authorization", bearer(token))
        .header("Content-Type", "application/json")
        .header("Accept", "text/event-stream")
        .body(payload);
    let response = tokio::select! {
        _ = cancel_future(&opts.cancel) => return Err(AiError::Cancelled),
        res = request.send() => res.map_err(map_reqwest_timeout(opts.timeout_ms))?,
    };
    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        let text = response.text().await.unwrap_or_default();
        return Err(parse_error_body(status, &text));
    }
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let mut sse_mode = content_type.contains("text/event-stream");
    let mut mode_decided = sse_mode;
    let mut stream = response.bytes_stream();
    let mut full = String::new();
    let mut sse_buf = String::new();
    let mut raw_body = String::new();
    let started = tokio::time::Instant::now();
    let mut last_data = tokio::time::Instant::now();
    let mut failed: Option<AiError> = None;

    loop {
        let remaining_idle = Duration::from_millis(idle_ms).saturating_sub(last_data.elapsed());
        let remaining_total = Duration::from_millis(max_total_ms).saturating_sub(started.elapsed());
        if remaining_idle.is_zero() {
            failed = Some(AiError::Other(format!(
                "AI stream stalled (no data for {}s)",
                idle_ms / 1000
            )));
            break;
        }
        if remaining_total.is_zero() {
            failed = Some(AiError::Other(format!(
                "AI stream exceeded maximum duration ({}s)",
                max_total_ms / 1000
            )));
            break;
        }
        let wait = remaining_idle.min(remaining_total);
        let next = tokio::select! {
            _ = cancel_future(&opts.cancel) => { failed = Some(AiError::Cancelled); break; }
            chunk = tokio::time::timeout(wait, stream.next()) => chunk,
        };
        match next {
            Err(_) => {
                failed = Some(AiError::Other(format!(
                    "AI stream stalled (no data for {}s)",
                    idle_ms / 1000
                )));
                break;
            }
            Ok(None) => break,
            Ok(Some(Err(err))) => {
                failed = Some(AiError::Other(err.to_string()));
                break;
            }
            Ok(Some(Ok(bytes))) => {
                last_data = tokio::time::Instant::now();
                let text = String::from_utf8_lossy(&bytes).into_owned();
                if !mode_decided {
                    let head = format!("{raw_body}{text}");
                    if head.trim_start().starts_with("data:") || head.trim_start().starts_with(':') {
                        sse_mode = true;
                    }
                    mode_decided = true;
                }
                if sse_mode {
                    sse_buf.push_str(&text);
                    process_sse_lines(&mut sse_buf, &mut full, on_event)?;
                } else {
                    raw_body.push_str(&text);
                }
            }
        }
    }

    if let Some(err) = failed {
        return Err(err);
    }

    if !sse_mode {
        let parsed: Value = serde_json::from_str(&raw_body).map_err(|e| {
            AiError::Parse(format!(
                "{e}. Raw: {}",
                raw_body.chars().take(200).collect::<String>()
            ))
        })?;
        full = parsed
            .pointer("/choices/0/message/content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if !full.is_empty() {
            on_event(StreamEvent {
                chunk: None,
                full: Some(full.clone()),
                done: None,
                usage: None,
            });
        }
        if let Some(usage) = parsed.get("usage") {
            on_event(StreamEvent {
                chunk: None,
                full: None,
                done: None,
                usage: Some(parse_usage(usage)),
            });
        }
    } else if !sse_buf.trim().is_empty() {
        sse_buf.push('\n');
        process_sse_lines(&mut sse_buf, &mut full, on_event)?;
    }
    on_event(StreamEvent {
        chunk: None,
        full: None,
        done: Some(true),
        usage: None,
    });
    Ok(json!({ "content": full }))
}

fn parse_usage(usage: &Value) -> TokenUsage {
    let prompt = usage.get("prompt_tokens").and_then(Value::as_u64).unwrap_or(0);
    let completion = usage
        .get("completion_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let total = usage
        .get("total_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(prompt + completion);
    TokenUsage {
        prompt_tokens: prompt,
        completion_tokens: completion,
        total_tokens: total,
    }
}

fn process_sse_lines<F>(buf: &mut String, full: &mut String, on_event: &mut F) -> Result<(), AiError>
where
    F: FnMut(StreamEvent),
{
    let mut parts: Vec<String> = buf.split('\n').map(str::to_string).collect();
    let tail = parts.pop().unwrap_or_default();
    *buf = tail;
    for line in parts {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(':') {
            continue;
        }
        let Some(payload) = trimmed.strip_prefix("data:") else {
            continue;
        };
        let payload = payload.trim();
        if payload == "[DONE]" {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(payload) else {
            continue;
        };
        if let Some(err) = value.get("error") {
            let message = err
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| err.get("code").map(|c| c.to_string()))
                .unwrap_or_else(|| err.to_string());
            return Err(AiError::Other(format!("AI API error: {message}")));
        }
        if let Some(usage) = value.get("usage") {
            on_event(StreamEvent {
                chunk: None,
                full: None,
                done: None,
                usage: Some(parse_usage(usage)),
            });
        }
        let delta = value
            .pointer("/choices/0/delta/content")
            .and_then(Value::as_str);
        if let Some(delta) = delta {
            if !delta.is_empty() {
                full.push_str(delta);
                on_event(StreamEvent {
                    chunk: Some(delta.to_string()),
                    full: None,
                    done: None,
                    usage: None,
                });
            }
        }
    }
    Ok(())
}

/// Providers may restrict tools via `enabledTools`; `None` means every tool.
pub fn filter_tool_definitions(defs: Vec<Value>, enabled: Option<&[String]>) -> Vec<Value> {
    match enabled {
        None => defs,
        Some(allowed) => defs
            .into_iter()
            .filter(|def| {
                def.pointer("/function/name")
                    .and_then(Value::as_str)
                    .map(|name| allowed.iter().any(|a| a == name))
                    .unwrap_or(false)
            })
            .collect(),
    }
}

pub fn estimate_messages_tokens(messages: &[Value]) -> usize {
    let mut len = 0usize;
    for m in messages {
        match m.get("content") {
            Some(Value::String(s)) => len += s.len(),
            Some(Value::Array(parts)) => {
                for part in parts {
                    if let Some(text) = part.get("text").and_then(Value::as_str) {
                        len += text.len();
                    }
                }
            }
            _ => {}
        }
        if let Some(calls) = m.get("tool_calls").and_then(Value::as_array) {
            for call in calls {
                if let Some(args) = call.pointer("/function/arguments").and_then(Value::as_str) {
                    len += args.len();
                }
            }
        }
    }
    len.div_ceil(4)
}

