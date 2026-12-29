//! Unit tests for the AI provider client: model listing, chat, SSE streaming
//! (with a local mock HTTP server), the stream_options retry, and the pure
//! helpers.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use yaet_ai::{
    call_chat, call_chat_stream, estimate_messages_tokens, fetch_models, filter_tool_definitions,
    CancelToken,
};

async fn read_request(sock: &mut tokio::net::TcpStream) -> String {
    let mut buf = String::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = sock.read(&mut chunk).await.unwrap();
        if n == 0 {
            break;
        }
        buf.push_str(&String::from_utf8_lossy(&chunk[..n]));
        if buf.contains("\r\n\r\n") {
            break;
        }
    }
    buf
}

async fn spawn_mock_server(responses: Vec<String>) -> (u16, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_for_count = Arc::clone(&hits);
    tokio::spawn(async move {
        for response in responses {
            let (mut sock, _) = match listener.accept().await {
                Ok(x) => x,
                Err(_) => break,
            };
            hits_for_count.fetch_add(1, Ordering::SeqCst);
            let _ = read_request(&mut sock).await;
            let resp = response.into_bytes();
            let _ = sock.write_all(&resp).await;
            let _ = sock.shutdown().await;
        }
    });
    (port, hits)
}

fn sse_body(chunks: Vec<String>, usage: Option<&Value>) -> String {
    let mut s = String::new();
    for c in chunks {
        s.push_str(&format!("data: {c}\n\n"));
    }
    if let Some(u) = usage {
        s.push_str(&format!("data: {u}\n\n"));
    }
    s.push_str("data: [DONE]\n\n");
    s
}

fn sse_response(body: String) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{body}"
    )
}

fn error_response(status: u16, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} Bad Request\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{body}"
    )
}

fn json_response(status: u16, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{body}"
    )
}

#[tokio::test]
async fn call_chat_stream_sse_emits_chunks_usage_and_done() {
    let body = sse_response(sse_body(
        vec![
            json!({"choices":[{"delta":{"content":"Hel"}}]}).to_string(),
            json!({"choices":[{"delta":{"content":"lo"}}]}).to_string(),
        ],
        Some(&json!({"usage":{"prompt_tokens":1,"completion_tokens":2,"total_tokens":3}})),
    ));
    let (port, _hits) = spawn_mock_server(vec![body]).await;
    let url = format!("http://127.0.0.1:{port}");

    let mut events: Vec<yaet_ai::StreamEvent> = Vec::new();
    let result = call_chat_stream(
        &url,
        "secret",
        "test-model",
        &[],
        yaet_ai::ChatOptions::default(),
        |ev| events.push(ev),
    )
    .await
    .unwrap();

    let chunks: Vec<&str> = events
        .iter()
        .filter_map(|e| e.chunk.as_deref())
        .collect();
    assert_eq!(chunks, vec!["Hel", "lo"]);

    let usage = events.iter().find_map(|e| e.usage.clone());
    assert_eq!(
        usage.unwrap(),
        yaet_ai::TokenUsage {
            prompt_tokens: 1,
            completion_tokens: 2,
            total_tokens: 3,
        }
    );
    assert!(events.iter().any(|e| e.done == Some(true)));

    let content = result["content"].as_str().unwrap();
    assert_eq!(content, "Hello");
}

#[tokio::test]
async fn call_chat_stream_retries_without_stream_options_when_rejected() {
    let sse = sse_response(sse_body(
        vec![json!({"choices":[{"delta":{"content":"Hi"}}]}).to_string()],
        None,
    ));
    let body = error_response(
        400,
        r#"{"error":{"message":"The model does not support stream_options."}}"#,
    );
    let (port, hits) = spawn_mock_server(vec![body, sse]).await;
    let url = format!("http://127.0.0.1:{port}");

    let mut events: Vec<yaet_ai::StreamEvent> = Vec::new();
    let result = call_chat_stream(
        &url,
        "secret",
        "test-model",
        &[],
        yaet_ai::ChatOptions::default(),
        |ev| events.push(ev),
    )
    .await
    .unwrap();

    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let content = result["content"].as_str().unwrap();
    assert_eq!(content, "Hi");
    assert!(events.iter().any(|e| e.done == Some(true)));
}

#[tokio::test]
async fn call_chat_stream_handles_buffered_json_response() {
    let body = json_response(
        200,
        r#"{"choices":[{"message":{"content":"buffered reply"}}],"usage":{"prompt_tokens":5,"completion_tokens":1,"total_tokens":6}}"#,
    );
    let (port, _hits) = spawn_mock_server(vec![body]).await;
    let url = format!("http://127.0.0.1:{port}");

    let mut events: Vec<yaet_ai::StreamEvent> = Vec::new();
    let result = call_chat_stream(
        &url,
        "secret",
        "test-model",
        &[],
        yaet_ai::ChatOptions::default(),
        |ev| events.push(ev),
    )
    .await
    .unwrap();

    assert!(events.iter().any(|e| e.full.as_deref() == Some("buffered reply")));
    assert!(events
        .iter()
        .any(|e| e.usage.as_ref().map(|u| u.total_tokens) == Some(6)));
    assert!(events.iter().any(|e| e.done == Some(true)));
    let content = result["content"].as_str().unwrap();
    assert_eq!(content, "buffered reply");
}

#[tokio::test]
async fn fetch_models_lists_model_ids() {
    let body = json_response(200, r#"{"data":[{"id":"m1"},{"id":"m2"},{"object":"model"}]}"#);
    let (port, _hits) = spawn_mock_server(vec![body]).await;
    let url = format!("http://127.0.0.1:{port}");

    let models = fetch_models(&url, "secret", yaet_ai::ChatOptions::default())
        .await
        .unwrap();
    assert_eq!(models, vec!["m1".to_string(), "m2".to_string()]);
}

#[tokio::test]
async fn call_chat_posts_and_parses_response() {
    let body = json_response(
        200,
        r#"{"choices":[{"message":{"role":"assistant","content":"hello there"}}]}"#,
    );
    let (port, _hits) = spawn_mock_server(vec![body]).await;
    let url = format!("http://127.0.0.1:{port}");

    let result = call_chat(
        &url,
        "secret",
        "test-model",
        &[json!({"role":"user","content":"hi"})],
        yaet_ai::ChatOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        result["choices"][0]["message"]["content"].as_str().unwrap(),
        "hello there"
    );
}

#[test]
fn filter_tool_definitions_respects_allowlist() {
    let defs = vec![
        json!({"type":"function","function":{"name":"a"}}),
        json!({"type":"function","function":{"name":"b"}}),
    ];
    assert_eq!(filter_tool_definitions(defs.clone(), None).len(), 2);
    let allowed = filter_tool_definitions(defs, Some(&["a".to_string()]));
    assert_eq!(
        allowed
            .iter()
            .filter_map(|d| d.pointer("/function/name").and_then(Value::as_str))
            .collect::<Vec<_>>(),
        vec!["a"]
    );
}

#[test]
fn estimate_messages_tokens_counts_text_and_tool_call_args() {
    let messages = vec![
        json!({"role":"user","content":"abcd"}),
        json!({"role":"assistant","tool_calls":[{"id":"1","function":{"arguments":"{\"x\":1}"}}]}),
    ];
    // 4 chars + 7 chars of tool-call arguments = 11 chars -> ceil(11/4) = 3
    assert_eq!(estimate_messages_tokens(&messages), 3);
}

#[test]
fn cancel_token_tracks_cancellation() {
    let token = CancelToken::new();
    assert!(!token.is_cancelled());
    token.cancel();
    assert!(token.is_cancelled());
}
