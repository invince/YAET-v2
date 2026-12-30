#![recursion_limit = "512"]
//! Protocol tests for the ACP stdio server.

use serde_json::json;
use yaet_surfaces::{acp, load_runtime_at};

fn test_runtime() -> yaet_surfaces::Runtime {
    let dir = tempfile::tempdir().unwrap();
    load_runtime_at(dir.path().to_path_buf()).expect("load runtime")
}

#[tokio::test]
async fn acp_initialize() {
    let rt = test_runtime();
    let server = acp::AcpServer::default();
    let req = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}});
    let resp = server.handle_request(&rt, &req).await.unwrap();
    assert_eq!(resp["result"]["protocolVersion"], 1);
    assert_eq!(resp["result"]["serverInfo"]["name"], "YAET ACP Server");
    assert_eq!(resp["result"]["serverCapabilities"]["tools"], true);
}

#[tokio::test]
async fn acp_session_new_and_prompt_and_close() {
    let rt = test_runtime();
    let server = acp::AcpServer::default();

    let new = json!({"jsonrpc":"2.0","id":2,"method":"session/new","params":{}});
    let resp = server.handle_request(&rt, &new).await.unwrap();
    let session_id = resp["result"]["sessionId"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!session_id.is_empty());

    let prompt = json!({"jsonrpc":"2.0","id":3,"method":"session/prompt","params":{"sessionId": session_id, "prompt":"hello"}});
    let resp = server.handle_request(&rt, &prompt).await.unwrap();
    let result = resp["result"].clone();
    assert_eq!(result["content"]["type"], "text");
    assert!(result["content"]["text"].is_string());

    let close = json!({"jsonrpc":"2.0","id":4,"method":"session/close","params":{"sessionId": session_id}});
    let resp = server.handle_request(&rt, &close).await.unwrap();
    assert_eq!(resp["result"]["closed"], true);
}

#[tokio::test]
async fn acp_tools_list_exposes_shared_tools() {
    let rt = test_runtime();
    let server = acp::AcpServer::default();
    let req = json!({"jsonrpc":"2.0","id":5,"method":"tools/list"});
    let resp = server.handle_request(&rt, &req).await.unwrap();
    let tools = resp["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"yaet_profiles"));
}

#[tokio::test]
async fn acp_tools_call_unknown_tool_is_protocol_error() {
    let rt = test_runtime();
    let server = acp::AcpServer::default();
    let req = json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"nope","arguments":{}}});
    let resp = server.handle_request(&rt, &req).await.unwrap();
    assert_eq!(resp["error"]["code"], -32602);
}

#[tokio::test]
async fn acp_prompt_with_unknown_session_is_rejected() {
    let rt = test_runtime();
    let server = acp::AcpServer::default();
    let req = json!({"jsonrpc":"2.0","id":7,"method":"session/prompt","params":{"sessionId":"missing","prompt":"hi"}});
    let resp = server.handle_request(&rt, &req).await.unwrap();
    assert_eq!(resp["error"]["code"], -32602);
}
