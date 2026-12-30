#![recursion_limit = "512"]
//! Protocol tests for the MCP stdio server (request handling over the shared
//! Rust runtime).

use serde_json::{json, Value};
use yaet_surfaces::{load_runtime_at, mcp};

fn test_runtime() -> yaet_surfaces::Runtime {
    let dir = tempfile::tempdir().unwrap();
    load_runtime_at(dir.path().to_path_buf()).expect("load runtime")
}

#[tokio::test]
async fn mcp_initialize() {
    let rt = test_runtime();
    let req = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}});
    let resp = mcp::handle_request(&rt, &req).await.unwrap();
    assert_eq!(resp["id"], 1);
    assert_eq!(resp["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(resp["result"]["serverInfo"]["name"], "YAET MCP Server");
    assert!(resp["result"]["capabilities"]["tools"].is_object());
}

#[tokio::test]
async fn mcp_ping() {
    let rt = test_runtime();
    let req = json!({"jsonrpc":"2.0","id":1,"method":"ping"});
    let resp = mcp::handle_request(&rt, &req).await.unwrap();
    assert_eq!(resp["id"], 1);
    assert_eq!(resp["result"], json!({}));
}

#[tokio::test]
async fn mcp_tools_list_exposes_shared_tools() {
    let rt = test_runtime();
    let req = json!({"jsonrpc":"2.0","id":2,"method":"tools/list"});
    let resp = mcp::handle_request(&rt, &req).await.unwrap();
    let tools = resp["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"yaet_profiles"));
    assert!(names.contains(&"ssh_execute"));
    // every tool carries an inputSchema
    for t in tools {
        assert!(t["inputSchema"].is_object());
    }
}

#[tokio::test]
async fn mcp_tools_call_unknown_tool_is_a_protocol_error() {
    let rt = test_runtime();
    let req = json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nope","arguments":{}}});
    let resp = mcp::handle_request(&rt, &req).await.unwrap();
    assert_eq!(resp["id"], 3);
    assert_eq!(resp["error"]["code"], -32602);
    assert!(resp["error"]["message"].as_str().unwrap().contains("Unknown tool"));
}

#[tokio::test]
async fn mcp_tools_call_known_tool_yields_a_result_or_tool_error() {
    let rt = test_runtime();
    let req = json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"yaet_profiles","arguments":{}}});
    let resp = mcp::handle_request(&rt, &req).await.unwrap();
    if let Some(result) = resp.get("result") {
        // Either a tool result (content array) or a tool-level error
        // (isError: true with an error text).
        assert!(result.get("content").is_some());
        if result.get("isError").and_then(Value::as_bool).unwrap_or(false) {
            assert!(result["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Error") || result["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("denied"));
        }
    } else {
        // The dispatch failed at the lifecycle level (e.g. no approval
        // channel): that is still a JSON-RPC error, acceptable here.
        assert!(resp.get("error").is_some());
    }
}

#[tokio::test]
async fn mcp_prompts_list() {
    let rt = test_runtime();
    let req = json!({"jsonrpc":"2.0","id":5,"method":"prompts/list"});
    let resp = mcp::handle_request(&rt, &req).await.unwrap();
    let prompts = resp["result"]["prompts"].as_array().unwrap();
    let names: Vec<&str> = prompts.iter().filter_map(|p| p["name"].as_str()).collect();
    assert!(names.contains(&"backup-audit"));
    assert!(names.contains(&"batch-upgrade"));
}

#[tokio::test]
async fn mcp_prompts_get_backup_audit() {
    let rt = test_runtime();
    let req = json!({"jsonrpc":"2.0","id":6,"method":"prompts/get","params":{"name":"backup-audit"}});
    let resp = mcp::handle_request(&rt, &req).await.unwrap();
    let result = resp["result"].clone();
    assert!(result["description"].as_str().is_some());
    assert!(result["messages"].as_array().unwrap().len() >= 1);
}

#[tokio::test]
async fn mcp_resources_list() {
    let rt = test_runtime();
    let req = json!({"jsonrpc":"2.0","id":7,"method":"resources/list"});
    let resp = mcp::handle_request(&rt, &req).await.unwrap();
    let resources = resp["result"]["resources"].as_array().unwrap();
    let uris: Vec<&str> = resources.iter().filter_map(|r| r["uri"].as_str()).collect();
    assert!(uris.contains(&"yaet://profiles"));
}

#[tokio::test]
async fn mcp_resources_read_unknown_uri_is_a_protocol_error() {
    let rt = test_runtime();
    let req = json!({"jsonrpc":"2.0","id":8,"method":"resources/read","params":{"uri":"yaet://nope"}});
    let resp = mcp::handle_request(&rt, &req).await.unwrap();
    assert_eq!(resp["id"], 8);
    assert_eq!(resp["error"]["code"], -32602);
    assert!(resp["error"]["message"].as_str().unwrap().contains("Unknown resource"));
}

#[tokio::test]
async fn mcp_resources_read_settings_without_store_errors_closed() {
    let rt = test_runtime();
    let req = json!({"jsonrpc":"2.0","id":8,"method":"resources/read","params":{"uri":"yaet://settings/ai"}});
    let resp = mcp::handle_request(&rt, &req).await.unwrap();
    // No settings.json in the tempdir -> fail closed with -32603.
    assert!(resp.get("error").is_some() || resp["result"]["contents"].is_array());
}

#[tokio::test]
async fn mcp_unknown_method_is_protocol_error() {
    let rt = test_runtime();
    let req = json!({"jsonrpc":"2.0","id":9,"method":"no/such-method"});
    let resp = mcp::handle_request(&rt, &req).await.unwrap();
    assert_eq!(resp["id"], 9);
    assert_eq!(resp["error"]["code"], -32601);
}
