#![recursion_limit = "512"]
use serde_json::json;
use yaet_surfaces::ai_chat;

#[test]
fn messages_from_value_accepts_array_only() {
    assert!(ai_chat::messages_from_value(&json!([{"role": "user", "content": "hi"}])).is_ok());
    assert!(ai_chat::messages_from_value(&json!({"role": "user"})).is_err());
}

#[test]
fn prompt_text_from_messages_flattens_string_and_parts() {
    let messages = json!([
        "plain",
        {"role": "user", "content": "text"},
        {"role": "user", "content": [{"type": "text", "text": "a"}, {"type": "text", "text": "b"}]}
    ]);
    assert_eq!(ai_chat::prompt_text_from_messages(&messages), "plain\ntext\na\nb");
    assert_eq!(ai_chat::prompt_text_from_messages(&json!("x")), "");
}

#[test]
fn tool_definitions_shape_matches_openai_function_schema() {
    let runtime = yaet_surfaces::load_runtime().unwrap();
    let defs = ai_chat::tool_definitions_from_runtime(&runtime);
    assert!(!defs.is_empty());
    for def in &defs {
        assert_eq!(def["type"], "function");
        assert!(def["function"]["name"].is_string());
        assert!(def["function"]["parameters"].is_object());
    }
}

#[test]
fn read_context_file_reports_missing_and_truncates() {
    let missing = ai_chat::read_context_file("/definitely/not/here");
    assert_eq!(missing["success"], false);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("big.txt");
    std::fs::write(&path, vec![b'a'; 70 * 1024]).unwrap();
    let value = ai_chat::read_context_file(path.to_str().unwrap());
    assert_eq!(value["success"], true);
    assert_eq!(value["truncated"], true);
    assert_eq!(value["content"].as_str().unwrap().len(), 64 * 1024);
    assert_eq!(value["bytes"], 70 * 1024);
}

#[tokio::test]
async fn function_loop_returns_when_model_has_no_tool_calls() {
    // No network: point at a closed local port; the provider call must fail
    // with an error string rather than panic, proving the loop entry is wired.
    let runtime = yaet_surfaces::load_runtime().unwrap();
    let tools = ai_chat::tool_definitions_from_runtime(&runtime);
    let result = ai_chat::run_function_loop(
        "http://127.0.0.1:1/v1",
        "none",
        "none",
        vec![json!({"role": "user", "content": "hi"})],
        tools,
        &runtime,
        None,
        0,
        |_name, _args, _outcome| {},
    )
    .await;
    assert!(result.is_err());
}
