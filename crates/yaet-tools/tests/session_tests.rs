//! Local PTY session tools: attach, send, read, lastN, close, list and
//! argument validation.

use serde_json::{json, Value};
use yaet_core::YaetEnv;
use yaet_tools::{ToolContext, ToolRegistry};

fn registry() -> (tempfile::TempDir, ToolRegistry) {
    let dir = tempfile::tempdir().unwrap();
    let ctx = ToolContext::new(dir.path(), YaetEnv::Production).with_master_key("test-master-key");
    (dir, ToolRegistry::new(ctx))
}

async fn attach_local(registry: &ToolRegistry, command: &str) -> Value {
    registry
        .call(
            "session_attach",
            json!({
                "target": "local",
                "terminalExec": "/bin/sh",
                "rows": 24,
                "cols": 80,
                "command": command,
                "waitSeconds": 2,
                "idleMs": 100
            }),
        )
        .await
        .unwrap()
}

fn session_id(value: &Value) -> String {
    value["sessionId"].as_str().expect("sessionId").to_string()
}

#[tokio::test]
async fn local_attach_send_read_and_close() {
    if cfg!(windows) {
        return;
    }
    let (_dir, registry) = registry();
    let attached = attach_local(&registry, "printf 'first-line\\nsecond-line\\n'").await;
    assert_eq!(attached["ok"], true, "{attached}");
    assert_eq!(attached["target"], "local");
    let id = session_id(&attached);
    assert!(id.starts_with("local-"), "{id}");
    let stdout = attached["stdout"].as_str().unwrap_or("");
    assert!(stdout.contains("first-line"), "attach stdout: {stdout:?}");

    let sent = registry
        .call(
            "session_send",
            json!({
                "sessionId": id,
                "input": "printf 'third-ok\\n'",
                "waitSeconds": 2,
                "idleMs": 100
            }),
        )
        .await
        .unwrap();
    assert_eq!(sent["ok"], true, "{sent}");
    assert!(
        sent["stdout"].as_str().unwrap_or("").contains("third-ok"),
        "send stdout: {sent}"
    );

    let paged = registry
        .call(
            "session_read",
            json!({ "sessionId": id, "offset": 0, "limitBytes": 5 }),
        )
        .await
        .unwrap();
    assert_eq!(paged["ok"], true, "{paged}");
    assert_eq!(paged["stdout"].as_str().unwrap().len() <= 5, true);
    assert_eq!(paged["offset"], 0);

    let last = registry
        .call("session_read", json!({ "sessionId": id, "lastN": 2 }))
        .await
        .unwrap();
    assert_eq!(last["ok"], true, "{last}");
    assert!(
        last["stdout"].as_str().unwrap_or("").contains("third-ok"),
        "lastN: {last}"
    );

    let listed = registry.call("session_list", json!({})).await.unwrap();
    assert_eq!(listed["ok"], true);
    let has_id = listed["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["sessionId"] == id);
    assert!(has_id, "session_list must include attached session: {listed}");

    let closed = registry
        .call("session_close", json!({ "sessionId": id }))
        .await
        .unwrap();
    assert_eq!(closed["ok"], true, "{closed}");
    assert_eq!(closed["closed"], true);
    assert_eq!(closed["code"], "OK");

    let after_close = registry
        .call("session_send", json!({ "sessionId": id, "input": "x" }))
        .await
        .unwrap();
    assert_eq!(after_close["ok"], false);
    assert_eq!(after_close["code"], "SESSION_NOT_FOUND");

    let listed = registry.call("session_list", json!({})).await.unwrap();
    let still_there = listed["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["sessionId"] == id);
    assert!(!still_there);
}

#[tokio::test]
async fn session_validation_and_local_errors() {
    let (_dir, registry) = registry();

    let bad_target = registry
        .call("session_attach", json!({ "target": "bogus" }))
        .await
        .unwrap();
    assert_eq!(bad_target["ok"], false);
    assert_eq!(bad_target["code"], "TARGET_INVALID");

    let missing_cwd = registry
        .call(
            "session_attach",
            json!({ "target": "local", "cwd": "/definitely/not/a/real/yaet/dir" }),
        )
        .await
        .unwrap();
    assert_eq!(missing_cwd["code"], "CWD_NOT_FOUND");

    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("plain-file");
    std::fs::write(&file, "x").unwrap();
    let not_dir = registry
        .call(
            "session_attach",
            json!({ "target": "local", "cwd": file.to_string_lossy() }),
        )
        .await
        .unwrap();
    assert_eq!(not_dir["code"], "CWD_NOT_DIRECTORY");

    let no_id = registry
        .call("session_send", json!({ "input": "x" }))
        .await
        .unwrap();
    assert_eq!(no_id["code"], "SESSION_ID_REQUIRED");

    let no_input = registry
        .call("session_send", json!({ "sessionId": "local-missing" }))
        .await
        .unwrap();
    assert_eq!(no_input["code"], "INPUT_REQUIRED");

    let unknown_send = registry
        .call("session_send", json!({ "sessionId": "local-missing", "input": "x" }))
        .await
        .unwrap();
    assert_eq!(unknown_send["code"], "SESSION_NOT_FOUND");

    let unknown_read = registry
        .call("session_read", json!({ "sessionId": "local-missing" }))
        .await
        .unwrap();
    assert_eq!(unknown_read["code"], "SESSION_NOT_FOUND");

    let unknown_close = registry
        .call("session_close", json!({ "sessionId": "local-missing" }))
        .await
        .unwrap();
    assert_eq!(unknown_close["code"], "SESSION_NOT_FOUND");
}

#[tokio::test]
async fn local_session_reports_exit_code() {
    if cfg!(windows) {
        return;
    }
    let (_dir, registry) = registry();
    let attached = attach_local(&registry, "exit 7").await;
    assert_eq!(attached["ok"], true, "{attached}");
    let id = session_id(&attached);
    let mut last = attached.clone();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while last["closed"] != true && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        last = registry
            .call("session_read", json!({ "sessionId": id, "waitSeconds": 0.2, "idleMs": 50 }))
            .await
            .unwrap();
    }
    assert_eq!(last["closed"], true, "{last}");
    assert_eq!(last["exitCode"], 7, "{last}");
    let _ = registry
        .call("session_close", json!({ "sessionId": id }))
        .await
        .unwrap();
}

#[tokio::test]
async fn session_buffer_cap_reports_dropped_offsets_and_total() {
    if cfg!(windows) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let ctx = ToolContext::new(dir.path(), YaetEnv::Production).with_master_key("test-master-key");
    let registry = yaet_tools::sessions::SessionRegistry::new(50, std::time::Duration::from_secs(60), 32);
    let payload = "x".repeat(160);
    let attached = registry
        .attach(
            &ctx,
            &json!({
                "target": "local",
                "terminalExec": "/bin/sh",
                "rows": 24,
                "cols": 80,
                "command": format!("printf '{payload}'; sleep 0.2"),
                "waitSeconds": 2,
                "idleMs": 100
            }),
        )
        .await
        .unwrap();
    assert_eq!(attached["ok"], true, "{attached}");
    assert_eq!(attached["dropped"], true, "{attached}");
    assert!(attached["totalBytes"].as_u64().unwrap() > 32, "{attached}");
    assert!(attached["capturedBytes"].as_u64().unwrap() > 32, "{attached}");
    assert!(attached["offset"].as_u64().unwrap() > 0, "{attached}");
    assert!(
        attached["stdout"].as_str().unwrap().len() <= 32,
        "buffer cap must bound returned text: {attached}"
    );
    assert!(
        attached["hint"].as_str().unwrap_or("").contains("evicted"),
        "{attached}"
    );
    let id = session_id(&attached);
    let closed = registry
        .close(&ctx, &json!({"sessionId": id}))
        .await
        .unwrap();
    assert_eq!(closed["ok"], true, "{closed}");
}

#[tokio::test]
async fn session_registry_enforces_tracked_limit_and_reports_liveness() {
    if cfg!(windows) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let ctx = ToolContext::new(dir.path(), YaetEnv::Production).with_master_key("test-master-key");
    let registry = yaet_tools::sessions::SessionRegistry::new(1, std::time::Duration::from_secs(60), 4096);
    let first = registry
        .attach(
            &ctx,
            &json!({"target": "local", "terminalExec": "/bin/sh", "waitSeconds": 0}),
        )
        .await
        .unwrap();
    assert_eq!(first["ok"], true, "{first}");
    let first_id = session_id(&first);

    let listed = registry.list();
    assert_eq!(listed["count"], 1, "{listed}");
    assert_eq!(listed["sessions"][0]["running"], true, "{listed}");
    assert_eq!(listed["sessions"][0]["closed"], false, "{listed}");

    let blocked = registry
        .attach(
            &ctx,
            &json!({"target": "local", "terminalExec": "/bin/sh", "waitSeconds": 0}),
        )
        .await
        .unwrap();
    assert_eq!(blocked["ok"], false, "{blocked}");
    assert_eq!(blocked["code"], "SESSION_LIMIT_REACHED", "{blocked}");

    let closed = registry
        .close(&ctx, &json!({"sessionId": first_id}))
        .await
        .unwrap();
    assert_eq!(closed["ok"], true, "{closed}");
    assert_eq!(closed["closed"], true, "{closed}");
    // close drops the session from the tracked table, freeing the slot.
    let listed = registry.list();
    assert_eq!(listed["count"], 0, "{listed}");

    let second = registry
        .attach(
            &ctx,
            &json!({"target": "local", "terminalExec": "/bin/sh", "waitSeconds": 0}),
        )
        .await
        .unwrap();
    assert_eq!(second["ok"], true, "{second}");
    let listed = registry.list();
    assert_eq!(listed["count"], 1, "{listed}");
    assert_eq!(listed["sessions"][0]["sessionId"], session_id(&second));
    let _ = registry
        .close(&ctx, &json!({"sessionId": session_id(&second)}))
        .await
        .unwrap();
}
