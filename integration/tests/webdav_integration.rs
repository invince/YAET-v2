//! Real WebDAV integration test for the v2 external plugin SDK example.
//!
//! Enabled by `YAET_IT_WEBDAV_URL` (e.g. `http://127.0.0.1:8080`), plus
//! `YAET_IT_WEBDAV_USER` / `YAET_IT_WEBDAV_PASSWORD`. Without them the test
//! returns early so the hermetic unit suite stays independent of Docker.

use std::path::PathBuf;
use std::time::Duration;

use base64::Engine;
use serde_json::json;
use yaet_plugin::host::PluginHost;

fn webdav_env() -> Option<(String, String, String)> {
    let url = std::env::var("YAET_IT_WEBDAV_URL").ok()?;
    let user = std::env::var("YAET_IT_WEBDAV_USER").unwrap_or_else(|_| "tester".into());
    let password = std::env::var("YAET_IT_WEBDAV_PASSWORD").unwrap_or_else(|_| "tester".into());
    Some((url, user, password))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn copy_dir(src: &std::path::Path, dest: &std::path::Path) {
    std::fs::create_dir_all(dest).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let target = dest.join(entry.file_name());
        if entry.path().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(entry.path()).unwrap().permissions().mode();
                let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode));
            }
        }
    }
}

#[test]
fn webdav_example_sidecar_lists_and_reads_a_real_server() {
    let Some((url, user, password)) = webdav_env() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let external = tmp.path().join("plugins");
    let source = repo_root().join("ext-plugins-example").join("webdav-file-explorer");
    copy_dir(&source, &external.join("webdav-file-explorer"));

    let host = PluginHost::new(tmp.path().join("bundled"), &external)
        .with_ready_timeout(Duration::from_secs(5))
        .with_idle_reap(None);
    host.discover();
    assert_eq!(host.enable("webdav-file-explorer")["ok"], true);

    let registered = host.rpc(
        "webdav-file-explorer",
        "invoke",
        &json!("session.fe.webdav.register"),
        json!({
            "id": "s1",
            "config": {"url": url, "authType": "login", "login": user, "password": password}
        }),
    );
    assert_eq!(registered["ok"], true, "{registered}");

    let listed = host.rpc(
        "webdav-file-explorer",
        "invoke",
        &json!("fe.list.webdav"),
        json!({"sessionId": "s1", "path": "/"}),
    );
    assert_eq!(listed["ok"], true, "{listed}");
    assert!(listed["data"].is_array(), "{listed}");

    let content = "hello webdav";
    let encoded = base64::engine::general_purpose::STANDARD.encode(content.as_bytes());
    let written = host.rpc(
        "webdav-file-explorer",
        "invoke",
        &json!("fe.write.webdav"),
        json!({"sessionId": "s1", "path": "/it-test.txt", "content": encoded}),
    );
    assert_eq!(written["ok"], true, "{written}");

    let read = host.rpc(
        "webdav-file-explorer",
        "invoke",
        &json!("fe.read.webdav"),
        json!({"sessionId": "s1", "path": "/it-test.txt"}),
    );
    assert_eq!(read["ok"], true, "{read}");
    assert_eq!(read["data"], encoded);

    let deleted = host.rpc(
        "webdav-file-explorer",
        "invoke",
        &json!("fe.delete.webdav"),
        json!({"sessionId": "s1", "path": "/it-test.txt"}),
    );
    assert_eq!(deleted["ok"], true, "{deleted}");
    host.stop_all();
}
