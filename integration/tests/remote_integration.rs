//! Profile-driven remote tool integration against a real sshd.
//! Enabled with `YAET_IT_SSH_HOST/PORT/USER/PASSWORD`; hermetic otherwise.

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use yaet_cipher::encrypt_string;
use yaet_core::YaetEnv;
use yaet_tools::{ToolContext, ToolRegistry};

struct Env {
    host: String,
    port: u32,
    user: String,
    password: String,
}

fn it_env() -> Option<Env> {
    Some(Env {
        host: std::env::var("YAET_IT_SSH_HOST").ok()?,
        port: std::env::var("YAET_IT_SSH_PORT").ok()?.parse().ok()?,
        user: std::env::var("YAET_IT_SSH_USER").unwrap_or_else(|_| "tester".into()),
        password: std::env::var("YAET_IT_SSH_PASSWORD").unwrap_or_else(|_| "tester".into()),
    })
}

fn seal(dir: &std::path::Path, name: &str, doc: Value) {
    let cipher = encrypt_string(&doc.to_string(), "test-master-key").unwrap();
    std::fs::write(dir.join(name), cipher).unwrap();
}

fn write_files(dir: &std::path::Path, env: &Env, extra_profiles: Vec<Value>, proxies: Vec<Value>) {
    let mut profiles = vec![json!({
        "id": "p1", "name": "box", "profileType": "SSH_TERMINAL",
        "profileData": {"SSH_TERMINAL": {
            "host": env.host, "port": env.port, "authType": "login",
            "login": env.user, "password": env.password
        }}
    })];
    profiles.extend(extra_profiles);
    seal(
        dir,
        "profiles.json",
        json!({
            "revision": 1, "profiles": profiles, "version": "1",
            "compatibleVersion": "1", "schemaVersion": 1
        }),
    );
    seal(
        dir,
        "proxies.json",
        json!({
            "revision": 1, "proxies": proxies, "version": "1",
            "compatibleVersion": "1", "schemaVersion": 1
        }),
    );
}

fn registry(dir: &tempfile::TempDir) -> ToolRegistry {
    let ctx = ToolContext::new(dir.path(), YaetEnv::Production).with_master_key("test-master-key");
    ToolRegistry::new(ctx)
}

#[tokio::test]
async fn profile_tools_drive_real_ssh_and_sftp() {
    let Some(env) = it_env() else { return };
    let dir = tempfile::tempdir().unwrap();
    write_files(dir.path(), &env, vec![], vec![]);
    let registry = registry(&dir);

    let probe = registry
        .call(
            "yaet_known_hosts",
            json!({"action": "probe", "profileId": "p1"}),
        )
        .await
        .unwrap();
    assert_eq!(probe["ok"], true, "{probe}");
    assert_eq!(probe["status"], "UNKNOWN");
    let fp = probe["sha256"].as_str().unwrap().to_string();

    let refused = registry
        .call(
            "ssh_execute",
            json!({"profileId": "p1", "command": "echo nope"}),
        )
        .await
        .unwrap();
    assert_eq!(refused["ok"], false);
    assert_eq!(refused["code"], "HOST_KEY_UNKNOWN");
    assert!(refused["error"].as_str().unwrap().contains("box"));
    assert!(!refused["error"].as_str().unwrap().contains(&env.host));

    let pinned = registry
        .call(
            "yaet_known_hosts",
            json!({"action": "pin", "profileId": "p1", "fingerprint": fp}),
        )
        .await
        .unwrap();
    assert_eq!(pinned["ok"], true, "{pinned}");
    assert_eq!(pinned["status"], "PINNED");
    let again = registry
        .call(
            "yaet_known_hosts",
            json!({"action": "pin", "profileId": "p1", "fingerprint": fp}),
        )
        .await
        .unwrap();
    assert_eq!(again["status"], "ALREADY_PINNED");

    let exec = registry
        .call(
            "ssh_execute",
            json!({"profileId": "p1", "command": "printf 'tool-ok'; exit 3"}),
        )
        .await
        .unwrap();
    assert_eq!(exec["ok"], true, "{exec}");
    assert_eq!(exec["exitCode"], 3);
    assert_eq!(exec["stdout"], "tool-ok");

    let timeout = registry
        .call(
            "ssh_execute",
            json!({"profileId": "p1", "command": "sleep 5", "timeoutSeconds": 1}),
        )
        .await
        .unwrap();
    assert_eq!(timeout["ok"], false);
    assert_eq!(timeout["code"], "TIMEOUT");

    let base = format!("/tmp/yaet-tools-it-{}", std::process::id());
    let file = format!("{base}.txt");
    let write = registry
        .call(
            "scp_write_file",
            json!({"profileId": "p1", "path": file, "content": "hello tool", "overwrite": true}),
        )
        .await
        .unwrap();
    assert_eq!(write["ok"], true, "{write}");
    let stat = registry
        .call("scp_stat", json!({"profileId": "p1", "path": file}))
        .await
        .unwrap();
    assert_eq!(stat["ok"], true, "{stat}");
    assert_eq!(stat["file"]["size"], 10);
    let listed = registry
        .call("scp_list_files", json!({"profileId": "p1", "path": "/tmp"}))
        .await
        .unwrap();
    assert_eq!(listed["ok"], true, "{listed}");
    let entries = listed["files"]
        .as_array()
        .expect(&format!("files missing: {listed}"));
    assert!(entries
        .iter()
        .any(|e| e["name"] == format!("yaet-tools-it-{}.txt", std::process::id())));
    let read = registry
        .call("scp_read_file", json!({"profileId": "p1", "path": file}))
        .await
        .unwrap();
    assert_eq!(read["ok"], true, "{read}");
    assert_eq!(read["content"], "hello tool");
    let dup = registry
        .call(
            "scp_write_file",
            json!({"profileId": "p1", "path": file, "content": "x"}),
        )
        .await
        .unwrap();
    assert_eq!(dup["ok"], false);
    assert_eq!(dup["code"], "FILE_EXISTS");
    let chmod = registry
        .call(
            "scp_chmod",
            json!({"profileId": "p1", "path": file, "mode": "600"}),
        )
        .await
        .unwrap();
    assert_eq!(chmod["ok"], true, "{chmod}");
    let renamed = format!("{base}.renamed");
    let rename = registry
        .call(
            "scp_rename",
            json!({"profileId": "p1", "source": file, "target": renamed}),
        )
        .await
        .unwrap();
    assert_eq!(rename["ok"], true, "{rename}");
    let deleted = registry
        .call(
            "scp_delete_file",
            json!({"profileId": "p1", "path": renamed}),
        )
        .await
        .unwrap();
    assert_eq!(deleted["ok"], true, "{deleted}");
}

async fn spawn_proxy() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 512];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(n) = client.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let text = String::from_utf8_lossy(&buf);
                let target = text
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let Some((host, port)) = target.rsplit_once(':') else {
                    return;
                };
                let Ok(port) = port.parse::<u16>() else {
                    return;
                };
                let Ok(mut upstream) = tokio::net::TcpStream::connect((host, port)).await else {
                    return;
                };
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    (addr, task)
}

#[tokio::test]
async fn profile_proxy_is_resolved_and_missing_proxy_fails_closed() {
    let Some(env) = it_env() else { return };
    let dir = tempfile::tempdir().unwrap();
    let (proxy_addr, task) = spawn_proxy().await;
    let proxy_profile = json!({
        "id": "via-proxy", "name": "via proxy", "profileType": "SSH_TERMINAL",
        "proxyId": "px1",
        "profileData": {"SSH_TERMINAL": {
            "host": env.host, "port": env.port, "authType": "login",
            "login": env.user, "password": env.password
        }}
    });
    let broken_profile = json!({
        "id": "missing-proxy", "name": "missing proxy", "profileType": "SSH_TERMINAL",
        "proxyId": "px-missing",
        "profileData": {"SSH_TERMINAL": {
            "host": env.host, "port": env.port, "authType": "login",
            "login": env.user, "password": env.password
        }}
    });
    write_files(
        dir.path(),
        &env,
        vec![proxy_profile, broken_profile],
        vec![json!({
            "id": "px1", "name": "local http", "type": "HTTP",
            "host": proxy_addr.ip().to_string(), "port": proxy_addr.port()
        })],
    );
    let registry = registry(&dir);
    let probe = registry
        .call(
            "yaet_known_hosts",
            json!({"action": "probe", "profileId": "via-proxy"}),
        )
        .await
        .unwrap();
    assert_eq!(probe["ok"], true, "{probe}");
    let fp = probe["sha256"].as_str().unwrap().to_string();
    registry
        .call(
            "yaet_known_hosts",
            json!({"action": "pin", "profileId": "via-proxy", "fingerprint": fp}),
        )
        .await
        .unwrap();
    let out = registry
        .call(
            "ssh_execute",
            json!({"profileId": "via-proxy", "command": "echo proxied"}),
        )
        .await
        .unwrap();
    assert_eq!(out["ok"], true, "{out}");
    assert_eq!(out["stdout"].as_str().unwrap().trim(), "proxied");

    let broken = registry
        .call(
            "ssh_execute",
            json!({"profileId": "missing-proxy", "command": "id"}),
        )
        .await;
    let broken = match broken {
        Ok(value) => value,
        Err(err) => json!({"ok": false, "code": err.code, "error": err.message}),
    };
    assert_eq!(broken["ok"], false);
    assert_eq!(broken["code"], "PROXY_NOT_FOUND");
    task.abort();
}

#[tokio::test]
async fn session_tools_attach_ssh_pty() {
    let Some(env) = it_env() else { return };
    let dir = tempfile::tempdir().unwrap();
    write_files(dir.path(), &env, vec![], vec![]);
    let registry = registry(&dir);

    let probe = registry
        .call(
            "yaet_known_hosts",
            json!({"action": "probe", "profileId": "p1"}),
        )
        .await
        .unwrap();
    let fp = probe["sha256"].as_str().unwrap().to_string();
    let pinned = registry
        .call(
            "yaet_known_hosts",
            json!({"action": "pin", "profileId": "p1", "fingerprint": fp}),
        )
        .await
        .unwrap();
    assert_eq!(pinned["ok"], true, "{pinned}");

    let attached = registry
        .call(
            "session_attach",
            json!({
                "target": "ssh",
                "profileId": "p1",
                "rows": 24,
                "cols": 80,
                "command": "printf 'ssh-session-ok\\n'",
                "waitSeconds": 2,
                "idleMs": 100
            }),
        )
        .await
        .unwrap();
    assert_eq!(attached["ok"], true, "{attached}");
    assert_eq!(attached["target"], "ssh");
    assert_eq!(attached["profileId"], "p1");
    let session_id = attached["sessionId"].as_str().expect("sessionId").to_string();
    assert!(session_id.starts_with("ssh-"), "{session_id}");
    assert!(
        attached["stdout"].as_str().unwrap_or("").contains("ssh-session-ok"),
        "ssh attach stdout: {attached}"
    );

    let sent = registry
        .call(
            "session_send",
            json!({
                "sessionId": session_id,
                "input": "printf 'ssh-second-ok\\n'",
                "waitSeconds": 2,
                "idleMs": 100
            }),
        )
        .await
        .unwrap();
    assert_eq!(sent["ok"], true, "{sent}");
    assert!(
        sent["stdout"].as_str().unwrap_or("").contains("ssh-second-ok"),
        "ssh send stdout: {sent}"
    );

    let closed = registry
        .call("session_close", json!({ "sessionId": session_id }))
        .await
        .unwrap();
    assert_eq!(closed["ok"], true, "{closed}");
    assert_eq!(closed["closed"], true);
}


#[tokio::test]
async fn known_hosts_pin_child_helper() {
    let Some(dir) = std::env::var_os("YAET_IT_PIN_DIR") else {
        return;
    };
    let fingerprint = std::env::var("YAET_IT_PIN_FP").expect("YAET_IT_PIN_FP");
    let ctx = ToolContext::new(dir, YaetEnv::Production).with_master_key("test-master-key");
    let registry = ToolRegistry::new(ctx);
    let pinned = registry
        .call(
            "yaet_known_hosts",
            json!({"action": "pin", "profileId": "p1", "fingerprint": fingerprint}),
        )
        .await
        .unwrap();
    assert_eq!(pinned["ok"], true, "{pinned}");
    assert_eq!(pinned["status"], "PINNED", "{pinned}");
}

#[tokio::test]
async fn cross_process_known_hosts_pin_is_seen_by_mcp_connect() {
    let Some(env) = it_env() else { return };
    let dir = tempfile::tempdir().unwrap();
    write_files(dir.path(), &env, vec![], vec![]);
    // Construct the long-lived registry first: this mirrors a running MCP
    // server process whose known_hosts view must not stay stale while another
    // process (CLI/GUI/MCP pin tool) updates the file.
    let registry = registry(&dir);

    let refused = registry
        .call(
            "ssh_execute",
            json!({"profileId": "p1", "command": "echo should-not-run"}),
        )
        .await
        .unwrap();
    assert_eq!(refused["ok"], false);
    assert_eq!(refused["code"], "HOST_KEY_UNKNOWN");

    let probe = registry
        .call(
            "yaet_known_hosts",
            json!({"action": "probe", "profileId": "p1"}),
        )
        .await
        .unwrap();
    assert_eq!(probe["ok"], true, "{probe}");
    let fp = probe["sha256"].as_str().unwrap().to_string();

    // Pin from a separate OS process (the test binary re-enters the helper
    // test above with the shared config dir).
    let exe = std::env::current_exe().unwrap();
    let output = std::process::Command::new(exe)
        .args(["--exact", "known_hosts_pin_child_helper", "--nocapture"])
        .env("YAET_IT_PIN_DIR", dir.path())
        .env("YAET_IT_PIN_FP", &fp)
        .output()
        .expect("spawn pin helper process");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "child pin failed: status={} stdout={stdout} stderr={stderr}",
        output.status
    );
    assert!(
        stdout.contains("1 passed"),
        "pin helper did not run: stdout={stdout} stderr={stderr}"
    );

    // Same long-lived registry must observe the external pin on the next call.
    let connected = registry
        .call(
            "ssh_execute",
            json!({"profileId": "p1", "command": "printf cross-process-ok"}),
        )
        .await
        .unwrap();
    assert_eq!(connected["ok"], true, "{connected}");
    assert_eq!(connected["stdout"], "cross-process-ok");
}