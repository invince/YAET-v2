//! Telnet connector/session integration against a real busybox telnetd.
//! Enabled with `YAET_IT_TELNET_HOST/PORT/USER/PASSWORD`; hermetic otherwise.

use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use yaet_cipher::encrypt_string;
use yaet_core::YaetEnv;
use yaet_tools::{ToolContext, ToolRegistry};

struct Env {
    host: String,
    port: u16,
    user: String,
    password: String,
}

fn it_env() -> Option<Env> {
    Some(Env {
        host: std::env::var("YAET_IT_TELNET_HOST").ok()?,
        port: std::env::var("YAET_IT_TELNET_PORT")
            .ok()?
            .parse()
            .ok()?,
        user: std::env::var("YAET_IT_TELNET_USER").unwrap_or_else(|_| "tester".into()),
        password: std::env::var("YAET_IT_TELNET_PASSWORD").unwrap_or_else(|_| "tester".into()),
    })
}

fn seal(dir: &std::path::Path, name: &str, doc: Value) {
    let cipher = encrypt_string(&doc.to_string(), "test-master-key").unwrap();
    std::fs::write(dir.join(name), cipher).unwrap();
}

fn write_store(
    dir: &std::path::Path,
    env: &Env,
    extra_profiles: Vec<Value>,
    proxies: Vec<Value>,
) {
    let mut profiles = vec![json!({
        "id": "t1",
        "name": "telnet-box",
        "profileType": "TELNET_TERMINAL",
        "profileData": {"TELNET_TERMINAL": {
            "host": env.host,
            "port": env.port,
            "authType": "login",
            "login": env.user,
            "password": env.password
        }}
    })];
    profiles.extend(extra_profiles);
    seal(
        dir,
        "profiles.json",
        json!({"revision": 1, "profiles": profiles, "version": "1", "compatibleVersion": "1", "schemaVersion": 1}),
    );
    seal(
        dir,
        "secrets.json",
        json!({"revision": 1, "secrets": [], "version": "1", "compatibleVersion": "1", "schemaVersion": 1}),
    );
    seal(
        dir,
        "proxies.json",
        json!({"revision": 1, "proxies": proxies, "version": "1", "compatibleVersion": "1", "schemaVersion": 1}),
    );
}

fn registry(dir: &tempfile::TempDir) -> ToolRegistry {
    let ctx = ToolContext::new(dir.path(), YaetEnv::Production).with_master_key("test-master-key");
    ToolRegistry::new(ctx)
}

fn strip_telnet(text: &str) -> String {
    text.replace("[6n", "")
        .chars()
        .filter(|c| {
            let code = *c as u32;
            !(code <= 0x08 || matches!(code, 0x0b | 0x0c | 0x0e..=0x1f | 0x7f))
        })
        .collect::<String>()
        .replace("\r\n", "\n")
        .replace('\r', "\n")
}

async fn attach_ready(registry: &ToolRegistry, target: &str, profile_id: &str) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let mut attached = registry
        .call(
            "session_attach",
            json!({
                "target": target,
                "profileId": profile_id,
                "waitSeconds": 2,
                "idleMs": 300
            }),
        )
        .await
        .unwrap();
    loop {
        if attached["ok"] != true {
            return attached;
        }
        let text = strip_telnet(attached["stdout"].as_str().unwrap_or(""));
        if text.trim_end().ends_with('$') || text.trim_end().ends_with('#') {
            return attached;
        }
        if tokio::time::Instant::now() >= deadline {
            return attached;
        }
        let id = attached["sessionId"].as_str().unwrap_or("").to_string();
        let last = registry
            .call(
                "session_read",
                json!({"sessionId": id, "waitSeconds": 0.5, "idleMs": 100}),
            )
            .await
            .unwrap();
        if last["ok"] != true {
            return last;
        }
        let delta = strip_telnet(last["stdout"].as_str().unwrap_or(""));
        let combined = format!("{}{}", attached["stdout"].as_str().unwrap_or(""), delta);
        attached["stdout"] = json!(combined);
    }
}

#[tokio::test]
async fn telnet_session_tools_against_real_telnetd() {
    let Some(env) = it_env() else { return };
    let dir = tempfile::tempdir().unwrap();
    write_store(dir.path(), &env, vec![], vec![]);
    let registry = registry(&dir);

    for target in ["telnet", "profile"] {
        let attached = attach_ready(&registry, target, "t1").await;
        assert_eq!(attached["ok"], true, "{attached}");
        assert_eq!(attached["target"], target);
        let text = strip_telnet(attached["stdout"].as_str().unwrap_or(""));
        assert!(text.to_lowercase().contains("login:"), "missing login prompt: {text}");
        assert!(
            text.trim_end().ends_with('$') || text.trim_end().ends_with('#'),
            "missing shell prompt: {text}"
        );
        let id = attached["sessionId"].as_str().unwrap().to_string();
        let sent = registry
            .call(
                "session_send",
                json!({"sessionId": id, "input": "echo telnet-ok", "waitSeconds": 2, "idleMs": 300}),
            )
            .await
            .unwrap();
        let out = strip_telnet(sent["stdout"].as_str().unwrap_or(""));
        assert!(out.contains("telnet-ok"), "{sent}");
        let closed = registry
            .call("session_close", json!({"sessionId": id}))
            .await
            .unwrap();
        assert_eq!(closed["ok"], true, "{closed}");
    }
}

#[tokio::test]
async fn telnet_large_output_is_truncated_with_total_bytes() {
    let Some(env) = it_env() else { return };
    let dir = tempfile::tempdir().unwrap();
    write_store(dir.path(), &env, vec![], vec![]);
    let registry = registry(&dir);
    let attached = attach_ready(&registry, "telnet", "t1").await;
    assert_eq!(attached["ok"], true, "{attached}");
    let id = attached["sessionId"].as_str().unwrap().to_string();
    let res = registry
        .call(
            "session_send",
            json!({
                "sessionId": id,
                "input": "seq 1 20000",
                "waitSeconds": 3,
                "idleMs": 300
            }),
        )
        .await
        .unwrap();
    assert_eq!(res["ok"], true, "{res}");
    assert_eq!(res["truncated"], true, "expected 64 KiB output cap: {res}");
    assert!(res["totalBytes"].as_u64().unwrap_or(0) > 64 * 1024, "{res}");
    let _ = registry.call("session_close", json!({"sessionId": id})).await.unwrap();
}

async fn spawn_http_proxy() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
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
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("");
                let Some((host, port)) = target.rsplit_once(':') else {
                    return;
                };
                let Ok(port) = port.parse::<u16>() else {
                    return;
                };
                let Ok(mut upstream) = TcpStream::connect((host, port)).await else {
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
    (port, task)
}

#[tokio::test]
async fn telnet_proxy_and_dead_proxy() {
    let Some(env) = it_env() else { return };
    let dir = tempfile::tempdir().unwrap();
    let (proxy_port, task) = spawn_http_proxy().await;
    let proxy_profile = json!({
        "id": "t-proxy",
        "name": "telnet proxy",
        "profileType": "TELNET_TERMINAL",
        "proxyId": "px1",
        "profileData": {"TELNET_TERMINAL": {
            "host": env.host,
            "port": env.port,
            "authType": "login",
            "login": env.user,
            "password": env.password
        }}
    });
    write_store(
        dir.path(),
        &env,
        vec![proxy_profile],
        vec![json!({
            "id": "px1",
            "name": "local http",
            "type": "HTTP",
            "host": "127.0.0.1",
            "port": proxy_port
        })],
    );
    let tools = registry(&dir);
    let attached = attach_ready(&tools, "telnet", "t-proxy").await;
    assert_eq!(attached["ok"], true, "{attached}");
    let id = attached["sessionId"].as_str().unwrap().to_string();
    let sent = tools
        .call(
            "session_send",
            json!({"sessionId": id, "input": "echo via-proxy", "waitSeconds": 2, "idleMs": 300}),
        )
        .await
        .unwrap();
    assert_eq!(sent["ok"], true, "{sent}");
    assert!(
        strip_telnet(sent["stdout"].as_str().unwrap_or("")).contains("via-proxy"),
        "{sent}"
    );
    let _ = tools.call("session_close", json!({"sessionId": id})).await.unwrap();
    task.abort();

    // A dead proxy surfaces a readable PROXY_FAILED error.
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);
    let dead_profile = json!({
        "id": "t-dead-proxy",
        "name": "dead proxy",
        "profileType": "TELNET_TERMINAL",
        "proxyId": "px-dead",
        "profileData": {"TELNET_TERMINAL": {"host": env.host, "port": env.port}}
    });
    write_store(
        dir.path(),
        &env,
        vec![dead_profile],
        vec![json!({
            "id": "px-dead",
            "name": "dead proxy",
            "type": "SOCKS5",
            "host": "127.0.0.1",
            "port": dead_port
        })],
    );
    let tools = registry(&dir);
    let failed = tools
        .call(
            "session_attach",
            json!({"target": "telnet", "profileId": "t-dead-proxy", "waitSeconds": 0}),
        )
        .await
        .unwrap();
    assert_eq!(failed["ok"], false, "{failed}");
    assert_eq!(failed["code"], "PROXY_FAILED", "{failed}");
}
