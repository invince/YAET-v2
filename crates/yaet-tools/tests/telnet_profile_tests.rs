//! Telnet profile resolution and session tools against an in-process fake
//! Telnet server.

use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use yaet_cipher::encrypt_string;
use yaet_core::YaetEnv;
use yaet_tools::{resolve_telnet_profile_by_ref, ToolContext, ToolRegistry};

fn seal(dir: &std::path::Path, name: &str, doc: Value) {
    let cipher = encrypt_string(&doc.to_string(), "test-master-key").unwrap();
    std::fs::write(dir.join(name), cipher).unwrap();
}

fn write_store(
    dir: &std::path::Path,
    profiles: Vec<Value>,
    secrets: Vec<Value>,
    proxies: Vec<Value>,
) {
    seal(
        dir,
        "profiles.json",
        json!({"revision": 1, "profiles": profiles, "version": "1", "compatibleVersion": "1", "schemaVersion": 1}),
    );
    seal(
        dir,
        "secrets.json",
        json!({"revision": 1, "secrets": secrets, "version": "1", "compatibleVersion": "1", "schemaVersion": 1}),
    );
    seal(
        dir,
        "proxies.json",
        json!({"revision": 1, "proxies": proxies, "version": "1", "compatibleVersion": "1", "schemaVersion": 1}),
    );
}

fn context(dir: &std::path::Path) -> ToolContext {
    ToolContext::new(dir, YaetEnv::Production).with_master_key("test-master-key")
}

fn registry(dir: &std::path::Path) -> ToolRegistry {
    ToolRegistry::new(context(dir))
}

fn telnet_profile(id: &str, name: &str, port: u16, auth: Value) -> Value {
    let mut data = json!({"host": "127.0.0.1", "port": port});
    for (key, value) in auth.as_object().unwrap() {
        data[key] = value.clone();
    }
    json!({
        "id": id,
        "name": name,
        "profileType": "TELNET_TERMINAL",
        "profileData": {"TELNET_TERMINAL": data}
    })
}

async fn read_line(stream: &mut tokio::net::TcpStream) -> String {
    let mut buf = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut byte))
            .await
            .expect("server read timeout")
            .expect("server read error");
        if n == 0 {
            return String::new();
        }
        if byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
    }
    String::from_utf8_lossy(&buf).trim().to_string()
}

async fn spawn_fake_telnet(
    expected_user: &'static str,
    expected_password: &'static str,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(b"login: ").await.unwrap();
        let user = read_line(&mut stream).await;
        assert_eq!(user, expected_user);
        stream.write_all(b"Password: ").await.unwrap();
        let password = read_line(&mut stream).await;
        assert_eq!(password, expected_password);
        stream.write_all(b"Welcome\r\nready$ ").await.unwrap();
        loop {
            let line = read_line(&mut stream).await;
            if line.is_empty() {
                break;
            }
            let reply = format!("echo:{line}\r\nready$ ");
            if stream.write_all(reply.as_bytes()).await.is_err() {
                break;
            }
        }
    });
    (port, handle)
}

#[tokio::test]
async fn session_attach_telnet_and_profile_target() {
    let dir = tempfile::tempdir().unwrap();
    for (target, expected_prefix) in [("telnet", "telnet-"), ("profile", "profile-")] {
        let (port, server) = spawn_fake_telnet("alice", "secret").await;
        write_store(
            dir.path(),
            vec![telnet_profile(
                "t1",
                "tel-box",
                port,
                json!({"authType": "login", "login": "alice", "password": "secret"}),
            )],
            vec![],
            vec![],
        );
        let registry = registry(dir.path());
        let attached = registry
            .call(
                "session_attach",
                json!({
                    "target": target,
                    "profileId": "t1",
                    "waitSeconds": 1,
                    "idleMs": 100
                }),
            )
            .await
            .unwrap();
        assert_eq!(attached["ok"], true, "{attached}");
        assert_eq!(attached["target"], target);
        let id = attached["sessionId"].as_str().expect("sessionId").to_string();
        assert!(id.starts_with(expected_prefix), "{id}");
        let out = attached["stdout"].as_str().unwrap_or("");
        assert!(out.contains("ready$"), "{attached}");

        let sent = registry
            .call(
                "session_send",
                json!({
                    "sessionId": id,
                    "input": "ping",
                    "waitSeconds": 1,
                    "idleMs": 100
                }),
            )
            .await
            .unwrap();
        assert_eq!(sent["ok"], true, "{sent}");
        assert!(
            sent["stdout"].as_str().unwrap_or("").contains("echo:ping"),
            "{sent}"
        );
        let closed = registry
            .call("session_close", json!({"sessionId": id}))
            .await
            .unwrap();
        assert_eq!(closed["ok"], true, "{closed}");
        let _ = server.await;
    }
}

#[tokio::test]
async fn telnet_profile_resolution_handles_secret_and_password_only() {
    let dir = tempfile::tempdir().unwrap();
    write_store(
        dir.path(),
        vec![
            telnet_profile(
                "t-login",
                "login",
                23,
                json!({"authType": "login", "login": "alice", "password": "pw"}),
            ),
            telnet_profile("t-secret", "secret", 2323, json!({"authType": "secret", "secretId": "s1"})),
            telnet_profile("t-pwonly", "pwonly", 2324, json!({"authType": "secret", "secretId": "s2"})),
        ],
        vec![
            json!({"id": "s1", "secretType": "LOGIN_PASSWORD", "login": "bob", "password": "secret"}),
            json!({"id": "s2", "secretType": "PASSWORD_ONLY", "password": "only"}),
        ],
        vec![],
    );
    let ctx = context(dir.path());
    let login = resolve_telnet_profile_by_ref("t-login", &ctx).unwrap();
    assert_eq!(login.host, "127.0.0.1");
    assert_eq!(login.port, 23);
    assert_eq!(login.username.as_deref(), Some("alice"));
    assert_eq!(login.password.as_deref(), Some("pw"));

    let secret = resolve_telnet_profile_by_ref("secret", &ctx).unwrap();
    assert_eq!(secret.port, 2323);
    assert_eq!(secret.username.as_deref(), Some("bob"));
    assert_eq!(secret.password.as_deref(), Some("secret"));

    let pwonly = resolve_telnet_profile_by_ref("pwonly", &ctx).unwrap();
    assert_eq!(pwonly.username, None);
    assert_eq!(pwonly.password.as_deref(), Some("only"));
}

#[tokio::test]
async fn secret_auth_session_connects_and_missing_proxy_fails_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(b"login: ").await.unwrap();
        assert_eq!(read_line(&mut stream).await, "bob");
        stream.write_all(b"Password: ").await.unwrap();
        assert_eq!(read_line(&mut stream).await, "secret");
        stream.write_all(b"ready$ ").await.unwrap();
        // Hold the connection until the client closes.
        let mut buf = [0u8; 64];
        while let Ok(n) = stream.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    });

    let dir = tempfile::tempdir().unwrap();
    write_store(
        dir.path(),
        vec![
            telnet_profile(
                "t-secret",
                "secret box",
                port,
                json!({"authType": "secret", "secretId": "s1"}),
            ),
            json!({
                "id": "t-proxy",
                "name": "proxy box",
                "profileType": "TELNET_TERMINAL",
                "proxyId": "missing-proxy",
                "profileData": {"TELNET_TERMINAL": {"host": "127.0.0.1", "port": port}}
            }),
        ],
        vec![json!({"id": "s1", "secretType": "LOGIN_PASSWORD", "login": "bob", "password": "secret"})],
        vec![],
    );
    let registry = registry(dir.path());
    let attached = registry
        .call(
            "session_attach",
            json!({"target": "telnet", "profileId": "t-secret", "waitSeconds": 1, "idleMs": 100}),
        )
        .await
        .unwrap();
    assert_eq!(attached["ok"], true, "{attached}");
    assert!(attached["stdout"].as_str().unwrap_or("").contains("ready$"));
    let id = attached["sessionId"].as_str().unwrap().to_string();
    registry
        .call("session_close", json!({"sessionId": id}))
        .await
        .unwrap();
    let _ = server.await;

    let failed = registry
        .call(
            "session_attach",
            json!({"target": "telnet", "profileId": "t-proxy", "waitSeconds": 0}),
        )
        .await
        .unwrap();
    assert_eq!(failed["ok"], false, "{failed}");
    assert_eq!(failed["code"], "PROXY_NOT_FOUND", "{failed}");
}

#[tokio::test]
async fn invalid_telnet_target_profile_kind_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    write_store(
        dir.path(),
        vec![json!({
            "id": "v1",
            "name": "vnc",
            "profileType": "VNC_REMOTE_DESKTOP",
            "profileData": {"VNC_REMOTE_DESKTOP": {"host": "127.0.0.1"}}
        })],
        vec![],
        vec![],
    );
    let registry = registry(dir.path());
    let failed = registry
        .call(
            "session_attach",
            json!({"target": "profile", "profileId": "v1", "waitSeconds": 0}),
        )
        .await
        .unwrap();
    assert_eq!(failed["ok"], false, "{failed}");
    assert_eq!(failed["code"], "TARGET_UNSUPPORTED", "{failed}");
}
