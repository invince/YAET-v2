use serde_json::{json, Value};
use yaet_cipher::encrypt_string;
use yaet_core::YaetEnv;
use yaet_tools::{
    shared_tool_definitions, ToolContext, ToolRegistry, FORBIDDEN_MANUAL_FIELDS,
    MANUAL_CREDENTIALS_FORBIDDEN,
};

fn registry() -> (tempfile::TempDir, ToolRegistry) {
    let dir = tempfile::tempdir().unwrap();
    let ctx = ToolContext::new(dir.path(), YaetEnv::Production).with_master_key("test-master-key");
    (dir, ToolRegistry::new(ctx))
}

fn write_profiles(dir: &std::path::Path, profiles: Value, secrets: Option<Value>) {
    let profiles_doc = json!({
        "revision": 1,
        "profiles": profiles,
        "version": "1",
        "compatibleVersion": "1",
        "schemaVersion": 1
    });
    let ciphertext = encrypt_string(&profiles_doc.to_string(), "test-master-key").unwrap();
    std::fs::write(dir.join("profiles.json"), ciphertext).unwrap();
    if let Some(secrets) = secrets {
        let secrets_doc = json!({
            "revision": 1,
            "secrets": secrets,
            "version": "1",
            "compatibleVersion": "1",
            "schemaVersion": 1
        });
        let ciphertext = encrypt_string(&secrets_doc.to_string(), "test-master-key").unwrap();
        std::fs::write(dir.join("secrets.json"), ciphertext).unwrap();
    }
}

fn ssh_profile(id: &str, name: &str, host: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "profileType": "SSH_TERMINAL",
        "profileData": {
            "SSH_TERMINAL": {
                "host": host,
                "port": 1,
                "authType": "login",
                "login": "alice",
                "password": "hunter2"
            }
        }
    })
}

#[test]
fn shared_tool_table_has_profile_only_schemas() {
    let tools = shared_tool_definitions();
    assert_eq!(tools.len(), 49);
    let names: std::collections::HashSet<&str> = tools.iter().map(|t| t.name).collect();
    assert_eq!(names.len(), 49, "duplicate tool names");
    assert!(names.contains("local_execute"));
    assert!(names.contains("yaet_profiles"));
    assert!(names.contains("yaet_known_hosts"));
    assert!(names.contains("ssh_sudo_execute"));
    assert!(names.contains("scp_chmod"));
    assert!(names.contains("ftp_list_files"));
    assert!(names.contains("samba_list_files"));
    // v1 AI-compat SCP convenience/batch tools
    assert!(names.contains("scp_delete_files"));
    assert!(names.contains("scp_rename_file"));
    assert!(names.contains("scp_create_folder"));
    assert!(names.contains("scp_copy_files"));
    assert!(names.contains("scp_move_files"));
    assert!(names.contains("scp_download_file"));
    assert!(names.contains("scp_search_files"));

    let mut offenders = Vec::new();
    for tool in &tools {
        let props = tool.properties();
        let leaked: Vec<&String> = props
            .iter()
            .filter(|p| FORBIDDEN_MANUAL_FIELDS.contains(&p.as_str()) || *p == "secretId")
            .collect();
        if !leaked.is_empty() {
            offenders.push(format!("{}: {:?}", tool.name, leaked));
        }
    }
    assert!(
        offenders.is_empty(),
        "tools must take a profile, not credentials: {offenders:?}"
    );

    let profile_driven = tools
        .iter()
        .filter(|t| {
            t.name.starts_with("ssh_")
                || t.name.starts_with("scp_")
                || t.name.starts_with("ftp_")
                || t.name.starts_with("samba_")
                || t.name.starts_with("winrm_")
                || t.name == "session_attach"
        })
        .count();
    assert!(
        profile_driven >= 32,
        "only {profile_driven} profile-driven tools"
    );
    for tool in &tools {
        if tool.name.starts_with("ssh_")
            || tool.name.starts_with("scp_")
            || tool.name.starts_with("ftp_")
            || tool.name.starts_with("samba_")
            || tool.name.starts_with("winrm_")
            || tool.name == "session_attach"
            || tool.name == "yaet_known_hosts"
        {
            let props = tool.properties();
            assert!(
                props.iter().any(|p| p == "profileId") || props.iter().any(|p| p == "profileName"),
                "{} must offer profileId/profileName",
                tool.name
            );
        }
    }
}

#[tokio::test]
async fn manual_fields_are_rejected_at_runtime_without_echoing_secrets() {
    let (_dir, registry) = registry();
    let manual = json!({
        "host": "203.0.113.9",
        "port": 22,
        "username": "root",
        "password": "hunter2",
        "privateKey": "-----BEGIN"
    });
    let cases = [
        ("ssh_execute", json!({ "command": "id" })),
        ("ssh_sudo_execute", json!({ "command": "id" })),
        ("scp_list_files", json!({ "path": "/" })),
        ("scp_read_file", json!({ "path": "/etc/hosts" })),
        (
            "scp_write_file",
            json!({ "path": "/tmp/x", "content": "x" }),
        ),
        ("scp_delete_file", json!({ "path": "/tmp/x" })),
        ("scp_stat", json!({ "path": "/tmp/x" })),
        (
            "scp_rename",
            json!({ "source": "/tmp/x", "target": "/tmp/y" }),
        ),
        ("scp_mkdir", json!({ "path": "/tmp/x" })),
        ("scp_chmod", json!({ "path": "/tmp/x", "mode": "644" })),
        ("session_attach", json!({})),
        ("yaet_known_hosts", json!({ "action": "probe" })),
    ];
    for (name, extra) in cases {
        let mut args = extra.as_object().unwrap().clone();
        for (k, v) in manual.as_object().unwrap() {
            args.insert(k.clone(), v.clone());
        }
        let err = registry
            .call(name, Value::Object(args))
            .await
            .expect_err(name);
        assert_eq!(err.code, MANUAL_CREDENTIALS_FORBIDDEN, "{name}: {err}");
        assert!(
            err.message.contains("profileId") || err.message.contains("profileName"),
            "{name} rejection must point at a profile"
        );
        assert!(!err.message.contains("203.0.113.9"));
        assert!(!err.message.contains("hunter2"));
    }
}

#[tokio::test]
async fn profile_reference_reaches_resolver_instead_of_manual_refusal() {
    let (dir, registry) = registry();
    let err = registry
        .call(
            "ssh_execute",
            json!({"profileId": "p-nope", "command": "id"}),
        )
        .await
        .unwrap_err();
    assert_ne!(err.code, MANUAL_CREDENTIALS_FORBIDDEN);
    assert_eq!(err.code, "PROFILE_RESOLVE_FAILED");

    write_profiles(
        dir.path(),
        json!([ssh_profile("p1", "box", "127.0.0.1")]),
        None,
    );
    let err = registry
        .call(
            "ssh_execute",
            json!({"profileId": "p-nope", "command": "id"}),
        )
        .await
        .unwrap_err();
    assert_ne!(err.code, MANUAL_CREDENTIALS_FORBIDDEN);
    assert_eq!(err.code, "PROFILE_NOT_FOUND");

    let err = registry
        .call("ssh_execute", json!({"command": "id"}))
        .await
        .unwrap_err();
    assert_eq!(err.code, "PROFILE_REQUIRED");
    assert_eq!(err.message, "Provide profileId or profileName.");

    let result = registry
        .call(
            "ssh_execute",
            json!({"profileName": "box", "command": "id"}),
        )
        .await
        .unwrap();
    assert_eq!(result["ok"], false);
    assert_eq!(result["code"], "CONNECTION_FAILED");
}

#[tokio::test]
async fn profiles_list_and_resolution_cover_secret_and_private_key() {
    let (dir, registry) = registry();
    let key_path = dir.path().join("id_test");
    std::fs::write(&key_path, "-----BEGIN OPENSSH PRIVATE KEY-----\nkey\n").unwrap();
    write_profiles(
        dir.path(),
        json!([
            ssh_profile("p1", "box", "127.0.0.1"),
            {
                "id": "local",
                "name": "local",
                "profileType": "LOCAL_TERMINAL",
                "profileData": {}
            },
            {
                "id": "p2",
                "name": "secret box",
                "profileType": "SSH_TERMINAL",
                "profileData": {
                    "SSH_TERMINAL": {
                        "host": "127.0.0.1",
                        "port": 1,
                        "authType": "secret",
                        "secretId": "s1",
                        "privateKey": key_path.to_string_lossy()
                    }
                }
            }
        ]),
        Some(json!([
            {"id": "s1", "secretType": "SSH_KEY", "login": "bob", "key": "KEY\\\\nDATA", "passphrase": "pp"}
        ])),
    );

    let listed = registry.call("yaet_profiles", json!({})).await.unwrap();
    assert_eq!(
        listed,
        json!({
            "profiles": [
                {"id": "p1", "name": "box", "type": "SSH_TERMINAL"},
                {"id": "p2", "name": "secret box", "type": "SSH_TERMINAL"}
            ]
        })
    );

    for selector in [
        json!({"profileId": "p1"}),
        json!({"profileId": "box"}),
        json!({"profileName": "box"}),
    ] {
        let mut args = selector.as_object().unwrap().clone();
        args.insert("command".into(), json!("id"));
        let result = registry
            .call("ssh_execute", Value::Object(args))
            .await
            .unwrap();
        assert_eq!(result["ok"], false);
        assert_eq!(result["code"], "CONNECTION_FAILED");
    }

    let result = registry
        .call(
            "ssh_sudo_execute",
            json!({"profileId": "p2", "command": "id"}),
        )
        .await
        .unwrap();
    assert_eq!(result["ok"], false);
    assert_eq!(result["code"], "CONNECTION_FAILED");

    let err = registry
        .call(
            "ssh_execute",
            json!({"profileId": "local", "command": "id"}),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, "PROFILE_NOT_SSH");

    let err = registry
        .call("ssh_execute", json!({"profileId": "p", "command": "id"}))
        .await
        .unwrap_err();
    assert_eq!(err.code, "PROFILE_AMBIGUOUS");
}

#[tokio::test]
async fn profile_decrypt_failure_is_loud() {
    let (dir, registry) = registry();
    std::fs::write(dir.path().join("profiles.json"), "v2:600000:garbage").unwrap();
    let err = registry.call("yaet_profiles", json!({})).await.unwrap_err();
    assert_ne!(err.code, "MANUAL_CREDENTIALS_FORBIDDEN");
    assert_eq!(err.code, "CIPHER_FORMAT_INVALID");
}

#[tokio::test]
async fn local_execute_runs_shell_and_tracks_exit_and_truncation() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = ToolContext::new(dir.path(), YaetEnv::Production)
        .with_master_key("test-master-key")
        .with_max_output_bytes(4);
    let registry = ToolRegistry::new(ctx);
    let result = registry
        .call(
            "local_execute",
            json!({"command": "printf abcdefgh; printf err >&2; exit 7"}),
        )
        .await
        .unwrap();
    assert_eq!(result["ok"], true);
    assert_eq!(result["exitCode"], 7);
    assert_eq!(result["stdout"], "abcd");
    assert_eq!(result["stderr"], "err");
    assert_eq!(result["truncated"], true);
    assert_eq!(result["totalBytes"], 11);

    let full = ToolRegistry::new(ToolContext::new(dir.path(), YaetEnv::Production));
    let result = full
        .call(
            "local_execute",
            json!({"command": "pwd", "cwd": dir.path().to_string_lossy()}),
        )
        .await
        .unwrap();
    assert_eq!(result["ok"], true);
    assert_eq!(result["exitCode"], 0);
    assert_eq!(
        result["stdout"].as_str().unwrap().trim_end(),
        dir.path().to_string_lossy()
    );

    let err = registry
        .call("local_execute", json!({"command": ""}))
        .await
        .unwrap_err();
    assert_eq!(err.code, "MISSING_COMMAND");
}

#[tokio::test]
async fn local_execute_timeout_returns_typed_envelope() {
    let (dir, registry) = registry();
    let _ = dir;
    let result = registry
        .call(
            "local_execute",
            json!({"command": "sleep 5", "timeoutSeconds": 1}),
        )
        .await
        .unwrap();
    assert_eq!(result["ok"], false);
    assert_eq!(result["code"], "TIMEOUT");
    assert_eq!(result["exitCode"], Value::Null);
}

#[tokio::test]
async fn known_hosts_list_and_action_errors() {
    let (dir, registry) = registry();
    std::fs::write(
        dir.path().join("known_hosts"),
        "example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl annot\n",
    )
    .unwrap();
    let listed = registry
        .call("yaet_known_hosts", json!({"action": "list"}))
        .await
        .unwrap();
    assert_eq!(listed["ok"], true);
    assert_eq!(listed["total"], 1);
    assert_eq!(listed["entries"][0]["host"], "example.com");
    assert_eq!(listed["entries"][0]["port"], 22);
    assert_eq!(listed["entries"][0]["keyType"], "ssh-ed25519");
    assert!(listed["entries"][0]["sha256"]
        .as_str()
        .unwrap()
        .starts_with("SHA256:"));
    assert!(listed["entries"][0]["md5"].as_str().unwrap().contains(':'));

    let unknown = registry
        .call("yaet_known_hosts", json!({"action": "bogus"}))
        .await
        .unwrap();
    assert_eq!(unknown["ok"], false);
    assert_eq!(unknown["code"], "UNKNOWN_ACTION");

    let missing = registry
        .call(
            "yaet_known_hosts",
            json!({"action": "pin", "profileId": "p1"}),
        )
        .await
        .unwrap();
    assert_eq!(missing["code"], "FINGERPRINT_REQUIRED");

    let invalid = registry
        .call(
            "yaet_known_hosts",
            json!({"action": "pin", "profileId": "p1", "fingerprint": "nope"}),
        )
        .await
        .unwrap();
    assert_eq!(invalid["code"], "FINGERPRINT_INVALID");
}

#[tokio::test]
async fn scp_rename_accepts_v1_oldpath_newpath_aliases() {
    let (_dir, registry) = registry();
    // oldPath/newPath aliases should be accepted (v1 compat). With a fake
    // profile the call fails at profile resolution, not at arg parsing.
    let err = registry
        .call(
            "scp_rename",
            json!({"profileId": "nope", "oldPath": "/tmp/a", "newPath": "/tmp/b"}),
        )
        .await
        .unwrap_err();
    assert!(
        err.code != "PATH_REQUIRED" && err.code != "RENAME_TARGET_REQUIRED",
        "aliases should be accepted, got: {} {}",
        err.code,
        err.message
    );
    // It should fail on profile resolution, proving arg parsing accepted the aliases.
    assert!(
        err.code == "PROFILE_NOT_FOUND" || err.code == "PROFILE_RESOLVE_FAILED",
        "expected profile resolution error, got: {} {}",
        err.code,
        err.message
    );
}

#[tokio::test]
async fn exec_and_session_tools_have_typed_boundaries() {
    let (_dir, registry) = registry();
    let read = registry.call("exec_read", json!({})).await.unwrap();
    assert_eq!(read["code"], "READ_TARGET_REQUIRED");

    let list = registry.call("session_list", json!({})).await.unwrap();
    assert_eq!(list["ok"], true);
    assert_eq!(list["sessions"], json!([]));

    let detach = registry.call("exec_detach", json!({})).await.unwrap();
    assert_eq!(detach["ok"], false);
    assert_eq!(detach["code"], "COMMAND_REQUIRED");
    let send = registry
        .call("session_send", json!({"sessionId": "s", "input": "x"}))
        .await
        .unwrap();
    assert_eq!(send["ok"], false);
    assert_eq!(send["code"], "SESSION_NOT_FOUND");
    let err = registry.call("not_a_tool", json!({})).await.unwrap_err();
    assert_eq!(err.code, "UNKNOWN_TOOL");
}
