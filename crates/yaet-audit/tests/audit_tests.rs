use std::fs;

use chrono::{Local, TimeZone};
use serial_test::serial;
use yaet_audit::*;

struct EnvGuard {
    vars: Vec<(String, Option<String>)>,
}

impl EnvGuard {
    fn set(pairs: &[(&str, Option<&str>)]) -> Self {
        let mut vars = Vec::new();
        for (k, v) in pairs {
            vars.push((k.to_string(), std::env::var(k).ok()));
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
        Self { vars }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, v) in self.vars.drain(..).rev() {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }
}

fn read_lines(path: &std::path::Path) -> Vec<serde_json::Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
#[serial]
fn legacy_writer_and_redaction() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.log");
    let _guard = EnvGuard::set(&[
        ("YAET_AUDIT_LOG_PATH", Some(path.to_str().unwrap())),
        ("YAET_AUDIT_LOG_DISABLE", None),
    ]);
    assert!(audit_tool_call(
        "local_execute",
        Some(&serde_json::json!({"command": "echo hi"})),
        Some(&serde_json::json!({"ok": true, "exitCode": 0})),
        None,
    ));
    assert!(audit_tool_call(
        "ssh_execute",
        Some(&serde_json::json!({"profileId": "p1", "command": "uptime"})),
        None,
        Some(&serde_json::json!({"code": "X"})),
    ));
    let entries = read_lines(&path);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["tool"], "local_execute");
    assert_eq!(entries[0]["target"], "local");
    assert_eq!(entries[0]["command"], "echo hi");
    assert_eq!(entries[0]["exitCode"], 0);
    assert_eq!(entries[1]["ok"], false);
    assert_eq!(entries[1]["exitCode"], serde_json::Value::Null);
    assert_eq!(entries[1]["target"], "p1");
}

#[test]
fn scrub_commands_and_values() {
    let scrubbed =
        scrub_command(Some("curl https://user:pass@example.com -H token=abc123")).unwrap();
    assert!(!scrubbed.contains("pass"));
    assert!(!scrubbed.contains("abc123"));
    assert!(scrubbed.contains("[REDACTED]"));

    let scrubbed = scrub_command(Some(
        "sshpass -p 's3cret' ssh u@h; tool --password hunter2 --passphrase \"x y\" --token=abc",
    ))
    .unwrap();
    for secret in ["s3cret", "hunter2", "x y", "abc"] {
        assert!(!scrubbed.contains(secret), "{secret}: {scrubbed}");
    }
    assert!(scrubbed.contains("[REDACTED]"));

    let value = serde_json::json!({"password": "SECRET", "privateKey": "KEY", "host": "1.2.3.4", "nested": {"token": "T"}});
    let out = serde_json::to_string(&scrub_value(&value)).unwrap();
    assert!(!out.contains("SECRET"));
    assert!(!out.contains("KEY"));
    assert!(!out.contains("\"T\""));
    assert!(out.contains("1.2.3.4"));
}

#[test]
#[serial]
fn entry_chain_scrubs_redacts_and_truncates() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.log");
    let _guard = EnvGuard::set(&[
        ("YAET_AUDIT_LOG_PATH", Some(path.to_str().unwrap())),
        ("YAET_AUDIT_LOG_DISABLE", None),
    ]);
    record_ingress(&IngressEntry {
        request_id: Some("req_1".into()),
        caller: Some("mcp".into()),
        tool: Some("ssh_execute".into()),
        args: Some(
            serde_json::json!({"profileName": "web", "command": "rm -rf /tmp/x", "password": "SECRET"}),
        ),
        ..Default::default()
    });
    record_decision(&DecisionEntry {
        request_id: Some("req_1".into()),
        caller: Some("mcp".into()),
        tool: Some("ssh_execute".into()),
        decision: Some("deny".into()),
        policy_id: Some("deny-exec-dangerous-command".into()),
        reason: Some("dangerous".into()),
        ..Default::default()
    });
    record_result(&ResultEntry {
        request_id: Some("req_1".into()),
        caller: Some("mcp".into()),
        tool: Some("ssh_execute".into()),
        ok: Some(false),
        exit_code: Some(serde_json::json!(1)),
        duration_ms: Some(42),
        ..Default::default()
    });
    let raw = fs::read_to_string(&path).unwrap();
    assert!(!raw.contains("SECRET"));
    let entries = read_lines(&path);
    assert_eq!(
        entries
            .iter()
            .map(|e| e["phase"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["ingress", "decision", "result"]
    );
    assert_eq!(entries[0]["args"]["password"], "[REDACTED]");
    assert_eq!(entries[1]["policyId"], "deny-exec-dangerous-command");
    assert_eq!(entries[2]["durationMs"], 42);

    let big = serde_json::json!({"content": "x".repeat(64 * 1024)});
    record_ingress(&IngressEntry {
        request_id: Some("req_big".into()),
        caller: Some("ai".into()),
        tool: Some("scp_write_file".into()),
        args: Some(big),
        ..Default::default()
    });
    let entries = read_lines(&path);
    let last = entries.last().unwrap();
    assert_eq!(last["argsTruncated"], true);
    assert!(last["argsBytes"].as_u64().unwrap() as usize > MAX_ARGS_BYTES);
    assert!(last["args"].as_str().unwrap().len() <= MAX_ARGS_BYTES);
}

#[test]
#[serial]
fn capability_deny_and_disable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.log");
    let _guard = EnvGuard::set(&[
        ("YAET_AUDIT_LOG_PATH", Some(path.to_str().unwrap())),
        ("YAET_AUDIT_LOG_DISABLE", None),
    ]);
    record_capability_deny(
        Some("evil-plugin"),
        Some("channel"),
        Some("handle:masterkey.match"),
        Some("PLUGIN_CHANNEL_FORBIDDEN"),
        Some("may not use"),
    );
    let entry = &read_lines(&path)[0];
    assert_eq!(entry["phase"], "decision");
    assert_eq!(entry["caller"], "plugin:evil-plugin");
    assert_eq!(entry["tool"], "plugin:evil-plugin");
    assert_eq!(entry["decision"], "deny");
    assert_eq!(entry["policyId"], "PLUGIN_CHANNEL_FORBIDDEN");
    assert_eq!(entry["verb"], "channel");
    assert_eq!(entry["target"], "evil-plugin");
    assert_eq!(entry["args"]["name"], "handle:masterkey.match");

    std::env::set_var("YAET_AUDIT_LOG_DISABLE", "1");
    let disabled_path = dir.path().join("disabled.log");
    std::env::set_var("YAET_AUDIT_LOG_PATH", disabled_path.to_str().unwrap());
    assert!(audit_tool_call(
        "local_execute",
        Some(&serde_json::json!({"command": "echo"})),
        Some(&serde_json::json!({"ok": true, "exitCode": 0})),
        None,
    ));
    assert!(!disabled_path.exists());
}

#[test]
#[serial]
fn daily_path_retention_and_target_resolution() {
    let dir = tempfile::tempdir().unwrap();
    let _guard = EnvGuard::set(&[
        ("YAET_AUDIT_LOG_DIR", Some(dir.path().to_str().unwrap())),
        ("YAET_AUDIT_LOG_PATH", None),
    ]);
    for day in ["2026-11-21", "2026-11-22", "2026-12-05"] {
        fs::write(dir.path().join(format!("audit-{day}.log")), "{}\n").unwrap();
    }
    fs::write(dir.path().join("unrelated.log"), "keep\n").unwrap();
    let now = Local.with_ymd_and_hms(2026, 12, 6, 0, 0, 0).unwrap();
    assert_eq!(
        audit_log_path_at(&now),
        dir.path().join("audit-2026-12-06.log")
    );
    cleanup_old_logs(dir.path(), 14.0, &now);
    assert!(!dir.path().join("audit-2026-11-21.log").exists());
    assert!(!dir.path().join("audit-2026-11-22.log").exists());
    assert!(dir.path().join("audit-2026-12-05.log").exists());
    assert!(dir.path().join("unrelated.log").exists());

    assert_eq!(
        resolve_target(Some(&serde_json::json!({"profileId": "p1", "host": "h"}))).as_deref(),
        Some("p1@h")
    );
    assert_eq!(
        resolve_target(Some(&serde_json::json!({"host": "h", "port": 22}))).as_deref(),
        Some("h:22")
    );
    assert_eq!(
        resolve_target(Some(&serde_json::json!({"remotePath": "/tmp/x"}))).as_deref(),
        Some("/tmp/x")
    );
    assert_eq!(
        resolve_target(Some(&serde_json::json!({}))).as_deref(),
        Some("local")
    );
}

#[test]
#[serial]
fn retention_zero_deletes_today_and_env_override_applies() {
    let dir = tempfile::tempdir().unwrap();
    let _guard = EnvGuard::set(&[
        ("YAET_AUDIT_RETENTION_DAYS", Some("0")),
        ("YAET_AUDIT_LOG_DIR", Some(dir.path().to_str().unwrap())),
        ("YAET_AUDIT_LOG_PATH", None),
    ]);
    let now = Local.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap();
    let today = dir.path().join("audit-2026-12-06.log");
    fs::write(&today, "{}\n").unwrap();
    assert_eq!(retention_days(), 0.0);
    cleanup_old_logs(dir.path(), retention_days(), &now);
    assert!(!today.exists(), "retention 0 deletes today's log too");

    let _guard14 = EnvGuard::set(&[("YAET_AUDIT_RETENTION_DAYS", Some("14.5"))]);
    assert_eq!(retention_days(), 14.5);
}
