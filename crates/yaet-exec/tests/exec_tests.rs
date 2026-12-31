use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{json, Value};
use serial_test::serial;
use yaet_exec::*;
use yaet_policy::{Action, Decision, PolicyDefaults, PolicyEnv, Rule, Verdict};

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

struct TempAudit {
    dir: tempfile::TempDir,
    path: std::path::PathBuf,
    _guard: EnvGuard,
}

impl TempAudit {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let path_str = path.to_str().unwrap().to_string();
        let guard = EnvGuard::set(&[
            ("YAET_AUDIT_LOG_PATH", Some(path_str.as_str())),
            ("YAET_AUDIT_LOG_DISABLE", None),
            ("YAET_AUDIT_LOG_DIR", None),
        ]);
        Self {
            dir,
            path,
            _guard: guard,
        }
    }

    fn entries(&self) -> Vec<Value> {
        let Ok(raw) = std::fs::read_to_string(&self.path) else {
            return Vec::new();
        };
        raw.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn unwritable(&self) {
        let blocker = self.dir.path().join("blocker");
        std::fs::write(&blocker, "x").unwrap();
        let nested = blocker.join("nested").join("audit.log");
        std::env::set_var("YAET_AUDIT_LOG_PATH", nested);
    }
}

struct MockChannel {
    response: Mutex<Result<ApprovalResponse, String>>,
    calls: AtomicUsize,
}

impl MockChannel {
    fn new(response: Result<ApprovalResponse, String>) -> Arc<Self> {
        Arc::new(Self {
            response: Mutex::new(response),
            calls: AtomicUsize::new(0),
        })
    }
}

#[async_trait]
impl ApprovalChannel for MockChannel {
    async fn approve(
        &self,
        _action: &Action,
        _verdict: &Verdict,
    ) -> Result<ApprovalResponse, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.response.lock().unwrap().clone()
    }
}

fn ask_rule() -> Vec<Rule> {
    vec![Rule {
        id: "ask-exec".into(),
        decision: Decision::Ask,
        reason: "review".into(),
        when: json!({"verb": "exec"}),
        source: Some("user".into()),
    }]
}

fn agent_context(source: &str) -> ExecutionContext {
    ExecutionContext::new(source).with_actor(Actor::agent().with_id("agent-1"))
}

fn human_context(source: &str) -> ExecutionContext {
    ExecutionContext::new(source).with_actor(Actor::user().with_id("user-1"))
}

fn ok_exec() -> impl FnOnce() -> std::future::Ready<Result<Value, ExecutionError>> {
    || std::future::ready(Ok(json!({"ok": true})))
}

#[tokio::test]
async fn context_ids_and_nesting() {
    assert!(current_request_id().is_none());
    let outer = ExecutionContext::new("mcp").with_actor(Actor::agent().with_id("a1"));
    assert!(outer.request_id.starts_with("req_"));
    let parts: Vec<&str> = outer.request_id.split('_').collect();
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0], "req");
    assert_eq!(parts[2].len(), 8);
    assert!(parts[2]
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    assert!(outer.parent_request_id.is_none());

    let outer_id = outer.request_id.clone();
    with_execution_context(outer, || async {
        let outer_id_inner = current_request_id().unwrap();
        assert_eq!(outer_id_inner, outer_id);
        let inner = ExecutionContext::new("mcp");
        assert_eq!(inner.parent_request_id.as_deref(), Some(outer_id.as_str()));
        with_execution_context(inner, || async {
            assert_ne!(current_request_id().unwrap(), outer_id);
        })
        .await;
    })
    .await;
    assert!(current_request_id().is_none());
}

#[tokio::test]
#[serial]
async fn agent_allow_writes_three_phases() {
    let audit = TempAudit::new();
    let context = agent_context("mcp");
    let res = run_agent(
        "local_execute",
        json!({"command": "ls"}),
        context.clone(),
        ok_exec(),
    )
    .await
    .unwrap();
    assert_eq!(res, json!({"ok": true}));
    let entries = audit.entries();
    assert_eq!(
        entries
            .iter()
            .map(|e| e["phase"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["ingress", "decision", "result"]
    );
    assert_eq!(
        entries
            .iter()
            .filter(|e| e["requestId"] == context.request_id)
            .count(),
        3
    );
    for entry in &entries {
        assert_eq!(entry["caller"], "mcp");
        assert_eq!(entry["agent"], "agent-1");
    }
    assert_eq!(entries[0]["verb"], "exec");
}

#[tokio::test]
#[serial]
async fn agent_deny_writes_two_phases_and_skips_execute() {
    let audit = TempAudit::new();
    let called = Arc::new(AtomicUsize::new(0));
    let called_clone = called.clone();
    let res = run_agent(
        "scp_delete_file",
        json!({"path": "/x"}),
        agent_context("mcp"),
        move || async move {
            called_clone.fetch_add(1, Ordering::SeqCst);
            Ok(json!({}))
        },
    )
    .await
    .unwrap();
    assert_eq!(called.load(Ordering::SeqCst), 0);
    assert_eq!(res["ok"], false);
    assert_eq!(res["code"], "POLICY_DENIED");
    assert_eq!(res["policyId"], "deny-files-delete");
    assert_eq!(
        audit
            .entries()
            .iter()
            .map(|e| e["phase"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["ingress", "decision"]
    );
}

#[tokio::test]
#[serial]
async fn agent_ask_approval_and_fail_closed_cases() {
    let audit = TempAudit::new();
    let channel = MockChannel::new(Ok(ApprovalResponse::Bool(true)));
    let ctx = agent_context("acp")
        .with_rules(ask_rule())
        .with_approval(channel.clone());
    let res = run_agent("local_execute", json!({"command": "ls"}), ctx, ok_exec())
        .await
        .unwrap();
    assert_eq!(res, json!({"ok": true}));
    assert_eq!(channel.calls.load(Ordering::SeqCst), 1);
    let entries = audit.entries();
    assert_eq!(
        entries
            .iter()
            .map(|e| e["phase"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["ingress", "decision", "approval", "result"]
    );
    let approval = entries.iter().find(|e| e["phase"] == "approval").unwrap();
    assert_eq!(approval["decision"], "granted");
    assert_eq!(approval["policyId"], "ask-exec");
    assert_eq!(approval["tool"], "local_execute");

    let audit = TempAudit::new();
    let res = run_agent(
        "local_execute",
        json!({"command": "ls"}),
        agent_context("mcp").with_rules(ask_rule()),
        ok_exec(),
    )
    .await
    .unwrap();
    assert_eq!(res["ok"], false);
    assert_eq!(res["code"], "APPROVAL_DENIED");
    assert_eq!(res["policyId"], "ask-exec");
    let entries = audit.entries();
    let approval = entries.iter().find(|e| e["phase"] == "approval").unwrap();
    assert_eq!(approval["decision"], "denied");
    assert_eq!(approval["via"], "headless");

    let _audit = TempAudit::new();
    let mut env = PolicyEnv::default();
    env.policy_defaults = Some(PolicyDefaults {
        headless: "allow".into(),
        ui: "ask".into(),
        grant_ttl_ms: 0,
        audit_retention_days: 14,
    });
    env.policy_acknowledged_risk = true;
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = calls.clone();
    let res = run_agent(
        "local_execute",
        json!({"command": "ls"}),
        agent_context("mcp").with_rules(ask_rule()).with_env(env),
        move || {
            let calls = calls_clone.clone();
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(json!({"ok": true}))
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(res, json!({"ok": true}));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let audit = TempAudit::new();
    let mut env = PolicyEnv::default();
    env.policy_defaults = Some(PolicyDefaults {
        headless: "allow".into(),
        ui: "ask".into(),
        grant_ttl_ms: 0,
        audit_retention_days: 14,
    });
    env.policy_acknowledged_risk = false;
    let called = Arc::new(AtomicUsize::new(0));
    let called_clone = called.clone();
    let denied = run_agent(
        "local_execute",
        json!({"command": "ls"}),
        agent_context("mcp").with_rules(ask_rule()).with_env(env),
        move || {
            let called = called_clone.clone();
            async move {
                called.fetch_add(1, Ordering::SeqCst);
                Ok(json!({"ok": true}))
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(denied["ok"], false);
    assert_eq!(called.load(Ordering::SeqCst), 0);
    assert!(audit.entries().iter().any(|e| e["phase"] == "approval"));
}

#[tokio::test]
#[serial]
async fn agent_ui_allow_skips_prompt_and_rejections_are_typed() {
    let _audit = TempAudit::new();
    let mut env = PolicyEnv::default();
    env.policy_defaults = Some(PolicyDefaults {
        headless: "deny".into(),
        ui: "allow".into(),
        grant_ttl_ms: 0,
        audit_retention_days: 14,
    });
    let channel = MockChannel::new(Ok(ApprovalResponse::Bool(true)));
    let res = run_agent(
        "local_execute",
        json!({"command": "ls"}),
        agent_context("acp")
            .with_rules(ask_rule())
            .with_env(env)
            .with_approval(channel.clone()),
        ok_exec(),
    )
    .await
    .unwrap();
    assert_eq!(res, json!({"ok": true}));
    assert_eq!(channel.calls.load(Ordering::SeqCst), 0);

    for (answer, code, decision) in [
        (
            Ok(ApprovalResponse::Decision {
                approved: false,
                reason: Some("expired".into()),
            }),
            "APPROVAL_EXPIRED",
            "expired",
        ),
        (
            Ok(ApprovalResponse::Decision {
                approved: false,
                reason: Some("cancelled".into()),
            }),
            "APPROVAL_CANCELLED",
            "cancelled",
        ),
        (
            Ok(ApprovalResponse::Decision {
                approved: false,
                reason: Some("bored".into()),
            }),
            "APPROVAL_DENIED",
            "denied",
        ),
        (
            Ok(ApprovalResponse::Bool(false)),
            "APPROVAL_DENIED",
            "denied",
        ),
        (Err("ipc gone".into()), "APPROVAL_CANCELLED", "cancelled"),
    ] {
        let audit = TempAudit::new();
        let channel = MockChannel::new(answer);
        let res = run_agent(
            "local_execute",
            json!({"command": "ls"}),
            agent_context("mcp")
                .with_rules(ask_rule())
                .with_approval(channel),
            ok_exec(),
        )
        .await
        .unwrap();
        assert_eq!(res["code"], code);
        let approval = audit
            .entries()
            .into_iter()
            .find(|e| e["phase"] == "approval")
            .unwrap();
        assert_eq!(approval["decision"], decision);
    }
}

#[tokio::test]
#[serial]
async fn agent_errors_privilege_audit_and_fresh_chain() {
    let audit = TempAudit::new();
    let err = run_agent(
        "local_execute",
        json!({"command": "ls"}),
        agent_context("mcp"),
        || async { Err(ExecutionError::new("boom").with_code("EBOOM")) },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code.as_deref(), Some("EBOOM"));
    let result = audit
        .entries()
        .into_iter()
        .find(|e| e["phase"] == "result")
        .unwrap();
    assert_eq!(result["ok"], false);
    assert_eq!(result["errorCode"], "EBOOM");

    let audit = TempAudit::new();
    audit.unwritable();
    let called = Arc::new(AtomicUsize::new(0));
    let called_clone = called.clone();
    let res = run_agent(
        "ssh_sudo_execute",
        json!({"command": "id"}),
        agent_context("mcp"),
        move || {
            let called = called_clone.clone();
            async move {
                called.fetch_add(1, Ordering::SeqCst);
                Ok(json!({}))
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(called.load(Ordering::SeqCst), 0);
    assert_eq!(res["ok"], false);
    assert_eq!(res["policyId"], "audit-unavailable");

    let audit = TempAudit::new();
    let args = json!({"command": "echo hi"});
    for _ in 0..2 {
        run_agent(
            "local_execute",
            args.clone(),
            agent_context("mcp"),
            ok_exec(),
        )
        .await
        .unwrap();
    }
    let entries = audit.entries();
    let ids: std::collections::HashSet<&str> = entries
        .iter()
        .map(|e| e["requestId"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 2);
    for id in ids {
        let phases: Vec<&str> = entries
            .iter()
            .filter(|e| e["requestId"] == id)
            .map(|e| e["phase"].as_str().unwrap())
            .collect();
        assert_eq!(phases, vec!["ingress", "decision", "result"]);
    }

    let audit = TempAudit::new();
    let ctx = agent_context("mcp");
    let request_id = ctx.request_id.clone();
    let seen = Arc::new(Mutex::new(None::<String>));
    let seen_clone = seen.clone();
    run_agent(
        "local_execute",
        json!({"command": "ls"}),
        ctx,
        move || async move {
            *seen_clone.lock().unwrap() = current_request_id();
            Ok(json!({"ok": false, "exitCode": 1}))
        },
    )
    .await
    .unwrap();
    assert_eq!(
        seen.lock().unwrap().as_deref().map(|s| s.to_string()),
        Some(request_id)
    );
    let result = audit
        .entries()
        .into_iter()
        .find(|e| e["phase"] == "result")
        .unwrap();
    assert_eq!(result["ok"], false);
    assert_eq!(result["exitCode"], 1);
}

#[tokio::test]
#[serial]
async fn caller_cannot_relabel_privilege_action() {
    let audit = TempAudit::new();
    audit.unwritable();
    let called = Arc::new(AtomicUsize::new(0));
    let called_clone = called.clone();
    let res = run_agent(
        "ssh_sudo_execute",
        json!({"command": "id"}),
        agent_context("mcp"),
        move || {
            let called = called_clone.clone();
            async move {
                called.fetch_add(1, Ordering::SeqCst);
                Ok(json!({"ok": true}))
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(called.load(Ordering::SeqCst), 0);
    assert_eq!(res["policyId"], "audit-unavailable");
}

#[tokio::test]
#[serial]
async fn human_lifecycle_and_privilege_fail_closed() {
    let audit = TempAudit::new();
    let res = run_human(
        "local_execute",
        json!({"command": "ls"}),
        human_context("ipc"),
        ok_exec(),
    )
    .await
    .unwrap();
    assert_eq!(res, json!({"ok": true}));
    assert_eq!(
        audit
            .entries()
            .iter()
            .map(|e| e["phase"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["ingress", "result"]
    );

    let err = run_human(
        "local_execute",
        json!({"command": "ls"}),
        human_context("ipc"),
        || async { Err(ExecutionError::new("boom").with_code("EHUMAN")) },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code.as_deref(), Some("EHUMAN"));
    let result = audit
        .entries()
        .into_iter()
        .rfind(|e| e["phase"] == "result")
        .unwrap();
    assert_eq!(result["errorCode"], "EHUMAN");

    let audit = TempAudit::new();
    audit.unwritable();
    let called = Arc::new(AtomicUsize::new(0));
    let called_clone = called.clone();
    let err = run_human(
        "ssh_sudo_execute",
        json!({"command": "id"}),
        human_context("ipc"),
        move || {
            let called = called_clone.clone();
            async move {
                called.fetch_add(1, Ordering::SeqCst);
                Ok(json!({}))
            }
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code.as_deref(), Some("AUDIT_UNAVAILABLE"));
    assert_eq!(called.load(Ordering::SeqCst), 0);

    let called = Arc::new(AtomicUsize::new(0));
    let called_clone = called.clone();
    let res = run_human(
        "local_execute",
        json!({"command": "ls"}),
        human_context("ipc"),
        move || {
            let called = called_clone.clone();
            async move {
                called.fetch_add(1, Ordering::SeqCst);
                Ok(json!({"ok": true}))
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(called.load(Ordering::SeqCst), 1);
    assert_eq!(res, json!({"ok": true}));

    let audit = TempAudit::new();
    run_human(
        "local_execute",
        json!({"command": "ls"}),
        human_context("cli"),
        ok_exec(),
    )
    .await
    .unwrap();
    let ingress = audit
        .entries()
        .into_iter()
        .find(|e| e["phase"] == "ingress")
        .unwrap();
    assert_eq!(ingress["caller"], "cli");
}

#[tokio::test]
#[serial]
async fn tool_runner_lifecycle_and_boundaries() {
    let audit = TempAudit::new();
    let out = run_tool(
        RunToolOptions::new("local_execute", "mcp").with_args(json!({"command": "echo hi"})),
        || async { Ok(json!({"ok": true, "exitCode": 0})) },
    )
    .await
    .unwrap();
    assert_eq!(out, json!({"ok": true, "exitCode": 0}));
    let entries = audit.entries();
    assert_eq!(
        entries
            .iter()
            .map(|e| e["phase"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["ingress", "decision", "result"]
    );
    assert_eq!(entries[0]["verb"], "exec");
    for entry in &entries {
        assert_eq!(entry["caller"], "mcp");
        assert!(entry.get("parentRequestId").is_none());
    }

    let audit = TempAudit::new();
    let called = Arc::new(AtomicUsize::new(0));
    let called_clone = called.clone();
    let res = run_tool(
        RunToolOptions::new("local_execute", "mcp")
            .with_args(json!({"command": "echo hi"}))
            .with_rules(vec![Rule {
                id: "deny-exec-custom".into(),
                decision: Decision::Deny,
                reason: "custom deny".into(),
                when: json!({"verb": "exec"}),
                source: Some("user".into()),
            }]),
        move || {
            let called = called_clone.clone();
            async move {
                called.fetch_add(1, Ordering::SeqCst);
                Ok(json!({"ok": true}))
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(called.load(Ordering::SeqCst), 0);
    assert_eq!(res["policyId"], "deny-exec-custom");
    assert_eq!(
        audit
            .entries()
            .iter()
            .map(|e| e["phase"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["ingress", "decision"]
    );

    let audit = TempAudit::new();
    let err = run_tool(
        RunToolOptions::new("local_execute", "mcp").with_args(json!({"command": "ls"})),
        || async { Err(ExecutionError::new("boom").with_code("EBOOM")) },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code.as_deref(), Some("EBOOM"));
    let result = audit
        .entries()
        .into_iter()
        .find(|e| e["phase"] == "result")
        .unwrap();
    assert_eq!(result["ok"], false);
    assert_eq!(result["errorCode"], "EBOOM");

    let audit = TempAudit::new();
    run_tool(
        RunToolOptions::new("yaet_profiles", "ai").with_agent("ai"),
        || async { Ok(json!({})) },
    )
    .await
    .unwrap();
    assert_eq!(audit.entries()[0]["agent"], "ai");

    let audit = TempAudit::new();
    run_tool(RunToolOptions::new("yaet_profiles", "mcp"), || async {
        Ok(json!({}))
    })
    .await
    .unwrap();
    assert!(audit.entries()[0].get("agent").is_none());
}

#[tokio::test]
#[serial]
async fn protocol_boundary_records_and_parent_correlation() {
    let audit = TempAudit::new();
    record_unknown_tool(
        "acp",
        Some("no_such_tool"),
        Some(&json!({"command": "x"})),
        "UNKNOWN_TOOL",
    );
    let entries = audit.entries();
    assert_eq!(
        entries
            .iter()
            .map(|e| e["phase"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["ingress", "result"]
    );
    assert_eq!(entries[0]["requestId"], entries[1]["requestId"]);
    for entry in &entries {
        assert_eq!(entry["caller"], "acp");
    }
    assert_eq!(entries[0]["tool"], "no_such_tool");
    assert_eq!(entries[1]["ok"], false);
    assert_eq!(entries[1]["errorCode"], "UNKNOWN_TOOL");

    let audit = TempAudit::new();
    record_parse_error("acp", "bad json");
    let entries = audit.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["phase"], "ingress");
    assert_eq!(entries[0]["caller"], "acp");
    assert_eq!(entries[0]["args"]["parseError"], "bad json");

    let audit = TempAudit::new();
    let outer = ExecutionContext::new("ipc")
        .with_actor(Actor::user())
        .with_tool_name("ai.send-chat");
    let outer_id = outer.request_id.clone();
    run_human("ai.send-chat", json!({"messages": []}), outer, || async {
        run_tool(
            RunToolOptions::new("local_execute", "ai")
                .with_agent("ai")
                .with_args(json!({"command": "echo hi"})),
            ok_exec(),
        )
        .await
    })
    .await
    .unwrap();
    let entries = audit.entries();
    let outer_entries: Vec<&Value> = entries
        .iter()
        .filter(|e| e["requestId"] == outer_id)
        .collect();
    let inner_entries: Vec<&Value> = entries
        .iter()
        .filter(|e| e["requestId"] != outer_id)
        .collect();
    assert!(outer_entries.len() >= 2);
    for entry in &outer_entries {
        assert!(entry.get("parentRequestId").is_none());
    }
    assert_eq!(inner_entries.len(), 3);
    for entry in &inner_entries {
        assert_eq!(entry["parentRequestId"], outer_id);
    }
}

#[tokio::test]
#[serial]
async fn result_entries_match_between_runners() {
    let audit = TempAudit::new();
    run_tool(RunToolOptions::new("yaet_profiles", "mcp"), ok_exec())
        .await
        .unwrap();
    run_human(
        "known-hosts.list",
        json!({}),
        ExecutionContext::new("ipc").with_actor(Actor::user()),
        ok_exec(),
    )
    .await
    .unwrap();
    let results: Vec<Value> = audit
        .entries()
        .into_iter()
        .filter(|e| e["phase"] == "result")
        .collect();
    assert_eq!(results.len(), 2);
    let keys = |v: &Value| {
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    let a = keys(&results[0]);
    let b = keys(&results[1]);
    assert_eq!(a, b);
    assert!(a.contains(&"exitCode".to_string()));
}

#[allow(dead_code)]
fn _future_alias() -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(async {})
}

#[tokio::test]
#[serial]
async fn agent_ask_without_channel_returns_clear_error_code() {
    let _audit = TempAudit::new();
    let res = run_agent(
        "local_execute",
        json!({"command": "ls"}),
        agent_context("gui").with_rules(ask_rule()),
        ok_exec(),
    )
    .await
    .unwrap();
    assert_eq!(res["ok"], false);
    assert_eq!(res["code"], "APPROVAL_DENIED");
    let err = res["error"].as_str().unwrap_or("");
    assert!(
        err.contains("no approval channel"),
        "error should be explicit: {err}"
    );
}

#[tokio::test]
async fn context_accepts_explicit_request_id() {
    assert!(current_request_id().is_none());
    let ctx = ExecutionContext::new("mcp").with_request_id("req_explicit");
    assert_eq!(ctx.request_id, "req_explicit");
    with_execution_context(ctx, || async {
        assert_eq!(current_request_id().as_deref(), Some("req_explicit"));
    })
    .await;
    assert!(current_request_id().is_none());
}

#[tokio::test]
#[serial]
async fn policy_bypass_matrix_agrees_across_sources() {
    // The same destructive action through each agent surface must produce the
    // same denial and the same linked ingress/decision audit chain.
    for source in ["mcp", "acp", "ai"] {
        let audit = TempAudit::new();
        let called = Arc::new(AtomicUsize::new(0));
        let called_clone = called.clone();
        let res = run_tool(
            RunToolOptions::new("scp_delete_file", source)
                .with_args(json!({"profileId": "p1", "path": "/tmp/x"})),
            move || {
                let called = called_clone.clone();
                async move {
                    called.fetch_add(1, Ordering::SeqCst);
                    Ok(json!({"ok": true}))
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(called.load(Ordering::SeqCst), 0, "{source}");
        assert_eq!(res["ok"], false, "{source}");
        assert_eq!(res["code"], "POLICY_DENIED", "{source}");
        assert_eq!(res["policyId"], "deny-files-delete", "{source}");
        let entries = audit.entries();
        let ingress: Vec<&Value> = entries.iter().filter(|e| e["phase"] == "ingress").collect();
        let decision: Vec<&Value> = entries.iter().filter(|e| e["phase"] == "decision").collect();
        assert_eq!(ingress.len(), 1, "{source}: {entries:?}");
        assert_eq!(decision.len(), 1, "{source}: {entries:?}");
        assert_eq!(entries.len(), 2, "{source}: deny writes ingress + decision only");
        assert_eq!(ingress[0]["requestId"], decision[0]["requestId"]);
        assert_eq!(ingress[0]["caller"], source);
        assert_eq!(decision[0]["caller"], source);
        assert_eq!(decision[0]["decision"], "deny");
        assert_eq!(decision[0]["policyId"], "deny-files-delete");
    }
}
