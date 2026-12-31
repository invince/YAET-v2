//! JSON-RPC tool dispatch shared by MCP and ACP: one lifecycle through
//! `yaet-exec::run_tool`, policy + grants from the runtime.

use std::sync::Arc;

use serde_json::{json, Value};
use yaet_exec::{run_tool, ApprovalChannel, RunToolOptions};
use yaet_tools::ToolError;

use crate::Runtime;

pub fn tool_definitions(runtime: &Runtime) -> Vec<Value> {
    runtime
        .registry
        .tools()
        .iter()
        .map(|tool| {
            json!({
                "name": tool.name,
                "description": tool.description,
                "inputSchema": tool.input_schema,
            })
        })
        .collect()
}

/// Result of executing one tool through the lifecycle.
pub struct DispatchResult {
    pub value: Result<Value, ToolError>,
}

pub async fn dispatch(
    runtime: &Runtime,
    name: &str,
    args: Value,
    source: &str,
    approval: Option<Arc<dyn ApprovalChannel>>,
) -> DispatchResult {
    let tool = match runtime.registry.find(name) {
        Some(tool) => tool,
        None => {
            yaet_exec::record_unknown_tool(source, Some(name), Some(&args), "UNKNOWN_TOOL");
            return DispatchResult {
                value: Err(ToolError::new("UNKNOWN_TOOL", format!("Unknown tool '{name}'"))),
            };
        }
    };
    let mut options = RunToolOptions::new(tool.name, source)
        .with_args(args.clone())
        .with_rules(runtime.rules.clone())
        .with_env(runtime.env.clone());
    if let Some(approval) = approval {
        options = options.with_approval(approval);
    }
    let registry = Arc::clone(&runtime.registry);
    let tool_name = tool.name.to_string();
    let result = run_tool(options, move || async move {
        registry
            .call(&tool_name, args)
            .await
            .map_err(|e| yaet_exec::ExecutionError::new(e.message).with_code(e.code))
    })
    .await;
    match result {
        Ok(value) => DispatchResult { value: Ok(value) },
        Err(error) => {
            let code = error.code.clone().unwrap_or_else(|| "ERROR".into());
            DispatchResult {
                value: Err(ToolError::new(code, error.message)),
            }
        }
    }
}

pub fn text_of(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => serde_json::to_string_pretty(other).unwrap_or_else(|_| other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use yaet_core::YaetEnv;
    use yaet_policy::{Decision, GrantStore, PolicyEnv, PolicyStore, Rule};
    use yaet_tools::{ToolContext, ToolRegistry};

    fn temp_runtime_ask_exec() -> Runtime {
        let dir = tempfile::tempdir().expect("tmp");
        let context = ToolContext::new(dir.path(), YaetEnv::Development);
        let registry = Arc::new(ToolRegistry::new(context.clone()));
        let grants = Arc::new(std::sync::Mutex::new(GrantStore::for_config_dir(dir.path())));
        let policy_store = PolicyStore::new(dir.path());
        let rules = vec![Rule {
            id: "ask-exec".into(),
            decision: Decision::Ask,
            reason: "needs approval".into(),
            when: serde_json::json!({"verb": "exec"}),
            source: Some("test".into()),
        }];
        Runtime {
            context,
            registry,
            rules,
            env: PolicyEnv::default(),
            grants,
            policy_store,
        }
    }

    #[tokio::test]
    async fn dispatch_denies_destructive_tool_across_surfaces() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = crate::load_runtime_at(dir.path().to_path_buf()).unwrap();
        for source in ["mcp", "acp", "ai"] {
            let res = dispatch(
                &runtime,
                "scp_delete_file",
                json!({"profileId": "p1", "path": "/tmp/x"}),
                source,
                None,
            )
            .await;
            let value = res.value.expect("denial is an in-band tool result");
            assert_eq!(value["ok"], false, "{source}: {value}");
            assert_eq!(value["code"], "POLICY_DENIED", "{source}: {value}");
            assert_eq!(value["policyId"], "deny-files-delete", "{source}: {value}");
        }
    }

    #[tokio::test]
    async fn dispatch_without_approval_channel_is_fail_closed() {
        let runtime = temp_runtime_ask_exec();
        let res = dispatch(
            &runtime,
            "local_execute",
            json!({"command": "echo hi"}),
            "mcp",
            None,
        )
        .await;
        let value = res.value.expect("dispatch returns denial as a tool result");
        assert_eq!(value["ok"], false);
        assert_eq!(value["code"], "APPROVAL_DENIED");
        let err = value["error"].as_str().unwrap_or("");
        assert!(err.contains("no approval channel"), "{err}");
    }
}
