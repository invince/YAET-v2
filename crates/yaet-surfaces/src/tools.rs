//! JSON-RPC tool dispatch shared by MCP and ACP: one lifecycle through
//! `yaet-exec::run_tool`, policy + grants from the runtime.

use serde_json::{json, Value};
use yaet_exec::{run_tool, RunToolOptions};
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

pub async fn dispatch(runtime: &Runtime, name: &str, args: Value, source: &str) -> DispatchResult {
    let tool = match runtime.registry.find(name) {
        Some(tool) => tool,
        None => {
            yaet_exec::record_unknown_tool(source, Some(name), Some(&args), "UNKNOWN_TOOL");
            return DispatchResult {
                value: Err(ToolError::new("UNKNOWN_TOOL", format!("Unknown tool '{name}'"))),
            };
        }
    };
    let options = RunToolOptions::new(tool.name, source)
        .with_args(args.clone())
        .with_rules(runtime.rules.clone())
        .with_env(runtime.env.clone());
    let registry = std::sync::Arc::clone(&runtime.registry);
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
