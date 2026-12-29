use std::future::Future;
use std::sync::Arc;

use serde_json::{json, Value};
use yaet_audit::{new_request_id, record_ingress, record_result, IngressEntry, ResultEntry};
use yaet_policy::{PolicyEnv, Rule};

use crate::agent;
use crate::context::{Actor, ApprovalChannel, ExecutionContext};
use crate::error::ExecutionError;

pub struct RunToolOptions {
    pub name: String,
    pub args: Value,
    pub source: String,
    pub agent: Option<String>,
    pub rules: Option<Vec<Rule>>,
    pub env: Option<PolicyEnv>,
    pub approval: Option<Arc<dyn ApprovalChannel>>,
}

impl RunToolOptions {
    pub fn new(name: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            args: json!({}),
            source: source.into(),
            agent: None,
            rules: None,
            env: None,
            approval: None,
        }
    }

    pub fn with_args(mut self, args: Value) -> Self {
        self.args = args;
        self
    }

    pub fn with_agent(mut self, agent: impl Into<String>) -> Self {
        self.agent = Some(agent.into());
        self
    }

    pub fn with_rules(mut self, rules: Vec<Rule>) -> Self {
        self.rules = Some(rules);
        self
    }

    pub fn with_env(mut self, env: PolicyEnv) -> Self {
        self.env = Some(env);
        self
    }

    pub fn with_approval(mut self, approval: Arc<dyn ApprovalChannel>) -> Self {
        self.approval = Some(approval);
        self
    }
}

pub async fn run_tool<F, Fut>(options: RunToolOptions, execute: F) -> Result<Value, ExecutionError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Value, ExecutionError>>,
{
    let mut actor = Actor::agent();
    if let Some(id) = options.agent {
        actor.id = Some(id);
    }
    let mut context = ExecutionContext::new(options.source)
        .with_actor(actor)
        .with_tool_name(options.name.clone());
    if let Some(rules) = options.rules {
        context.rules = Some(rules);
    }
    if let Some(env) = options.env {
        context.env = Some(env);
    }
    if let Some(approval) = options.approval {
        context.approval = Some(approval);
    }
    agent::run(&options.name, options.args, context, execute).await
}

pub fn record_unknown_tool(
    source: &str,
    name: Option<&str>,
    args: Option<&Value>,
    error_code: &str,
) {
    let request_id = new_request_id();
    record_ingress(&IngressEntry {
        request_id: Some(request_id.clone()),
        caller: Some(source.to_string()),
        tool: name.map(|n| n.to_string()),
        args: args.cloned(),
        ..Default::default()
    });
    record_result(&ResultEntry {
        request_id: Some(request_id),
        caller: Some(source.to_string()),
        tool: name.map(|n| n.to_string()),
        ok: Some(false),
        error_code: Some(error_code.to_string()),
        ..Default::default()
    });
}

pub fn record_parse_error(source: &str, error_message: &str) {
    record_ingress(&IngressEntry {
        request_id: Some(new_request_id()),
        caller: Some(source.to_string()),
        tool: None,
        args: Some(json!({"parseError": error_message})),
        ..Default::default()
    });
}
