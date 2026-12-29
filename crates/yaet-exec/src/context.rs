use std::future::Future;
use std::sync::Arc;

use async_trait::async_trait;
use yaet_audit::new_request_id;
use yaet_policy::{Action, PolicyEnv, Rule, Verdict};

#[derive(Debug, Clone)]
pub struct Actor {
    pub kind: String,
    pub id: Option<String>,
}

impl Actor {
    pub fn agent() -> Self {
        Self {
            kind: "agent".into(),
            id: None,
        }
    }

    pub fn user() -> Self {
        Self {
            kind: "user".into(),
            id: None,
        }
    }

    pub fn system() -> Self {
        Self {
            kind: "system".into(),
            id: None,
        }
    }

    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ApprovalResponse {
    Bool(bool),
    Decision {
        approved: bool,
        reason: Option<String>,
    },
}

#[async_trait]
pub trait ApprovalChannel: Send + Sync {
    async fn approve(&self, action: &Action, verdict: &Verdict)
        -> Result<ApprovalResponse, String>;
}

#[derive(Clone)]
pub struct ExecutionContext {
    pub source: Option<String>,
    pub actor: Option<Actor>,
    pub tool_name: Option<String>,
    pub request_id: String,
    pub session_id: Option<String>,
    pub parent_request_id: Option<String>,
    pub rules: Option<Vec<Rule>>,
    pub env: Option<PolicyEnv>,
    pub approval: Option<Arc<dyn ApprovalChannel>>,
}

impl std::fmt::Debug for ExecutionContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecutionContext")
            .field("source", &self.source)
            .field("actor", &self.actor)
            .field("tool_name", &self.tool_name)
            .field("request_id", &self.request_id)
            .field("session_id", &self.session_id)
            .field("parent_request_id", &self.parent_request_id)
            .field("has_rules", &self.rules.is_some())
            .field("has_env", &self.env.is_some())
            .field("has_approval", &self.approval.is_some())
            .finish()
    }
}

impl ExecutionContext {
    pub fn new(source: impl Into<String>) -> Self {
        Self {
            source: Some(source.into()),
            actor: None,
            tool_name: None,
            request_id: new_request_id(),
            session_id: None,
            parent_request_id: current_request_id(),
            rules: None,
            env: None,
            approval: None,
        }
    }

    pub fn empty() -> Self {
        Self {
            source: None,
            actor: None,
            tool_name: None,
            request_id: new_request_id(),
            session_id: None,
            parent_request_id: current_request_id(),
            rules: None,
            env: None,
            approval: None,
        }
    }

    pub fn with_request_id(mut self, id: impl Into<String>) -> Self {
        self.request_id = id.into();
        self
    }

    pub fn with_parent_request_id(mut self, id: Option<String>) -> Self {
        self.parent_request_id = id;
        self
    }

    pub fn with_actor(mut self, actor: Actor) -> Self {
        self.actor = Some(actor);
        self
    }

    pub fn with_tool_name(mut self, name: impl Into<String>) -> Self {
        self.tool_name = Some(name.into());
        self
    }

    pub fn with_session_id(mut self, id: impl Into<String>) -> Self {
        self.session_id = Some(id.into());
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

tokio::task_local! {
    static CURRENT_CONTEXT: ExecutionContext;
}

pub async fn with_execution_context<F, Fut, T>(context: ExecutionContext, f: F) -> T
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = T>,
{
    CURRENT_CONTEXT.scope(context, f()).await
}

pub fn current_request_id() -> Option<String> {
    CURRENT_CONTEXT.try_with(|ctx| ctx.request_id.clone()).ok()
}
