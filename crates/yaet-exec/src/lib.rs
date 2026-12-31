pub mod agent;
pub mod audit;
pub mod context;
pub mod decision;
pub mod error;
pub mod human;
pub mod result;
pub mod tool_runner;

pub use agent::run as run_agent;
pub use context::{
    current_request_id, with_execution_context, Actor, ApprovalChannel, ApprovalResponse,
    ExecutionContext,
};
pub use decision::{
    audit_unavailable, audit_unavailable_verdict, decide, derive_action,
    AUDIT_UNAVAILABLE_POLICY_ID, AUDIT_UNAVAILABLE_REASON,
};
pub use error::ExecutionError;
pub use human::run as run_human;
pub use result::{approval_denied, denied, failed, finish, succeeded};
pub use tool_runner::{record_parse_error, record_unknown_tool, run_tool, RunToolOptions};

/// Capability deny entry for a plugin (adapter-side gate). Lives here so
/// adapters never import the audit writers directly.
pub fn record_plugin_deny(
    plugin_id: Option<&str>,
    surface: Option<&str>,
    name: Option<&str>,
    code: Option<&str>,
    message: Option<&str>,
) -> bool {
    yaet_audit::record_capability_deny(plugin_id, surface, name, code, message)
}
