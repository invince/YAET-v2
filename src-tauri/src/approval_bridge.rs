use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde_json::json;
use tauri::{AppHandle, Emitter};
use tokio::sync::oneshot;
use yaet_exec::{ApprovalChannel, ApprovalResponse};
use yaet_policy::{Action, Verdict};

use crate::support;

#[derive(Debug, Clone)]
pub struct ApprovalDecision {
    pub approved: bool,
    pub trust_source: bool,
}

#[derive(Default)]
pub struct ApprovalBridgeState {
    pending: Mutex<HashMap<String, oneshot::Sender<ApprovalDecision>>>,
}

impl ApprovalBridgeState {
    /// Resolve a pending approval request. Returns true if a waiter existed.
    pub fn resolve(&self, request_id: &str, approved: bool, trust_source: bool) -> bool {
        let tx = self
            .pending
            .lock()
            .ok()
            .and_then(|mut m| m.remove(request_id));
        if let Some(tx) = tx {
            let _ = tx.send(ApprovalDecision {
                approved,
                trust_source,
            });
            true
        } else {
            false
        }
    }

    fn register(&self, request_id: String, tx: oneshot::Sender<ApprovalDecision>) -> Result<(), String> {
        let mut pending = self
            .pending
            .lock()
            .map_err(|_| "approval bridge state poisoned".to_string())?;
        pending.insert(request_id, tx);
        Ok(())
    }

    fn cancel(&self, request_id: &str) {
        if let Ok(mut pending) = self.pending.lock() {
            pending.remove(request_id);
        }
    }
}

/// GUI approval channel: emits a pending event to the frontend and waits for
/// policy.approval-approved / policy.approval-rejected resolution.
pub struct TauriApprovalChannel {
    app: AppHandle,
    state: Arc<ApprovalBridgeState>,
    config_dir: PathBuf,
}

impl TauriApprovalChannel {
    pub fn new(app: AppHandle, state: Arc<ApprovalBridgeState>, config_dir: PathBuf) -> Self {
        Self { app, state, config_dir }
    }
}

fn action_preview(action: &Action) -> String {
    if let Some(resource) = &action.resource {
        let r = resource.replace('\n', " ");
        const MAX: usize = 160;
        if r.len() > MAX {
            let mut end = MAX;
            while end > 0 && !r.is_char_boundary(end) {
                end -= 1;
            }
            format!("{}...", &r[..end])
        } else {
            r
        }
    } else {
        action.tool.clone()
    }
}

fn grant_scope_for(action: &Action) -> Option<String> {
    // Optional: only offer a path-scope grant when the action carries a
    // concrete resource. Profile/session IDs are not stored on Action.
    let verb = action.verb.as_str();
    if verb.starts_with("files.") {
        if let Some(resource) = &action.resource {
            if !resource.is_empty() {
                return Some(format!("path:{resource}"));
            }
        }
    }
    None
}

#[async_trait::async_trait]
impl ApprovalChannel for TauriApprovalChannel {
    async fn approve(&self, action: &Action, verdict: &Verdict) -> Result<ApprovalResponse, String> {
        let request_id = yaet_audit::new_request_id();
        let (tx, rx) = oneshot::channel();
        self.state.register(request_id.clone(), tx)?;

        let grant_scope = grant_scope_for(action);
        let payload = json!({
            "kind": "tool",
            "requestId": request_id,
            "toolName": action.tool,
            "preview": action_preview(action),
            "verb": action.verb.as_str(),
            "policyId": verdict.policy_id,
            "reason": verdict.reason,
            "grantScope": grant_scope,
            "grantTtlMs": yaet_policy::DEFAULT_GRANT_TTL_MS,
        });

        // Emit both event names named by the issue; frontend dispatches on
        // policy.approval-pending (kind=tool).
        let _ = self.app.emit(&support::event_name("ai.command-pending"), payload.clone());
        let _ = self
            .app
            .emit(&support::event_name("policy.approval-pending"), payload);

        // Wait for resolution. Timeout fails closed.
        let decision = match tokio::time::timeout(std::time::Duration::from_secs(300), rx).await {
            Ok(Ok(d)) => d,
            Ok(Err(_)) => {
                self.state.cancel(&request_id);
                return Ok(ApprovalResponse::Decision {
                    approved: false,
                    reason: Some("cancelled".into()),
                });
            }
            Err(_) => {
                self.state.cancel(&request_id);
                return Ok(ApprovalResponse::Decision {
                    approved: false,
                    reason: Some("expired".into()),
                });
            }
        };

        // Optional: remember grant (persisted). The grant is stored for future
        // policy/grant-aware flows; current decision path is still explicit.
        if decision.approved && decision.trust_source {
            if let Some(scope) = grant_scope_for(action) {
                let store_path = self.config_dir.join(yaet_policy::POLICY_GRANTS_FILE);
                let mut store = yaet_policy::GrantStore::new(store_path);
                let _ = store.load();
                let _ = store.issue(
                    &scope,
                    Some(&verdict.policy_id),
                    Some(yaet_policy::DEFAULT_GRANT_TTL_MS),
                    Some("gui-approval"),
                    Some(&request_id),
                );
            }
        }

        Ok(ApprovalResponse::Decision {
            approved: decision.approved,
            reason: Some(if decision.approved { "granted" } else { "denied" }.into()),
        })
    }
}
