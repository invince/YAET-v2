use std::future::Future;

use serde_json::Value;

use crate::audit::{self, ApprovalAudit};
use crate::context::{with_execution_context, ApprovalChannel, ApprovalResponse, ExecutionContext};
use crate::decision::{audit_unavailable, audit_unavailable_verdict, decide, derive_action};
use crate::error::ExecutionError;
use crate::result::{approval_denied, denied, finish};
use yaet_policy::Action;

struct NormalizedAnswer {
    approved: bool,
    decision: &'static str,
    reason: &'static str,
}

fn normalize_answer(result: Result<ApprovalResponse, String>) -> NormalizedAnswer {
    match result {
        Err(_) => NormalizedAnswer {
            approved: false,
            decision: "cancelled",
            reason: "cancelled",
        },
        Ok(ApprovalResponse::Bool(true)) => NormalizedAnswer {
            approved: true,
            decision: "granted",
            reason: "granted",
        },
        Ok(ApprovalResponse::Bool(false)) => NormalizedAnswer {
            approved: false,
            decision: "denied",
            reason: "denied",
        },
        Ok(ApprovalResponse::Decision { approved: true, .. }) => NormalizedAnswer {
            approved: true,
            decision: "granted",
            reason: "granted",
        },
        Ok(ApprovalResponse::Decision {
            approved: false,
            reason,
        }) => {
            let reason = match reason.as_deref() {
                Some("denied") => "denied",
                Some("expired") => "expired",
                Some("cancelled") => "cancelled",
                _ => "denied",
            };
            NormalizedAnswer {
                approved: false,
                decision: reason,
                reason,
            }
        }
    }
}

async fn ask_approval(
    channel: &dyn ApprovalChannel,
    action: &Action,
    verdict: &yaet_policy::Verdict,
) -> NormalizedAnswer {
    let answer = channel.approve(action, verdict).await;
    normalize_answer(answer)
}

pub async fn run<F, Fut>(
    tool: &str,
    args: Value,
    context: ExecutionContext,
    execute: F,
) -> Result<Value, ExecutionError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Value, ExecutionError>>,
{
    let tool = tool.to_string();
    let ctx = context.clone();
    with_execution_context(context, move || async move {
        let context = &ctx;
        let tool_args = args;
        let named = derive_action(&tool, &tool_args, context.source.as_deref())
            .map_err(|e| ExecutionError::new(e.to_string()).with_code("POLICY_ERROR"))?;

        let ingress_ok = audit::ingress(context, &named, &tool_args);

        let outcome = decide(named, context.rules.as_deref(), context.env.as_ref())
            .map_err(|e| ExecutionError::new(e.to_string()).with_code("POLICY_ERROR"))?;
        let decided = outcome.action;
        let verdict = outcome.verdict;
        let decision_ok = audit::decision(context, &decided, &verdict);

        if audit_unavailable(&decided, ingress_ok, Some(decision_ok)) {
            return Ok(denied(&decided, &audit_unavailable_verdict()));
        }

        if verdict.decision == yaet_policy::Decision::Deny {
            return Ok(denied(&decided, &verdict));
        }

        if verdict.decision == yaet_policy::Decision::Ask {
            let defaults = context
                .env
                .as_ref()
                .and_then(|env| env.policy_defaults.as_ref());
            let acknowledged = context
                .env
                .as_ref()
                .map(|env| env.policy_acknowledged_risk)
                .unwrap_or(false);

            if context.approval.is_none() {
                let headless_allow =
                    defaults.map(|d| d.headless == "allow").unwrap_or(false) && acknowledged;
                if !headless_allow {
                    let reason = format!("{} (no approval channel)", verdict.reason);
                    audit::approval(
                        context,
                        ApprovalAudit {
                            action: &decided,
                            verdict: &verdict,
                            decision: "denied",
                            via: Some("headless"),
                            reason: Some(reason),
                        },
                    );
                    return Ok(approval_denied(
                        &decided,
                        &verdict,
                        Some("no_approval_channel"),
                    ));
                }
                audit::approval(
                    context,
                    ApprovalAudit {
                        action: &decided,
                        verdict: &verdict,
                        decision: "granted",
                        via: Some("headless-allow"),
                        reason: None,
                    },
                );
            } else if defaults.map(|d| d.ui == "allow").unwrap_or(false) {
                audit::approval(
                    context,
                    ApprovalAudit {
                        action: &decided,
                        verdict: &verdict,
                        decision: "granted",
                        via: Some("ui-allow"),
                        reason: None,
                    },
                );
            } else {
                let channel = context.approval.as_ref().expect("checked above");
                let answer = ask_approval(channel.as_ref(), &decided, &verdict).await;
                audit::approval(
                    context,
                    ApprovalAudit {
                        action: &decided,
                        verdict: &verdict,
                        decision: answer.decision,
                        via: None,
                        reason: None,
                    },
                );
                if !answer.approved {
                    return Ok(approval_denied(&decided, &verdict, Some(answer.reason)));
                }
            }
        }

        finish(context, &decided, execute).await
    })
    .await
}
