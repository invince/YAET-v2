use yaet_audit::{
    record_approval, record_decision, record_ingress, record_result, ApprovalEntry, DecisionEntry,
    IngressEntry, ResultEntry,
};
use yaet_policy::{Action, Verdict};

use crate::context::ExecutionContext;

pub struct TrailEnvelope {
    pub request_id: Option<String>,
    pub parent_request_id: Option<String>,
    pub caller: Option<String>,
    pub agent: Option<String>,
}

fn envelope(context: &ExecutionContext) -> TrailEnvelope {
    TrailEnvelope {
        request_id: Some(context.request_id.clone()),
        parent_request_id: context.parent_request_id.clone(),
        caller: context.source.clone(),
        agent: context.actor.as_ref().and_then(|a| a.id.clone()),
    }
}

pub fn ingress(context: &ExecutionContext, action: &Action, args: &serde_json::Value) -> bool {
    let env = envelope(context);
    record_ingress(&IngressEntry {
        request_id: env.request_id,
        parent_request_id: env.parent_request_id,
        caller: env.caller,
        agent: env.agent,
        tool: Some(action.tool.clone()),
        args: Some(args.clone()),
        target: action.target.clone(),
        verb: Some(action.verb.as_str().to_string()),
        effect: Some(action.effect.as_str().to_string()),
        ts: None,
    })
}

pub fn decision(context: &ExecutionContext, action: &Action, verdict: &Verdict) -> bool {
    let env = envelope(context);
    record_decision(&DecisionEntry {
        request_id: env.request_id,
        parent_request_id: env.parent_request_id,
        caller: env.caller,
        agent: env.agent,
        tool: Some(action.tool.clone()),
        decision: Some(verdict.decision.as_str().to_string()),
        policy_id: Some(verdict.policy_id.clone()),
        reason: Some(verdict.reason.clone()),
        verb: Some(action.verb.as_str().to_string()),
        effect: Some(action.effect.as_str().to_string()),
        target: action.target.clone(),
        args: None,
    })
}

#[derive(Debug, Clone)]
pub struct ApprovalAudit<'a> {
    pub action: &'a Action,
    pub verdict: &'a Verdict,
    pub decision: &'a str,
    pub via: Option<&'a str>,
    pub reason: Option<String>,
}

pub fn approval(context: &ExecutionContext, fields: ApprovalAudit<'_>) -> bool {
    let env = envelope(context);
    record_approval(&ApprovalEntry {
        request_id: env.request_id,
        parent_request_id: env.parent_request_id,
        caller: env.caller,
        agent: env.agent,
        tool: Some(fields.action.tool.clone()),
        decision: Some(fields.decision.to_string()),
        via: fields.via.map(|v| v.to_string()),
        reason: fields
            .reason
            .or_else(|| Some(fields.verdict.reason.clone())),
        policy_id: Some(fields.verdict.policy_id.clone()),
        verb: Some(fields.action.verb.as_str().to_string()),
        effect: Some(fields.action.effect.as_str().to_string()),
        target: fields.action.target.clone(),
    })
}

pub fn result(
    context: &ExecutionContext,
    action: &Action,
    ok: bool,
    exit_code: serde_json::Value,
    error_code: Option<&str>,
    duration_ms: i64,
) -> bool {
    let env = envelope(context);
    record_result(&ResultEntry {
        request_id: env.request_id,
        parent_request_id: env.parent_request_id,
        caller: env.caller,
        agent: env.agent,
        tool: Some(action.tool.clone()),
        ok: Some(ok),
        exit_code: Some(exit_code),
        error_code: error_code.map(|s| s.to_string()),
        duration_ms: Some(duration_ms),
    })
}
