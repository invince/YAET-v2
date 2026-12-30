//! Denial shapes shared by the policy decision point and execution runners.

use serde_json::{json, Value};

use crate::action::{Action, Verb};
use crate::decide::Verdict;

pub fn hint_for(action: &Action) -> &'static str {
    match action.verb {
        Verb::Exec | Verb::ExecDetach => {
            "Rewrite the command without destructive operations, or ask the user to run it in a terminal."
        }
        Verb::FilesDelete => "Ask the user to delete it from the terminal or a file manager.",
        Verb::FilesWrite => {
            "Write inside the AI download directory (~/yaet-downloads) or ask the user to move the file."
        }
        Verb::SessionAttach => {
            "Attach to a terminal connector (SSH/local) instead of a non-terminal profile."
        }
        _ => "Ask the user to perform this action manually.",
    }
}

pub fn policy_denial_result(action: &Action, verdict: &Verdict) -> Value {
    json!({
        "ok": false,
        "code": "POLICY_DENIED",
        "error": format!("Execution policy denied {}: {}", action.tool, verdict.reason),
        "policyId": verdict.policy_id,
        "verb": action.verb.as_str(),
        "hint": hint_for(action),
    })
}

pub fn approval_denial_result(action: &Action, verdict: &Verdict, reason: Option<&str>) -> Value {
    let code = match reason {
        Some("expired") => "APPROVAL_EXPIRED",
        Some("cancelled") => "APPROVAL_CANCELLED",
        _ => "APPROVAL_DENIED",
    };
    let label = match reason {
        Some("no_approval_channel") => "required (no approval channel)",
        Some(r) => r,
        None => "denied",
    };
    json!({
        "ok": false,
        "code": code,
        "error": format!("Approval {} for {}: {}", label, action.tool, verdict.reason),
        "policyId": verdict.policy_id,
        "verb": action.verb.as_str(),
        "hint": hint_for(action),
    })
}
