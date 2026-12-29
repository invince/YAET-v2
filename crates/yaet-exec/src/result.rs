use std::future::Future;
use std::time::Instant;

use serde_json::{json, Value};

use crate::audit;
use crate::context::ExecutionContext;
use crate::error::ExecutionError;
use yaet_policy::Action;

pub fn denied(action: &Action, verdict: &yaet_policy::Verdict) -> Value {
    yaet_policy::policy_denial_result(action, verdict)
}

pub fn approval_denied(
    action: &Action,
    verdict: &yaet_policy::Verdict,
    reason: Option<&str>,
) -> Value {
    yaet_policy::approval_denial_result(action, verdict, reason)
}

pub struct SucceededOutcome {
    pub ok: bool,
    pub exit_code: Value,
}

pub fn succeeded(result: &Value) -> SucceededOutcome {
    let in_band = result
        .as_object()
        .and_then(|obj| obj.get("ok"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let exit_code = result
        .as_object()
        .and_then(|obj| obj.get("exitCode"))
        .cloned()
        .unwrap_or(Value::Null);
    SucceededOutcome {
        ok: in_band,
        exit_code,
    }
}

pub struct FailedOutcome {
    pub ok: bool,
    pub exit_code: Value,
    pub error_code: String,
}

pub fn failed(error: &ExecutionError) -> FailedOutcome {
    FailedOutcome {
        ok: false,
        exit_code: error.exit_code.clone().unwrap_or(Value::Null),
        error_code: error.error_code(),
    }
}

pub async fn finish<F, Fut>(
    context: &ExecutionContext,
    action: &Action,
    execute: F,
) -> Result<Value, ExecutionError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Value, ExecutionError>>,
{
    let started = Instant::now();
    match execute().await {
        Ok(value) => {
            let outcome = succeeded(&value);
            let duration = started.elapsed().as_millis() as i64;
            audit::result(
                context,
                action,
                outcome.ok,
                outcome.exit_code,
                None,
                duration,
            );
            Ok(value)
        }
        Err(error) => {
            let outcome = failed(&error);
            let duration = started.elapsed().as_millis() as i64;
            audit::result(
                context,
                action,
                outcome.ok,
                outcome.exit_code,
                Some(&outcome.error_code),
                duration,
            );
            Err(error)
        }
    }
}

#[allow(dead_code)]
fn _unused() -> Value {
    json!(null)
}
