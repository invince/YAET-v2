use std::future::Future;

use serde_json::Value;

use crate::audit;
use crate::context::{with_execution_context, ExecutionContext};
use crate::decision::{audit_unavailable, derive_action, AUDIT_UNAVAILABLE_REASON};
use crate::error::ExecutionError;
use crate::result::finish;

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
        let named = derive_action(&tool, &args, context.source.as_deref())
            .map_err(|e| ExecutionError::new(e.to_string()).with_code("POLICY_ERROR"))?;
        let ingress_ok = audit::ingress(context, &named, &args);
        if audit_unavailable(&named, ingress_ok, None) {
            return Err(
                ExecutionError::new(AUDIT_UNAVAILABLE_REASON).with_code("AUDIT_UNAVAILABLE")
            );
        }
        finish(context, &named, execute).await
    })
    .await
}
