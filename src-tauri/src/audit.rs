//! Audit wrapper for every human-facing Tauri command.
//!
//! Mirrors v1 `runtime/execution/entries/ipc.js`: every `#[tauri::command]`
//! goes through `yaet_exec::run_human` so the GUI writes the same
//! `ingress → result` pair as the CLI, with `caller: "ipc"` and
//! `actor.kind: "user"`. Policy is deliberately not applied on this path; the
//! trail is not optional.
//!
//! Credential-bearing commands (`masterkey.*`, `crypto.*`, `get-api-token`)
//! never record their arguments. The original command error value is
//! preserved (e.g. `SshCommandError` host-key details) while the audit result
//! line still records the real ok / error code.

use std::future::Future;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use serde_json::{json, Value};
use yaet_exec::{run_human, Actor, ExecutionContext, ExecutionError};

use crate::SshCommandError;

impl CommandError for SshCommandError {
    fn to_execution_error(&self) -> ExecutionError {
        ExecutionError::new(self.message.clone()).with_code(self.code.clone())
    }

    fn from_execution_error(err: ExecutionError) -> Self {
        SshCommandError::plain(err.error_code(), err.message)
    }
}

pub trait CommandError: Send + 'static {
    fn to_execution_error(&self) -> ExecutionError;
    fn from_execution_error(err: ExecutionError) -> Self;
}

impl CommandError for String {
    fn to_execution_error(&self) -> ExecutionError {
        ExecutionError::new(self.clone()).with_code("IPC_ERROR")
    }

    fn from_execution_error(err: ExecutionError) -> Self {
        err.message
    }
}

fn is_credential_command(tool: &str) -> bool {
    tool.starts_with("masterkey.")
        || tool.starts_with("crypto.")
        || tool == "get-api-token"
}

fn audit_args(tool: &str, args: Value) -> Value {
    if is_credential_command(tool) {
        return Value::String("[REDACTED]".into());
    }
    args
}

/// Run one human (IPC/UI) command through `yaet_exec::run_human`.
pub async fn run_command<F, Fut, T, E>(tool: &str, args: Value, execute: F) -> Result<T, E>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<T, E>>,
    T: Serialize + Send + 'static,
    E: CommandError,
{
    let context = ExecutionContext::new("ipc")
        .with_actor(Actor::user())
        .with_tool_name(tool);
    let slot: Arc<Mutex<Option<Result<T, E>>>> = Arc::new(Mutex::new(None));
    let slot_exec = Arc::clone(&slot);
    let outcome: Result<Value, ExecutionError> =
        run_human(tool, audit_args(tool, args), context, move || async move {
            match execute().await {
                Ok(value) => {
                    let serialized = serde_json::to_value(&value).map_err(|e| {
                        ExecutionError::new(e.to_string()).with_code("SERIALIZE_ERROR")
                    })?;
                    if let Ok(mut guard) = slot_exec.lock() {
                        *guard = Some(Ok(value));
                    }
                    Ok(serialized)
                }
                Err(err) => {
                    let exec = err.to_execution_error();
                    if let Ok(mut guard) = slot_exec.lock() {
                        *guard = Some(Err(err));
                    }
                    Err(exec)
                }
            }
        })
        .await;

    if let Ok(mut guard) = slot.lock() {
        if let Some(result) = guard.take() {
            return result;
        }
    }
    match outcome {
        Ok(_) => Err(E::from_execution_error(
            ExecutionError::new("command produced no result").with_code("IPC_ERROR"),
        )),
        Err(err) => Err(E::from_execution_error(err)),
    }
}

pub fn args_object(pairs: Vec<(&str, Value)>) -> Value {
    let mut map = serde_json::Map::new();
    for (k, v) in pairs {
        map.insert(k.to_string(), v);
    }
    Value::Object(map)
}

#[allow(dead_code)]
fn _unused_json() -> Value {
    json!(null)
}

/// Same as [`run_command`] for infallible commands: an audit refusal on a
/// privilege command yields the type's default instead of running the work.
pub async fn run_infallible<F, Fut, T>(tool: &str, args: Value, execute: F) -> T
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<T, String>>,
    T: Serialize + Default + Send + 'static,
{
    run_command::<_, _, T, String>(tool, args, execute).await.unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn audit_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    struct EnvGuard(Vec<(String, Option<String>)>);

    impl EnvGuard {
        fn set(path: &std::path::Path) -> Self {
            let key = "YAET_AUDIT_LOG_PATH".to_string();
            let old = std::env::var(&key).ok();
            std::env::set_var(&key, path);
            std::env::remove_var("YAET_AUDIT_LOG_DISABLE");
            Self(vec![(key, old)])
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (k, v) in self.0.drain(..) {
                match v {
                    Some(v) => std::env::set_var(&k, v),
                    None => std::env::remove_var(&k),
                }
            }
        }
    }

    fn read_lines(path: &std::path::Path) -> Vec<Value> {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Vec::new();
        };
        raw.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn ipc_command_writes_ingress_and_result_with_same_request_id() {
        let _lock = audit_lock();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let _guard = EnvGuard::set(&path);
        let value: Result<i32, String> =
            run_command("config.save", json!({"name": "profiles", "data": {}}), || async {
                Ok(7)
            })
            .await;
        assert_eq!(value.unwrap(), 7);
        let lines = read_lines(&path);
        assert_eq!(lines.len(), 2, "lines: {lines:?}");
        assert_eq!(lines[0]["caller"], "ipc");
        assert_eq!(lines[0]["tool"], "config.save");
        assert_eq!(lines[1]["caller"], "ipc");
        assert_eq!(lines[0]["requestId"], lines[1]["requestId"]);
        assert_eq!(lines[1]["ok"], true);
    }

    #[tokio::test]
    async fn credential_command_redacts_arguments() {
        let _lock = audit_lock();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let _guard = EnvGuard::set(&path);
        let _: Result<(), String> =
            run_command("masterkey.save", json!({"key": "hunter2"}), || async { Ok(()) }).await;
        let lines = read_lines(&path);
        assert_eq!(lines.len(), 2);
        let text = serde_json::to_string(&lines[0]).unwrap();
        assert!(!text.contains("hunter2"), "secret leaked: {text}");
        assert!(text.contains("[REDACTED]"));
        assert_eq!(lines[0]["effect"], "privilege");
    }

    #[tokio::test]
    async fn error_is_preserved_and_audited_with_its_code() {
        let _lock = audit_lock();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let _guard = EnvGuard::set(&path);
        let res: Result<(), SshCommandError> =
            run_command("session.open.terminal.ssh", json!({"id": "1"}), || async {
                Err(SshCommandError::plain("HOST_KEY_UNKNOWN", "unknown host key"))
            })
            .await;
        let err = res.unwrap_err();
        assert_eq!(err.code, "HOST_KEY_UNKNOWN");
        let lines = read_lines(&path);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1]["ok"], false);
        assert_eq!(lines[1]["errorCode"], "HOST_KEY_UNKNOWN");
    }
}
