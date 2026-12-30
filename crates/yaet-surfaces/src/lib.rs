//! Headless protocol surfaces sharing the Rust runtime: MCP, ACP and the CLI.
//!
//! Each surface dispatches tools through `yaet-exec` (ingress → decision →
//! approval → result) and reads the same `~/.yaet-v2` config + policy as the
//! GUI. No Node/Electron dependencies.

pub mod acp;
pub mod ai_chat;
pub mod cli;
pub mod mcp;
pub mod profiles_import;
pub mod ssh_config;
pub mod tools;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde_json::Value;
use yaet_policy::{Grant, GrantFinder, GrantStore, PolicyConfigError, PolicyEnv, PolicyStore, Rule};
use yaet_tools::{ToolContext, ToolRegistry};

/// Live persistent grants attached to a `PolicyEnv`.
pub struct LiveGrants(pub Arc<Mutex<GrantStore>>);

impl GrantFinder for LiveGrants {
    fn find(&self, target: &Value) -> Option<Grant> {
        let guard = self.0.lock().ok()?;
        guard.find(target)
    }
}

pub struct Runtime {
    pub context: ToolContext,
    pub registry: Arc<ToolRegistry>,
    pub rules: Vec<Rule>,
    pub env: PolicyEnv,
    pub grants: Arc<Mutex<GrantStore>>,
    pub policy_store: PolicyStore,
}

pub fn load_runtime() -> Result<Runtime, String> {
    load_runtime_at(yaet_core::app_config_path())
}

pub fn load_runtime_at(config_dir: PathBuf) -> Result<Runtime, String> {
    let env_kind = yaet_core::YaetEnv::detect();
    let keyring = yaet_keyring::Keyring::new(&config_dir, env_kind);
    let mut context = ToolContext::new(&config_dir, env_kind);
    if let Ok(resolved) = yaet_keyring::resolve_master_key(None, Some(&keyring)) {
        if !resolved.key.is_empty() {
            context = context.with_master_key(resolved.key);
        }
    }

    let mut policy_store = PolicyStore::new(&config_dir);
    policy_store
        .load(None)
        .map_err(|e: PolicyConfigError| e.message)?;
    let policy_ctx = yaet_policy::policy_context_for(&policy_store);

    let grants = Arc::new(Mutex::new(GrantStore::for_config_dir(&config_dir)));
    if let Ok(mut guard) = grants.lock() {
        guard.load();
    }
    let mut env = policy_ctx.env;
    env.grant_finder = Some(Arc::new(LiveGrants(Arc::clone(&grants))));

    let registry = Arc::new(ToolRegistry::new(context.clone()));
    Ok(Runtime {
        context,
        registry,
        rules: policy_ctx.rules,
        env,
        grants,
        policy_store,
    })
}

pub fn config_dir() -> PathBuf {
    yaet_core::app_config_path()
}
