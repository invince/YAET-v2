use yaet_core::{app_config_path, YaetEnv};
use yaet_keyring::{resolve_master_key, Keyring};
use yaet_tools::ToolContext;

/// Build a tool context using the current environment's config dir and master
/// key (keyring/file fallback). GUI/ops paths resolve saved profiles and
/// tunnels server-side instead of trusting renderer credentials.
pub fn current_context() -> ToolContext {
    let env = YaetEnv::detect();
    let dir = app_config_path();
    let keyring = Keyring::new(&dir, env);
    let mut ctx = ToolContext::new(&dir, env);
    if let Ok(resolved) = resolve_master_key(None, Some(&keyring)) {
        let key = resolved.key;
        if !key.is_empty() {
            ctx = ctx.with_master_key(key);
        }
    }
    ctx
}
