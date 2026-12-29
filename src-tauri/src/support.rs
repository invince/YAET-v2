use yaet_core::{app_config_path, YaetEnv};
use yaet_keyring::Keyring;
use yaet_tools::ToolContext;

use yaet_keyring::resolve_master_key;

/// Build a tool context using the current environment's config dir and master
/// key (keyring/file fallback). Used by GUI commands that resolve saved
/// profiles/tunnels server-side instead of trusting renderer credentials.
pub(crate) fn current_context() -> ToolContext {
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

/// Tauri event names may only contain alphanumerics, '-', '/', ':' and '_'.
/// v1 channel names contain dots, so map them to a safe `yaet://` namespace and
/// keep the mapping identical on the renderer side.
pub(crate) fn event_name(channel: &str) -> String {
    format!("yaet://{}", channel.replace('.', "_"))
}
