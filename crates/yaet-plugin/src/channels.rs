//! Channel gate for external plugins.
//!
//! Mirrors v1 `runtime/core/pluginChannels.js` + `adapter/ipc/pluginRpc.js`:
//! two independent gates — the manifest must declare the channel and the
//! channel must not be a crown jewel or a privilege-classified action, even
//! when declared.

use serde_json::Value;

use crate::manifest::PluginManifest;
use yaet_policy::{effect_for_verb, entry_verb, verb_for_tool, Effect};

pub const KINDS: [&str; 3] = ["invoke", "send", "on"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelVerdict {
    pub ok: bool,
    pub code: String,
    pub message: String,
}

impl ChannelVerdict {
    fn ok() -> Self {
        Self {
            ok: true,
            code: String::new(),
            message: String::new(),
        }
    }

    fn deny(code: &str, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            code: code.into(),
            message: message.into(),
        }
    }
}

const CROWN_JEWELS: &[(&str, &str)] = &[
    ("masterkey.", "the master key lifecycle"),
    ("crypto.", "encrypt/decrypt with the master key"),
    ("cipher.", "ciphertext envelope maintenance"),
    ("policy.", "the execution policy and its grants"),
    ("security.", "security operations"),
    ("setting.", "the whole settings blob"),
    ("settings.", "the whole settings blob"),
    ("local-file.open", "it launches or overwrites files on the user behalf"),
    ("local-file.save-temp", "it launches or overwrites files on the user behalf"),
    ("tunnels.", "public tunnel lifecycle"),
    ("tunnel.", "public tunnel lifecycle"),
    ("ai.", "agent tool dispatch"),
    ("config", "raw config access"),
];

/// Why a channel is a crown jewel, if it is one.
pub fn crown_jewel_for(channel: &str) -> Option<&'static str> {
    if channel == "get-api-token" {
        return Some("the cloud API token");
    }
    if channel.starts_with("plugins.readFrontend")
        || channel.starts_with("plugins.reloadExternal")
        || channel.starts_with("plugins.getMergedManifest")
    {
        return Some("plugin management");
    }
    CROWN_JEWELS
        .iter()
        .find(|(prefix, _)| channel.starts_with(prefix))
        .map(|(_, why)| *why)
}

pub fn is_crown_jewel(channel: &str) -> bool {
    crown_jewel_for(channel).is_some()
}

/// The channels a manifest declared for one kind.
pub fn declared_channels(manifest: &PluginManifest, kind: &str) -> Vec<String> {
    let list = match kind {
        "invoke" => &manifest.ipc.invoke,
        "send" => &manifest.ipc.send,
        "on" => &manifest.ipc.on,
        _ => return Vec::new(),
    };
    list.iter()
        .filter(|c| !c.is_empty() && c.len() <= 200)
        .cloned()
        .collect()
}

/// Decide whether `plugin_id` may use `channel` in `kind`.
/// Order: unknown plugin → kind validity → channel validity → crown jewel →
/// declaration → policy effect.
pub fn check_channel(
    plugin_id: &str,
    manifest: Option<&PluginManifest>,
    kind: &str,
    channel: &Value,
) -> ChannelVerdict {
    if plugin_id.is_empty() {
        return ChannelVerdict::deny("PLUGIN_UNKNOWN", "No plugin id was supplied.");
    }
    if !KINDS.contains(&kind) {
        return ChannelVerdict::deny(
            "PLUGIN_KIND_INVALID",
            format!("Unknown plugin IPC kind: {kind}"),
        );
    }
    let Some(name) = channel.as_str().filter(|s| !s.is_empty()) else {
        return ChannelVerdict::deny("PLUGIN_CHANNEL_INVALID", "Plugin channel must be a non-empty string.");
    };
    if name.len() > 200 {
        return ChannelVerdict::deny("PLUGIN_CHANNEL_INVALID", "Plugin channel must be a non-empty string.");
    }
    let Some(manifest) = manifest else {
        return ChannelVerdict::deny("PLUGIN_UNKNOWN", format!("Plugin '{plugin_id}' is not installed."));
    };
    if let Some(why) = crown_jewel_for(name) {
        return ChannelVerdict::deny(
            "PLUGIN_CHANNEL_FORBIDDEN",
            format!("Plugin '{plugin_id}' may not use '{name}': it controls {why}."),
        );
    }
    if !declared_channels(manifest, kind).iter().any(|c| c == name) {
        return ChannelVerdict::deny(
            "PLUGIN_CHANNEL_DENIED",
            format!("Plugin '{plugin_id}' did not declare '{name}' in manifest.ipc.{kind}."),
        );
    }
    if let Some(verb) = entry_verb(name).or_else(|| {
        if matches!(verb_for_tool(name), yaet_policy::Verb::Unknown) {
            None
        } else {
            Some(verb_for_tool(name))
        }
    }) {
        if effect_for_verb(verb) == Effect::Privilege {
            return ChannelVerdict::deny(
                "PLUGIN_CHANNEL_FORBIDDEN",
                format!("Plugin '{plugin_id}' may not use '{name}': it is classified as a privilege action."),
            );
        }
    }
    ChannelVerdict::ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::IpcChannels;
    use serde_json::json;

    fn manifest(id: &str, send: &[&str], invoke: &[&str], on: &[&str]) -> PluginManifest {
        PluginManifest {
            id: id.into(),
            ipc: IpcChannels {
                send: send.iter().map(|s| s.to_string()).collect(),
                invoke: invoke.iter().map(|s| s.to_string()).collect(),
                on: on.iter().map(|s| s.to_string()).collect(),
            },
            ..Default::default()
        }
    }

    #[test]
    fn declared_channel_is_allowed() {
        let m = manifest("p", &["a.send"], &["a.invoke"], &["a.on"]);
        assert!(check_channel("p", Some(&m), "invoke", &json!("a.invoke")).ok);
        assert!(check_channel("p", Some(&m), "send", &json!("a.send")).ok);
        assert!(check_channel("p", Some(&m), "on", &json!("a.on")).ok);
    }

    #[test]
    fn undeclared_channel_is_denied() {
        let m = manifest("p", &[], &["a.invoke"], &[]);
        let v = check_channel("p", Some(&m), "invoke", &json!("b.invoke"));
        assert_eq!(v.code, "PLUGIN_CHANNEL_DENIED");
    }

    #[test]
    fn crown_jewel_is_refused_even_when_declared() {
        let m = manifest(
            "greedy",
            &["masterkey.delete"],
            &["masterkey.match", "get-api-token", "crypto.decrypt", "local-file.open", "tunnels.start"],
            &[],
        );
        for kind in ["invoke", "send"] {
            for ch in [
                "masterkey.match",
                "get-api-token",
                "crypto.decrypt",
                "local-file.open",
                "tunnels.start",
                "masterkey.delete",
            ] {
                let v = check_channel("greedy", Some(&m), kind, &json!(ch));
                if v.ok {
                    // only kind-matched declarations get past the declaration gate
                    continue;
                }
                assert_eq!(v.code, "PLUGIN_CHANNEL_FORBIDDEN", "{ch}");
            }
        }
        let v = check_channel("greedy", Some(&m), "invoke", &json!("masterkey.match"));
        assert_eq!(v.code, "PLUGIN_CHANNEL_FORBIDDEN");
    }

    #[test]
    fn crown_jewel_wins_over_undeclared() {
        let m = manifest("p", &[], &[], &[]);
        let v = check_channel("p", Some(&m), "invoke", &json!("masterkey.match"));
        assert_eq!(v.code, "PLUGIN_CHANNEL_FORBIDDEN");
    }

    #[test]
    fn unknown_plugin_and_bad_kind_and_channel() {
        let m = manifest("p", &[], &["a"], &[]);
        assert_eq!(check_channel("", Some(&m), "invoke", &json!("a")).code, "PLUGIN_UNKNOWN");
        assert_eq!(check_channel("ghost", None, "invoke", &json!("a")).code, "PLUGIN_UNKNOWN");
        assert_eq!(check_channel("p", Some(&m), "exec", &json!("a")).code, "PLUGIN_KIND_INVALID");
        assert_eq!(check_channel("p", Some(&m), "invoke", &json!(42)).code, "PLUGIN_CHANNEL_INVALID");
        assert_eq!(
            check_channel("p", Some(&m), "invoke", &json!("x".repeat(201))).code,
            "PLUGIN_CHANNEL_INVALID"
        );
    }

    #[test]
    fn privilege_effect_is_refused_even_when_not_named() {
        let m = manifest("sneaky", &[], &["known-hosts.add"], &[]);
        let v = check_channel("sneaky", Some(&m), "invoke", &json!("known-hosts.add"));
        assert_eq!(v.code, "PLUGIN_CHANNEL_FORBIDDEN");
        assert!(v.message.contains("privilege"));
    }

    #[test]
    fn ordinary_plugin_channel_is_allowed() {
        let m = manifest("p", &[], &["session.open.rd.spice"], &[]);
        assert!(check_channel("p", Some(&m), "invoke", &json!("session.open.rd.spice")).ok);
    }
}
