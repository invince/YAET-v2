//! YAET v2 plugin runtime: manifest discovery/integrity, channel gate and the
//! external sidecar JSON-RPC host (mirrors v1 `runtime/core/pluginChannels.js`,
//! `manifestHash.js`, `pluginFrontend.js` and the host half of the plugin
//! runtime, with the v2 sidecar protocol in place of the Node child).
//!
//! Layering: this crate never touches Tauri, Electron or the audit writers —
//! the adapter records capability denies through `yaet-exec`.

pub mod channels;
pub mod host;
pub mod manifest;
pub mod sidecar;

pub use channels::{
    check_channel, crown_jewel_for, declared_channels, is_crown_jewel, ChannelVerdict, KINDS,
};
pub use host::{
    FrameSessions, FrontendRead, PluginHost, PluginInfo, PluginSource, PluginState,
};
pub use manifest::{
    manifest_hash, sha256_hex, stable_stringify, FrontendInfo, IpcChannels, PluginManifest,
};
pub use sidecar::{
    CapabilityHost, NoopHost, SidecarError, SidecarRuntime, DEFAULT_READY_TIMEOUT_MS,
    PROTOCOL_VERSION,
};
