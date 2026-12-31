//! Human-facing operations ("ops") shared by the Tauri command layer and any
//! future headless caller.
//!
//! Mirrors v1 `runtime/ops/`: the Tauri commands are thin parameter adapters;
//! profile/credential resolution, file-explorer sessions, tunnel lifecycle and
//! terminal (PTY) session management live here.

pub mod backup;
pub mod cloud;
pub mod file_explorer;
pub mod pty;
pub mod rdp;
pub mod vnc;
pub mod support;
pub mod tunnels;

pub use support::current_context;

use serde::Serialize;
use yaet_connectors::SshError;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostKeyDetails {
    pub status: String,
    pub leg: String,
    pub host: String,
    pub port: u32,
    pub key_type: String,
    pub base64: String,
    pub sha256: String,
    pub md5: String,
    pub randomart: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshCommandError {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<HostKeyDetails>,
}

impl SshCommandError {
    pub fn plain(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            details: None,
        }
    }

    pub fn from_ssh(err: SshError) -> Self {
        let details = err.details.as_ref().map(|failure| HostKeyDetails {
            status: failure.status.as_str().to_string(),
            leg: failure.leg.clone(),
            host: failure.host.clone(),
            port: failure.port,
            key_type: failure.key_type.clone(),
            base64: failure.base64.clone(),
            sha256: failure.sha256.clone(),
            md5: failure.md5.clone(),
            randomart: yaet_core::randomart(&failure.base64, &failure.key_type),
        });
        Self {
            code: err.code,
            message: err.message,
            details,
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustOnceInput {
    pub host: Option<String>,
    pub port: Option<u32>,
    pub key_type: String,
    pub base64: String,
}

