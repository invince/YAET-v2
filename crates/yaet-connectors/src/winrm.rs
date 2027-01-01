//! Minimal WinRM (WSMan) command connector using winrm-rs.
//! This provides command execution/shell sessions; it is not a real interactive PTY.

use std::fmt;

use winrm_rs::{WinrmClient, WinrmConfig, WinrmCredentials};

#[derive(Debug, Clone)]
pub struct WinrmError {
    pub code: String,
    pub message: String,
}
impl WinrmError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self { Self { code: code.into(), message: message.into() } }
}
impl fmt::Display for WinrmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}: {}", self.code, self.message) }
}
impl std::error::Error for WinrmError {}

#[derive(Debug, Clone)]
pub struct WinrmExecConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub use_https: bool,
}

pub struct WinrmSession {
    client: WinrmClient,
    host: String,
}

#[derive(Debug, Clone)]
pub struct WinrmCommandOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

impl WinrmSession {
    pub fn connect(config: &WinrmExecConfig) -> Result<Self, WinrmError> {
        let host = config.host.trim();
        if host.is_empty() { return Err(WinrmError::new("WINRM_CONNECTION_ERROR", "WinRM host is required")); }
        let port = if config.port == 0 { if config.use_https { 5986 } else { 5985 } } else { config.port };
        let mut cfg = WinrmConfig::default();
        cfg.port = Some(port);
        cfg.use_tls = config.use_https;
        cfg.accept_invalid_certs = config.use_https;
        let creds = WinrmCredentials::new(&config.username, &config.password, "");
        let client = WinrmClient::new(cfg, creds).map_err(|e| WinrmError::new("WINRM_CONNECTION_ERROR", format!("WinRM client init failed: {e}")))?;
        Ok(Self { client, host: host.to_string() })
    }

    pub async fn run_powershell(&self, script: &str) -> Result<WinrmCommandOutput, WinrmError> {
        let out = self.client.run_powershell(&self.host, script).await
            .map_err(|e| WinrmError::new("WINRM_EXEC_ERROR", format!("WinRM exec failed: {e}")))?;
        Ok(WinrmCommandOutput {
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            exit_code: out.exit_code,
        })
    }
}
