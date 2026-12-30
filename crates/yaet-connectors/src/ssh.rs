//! SSH connector: host-key verified connections, exec, SFTP and PTY shells.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client::Msg;
use russh::keys::ssh_key::public::PublicKey;
use russh::keys::{decode_secret_key, PrivateKeyWithHashAlg};
use russh::{client, Channel, ChannelMsg, Disconnect};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

use yaet_core::{key_info, HostKeyStatus, KnownHosts};

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_EXEC_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_MAX_OUTPUT: usize = 64 * 1024;

/// One-shot host-key trust for an interactive approval retry. It is never
/// persisted; it only matches the exact host, port, key type and key bytes the
/// user just reviewed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedHostKey {
    pub host: String,
    pub port: u32,
    pub key_type: String,
    pub base64: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshProxyConfig {
    pub kind: String,
    pub host: String,
    pub port: u32,
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshConfig {
    pub profile_id: String,
    pub host: String,
    pub port: u32,
    pub username: String,
    pub password: Option<String>,
    pub private_key: Option<String>,
    pub passphrase: Option<String>,
    pub profile_label: Option<String>,
    pub proxy: Option<SshProxyConfig>,
    pub jumper: Option<Box<SshConfig>>,
}

impl SshConfig {
    pub fn label(&self) -> String {
        self.profile_label
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "the selected profile".to_string())
    }
}

#[derive(Debug, Clone)]
pub struct HostKeyFailure {
    pub status: HostKeyStatus,
    pub leg: String,
    pub host: String,
    pub port: u32,
    pub key_type: String,
    pub base64: String,
    pub sha256: String,
    pub md5: String,
}

#[derive(Debug, Clone)]
pub struct SshError {
    pub code: String,
    pub message: String,
    pub details: Option<HostKeyFailure>,
}

impl SshError {
    fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            details: None,
        }
    }

    fn host_key(failure: HostKeyFailure, label: &str) -> Self {
        let status = match failure.status {
            HostKeyStatus::Changed => "HOST_KEY_CHANGED",
            _ => "HOST_KEY_UNKNOWN",
        };
        let prefix = if failure.status == HostKeyStatus::Changed {
            format!("SSH host key for {label} has changed — possible man-in-the-middle attack")
        } else {
            format!("Unknown SSH host key for {label} (not in known_hosts)")
        };
        let message = format!(
            "{prefix}; keyType={} sha256={} (approve via GUI modal or 'yaet known-hosts pin --fingerprint <sha256>')",
            failure.key_type, failure.sha256
        );
        Self {
            code: status.to_string(),
            message,
            details: Some(failure),
        }
    }
}

impl fmt::Display for SshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SshError {}

#[derive(Debug, Clone)]
pub struct HostKeyProbe {
    pub status: HostKeyStatus,
    pub host: String,
    pub port: u32,
    pub key_type: String,
    pub base64: String,
    pub sha256: String,
    pub md5: String,
}

#[derive(Debug, Clone, Default)]
pub struct StreamCapture {
    pub data: Vec<u8>,
    pub total_bytes: usize,
    pub truncated: bool,
}

impl StreamCapture {
    fn push(&mut self, bytes: &[u8], cap: usize) {
        self.total_bytes += bytes.len();
        if self.data.len() >= cap {
            self.truncated = true;
            return;
        }
        let room = cap - self.data.len();
        if bytes.len() > room {
            self.data.extend_from_slice(&bytes[..room]);
            self.truncated = true;
        } else {
            self.data.extend_from_slice(bytes);
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub stdout: StreamCapture,
    pub stderr: StreamCapture,
    pub exit_code: Option<i32>,
}

pub fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub fn build_sudo_command(command: &str, sudo_password: Option<&str>) -> String {
    let inner = format!("sh -c {}", shell_quote(command));
    match sudo_password {
        Some(password) if !password.is_empty() => format!(
            "printf '%s\\n' {} | sudo -S -p '' {}",
            shell_quote(password),
            inner
        ),
        _ => format!("sudo -n {inner}"),
    }
}

type RemoteForwardTargets = Arc<Mutex<HashMap<u32, (String, u16)>>>;

/// A single inbound connection on a remote (-R) forward that may need user
/// approval before it is accepted (public binds such as 0.0.0.0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteForwardApproval {
    pub connected_address: String,
    pub connected_port: u32,
    pub originator_address: String,
    pub originator_port: u32,
}

/// Async approval callback for inbound remote-forward connections. Returning
/// false rejects the channel (fail closed); callers own any timeout.
pub type RemoteForwardApprover = Arc<
    dyn Fn(RemoteForwardApproval) -> Pin<Box<dyn Future<Output = bool> + Send>>
        + Send
        + Sync,
>;

struct VerifyHandler {
    host: String,
    port: u32,
    known_hosts: KnownHosts,
    accept_any: bool,
    trust_once: Option<TrustedHostKey>,
    remote_forward_approver: Option<RemoteForwardApprover>,
    outcome: Arc<Mutex<Option<HostKeyFailure>>>,
    presented: Arc<Mutex<Option<HostKeyFailure>>>,
    remote_forwards: RemoteForwardTargets,
}

impl VerifyHandler {
    fn classify(&self, key: &PublicKey) -> Option<HostKeyFailure> {
        let openssh = key.to_openssh().ok()?;
        let mut parts = openssh.split_whitespace();
        let key_type = parts.next()?.to_string();
        let base64 = parts.next()?.to_string();
        let info = key_info(&key_type, &base64);
        let status = if self.trust_once.as_ref().is_some_and(|trusted| {
            trusted.host == self.host
                && trusted.port == self.port
                && trusted.key_type == key_type
                && trusted.base64 == base64
        }) {
            HostKeyStatus::Match
        } else {
            self.known_hosts
                .verify(&self.host, Some(self.port), &key_type, &base64)
                .unwrap_or(HostKeyStatus::Unknown)
        };
        Some(HostKeyFailure {
            status,
            leg: "target".to_string(),
            host: self.host.clone(),
            port: self.port,
            key_type,
            base64,
            sha256: info.sha256,
            md5: info.md5,
        })
    }
}

impl client::Handler for VerifyHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let public_key = server_public_key.public_key();
        let Some(f) = self.classify(&public_key) else {
            return Ok(false);
        };
        if let Ok(mut presented) = self.presented.lock() {
            *presented = Some(f.clone());
        }
        if f.status == HostKeyStatus::Match || self.accept_any {
            return Ok(true);
        }
        if let Ok(mut outcome) = self.outcome.lock() {
            *outcome = Some(f);
        }
        Ok(false)
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let target = self
            .remote_forwards
            .lock()
            .ok()
            .and_then(|map| map.get(&connected_port).cloned());
        let Some((host, port)) = target else {
            let _ = reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        if let Some(approver) = self.remote_forward_approver.clone() {
            let request = RemoteForwardApproval {
                connected_address: connected_address.to_string(),
                connected_port,
                originator_address: originator_address.to_string(),
                originator_port,
            };
            if !approver(request).await {
                let _ = reply
                    .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
                return Ok(());
            }
        }
        reply.accept().await;
        tokio::spawn(async move {
            if let Ok(mut tcp) = tokio::net::TcpStream::connect((host.as_str(), port)).await {
                let mut stream = channel.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut tcp, &mut stream).await;
            }
        });
        Ok(())
    }
}

#[derive(Clone)]
pub struct SshClient {
    config: SshConfig,
    known_hosts: KnownHosts,
    connect_timeout: Duration,
    trust_once: Option<TrustedHostKey>,
    remote_forward_approver: Option<RemoteForwardApprover>,
}

impl Default for SshProxyConfig {
    fn default() -> Self {
        Self {
            kind: "HTTP".to_string(),
            host: String::new(),
            port: 8080,
            username: None,
            password: None,
        }
    }
}

use base64::Engine;

pub(crate) async fn connect_proxy_stream(
    proxy: &SshProxyConfig,
    target_host: &str,
    target_port: u32,
) -> Result<Box<dyn SshStream>, SshError> {
    let kind = proxy.kind.to_uppercase();
    let mut tcp = TcpStream::connect((proxy.host.as_str(), proxy.port.min(65535) as u16))
        .await
        .map_err(|err| SshError::new("PROXY_FAILED", format!("Proxy connection failed: {err}")))?;
    match kind.as_str() {
        "HTTP" | "HTTPS" => {
            let mut request = format!(
                "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n"
            );
            if let (Some(username), Some(password)) =
                (proxy.username.as_deref(), proxy.password.as_deref())
            {
                if !username.is_empty() {
                    let token = base64::engine::general_purpose::STANDARD
                        .encode(format!("{username}:{password}"));
                    request.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
                }
            }
            request.push_str("\r\n");
            tcp.write_all(request.as_bytes()).await.map_err(|err| {
                SshError::new("PROXY_FAILED", format!("Proxy write failed: {err}"))
            })?;
            let mut response = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            let mut buf = [0u8; 4096];
            loop {
                if response.len() > 64 * 1024 {
                    return Err(SshError::new(
                        "PROXY_FAILED",
                        "HTTP proxy response too large",
                    ));
                }
                let read = tokio::time::timeout_at(deadline, tcp.read(&mut buf))
                    .await
                    .map_err(|_| SshError::new("PROXY_FAILED", "HTTP proxy connection timeout"))?
                    .map_err(|err| {
                        SshError::new("PROXY_FAILED", format!("Proxy read failed: {err}"))
                    })?;
                if read == 0 {
                    return Err(SshError::new(
                        "PROXY_FAILED",
                        "HTTP proxy closed before CONNECT reply",
                    ));
                }
                response.extend_from_slice(&buf[..read]);
                if response.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let head = String::from_utf8_lossy(&response);
            let status_line = head.lines().next().unwrap_or("");
            let status = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            if status != 200 {
                return Err(SshError::new(
                    "PROXY_FAILED",
                    format!("HTTP proxy CONNECT failed with status {status}: {status_line}"),
                ));
            }
            Ok(Box::new(tcp))
        }
        "SOCKS5" => {
            let has_auth = proxy.username.as_deref().is_some_and(|u| !u.is_empty());
            let methods: Vec<u8> = if has_auth {
                vec![0x00, 0x02]
            } else {
                vec![0x00]
            };
            let mut greeting = vec![0x05, methods.len() as u8];
            greeting.extend_from_slice(&methods);
            tcp.write_all(&greeting)
                .await
                .map_err(|e| SshError::new("PROXY_FAILED", e.to_string()))?;
            let mut reply = [0u8; 2];
            tcp.read_exact(&mut reply)
                .await
                .map_err(|e| SshError::new("PROXY_FAILED", e.to_string()))?;
            if reply[0] != 0x05 {
                return Err(SshError::new("PROXY_FAILED", "Invalid SOCKS5 proxy reply"));
            }
            if reply[1] == 0x02 {
                let username = proxy.username.clone().unwrap_or_default();
                let password = proxy.password.clone().unwrap_or_default();
                if username.len() > 255 || password.len() > 255 {
                    return Err(SshError::new("PROXY_FAILED", "SOCKS5 credentials too long"));
                }
                let mut auth = vec![0x01, username.len() as u8];
                auth.extend_from_slice(username.as_bytes());
                auth.push(password.len() as u8);
                auth.extend_from_slice(password.as_bytes());
                tcp.write_all(&auth)
                    .await
                    .map_err(|e| SshError::new("PROXY_FAILED", e.to_string()))?;
                let mut auth_reply = [0u8; 2];
                tcp.read_exact(&mut auth_reply)
                    .await
                    .map_err(|e| SshError::new("PROXY_FAILED", e.to_string()))?;
                if auth_reply[1] != 0x00 {
                    return Err(SshError::new(
                        "PROXY_FAILED",
                        "SOCKS5 authentication failed",
                    ));
                }
            } else if reply[1] != 0x00 {
                return Err(SshError::new(
                    "PROXY_FAILED",
                    "SOCKS5 proxy rejected authentication methods",
                ));
            }
            let host_bytes = target_host.as_bytes();
            if host_bytes.len() > 255 {
                return Err(SshError::new(
                    "PROXY_FAILED",
                    "SOCKS5 target hostname too long",
                ));
            }
            let mut request = vec![0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8];
            request.extend_from_slice(host_bytes);
            request.extend_from_slice(&(target_port as u16).to_be_bytes());
            tcp.write_all(&request)
                .await
                .map_err(|e| SshError::new("PROXY_FAILED", e.to_string()))?;
            let mut connect_reply = [0u8; 4];
            tcp.read_exact(&mut connect_reply)
                .await
                .map_err(|e| SshError::new("PROXY_FAILED", e.to_string()))?;
            if connect_reply[1] != 0x00 {
                return Err(SshError::new(
                    "PROXY_FAILED",
                    format!("SOCKS5 CONNECT failed with code {}", connect_reply[1]),
                ));
            }
            let addr_len = match connect_reply[3] {
                0x01 => 4,
                0x03 => {
                    let mut len = [0u8; 1];
                    tcp.read_exact(&mut len)
                        .await
                        .map_err(|e| SshError::new("PROXY_FAILED", e.to_string()))?;
                    len[0] as usize
                }
                0x04 => 16,
                other => {
                    return Err(SshError::new(
                        "PROXY_FAILED",
                        format!("Invalid SOCKS5 address type {other}"),
                    ))
                }
            };
            let mut discard = vec![0u8; addr_len + 2];
            tcp.read_exact(&mut discard)
                .await
                .map_err(|e| SshError::new("PROXY_FAILED", e.to_string()))?;
            Ok(Box::new(tcp))
        }
        "SOCKS4" | "SOCKS4A" => {
            let mut packet = vec![0x04, 0x01];
            packet.extend_from_slice(&(target_port as u16).to_be_bytes());
            let ip: Option<std::net::Ipv4Addr> = target_host.parse().ok();
            let mut tail = Vec::new();
            if let Some(ip) = ip {
                packet.extend_from_slice(&ip.octets());
            } else {
                packet.extend_from_slice(&[0, 0, 0, 1]);
                tail.extend_from_slice(target_host.as_bytes());
                tail.push(0);
            }
            packet.extend_from_slice(proxy.username.as_deref().unwrap_or("").as_bytes());
            packet.push(0);
            packet.extend_from_slice(&tail);
            tcp.write_all(&packet)
                .await
                .map_err(|e| SshError::new("PROXY_FAILED", e.to_string()))?;
            let mut reply = [0u8; 8];
            tcp.read_exact(&mut reply)
                .await
                .map_err(|e| SshError::new("PROXY_FAILED", e.to_string()))?;
            if reply[1] != 0x5a {
                return Err(SshError::new("PROXY_FAILED", "SOCKS4 proxy CONNECT failed"));
            }
            Ok(Box::new(tcp))
        }
        other => Err(SshError::new(
            "PROXY_FAILED",
            format!("Unsupported proxy type: {other}"),
        )),
    }
}

impl SshClient {
    pub fn new(config: SshConfig, known_hosts: KnownHosts) -> Self {
        Self {
            config,
            known_hosts,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            trust_once: None,
            remote_forward_approver: None,
        }
    }

    /// Trust one exact host key for this connection attempt only (interactive
    /// "connect once" approval). Nothing is written to known_hosts.
    pub fn with_trust_once(mut self, trusted: TrustedHostKey) -> Self {
        self.trust_once = Some(trusted);
        self
    }

    /// Install an async approval hook for inbound remote-forward (``-R``)
    /// connections. Returning false rejects the channel.
    pub fn with_remote_forward_approver(mut self, approver: RemoteForwardApprover) -> Self {
        self.remote_forward_approver = Some(approver);
        self
    }

    pub fn config(&self) -> &SshConfig {
        &self.config
    }

    pub fn known_hosts(&self) -> &KnownHosts {
        &self.known_hosts
    }

    async fn connect_transport(
        &self,
        accept_any: bool,
    ) -> Result<
        (
            client::Handle<VerifyHandler>,
            Arc<Mutex<Option<HostKeyFailure>>>,
            Arc<Mutex<Option<HostKeyFailure>>>,
            RemoteForwardTargets,
            Option<Arc<SshConnection>>,
        ),
        SshError,
    > {
        let outcome = Arc::new(Mutex::new(None));
        let presented = Arc::new(Mutex::new(None));
        let remote_forwards = Arc::new(Mutex::new(HashMap::new()));
        let handler = VerifyHandler {
            host: self.config.host.clone(),
            port: self.config.port,
            known_hosts: self.known_hosts.clone(),
            accept_any,
            trust_once: self.trust_once.clone(),
            remote_forward_approver: self.remote_forward_approver.clone(),
            outcome: outcome.clone(),
            presented: presented.clone(),
            remote_forwards: remote_forwards.clone(),
        };
        let config = Arc::new(client::Config::default());
        let target_port = self.config.port.min(65535) as u16;
        let mut jumper_keepalive: Option<Arc<SshConnection>> = None;
        let connected = if let Some(proxy) = &self.config.proxy {
            let dial = async {
                let stream =
                    connect_proxy_stream(proxy, &self.config.host, self.config.port).await?;
                client::connect_stream(config, stream, handler)
                    .await
                    .map_err(|err| SshError::new("CONNECTION_FAILED", err.to_string()))
            };
            timeout(self.connect_timeout, dial).await
        } else if let Some(jumper_config) = &self.config.jumper {
            let dial = async {
                let mut jumper_client =
                    SshClient::new((**jumper_config).clone(), self.known_hosts.clone());
                if let Some(trusted) = &self.trust_once {
                    jumper_client =
                        jumper_client.with_trust_once(trusted.clone());
                }
                let jumper = Arc::new(Box::pin(jumper_client.connect()).await?);
                let stream = jumper
                    .open_direct_tcpip(&self.config.host, self.config.port, "127.0.0.1", 0)
                    .await?;
                jumper_keepalive = Some(jumper);
                client::connect_stream(config, stream, handler)
                    .await
                    .map_err(|err| SshError::new("CONNECTION_FAILED", err.to_string()))
            };
            timeout(self.connect_timeout, dial).await
        } else {
            let dial = async {
                client::connect(config, (self.config.host.as_str(), target_port), handler)
                    .await
                    .map_err(|err| SshError::new("CONNECTION_FAILED", err.to_string()))
            };
            timeout(self.connect_timeout, dial).await
        };
        match connected {
            Err(_) => Err(SshError::new(
                "TIMEOUT",
                format!(
                    "SSH connection to {}:{} timed out",
                    self.config.host, self.config.port
                ),
            )),
            Ok(Err(err)) => {
                if let Some(failure) = outcome.lock().ok().and_then(|mut slot| slot.take()) {
                    return Err(SshError::host_key(failure, &self.config.label()));
                }
                Err(err)
            }
            Ok(Ok(handle)) => Ok((handle, outcome, presented, remote_forwards, jumper_keepalive)),
        }
    }

    pub async fn probe_host_key(&self) -> Result<HostKeyProbe, SshError> {
        let (handle, _outcome, presented, _remote_forwards, _jumper) =
            self.connect_transport(true).await?;
        let _ = handle
            .disconnect(Disconnect::ByApplication, "probe complete", "en")
            .await;
        let failure = presented
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
            .ok_or_else(|| SshError::new("PROBE_FAILED", "SSH server presented no host key"))?;
        Ok(HostKeyProbe {
            status: failure.status,
            host: failure.host,
            port: failure.port,
            key_type: failure.key_type,
            base64: failure.base64,
            sha256: failure.sha256,
            md5: failure.md5,
        })
    }

    pub async fn connect(&self) -> Result<SshConnection, SshError> {
        let (mut handle, _outcome, _presented, remote_forwards, jumper_keepalive) =
            self.connect_transport(false).await?;
        if let Err(err) = self.authenticate(&mut handle).await {
            let _ = handle
                .disconnect(Disconnect::ByApplication, "authentication failed", "en")
                .await;
            return Err(err);
        }
        Ok(SshConnection {
            handle,
            config: self.config.clone(),
            remote_forwards,
            _jumper_keepalive: jumper_keepalive,
        })
    }

    async fn authenticate(
        &self,
        handle: &mut client::Handle<VerifyHandler>,
    ) -> Result<(), SshError> {
        let username = self.config.username.clone();
        let mut auth_error: Option<String> = None;

        if let Some(private_key) = self
            .config
            .private_key
            .as_deref()
            .filter(|key| !key.trim().is_empty())
        {
            match decode_secret_key(private_key, self.config.passphrase.as_deref()) {
                Err(err) => auth_error = Some(format!("could not decode private key: {err}")),
                Ok(key) => {
                    let hash_alg = handle
                        .best_supported_rsa_hash()
                        .await
                        .map_err(|err| SshError::new("AUTHENTICATION_FAILED", err.to_string()))?
                        .flatten();
                    let key = PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg);
                    match handle.authenticate_publickey(username.as_str(), key).await {
                        Ok(result) if result.success() => return Ok(()),
                        Ok(_) => auth_error = Some("public key was rejected".to_string()),
                        Err(err) => auth_error = Some(err.to_string()),
                    }
                }
            }
        }

        if let Some(password) = self
            .config
            .password
            .as_deref()
            .filter(|password| !password.is_empty())
        {
            match handle
                .authenticate_password(username.as_str(), password)
                .await
            {
                Ok(result) if result.success() => return Ok(()),
                Ok(_) => auth_error = Some("password was rejected".to_string()),
                Err(err) => auth_error = Some(err.to_string()),
            }
        }

        if self.config.private_key.is_none() && self.config.password.is_none() {
            match handle.authenticate_none(username.as_str()).await {
                Ok(result) if result.success() => return Ok(()),
                Ok(_) => auth_error = Some("authentication methods failed".to_string()),
                Err(err) => auth_error = Some(err.to_string()),
            }
        }

        let detail = auth_error.unwrap_or_else(|| "authentication methods failed".to_string());
        Err(SshError::new(
            "AUTHENTICATION_FAILED",
            format!(
                "SSH authentication failed for {}: {detail}",
                self.config.label()
            ),
        ))
    }
}

pub struct SshConnection {
    handle: client::Handle<VerifyHandler>,
    config: SshConfig,
    remote_forwards: RemoteForwardTargets,
    _jumper_keepalive: Option<Arc<SshConnection>>,
}

impl SshConnection {
    pub fn config(&self) -> &SshConfig {
        &self.config
    }

    pub async fn exec_with(
        &self,
        command: &str,
        timeout_duration: Duration,
        max_output_bytes: usize,
    ) -> Result<ExecOutput, SshError> {
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|err| SshError::new("SSH_EXEC_FAILED", err.to_string()))?;
        channel
            .exec(true, command)
            .await
            .map_err(|err| SshError::new("SSH_EXEC_FAILED", err.to_string()))?;

        let mut stdout = StreamCapture::default();
        let mut stderr = StreamCapture::default();
        let mut exit_code = None;
        let deadline = tokio::time::Instant::now() + timeout_duration;

        loop {
            let next = tokio::time::timeout_at(deadline, channel.wait()).await;
            match next {
                Err(_) => {
                    let _ = channel.signal(russh::Sig::KILL).await;
                    let _ = channel.close().await;
                    return Err(SshError::new(
                        "TIMEOUT",
                        format!(
                            "SSH command timed out after {}s",
                            timeout_duration.as_secs().max(1)
                        ),
                    ));
                }
                Ok(None) => break,
                Ok(Some(message)) => match message {
                    ChannelMsg::Data { data } => stdout.push(&data, max_output_bytes),
                    ChannelMsg::ExtendedData { data, ext } if ext == 1 => {
                        stderr.push(&data, max_output_bytes)
                    }
                    ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status as i32),
                    ChannelMsg::ExitSignal {
                        signal_name,
                        error_message,
                        ..
                    } => {
                        if exit_code.is_none() {
                            exit_code = None;
                        }
                        if !error_message.is_empty() {
                            stderr.push(error_message.as_bytes(), max_output_bytes);
                        }
                        let _ = signal_name;
                    }
                    _ => {}
                },
            }
        }

        Ok(ExecOutput {
            stdout,
            stderr,
            exit_code,
        })
    }

    pub async fn exec(&self, command: &str) -> Result<ExecOutput, SshError> {
        self.exec_with(command, DEFAULT_EXEC_TIMEOUT, DEFAULT_MAX_OUTPUT)
            .await
    }

    pub async fn exec_sudo(
        &self,
        command: &str,
        sudo_password: Option<&str>,
        timeout_duration: Duration,
        max_output_bytes: usize,
    ) -> Result<ExecOutput, SshError> {
        let sudo_command = build_sudo_command(command, sudo_password);
        self.exec_with(&sudo_command, timeout_duration, max_output_bytes)
            .await
    }

    pub async fn open_sftp(&self) -> Result<SftpClient, SshError> {
        let channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|err| SshError::new("SFTP_CONNECT_FAILED", err.to_string()))?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|err| SshError::new("SFTP_CONNECT_FAILED", err.to_string()))?;
        let session = SftpSession::new(channel.into_stream())
            .await
            .map_err(|err| SshError::new("SFTP_CONNECT_FAILED", err.to_string()))?;
        Ok(SftpClient { session })
    }

    pub fn is_alive(&self) -> bool {
        !self.handle.is_closed()
    }

    pub async fn close(&self) {
        let _ = self
            .handle
            .disconnect(Disconnect::ByApplication, "bye", "en")
            .await;
    }
}

#[derive(Debug, Clone)]
pub struct SshPtyOptions {
    pub term: String,
    pub cols: u32,
    pub rows: u32,
    pub init_path: Option<String>,
    pub init_cmd: Option<String>,
}

impl Default for SshPtyOptions {
    fn default() -> Self {
        Self {
            term: "xterm-256color".to_string(),
            cols: 80,
            rows: 24,
            init_path: None,
            init_cmd: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshPtyEvent {
    Data(Vec<u8>),
    Exit {
        exit_code: Option<u32>,
        signal: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub enum SshPtyCommand {
    Data(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    Close,
}

pub trait SshStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> SshStream for T {}

pub struct SshPty {
    commands: mpsc::UnboundedSender<SshPtyCommand>,
    closed: Arc<AtomicBool>,
}

impl SshPty {
    pub fn write(&self, data: impl Into<Vec<u8>>) -> bool {
        !self.closed.load(Ordering::Relaxed)
            && self.commands.send(SshPtyCommand::Data(data.into())).is_ok()
    }

    pub fn resize(&self, cols: u32, rows: u32) -> bool {
        !self.closed.load(Ordering::Relaxed)
            && self
                .commands
                .send(SshPtyCommand::Resize {
                    cols: cols.max(1),
                    rows: rows.max(1),
                })
                .is_ok()
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        let _ = self.commands.send(SshPtyCommand::Close);
    }

    pub fn is_open(&self) -> bool {
        !self.closed.load(Ordering::Relaxed)
    }
}

impl Drop for SshPty {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Relaxed);
        let _ = self.commands.send(SshPtyCommand::Close);
    }
}

impl SshConnection {
    pub async fn open_pty(
        self: &Arc<Self>,
        options: SshPtyOptions,
        events: mpsc::UnboundedSender<SshPtyEvent>,
    ) -> Result<SshPty, SshError> {
        let (command_tx, mut command_rx) = mpsc::unbounded_channel();
        let (ready_tx, ready_rx) = oneshot::channel();
        let closed = Arc::new(AtomicBool::new(false));
        let closed_task = closed.clone();
        let connection = Arc::clone(self);
        tokio::spawn(async move {
            let mut channel = match connection.handle.channel_open_session().await {
                Ok(channel) => channel,
                Err(err) => {
                    let _ = ready_tx.send(Err(SshError::new("SSH_PTY_FAILED", err.to_string())));
                    return;
                }
            };
            let cols = options.cols.max(1);
            let rows = options.rows.max(1);
            if let Err(err) = channel
                .request_pty(true, &options.term, cols, rows, 0, 0, &[])
                .await
            {
                let _ = ready_tx.send(Err(SshError::new("SSH_PTY_FAILED", err.to_string())));
                return;
            }
            if let Err(err) = channel.request_shell(true).await {
                let _ = ready_tx.send(Err(SshError::new("SSH_PTY_FAILED", err.to_string())));
                return;
            }
            if let Some(init_path) = options
                .init_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let line = format!(
                    "cd -- {}\n",
                    shell_quote(&init_path.replace(['\r', '\n'], ""))
                );
                let _ = channel.data_bytes(line.into_bytes()).await;
            }
            if let Some(init_cmd) = options
                .init_cmd
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let line = format!("{}\n", init_cmd.replace(['\r', '\n'], ""));
                let _ = channel.data_bytes(line.into_bytes()).await;
            }
            if ready_tx.send(Ok(())).is_err() {
                return;
            }
            let mut exit_code: Option<u32> = None;
            let mut signal: Option<String> = None;
            loop {
                tokio::select! {
                    command = command_rx.recv() => {
                        match command {
                            Some(SshPtyCommand::Data(data)) => {
                                if channel.data_bytes(data).await.is_err() {
                                    break;
                                }
                            }
                            Some(SshPtyCommand::Resize { cols, rows }) => {
                                let _ = channel.window_change(cols, rows, 0, 0).await;
                            }
                            Some(SshPtyCommand::Close) | None => {
                                let _ = channel.eof().await;
                                let _ = channel.close().await;
                                break;
                            }
                        }
                    }
                    message = channel.wait() => {
                        match message {
                            Some(ChannelMsg::Data { data }) => {
                                if events.send(SshPtyEvent::Data(data.to_vec())).is_err() {
                                    break;
                                }
                            }
                            Some(ChannelMsg::ExtendedData { data, ext }) if ext == 1 => {
                                if events.send(SshPtyEvent::Data(data.to_vec())).is_err() {
                                    break;
                                }
                            }
                            Some(ChannelMsg::ExitStatus { exit_status }) => {
                                exit_code = Some(exit_status);
                            }
                            Some(ChannelMsg::ExitSignal { signal_name, .. }) => {
                                signal = Some(format!("{signal_name:?}"));
                            }
                            Some(ChannelMsg::Close) | Some(ChannelMsg::Eof) | None => {
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
            closed_task.store(true, Ordering::Relaxed);
            let _ = events.send(SshPtyEvent::Exit { exit_code, signal });
        });
        match ready_rx.await {
            Ok(Ok(())) => Ok(SshPty {
                commands: command_tx,
                closed,
            }),
            Ok(Err(err)) => Err(err),
            Err(_) => Err(SshError::new(
                "SSH_PTY_FAILED",
                "SSH PTY task terminated during startup",
            )),
        }
    }

    pub async fn open_direct_tcpip(
        &self,
        host: &str,
        port: u32,
        originator_address: &str,
        originator_port: u32,
    ) -> Result<Box<dyn SshStream>, SshError> {
        let channel = self
            .handle
            .channel_open_direct_tcpip(
                host.to_string(),
                port,
                originator_address.to_string(),
                originator_port,
            )
            .await
            .map_err(|err| SshError::new("PORT_FORWARD_FAILED", err.to_string()))?;
        Ok(Box::new(channel.into_stream()))
    }

    pub async fn forward_local(
        self: &Arc<Self>,
        bind_host: &str,
        bind_port: u16,
        remote_host: &str,
        remote_port: u32,
    ) -> Result<LocalPortForward, SshError> {
        let listener = TcpListener::bind((bind_host, bind_port))
            .await
            .map_err(|err| SshError::new("PORT_FORWARD_FAILED", err.to_string()))?;
        let local_addr = listener
            .local_addr()
            .map_err(|err| SshError::new("PORT_FORWARD_FAILED", err.to_string()))?;
        let connection = Arc::clone(self);
        let remote_host = remote_host.to_string();
        let bytes_up = Arc::new(AtomicU64::new(0));
        let bytes_down = Arc::new(AtomicU64::new(0));
        let up_task = Arc::clone(&bytes_up);
        let down_task = Arc::clone(&bytes_down);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut tcp, peer)) = listener.accept().await else {
                    break;
                };
                let connection = Arc::clone(&connection);
                let remote_host = remote_host.clone();
                let bytes_up = Arc::clone(&up_task);
                let bytes_down = Arc::clone(&down_task);
                tokio::spawn(async move {
                    let Ok(channel) = connection
                        .handle
                        .channel_open_direct_tcpip(
                            remote_host,
                            remote_port,
                            peer.ip().to_string(),
                            peer.port() as u32,
                        )
                        .await
                    else {
                        return;
                    };
                    let mut stream = channel.into_stream();
                    copy_bidirectional_counted(&mut tcp, &mut stream, &bytes_up, &bytes_down).await;
                });
            }
        });
        Ok(LocalPortForward {
            local_addr,
            task,
            bytes_up,
            bytes_down,
        })
    }

    /// Start a local SOCKS5 CONNECT proxy backed by this SSH connection.
    pub async fn start_socks5(
        self: &Arc<Self>,
        bind_host: &str,
        bind_port: u16,
    ) -> Result<Socks5Forward, SshError> {
        let listener = TcpListener::bind((bind_host, bind_port))
            .await
            .map_err(|err| SshError::new("PORT_FORWARD_FAILED", err.to_string()))?;
        let local_addr = listener
            .local_addr()
            .map_err(|err| SshError::new("PORT_FORWARD_FAILED", err.to_string()))?;
        let connection = Arc::clone(self);
        let bytes_up = Arc::new(AtomicU64::new(0));
        let bytes_down = Arc::new(AtomicU64::new(0));
        let up_task = Arc::clone(&bytes_up);
        let down_task = Arc::clone(&bytes_down);
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, peer)) = listener.accept().await else {
                    break;
                };
                let connection = Arc::clone(&connection);
                let bytes_up = Arc::clone(&up_task);
                let bytes_down = Arc::clone(&down_task);
                tokio::spawn(async move {
                    let _ = handle_socks5_client(connection, tcp, peer, bytes_up, bytes_down).await;
                });
            }
        });
        Ok(Socks5Forward {
            local_addr,
            task,
            bytes_up,
            bytes_down,
        })
    }

    pub async fn forward_remote(
        &self,
        remote_bind: &str,
        remote_port: u32,
        local_host: &str,
        local_port: u16,
    ) -> Result<RemotePortForward, SshError> {
        let allocated = self
            .handle
            .tcpip_forward(remote_bind.to_string(), remote_port)
            .await
            .map_err(|err| SshError::new("PORT_FORWARD_FAILED", err.to_string()))?;
        let actual_port = if allocated != 0 {
            allocated
        } else {
            remote_port
        };
        if let Ok(mut map) = self.remote_forwards.lock() {
            map.insert(actual_port, (local_host.to_string(), local_port));
        }
        Ok(RemotePortForward {
            bound_port: actual_port,
        })
    }

    pub async fn cancel_remote_forward(&self, remote_bind: &str, remote_port: u32) {
        if let Ok(mut map) = self.remote_forwards.lock() {
            map.remove(&remote_port);
        }
        let _ = self
            .handle
            .cancel_tcpip_forward(remote_bind.to_string(), remote_port)
            .await;
    }
}

pub struct LocalPortForward {
    pub local_addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
    pub bytes_up: Arc<AtomicU64>,
    pub bytes_down: Arc<AtomicU64>,
}

impl LocalPortForward {
    pub fn close(self) {
        self.task.abort();
    }
}

impl Drop for LocalPortForward {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub struct Socks5Forward {
    pub local_addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
    pub bytes_up: Arc<AtomicU64>,
    pub bytes_down: Arc<AtomicU64>,
}

impl Socks5Forward {
    pub fn close(self) {
        self.task.abort();
    }
}

impl Drop for Socks5Forward {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_exact_socks<R: AsyncRead + Unpin>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<()> {
    reader.read_exact(buf).await?;
    Ok(())
}

async fn handle_socks5_client(
    connection: Arc<SshConnection>,
    mut tcp: TcpStream,
    peer: SocketAddr,
    bytes_up: Arc<AtomicU64>,
    bytes_down: Arc<AtomicU64>,
) -> std::io::Result<()> {
    let mut header = [0u8; 2];
    read_exact_socks(&mut tcp, &mut header).await?;
    if header[0] != 5 {
        return Ok(());
    }
    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    if nmethods > 0 {
        read_exact_socks(&mut tcp, &mut methods).await?;
    }
    tcp.write_all(&[5, 0]).await?;
    let mut req = [0u8; 4];
    read_exact_socks(&mut tcp, &mut req).await?;
    if req[0] != 5 || req[1] != 1 {
        let _ = tcp.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Ok(());
    }
    let host = match req[3] {
        1 => {
            let mut addr = [0u8; 4];
            read_exact_socks(&mut tcp, &mut addr).await?;
            std::net::Ipv4Addr::from(addr).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            read_exact_socks(&mut tcp, &mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            read_exact_socks(&mut tcp, &mut name).await?;
            String::from_utf8_lossy(&name).to_string()
        }
        4 => {
            let mut addr = [0u8; 16];
            read_exact_socks(&mut tcp, &mut addr).await?;
            std::net::Ipv6Addr::from(addr).to_string()
        }
        _ => {
            let _ = tcp.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Ok(());
        }
    };
    let mut port_bytes = [0u8; 2];
    read_exact_socks(&mut tcp, &mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes) as u32;
    let channel = match connection
        .handle
        .channel_open_direct_tcpip(host.clone(), port, peer.ip().to_string(), peer.port() as u32)
        .await
    {
        Ok(channel) => channel,
        Err(_) => {
            let _ = tcp.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Ok(());
        }
    };
    tcp.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let mut stream = channel.into_stream();
    copy_bidirectional_counted(&mut tcp, &mut stream, &bytes_up, &bytes_down).await;
    Ok(())
}

pub struct RemotePortForward {
    pub bound_port: u32,
}

#[derive(Debug, Clone)]
pub struct RemoteMetadata {
    pub size: u64,
    pub mode: u32,
    pub mtime: Option<u32>,
    pub is_directory: bool,
    pub is_file: bool,
    pub is_symlink: bool,
}

impl RemoteMetadata {
    fn from_attrs(attrs: FileAttributes) -> Self {
        let mode = attrs.permissions.unwrap_or(0);
        Self {
            size: attrs.size.unwrap_or(0),
            mode,
            mtime: attrs.mtime,
            is_directory: attrs.is_dir(),
            is_file: attrs.is_regular(),
            is_symlink: attrs.is_symlink(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RemoteEntry {
    pub name: String,
    pub metadata: RemoteMetadata,
}

/// Join a remote directory and a child name using POSIX separators.
pub fn join_remote_path(dir: &str, name: &str) -> String {
    let name = name.trim_matches('/');
    if dir.is_empty() || dir == "/" {
        format!("/{name}")
    } else {
        format!("{}/{}", dir.trim_end_matches('/'), name)
    }
}

pub struct SftpClient {
    session: SftpSession,
}

impl SftpClient {
    fn map(err: impl fmt::Display, action: &str) -> SshError {
        SshError::new("SFTP_ERROR", format!("SFTP {action} failed: {err}"))
    }

    pub async fn list_dir(&self, path: &str) -> Result<Vec<RemoteEntry>, SshError> {
        let mut entries = Vec::new();
        let read_dir = self
            .session
            .read_dir(path)
            .await
            .map_err(|err| Self::map(err, "list"))?;
        for entry in read_dir {
            let name = entry.file_name().to_string();
            if name == "." || name == ".." {
                continue;
            }
            let metadata = RemoteMetadata::from_attrs(entry.metadata());
            entries.push(RemoteEntry { name, metadata });
        }
        Ok(entries)
    }

    pub async fn stat(&self, path: &str) -> Result<RemoteMetadata, SshError> {
        let attrs = self
            .session
            .metadata(path)
            .await
            .map_err(|err| Self::map(err, "stat"))?;
        Ok(RemoteMetadata::from_attrs(attrs))
    }

    pub async fn read_range(
        &self,
        path: &str,
        offset: u64,
        limit: usize,
    ) -> Result<(Vec<u8>, u64), SshError> {
        let mut file = self
            .session
            .open(path)
            .await
            .map_err(|err| Self::map(err, "open"))?;
        file.seek(std::io::SeekFrom::Start(offset))
            .await
            .map_err(|err| Self::map(err, "seek"))?;
        let mut buffer = Vec::with_capacity(limit.min(1024 * 1024));
        let mut chunk = vec![0u8; 32 * 1024];
        while buffer.len() < limit {
            let want = (limit - buffer.len()).min(chunk.len());
            let read = file
                .read(&mut chunk[..want])
                .await
                .map_err(|err| Self::map(err, "read"))?;
            if read == 0 {
                break;
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
        let _ = file.close().await;
        Ok((buffer, offset))
    }

    pub async fn write_file(
        &self,
        path: &str,
        data: &[u8],
        overwrite: bool,
    ) -> Result<(), SshError> {
        let flags = if overwrite {
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE
        } else {
            OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE
        };
        let mut file = self
            .session
            .open_with_flags(path, flags)
            .await
            .map_err(|err| Self::map(err, "open for write"))?;
        file.write_all(data)
            .await
            .map_err(|err| Self::map(err, "write"))?;
        file.flush().await.map_err(|err| Self::map(err, "flush"))?;
        let _ = file.close().await;
        Ok(())
    }

    pub async fn copy_file(&self, source: &str, target: &str) -> Result<(), SshError> {
        let mut src = self
            .session
            .open(source)
            .await
            .map_err(|err| Self::map(err, "open source"))?;
        let flags = OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE;
        let mut dst = self
            .session
            .open_with_flags(target, flags)
            .await
            .map_err(|err| Self::map(err, "open target"))?;
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let read = src
                .read(&mut buffer)
                .await
                .map_err(|err| Self::map(err, "read source"))?;
            if read == 0 {
                break;
            }
            dst.write_all(&buffer[..read])
                .await
                .map_err(|err| Self::map(err, "write target"))?;
        }
        dst.flush().await.map_err(|err| Self::map(err, "flush"))?;
        let _ = src.close().await;
        let _ = dst.close().await;
        Ok(())
    }

    pub async fn remove_file(&self, path: &str) -> Result<(), SshError> {
        self.session
            .remove_file(path)
            .await
            .map_err(|err| Self::map(err, "remove"))
    }

    /// Read a whole remote file, refusing payloads above `max_bytes`.
    pub async fn read_all(&self, path: &str, max_bytes: usize) -> Result<Vec<u8>, SshError> {
        let mut file = self
            .session
            .open(path)
            .await
            .map_err(|err| Self::map(err, "open"))?;
        let mut buffer = Vec::new();
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            let read = file
                .read(&mut chunk)
                .await
                .map_err(|err| Self::map(err, "read"))?;
            if read == 0 {
                break;
            }
            if buffer.len().saturating_add(read) > max_bytes {
                let _ = file.close().await;
                return Err(SshError::new(
                    "SFTP_FILE_TOO_LARGE",
                    format!("remote file '{path}' exceeds the {max_bytes} byte limit"),
                ));
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
        let _ = file.close().await;
        Ok(buffer)
    }

    /// Remove a remote directory and everything below it.
    pub async fn remove_dir_recursive(&self, path: &str) -> Result<(), SshError> {
        let entries = self.list_dir(path).await?;
        for entry in entries {
            let child = join_remote_path(path, &entry.name);
            if entry.metadata.is_directory {
                Box::pin(self.remove_dir_recursive(&child)).await?;
            } else {
                self.remove_file(&child).await?;
            }
        }
        self.session
            .remove_dir(path)
            .await
            .map_err(|err| Self::map(err, "rmdir"))
    }

    pub async fn rename(&self, source: &str, target: &str) -> Result<(), SshError> {
        self.session
            .rename(source, target)
            .await
            .map_err(|err| Self::map(err, "rename"))
    }

    pub async fn create_dir(&self, path: &str) -> Result<(), SshError> {
        self.session
            .create_dir(path)
            .await
            .map_err(|err| Self::map(err, "mkdir"))
    }

    pub async fn chmod(&self, path: &str, mode: u32) -> Result<(), SshError> {
        let mut attrs = FileAttributes::empty();
        attrs.permissions = Some(mode);
        self.session
            .set_metadata(path, attrs)
            .await
            .map_err(|err| Self::map(err, "chmod"))
    }

    pub async fn close(&self) {
        let _ = self.session.close().await;
    }
}


async fn copy_bidirectional_counted<A, B>(
    a: &mut A,
    b: &mut B,
    bytes_up: &Arc<AtomicU64>,
    bytes_down: &Arc<AtomicU64>,
) where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut a_read, mut a_write) = tokio::io::split(a);
    let (mut b_read, mut b_write) = tokio::io::split(b);
    let up = Arc::clone(bytes_up);
    let down = Arc::clone(bytes_down);
    let a_to_b = async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match a_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if b_write.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    up.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
        }
        let _ = b_write.shutdown().await;
    };
    let b_to_a = async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match b_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if a_write.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    down.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
        }
        let _ = a_write.shutdown().await;
    };
    tokio::join!(a_to_b, b_to_a);
}

pub fn default_exec_timeout() -> Duration {
    DEFAULT_EXEC_TIMEOUT
}

pub fn default_max_output_bytes() -> usize {
    DEFAULT_MAX_OUTPUT
}
