//! Telnet connector: tokio TCP (optionally through a proxy), RFC 854
//! negotiation, and automatic login/password prompt handling matching v1's
//! `telnet-terminal` connector.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::ssh::{connect_proxy_stream, SshProxyConfig, SshStream};

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const OPT_SGA: u8 = 3;
const OPT_TTYPE: u8 = 24;
const OPT_NAWS: u8 = 31;
const TTYPE_IS: u8 = 0;
const TTYPE_SEND: u8 = 1;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const PROMPT_TAIL_LIMIT: usize = 1024;

#[derive(Debug, Clone)]
pub struct TelnetError {
    pub code: String,
    pub message: String,
}

impl TelnetError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for TelnetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for TelnetError {}

#[derive(Debug, Clone)]
pub struct TelnetConfig {
    pub host: String,
    pub port: u32,
    pub username: Option<String>,
    pub password: Option<String>,
    pub proxy: Option<SshProxyConfig>,
    pub cols: u16,
    pub rows: u16,
}

impl Default for TelnetConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 23,
            username: None,
            password: None,
            proxy: None,
            cols: 80,
            rows: 24,
        }
    }
}

#[derive(Debug, Clone)]
pub enum TelnetEvent {
    Data(Vec<u8>),
    Disconnect {
        code: String,
        error: Option<String>,
    },
}

enum TelnetCommand {
    Write(Vec<u8>),
    Close,
}

pub struct TelnetPty {
    command_tx: mpsc::UnboundedSender<TelnetCommand>,
    closed: Arc<AtomicBool>,
}

impl TelnetPty {
    pub async fn connect(
        config: TelnetConfig,
        events: mpsc::UnboundedSender<TelnetEvent>,
    ) -> Result<Self, TelnetError> {
        let host = config.host.trim().to_string();
        if host.is_empty() {
            return Err(TelnetError::new(
                "TELNET_CONNECTION_ERROR",
                "Telnet host is required",
            ));
        }
        let port = if config.port == 0 { 23 } else { config.port };
        if port > 65535 {
            return Err(TelnetError::new(
                "TELNET_CONNECTION_ERROR",
                format!("Invalid Telnet port: {port}"),
            ));
        }

        let stream: Box<dyn SshStream> = if let Some(proxy) = config.proxy.as_ref() {
            // Fail closed: any proxy resolution/tunnel failure is returned as
            // an error; we never fall back to a direct connection.
            match tokio::time::timeout(CONNECT_TIMEOUT, connect_proxy_stream(proxy, &host, port))
                .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => return Err(TelnetError::new(err.code, err.message)),
                Err(_) => {
                    return Err(TelnetError::new(
                        "PROXY_FAILED",
                        "Proxy connection timed out",
                    ))
                }
            }
        } else {
            match tokio::time::timeout(
                CONNECT_TIMEOUT,
                TcpStream::connect((host.as_str(), port as u16)),
            )
            .await
            {
                Ok(Ok(stream)) => Box::new(stream),
                Ok(Err(err)) => {
                    return Err(TelnetError::new(
                        "TELNET_CONNECTION_ERROR",
                        format!("Telnet connection failed: {err}"),
                    ))
                }
                Err(_) => {
                    return Err(TelnetError::new(
                        "TELNET_CONNECTION_ERROR",
                        "Telnet connection timed out",
                    ))
                }
            }
        };

        let (command_tx, command_rx) = mpsc::unbounded_channel();
        let closed = Arc::new(AtomicBool::new(false));
        let closed_bg = Arc::clone(&closed);
        let parser = TelnetParser::new(config.cols, config.rows);
        let login = LoginState::new(config.username, config.password);
        tokio::spawn(async move {
            run_session(stream, command_rx, events, closed_bg, parser, login).await;
        });
        Ok(Self { command_tx, closed })
    }

    pub fn write(&self, data: Vec<u8>) -> bool {
        if self.closed.load(Ordering::SeqCst) {
            return false;
        }
        self.command_tx.send(TelnetCommand::Write(data)).is_ok()
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            let _ = self.command_tx.send(TelnetCommand::Close);
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
}

fn emit_disconnect(
    events: &mpsc::UnboundedSender<TelnetEvent>,
    code: &str,
    error: Option<String>,
) {
    let _ = events.send(TelnetEvent::Disconnect {
        code: code.to_string(),
        error,
    });
}

async fn run_session(
    stream: Box<dyn SshStream>,
    mut command_rx: mpsc::UnboundedReceiver<TelnetCommand>,
    events: mpsc::UnboundedSender<TelnetEvent>,
    closed: Arc<AtomicBool>,
    mut parser: TelnetParser,
    mut login: LoginState,
) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut buf = [0u8; 8192];
    loop {
        tokio::select! {
            command = command_rx.recv() => {
                match command {
                    Some(TelnetCommand::Write(data)) => {
                        if let Err(err) = writer.write_all(&data).await {
                            emit_disconnect(
                                &events,
                                "TELNET_CONNECTION_ERROR",
                                Some(format!("Telnet write failed: {err}")),
                            );
                            break;
                        }
                        let _ = writer.flush().await;
                    }
                    Some(TelnetCommand::Close) | None => {
                        let _ = writer.shutdown().await;
                        emit_disconnect(&events, "TELNET_CLOSED", None);
                        break;
                    }
                }
            }
            read = reader.read(&mut buf) => {
                match read {
                    Ok(0) => {
                        emit_disconnect(&events, "TELNET_CLOSED", None);
                        break;
                    }
                    Ok(n) => {
                        let mut data = Vec::new();
                        let mut responses = Vec::new();
                        parser.process(&buf[..n], &mut data, &mut responses);
                        if !responses.is_empty() {
                            if let Err(err) = writer.write_all(&responses).await {
                                emit_disconnect(
                                    &events,
                                    "TELNET_CONNECTION_ERROR",
                                    Some(format!("Telnet negotiation failed: {err}")),
                                );
                                break;
                            }
                        }
                        if !data.is_empty() {
                            if let Some(reply) = login.observe(&data) {
                                let _ = writer.write_all(&reply).await;
                            }
                            if events.send(TelnetEvent::Data(data)).is_err() {
                                let _ = writer.shutdown().await;
                                emit_disconnect(&events, "TELNET_CLOSED", None);
                                break;
                            }
                        }
                    }
                    Err(err) => {
                        emit_disconnect(
                            &events,
                            "TELNET_CONNECTION_ERROR",
                            Some(format!("Telnet connection lost: {err}")),
                        );
                        break;
                    }
                }
            }
        }
    }
    closed.store(true, Ordering::SeqCst);
}

struct LoginState {
    username: Option<String>,
    password: Option<String>,
    login_prompt_received: bool,
    tail: String,
}

impl LoginState {
    fn new(username: Option<String>, password: Option<String>) -> Self {
        Self {
            username: username.filter(|s| !s.is_empty()),
            password: password.filter(|s| !s.is_empty()),
            login_prompt_received: false,
            tail: String::new(),
        }
    }

    fn observe(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let text = String::from_utf8_lossy(data);
        self.tail.push_str(&text);
        if self.tail.len() > PROMPT_TAIL_LIMIT * 2 {
            let mut start = self.tail.len() - PROMPT_TAIL_LIMIT;
            while start < self.tail.len() && !self.tail.is_char_boundary(start) {
                start += 1;
            }
            self.tail.drain(..start);
        }
        if !self.login_prompt_received && is_login_prompt(&self.tail) {
            self.login_prompt_received = true;
            let reply = self.username.as_ref().map(|username| {
                let mut bytes = username.as_bytes().to_vec();
                bytes.push(b'\n');
                bytes
            });
            if reply.is_some() {
                self.tail.clear();
            }
            if reply.is_some() {
                return reply;
            }
        }
        if is_password_prompt(&self.tail) {
            if let Some(password) = self.password.as_ref() {
                let mut bytes = password.as_bytes().to_vec();
                bytes.push(b'\n');
                self.tail.clear();
                return Some(bytes);
            }
        }
        None
    }
}

fn trimmed_prompt_suffix(text: &str) -> String {
    text.trim_end_matches(|c: char| c == ':' || c.is_whitespace())
        .to_ascii_lowercase()
}

fn is_login_prompt(text: &str) -> bool {
    let tail = trimmed_prompt_suffix(text);
    tail.ends_with("login") || tail.ends_with("username") || tail.ends_with("user")
}

fn is_password_prompt(text: &str) -> bool {
    let tail = trimmed_prompt_suffix(text);
    tail.ends_with("password") || tail.ends_with("passwd") || tail.ends_with("pass")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParseState {
    Data,
    Iac,
    Will,
    Wont,
    Do,
    Dont,
    Sb,
    SbIac,
}

struct TelnetParser {
    state: ParseState,
    sb: Vec<u8>,
    cols: u16,
    rows: u16,
}

impl TelnetParser {
    fn new(cols: u16, rows: u16) -> Self {
        Self {
            state: ParseState::Data,
            sb: Vec::new(),
            cols: cols.max(1),
            rows: rows.max(1),
        }
    }

    fn process(&mut self, input: &[u8], data: &mut Vec<u8>, responses: &mut Vec<u8>) {
        for &byte in input {
            match self.state {
                ParseState::Data => {
                    if byte == IAC {
                        self.state = ParseState::Iac;
                    } else {
                        data.push(byte);
                    }
                }
                ParseState::Iac => match byte {
                    IAC => {
                        data.push(IAC);
                        self.state = ParseState::Data;
                    }
                    WILL => self.state = ParseState::Will,
                    WONT => self.state = ParseState::Wont,
                    DO => self.state = ParseState::Do,
                    DONT => self.state = ParseState::Dont,
                    SB => {
                        self.sb.clear();
                        self.state = ParseState::Sb;
                    }
                    _ => self.state = ParseState::Data,
                },
                ParseState::Will => {
                    responses.extend_from_slice(&[IAC, DO, byte]);
                    self.state = ParseState::Data;
                }
                ParseState::Wont => {
                    responses.extend_from_slice(&[IAC, DONT, byte]);
                    self.state = ParseState::Data;
                }
                ParseState::Do => {
                    match byte {
                        OPT_NAWS => {
                            responses.extend_from_slice(&[IAC, WILL, OPT_NAWS]);
                            responses.extend_from_slice(&[
                                IAC,
                                SB,
                                OPT_NAWS,
                                (self.cols >> 8) as u8,
                                (self.cols & 0xff) as u8,
                                (self.rows >> 8) as u8,
                                (self.rows & 0xff) as u8,
                                IAC,
                                SE,
                            ]);
                        }
                        OPT_TTYPE | OPT_SGA => {
                            responses.extend_from_slice(&[IAC, WILL, byte]);
                        }
                        _ => {
                            responses.extend_from_slice(&[IAC, WONT, byte]);
                        }
                    }
                    self.state = ParseState::Data;
                }
                ParseState::Dont => {
                    responses.extend_from_slice(&[IAC, WONT, byte]);
                    self.state = ParseState::Data;
                }
                ParseState::Sb => {
                    if byte == IAC {
                        self.state = ParseState::SbIac;
                    } else {
                        self.sb.push(byte);
                    }
                }
                ParseState::SbIac => match byte {
                    SE => {
                        self.handle_subnegotiation(responses);
                        self.sb.clear();
                        self.state = ParseState::Data;
                    }
                    IAC => {
                        self.sb.push(IAC);
                        self.state = ParseState::Sb;
                    }
                    other => {
                        self.sb.push(other);
                        self.state = ParseState::Sb;
                    }
                },
            }
        }
    }

    fn handle_subnegotiation(&self, responses: &mut Vec<u8>) {
        if self.sb.len() >= 2 && self.sb[0] == OPT_TTYPE && self.sb[1] == TTYPE_SEND {
            responses.extend_from_slice(&[IAC, SB, OPT_TTYPE, TTYPE_IS]);
            responses.extend_from_slice(b"xterm-256color");
            responses.extend_from_slice(&[IAC, SE]);
        }
    }
}
