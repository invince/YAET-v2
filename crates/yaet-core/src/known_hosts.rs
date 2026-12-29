//! known_hosts management compatible with v1 (`knownHostsService.js`).
//!
//! Stores trusted server keys in OpenSSH `known_hosts` format at
//! `<configDir>/known_hosts`. Non-standard ports use `[host]:port`. Hashed
//! (`|1|...`), marker (`@...`) and malformed lines are preserved verbatim but
//! never match.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use md5::Md5;
use sha2::{Digest, Sha256};

pub const KNOWN_HOSTS_FILE: &str = "known_hosts";

#[derive(Debug, thiserror::Error)]
pub enum KnownHostsError {
    #[error("known_hosts I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("{0}")]
    Invalid(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLine {
    pub hosts: Vec<String>,
    pub key_type: String,
    pub base64: String,
    pub comment: String,
    pub preserved: bool,
    pub raw: String,
}

impl ParsedLine {
    pub fn format(&self) -> String {
        if self.preserved {
            return self.raw.clone();
        }
        let mut parts: Vec<String> = vec![
            self.hosts.join(","),
            self.key_type.clone(),
            self.base64.clone(),
        ];
        if !self.comment.is_empty() {
            parts.push(self.comment.clone());
        }
        parts.join(" ")
    }

    pub fn entry(hosts: Vec<String>, key_type: String, base64: String, comment: String) -> Self {
        Self {
            hosts,
            key_type,
            base64,
            comment,
            preserved: false,
            raw: String::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyStatus {
    Match,
    Changed,
    Unknown,
}

impl HostKeyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Match => "MATCH",
            Self::Changed => "CHANGED",
            Self::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHostInfo {
    pub host: String,
    pub port: u32,
    pub key_type: String,
    pub base64: String,
    pub sha256: String,
    pub md5: String,
    pub randomart: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHostTarget {
    pub host: String,
    pub port: u32,
    pub key_type: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportCounts {
    pub added: usize,
    pub skipped: usize,
}

fn normalize_port(port: Option<u32>) -> u32 {
    match port {
        Some(p) if p != 0 => p,
        _ => 22,
    }
}

pub fn host_token(host: &str, port: Option<u32>) -> String {
    let p = normalize_port(port);
    if p == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{p}")
    }
}

pub fn parse_host_token(token: &str) -> (String, u32) {
    if let Some(rest) = token.strip_prefix('[') {
        if let Some((host, port)) = rest.rsplit_once("]:") {
            if !host.is_empty() && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(port_num) = port.parse::<u32>() {
                    return (host.to_string(), port_num);
                }
            }
        }
    }
    (token.to_string(), 22)
}

pub fn parse_line(line: &str) -> ParsedLine {
    let trimmed = line.trim();
    let preserved = || ParsedLine {
        hosts: Vec::new(),
        key_type: String::new(),
        base64: String::new(),
        comment: String::new(),
        preserved: true,
        raw: line.to_string(),
    };
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return preserved();
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() < 3 {
        return preserved();
    }
    let hosts_field = parts[0];
    let key_type = parts[1];
    let base64 = parts[2];
    if hosts_field.starts_with('|') || hosts_field.starts_with('@') {
        return preserved();
    }
    if base64.is_empty()
        || !base64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return preserved();
    }
    ParsedLine {
        hosts: hosts_field.split(',').map(str::to_string).collect(),
        key_type: key_type.to_string(),
        base64: base64.to_string(),
        comment: parts[3..].join(" "),
        preserved: false,
        raw: line.to_string(),
    }
}

pub fn format_line(line: &ParsedLine) -> String {
    line.format()
}

fn decode_base64(base64_key: &str) -> Vec<u8> {
    let compact: String = base64_key.chars().filter(|c| !c.is_whitespace()).collect();
    if let Ok(bytes) = STANDARD.decode(&compact) {
        return bytes;
    }
    if let Ok(bytes) = STANDARD_NO_PAD.decode(compact.trim_end_matches('=')) {
        return bytes;
    }
    // Node's Buffer.from(base64) is lenient; mirror it best-effort.
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::new();
    for b in compact.bytes() {
        if b == b'=' {
            break;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    out
}

pub fn fingerprint_sha256(base64_key: &str) -> String {
    let digest = Sha256::digest(decode_base64(base64_key));
    let encoded = STANDARD.encode(digest);
    format!("SHA256:{}", encoded.trim_end_matches('='))
}

pub fn fingerprint_md5(base64_key: &str) -> String {
    let digest = Md5::digest(decode_base64(base64_key));
    digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn randomart(base64_key: &str, key_type: &str) -> String {
    const WIDTH: usize = 17;
    const HEIGHT: usize = 9;
    const CHARS: &[u8] = b" .o+=*BOX@%&#/^SE";
    let mut field = [[0u8; WIDTH]; HEIGHT];
    let digest = Sha256::digest(decode_base64(base64_key));
    let mut x = (WIDTH / 2) as isize;
    let mut y = (HEIGHT / 2) as isize;
    for byte in digest {
        let mut b = byte;
        for _ in 0..4 {
            x += if b & 0x1 != 0 { 1 } else { -1 };
            y += if b & 0x2 != 0 { 1 } else { -1 };
            x = x.clamp(0, WIDTH as isize - 1);
            y = y.clamp(0, HEIGHT as isize - 1);
            let cell = &mut field[y as usize][x as usize];
            *cell = (*cell + 1).min((CHARS.len() - 3) as u8);
            b >>= 2;
        }
    }
    let sx = WIDTH / 2;
    let sy = HEIGHT / 2;
    field[sy][sx] = (CHARS.len() - 2) as u8;
    field[y as usize][x as usize] = (CHARS.len() - 1) as u8;

    let sanitized: String = key_type
        .to_ascii_uppercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(12)
        .collect();
    let label = if sanitized.is_empty() {
        "SSH".to_string()
    } else {
        sanitized
    };
    let title = format!("[{label}]");
    let dashes = WIDTH.saturating_sub(title.chars().count());
    let left = dashes / 2;
    let right = dashes - left;
    let mut lines = vec![format!(
        "+{}{}{}+",
        "-".repeat(left),
        title,
        "-".repeat(right)
    )];
    for row in field {
        let chars: String = row.iter().map(|v| CHARS[*v as usize] as char).collect();
        lines.push(format!("|{chars}|"));
    }
    lines.push(format!("+{}+", "-".repeat(WIDTH)));
    lines.join("\n")
}

pub fn key_info(key_type: &str, base64: &str) -> KnownHostInfo {
    KnownHostInfo {
        host: String::new(),
        port: 22,
        key_type: key_type.to_string(),
        base64: base64.to_string(),
        sha256: fingerprint_sha256(base64),
        md5: fingerprint_md5(base64),
        randomart: randomart(base64, key_type),
    }
}

#[derive(Debug, Clone)]
pub struct KnownHosts {
    config_dir: PathBuf,
}

impl KnownHosts {
    pub fn new(config_dir: impl Into<PathBuf>) -> Self {
        Self {
            config_dir: config_dir.into(),
        }
    }

    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    pub fn file_path(&self) -> PathBuf {
        self.config_dir.join(KNOWN_HOSTS_FILE)
    }

    pub fn load_lines(&self) -> io::Result<Vec<ParsedLine>> {
        let path = self.file_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let content = fs::read_to_string(path)?;
        Ok(content
            .split('\n')
            .filter(|line| !line.is_empty())
            .map(parse_line)
            .collect())
    }

    pub fn entries(&self) -> io::Result<Vec<ParsedLine>> {
        Ok(self
            .load_lines()?
            .into_iter()
            .filter(|line| !line.preserved)
            .collect())
    }

    pub fn list(&self) -> io::Result<Vec<KnownHostInfo>> {
        let mut out = Vec::new();
        for entry in self.entries()? {
            for token in &entry.hosts {
                let (host, port) = parse_host_token(token);
                let mut info = key_info(&entry.key_type, &entry.base64);
                info.host = host;
                info.port = port;
                out.push(info);
            }
        }
        Ok(out)
    }

    pub fn verify(
        &self,
        host: &str,
        port: Option<u32>,
        key_type: &str,
        base64: &str,
    ) -> io::Result<HostKeyStatus> {
        let effective_port = normalize_port(port);
        let token = host_token(host, Some(effective_port));
        let entries = self.entries()?;
        let candidates: Vec<&ParsedLine> = entries
            .iter()
            .filter(|entry| {
                entry.hosts.iter().any(|h| h == &token)
                    || (effective_port == 22 && entry.hosts.iter().any(|h| h == host))
            })
            .collect();
        if candidates.is_empty() {
            return Ok(HostKeyStatus::Unknown);
        }
        let same_type: Vec<&&ParsedLine> = candidates
            .iter()
            .filter(|entry| entry.key_type == key_type)
            .collect();
        if same_type.is_empty() {
            return Ok(HostKeyStatus::Unknown);
        }
        if same_type.iter().any(|entry| entry.base64 == base64) {
            Ok(HostKeyStatus::Match)
        } else {
            Ok(HostKeyStatus::Changed)
        }
    }

    pub fn add(
        &self,
        host: &str,
        port: Option<u32>,
        key_type: &str,
        base64: &str,
        comment: &str,
    ) -> Result<KnownHostTarget, KnownHostsError> {
        if host.is_empty() || key_type.is_empty() || base64.is_empty() {
            return Err(KnownHostsError::Invalid(
                "host, keyType and base64 are required",
            ));
        }
        let effective_port = normalize_port(port);
        let token = host_token(host, Some(effective_port));
        let bare = host.to_string();
        let mut lines: Vec<ParsedLine> = self
            .load_lines()?
            .into_iter()
            .filter(|line| {
                if line.preserved {
                    return true;
                }
                if line.key_type != key_type {
                    return true;
                }
                let hit = line.hosts.contains(&token)
                    || (effective_port == 22 && line.hosts.contains(&bare));
                !hit
            })
            .collect();
        lines.push(ParsedLine::entry(
            vec![token],
            key_type.to_string(),
            base64.to_string(),
            comment.to_string(),
        ));
        self.write_lines(&lines)?;
        Ok(KnownHostTarget {
            host: host.to_string(),
            port: effective_port,
            key_type: key_type.to_string(),
        })
    }

    pub fn remove(
        &self,
        host: Option<&str>,
        port: Option<u32>,
        key_type: Option<&str>,
    ) -> Result<usize, KnownHostsError> {
        let effective_port = normalize_port(port);
        let token = host.map(|h| host_token(h, Some(effective_port)));
        let bare = host.map(str::to_string);
        let before = self.load_lines()?;
        let after: Vec<ParsedLine> = before
            .iter()
            .filter(|line| {
                if line.preserved {
                    return true;
                }
                if let Some(token) = &token {
                    let hit = line.hosts.contains(token)
                        || (effective_port == 22
                            && bare
                                .as_ref()
                                .map(|b| line.hosts.contains(b))
                                .unwrap_or(false));
                    if !hit {
                        return true;
                    }
                    if let Some(kt) = key_type {
                        if line.key_type != kt {
                            return true;
                        }
                    }
                    return false;
                }
                if let Some(kt) = key_type {
                    if line.key_type != kt {
                        return true;
                    }
                }
                false
            })
            .cloned()
            .collect();
        let removed = before.len() - after.len();
        if removed > 0 {
            self.write_lines(&after)?;
        }
        Ok(removed)
    }

    pub fn import_open_ssh(&self, file_path: &Path) -> Result<ImportCounts, KnownHostsError> {
        let content = fs::read_to_string(file_path)?;
        let mut existing: HashSet<String> = self
            .entries()?
            .into_iter()
            .map(|e| format!("{}|{}|{}", e.hosts.join(","), e.key_type, e.base64))
            .collect();
        let mut added = 0usize;
        let mut skipped = 0usize;
        let mut lines = self.load_lines()?;
        for raw in content.split('\n') {
            if raw.trim().is_empty() {
                continue;
            }
            let parsed = parse_line(raw);
            if parsed.preserved {
                skipped += 1;
                continue;
            }
            let key = format!(
                "{}|{}|{}",
                parsed.hosts.join(","),
                parsed.key_type,
                parsed.base64
            );
            if existing.contains(&key) {
                skipped += 1;
                continue;
            }
            existing.insert(key);
            lines.push(parsed);
            added += 1;
        }
        if added > 0 {
            self.write_lines(&lines)?;
        }
        Ok(ImportCounts { added, skipped })
    }

    pub fn write_lines(&self, lines: &[ParsedLine]) -> Result<(), KnownHostsError> {
        fs::create_dir_all(&self.config_dir)?;
        let body = lines
            .iter()
            .map(ParsedLine::format)
            .collect::<Vec<_>>()
            .join("\n");
        let content = if body.is_empty() {
            String::new()
        } else {
            format!("{body}\n")
        };
        fs::write(self.file_path(), content)?;
        Ok(())
    }
}
