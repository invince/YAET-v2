//! SMB2/3 connector (pure-Rust `smb2` crate). One connection per operation.

use std::fmt;

use smb2::{ClientConfig, SmbClient, Tree};

#[derive(Debug, Clone)]
pub struct SmbError {
    pub code: String,
    pub message: String,
}

impl SmbError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self { code: code.into(), message: message.into() }
    }
}

impl fmt::Display for SmbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for SmbError {}

impl From<smb2::Error> for SmbError {
    fn from(err: smb2::Error) -> Self {
        Self::new("SMB_ERROR", err.to_string())
    }
}

#[derive(Debug, Clone)]
pub struct SmbConfig {
    pub host: String,
    pub port: u16,
    pub share: String,
    pub username: String,
    pub password: String,
    pub domain: String,
}

#[derive(Debug, Clone)]
pub struct SmbEntry {
    pub name: String,
    pub is_directory: bool,
    pub size: u64,
    pub modified_ms: Option<i64>,
}

pub struct SmbSession {
    client: SmbClient,
    tree: Tree,
}

fn normalize_share_path(path: &str) -> String {
    // Share-relative path: strip leading slashes/backslashes.
    let p = path.trim().replace('\\', "/");
    let p = p.trim_start_matches('/').to_string();
    if p == "." { String::new() } else { p }
}

fn join_share_path(dir: &str, name: &str) -> String {
    let dir = normalize_share_path(dir);
    let name = name.trim_matches('/').trim_matches('\\');
    if dir.is_empty() { name.to_string() } else { format!("{dir}/{name}") }
}

impl SmbSession {
    pub async fn connect(config: &SmbConfig) -> Result<Self, SmbError> {
        let host = config.host.trim();
        if host.is_empty() { return Err(SmbError::new("SMB_CONNECTION_ERROR", "SMB host is required")); }
        if config.share.trim().is_empty() { return Err(SmbError::new("SMB_CONNECTION_ERROR", "SMB share is required")); }
        let port = if config.port == 0 { 445 } else { config.port };
        let addr = format!("{host}:{port}");
        let cfg = ClientConfig {
            addr,
            username: config.username.clone(),
            password: config.password.clone(),
            domain: if config.domain.is_empty() { "WORKGROUP".into() } else { config.domain.clone() },
            ..ClientConfig::default()
        };
        let mut client = SmbClient::connect(cfg).await.map_err(|e| SmbError::new("SMB_CONNECTION_ERROR", format!("SMB connect failed: {e}")))?;
        let tree = client.connect_share(config.share.trim()).await.map_err(|e| SmbError::new("SMB_CONNECTION_ERROR", format!("SMB share connect failed: {e}")))?;
        Ok(Self { client, tree })
    }

    pub async fn disconnect(mut self) {
        let conn = self.client.connection_mut();
        let _ = self.tree.disconnect(conn).await;
    }

    pub async fn list(&mut self, path: &str) -> Result<Vec<SmbEntry>, SmbError> {
        let path = normalize_share_path(path);
        let conn = self.client.connection_mut();
        let entries = self.tree.list_directory(conn, &path).await
            .map_err(|e| SmbError::new("SMB_LIST_ERROR", format!("SMB list failed: {e}")))?;
        let mut out = Vec::new();
        for entry in entries {
            let name = entry.name.clone();
            if name == "." || name == ".." { continue; }
            let is_directory = entry.is_directory;
            let size = entry.size;
            let modified_ms = filetime_to_ms(entry.modified.0);
            out.push(SmbEntry { name, is_directory, size, modified_ms });
        }
        Ok(out)
    }

    pub async fn read_file(&mut self, path: &str) -> Result<Vec<u8>, SmbError> {
        let path = normalize_share_path(path);
        let conn = self.client.connection_mut();
        self.tree.read_file(conn, &path).await.map_err(|e| SmbError::new("SMB_READ_ERROR", format!("SMB read failed: {e}")))
    }

    pub async fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), SmbError> {
        let path = normalize_share_path(path);
        let conn = self.client.connection_mut();
        self.tree.write_file(conn, &path, data).await.map_err(|e| SmbError::new("SMB_WRITE_ERROR", format!("SMB write failed: {e}")))?;
        Ok(())
    }

    pub async fn mkdir(&mut self, path: &str) -> Result<(), SmbError> {
        let path = normalize_share_path(path);
        let conn = self.client.connection_mut();
        self.tree.create_directory(conn, &path).await.map_err(|e| SmbError::new("SMB_MKDIR_ERROR", format!("SMB mkdir failed: {e}")))?;
        Ok(())
    }

    pub async fn delete_file(&mut self, path: &str) -> Result<(), SmbError> {
        let path = normalize_share_path(path);
        let conn = self.client.connection_mut();
        self.tree.delete_file(conn, &path).await.map_err(|e| SmbError::new("SMB_DELETE_ERROR", format!("SMB delete failed: {e}")))?;
        Ok(())
    }

    pub async fn delete_dir(&mut self, path: &str) -> Result<(), SmbError> {
        let path = normalize_share_path(path);
        let conn = self.client.connection_mut();
        self.tree.delete_directory(conn, &path).await.map_err(|e| SmbError::new("SMB_RMDIR_ERROR", format!("SMB rmdir failed: {e}")))?;
        Ok(())
    }

    pub async fn rename(&mut self, from: &str, to: &str) -> Result<(), SmbError> {
        let from = normalize_share_path(from);
        let to = normalize_share_path(to);
        let conn = self.client.connection_mut();
        self.tree.rename(conn, &from, &to).await.map_err(|e| SmbError::new("SMB_RENAME_ERROR", format!("SMB rename failed: {e}")))?;
        Ok(())
    }

    pub async fn stat(&mut self, path: &str) -> Result<SmbEntry, SmbError> {
        let path = normalize_share_path(path);
        let conn = self.client.connection_mut();
        let info = self.tree.stat(conn, &path).await.map_err(|e| SmbError::new("SMB_STAT_ERROR", format!("SMB stat failed: {e}")))?;
        Ok(SmbEntry {
            name: path.rsplit('/').next().unwrap_or(&path).to_string(),
            is_directory: info.is_directory,
            size: info.size,
            modified_ms: filetime_to_ms(info.modified.0),
        })
    }

    pub async fn exists(&mut self, path: &str) -> Result<bool, SmbError> {
        match self.stat(path).await {
            Ok(_) => Ok(true),
            Err(e) if e.message.contains("NOT_FOUND") || e.message.contains("NO_SUCH_FILE") || e.message.contains("ObjectNameNotFound") => Ok(false),
            Err(_) => Ok(false), // conservative for exists checks
        }
    }

    pub async fn remove_any_recursive(&mut self, path: &str) -> Result<(), SmbError> {
        let path = normalize_share_path(path);
        let meta = self.stat(&path).await?;
        if meta.is_directory {
            let entries = self.list(&path).await?;
            for entry in entries {
                let child = join_share_path(&path, &entry.name);
                Box::pin(self.remove_any_recursive(&child)).await?;
            }
            self.delete_dir(&path).await
        } else {
            self.delete_file(&path).await
        }
    }

    pub async fn copy_any_recursive(&mut self, src: &str, dst: &str) -> Result<(), SmbError> {
        let src = normalize_share_path(src);
        let dst = normalize_share_path(dst);
        let meta = self.stat(&src).await?;
        if meta.is_directory {
            self.mkdir(&dst).await?;
            let entries = self.list(&src).await?;
            for entry in entries {
                let child_src = join_share_path(&src, &entry.name);
                let child_dst = join_share_path(&dst, &entry.name);
                Box::pin(self.copy_any_recursive(&child_src, &child_dst)).await?;
            }
            Ok(())
        } else {
            let bytes = self.read_file(&src).await?;
            self.write_file(&dst, &bytes).await
        }
    }
}

pub fn split_share_location(input: &str) -> (String, String, String) {
    // Accept: \\host\share[/path], //host/share[/path], host/share[/path], or host only.
    let raw = input.trim().replace('\\', "/");
    let trimmed = raw.trim_start_matches('/').to_string();
    let mut parts = trimmed.splitn(3, '/').filter(|s| !s.is_empty());
    let host = parts.next().unwrap_or("").to_string();
    let share = parts.next().unwrap_or("").to_string();
    let rest = parts.next().unwrap_or("").to_string();
    (host, share, rest)
}

fn filetime_to_ms(filetime: u64) -> Option<i64> {
    // Windows FILETIME: 100ns intervals since 1601-01-01. Convert to unix ms.
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    if filetime == 0 || filetime < EPOCH_DIFF_100NS { return None; }
    Some(((filetime - EPOCH_DIFF_100NS) / 10_000) as i64)
}
