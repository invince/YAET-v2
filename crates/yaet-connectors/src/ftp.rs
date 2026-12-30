//! FTP/FTPS connector (suppaftp, tokio). One connection per operation, mirroring
//! v1's `FtpFileExplorer._withFtp()` which opens and closes for each request.

use std::fmt;
use std::io::Cursor;
use std::sync::Arc;
use std::time::SystemTime;

use rustls::ClientConfig;
use suppaftp::list::File as FtpListFile;
use suppaftp::tokio::{AsyncFtpStream, AsyncRustlsConnector, AsyncRustlsFtpStream};
use suppaftp::FtpError as SuppaFtpError;
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone)]
pub struct FtpError {
    pub code: String,
    pub message: String,
}

impl FtpError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for FtpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for FtpError {}

impl From<SuppaFtpError> for FtpError {
    fn from(err: SuppaFtpError) -> Self {
        Self::new("FTP_ERROR", err.to_string())
    }
}

#[derive(Debug, Clone)]
pub struct FtpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub secured: bool,
}

impl Default for FtpConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 21,
            username: "anonymous".into(),
            password: "anonymous@".into(),
            secured: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FtpEntry {
    pub name: String,
    pub is_directory: bool,
    pub size: u64,
    pub modified_ms: Option<i64>,
}

enum FtpStream {
    Plain(AsyncFtpStream),
    Tls(AsyncRustlsFtpStream),
}

pub struct FtpSession {
    stream: FtpStream,
}

fn tls_connector() -> Result<AsyncRustlsConnector, FtpError> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| FtpError::new("FTP_TLS_ERROR", format!("TLS config error: {e}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    Ok(AsyncRustlsConnector::from(connector))
}

fn parse_entry(line: &str) -> Option<FtpEntry> {
    let file = FtpListFile::try_from(line).ok()?;
    let modified_ms = file
        .modified()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_millis() as i64);
    Some(FtpEntry {
        name: file.name().to_string(),
        is_directory: file.is_directory(),
        size: file.size() as u64,
        modified_ms,
    })
}

async fn read_all(mut stream: suppaftp::tokio::TransferStream<impl suppaftp::tokio::TokioTlsStream + Unpin + Send + 'static>) -> Result<Vec<u8>, FtpError> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .await
        .map_err(|e| FtpError::new("FTP_READ_ERROR", format!("FTP read failed: {e}")))?;
    stream
        .finish()
        .await
        .map_err(|e| FtpError::new("FTP_READ_ERROR", format!("FTP read finalize failed: {e}")))?;
    Ok(buf)
}

impl FtpSession {
    pub async fn connect(config: &FtpConfig) -> Result<Self, FtpError> {
        let host = config.host.trim();
        if host.is_empty() {
            return Err(FtpError::new("FTP_CONNECTION_ERROR", "FTP host is required"));
        }
        let port = if config.port == 0 { 21 } else { config.port };
        let addr = format!("{host}:{port}");
        let user = if config.username.is_empty() {
            "anonymous"
        } else {
            config.username.as_str()
        };
        let password = config.password.as_str();
        let mut stream = if config.secured {
            // Connect as a rustls-capable stream type, then upgrade (into_secure does PBSZ/PROT).
            let ftp = AsyncRustlsFtpStream::connect(addr.as_str())
                .await
                .map_err(|e| FtpError::new("FTP_CONNECTION_ERROR", format!("FTP connect failed: {e}")))?;
            let connector = tls_connector()?;
            let mut ftp = ftp
                .into_secure(connector, host)
                .await
                .map_err(|e| FtpError::new("FTP_TLS_ERROR", format!("FTP TLS negotiation failed: {e}")))?;
            ftp.login(user, password)
                .await
                .map_err(|e| FtpError::new("FTP_AUTH_ERROR", format!("FTP login failed: {e}")))?;
            FtpStream::Tls(ftp)
        } else {
            let mut ftp = AsyncFtpStream::connect(addr.as_str())
                .await
                .map_err(|e| FtpError::new("FTP_CONNECTION_ERROR", format!("FTP connect failed: {e}")))?;
            ftp.login(user, password)
                .await
                .map_err(|e| FtpError::new("FTP_AUTH_ERROR", format!("FTP login failed: {e}")))?;
            FtpStream::Plain(ftp)
        };
        match &mut stream {
            FtpStream::Plain(s) => { let _ = s.transfer_type(suppaftp::types::FileType::Binary).await; }
            FtpStream::Tls(s) => { let _ = s.transfer_type(suppaftp::types::FileType::Binary).await; }
        }
        Ok(Self { stream })
    }

    pub async fn quit(mut self) {
        let _ = match &mut self.stream {
            FtpStream::Plain(s) => s.quit().await,
            FtpStream::Tls(s) => s.quit().await,
        };
    }

    pub async fn list(&mut self, path: &str) -> Result<Vec<FtpEntry>, FtpError> {
        let lines = match &mut self.stream {
            FtpStream::Plain(s) => s.list(Some(path)).await,
            FtpStream::Tls(s) => s.list(Some(path)).await,
        }
        .map_err(|e| FtpError::new("FTP_LIST_ERROR", format!("FTP list failed: {e}")))?;
        let mut out = Vec::new();
        for line in lines {
            if let Some(entry) = parse_entry(&line) {
                if entry.name == "." || entry.name == ".." {
                    continue;
                }
                out.push(entry);
            }
        }
        Ok(out)
    }

    pub async fn read_file(&mut self, path: &str) -> Result<Vec<u8>, FtpError> {
        let bytes = match &mut self.stream {
            FtpStream::Plain(s) => {
                let stream = s.retr_as_stream(path).await
                    .map_err(|e| FtpError::new("FTP_READ_ERROR", format!("FTP read failed: {e}")))?;
                read_all(stream).await?
            }
            FtpStream::Tls(s) => {
                let stream = s.retr_as_stream(path).await
                    .map_err(|e| FtpError::new("FTP_READ_ERROR", format!("FTP read failed: {e}")))?;
                read_all(stream).await?
            }
        };
        Ok(bytes)
    }

    pub async fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), FtpError> {
        let mut cursor = Cursor::new(data.to_vec());
        match &mut self.stream {
            FtpStream::Plain(s) => s.put_file(path, &mut cursor).await,
            FtpStream::Tls(s) => s.put_file(path, &mut cursor).await,
        }
        .map_err(|e| FtpError::new("FTP_WRITE_ERROR", format!("FTP write failed: {e}")))?;
        Ok(())
    }

    pub async fn mkdir(&mut self, path: &str) -> Result<(), FtpError> {
        match &mut self.stream {
            FtpStream::Plain(s) => s.mkdir(path).await,
            FtpStream::Tls(s) => s.mkdir(path).await,
        }
        .map_err(|e| FtpError::new("FTP_MKDIR_ERROR", format!("FTP mkdir failed: {e}")))?;
        Ok(())
    }

    pub async fn rename(&mut self, from: &str, to: &str) -> Result<(), FtpError> {
        match &mut self.stream {
            FtpStream::Plain(s) => s.rename(from, to).await,
            FtpStream::Tls(s) => s.rename(from, to).await,
        }
        .map_err(|e| FtpError::new("FTP_RENAME_ERROR", format!("FTP rename failed: {e}")))?;
        Ok(())
    }

    pub async fn remove_file(&mut self, path: &str) -> Result<(), FtpError> {
        match &mut self.stream {
            FtpStream::Plain(s) => s.rm(path).await,
            FtpStream::Tls(s) => s.rm(path).await,
        }
        .map_err(|e| FtpError::new("FTP_DELETE_ERROR", format!("FTP delete failed: {e}")))?;
        Ok(())
    }

    pub async fn remove_dir(&mut self, path: &str) -> Result<(), FtpError> {
        match &mut self.stream {
            FtpStream::Plain(s) => s.rmdir(path).await,
            FtpStream::Tls(s) => s.rmdir(path).await,
        }
        .map_err(|e| FtpError::new("FTP_RMDIR_ERROR", format!("FTP rmdir failed: {e}")))?;
        Ok(())
    }

    pub async fn exists(&mut self, dir: &str, name: &str) -> Result<bool, FtpError> {
        // LIST dir and look for name (matches v1 _exists)
        let entries = match self.list(dir).await {
            Ok(e) => e,
            Err(_) => return Ok(false),
        };
        Ok(entries.iter().any(|e| e.name == name))
    }
}
