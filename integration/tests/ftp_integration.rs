//! Real ProFTPD integration tests for the FTP connector.
//!
//! Enabled by `YAET_IT_FTP_HOST/PORT/USER/PASSWORD`. Without them the tests
//! return early so the normal unit suite stays hermetic.

use yaet_connectors::{FtpConfig, FtpSession};

fn env() -> Option<FtpConfig> {
    let host = std::env::var("YAET_IT_FTP_HOST").ok()?;
    let port: u16 = std::env::var("YAET_IT_FTP_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(21);
    let username = std::env::var("YAET_IT_FTP_USER").unwrap_or_else(|_| "tester".into());
    let password = std::env::var("YAET_IT_FTP_PASSWORD").unwrap_or_else(|_| "tester".into());
    Some(FtpConfig { host, port, username, password, secured: false })
}

async fn connect() -> Option<FtpSession> {
    let cfg = env()?;
    Some(FtpSession::connect(&cfg).await.expect("ftp connect"))
}

#[tokio::test]
async fn ftp_list_write_read_rename_delete_round_trip() {
    let Some(mut ftp) = connect().await else { return; };
    let base = "/yaet-it-rs";
    let _ = ftp.mkdir(base).await;
    // clean leftovers
    let _ = ftp.remove_file(&format!("{base}/a.txt")).await;
    let _ = ftp.remove_file(&format!("{base}/b.txt")).await;
    let _ = ftp.remove_dir(&format!("{base}/dir")).await;

    ftp.write_file(&format!("{base}/a.txt"), b"hello\n").await.unwrap();
    let bytes = ftp.read_file(&format!("{base}/a.txt")).await.unwrap();
    assert_eq!(bytes, b"hello\n");

    let list = ftp.list(base).await.unwrap();
    assert!(list.iter().any(|e| e.name == "a.txt" && !e.is_directory));

    ftp.rename(&format!("{base}/a.txt"), &format!("{base}/b.txt")).await.unwrap();
    let list = ftp.list(base).await.unwrap();
    assert!(list.iter().any(|e| e.name == "b.txt"));
    assert!(!list.iter().any(|e| e.name == "a.txt"));

    ftp.mkdir(&format!("{base}/dir")).await.unwrap();
    let list = ftp.list(base).await.unwrap();
    assert!(list.iter().any(|e| e.name == "dir" && e.is_directory));

    ftp.remove_file(&format!("{base}/b.txt")).await.unwrap();
    ftp.remove_dir(&format!("{base}/dir")).await.unwrap();
    let list = ftp.list(base).await.unwrap();
    assert!(!list.iter().any(|e| e.name == "b.txt"));
    assert!(!list.iter().any(|e| e.name == "dir"));

    ftp.quit().await;
}
