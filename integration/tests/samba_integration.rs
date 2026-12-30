//! Real Samba integration tests for the SMB connector.

use yaet_connectors::{split_share_location, SmbConfig, SmbSession};

fn env() -> Option<SmbConfig> {
    let host = std::env::var("YAET_IT_SMB_HOST").ok()?;
    let port: u16 = std::env::var("YAET_IT_SMB_PORT").ok().and_then(|v| v.parse().ok()).unwrap_or(445);
    let username = std::env::var("YAET_IT_SMB_USER").unwrap_or_else(|_| "tester".into());
    let password = std::env::var("YAET_IT_SMB_PASSWORD").unwrap_or_else(|_| "tester".into());
    let domain = std::env::var("YAET_IT_SMB_DOMAIN").unwrap_or_else(|_| "WORKGROUP".into());
    let share_raw = std::env::var("YAET_IT_SMB_SHARE").unwrap_or_else(|_| format!("\\\\{host}\\rw"));
    let (h, share, _) = split_share_location(&share_raw);
    let host = if h.is_empty() { host } else { h };
    Some(SmbConfig { host, port, share, username, password, domain })
}

#[tokio::test]
async fn smb_list_write_read_rename_delete_round_trip() {
    let Some(cfg) = env() else { return; };
    let mut smb = SmbSession::connect(&cfg).await.expect("smb connect");
    let base = "yaet-it-rs";
    let _ = smb.mkdir(base).await;
    let _ = smb.delete_file(&format!("{base}/a.txt")).await;
    let _ = smb.delete_file(&format!("{base}/b.txt")).await;
    let _ = smb.remove_any_recursive(&format!("{base}/dir")).await;

    smb.write_file(&format!("{base}/a.txt"), b"hello\n").await.unwrap();
    let bytes = smb.read_file(&format!("{base}/a.txt")).await.unwrap();
    assert_eq!(bytes, b"hello\n");

    let list = smb.list(base).await.unwrap();
    assert!(list.iter().any(|e| e.name == "a.txt" && !e.is_directory));

    smb.rename(&format!("{base}/a.txt"), &format!("{base}/b.txt")).await.unwrap();
    let list = smb.list(base).await.unwrap();
    assert!(list.iter().any(|e| e.name == "b.txt"));
    assert!(!list.iter().any(|e| e.name == "a.txt"));

    smb.mkdir(&format!("{base}/dir")).await.unwrap();
    smb.write_file(&format!("{base}/dir/nested.txt"), b"n").await.unwrap();
    smb.remove_any_recursive(&format!("{base}/dir")).await.unwrap();
    let list = smb.list(base).await.unwrap();
    assert!(!list.iter().any(|e| e.name == "dir"));

    smb.delete_file(&format!("{base}/b.txt")).await.unwrap();
    smb.disconnect().await;
}
