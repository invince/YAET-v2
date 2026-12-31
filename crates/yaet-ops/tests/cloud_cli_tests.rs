//! Cloud sync + settings backup round trip through the CLI/ops layer.
use std::fs;
use std::process::Command;

use serde_json::json;
use yaet_ops::backup::{build_archive, collect_files, restore_archive};
use yaet_ops::cloud::{download, upload, CloudConfig, STRATEGY_FORCE_REMOTE};

fn git_ok() -> bool {
    Command::new("git")
        .arg("--version")
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[test]
fn backup_archive_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("cfg");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("settings.json"), r#"{"a":1}"#).unwrap();
    fs::write(dir.join("tunnels.json"), r#"{"t":1}"#).unwrap();
    let entries = collect_files(&dir, &["Setting".into(), "Tunnel".into()]);
    let archive = build_archive(&entries).unwrap();
    let zip_path = tmp.path().join("backup.zip");
    fs::write(&zip_path, &archive).unwrap();

    // Restore into a fresh config dir.
    let fresh = tmp.path().join("fresh");
    fs::create_dir_all(&fresh).unwrap();
    let res = restore_archive(&fs::read(&zip_path).unwrap(), &fresh).unwrap();
    assert_eq!(res.restored.len(), 2);
    assert_eq!(fs::read_to_string(fresh.join("settings.json")).unwrap(), r#"{"a":1}"#);
    assert_eq!(fs::read_to_string(fresh.join("tunnels.json")).unwrap(), r#"{"t":1}"#);
}

#[test]
fn cloud_upload_plan_download_roundtrip() {
    if !git_ok() {
        eprintln!("git not available; skipping");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let remote = tmp.path().join("remote.git");
    let ok = Command::new("git")
        .args(["init", "--bare", "--initial-branch=main"])
        .arg(&remote)
        .status()
        .unwrap()
        .success();
    assert!(ok);
    let dir = tmp.path().join("cfg");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("settings.json"), json!({"schemaVersion": 1, "x": 1}).to_string()).unwrap();

    let config = CloudConfig {
        url: remote.to_string_lossy().into_owned(),
        items: vec!["Setting".into()],
        login: "tester".into(),
        password: "pw".into(),
        proxy_id: None,
        proxy_url: None,
    };
    let up = upload(&config, &dir, None);
    assert!(up.succeed, "{up:?}");
    let plan = yaet_ops::cloud::plan(&config, &dir).unwrap();
    assert_eq!(plan.diverged, Vec::<String>::new());
    assert_eq!(plan.files[0].state, "identical");

    // Touch local -> diverged -> plan detects it; download without force refuses.
    fs::write(dir.join("settings.json"), json!({"schemaVersion": 1, "x": 2}).to_string()).unwrap();
    let plan = yaet_ops::cloud::plan(&config, &dir).unwrap();
    assert_eq!(plan.diverged, vec!["settings.json"]);
    let refused = download(&config, &dir, None);
    assert!(!refused.succeed);
    let forced = download(&config, &dir, Some(STRATEGY_FORCE_REMOTE));
    assert!(forced.succeed, "{forced:?}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&fs::read_to_string(dir.join("settings.json")).unwrap()).unwrap()["x"],
        1
    );
}
