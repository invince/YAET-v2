use std::fs;
use std::process::Command;

use tempfile::TempDir;

#[test]
fn cli_import_uses_yaet_home_and_reports_files() {
    let temp = TempDir::new().unwrap();
    let base = temp.path();
    let v1 = base.join(".yaet");
    fs::create_dir_all(&v1).unwrap();
    fs::write(v1.join("settings.json"), "{\"theme\":\"cli\"}").unwrap();
    fs::write(v1.join(".keyring.json"), "{\"svc\\u0000acct\":\"key\"}").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_yaet-import-v1"))
        .arg("--env")
        .arg("production")
        .env("YAET_HOME", base)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("imported settings.json"));
    assert!(stdout.contains("imported .keyring.json"));
    assert_eq!(
        fs::read_to_string(base.join(".yaet-v2/settings.json")).unwrap(),
        "{\"theme\":\"cli\"}"
    );
}

#[test]
fn cli_import_missing_source_exits_nonzero() {
    let temp = TempDir::new().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_yaet-import-v1"))
        .arg("--env")
        .arg("production")
        .env("YAET_HOME", temp.path())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("v1 config directory not found"));
}
