//! Unit tests moved out of src/ (layout: src source, tests tests).

use std::fs;
use std::path::PathBuf;
use serde_json::Value;
use yaet_core::YaetEnv;
use yaet_keyring::*;

use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir() -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "yaet-keyring-test-{}-{}-{}",
        std::process::id(),
        id,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn production_identity_is_v1_identity_and_dev_e2e_are_isolated() {
    let prod = identity_for(YaetEnv::Production);
    assert_eq!(prod.service, "io.github.invince.YAET");
    assert_eq!(prod.account, "ac13ba1ac2f841d19a9f73bd8c335086");

    let dev = identity_for(YaetEnv::Development);
    assert_eq!(dev.service, "io.github.invince.YAET.v2.debug");
    assert_eq!(dev.account, "local-v2-debug");
    assert_ne!(dev.service, prod.service);
    assert_ne!(dev.account, prod.account);

    let e2e = identity_for(YaetEnv::E2e);
    assert_ne!(e2e.service, prod.service);
    assert_ne!(e2e.service, dev.service);
}

#[test]
fn file_fallback_round_trips_and_matches_v1_key_shape() {
    let dir = temp_dir();
    let ring = FileKeyring::for_config_dir(&dir);
    assert_eq!(ring.get("svc", "acct"), None);
    ring.set("svc", "acct", "secret").unwrap();
    assert_eq!(ring.get("svc", "acct").as_deref(), Some("secret"));

    let raw = fs::read_to_string(keyring_file_path(&dir)).unwrap();
    let json: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        json.get("svc\u{0000}acct").and_then(Value::as_str),
        Some("secret")
    );
    ring.delete("svc", "acct").unwrap();
    assert_eq!(ring.get("svc", "acct"), None);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn file_fallback_is_0600_and_survives_corrupt_input() {
    let dir = temp_dir();
    fs::write(keyring_file_path(&dir), "not-json").unwrap();
    let ring = FileKeyring::for_config_dir(&dir);
    assert_eq!(ring.get("svc", "acct"), None, "corrupt file reads as empty");
    ring.set("svc", "acct", "secret").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(keyring_file_path(&dir))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn keyring_facade_file_only_uses_env_identity() {
    let dir = temp_dir();
    let ring = Keyring::file_only(&dir, YaetEnv::Development);
    ring.set_master_key("dev-key").unwrap();
    assert_eq!(ring.get_master_key().unwrap().as_deref(), Some("dev-key"));
    let raw = fs::read_to_string(keyring_file_path(&dir)).unwrap();
    assert!(raw.contains("io.github.invince.YAET.v2.debug"));
    assert!(raw.contains("local-v2-debug"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn e2e_keyring_never_touches_os_backend() {
    let dir = temp_dir();
    let ring = Keyring::new(&dir, YaetEnv::E2e);
    ring.set("svc", "acct", "e2e-value").unwrap();
    assert_eq!(
        ring.get("svc", "acct").unwrap().as_deref(),
        Some("e2e-value")
    );
    assert!(keyring_file_path(&dir).exists());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn master_key_precedence_explicit_env_file_keyring() {
    let dir = temp_dir();
    let key_file = dir.join("master-key");
    fs::write(&key_file, "file-key\r\n").unwrap();
    let ring = Keyring::file_only(&dir, YaetEnv::Production);
    ring.set_master_key("keyring-key").unwrap();

    let env_with_both = |name: &str| match name {
        "YAET_MASTER_KEY" => Some("env-key".to_string()),
        "YAET_MASTER_KEY_FILE" => Some(key_file.to_string_lossy().to_string()),
        _ => None,
    };
    assert_eq!(
        resolve_master_key_with(Some("explicit-key"), env_with_both, Some(&ring)).unwrap(),
        ResolvedMasterKey {
            key: "explicit-key".into(),
            source: "explicit".into()
        }
    );
    assert_eq!(
        resolve_master_key_with(None, env_with_both, Some(&ring)).unwrap(),
        ResolvedMasterKey {
            key: "env-key".into(),
            source: "env:YAET_MASTER_KEY".into()
        }
    );
    let env_file_only = |name: &str| match name {
        "YAET_MASTER_KEY_FILE" => Some(key_file.to_string_lossy().to_string()),
        _ => None,
    };
    let resolved = resolve_master_key_with(None, env_file_only, Some(&ring)).unwrap();
    assert_eq!(resolved.key, "file-key", "one trailing CRLF is stripped");
    assert!(resolved.source.starts_with("file:"));
    assert_eq!(
        resolve_master_key_with(None, |_| None, Some(&ring)).unwrap(),
        ResolvedMasterKey {
            key: "keyring-key".into(),
            source: "keyring".into()
        }
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn master_key_missing_and_unreadable_file_are_loud() {
    let dir = temp_dir();
    let ring = Keyring::file_only(&dir, YaetEnv::Production);
    assert!(matches!(
        resolve_master_key_with(None, |_| None, Some(&ring)),
        Err(KeyringError::NoMasterKey)
    ));
    let missing = dir.join("nope").to_string_lossy().to_string();
    let err = resolve_master_key_with(
        None,
        |name| (name == "YAET_MASTER_KEY_FILE").then(|| missing.clone()),
        Some(&ring),
    )
    .unwrap_err();
    assert!(err.to_string().contains("Cannot read YAET_MASTER_KEY_FILE"));
    fs::remove_dir_all(dir).unwrap();
}
