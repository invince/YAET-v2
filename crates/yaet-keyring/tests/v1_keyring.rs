use std::fs;
use std::path::{Path, PathBuf};

use tempfile::TempDir;
use yaet_cipher::decrypt_string;
use yaet_core::{import_v1, YaetEnv};
use yaet_keyring::{resolve_master_key_with, Keyring};

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../integration/fixtures/v1")
        .canonicalize()
        .expect("v1 fixture directory exists")
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
    }
}

#[test]
fn imported_v1_keyring_file_serves_production_master_key_and_dev_is_isolated() {
    let temp = TempDir::new().unwrap();
    let from = temp.path().join(".yaet");
    let to = temp.path().join(".yaet-v2");
    copy_dir(&fixture_dir(), &from);

    let report = import_v1(&from, &to);
    assert!(report.failures().is_empty());
    assert!(report.imported_count() > 0);

    let prod = Keyring::file_only(&to, YaetEnv::Production);
    assert_eq!(
        prod.get_master_key().unwrap().as_deref(),
        Some("fixture-master-key")
    );
    let resolved = resolve_master_key_with(None, |_| None, Some(&prod)).unwrap();
    assert_eq!(resolved.key, "fixture-master-key");
    assert_eq!(resolved.source, "keyring");

    // The v1 debug identity in the fixture is NOT the v2 debug identity.
    let dev = Keyring::file_only(&to, YaetEnv::Development);
    assert_eq!(dev.get_master_key().unwrap(), None);
    assert_eq!(
        dev.file()
            .get("io.github.invince.YAET.v2.debug", "local-v2-debug"),
        None
    );
    let e2e = Keyring::new(&to, YaetEnv::E2e);
    assert_eq!(e2e.get_master_key().unwrap(), None);
    assert!(
        resolve_master_key_with(None, |_| None, Some(&dev)).is_err(),
        "dev cannot fall back to the v1 debug key"
    );

    // The imported ciphertext decrypts with the key resolved from the
    // migrated `.keyring.json` fallback.
    let secrets_raw = fs::read_to_string(to.join("secrets.json")).unwrap();
    let secrets_plain = decrypt_string(&secrets_raw, &resolved.key).unwrap();
    let secrets: serde_json::Value = serde_json::from_str(&secrets_plain).unwrap();
    assert_eq!(secrets["secrets"][0]["login"], "fixture");
    assert_eq!(
        secrets["secrets"][0]["password"],
        "fixture-password-not-real"
    );
}
