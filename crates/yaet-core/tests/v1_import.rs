//! Unit tests moved out of src/ (layout: src source, tests tests).
use std::fs;
use std::path::Path;
use tempfile::TempDir;
use yaet_core::v1_import::*;

use yaet_core::*;


#[test]
fn v1_dir_names_match_v1_and_v2_dirs_stay_separate() {
    let base = Path::new("/tmp/base");
    assert_eq!(
        resolve_v1_config_dir(base, YaetEnv::Production),
        base.join(".yaet")
    );
    assert_eq!(
        resolve_v1_config_dir(base, YaetEnv::Development),
        base.join(".yaet-debug")
    );
    assert_eq!(
        resolve_v1_config_dir(base, YaetEnv::E2e),
        base.join(".yaet")
    );
    assert_ne!(
        resolve_v1_config_dir(base, YaetEnv::Production),
        resolve_config_dir(base, YaetEnv::Production)
    );
}

#[test]
fn missing_source_is_reported_not_created() {
    let temp = TempDir::new().unwrap();
    let from = temp.path().join(".yaet");
    let to = temp.path().join(".yaet-v2");
    let report = import_v1(&from, &to);
    assert!(!report.source_exists);
    assert!(report.items.is_empty());
    assert!(!to.exists());
}

#[test]
fn copies_allowlist_backs_up_target_and_leaves_source_untouched() {
    let temp = TempDir::new().unwrap();
    let from = temp.path().join(".yaet");
    let to = temp.path().join(".yaet-v2");
    fs::create_dir_all(&from).unwrap();
    fs::write(from.join(SETTINGS_JSON), "{\"theme\":\"old\"}").unwrap();
    fs::write(from.join(PROFILES_JSON), "v2:600000:opaque").unwrap();
    fs::create_dir_all(from.join("plugins")).unwrap();
    fs::write(from.join("plugins/keep.js"), "plugin").unwrap();
    fs::create_dir_all(&to).unwrap();
    fs::write(to.join(SETTINGS_JSON), "{\"theme\":\"existing\"}").unwrap();

    let before_source = fs::read_to_string(from.join(SETTINGS_JSON)).unwrap();
    let report = import_v1(&from, &to);
    assert!(report.source_exists);
    let settings = report
        .items
        .iter()
        .find(|i| i.file == SETTINGS_JSON)
        .unwrap();
    assert_eq!(
        settings.status,
        ImportStatus::Imported {
            bytes: before_source.len(),
            backed_up: true
        }
    );
    assert_eq!(
        fs::read_to_string(to.join(SETTINGS_JSON)).unwrap(),
        "{\"theme\":\"old\"}"
    );
    assert_eq!(
        fs::read_to_string(to.join("settings.json.bak")).unwrap(),
        "{\"theme\":\"existing\"}"
    );
    assert_eq!(
        fs::read_to_string(to.join(PROFILES_JSON)).unwrap(),
        "v2:600000:opaque"
    );
    assert!(!to.join("plugins").exists(), "plugins are not imported");
    assert_eq!(
        fs::read_to_string(from.join(SETTINGS_JSON)).unwrap(),
        before_source,
        "source remains untouched"
    );
    assert!(!to.join(SETTINGS_JSON).with_extension("json.tmp").exists());
}

#[test]
fn corrupt_plaintext_is_rejected_without_overwriting_target() {
    let temp = TempDir::new().unwrap();
    let from = temp.path().join(".yaet");
    let to = temp.path().join(".yaet-v2");
    fs::create_dir_all(&from).unwrap();
    fs::create_dir_all(&to).unwrap();
    fs::write(from.join(POLICY_JSON), "{broken").unwrap();
    fs::write(to.join(POLICY_JSON), "{\"good\":true}").unwrap();
    let report = import_v1(&from, &to);
    let item = report.items.iter().find(|i| i.file == POLICY_JSON).unwrap();
    assert!(matches!(item.status, ImportStatus::Invalid(_)));
    assert_eq!(
        fs::read_to_string(to.join(POLICY_JSON)).unwrap(),
        "{\"good\":true}"
    );
    assert!(!to.join("policy.json.bak").exists());
}

#[test]
fn private_files_get_0600_permissions() {
    let temp = TempDir::new().unwrap();
    let from = temp.path().join(".yaet");
    let to = temp.path().join(".yaet-v2");
    fs::create_dir_all(&from).unwrap();
    fs::write(from.join(KEYRING_JSON), "{\"svc\\u0000acct\":\"key\"}").unwrap();
    fs::write(
        from.join(KNOWN_HOSTS_FILE),
        "example.com ssh-ed25519 AAAA\n",
    )
    .unwrap();
    let report = import_v1(&from, &to);
    assert_eq!(report.imported_count(), 2);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in [KEYRING_JSON, KNOWN_HOSTS_FILE] {
            let mode = fs::metadata(to.join(name)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{name} mode");
        }
    }
}

#[test]
fn preview_reports_files_and_invalid_json_without_writing() {
    let temp = TempDir::new().unwrap();
    let from = temp.path().join(".yaet");
    let to = temp.path().join(".yaet-v2");
    fs::create_dir_all(&from).unwrap();
    fs::write(from.join(SETTINGS_JSON), "{not json").unwrap();
    fs::write(from.join(PROFILES_JSON), "v2:600000:opaque").unwrap();
    fs::write(from.join(SECRETS_JSON), "v2:600000:opaque").unwrap();

    let preview = preview_v1(&from, &to);
    assert!(preview.source_exists);
    assert_eq!(preview.importable_count(), 2);
    let settings = preview.items.iter().find(|i| i.file == SETTINGS_JSON).unwrap();
    assert!(settings.exists && !settings.valid);
    assert!(settings.reason.as_deref().unwrap().contains("invalid JSON"));
    assert!(!settings.target_exists);
    let profiles = preview.items.iter().find(|i| i.file == PROFILES_JSON).unwrap();
    assert!(profiles.exists && profiles.valid);
    let secrets = preview.items.iter().find(|i| i.file == SECRETS_JSON).unwrap();
    assert!(secrets.exists && secrets.valid);
    assert!(!to.exists(), "preview must not create the destination dir");
}

#[test]
fn preview_missing_source_is_empty() {
    let temp = TempDir::new().unwrap();
    let preview = preview_v1(&temp.path().join(".yaet"), &temp.path().join(".yaet-v2"));
    assert!(!preview.source_exists);
    assert!(preview.items.is_empty());
    assert_eq!(preview.importable_count(), 0);
}
