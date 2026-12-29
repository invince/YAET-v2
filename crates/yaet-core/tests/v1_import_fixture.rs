use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use tempfile::TempDir;
use yaet_cipher::{decrypt_string, rewrap_string};
use yaet_core::v1_import::V1_ALLOWLIST;
use yaet_core::{
    import_v1, import_v1_for_env, normalize_tunnel_rule, resolve_config_dir, resolve_v1_config_dir,
    HostKeyStatus, ImportStatus, KnownHosts, YaetEnv,
};

const KEY: &str = "fixture-master-key";

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../integration/fixtures/v1")
        .canonicalize()
        .expect("v1 fixture directory exists")
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let src = entry.path();
        let dst = to.join(entry.file_name());
        if src.is_dir() {
            copy_tree(&src, &dst);
        } else {
            fs::copy(&src, &dst).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&src).unwrap().permissions().mode() & 0o777;
                fs::set_permissions(&dst, fs::Permissions::from_mode(mode)).unwrap();
            }
        }
    }
}

fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_file() {
            out.insert(
                entry.file_name().to_string_lossy().to_string(),
                fs::read(&path).unwrap(),
            );
        }
    }
    out
}

#[test]
fn real_v1_fixture_imports_and_decrypts() {
    let temp = TempDir::new().unwrap();
    let from = temp.path().join(".yaet");
    let to = temp.path().join(".yaet-v2");
    copy_tree(&fixture_dir(), &from);
    fs::create_dir_all(&to).unwrap();
    fs::write(to.join("settings.json"), "{\"theme\":\"previous\"}").unwrap();
    let before = snapshot(&from);

    let report = import_v1(&from, &to);

    assert!(report.source_exists);
    assert_eq!(report.imported_count(), V1_ALLOWLIST.len());
    assert!(report.failures().is_empty());
    assert_eq!(snapshot(&from), before, "v1 source is never modified");

    let settings_item = report
        .items
        .iter()
        .find(|item| item.file == "settings.json")
        .unwrap();
    assert!(matches!(
        settings_item.status,
        ImportStatus::Imported {
            backed_up: true,
            ..
        }
    ));
    assert_eq!(
        fs::read_to_string(to.join("settings.json.bak")).unwrap(),
        "{\"theme\":\"previous\"}"
    );
    assert_eq!(
        fs::read_to_string(to.join("settings.json")).unwrap(),
        fs::read_to_string(from.join("settings.json")).unwrap()
    );
    for file in [
        "profiles.json",
        "secrets.json",
        "proxies.json",
        "tunnels.json",
        "cloud.json",
        "policy.json",
        "policy.grants.json",
        "manifest.json",
        "known_hosts",
        ".keyring.json",
    ] {
        assert_eq!(
            fs::read_to_string(to.join(file)).unwrap(),
            fs::read_to_string(from.join(file)).unwrap(),
            "{file} copied byte-for-byte"
        );
    }
    for entry in fs::read_dir(&to).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(!name.ends_with(".tmp"), "no temp files left: {name}");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in [".keyring.json", "known_hosts"] {
            let mode = fs::metadata(to.join(file)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{file} mode");
        }
    }

    // v0 legacy / v1 prefix / v2 envelope all decrypt with the v1 key.
    let profiles_raw = fs::read_to_string(to.join("profiles.json")).unwrap();
    let profiles_plain = decrypt_string(&profiles_raw, KEY).unwrap();
    assert!(!profiles_raw.starts_with("v1:") && !profiles_raw.starts_with("v2:"));
    let profiles: serde_json::Value = serde_json::from_str(&profiles_plain).unwrap();
    assert_eq!(profiles["schemaVersion"], 1);
    assert_eq!(profiles["profiles"][0]["profileType"], "SSH_TERMINAL");
    assert_eq!(
        profiles["profiles"][0]["profileData"]["SSH_TERMINAL"]["host"],
        "ssh.example.test"
    );

    let secrets_raw = fs::read_to_string(to.join("secrets.json")).unwrap();
    assert!(secrets_raw.starts_with("v2:"));
    let secrets: serde_json::Value =
        serde_json::from_str(&decrypt_string(&secrets_raw, KEY).unwrap()).unwrap();
    assert_eq!(secrets["secrets"][0]["login"], "fixture");
    assert_eq!(
        secrets["secrets"][0]["password"],
        "fixture-password-not-real"
    );

    let proxies_raw = fs::read_to_string(to.join("proxies.json")).unwrap();
    assert!(proxies_raw.starts_with("v1:"));
    let proxies: serde_json::Value =
        serde_json::from_str(&decrypt_string(&proxies_raw, KEY).unwrap()).unwrap();
    assert_eq!(proxies["proxies"][0]["type"], "SOCKS5");

    let cloud_raw = fs::read_to_string(to.join("cloud.json")).unwrap();
    assert!(cloud_raw.starts_with("v1:"));
    let cloud: serde_json::Value =
        serde_json::from_str(&decrypt_string(&cloud_raw, KEY).unwrap()).unwrap();
    assert_eq!(cloud["settings"]["enabled"], false);

    let tunnels_raw = fs::read_to_string(to.join("tunnels.json")).unwrap();
    let tunnels: serde_json::Value =
        serde_json::from_str(&decrypt_string(&tunnels_raw, KEY).unwrap()).unwrap();
    let tunnel = &tunnels["tunnels"][0];
    assert_eq!(tunnel["connection"]["profileId"], "fixture-profile-ssh");
    let rule = normalize_tunnel_rule(tunnel).unwrap();
    assert_eq!(rule.local_port, 15432);
    assert_eq!(rule.remote_host, "db.example.test");
    assert_eq!(rule.remote_port, 5432);

    // Rewrap the migrated v2 ciphertext for a new master key; payload bytes stay.
    let new_key = "fixture-new-master-key";
    let rewrapped = rewrap_string(&secrets_raw, KEY, new_key).unwrap();
    let before_parts: Vec<&str> = secrets_raw.split(':').collect();
    let after_parts: Vec<&str> = rewrapped.split(':').collect();
    assert_eq!(before_parts[5], after_parts[5]);
    assert_eq!(before_parts[6], after_parts[6]);
    assert_eq!(
        decrypt_string(&rewrapped, new_key).unwrap(),
        decrypt_string(&secrets_raw, KEY).unwrap()
    );
    assert_eq!(
        decrypt_string(&rewrapped, KEY).unwrap_err().code(),
        "CIPHER_INTEGRITY_FAILED"
    );

    // Known hosts fixture preserves comments/hashed/malformed lines and verifies entries.
    let kh = KnownHosts::new(&to);
    let lines = kh.load_lines().unwrap();
    assert_eq!(lines.iter().filter(|l| l.preserved).count(), 3);
    let key_a = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        b"fixture-host-key-material",
    );
    let key_b =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"different-key");
    assert_eq!(
        kh.verify("ssh.example.test", Some(22), "ssh-ed25519", &key_a)
            .unwrap(),
        HostKeyStatus::Match
    );
    assert_eq!(
        kh.verify("ssh.example.test", Some(22), "ssh-ed25519", &key_b)
            .unwrap(),
        HostKeyStatus::Changed
    );
}

#[test]
fn corrupt_v1_plaintext_does_not_overwrite_target() {
    let temp = TempDir::new().unwrap();
    let from = temp.path().join(".yaet");
    let to = temp.path().join(".yaet-v2");
    copy_tree(&fixture_dir(), &from);
    fs::write(from.join("policy.json"), "{broken-json").unwrap();
    fs::create_dir_all(&to).unwrap();
    fs::write(to.join("policy.json"), "{\"kept\":true}").unwrap();

    let report = import_v1(&from, &to);
    let item = report
        .items
        .iter()
        .find(|item| item.file == "policy.json")
        .unwrap();
    assert!(matches!(item.status, ImportStatus::Invalid(_)));
    assert_eq!(
        fs::read_to_string(to.join("policy.json")).unwrap(),
        "{\"kept\":true}"
    );
    assert!(!to.join("policy.json.bak").exists());

    // Other valid files still import; failures are reported.
    assert_eq!(report.failures().len(), 1);
    assert_eq!(report.imported_count(), V1_ALLOWLIST.len() - 1);
}

#[test]
fn import_for_env_keeps_production_and_development_isolated() {
    let temp = TempDir::new().unwrap();
    let base = temp.path();
    let v1_prod = resolve_v1_config_dir(base, YaetEnv::Production);
    let v1_dev = resolve_v1_config_dir(base, YaetEnv::Development);
    fs::create_dir_all(&v1_prod).unwrap();
    fs::create_dir_all(&v1_dev).unwrap();
    fs::write(v1_prod.join("settings.json"), "{\"env\":\"prod\"}").unwrap();
    fs::write(v1_dev.join("settings.json"), "{\"env\":\"dev\"}").unwrap();

    let prod = import_v1_for_env(base, YaetEnv::Production);
    assert!(prod.failures().is_empty());
    let dev = import_v1_for_env(base, YaetEnv::Development);
    assert!(dev.failures().is_empty());

    assert_eq!(
        fs::read_to_string(resolve_config_dir(base, YaetEnv::Production).join("settings.json"))
            .unwrap(),
        "{\"env\":\"prod\"}"
    );
    assert_eq!(
        fs::read_to_string(resolve_config_dir(base, YaetEnv::Development).join("settings.json"))
            .unwrap(),
        "{\"env\":\"dev\"}"
    );
}
