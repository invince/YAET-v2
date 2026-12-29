//! One-way, non-destructive import of v1 config data into the v2 directory.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::paths::{base_dir, resolve_config_dir, YaetEnv};
use crate::store::{
    ConfigStore, CLOUD_JSON, KEYRING_JSON, KNOWN_HOSTS_FILE, MANIFEST_JSON, POLICY_GRANTS_JSON,
    POLICY_JSON, PROFILES_JSON, PROXIES_JSON, SECRETS_JSON, SETTINGS_JSON, TUNNELS_JSON,
};

pub const V1_ALLOWLIST: [&str; 11] = [
    PROFILES_JSON,
    SECRETS_JSON,
    SETTINGS_JSON,
    PROXIES_JSON,
    TUNNELS_JSON,
    CLOUD_JSON,
    POLICY_JSON,
    POLICY_GRANTS_JSON,
    KNOWN_HOSTS_FILE,
    MANIFEST_JSON,
    KEYRING_JSON,
];

fn is_plaintext_json(file_name: &str) -> bool {
    matches!(
        file_name,
        SETTINGS_JSON | POLICY_JSON | POLICY_GRANTS_JSON | MANIFEST_JSON | KEYRING_JSON
    )
}

fn is_private_file(file_name: &str) -> bool {
    matches!(file_name, KEYRING_JSON | KNOWN_HOSTS_FILE)
}

pub fn v1_dir_name(env: YaetEnv) -> &'static str {
    match env {
        YaetEnv::Production | YaetEnv::E2e => ".yaet",
        YaetEnv::Development => ".yaet-debug",
    }
}

pub fn resolve_v1_config_dir(base: &Path, env: YaetEnv) -> PathBuf {
    base.join(v1_dir_name(env))
}

pub fn v1_config_dir() -> PathBuf {
    resolve_v1_config_dir(&base_dir(), YaetEnv::detect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportStatus {
    Imported { bytes: usize, backed_up: bool },
    Missing,
    Invalid(String),
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportItem {
    pub file: String,
    pub status: ImportStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportReport {
    pub from: PathBuf,
    pub to: PathBuf,
    pub source_exists: bool,
    pub items: Vec<ImportItem>,
}

impl ImportReport {
    pub fn imported_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| matches!(i.status, ImportStatus::Imported { .. }))
            .count()
    }

    pub fn failures(&self) -> Vec<&ImportItem> {
        self.items
            .iter()
            .filter(|i| matches!(i.status, ImportStatus::Invalid(_) | ImportStatus::Failed(_)))
            .collect()
    }
}

fn set_private_permissions(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Copy allowlisted v1 files from `from_dir` into `to_dir`.
///
/// The source directory is only ever read. Destination files are written
/// atomically through `ConfigStore` (temp + rename) and any pre-existing target
/// is rotated to `.bak` first. Invalid plaintext JSON is reported and leaves
/// the destination untouched.
pub fn import_v1(from_dir: &Path, to_dir: &Path) -> ImportReport {
    let source_exists = from_dir.is_dir();
    let mut items = Vec::with_capacity(V1_ALLOWLIST.len());
    if !source_exists {
        return ImportReport {
            from: from_dir.to_path_buf(),
            to: to_dir.to_path_buf(),
            source_exists,
            items,
        };
    }

    let store = ConfigStore::new(to_dir);
    for file_name in V1_ALLOWLIST {
        let source = from_dir.join(file_name);
        if !source.exists() {
            items.push(ImportItem {
                file: file_name.to_string(),
                status: ImportStatus::Missing,
            });
            continue;
        }
        if !source.is_file() {
            items.push(ImportItem {
                file: file_name.to_string(),
                status: ImportStatus::Invalid("source is not a regular file".into()),
            });
            continue;
        }
        let raw = match fs::read_to_string(&source) {
            Ok(raw) => raw,
            Err(err) => {
                items.push(ImportItem {
                    file: file_name.to_string(),
                    status: ImportStatus::Failed(format!("cannot read source: {err}")),
                });
                continue;
            }
        };
        if is_plaintext_json(file_name) {
            if let Err(err) = serde_json::from_str::<Value>(&raw) {
                items.push(ImportItem {
                    file: file_name.to_string(),
                    status: ImportStatus::Invalid(format!("invalid JSON: {err}")),
                });
                continue;
            }
        }
        let target = to_dir.join(file_name);
        let existed = target.exists();
        if let Err(err) = store.save_text(file_name, &raw) {
            items.push(ImportItem {
                file: file_name.to_string(),
                status: ImportStatus::Failed(err.to_string()),
            });
            continue;
        }
        if is_private_file(file_name) {
            if let Err(err) = set_private_permissions(&target) {
                items.push(ImportItem {
                    file: file_name.to_string(),
                    status: ImportStatus::Failed(format!("cannot set permissions: {err}")),
                });
                continue;
            }
        }
        items.push(ImportItem {
            file: file_name.to_string(),
            status: ImportStatus::Imported {
                bytes: raw.len(),
                backed_up: existed,
            },
        });
    }

    ImportReport {
        from: from_dir.to_path_buf(),
        to: to_dir.to_path_buf(),
        source_exists,
        items,
    }
}

pub fn import_v1_for_env(base: &Path, env: YaetEnv) -> ImportReport {
    import_v1(
        &resolve_v1_config_dir(base, env),
        &resolve_config_dir(base, env),
    )
}

pub fn import_v1_defaults(env: YaetEnv) -> ImportReport {
    import_v1_for_env(&base_dir(), env)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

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
}
