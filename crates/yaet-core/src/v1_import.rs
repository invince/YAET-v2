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

/// A read-only preview of what `import_v1` would copy. Never writes to the
/// source or destination directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportPreviewItem {
    pub file: String,
    pub exists: bool,
    pub valid: bool,
    pub reason: Option<String>,
    pub target_exists: bool,
    pub bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportPreview {
    pub from: PathBuf,
    pub to: PathBuf,
    pub source_exists: bool,
    pub items: Vec<ImportPreviewItem>,
}

impl ImportPreview {
    pub fn importable_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.exists && i.valid)
            .count()
    }
}

pub fn preview_v1(from_dir: &Path, to_dir: &Path) -> ImportPreview {
    let source_exists = from_dir.is_dir();
    let mut items = Vec::with_capacity(V1_ALLOWLIST.len());
    if !source_exists {
        return ImportPreview {
            from: from_dir.to_path_buf(),
            to: to_dir.to_path_buf(),
            source_exists,
            items,
        };
    }
    for file_name in V1_ALLOWLIST {
        let source = from_dir.join(file_name);
        let target = to_dir.join(file_name);
        if !source.exists() {
            items.push(ImportPreviewItem {
                file: file_name.to_string(),
                exists: false,
                valid: false,
                reason: None,
                target_exists: target.exists(),
                bytes: 0,
            });
            continue;
        }
        if !source.is_file() {
            items.push(ImportPreviewItem {
                file: file_name.to_string(),
                exists: true,
                valid: false,
                reason: Some("source is not a regular file".into()),
                target_exists: target.exists(),
                bytes: 0,
            });
            continue;
        }
        match fs::read_to_string(&source) {
            Ok(raw) => {
                let mut valid = true;
                let mut reason = None;
                if is_plaintext_json(file_name) {
                    if let Err(err) = serde_json::from_str::<Value>(&raw) {
                        valid = false;
                        reason = Some(format!("invalid JSON: {err}"));
                    }
                }
                items.push(ImportPreviewItem {
                    file: file_name.to_string(),
                    exists: true,
                    valid,
                    reason,
                    target_exists: target.exists(),
                    bytes: raw.len(),
                });
            }
            Err(err) => items.push(ImportPreviewItem {
                file: file_name.to_string(),
                exists: true,
                valid: false,
                reason: Some(format!("cannot read source: {err}")),
                target_exists: target.exists(),
                bytes: 0,
            }),
        }
    }
    ImportPreview {
        from: from_dir.to_path_buf(),
        to: to_dir.to_path_buf(),
        source_exists,
        items,
    }
}

pub fn preview_v1_for_env(base: &Path, env: YaetEnv) -> ImportPreview {
    preview_v1(
        &resolve_v1_config_dir(base, env),
        &resolve_config_dir(base, env),
    )
}

pub fn preview_v1_defaults(env: YaetEnv) -> ImportPreview {
    preview_v1_for_env(&base_dir(), env)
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
