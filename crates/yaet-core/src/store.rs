//! Atomic JSON/text config store compatible with YAET v1's `ConfigService`.
//!
//! Load: discard stale `.tmp`, fall back to `.bak` when the main file is
//! missing or unreadable/unparsable, otherwise return the error without ever
//! rewriting the file. Save: write `.tmp`, rotate the previous content into
//! `.bak`, then rename atomically.

use std::fs;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;

pub const SETTINGS_JSON: &str = "settings.json";
pub const PROFILES_JSON: &str = "profiles.json";
pub const SECRETS_JSON: &str = "secrets.json";
pub const PROXIES_JSON: &str = "proxies.json";
pub const TUNNELS_JSON: &str = "tunnels.json";
pub const CLOUD_JSON: &str = "cloud.json";
pub const POLICY_JSON: &str = "policy.json";
pub const POLICY_GRANTS_JSON: &str = "policy.grants.json";
pub const MANIFEST_JSON: &str = "manifest.json";
pub const KEYRING_JSON: &str = ".keyring.json";
pub const KNOWN_HOSTS_FILE: &str = "known_hosts";

pub const CONFIG_SCHEMA_FIELD: &str = "schemaVersion";
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("failed to read {file}: {source}")]
    Read {
        file: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse {file}: {source}")]
    Parse {
        file: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("failed to serialize {file}: {source}")]
    Serialize {
        file: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("failed to write {file}: {source}")]
    Write {
        file: String,
        #[source]
        source: std::io::Error,
    },
}

#[derive(Debug, Clone)]
pub struct ConfigStore {
    config_dir: PathBuf,
}

impl ConfigStore {
    pub fn new(config_dir: impl Into<PathBuf>) -> Self {
        Self {
            config_dir: config_dir.into(),
        }
    }

    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    pub fn path_for(&self, file_name: &str) -> PathBuf {
        self.config_dir.join(file_name)
    }

    fn tmp_path(&self, file_name: &str) -> PathBuf {
        self.config_dir.join(format!("{file_name}.tmp"))
    }

    fn bak_path(&self, file_name: &str) -> PathBuf {
        self.config_dir.join(format!("{file_name}.bak"))
    }

    fn discard_stale_tmp(&self, file_name: &str) {
        let tmp = self.tmp_path(file_name);
        if tmp.exists() {
            let _ = fs::remove_file(tmp);
        }
    }

    fn read_candidate(&self, path: &Path, file_name: &str) -> Result<String, StoreError> {
        fs::read_to_string(path).map_err(|source| StoreError::Read {
            file: file_name.to_string(),
            source,
        })
    }

    fn parse_candidate(&self, raw: String, file_name: &str) -> Result<Value, StoreError> {
        serde_json::from_str(&raw).map_err(|source| StoreError::Parse {
            file: file_name.to_string(),
            source,
        })
    }

    /// Read raw text. Encrypted stores are opaque strings and never parsed.
    pub fn load_text(&self, file_name: &str) -> Result<Option<String>, StoreError> {
        self.discard_stale_tmp(file_name);
        let target = self.path_for(file_name);
        let bak = self.bak_path(file_name);

        if target.exists() {
            match self.read_candidate(&target, file_name) {
                Ok(raw) => return Ok(Some(raw)),
                Err(primary_err) => {
                    if bak.exists() {
                        return self.read_candidate(&bak, file_name).map(Some);
                    }
                    return Err(primary_err);
                }
            }
        }
        if bak.exists() {
            return self.read_candidate(&bak, file_name).map(Some);
        }
        Ok(None)
    }

    /// Read strict JSON, recovering from `.bak` if the main file is unreadable
    /// or unparsable. A missing file/backup yields `None`.
    pub fn load_json(&self, file_name: &str) -> Result<Option<Value>, StoreError> {
        self.discard_stale_tmp(file_name);
        let target = self.path_for(file_name);
        let bak = self.bak_path(file_name);

        if target.exists() {
            let attempt = self
                .read_candidate(&target, file_name)
                .and_then(|raw| self.parse_candidate(raw, file_name));
            match attempt {
                Ok(value) => return Ok(Some(value)),
                Err(primary_err) => {
                    if bak.exists() {
                        let raw = self.read_candidate(&bak, file_name)?;
                        return self.parse_candidate(raw, file_name).map(Some);
                    }
                    return Err(primary_err);
                }
            }
        }
        if bak.exists() {
            let raw = self.read_candidate(&bak, file_name)?;
            return self.parse_candidate(raw, file_name).map(Some);
        }
        Ok(None)
    }

    /// Strict default on missing/corrupt input; never rewrites the file.
    pub fn load_json_or_default(&self, file_name: &str, default: Value) -> Value {
        match self.load_json(file_name) {
            Ok(Some(value)) => value,
            Ok(None) | Err(_) => default,
        }
    }

    pub fn load_json_or_null(&self, file_name: &str) -> Value {
        self.load_json_or_default(file_name, Value::Null)
    }

    pub fn load_typed<T: DeserializeOwned>(
        &self,
        file_name: &str,
    ) -> Result<Option<T>, StoreError> {
        match self.load_json(file_name)? {
            Some(value) => {
                serde_json::from_value(value)
                    .map(Some)
                    .map_err(|source| StoreError::Parse {
                        file: file_name.to_string(),
                        source,
                    })
            }
            None => Ok(None),
        }
    }

    /// Write text atomically, keeping the previous content as `.bak`.
    pub fn save_text(&self, file_name: &str, payload: &str) -> Result<(), StoreError> {
        let target = self.path_for(file_name);
        let tmp = self.tmp_path(file_name);
        let bak = self.bak_path(file_name);

        let write_err = |source: std::io::Error| StoreError::Write {
            file: file_name.to_string(),
            source,
        };
        fs::create_dir_all(&self.config_dir).map_err(write_err)?;
        fs::write(&tmp, payload).map_err(write_err)?;
        if target.exists() {
            let _ = fs::copy(&target, &bak);
        }
        fs::rename(&tmp, &target).map_err(write_err)?;
        Ok(())
    }

    /// Write compact JSON (`JSON.stringify(data)` for encrypted payloads) or
    /// pretty 2-space JSON for plaintext config files.
    pub fn save_json(&self, file_name: &str, data: &Value) -> Result<(), StoreError> {
        let body = serde_json::to_string_pretty(data).map_err(|source| StoreError::Serialize {
            file: file_name.to_string(),
            source,
        })?;
        self.save_text(file_name, &body)
    }

    pub fn save_json_compact(&self, file_name: &str, data: &Value) -> Result<(), StoreError> {
        let body = serde_json::to_string(data).map_err(|source| StoreError::Serialize {
            file: file_name.to_string(),
            source,
        })?;
        self.save_text(file_name, &body)
    }

    pub fn save_typed<T: Serialize>(&self, file_name: &str, data: &T) -> Result<(), StoreError> {
        let body = serde_json::to_string_pretty(data).map_err(|source| StoreError::Serialize {
            file: file_name.to_string(),
            source,
        })?;
        self.save_text(file_name, &body)
    }

    /// Keep a pre-migration copy named `<file>.bak-schema-<from>`.
    pub fn backup_before_migration(
        &self,
        file_name: &str,
        from_version: u32,
    ) -> Result<Option<PathBuf>, StoreError> {
        let target = self.path_for(file_name);
        if !target.exists() {
            return Ok(None);
        }
        let bak = self
            .config_dir
            .join(format!("{file_name}.bak-schema-{from_version}"));
        fs::copy(&target, &bak).map_err(|source| StoreError::Write {
            file: file_name.to_string(),
            source,
        })?;
        Ok(Some(bak))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    #[test]
    fn save_is_atomic_and_keeps_previous_as_bak() {
        let dir = TempDir::new().unwrap();
        let store = ConfigStore::new(dir.path());
        store.save_json(SETTINGS_JSON, &json!({"v": 1})).unwrap();
        store.save_json(SETTINGS_JSON, &json!({"v": 2})).unwrap();

        let current: Value =
            serde_json::from_str(&fs::read_to_string(dir.path().join("settings.json")).unwrap())
                .unwrap();
        let backup: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join("settings.json.bak")).unwrap(),
        )
        .unwrap();
        assert_eq!(current, json!({"v": 2}));
        assert_eq!(backup, json!({"v": 1}));
        assert!(!dir.path().join("settings.json.tmp").exists());
    }

    #[test]
    fn corrupt_main_recovers_from_bak() {
        let dir = TempDir::new().unwrap();
        let store = ConfigStore::new(dir.path());
        store
            .save_json(SETTINGS_JSON, &json!({"good": true}))
            .unwrap();
        store
            .save_json(SETTINGS_JSON, &json!({"good": false}))
            .unwrap();
        fs::write(dir.path().join("settings.json"), "{\"broken\":").unwrap();
        assert_eq!(
            store.load_json(SETTINGS_JSON).unwrap().unwrap(),
            json!({"good": true})
        );
    }

    #[test]
    fn stale_tmp_is_dropped() {
        let dir = TempDir::new().unwrap();
        let store = ConfigStore::new(dir.path());
        store.save_json(SETTINGS_JSON, &json!({"v": 1})).unwrap();
        fs::write(dir.path().join("settings.json.tmp"), "half-written").unwrap();
        assert_eq!(
            store.load_json(SETTINGS_JSON).unwrap().unwrap(),
            json!({"v": 1})
        );
        assert!(!dir.path().join("settings.json.tmp").exists());
    }

    #[test]
    fn corrupt_without_backup_errors_and_never_overwrites() {
        let dir = TempDir::new().unwrap();
        let store = ConfigStore::new(dir.path());
        let original = "{\"broken\":";
        fs::write(dir.path().join("settings.json"), original).unwrap();
        assert!(matches!(
            store.load_json(SETTINGS_JSON),
            Err(StoreError::Parse { .. })
        ));
        assert_eq!(
            fs::read_to_string(dir.path().join("settings.json")).unwrap(),
            original
        );
        assert_eq!(
            store.load_json_or_default(SETTINGS_JSON, json!({"strict": true})),
            json!({"strict": true})
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("settings.json")).unwrap(),
            original
        );
    }

    #[test]
    fn encrypted_payloads_are_written_and_read_verbatim() {
        let dir = TempDir::new().unwrap();
        let store = ConfigStore::new(dir.path());
        store.save_text(PROFILES_JSON, "U2FsdGVkX1+opaque").unwrap();
        store.save_text(PROFILES_JSON, "U2FsdGVkX1+newer").unwrap();
        fs::write(dir.path().join("profiles.json"), "not-json-at-all").unwrap();
        assert_eq!(
            store.load_text(PROFILES_JSON).unwrap().as_deref(),
            Some("not-json-at-all")
        );
    }

    #[test]
    fn missing_file_and_backup_both_yield_none() {
        let dir = TempDir::new().unwrap();
        let store = ConfigStore::new(dir.path());
        assert!(store.load_json(SETTINGS_JSON).unwrap().is_none());
        assert!(store
            .load_json_or_default(SETTINGS_JSON, json!({}))
            .get("strict")
            .is_none());
    }
}
