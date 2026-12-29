//! OS keyring access with a 0600 JSON fallback, compatible with YAET v1.
//!
//! Production reuses the v1 identity so migrated ciphertext keeps working
//! without re-entering the master key. Development and e2e use isolated
//! identities/directories so they can never touch production secrets.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::Value;
use yaet_core::YaetEnv;

pub const KEYRING_FILE: &str = ".keyring.json";

pub const PROD_SERVICE: &str = "io.github.invince.YAET";
pub const PROD_ACCOUNT: &str = "ac13ba1ac2f841d19a9f73bd8c335086";
pub const DEV_SERVICE: &str = "io.github.invince.YAET.v2.debug";
pub const DEV_ACCOUNT: &str = "local-v2-debug";
pub const E2E_SERVICE: &str = "io.github.invince.YAET.v2.e2e";
pub const E2E_ACCOUNT: &str = "local-v2-e2e";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyringIdentity {
    pub service: &'static str,
    pub account: &'static str,
}

pub fn identity_for(env: YaetEnv) -> KeyringIdentity {
    match env {
        YaetEnv::Production => KeyringIdentity {
            service: PROD_SERVICE,
            account: PROD_ACCOUNT,
        },
        YaetEnv::Development => KeyringIdentity {
            service: DEV_SERVICE,
            account: DEV_ACCOUNT,
        },
        YaetEnv::E2e => KeyringIdentity {
            service: E2E_SERVICE,
            account: E2E_ACCOUNT,
        },
    }
}

fn key_of(service: &str, account: &str) -> String {
    format!("{service}\0{account}")
}

#[derive(Debug, thiserror::Error)]
pub enum KeyringError {
    #[error("keyring I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("keyring JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("OS keyring error: {0}")]
    Os(String),
    #[error("Cannot read YAET_MASTER_KEY_FILE='{path}': {message}")]
    MasterKeyFile { path: String, message: String },
    #[error("No master key found. Pass --master-key <key> or set YAET_MASTER_KEY / YAET_MASTER_KEY_FILE.")]
    NoMasterKey,
}

pub fn keyring_file_path(config_dir: &Path) -> PathBuf {
    config_dir.join(KEYRING_FILE)
}

fn write_private_file(path: &Path, contents: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    {
        let mut options = fs::OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// 0600 JSON file keyed by `service\0account` — identical to v1's fallback.
#[derive(Debug, Clone)]
pub struct FileKeyring {
    path: PathBuf,
}

impl FileKeyring {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn for_config_dir(config_dir: &Path) -> Self {
        Self::new(keyring_file_path(config_dir))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read_map(&self) -> BTreeMap<String, Value> {
        fs::read_to_string(&self.path)
            .ok()
            .and_then(|raw| serde_json::from_str::<BTreeMap<String, Value>>(&raw).ok())
            .unwrap_or_default()
    }

    fn write_map(&self, map: &BTreeMap<String, Value>) -> Result<(), KeyringError> {
        let body = serde_json::to_string_pretty(map)?;
        write_private_file(&self.path, &body)?;
        Ok(())
    }

    pub fn get(&self, service: &str, account: &str) -> Option<String> {
        let map = self.read_map();
        map.get(&key_of(service, account))
            .and_then(Value::as_str)
            .map(str::to_string)
    }

    pub fn set(&self, service: &str, account: &str, password: &str) -> Result<(), KeyringError> {
        let mut map = self.read_map();
        map.insert(
            key_of(service, account),
            Value::String(password.to_string()),
        );
        self.write_map(&map)
    }

    pub fn delete(&self, service: &str, account: &str) -> Result<(), KeyringError> {
        let mut map = self.read_map();
        map.remove(&key_of(service, account));
        self.write_map(&map)
    }
}

/// Keyring facade: OS keyring first, then the 0600 file fallback.
///
/// E2e always uses the file backend only so tests never touch the user's
/// desktop keychain. Any OS keyring error silently falls through to the file.
#[derive(Debug, Clone)]
pub struct Keyring {
    config_dir: PathBuf,
    env: YaetEnv,
    use_os: bool,
}

impl Keyring {
    pub fn new(config_dir: impl Into<PathBuf>, env: YaetEnv) -> Self {
        Self {
            config_dir: config_dir.into(),
            env,
            use_os: env != YaetEnv::E2e,
        }
    }

    pub fn file_only(config_dir: impl Into<PathBuf>, env: YaetEnv) -> Self {
        Self {
            config_dir: config_dir.into(),
            env,
            use_os: false,
        }
    }

    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    pub fn env(&self) -> YaetEnv {
        self.env
    }

    pub fn file(&self) -> FileKeyring {
        FileKeyring::for_config_dir(&self.config_dir)
    }

    pub fn identity(&self) -> KeyringIdentity {
        identity_for(self.env)
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn os_get(service: &str, account: &str) -> Result<Option<String>, KeyringError> {
        let entry =
            keyring::Entry::new(service, account).map_err(|e| KeyringError::Os(e.to_string()))?;
        match entry.get_password() {
            Ok(password) => Ok(Some(password)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(KeyringError::Os(err.to_string())),
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    fn os_get(_service: &str, _account: &str) -> Result<Option<String>, KeyringError> {
        Err(KeyringError::Os("unsupported platform".into()))
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn os_set(service: &str, account: &str, password: &str) -> Result<(), KeyringError> {
        let entry =
            keyring::Entry::new(service, account).map_err(|e| KeyringError::Os(e.to_string()))?;
        entry
            .set_password(password)
            .map_err(|e| KeyringError::Os(e.to_string()))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    fn os_set(_service: &str, _account: &str, _password: &str) -> Result<(), KeyringError> {
        Err(KeyringError::Os("unsupported platform".into()))
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn os_delete(service: &str, account: &str) -> Result<(), KeyringError> {
        let entry =
            keyring::Entry::new(service, account).map_err(|e| KeyringError::Os(e.to_string()))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(KeyringError::Os(err.to_string())),
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    fn os_delete(_service: &str, _account: &str) -> Result<(), KeyringError> {
        Err(KeyringError::Os("unsupported platform".into()))
    }

    /// v1 Electron (`keytar`) stored Linux Secret Service items with attributes
    /// `service` + `account` (no `username`/`target`). The Rust `keyring` crate
    /// looks for `service` + `username`, so migrated v1 production keys need
    /// this dedicated lookup.
    #[cfg(target_os = "linux")]
    fn os_get_v1_keytar(service: &str, account: &str) -> Option<String> {
        let ss = dbus_secret_service::SecretService::connect(
            dbus_secret_service::EncryptionType::Plain,
        )
        .ok()?;
        let attrs = std::collections::HashMap::from([
            ("service", service),
            ("account", account),
        ]);
        let found = ss.search_items(attrs).ok()?;
        for item in found.unlocked.iter().chain(found.locked.iter()) {
            if item.get_secret().is_err() {
                let _ = item.unlock();
            }
            if let Ok(secret) = item.get_secret() {
                if let Ok(text) = String::from_utf8(secret) {
                    if !text.is_empty() {
                        return Some(text);
                    }
                }
            }
        }
        None
    }

    #[cfg(not(target_os = "linux"))]
    fn os_get_v1_keytar(_service: &str, _account: &str) -> Option<String> {
        None
    }

    pub fn get(&self, service: &str, account: &str) -> Result<Option<String>, KeyringError> {
        if self.use_os {
            match Self::os_get(service, account) {
                Ok(Some(value)) => return Ok(Some(value)),
                Ok(None) | Err(_) => {}
            }
            if let Some(value) = Self::os_get_v1_keytar(service, account) {
                return Ok(Some(value));
            }
        }
        Ok(self.file().get(service, account))
    }

    pub fn set(&self, service: &str, account: &str, password: &str) -> Result<(), KeyringError> {
        if self.use_os && Self::os_set(service, account, password).is_ok() {
            // Drop any older file fallback value so a later OS failure cannot
            // resurrect a stale master key.
            let _ = self.file().delete(service, account);
            return Ok(());
        }
        self.file().set(service, account, password)
    }

    pub fn delete(&self, service: &str, account: &str) -> Result<(), KeyringError> {
        if self.use_os {
            let _ = Self::os_delete(service, account);
        }
        self.file().delete(service, account)
    }

    pub fn get_master_key(&self) -> Result<Option<String>, KeyringError> {
        let identity = self.identity();
        self.get(identity.service, identity.account)
    }

    pub fn set_master_key(&self, password: &str) -> Result<(), KeyringError> {
        let identity = self.identity();
        self.set(identity.service, identity.account, password)
    }

    pub fn delete_master_key(&self) -> Result<(), KeyringError> {
        let identity = self.identity();
        self.delete(identity.service, identity.account)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedMasterKey {
    pub key: String,
    pub source: String,
}

fn read_key_file(path: &str) -> Result<String, KeyringError> {
    let raw = fs::read_to_string(path).map_err(|err| KeyringError::MasterKeyFile {
        path: path.to_string(),
        message: err.to_string(),
    })?;
    let mut value = raw.as_str();
    if let Some(stripped) = value.strip_suffix('\n') {
        value = stripped;
        if let Some(stripped) = value.strip_suffix('\r') {
            value = stripped;
        }
    }
    Ok(value.to_string())
}

/// Resolution order: explicit > `YAET_MASTER_KEY` > `YAET_MASTER_KEY_FILE` > keyring.
pub fn resolve_master_key_with<F>(
    explicit: Option<&str>,
    get_env: F,
    keyring: Option<&Keyring>,
) -> Result<ResolvedMasterKey, KeyringError>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(key) = explicit.filter(|k| !k.is_empty()) {
        return Ok(ResolvedMasterKey {
            key: key.to_string(),
            source: "explicit".into(),
        });
    }
    if let Some(key) = get_env("YAET_MASTER_KEY").filter(|k| !k.is_empty()) {
        return Ok(ResolvedMasterKey {
            key,
            source: "env:YAET_MASTER_KEY".into(),
        });
    }
    if let Some(path) = get_env("YAET_MASTER_KEY_FILE").filter(|p| !p.is_empty()) {
        let key = read_key_file(&path)?;
        return Ok(ResolvedMasterKey {
            key,
            source: format!("file:{path}"),
        });
    }
    if let Some(ring) = keyring {
        let identity = ring.identity();
        if let Ok(Some(key)) = ring.get(identity.service, identity.account) {
            if !key.is_empty() {
                return Ok(ResolvedMasterKey {
                    key,
                    source: "keyring".into(),
                });
            }
        }
    }
    Err(KeyringError::NoMasterKey)
}

pub fn resolve_master_key(
    explicit: Option<&str>,
    keyring: Option<&Keyring>,
) -> Result<ResolvedMasterKey, KeyringError> {
    resolve_master_key_with(explicit, |name| std::env::var(name).ok(), keyring)
}
