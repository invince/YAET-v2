//! Domain models mirroring the v1 JSON schema while preserving unknown fields.
//!
//! `#[serde(flatten)] extra` keeps fields written by newer/plugin builds so a
//! load/save cycle never silently drops data.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const LOCAL_TERMINAL: &str = "LOCAL_TERMINAL";
pub const SSH_TERMINAL: &str = "SSH_TERMINAL";
pub const CUSTOM_PROFILE: &str = "CUSTOM";

pub const CATEGORY_TERMINAL: &str = "TERMINAL";
pub const CATEGORY_REMOTE_DESKTOP: &str = "REMOTE_DESKTOP";
pub const CATEGORY_FILE_EXPLORER: &str = "FILE_EXPLORER";
pub const CATEGORY_CUSTOM: &str = "CUSTOM";

fn default_schema_version() -> u32 {
    1
}

fn default_revision() -> i64 {
    0
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn default_true() -> bool {
    true
}

fn default_icon() -> String {
    "terminal".into()
}

fn default_category() -> String {
    CATEGORY_TERMINAL.into()
}

fn default_profile_type() -> String {
    LOCAL_TERMINAL.into()
}

fn default_secret_type() -> String {
    "LOGIN_PASSWORD".into()
}

fn default_proxy_type() -> String {
    "HTTP".into()
}

fn default_proxy_port() -> u32 {
    8080
}

fn default_bind_host() -> String {
    "127.0.0.1".into()
}

fn default_remote_bind() -> String {
    "127.0.0.1".into()
}

fn default_tunnel_type() -> String {
    "local".into()
}

fn default_connection_mode() -> String {
    "profile".into()
}

/// Older v1 data can contain explicit `null` for optional string/bool fields
/// (the JS models tolerated it). Treat `null` like a missing field so migrated
/// `secrets.json` decrypts instead of failing the whole load.
fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + serde::Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn deserialize_null_true<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<bool>::deserialize(deserializer)?.unwrap_or(true))
}

fn deserialize_null_icon<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(default_icon))
}

fn deserialize_null_category<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(default_category))
}

fn deserialize_null_profile_type<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(default_profile_type))
}

fn deserialize_null_secret_type<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(default_secret_type))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub comment: String,
    #[serde(default = "default_icon", deserialize_with = "deserialize_null_icon")]
    pub icon: String,
    #[serde(default = "default_category", deserialize_with = "deserialize_null_category")]
    pub category: String,
    #[serde(default = "default_profile_type", deserialize_with = "deserialize_null_profile_type", rename = "profileType")]
    pub profile_type: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub group: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub tags: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default", rename = "proxyId")]
    pub proxy_id: String,
    #[serde(default, deserialize_with = "deserialize_null_default", rename = "favoritePaths")]
    pub favorite_paths: Vec<String>,
    #[serde(default = "default_true", deserialize_with = "deserialize_null_true", rename = "isNew")]
    pub is_new: bool,
    #[serde(default, deserialize_with = "deserialize_null_default", rename = "profileData")]
    pub profile_data: Map<String, Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            comment: String::new(),
            icon: default_icon(),
            category: default_category(),
            profile_type: default_profile_type(),
            group: String::new(),
            tags: Vec::new(),
            proxy_id: String::new(),
            favorite_paths: Vec::new(),
            is_new: true,
            profile_data: Map::new(),
            extra: Map::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfilesFile {
    #[serde(default = "default_revision")]
    pub revision: i64,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub profiles: Vec<Profile>,
    #[serde(default)]
    pub version: String,
    #[serde(default, rename = "compatibleVersion")]
    pub compatible_version: String,
    #[serde(default = "default_schema_version", rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Default for ProfilesFile {
    fn default() -> Self {
        Self {
            revision: now_millis(),
            profiles: Vec::new(),
            version: String::new(),
            compatible_version: String::new(),
            schema_version: 1,
            extra: Map::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Secret {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub icon: String,
    #[serde(default = "default_secret_type", deserialize_with = "deserialize_null_secret_type", rename = "secretType")]
    pub secret_type: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub login: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub password: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub key: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub passphrase: String,
    #[serde(default = "default_true", deserialize_with = "deserialize_null_true", rename = "isNew")]
    pub is_new: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Default for Secret {
    fn default() -> Self {
        Self {
            id: String::new(),
            icon: String::new(),
            secret_type: default_secret_type(),
            name: String::new(),
            login: String::new(),
            password: String::new(),
            key: String::new(),
            passphrase: String::new(),
            is_new: true,
            extra: Map::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretsFile {
    #[serde(default = "default_revision")]
    pub revision: i64,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub secrets: Vec<Secret>,
    #[serde(default)]
    pub version: String,
    #[serde(default, rename = "compatibleVersion")]
    pub compatible_version: String,
    #[serde(default = "default_schema_version", rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Default for SecretsFile {
    fn default() -> Self {
        Self {
            revision: now_millis(),
            secrets: Vec::new(),
            version: String::new(),
            compatible_version: String::new(),
            schema_version: 1,
            extra: Map::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proxy {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_proxy_type", rename = "type")]
    pub proxy_type: String,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_proxy_port")]
    pub port: u32,
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "secretId")]
    pub secret_id: Option<String>,
    #[serde(default = "default_true", rename = "isNew")]
    pub is_new: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Default for Proxy {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: "New Proxy".into(),
            proxy_type: default_proxy_type(),
            host: String::new(),
            port: default_proxy_port(),
            secret_id: None,
            is_new: true,
            extra: Map::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxiesFile {
    #[serde(default = "default_revision")]
    pub revision: i64,
    #[serde(default)]
    pub proxies: Vec<Proxy>,
    #[serde(default)]
    pub version: String,
    #[serde(default, rename = "compatibleVersion")]
    pub compatible_version: String,
    #[serde(default = "default_schema_version", rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Default for ProxiesFile {
    fn default() -> Self {
        Self {
            revision: now_millis(),
            proxies: Vec::new(),
            version: String::new(),
            compatible_version: String::new(),
            schema_version: 1,
            extra: Map::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TunnelConnection {
    #[serde(default = "default_connection_mode")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "profileId")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "authType")]
    pub auth_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "secretId")]
    pub secret_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "proxyId")]
    pub proxy_id: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl TunnelConnection {
    pub fn profile(profile_id: impl Into<String>) -> Self {
        Self {
            mode: "profile".into(),
            profile_id: Some(profile_id.into()),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tunnel {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_tunnel_type", rename = "type")]
    pub tunnel_type: String,
    #[serde(default = "default_bind_host", rename = "bindHost")]
    pub bind_host: String,
    #[serde(default, rename = "localPort")]
    pub local_port: u32,
    #[serde(default, rename = "remoteHost")]
    pub remote_host: String,
    #[serde(default, rename = "remotePort")]
    pub remote_port: u32,
    #[serde(default = "default_remote_bind", rename = "remoteBind")]
    pub remote_bind: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub connection: TunnelConnection,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Default for Tunnel {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            tunnel_type: default_tunnel_type(),
            bind_host: default_bind_host(),
            local_port: 0,
            remote_host: String::new(),
            remote_port: 0,
            remote_bind: default_remote_bind(),
            enabled: true,
            connection: TunnelConnection::default(),
            extra: Map::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelsFile {
    #[serde(default = "default_revision")]
    pub revision: i64,
    #[serde(default)]
    pub tunnels: Vec<Tunnel>,
    #[serde(default)]
    pub version: String,
    #[serde(default, rename = "compatibleVersion")]
    pub compatible_version: String,
    #[serde(default = "default_schema_version", rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Default for TunnelsFile {
    fn default() -> Self {
        Self {
            revision: now_millis(),
            tunnels: Vec::new(),
            version: String::new(),
            compatible_version: String::new(),
            schema_version: 1,
            extra: Map::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn profile_deserializes_v1_shape_with_defaults_and_extra_fields() {
        let raw = json!({
            "id": "p1",
            "name": "host",
            "profileType": "SSH_TERMINAL",
            "tags": ["prod"],
            "profileData": {"SSH_TERMINAL": {"host": "example.com"}},
            "futureField": 42
        });
        let profile: Profile = serde_json::from_value(raw).unwrap();
        assert_eq!(profile.id, "p1");
        assert_eq!(profile.category, "TERMINAL");
        assert_eq!(profile.is_new, true, "missing isNew defaults true");
        assert_eq!(profile.extra.get("futureField"), Some(&json!(42)));
        let out = serde_json::to_value(&profile).unwrap();
        assert_eq!(out.get("futureField"), Some(&json!(42)));
        assert_eq!(out.get("profileType"), Some(&json!("SSH_TERMINAL")));
    }

    #[test]
    fn containers_normalize_missing_list_and_schema_version() {
        let profiles: ProfilesFile = serde_json::from_value(json!({"revision": 5})).unwrap();
        assert_eq!(profiles.revision, 5);
        assert!(profiles.profiles.is_empty());
        assert_eq!(profiles.schema_version, 1);
        let out = serde_json::to_value(&profiles).unwrap();
        assert_eq!(out["schemaVersion"], json!(1));
        assert_eq!(out["profiles"], json!([]));
    }

    #[test]
    fn null_fields_from_v1_secrets_and_profiles_use_defaults() {
        let secret: Secret = serde_json::from_value(json!({
            "id": "s1", "secretType": "LOGIN_PASSWORD", "name": "root",
            "login": null, "password": null, "key": null, "passphrase": null, "isNew": null
        }))
        .unwrap();
        assert_eq!(secret.login, "");
        assert_eq!(secret.password, "");
        assert_eq!(secret.key, "");
        assert_eq!(secret.passphrase, "");
        assert!(secret.is_new);
        let out = serde_json::to_value(&secret).unwrap();
        assert_eq!(out["key"], json!(""));

        let profile: Profile = serde_json::from_value(json!({
            "id": "p1", "name": null, "icon": null, "category": null,
            "profileType": null, "proxyId": null, "tags": null,
            "favoritePaths": null, "isNew": null, "profileData": null
        }))
        .unwrap();
        assert_eq!(profile.name, "");
        assert_eq!(profile.icon, "terminal");
        assert_eq!(profile.category, "TERMINAL");
        assert_eq!(profile.profile_type, "LOCAL_TERMINAL");
        assert!(profile.is_new);
        assert!(profile.profile_data.is_empty());
    }

    #[test]
    fn secret_proxy_and_tunnel_round_trip_expected_keys() {
        let secret: Secret = serde_json::from_value(json!({
            "id": "s1", "secretType": "SSH_KEY", "login": "root", "key": "k"
        }))
        .unwrap();
        assert_eq!(secret.secret_type, "SSH_KEY");
        assert_eq!(secret.is_new, true);
        assert_eq!(
            serde_json::to_value(&secret).unwrap()["secretType"],
            "SSH_KEY"
        );

        let proxy: Proxy = serde_json::from_value(json!({
            "id": "x1", "name": "p", "type": "SOCKS5", "host": "127.0.0.1", "port": 1080
        }))
        .unwrap();
        assert_eq!(proxy.proxy_type, "SOCKS5");
        assert_eq!(proxy.secret_id, None);
        assert!(serde_json::to_value(&proxy)
            .unwrap()
            .get("secretId")
            .is_none());

        let tunnel: Tunnel = serde_json::from_value(json!({
            "id": "t1", "name": "db", "type": "local", "localPort": 5432,
            "remoteHost": "db.internal", "remotePort": 5432,
            "connection": {"mode": "profile", "profileId": "p1"},
            "unknownTunnelField": true
        }))
        .unwrap();
        assert_eq!(tunnel.bind_host, "127.0.0.1");
        assert_eq!(tunnel.connection.profile_id.as_deref(), Some("p1"));
        let out = serde_json::to_value(&tunnel).unwrap();
        assert_eq!(out["localPort"], json!(5432));
        assert_eq!(out["unknownTunnelField"], json!(true));
        assert_eq!(out["connection"]["profileId"], json!("p1"));
    }
}
