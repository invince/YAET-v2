//! Plugin manifest parsing and canonical hashing.
//!
//! Mirrors v1 `runtime/core/manifestHash.js`: the manifest hash depends only on
//! content (keys sorted at every depth, `_hash`/`_hmac` excluded), so a hash
//! written at build time is verifiable at run time.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IpcChannels {
    #[serde(default)]
    pub send: Vec<String>,
    #[serde(default)]
    pub invoke: Vec<String>,
    #[serde(default)]
    pub on: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FrontendInfo {
    #[serde(default)]
    pub entry: String,
    #[serde(rename = "profileFormElement", default)]
    pub profile_form_element: String,
    #[serde(rename = "sessionElement", default)]
    pub session_element: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PluginManifest {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub category: String,
    #[serde(rename = "profileType", default)]
    pub profile_type: String,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(rename = "openNewTab", default)]
    pub open_new_tab: Option<bool>,
    #[serde(rename = "defaultPort", default)]
    pub default_port: Option<u32>,
    #[serde(rename = "expressPrefix", default)]
    pub express_prefix: Option<String>,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub backend: Option<BackendInfo>,
    #[serde(default)]
    pub frontend: FrontendInfo,
    #[serde(default)]
    pub ipc: IpcChannels,
    #[serde(rename = "supportedAuthTypes", default)]
    pub supported_auth_types: Vec<String>,
    #[serde(rename = "secretTypes", default)]
    pub secret_types: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BackendInfo {
    /// v2 sidecar executable, relative to the plugin directory, or `entry`.
    #[serde(default)]
    pub entry: Option<String>,
    #[serde(default)]
    pub arguments: Vec<String>,
}

impl PluginManifest {
    pub fn enabled_or_default(&self) -> bool {
        self.enabled.unwrap_or(true)
    }
}

/// Deterministic JSON: object keys sorted at every depth, `_hash`/`_hmac`
/// excluded, arrays kept in order. Matches v1 `stableStringify` byte for byte
/// (no whitespace), so the shipped `manifest-hashes.json` stays valid.
pub fn stable_stringify(value: &Value) -> Option<String> {
    match value {
        Value::Null => Some("null".into()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) => serde_json::to_string(s).ok(),
        Value::Array(items) => {
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                let encoded = stable_stringify(item).unwrap_or_else(|| "null".into());
                parts.push(encoded);
            }
            Some(format!("[{}]", parts.join(",")))
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            let mut parts = Vec::new();
            for (key, item) in sorted {
                if key == "_hash" || key == "_hmac" {
                    continue;
                }
                if item.is_null() {
                    // JSON.stringify keeps explicit nulls; only `undefined` drops.
                }
                if let Some(encoded) = stable_stringify(item) {
                    parts.push(format!("{}:{}", serde_json::to_string(key).unwrap(), encoded));
                }
            }
            Some(format!("{{{}}}", parts.join(",")))
        }
    }
}

/// SHA-256 of the canonical manifest form.
pub fn manifest_hash(manifest: &Value) -> String {
    let content = stable_stringify(manifest).unwrap_or_else(|| "{}".into());
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    hex(&hasher.finalize())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex(&hasher.finalize())
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn hash_ignores_key_order_at_every_depth() {
        let a = json!({"id": "x", "backend": {"entry": "a.js"}, "frontend": {"profileFormElement": "p"}});
        let b = json!({"frontend": {"profileFormElement": "p"}, "backend": {"entry": "a.js"}, "id": "x"});
        assert_eq!(manifest_hash(&a), manifest_hash(&b));
    }

    #[test]
    fn hash_changes_for_nested_fields() {
        let a = json!({"id": "x", "backend": {"entry": "a.js"}});
        let b = json!({"id": "x", "backend": {"entry": "b.js"}});
        assert_ne!(manifest_hash(&a), manifest_hash(&b));
    }

    #[test]
    fn hash_ignores_hash_and_hmac_fields() {
        let m = json!({"id": "x", "name": "X"});
        let with = json!({"id": "x", "name": "X", "_hash": "a", "_hmac": "b"});
        assert_eq!(manifest_hash(&m), manifest_hash(&with));
    }

    #[test]
    fn hash_keeps_array_order() {
        assert_ne!(
            manifest_hash(&json!({"tags": ["a", "b"]})),
            manifest_hash(&json!({"tags": ["b", "a"]}))
        );
    }
}
