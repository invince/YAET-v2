//! Schema version stamping and the v1 container-container normalization chain.

use serde_json::{Map, Value};

use crate::store::{
    CONFIG_SCHEMA_FIELD, CONFIG_SCHEMA_VERSION, PROFILES_JSON, PROXIES_JSON, SECRETS_JSON,
    TUNNELS_JSON,
};

fn container_field(file_name: &str) -> Option<&'static str> {
    match file_name {
        PROFILES_JSON => Some("profiles"),
        SECRETS_JSON => Some("secrets"),
        PROXIES_JSON => Some("proxies"),
        TUNNELS_JSON => Some("tunnels"),
        _ => None,
    }
}

pub fn read_schema_version(data: &Value) -> u32 {
    data.as_object()
        .and_then(|obj| obj.get(CONFIG_SCHEMA_FIELD))
        .and_then(|v| match v {
            Value::Number(n) => n.as_f64(),
            Value::String(s) => s.trim().parse::<f64>().ok(),
            _ => None,
        })
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(|v| v.floor() as u32)
        .unwrap_or(0)
}

pub fn stamp_schema_version(data: &mut Value, version: u32) {
    let current = read_schema_version(data);
    if let Some(obj) = data.as_object_mut() {
        if current < version {
            obj.insert(
                CONFIG_SCHEMA_FIELD.to_string(),
                Value::Number(version.into()),
            );
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MigrationOutcome {
    pub data: Value,
    pub applied: Vec<u32>,
    pub from: u32,
    pub to: u32,
}

/// Apply the v1 migration chain to an in-memory payload (never touches disk).
pub fn migrate(file_name: &str, data: &Value, target_version: u32) -> MigrationOutcome {
    let from = read_schema_version(data);
    let mut current = data.as_object().cloned().unwrap_or_else(Map::new);
    let mut applied = Vec::new();

    if from < 1 && target_version >= 1 {
        if let Some(field) = container_field(file_name) {
            if !current.contains_key(field) {
                current.insert(field.to_string(), Value::Array(Vec::new()));
            }
        }
        current.insert(CONFIG_SCHEMA_FIELD.to_string(), Value::Number(1.into()));
        applied.push(1);
    }

    if from == 0 && applied.is_empty() && target_version > 0 {
        current.insert(
            CONFIG_SCHEMA_FIELD.to_string(),
            Value::Number(target_version.into()),
        );
        applied.push(target_version);
    }

    let data = Value::Object(current);
    let to = read_schema_version(&data);
    MigrationOutcome {
        data,
        applied,
        from,
        to,
    }
}

pub fn migrate_default(file_name: &str, data: &Value) -> MigrationOutcome {
    migrate(file_name, data, CONFIG_SCHEMA_VERSION)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn normalizes_missing_container_and_stamps_version() {
        let outcome = migrate_default(PROFILES_JSON, &json!({"profiles": null}));
        assert_eq!(outcome.data["profiles"], Value::Null);
        assert_eq!(outcome.data["schemaVersion"], json!(1));
        assert_eq!(outcome.from, 0);
        assert_eq!(outcome.to, 1);
        assert_eq!(outcome.applied, vec![1]);

        let outcome = migrate_default(PROXIES_JSON, &json!({"revision": 1}));
        assert_eq!(outcome.data["proxies"], json!([]));
        assert_eq!(outcome.data["schemaVersion"], json!(1));
    }

    #[test]
    fn stamps_plain_files_without_adding_container() {
        let outcome = migrate_default("settings.json", &json!({"theme": "dark"}));
        assert_eq!(outcome.data["schemaVersion"], json!(1));
        assert!(outcome.data.get("profiles").is_none());
        assert_eq!(outcome.applied, vec![1]);
    }

    #[test]
    fn already_migrated_is_noop() {
        let input = json!({"schemaVersion": 1, "profiles": []});
        let outcome = migrate_default(PROFILES_JSON, &input);
        assert_eq!(outcome.data, input);
        assert!(outcome.applied.is_empty());
        assert_eq!(outcome.from, 1);
        assert_eq!(outcome.to, 1);
    }
}
