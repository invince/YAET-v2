//! Unit tests moved out of src/ (layout: src source, tests tests).
use serde_json::Value;
use yaet_core::migrate::*;

use yaet_core::*;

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
