//! Unit tests moved out of src/ (layout: src source, tests tests).
use serde_json::Value;
use serde_json::json;
use std::fs;
use yaet_core::store::*;
use tempfile::TempDir;

use yaet_core::*;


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
