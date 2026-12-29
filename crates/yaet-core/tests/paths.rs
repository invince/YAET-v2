//! Unit tests moved out of src/ (layout: src source, tests tests).
use yaet_core::paths::*;
use std::path::{Path, PathBuf};

use yaet_core::*;


#[test]
fn production_uses_yaet_v2() {
    let base = Path::new("/tmp/base");
    assert_eq!(
        resolve_config_dir(base, YaetEnv::Production),
        PathBuf::from("/tmp/base/.yaet-v2")
    );
}

#[test]
fn development_is_isolated_from_production() {
    let base = Path::new("/tmp/base");
    let dev = resolve_config_dir(base, YaetEnv::Development);
    let prod = resolve_config_dir(base, YaetEnv::Production);
    assert_eq!(dev, PathBuf::from("/tmp/base/.yaet-v2-debug"));
    assert_ne!(dev, prod);
}

#[test]
fn e2e_uses_yaet_v2_under_home() {
    let base = Path::new("/tmp/e2e");
    assert_eq!(
        resolve_config_dir(base, YaetEnv::E2e),
        PathBuf::from("/tmp/e2e/.yaet-v2")
    );
}

#[test]
fn env_value_parsing() {
    assert_eq!(YaetEnv::from_value(Some("e2e"), true), YaetEnv::E2e);
    assert_eq!(
        YaetEnv::from_value(Some("development"), false),
        YaetEnv::Development
    );
    assert_eq!(
        YaetEnv::from_value(Some("production"), true),
        YaetEnv::Production
    );
    assert_eq!(YaetEnv::from_value(None, true), YaetEnv::Development);
    assert_eq!(YaetEnv::from_value(None, false), YaetEnv::Production);
    assert_eq!(
        YaetEnv::from_value(Some("unknown"), true),
        YaetEnv::Production
    );
}
