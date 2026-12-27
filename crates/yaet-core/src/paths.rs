//! Configuration directory resolution for YAET v2.
//!
//! D5 keeps the v1 JSON schema but moves the user directory to `.yaet-v2`:
//!
//! - production: `~/.yaet-v2`
//! - development: `~/.yaet-v2-debug` (isolated from production data)
//! - e2e: `$YAET_HOME/.yaet-v2` (temp directory in tests)
//!
//! `YAET_HOME` overrides the base directory in every environment.

use std::path::{Path, PathBuf};

pub const PROD_DIR: &str = ".yaet-v2";
pub const DEV_DIR: &str = ".yaet-v2-debug";
pub const E2E_DIR: &str = ".yaet-v2";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YaetEnv {
    Production,
    Development,
    E2e,
}

impl YaetEnv {
    pub fn from_value(value: Option<&str>, debug_build: bool) -> Self {
        match value.map(|v| v.trim().to_ascii_lowercase()) {
            Some(v) if v == "e2e" || v == "test" => Self::E2e,
            Some(v) if v == "development" || v == "dev" || v == "debug" => Self::Development,
            Some(v) if v == "production" || v == "prod" => Self::Production,
            Some(_) => Self::Production,
            None if debug_build => Self::Development,
            None => Self::Production,
        }
    }

    pub fn detect() -> Self {
        let env = std::env::var("YAET_ENV").ok();
        Self::from_value(env.as_deref(), cfg!(debug_assertions))
    }

    pub fn dir_name(self) -> &'static str {
        match self {
            Self::Production => PROD_DIR,
            Self::Development => DEV_DIR,
            Self::E2e => E2E_DIR,
        }
    }
}

pub fn resolve_config_dir(base: &Path, env: YaetEnv) -> PathBuf {
    base.join(env.dir_name())
}

pub fn base_dir() -> PathBuf {
    match std::env::var_os("YAET_HOME") {
        Some(home) if !home.is_empty() => PathBuf::from(home),
        _ => dirs::home_dir().unwrap_or_else(|| PathBuf::from(".")),
    }
}

pub fn app_config_path() -> PathBuf {
    resolve_config_dir(&base_dir(), YaetEnv::detect())
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
