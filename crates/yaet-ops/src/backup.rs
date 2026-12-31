//! Encrypted settings backup archive (v1 `runtime/services/backupArchive.js`).
//!
//! The stores are ciphertext on disk (master-key envelope), so the archive is
//! just those files inside a zip: no plaintext leaves the machine, and a
//! restore is only useful with the same master key. Path traversal is rejected
//! (only bare allowed store names are written back), and an existing file is
//! copied to `restore-backup-<stamp>/` before being replaced.

use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::Path;

use serde_json::Value;

use yaet_core::store::{
    PROFILES_JSON, PROXIES_JSON, SECRETS_JSON, SETTINGS_JSON, TUNNELS_JSON,
};

pub const MAX_ENTRY_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_TOTAL_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 20;

/// Sync item name -> local JSON file. Deliberately excludes `policy.json` /
/// `policy.grants.json` (machine-local by rule) and `known_hosts`.
pub fn item_file(item: &str) -> Option<&'static str> {
    match item.trim().to_ascii_lowercase().as_str() {
        "setting" | "settings" => Some(SETTINGS_JSON),
        "profile" | "profiles" => Some(PROFILES_JSON),
        "secret" | "secrets" => Some(SECRETS_JSON),
        "proxy" | "proxies" => Some(PROXIES_JSON),
        "tunnel" | "tunnels" => Some(TUNNELS_JSON),
        _ => None,
    }
}

fn allowed_names() -> [&'static str; 5] {
    [
        SETTINGS_JSON,
        PROFILES_JSON,
        SECRETS_JSON,
        PROXIES_JSON,
        TUNNELS_JSON,
    ]
}

fn stamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!(
        "{year:04}{m:02}{d:02}-{:02}{:02}{:02}",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

pub fn collect_files(config_dir: &Path, items: &[String]) -> Vec<(String, Vec<u8>)> {
    let mut wanted: Vec<&'static str> = Vec::new();
    for item in items {
        if let Some(file) = item_file(item) {
            if !wanted.contains(&file) {
                wanted.push(file);
            }
        }
    }
    let mut entries = Vec::new();
    for name in wanted {
        let path = config_dir.join(name);
        if let Ok(data) = fs::read(&path) {
            entries.push((name.to_string(), data));
        }
    }
    entries
}

pub fn build_archive(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>, String> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut cursor);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in entries {
            zip.start_file(name, options).map_err(|e| e.to_string())?;
            zip.write_all(data).map_err(|e| e.to_string())?;
        }
        zip.finish().map_err(|e| e.to_string())?;
    }
    Ok(cursor.into_inner())
}

#[derive(Debug, Default)]
pub struct RestoreResult {
    pub restored: Vec<String>,
    pub skipped: Vec<String>,
    pub backup_dir: Option<String>,
}

pub fn restore_archive(buffer: &[u8], config_dir: &Path) -> Result<RestoreResult, String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(buffer)).map_err(|e| e.to_string())?;
    let allowed = allowed_names();
    let backup_dir = config_dir.join(format!("restore-backup-{}", stamp()));
    let mut result = RestoreResult::default();
    let mut total: usize = 0;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| e.to_string())?;
        let name = entry.name().map_err(|e| e.to_string())?.to_string();
        if entry.is_dir() {
            continue;
        }
        if result.restored.len() + result.skipped.len() >= MAX_ENTRIES {
            result.skipped.push(name);
            continue;
        }
        let base = Path::new(&name)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        // Only bare store names; `../../x.json` or `sub/x.json` are skipped.
        if name != base || !allowed.contains(&base.as_str()) {
            result.skipped.push(name);
            continue;
        }
        let mut data = Vec::new();
        entry.read_to_end(&mut data).map_err(|e| e.to_string())?;
        if data.len() > MAX_ENTRY_BYTES || total + data.len() > MAX_TOTAL_BYTES {
            result.skipped.push(name);
            continue;
        }
        total += data.len();
        let target = config_dir.join(&base);
        if target.exists() {
            fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;
            fs::copy(&target, backup_dir.join(&base)).map_err(|e| e.to_string())?;
        }
        fs::create_dir_all(config_dir).map_err(|e| e.to_string())?;
        fs::write(&target, &data).map_err(|e| e.to_string())?;
        result.restored.push(base);
    }
    if backup_dir.exists() {
        result.backup_dir = Some(backup_dir.to_string_lossy().into_owned());
    }
    Ok(result)
}

/// Response shape shared with the renderer (`CloudResponse`).
pub fn response_ok(ok: Vec<String>, ko: Vec<String>) -> Value {
    serde_json::json!({"succeed": ko.is_empty(), "ok": ok, "ko": ko})
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn collect_and_restore_roundtrip_with_backup() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config");
        fs::create_dir_all(&config).unwrap();
        fs::write(config.join("settings.json"), r#"{"v":1}"#).unwrap();
        fs::write(config.join("profiles.json"), r#"{"p":1}"#).unwrap();

        let entries = collect_files(&config, &["Setting".into(), "Profile".into()]);
        assert_eq!(entries.len(), 2);
        let archive = build_archive(&entries).unwrap();

        // Change the local files, then restore from the archive.
        fs::write(config.join("settings.json"), r#"{"v":2}"#).unwrap();
        let res = restore_archive(&archive, &config).unwrap();
        assert_eq!(res.restored.len(), 2);
        assert!(res.skipped.is_empty());
        assert!(res.backup_dir.is_some());
        assert_eq!(
            fs::read_to_string(config.join("settings.json")).unwrap(),
            r#"{"v":1}"#
        );
        // Previous content is preserved in the backup dir.
        let backup = res.backup_dir.unwrap();
        assert_eq!(
            fs::read_to_string(Path::new(&backup).join("settings.json")).unwrap(),
            r#"{"v":2}"#
        );
    }

    #[test]
    fn restore_skips_traversal_and_unknown_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config");
        fs::create_dir_all(&config).unwrap();
        let archive = build_archive(&[
            ("../evil.json".into(), b"x".to_vec()),
            ("sub/settings.json".into(), b"y".to_vec()),
            ("policy.json".into(), b"z".to_vec()),
            ("settings.json".into(), b"ok".to_vec()),
        ])
        .unwrap();
        let res = restore_archive(&archive, &config).unwrap();
        assert_eq!(res.restored, vec!["settings.json"]);
        assert_eq!(res.skipped.len(), 3);
        assert!(!config.join("evil.json").exists());
        assert!(!config.join("policy.json").exists());
    }

    #[test]
    fn response_shape_matches_renderer() {
        let value = response_ok(vec!["+settings.json".into()], vec![]);
        assert_eq!(value, json!({"succeed": true, "ok": ["+settings.json"], "ko": []}));
    }
}
