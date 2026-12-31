//! Tauri adapters for cloud sync and settings backup (logic in `yaet_ops`).

use serde_json::Value;

use yaet_ops::backup as ops_backup;
use yaet_ops::cloud as ops_cloud;

fn config_dir() -> std::path::PathBuf {
    yaet_core::app_config_path()
}

fn master_key() -> Option<String> {
    let env = yaet_core::YaetEnv::detect();
    let dir = config_dir();
    let keyring = yaet_keyring::Keyring::new(&dir, env);
    yaet_keyring::resolve_master_key(None, Some(&keyring))
        .ok()
        .map(|r| r.key)
        .filter(|k| !k.is_empty())
}

/// Build a `CloudConfig` from the decrypted settings object the renderer sends
/// (`{data: cloud, strategy}`). A `secretId` is resolved from the encrypted
/// secrets store server-side so the renderer never has to send credentials.
fn cloud_config_from_payload(payload: &Value) -> Result<ops_cloud::CloudConfig, String> {
    let data = payload
        .get("data")
        .ok_or_else(|| "no cloud setting found".to_string())?;
    let mut config = ops_cloud::CloudConfig::from_value(data);
    if config.url.trim().is_empty() {
        return Err("no cloud setting found".into());
    }
    let key = master_key();
    if config.login.is_empty() && config.password.is_empty() {
        if let Some(secret_id) = data.get("secretId").and_then(Value::as_str) {
            if !secret_id.is_empty() {
                if let Some(key) = key.as_deref() {
                    if let Ok(raw) = std::fs::read_to_string(config_dir().join(yaet_core::SECRETS_JSON)) {
                        if let Ok(plain) = yaet_cipher::decrypt_string(raw.trim(), key) {
                            if let Ok(secrets) = serde_json::from_str::<Value>(&plain) {
                                let cloud_value = serde_json::json!({"secretId": secret_id});
                                if let Some((login, password)) =
                                    ops_cloud::credential_from_secret(&cloud_value, Some(&secrets))
                                {
                                    config = config.with_credentials(login, password);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if let (Some(key), Some(proxy_id)) = (key.as_deref(), config.proxy_id.as_deref()) {
        if let Some(proxy_url) = ops_cloud::resolve_proxy_url(&config_dir(), key, proxy_id) {
            config = config.with_proxy_url(proxy_url);
        }
    }
    Ok(config)
}

pub fn upload(payload: Value) -> Value {
    let strategy = payload
        .get("strategy")
        .and_then(Value::as_str)
        .map(str::to_string);
    match cloud_config_from_payload(&payload) {
        Ok(config) => serde_json::to_value(ops_cloud::upload(
            &config,
            &config_dir(),
            strategy.as_deref(),
        ))
        .unwrap_or_else(|e| serde_json::json!({"succeed": false, "ok": [], "ko": [e.to_string()]})),
        Err(msg) => serde_json::json!({"succeed": false, "ok": [], "ko": [msg]}),
    }
}

pub fn download(payload: Value) -> Value {
    let strategy = payload
        .get("strategy")
        .and_then(Value::as_str)
        .map(str::to_string);
    match cloud_config_from_payload(&payload) {
        Ok(config) => serde_json::to_value(ops_cloud::download(
            &config,
            &config_dir(),
            strategy.as_deref(),
        ))
        .unwrap_or_else(|e| serde_json::json!({"succeed": false, "ok": [], "ko": [e.to_string()]})),
        Err(msg) => serde_json::json!({"succeed": false, "ok": [], "ko": [msg]}),
    }
}

pub fn plan(payload: Value) -> Value {
    match cloud_config_from_payload(&payload) {
        Ok(config) => match ops_cloud::plan(&config, &config_dir()) {
            Ok(plan) => serde_json::to_value(plan).unwrap_or(Value::Null),
            Err(msg) => serde_json::json!({"error": msg}),
        },
        Err(msg) => serde_json::json!({"error": msg}),
    }
}

pub fn status() -> Result<Value, String> {
    let key = master_key().ok_or_else(|| "master key is not set".to_string())?;
    let (config, value) = ops_cloud::load_cloud_settings(&config_dir(), &key)?;
    let files = ops_cloud::json_files_for_items(&config_dir(), &config.items);
    let local_files: Vec<Value> = files
        .iter()
        .map(|(name, path)| serde_json::json!({"name": name, "present": path.exists()}))
        .collect();
    Ok(serde_json::json!({
        "url": config.masked_url(),
        "login": config.login,
        "items": config.items,
        "files": local_files,
        "proxyId": value.get("proxyId").cloned().unwrap_or(Value::Null),
    }))
}


pub fn backup_archive(items: Vec<String>, target_path: &str) -> Value {
    if items.is_empty() {
        return serde_json::json!({"succeed": false, "ok": [], "ko": ["no items selected"]});
    }
    let entries = ops_backup::collect_files(&config_dir(), &items);
    if entries.is_empty() {
        return serde_json::json!({"succeed": false, "ok": [], "ko": ["none of the selected files exist locally"]});
    }
    let archive = match ops_backup::build_archive(&entries) {
        Ok(bytes) => bytes,
        Err(err) => return serde_json::json!({"succeed": false, "ok": [], "ko": [err]}),
    };
    match std::fs::write(target_path, &archive) {
        Ok(()) => {
            let mut ok: Vec<String> = entries.iter().map(|(name, _)| format!("+{name}")).collect();
            ok.push(format!("saved: {target_path}"));
            serde_json::json!({"succeed": true, "ok": ok, "ko": []})
        }
        Err(err) => serde_json::json!({"succeed": false, "ok": [], "ko": [err.to_string()]}),
    }
}

pub fn restore_archive(source_path: &str) -> Value {
    let buffer = match std::fs::read(source_path) {
        Ok(bytes) => bytes,
        Err(err) => return serde_json::json!({"succeed": false, "ok": [], "ko": [err.to_string()]}),
    };
    match ops_backup::restore_archive(&buffer, &config_dir()) {
        Ok(result) => {
            let mut ok: Vec<String> = result.restored.iter().map(|name| format!("<->{name}")).collect();
            if let Some(backup_dir) = &result.backup_dir {
                let base = std::path::Path::new(backup_dir)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                ok.push(format!("previous files saved in {base}"));
            }
            let mut ko: Vec<String> = result
                .skipped
                .iter()
                .map(|name| format!("skipped: {name}"))
                .collect();
            if result.restored.is_empty() {
                ko.push("nothing recognizable to restore".into());
            }
            serde_json::json!({"succeed": !result.restored.is_empty(), "ok": ok, "ko": ko})
        }
        Err(err) => serde_json::json!({"succeed": false, "ok": [], "ko": [err]}),
    }
}

pub fn choose_save_path(default_name: &str) -> Option<String> {
    pick_path(true, "Save settings backup", default_name)
}

pub fn choose_open_path() -> Option<String> {
    pick_path(false, "Restore settings backup", "")
}

fn pick_path(save: bool, title: &str, default_name: &str) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if save {
            for (program, fallback_args) in [
                ("zenity", vec!["--file-selection", "--save", "--confirm-overwrite"]),
                ("kdialog", vec!["--getsavefilename", "."]),
            ] {
                let mut args: Vec<String> = fallback_args.iter().map(|s| s.to_string()).collect();
                if program == "zenity" {
                    args.push(format!("--title={title}"));
                    args.push(format!("--filename={default_name}"));
                } else {
                    args.push(title.to_string());
                }
                let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                if let Ok(output) = std::process::Command::new(program).args(&arg_refs).output() {
                    if output.status.success() {
                        let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
                        return if path.is_empty() { None } else { Some(path) };
                    }
                    return None;
                }
            }
            None
        } else {
            crate::pick_file(title)
        }
    }
    #[cfg(target_os = "macos")]
    {
        let script = if save {
            format!(
                "POSIX path of (choose file name with prompt \"{}\" default name \"{}\")",
                title.replace('"', ""),
                default_name.replace('"', "")
            )
        } else {
            format!(
                "POSIX path of (choose file with prompt \"{}\")",
                title.replace('"', "")
            )
        };
        let output = std::process::Command::new("osascript").args(["-e", &script]).output().ok()?;
        if output.status.success() {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !path.is_empty() {
                return Some(path);
            }
        }
        None
    }
    #[cfg(target_os = "windows")]
    {
        let command = if save {
            format!(
                "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.SaveFileDialog; $d.FileName = '{}'; if ($d.ShowDialog() -eq 'OK') {{ $d.FileName }}",
                default_name
            )
        } else {
            "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; if ($d.ShowDialog() -eq 'OK') { $d.FileName }".to_string()
        };
        let output = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", &command])
            .output()
            .ok()?;
        if output.status.success() {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !path.is_empty() {
                return Some(path);
            }
        }
        let _ = title;
        None
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (save, title, default_name);
        None
    }
}
