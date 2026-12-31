//! Git-backed cloud sync, mirroring v1 `runtime/services/cloudService.js`.
//!
//! The stores are encrypted JSON files; sync copies them into a git working
//! tree (cloned fresh per operation under `<config_dir>/git`), compares
//! hashes, and uploads/downloads per item. Diverged files are never silently
//! overwritten — the caller gets a plan and must pass `force-local` /
//! `force-remote`.
//!
//! `policy.json` / `policy.grants.json` are deliberately NOT syncable
//! (machine-local by rule).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use yaet_core::store::{
    CLOUD_JSON, PROFILES_JSON, PROXIES_JSON, SECRETS_JSON, SETTINGS_JSON, TUNNELS_JSON,
};

pub const STRATEGY_FAIL_ON_DIVERGE: &str = "fail-on-diverge";
pub const STRATEGY_FORCE_LOCAL: &str = "force-local";
pub const STRATEGY_FORCE_REMOTE: &str = "force-remote";

const GIT_FOLDER: &str = "git";
const BACKUP_FOLDER: &str = "backup";

fn item_file(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "setting" | "settings" => Some(SETTINGS_JSON),
        "profile" | "profiles" => Some(PROFILES_JSON),
        "secret" | "secrets" => Some(SECRETS_JSON),
        "proxy" | "proxies" => Some(PROXIES_JSON),
        "tunnel" | "tunnels" => Some(TUNNELS_JSON),
        _ => None,
    }
}

/// Item names as used by the GUI (`Setting`, `Profile`, `Secret`, `Proxy`, `Tunnel`).
/// Unknown names (including `Policy`, `policy.json`, `Grants`) are ignored.
pub fn files_for_items(config_dir: &Path, items: &[String]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for item in items {
        if let Some(file) = item_file(item) {
            let path = config_dir.join(file);
            if !out.contains(&path) {
                out.push(path);
            }
        }
    }
    out
}

fn sha256_file(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Some(
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
    )
}

fn backup_stamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as i64;
    let millis = now.subsec_millis();
    // YYYY-MM-DDTHH-MM-SS-mmmZ (UTC)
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
        "{year:04}-{m:02}-{d:02}T{:02}-{:02}-{:02}-{millis:03}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

fn mask_url(url: &str) -> String {
    if let Some(scheme_end) = url.find("://") {
        let rest = &url[scheme_end + 3..];
        if let Some(at) = rest.find('@') {
            let auth = &rest[..at];
            if let Some(colon) = auth.find(':') {
                return format!(
                    "{}{}:****@{}",
                    &url[..scheme_end + 3],
                    &auth[..colon],
                    &rest[at + 1..]
                );
            }
        }
    }
    url.to_string()
}

fn mask_secret(message: &str, password: &str) -> String {
    if password.is_empty() {
        return message.to_string();
    }
    message.replace(password, "****")
}

fn mask_proxy(message: &str, proxy_url: Option<&str>) -> String {
    match proxy_url {
        Some(url) if !url.is_empty() => message.replace(url, &mask_url(url)),
        _ => message.to_string(),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PlanFile {
    pub name: String,
    pub state: String,
    #[serde(skip_serializing)]
    pub local_path: PathBuf,
    pub local_hash: Option<String>,
    pub remote_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SyncPlan {
    pub files: Vec<PlanFile>,
    pub diverged: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct CloudResponse {
    pub succeed: bool,
    pub ok: Vec<String>,
    pub ko: Vec<String>,
    #[serde(rename = "requiresDecision", skip_serializing_if = "Option::is_none")]
    pub requires_decision: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<SyncPlan>,
}

#[derive(Debug, Clone)]
pub struct CloudConfig {
    pub url: String,
    pub items: Vec<String>,
    pub login: String,
    pub password: String,
    pub proxy_id: Option<String>,
    /// Resolved HTTP proxy URL for git (`-c http.proxy=...`), including
    /// credentials from a proxy secret when present.
    pub proxy_url: Option<String>,
}

impl CloudConfig {
    /// Parse a decrypted `cloud.json` value (the GUI may send the decrypted
    /// settings object, or `cloud.json` from disk).
    pub fn from_value(value: &Value) -> Self {
        let get = |key: &str| {
            value
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let items = value
            .get("items")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let proxy_id = value
            .get("proxyId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        Self {
            url: get("url"),
            items,
            login: get("login"),
            password: get("password"),
            proxy_id,
            proxy_url: None,
        }
    }

    pub fn with_proxy_url(mut self, proxy_url: String) -> Self {
        self.proxy_url = Some(proxy_url);
        self
    }

    pub fn with_credentials(mut self, login: String, password: String) -> Self {
        if !login.is_empty() || !password.is_empty() {
            self.login = login;
            self.password = password;
        }
        self
    }

    pub fn masked_url(&self) -> String {
        mask_url(&self.url)
    }
}

struct GitEnv {
    askpass: PathBuf,
    home: PathBuf,
}

impl GitEnv {
    fn new(login: &str, password: &str, config_dir: &Path) -> Result<Self, String> {
        let dir = config_dir.join("git-tmp");
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let askpass = dir.join(format!("askpass-{}.sh", backup_stamp()));
        let script = format!(
            "#!/bin/sh\ncase \"$1\" in\n  *Username*) echo '{}' ;;\n  *Password*) echo '{}' ;;\nesac\n",
            login.replace('\'', "'\\''"),
            password.replace('\'', "'\\''"),
        );
        fs::write(&askpass, script).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&askpass, fs::Permissions::from_mode(0o700));
        }
        let home = dir.join("home");
        fs::create_dir_all(&home).map_err(|e| e.to_string())?;
        Ok(Self { askpass, home })
    }
}

impl Drop for GitEnv {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.askpass);
    }
}

fn git(args: &[&str], cwd: Option<&Path>, env: Option<&GitEnv>) -> Result<String, String> {
    let mut cmd = Command::new("git");
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(cwd) = cwd {
        cmd.current_dir(cwd);
    }
    if let Some(env) = env {
        // Minimal environment allowlist: mirrors v1 `buildGitEnv`.
        cmd.env_clear();
        for key in [
            "PATH", "HOME", "USERPROFILE", "SystemRoot", "SYSTEMROOT", "windir", "ComSpec",
            "PATHEXT", "TEMP", "TMP", "TMPDIR", "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE",
            "LC_MESSAGES", "SSH_AUTH_SOCK", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
            "http_proxy", "https_proxy", "no_proxy", "APPDATA", "LOCALAPPDATA",
            "HOMEDRIVE", "HOMEPATH", "USERNAME", "USERDOMAIN", "PROGRAMDATA",
        ] {
            if let Ok(value) = std::env::var(key) {
                cmd.env(key, value);
            }
        }
        cmd.env("GIT_TERMINAL_PROMPT", "0");
        cmd.env("GIT_ASKPASS", &env.askpass);
        cmd.env("HOME", &env.home);
        cmd.env("USERPROFILE", &env.home);
    }
    let output = cmd.output().map_err(|e| format!("git spawn failed: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    if !output.status.success() {
        return Err(if stderr.trim().is_empty() { stdout } else { stderr });
    }
    Ok(stdout)
}

struct Clone {
    dir: PathBuf,
    env: GitEnv,
}

fn clone_remote(config: &CloudConfig, config_dir: &Path) -> Result<Clone, String> {
    if config.url.trim().is_empty() {
        return Err("cloud URL is empty".into());
    }
    let env = GitEnv::new(&config.login, &config.password, config_dir)?;
    let dir = config_dir.join(GIT_FOLDER);
    let _ = fs::remove_dir_all(&dir);
    let mut args: Vec<String> = vec!["clone".into()];
    // Validate the URL as a CLI argument (never a shell string).
    if config.url.starts_with('-') {
        return Err("invalid cloud URL".into());
    }
    if let Some(proxy_url) = config.proxy_url.as_deref().filter(|p| !p.is_empty()) {
        args.push("-c".into());
        args.push(format!("http.proxy={proxy_url}"));
    }
    args.push(config.url.clone());
    args.push(dir.to_string_lossy().into_owned());
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    git(&arg_refs, None, Some(&env)).map_err(|e| {
        mask_proxy(&mask_secret(&e, &config.password), config.proxy_url.as_deref())
    })?;
    // Stable identity for commits.
    git(&["config", "user.name", "YAET"], Some(&dir), Some(&env))
        .map_err(|e| mask_secret(&e, &config.password))?;
    git(&["config", "user.email", "yaet@localhost"], Some(&dir), Some(&env))
        .map_err(|e| mask_secret(&e, &config.password))?;
    // Persist the proxy for push/pull operations on this clone, matching v1.
    if let Some(proxy_url) = config.proxy_url.as_deref().filter(|p| !p.is_empty()) {
        git(&["config", "http.proxy", proxy_url], Some(&dir), Some(&env))
            .map_err(|e| mask_secret(&e, &config.password))?;
    }
    Ok(Clone { dir, env })
}

fn compute_plan(config: &CloudConfig, config_dir: &Path, clone_dir: &Path) -> SyncPlan {
    let mut files = Vec::new();
    let mut diverged = Vec::new();
    for local_path in files_for_items(config_dir, &config.items) {
        let name = local_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let remote = clone_dir.join(&name);
        let local_hash = sha256_file(&local_path);
        let remote_hash = sha256_file(&remote);
        let state = match (&local_hash, &remote_hash) {
            (Some(l), Some(r)) if l == r => "identical",
            (Some(_), Some(_)) => "diverged",
            (Some(_), None) => "local-only",
            (None, Some(_)) => "remote-only",
            (None, None) => "both-missing",
        };
        if state == "diverged" {
            diverged.push(name.clone());
        }
        files.push(PlanFile {
            name,
            state: state.into(),
            local_path,
            local_hash,
            remote_hash,
        });
    }
    SyncPlan { files, diverged }
}

/// Read-only sync plan: clone, compare, clean up.
pub fn plan(config: &CloudConfig, config_dir: &Path) -> Result<SyncPlan, String> {
    if config.items.is_empty() {
        return Err("no cloud items selected".into());
    }
    let clone = clone_remote(config, config_dir)?;
    let result = compute_plan(config, config_dir, &clone.dir);
    let _ = fs::remove_dir_all(&clone.dir);
    Ok(result)
}

fn backup_dir(config_dir: &Path) -> PathBuf {
    config_dir.join(BACKUP_FOLDER)
}

pub fn upload(config: &CloudConfig, config_dir: &Path, strategy: Option<&str>) -> CloudResponse {
    let mut response = CloudResponse::default();
    if config.items.is_empty() {
        response.ko.push("no cloud setting found".into());
        return response;
    }
    let strategy = strategy.unwrap_or(STRATEGY_FAIL_ON_DIVERGE);
    let clone = match clone_remote(config, config_dir) {
        Ok(c) => c,
        Err(e) => {
            response
                .ko
                .push(mask_proxy(&mask_secret(&e, &config.password), config.proxy_url.as_deref()));
            return response;
        }
    };
    let result = (|| -> Result<(), String> {
        let sync_plan = compute_plan(config, config_dir, &clone.dir);
        if !sync_plan.diverged.is_empty() && strategy != STRATEGY_FORCE_LOCAL {
            response.ko.push(format!(
                "diverged files (choose force-local to overwrite the remote): {}",
                sync_plan.diverged.join(", ")
            ));
            response.requires_decision = Some(true);
            response.plan = Some(sync_plan);
            return Ok(());
        }
        let wanted: Vec<String> = files_for_items(config_dir, &config.items)
            .iter()
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect();
        // Remove remote files not selected for sync.
        if let Ok(entries) = fs::read_dir(&clone.dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name != ".git" && !wanted.contains(&name) {
                    let path = entry.path();
                    if path.is_dir() {
                        let _ = fs::remove_dir_all(&path);
                    } else {
                        let _ = fs::remove_file(&path);
                    }
                    response.ok.push(format!("-{name}"));
                }
            }
        }
        for local_path in files_for_items(config_dir, &config.items) {
            let name = local_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let destination = clone.dir.join(&name);
            match fs::copy(&local_path, &destination) {
                Ok(_) => response.ok.push(format!("+{name}")),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        if !sync_plan.diverged.is_empty() && strategy == STRATEGY_FORCE_LOCAL {
            let tag = format!("yaet-backup-{}", backup_stamp());
            git(&["tag", &tag], Some(&clone.dir), Some(&clone.env))?;
            git(&["push", "origin", &tag], Some(&clone.dir), Some(&clone.env))?;
            response.ok.push(format!("tag {tag}"));
        }
        git(&["add", "."], Some(&clone.dir), Some(&clone.env))?;
        // `commit` fails when the tree is unchanged; treat that as success.
        match git(&["commit", "-m", "Sync JSON files"], Some(&clone.dir), Some(&clone.env)) {
            Ok(_) => {}
            Err(err) if err.contains("nothing to commit") || err.contains("no changes") => {}
            Err(err) => return Err(err),
        }
        git(&["push", "origin", "HEAD:main"], Some(&clone.dir), Some(&clone.env))?;
        response.ok.push("pushed".into());
        Ok(())
    })();
    let _ = fs::remove_dir_all(&clone.dir);
    match result {
        Ok(()) => {
            if response.requires_decision != Some(true) {
                response.succeed = true;
            }
        }
        Err(e) => {
            response
                .ko
                .push(mask_proxy(&mask_secret(&e, &config.password), config.proxy_url.as_deref()));
        }
    }
    response
}

pub fn download(config: &CloudConfig, config_dir: &Path, strategy: Option<&str>) -> CloudResponse {
    let mut response = CloudResponse::default();
    if config.items.is_empty() {
        response.ko.push("no cloud setting found".into());
        return response;
    }
    let strategy = strategy.unwrap_or(STRATEGY_FAIL_ON_DIVERGE);
    let clone = match clone_remote(config, config_dir) {
        Ok(c) => c,
        Err(e) => {
            response
                .ko
                .push(mask_proxy(&mask_secret(&e, &config.password), config.proxy_url.as_deref()));
            return response;
        }
    };
    let result = (|| -> Result<(), String> {
        let sync_plan = compute_plan(config, config_dir, &clone.dir);
        if !sync_plan.diverged.is_empty() && strategy != STRATEGY_FORCE_REMOTE {
            response.ko.push(format!(
                "diverged files (choose force-remote to replace the local ones): {}",
                sync_plan.diverged.join(", ")
            ));
            response.requires_decision = Some(true);
            response.plan = Some(sync_plan);
            return Ok(());
        }
        let backup = backup_dir(config_dir).join(backup_stamp());
        fs::create_dir_all(&backup).map_err(|e| e.to_string())?;
        let mut restore: Vec<(PathBuf, PathBuf)> = Vec::new();
        for local_path in files_for_items(config_dir, &config.items) {
            let name = local_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let backup_path = backup.join(&name);
            if fs::copy(&local_path, &backup_path).is_ok() {
                restore.push((local_path.clone(), backup_path));
            }
        }
        let mut replaced = false;
        for local_path in files_for_items(config_dir, &config.items) {
            let name = local_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let remote_path = clone.dir.join(&name);
            if remote_path.exists() {
                if let Err(e) = fs::copy(&remote_path, &local_path) {
                    // Roll back on a partial failure: the stores are coupled.
                    for (target, backup_path) in &restore {
                        let _ = fs::copy(backup_path, target);
                    }
                    return Err(e.to_string());
                }
                response.ok.push(format!("<->{name}"));
                replaced = true;
            }
        }
        if !replaced {
            response.ko.push("nothing to download".into());
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&clone.dir);
    match result {
        Ok(()) => {
            if response.requires_decision != Some(true) {
                response.succeed = response.ko.is_empty();
            }
        }
        Err(e) => response.ko.push(mask_secret(&e, &config.password)),
    }
    response
}

/// Read `cloud.json` from disk and decrypt with the master key; returns the
/// values plus the item list for status output.
pub fn load_cloud_settings(
    config_dir: &Path,
    key: &str,
) -> Result<(CloudConfig, Value), String> {
    let raw = fs::read_to_string(config_dir.join(CLOUD_JSON))
        .map_err(|_| "No cloud.json found — configure cloud sync in the GUI first.".to_string())?;
    let plain = yaet_cipher::decrypt_string(raw.trim(), key)
        .map_err(|_| "cloud.json: decrypt failed (wrong master key?)".to_string())?;
    let value: Value = serde_json::from_str(&plain).map_err(|e| e.to_string())?;
    Ok((CloudConfig::from_value(&value), value))
}

/// Resolve an `authType: secret` cloud config from decrypted secrets JSON.
pub fn credential_from_secret(
    cloud: &Value,
    secrets: Option<&Value>,
) -> Option<(String, String)> {
    let secret_id = cloud.get("secretId").and_then(Value::as_str).unwrap_or("");
    if secret_id.is_empty() {
        return None;
    }
    let list = secrets?.get("secrets")?.as_array()?;
    let found = list
        .iter()
        .find(|s| s.get("id").and_then(Value::as_str) == Some(secret_id))?;
    Some((
        found
            .get("login")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        found
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
    ))
}

/// Resolve a `cloud.json` `proxyId` into an `http://` URL for git, mirroring
/// v1 `ProxyService.getProxyUrl`: credentials come from the referenced secret
/// (percent-encoded), and either credential or secret lookup failure falls back
/// to an unauthenticated `http://host:port`.
pub fn resolve_proxy_url(config_dir: &Path, key: &str, proxy_id: &str) -> Option<String> {
    let proxy_id = proxy_id.trim();
    if proxy_id.is_empty() {
        return None;
    }
    let raw_proxies = fs::read_to_string(config_dir.join(PROXIES_JSON)).ok()?;
    let plain_proxies = yaet_cipher::decrypt_string(raw_proxies.trim(), key).ok()?;
    let proxies: Value = serde_json::from_str(&plain_proxies).ok()?;
    let proxy = proxies
        .get("proxies")?
        .as_array()?
        .iter()
        .find(|p| p.get("id").and_then(Value::as_str) == Some(proxy_id))?;
    let host = proxy.get("host").and_then(Value::as_str).unwrap_or("").trim();
    if host.is_empty() {
        return None;
    }
    let port = proxy
        .get("port")
        .and_then(Value::as_u64)
        .filter(|p| *p > 0)
        .unwrap_or(8080);
    let mut auth: Option<(String, String)> = None;
    if let Some(secret_id) = proxy
        .get("secretId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        if let Ok(raw_secrets) = fs::read_to_string(config_dir.join(SECRETS_JSON)) {
            if let Ok(plain_secrets) = yaet_cipher::decrypt_string(raw_secrets.trim(), key) {
                if let Ok(secrets) = serde_json::from_str::<Value>(&plain_secrets) {
                    if let Some(secret) = secrets
                        .get("secrets")
                        .and_then(Value::as_array)
                        .and_then(|list| {
                            list.iter()
                                .find(|s| s.get("id").and_then(Value::as_str) == Some(secret_id))
                        })
                    {
                        let login = secret.get("login").and_then(Value::as_str).unwrap_or("");
                        let password =
                            secret.get("password").and_then(Value::as_str).unwrap_or("");
                        if !login.is_empty() && !password.is_empty() {
                            auth = Some((login.to_string(), password.to_string()));
                        }
                    }
                }
            }
        }
    }
    Some(match auth {
        Some((login, password)) => format!(
            "http://{}:{}@{}:{}",
            encode_uri_component(&login),
            encode_uri_component(&password),
            host,
            port
        ),
        None => format!("http://{}:{}", host, port),
    })
}

fn encode_uri_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        let ch = *byte as char;
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '!' | '~' | '*' | '\'' | '(' | ')') {
            out.push(ch);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn json_files_for_items(config_dir: &Path, items: &[String]) -> BTreeMap<String, PathBuf> {
    files_for_items(config_dir, items)
        .into_iter()
        .filter_map(|p| {
            let name = p.file_name()?.to_string_lossy().into_owned();
            Some((name, p))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn git_available() -> bool {
        Command::new("git")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    fn init_bare(dir: &Path) {
        let ok = Command::new("git")
            .args(["init", "--bare", "--initial-branch=main"])
            .arg(dir)
            .status()
            .unwrap()
            .success();
        assert!(ok);
    }

    #[test]
    fn files_for_items_ignores_policy_and_unknowns() {
        let dir = tempfile::tempdir().unwrap();
        let files = files_for_items(
            dir.path(),
            &[
                "Setting".into(),
                "Profile".into(),
                "SECRET".into(),
                "Proxy".into(),
                "Tunnel".into(),
                "Policy".into(),
                "policy.json".into(),
                "policy.grants.json".into(),
            ],
        );
        let names: Vec<String> = files
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            vec![
                "settings.json",
                "profiles.json",
                "secrets.json",
                "proxies.json",
                "tunnels.json"
            ]
        );
    }

    #[test]
    fn credential_from_secret_resolves_by_id() {
        let cloud = json!({"secretId": "s1"});
        let secrets = json!({"secrets": [{"id": "s1", "login": "u", "password": "p"}]});
        assert_eq!(
            credential_from_secret(&cloud, Some(&secrets)),
            Some(("u".into(), "p".into()))
        );
        assert_eq!(credential_from_secret(&cloud, None), None);
    }

    #[test]
    fn upload_then_download_roundtrip_through_bare_repo() {
        if !git_available() {
            eprintln!("git not available; skipping");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let remote = tmp.path().join("remote.git");
        init_bare(&remote);
        let config_dir = tmp.path().join("config");
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(config_dir.join("settings.json"), r#"{"v":1}"#).unwrap();

        let config = CloudConfig {
            url: remote.to_string_lossy().into_owned(),
            items: vec!["Setting".into()],
            login: "u".into(),
            password: "p".into(),
            proxy_id: None,
            proxy_url: None,
        };
        let up = upload(&config, &config_dir, None);
        assert!(up.succeed, "{up:?}");
        assert!(up.ok.contains(&"+settings.json".to_string()));
        assert!(up.ok.contains(&"pushed".to_string()));

        let remote_content = Command::new("git")
            .args(["--git-dir"])
            .arg(&remote)
            .args(["show", "main:settings.json"])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&remote_content.stdout).trim(),
            r#"{"v":1}"#
        );

        // Local diverges → plain download refuses, force-remote replaces.
        fs::write(config_dir.join("settings.json"), r#"{"v":2}"#).unwrap();
        let refused = download(&config, &config_dir, None);
        assert!(!refused.succeed);
        assert_eq!(refused.requires_decision, Some(true));
        assert_eq!(refused.plan.as_ref().unwrap().diverged, vec!["settings.json"]);
        assert_eq!(
            fs::read_to_string(config_dir.join("settings.json")).unwrap(),
            r#"{"v":2}"#
        );

        let forced = download(&config, &config_dir, Some(STRATEGY_FORCE_REMOTE));
        assert!(forced.succeed, "{forced:?}");
        assert_eq!(
            fs::read_to_string(config_dir.join("settings.json")).unwrap(),
            r#"{"v":1}"#
        );
        // Backup folder was created for the replaced file.
        assert!(backup_dir(&config_dir).read_dir().unwrap().next().is_some());
    }

    #[test]
    fn empty_items_reports_missing_setting() {
        let dir = tempfile::tempdir().unwrap();
        let config = CloudConfig {
            url: String::new(),
            items: vec![],
            login: String::new(),
            password: String::new(),
            proxy_id: None,
            proxy_url: None,
        };
        let res = upload(&config, dir.path(), None);
        assert!(!res.succeed);
        assert_eq!(res.ko, vec!["no cloud setting found"]);
    }

    #[test]
    fn resolve_proxy_url_uses_secret_and_percent_encodes() {
        let tmp = tempfile::tempdir().unwrap();
        let key = "mk";
        let proxies = json!({
            "proxies": [{
                "id": "p1", "name": "corp", "type": "HTTP",
                "host": "proxy.example", "port": 3128, "secretId": "s1"
            }]
        });
        let secrets = json!({
            "secrets": [{"id": "s1", "login": "us er", "password": "p@ss:word"}]
        });
        fs::write(
            tmp.path().join(PROXIES_JSON),
            yaet_cipher::encrypt_string(&proxies.to_string(), key).unwrap(),
        )
        .unwrap();
        fs::write(
            tmp.path().join(SECRETS_JSON),
            yaet_cipher::encrypt_string(&secrets.to_string(), key).unwrap(),
        )
        .unwrap();
        assert_eq!(
            resolve_proxy_url(tmp.path(), key, "p1").as_deref(),
            Some("http://us%20er:p%40ss%3Aword@proxy.example:3128")
        );
        assert_eq!(resolve_proxy_url(tmp.path(), key, "missing"), None);
    }

    #[test]
    fn resolve_proxy_url_falls_back_without_credentials() {
        let tmp = tempfile::tempdir().unwrap();
        let key = "mk";
        let proxies = json!({
            "proxies": [{
                "id": "p2", "name": "plain", "type": "HTTP",
                "host": "127.0.0.1", "port": 8088
            }]
        });
        fs::write(
            tmp.path().join(PROXIES_JSON),
            yaet_cipher::encrypt_string(&proxies.to_string(), key).unwrap(),
        )
        .unwrap();
        assert_eq!(
            resolve_proxy_url(tmp.path(), key, "p2").as_deref(),
            Some("http://127.0.0.1:8088")
        );
    }
}
