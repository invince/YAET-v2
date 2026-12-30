use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{json, Map, Value};
use yaet_cipher::decrypt_string;
use yaet_connectors::{SshConfig, SshPool, SshProxyConfig};
use yaet_core::{ConfigStore, Profile, ProfilesFile, ProxiesFile, Secret, SecretsFile, TunnelsFile, YaetEnv};
use yaet_core::{normalize_tunnel_rule, TunnelRule};
use yaet_keyring::{resolve_master_key, Keyring};

use crate::error::ToolError;

pub const FORBIDDEN_MANUAL_FIELDS: [&str; 5] =
    ["host", "port", "username", "password", "privateKey"];
pub const MANUAL_CREDENTIALS_FORBIDDEN: &str = "MANUAL_CREDENTIALS_FORBIDDEN";
pub const MANUAL_CREDENTIALS_MESSAGE: &str =
    "Manual SSH connection fields are not allowed; use profileId or profileName.";

#[derive(Debug, Clone)]
pub struct ToolContext {
    pub config_dir: PathBuf,
    pub env: YaetEnv,
    pub master_key: Option<String>,
    pub max_output_bytes: usize,
    ssh_pool: Arc<SshPool>,
}

impl ToolContext {
    pub fn new(config_dir: impl Into<PathBuf>, env: YaetEnv) -> Self {
        Self {
            config_dir: config_dir.into(),
            env,
            master_key: None,
            max_output_bytes: 64 * 1024,
            ssh_pool: Arc::new(SshPool::from_env()),
        }
    }

    pub fn with_ssh_pool(mut self, pool: Arc<SshPool>) -> Self {
        self.ssh_pool = pool;
        self
    }

    pub fn ssh_pool(&self) -> Arc<SshPool> {
        Arc::clone(&self.ssh_pool)
    }

    pub fn with_master_key(mut self, key: impl Into<String>) -> Self {
        self.master_key = Some(key.into());
        self
    }

    pub fn with_max_output_bytes(mut self, bytes: usize) -> Self {
        self.max_output_bytes = bytes;
        self
    }

    pub fn store(&self) -> ConfigStore {
        ConfigStore::new(&self.config_dir)
    }

    pub fn effective_max_output_bytes(&self) -> usize {
        let env = std::env::var("YAET_MCP_MAX_OUTPUT_BYTES")
            .ok()
            .and_then(|raw| raw.trim().parse::<f64>().ok())
            .filter(|n| n.is_finite() && *n > 0.0)
            .map(|n| n.floor() as usize);
        if let Some(n) = env {
            if n > 0 {
                return n;
            }
        }
        self.max_output_bytes
    }

    fn master_key(&self) -> Result<String, ToolError> {
        if let Some(key) = self.master_key.as_ref().filter(|k| !k.is_empty()) {
            return Ok(key.clone());
        }
        let keyring = Keyring::new(&self.config_dir, self.env);
        let resolved = resolve_master_key(None, Some(&keyring)).map_err(|err| {
            ToolError::new(
                "MASTER_KEY_MISSING",
                format!("Unable to resolve the master key: {err}"),
            )
        })?;
        Ok(resolved.key)
    }

    fn decrypt_json<T: serde::de::DeserializeOwned>(
        &self,
        file_name: &str,
    ) -> Result<T, ToolError> {
        let store = self.store();
        let raw = store
            .load_text(file_name)
            .map_err(|err| ToolError::new("PROFILE_RESOLVE_FAILED", err.to_string()))?
            .ok_or_else(|| {
                ToolError::new(
                    "PROFILE_RESOLVE_FAILED",
                    format!("Failed to read {file_name}: file not found"),
                )
            })?;
        let key = self.master_key()?;
        let plain = decrypt_string(raw.trim(), &key).map_err(|err| {
            ToolError::new(err.code(), format!("Failed to decrypt {file_name}: {err}"))
        })?;
        serde_json::from_str(&plain).map_err(|err| {
            ToolError::new(
                "PROFILE_RESOLVE_FAILED",
                format!("Failed to parse {file_name}: {err}"),
            )
        })
    }

    pub fn load_profiles(&self) -> Result<Vec<Profile>, ToolError> {
        let data: ProfilesFile = self.decrypt_json("profiles.json")?;
        Ok(data.profiles)
    }

    pub fn load_secrets(&self) -> Result<Vec<Secret>, ToolError> {
        let data: SecretsFile = self.decrypt_json("secrets.json")?;
        Ok(data.secrets)
    }

    pub fn load_proxies(&self) -> Result<Vec<yaet_core::Proxy>, ToolError> {
        let data: ProxiesFile = self.decrypt_json("proxies.json")?;
        Ok(data.proxies)
    }

    pub fn load_tunnels(&self) -> Result<Vec<yaet_core::Tunnel>, ToolError> {
        let data: TunnelsFile = self.decrypt_json("tunnels.json")?;
        Ok(data.tunnels)
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedSshConfig {
    pub profile_id: String,
    pub profile_name: String,
    pub host: String,
    pub port: u32,
    pub username: String,
    pub password: Option<String>,
    pub private_key: Option<String>,
    pub passphrase: Option<String>,
    pub proxy: Option<SshProxyConfig>,
    pub jumper: Option<Box<SshConfig>>,
}

impl ResolvedSshConfig {
    pub fn label(&self) -> String {
        if !self.profile_name.is_empty() {
            self.profile_name.clone()
        } else {
            self.profile_id.clone()
        }
    }
}

pub fn assert_profile_connection_args(args: &Value) -> Result<(), ToolError> {
    let Some(obj) = args.as_object() else {
        return Ok(());
    };
    for field in FORBIDDEN_MANUAL_FIELDS {
        if obj.contains_key(field) {
            return Err(ToolError::new(
                MANUAL_CREDENTIALS_FORBIDDEN,
                MANUAL_CREDENTIALS_MESSAGE,
            ));
        }
    }
    Ok(())
}

fn is_ssh_profile(profile: &Profile) -> bool {
    profile
        .profile_data
        .get("SSH_TERMINAL")
        .and_then(Value::as_object)
        .and_then(|sh| sh.get("host"))
        .and_then(Value::as_str)
        .is_some_and(|host| !host.is_empty())
}

fn candidate_label(profile: &Profile) -> String {
    format!("{} ({})", profile.name, profile.id)
}

fn candidates_text(profiles: &[&Profile], limit: usize) -> String {
    if profiles.is_empty() {
        return "(none)".into();
    }
    let names: Vec<String> = profiles
        .iter()
        .take(limit)
        .map(|p| candidate_label(p))
        .collect();
    if profiles.len() <= limit {
        names.join(", ")
    } else {
        let shown = names.join(", ");
        format!("{shown}, ... (+{} more)", profiles.len() - limit)
    }
}

fn with_candidates(err: ToolError, profiles: &[&Profile]) -> ToolError {
    let _ = profiles;
    err
}

pub fn find_profile_by_ref(
    reference: &str,
    profiles: &[Profile],
    ssh_only: bool,
) -> Result<Profile, ToolError> {
    let query = reference.trim();
    if query.is_empty() {
        return Err(ToolError::default_code("Profile id or name is required"));
    }
    let candidate_profiles: Vec<&Profile> = if ssh_only {
        profiles.iter().filter(|p| is_ssh_profile(p)).collect()
    } else {
        profiles.iter().collect()
    };

    if let Some(exact) = profiles.iter().find(|p| p.id == query) {
        if ssh_only && !is_ssh_profile(exact) {
            return Err(with_candidates(
                ToolError::new(
                    "PROFILE_NOT_SSH",
                    format!("Profile '{query}' is not an SSH profile"),
                ),
                &candidate_profiles,
            ));
        }
        return Ok(exact.clone());
    }

    let exact_names: Vec<&Profile> = profiles.iter().filter(|p| p.name == query).collect();
    if exact_names.len() == 1 {
        let profile = exact_names[0];
        if ssh_only && !is_ssh_profile(profile) {
            return Err(with_candidates(
                ToolError::new(
                    "PROFILE_NOT_SSH",
                    format!("Profile '{query}' is not an SSH profile"),
                ),
                &candidate_profiles,
            ));
        }
        return Ok(profile.clone());
    }
    if exact_names.len() > 1 {
        let matches: Vec<&Profile> = if ssh_only {
            exact_names
                .iter()
                .copied()
                .filter(|p| is_ssh_profile(p))
                .collect()
        } else {
            exact_names.clone()
        };
        if matches.len() == 1 {
            return Ok(matches[0].clone());
        }
        if matches.len() > 1 {
            return Err(with_candidates(
                ToolError::new(
                    "PROFILE_AMBIGUOUS",
                    format!(
                        "Profile name '{query}' is ambiguous: {}",
                        candidates_text(&matches, 8)
                    ),
                ),
                &matches,
            ));
        }
    }

    let lower = query.to_lowercase();
    let prefix: Vec<&Profile> = profiles
        .iter()
        .filter(|p| {
            let name = p.name.to_lowercase();
            name.starts_with(&lower) || p.id.starts_with(query)
        })
        .collect();
    let matches: Vec<&Profile> = if ssh_only {
        prefix.into_iter().filter(|p| is_ssh_profile(p)).collect()
    } else {
        prefix
    };
    if matches.len() == 1 {
        return Ok(matches[0].clone());
    }
    if matches.len() > 1 {
        return Err(with_candidates(
            ToolError::new(
                "PROFILE_AMBIGUOUS",
                format!(
                    "Profile '{query}' is ambiguous: {}",
                    candidates_text(&matches, 8)
                ),
            ),
            &matches,
        ));
    }

    Err(with_candidates(
        ToolError::new(
            "PROFILE_NOT_FOUND",
            format!(
                "Profile '{query}' not found. Available: {}",
                candidates_text(&candidate_profiles, 8)
            ),
        ),
        &candidate_profiles,
    ))
}

pub fn list_ssh_profiles(ctx: &ToolContext) -> Result<Vec<Value>, ToolError> {
    let profiles = ctx.load_profiles()?;
    Ok(profiles
        .iter()
        .filter(|p| is_ssh_profile(p))
        .map(|p| {
            json!({
                "id": p.id,
                "name": p.name,
                "type": p.profile_type,
            })
        })
        .collect())
}

fn ssh_data(profile: &Profile) -> Option<&Map<String, Value>> {
    profile
        .profile_data
        .get("SSH_TERMINAL")
        .and_then(Value::as_object)
}

fn str_field(map: &Map<String, Value>, key: &str) -> Option<String> {
    map.get(key)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

pub fn resolve_ssh_profile_by_ref(
    reference: &str,
    by_id: bool,
    ctx: &ToolContext,
) -> Result<ResolvedSshConfig, ToolError> {
    let profiles = ctx.load_profiles()?;
    let profile = find_profile_by_ref(reference, &profiles, by_id)?;
    let secrets = if profile_needs_secrets(&profile) {
        Some(ctx.load_secrets()?)
    } else {
        None
    };
    let resolved = resolve_profile(&profile, &profiles, secrets.as_deref(), ctx)?;
    let proxy = resolve_profile_proxy(&profile, ctx)?;
    let jumper = resolve_profile_jumper(&profile, &profiles, ctx)?;
    Ok(ResolvedSshConfig {
        profile_id: resolved.profile_id,
        profile_name: resolved.profile_name,
        host: resolved.host,
        port: resolved.port,
        username: resolved.username,
        password: resolved.password,
        private_key: resolved.private_key,
        passphrase: resolved.passphrase,
        proxy,
        jumper,
    })
}

pub fn resolve_agent_profile_config(
    args: &Value,
    ctx: &ToolContext,
) -> Result<ResolvedSshConfig, ToolError> {
    assert_profile_connection_args(args)?;
    let profile_id = args.get("profileId").and_then(Value::as_str).unwrap_or("");
    let profile_name = args
        .get("profileName")
        .and_then(Value::as_str)
        .unwrap_or("");
    if profile_id.is_empty() && profile_name.is_empty() {
        return Err(ToolError::new(
            "PROFILE_REQUIRED",
            "Provide profileId or profileName.",
        ));
    }
    let (reference, by_id) = if !profile_id.is_empty() {
        (profile_id, true)
    } else {
        (profile_name, true)
    };
    resolve_ssh_profile_by_ref(reference, by_id, ctx)
}

#[derive(Debug, Clone)]
pub struct ResolvedTelnetConfig {
    pub profile_id: String,
    pub profile_name: String,
    pub host: String,
    pub port: u32,
    pub username: Option<String>,
    pub password: Option<String>,
    pub proxy: Option<SshProxyConfig>,
}

impl ResolvedTelnetConfig {
    pub fn label(&self) -> String {
        if !self.profile_name.is_empty() {
            self.profile_name.clone()
        } else {
            self.profile_id.clone()
        }
    }
}

fn is_telnet_profile(profile: &Profile) -> bool {
    profile
        .profile_data
        .get("TELNET_TERMINAL")
        .and_then(Value::as_object)
        .and_then(|data| data.get("host"))
        .and_then(Value::as_str)
        .is_some_and(|host| !host.is_empty())
}

pub fn resolve_telnet_profile_by_ref(
    reference: &str,
    ctx: &ToolContext,
) -> Result<ResolvedTelnetConfig, ToolError> {
    let profiles = ctx.load_profiles()?;
    let profile = find_profile_by_ref(reference, &profiles, false)?;
    resolve_telnet_profile(&profile, ctx)
}

fn resolve_telnet_profile(
    profile: &Profile,
    ctx: &ToolContext,
) -> Result<ResolvedTelnetConfig, ToolError> {
    if !is_telnet_profile(profile) {
        return Err(ToolError::new(
            "PROFILE_NOT_TELNET",
            format!("Profile '{}' is not a Telnet profile", profile.name),
        ));
    }
    let data = profile
        .profile_data
        .get("TELNET_TERMINAL")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            ToolError::new(
                "PROFILE_NOT_TELNET",
                format!("Profile '{}' is not a Telnet profile", profile.name),
            )
        })?;
    let host = str_field(data, "host").ok_or_else(|| {
        ToolError::new(
            "PROFILE_NOT_TELNET",
            format!("Profile '{}' is not a Telnet profile", profile.name),
        )
    })?;
    let port = data
        .get("port")
        .and_then(Value::as_u64)
        .filter(|p| *p > 0 && *p <= 65535)
        .map(|p| p as u32)
        .unwrap_or(23);

    let auth_type = str_field(data, "authType").unwrap_or_default();
    let secret_id = str_field(data, "secretId");
    let mut username = None;
    let mut password = None;
    if (auth_type.eq_ignore_ascii_case("secret") || secret_id.is_some())
        && secret_id.is_some()
    {
        let sid = secret_id.unwrap_or_default();
        let secrets = ctx.load_secrets()?;
        let secret = secrets.iter().find(|s| s.id == sid).ok_or_else(|| {
            ToolError::new(
                "SECRET_NOT_FOUND",
                format!("Secret not found for profile '{}'", profile.name),
            )
        })?;
        match secret.secret_type.to_ascii_lowercase().as_str() {
            "login_password" | "password_only" => {
                if !secret.login.is_empty() {
                    username = Some(secret.login.clone());
                }
                if !secret.password.is_empty() {
                    password = Some(secret.password.clone());
                }
            }
            _ => {}
        }
    } else if auth_type.eq_ignore_ascii_case("login") {
        username = str_field(data, "login");
        password = str_field(data, "password");
    } else if let Some(login) = str_field(data, "login") {
        username = Some(login);
    }

    let proxy = resolve_profile_proxy(profile, ctx)?;
    Ok(ResolvedTelnetConfig {
        profile_id: profile.id.clone(),
        profile_name: profile.name.clone(),
        host,
        port,
        username,
        password,
        proxy,
    })
}

pub fn resolve_agent_telnet_profile_config(
    args: &Value,
    ctx: &ToolContext,
) -> Result<ResolvedTelnetConfig, ToolError> {
    assert_profile_connection_args(args)?;
    let profile_id = args.get("profileId").and_then(Value::as_str).unwrap_or("");
    let profile_name = args
        .get("profileName")
        .and_then(Value::as_str)
        .unwrap_or("");
    if profile_id.is_empty() && profile_name.is_empty() {
        return Err(ToolError::new(
            "PROFILE_REQUIRED",
            "Provide profileId or profileName.",
        ));
    }
    let reference = if !profile_id.is_empty() {
        profile_id
    } else {
        profile_name
    };
    resolve_telnet_profile_by_ref(reference, ctx)
}

#[derive(Debug, Clone)]
pub struct ResolvedSerialConfig {
    pub profile_id: String,
    pub profile_name: String,
    pub path: String,
    pub baud_rate: u32,
    pub data_bits: u8,
    pub stop_bits: f32,
    pub parity: String,
    pub rtscts: bool,
    pub xon: bool,
    pub xoff: bool,
}

impl ResolvedSerialConfig {
    pub fn label(&self) -> String {
        if !self.profile_name.is_empty() {
            self.profile_name.clone()
        } else {
            self.profile_id.clone()
        }
    }
}

fn is_serial_profile(profile: &Profile) -> bool {
    profile
        .profile_data
        .get("SERIAL_TERMINAL")
        .and_then(Value::as_object)
        .and_then(|data| data.get("path"))
        .and_then(Value::as_str)
        .is_some_and(|path| !path.trim().is_empty())
}

fn numeric_field(map: &Map<String, Value>, key: &str) -> Option<f64> {
    match map.get(key) {
        Some(Value::Number(n)) => n.as_f64(),
        Some(Value::String(s)) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

fn numeric_u64(map: &Map<String, Value>, key: &str, fallback: u64) -> u64 {
    numeric_field(map, key)
        .filter(|n| n.is_finite() && *n > 0.0)
        .map(|n| n as u64)
        .unwrap_or(fallback)
}

fn truthy_field(map: &Map<String, Value>, key: &str) -> bool {
    match map.get(key) {
        Some(Value::Bool(v)) => *v,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|v| v != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        _ => false,
    }
}

pub fn resolve_serial_profile_by_ref(
    reference: &str,
    ctx: &ToolContext,
) -> Result<ResolvedSerialConfig, ToolError> {
    let profiles = ctx.load_profiles()?;
    let profile = find_profile_by_ref(reference, &profiles, false)?;
    resolve_serial_profile(&profile)
}

fn resolve_serial_profile(profile: &Profile) -> Result<ResolvedSerialConfig, ToolError> {
    if !is_serial_profile(profile) {
        return Err(ToolError::new(
            "PROFILE_NOT_SERIAL",
            format!("Profile '{}' is not a Serial profile", profile.name),
        ));
    }
    let data = profile
        .profile_data
        .get("SERIAL_TERMINAL")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            ToolError::new(
                "PROFILE_NOT_SERIAL",
                format!("Profile '{}' is not a Serial profile", profile.name),
            )
        })?;
    let path = str_field(data, "path").ok_or_else(|| {
        ToolError::new(
            "PROFILE_NOT_SERIAL",
            format!("Profile '{}' is not a Serial profile", profile.name),
        )
    })?;
    let baud_rate = numeric_u64(data, "baudRate", 9600) as u32;
    let data_bits = numeric_u64(data, "dataBits", 8).clamp(5, 8) as u8;
    let stop_bits = numeric_field(data, "stopBits")
        .filter(|v| *v > 0.0)
        .unwrap_or(1.0) as f32;
    let parity = str_field(data, "parity").unwrap_or_else(|| "none".to_string());
    Ok(ResolvedSerialConfig {
        profile_id: profile.id.clone(),
        profile_name: profile.name.clone(),
        path,
        baud_rate,
        data_bits,
        stop_bits,
        parity,
        rtscts: truthy_field(data, "rtscts"),
        xon: truthy_field(data, "xon"),
        xoff: truthy_field(data, "xoff"),
    })
}

pub fn resolve_agent_serial_profile_config(
    args: &Value,
    ctx: &ToolContext,
) -> Result<ResolvedSerialConfig, ToolError> {
    assert_profile_connection_args(args)?;
    let profile_id = args.get("profileId").and_then(Value::as_str).unwrap_or("");
    let profile_name = args
        .get("profileName")
        .and_then(Value::as_str)
        .unwrap_or("");
    if profile_id.is_empty() && profile_name.is_empty() {
        return Err(ToolError::new(
            "PROFILE_REQUIRED",
            "Provide profileId or profileName.",
        ));
    }
    let reference = if !profile_id.is_empty() {
        profile_id
    } else {
        profile_name
    };
    resolve_serial_profile_by_ref(reference, ctx)
}

fn profile_needs_secrets(profile: &Profile) -> bool {
    ssh_data(profile)
        .map(|sh| str_field(sh, "authType").as_deref() == Some("secret"))
        .unwrap_or(false)
}

fn resolve_profile(
    profile: &Profile,
    _profiles: &[Profile],
    secrets: Option<&[Secret]>,
    _ctx: &ToolContext,
) -> Result<ResolvedSshConfig, ToolError> {
    let sh = ssh_data(profile).ok_or_else(|| {
        ToolError::new(
            "PROFILE_NOT_SSH",
            format!("Profile '{}' is not an SSH profile", profile.name),
        )
    })?;
    let host = str_field(sh, "host").ok_or_else(|| {
        ToolError::new(
            "PROFILE_NOT_SSH",
            format!("Profile '{}' is not an SSH profile", profile.name),
        )
    })?;
    let port = sh
        .get("port")
        .and_then(Value::as_u64)
        .filter(|p| *p > 0 && *p <= 65535)
        .map(|p| p as u32)
        .unwrap_or(22);

    let mut config = ResolvedSshConfig {
        profile_id: profile.id.clone(),
        profile_name: profile.name.clone(),
        host,
        port,
        username: String::new(),
        password: None,
        private_key: None,
        passphrase: None,
        proxy: None,
        jumper: None,
    };

    let auth_type = str_field(sh, "authType").unwrap_or_else(|| "login".into());
    let secret_id = str_field(sh, "secretId");
    if auth_type == "secret" {
        if let Some(secret_id) = secret_id {
            let secrets = secrets.ok_or_else(|| {
                ToolError::new(
                    "PROFILE_RESOLVE_FAILED",
                    format!("Secrets were not loaded for profile '{}'", profile.name),
                )
            })?;
            let secret = secrets.iter().find(|s| s.id == secret_id).ok_or_else(|| {
                ToolError::new(
                    "SECRET_NOT_FOUND",
                    format!("Secret not found for profile '{}'", profile.name),
                )
            })?;
            if !secret.login.is_empty() {
                config.username = secret.login.clone();
            }
            let secret_type = secret.secret_type.to_lowercase();
            if secret_type == "ssh_key" {
                config.private_key = Some(secret.key.replace("\\n", "\n"));
                if !secret.passphrase.is_empty() {
                    config.passphrase = Some(secret.passphrase.clone());
                }
            } else if !secret.password.is_empty() {
                config.password = Some(secret.password.clone());
            }
        }
    } else {
        config.username = str_field(sh, "login").unwrap_or_default();
        config.password = str_field(sh, "password");
    }
    if config.username.is_empty() {
        return Err(ToolError::new(
            "PROFILE_RESOLVE_FAILED",
            format!("No username resolved for profile '{}'", profile.name),
        ));
    }
    if let Some(private_key_path) = str_field(sh, "privateKey") {
        let expanded = expand_home(&private_key_path);
        let key = std::fs::read_to_string(&expanded).map_err(|err| {
            ToolError::new(
                "PROFILE_RESOLVE_FAILED",
                format!(
                    "Failed to read private key for profile '{}': {err}",
                    profile.name
                ),
            )
        })?;
        config.private_key = Some(key);
    }
    Ok(config)
}

fn resolve_profile_proxy(
    profile: &Profile,
    ctx: &ToolContext,
) -> Result<Option<SshProxyConfig>, ToolError> {
    if profile.proxy_id.trim().is_empty() {
        return Ok(None);
    }
    resolve_proxy_by_id(ctx, &profile.proxy_id).map_err(|err| {
        let code = if err.code == "PROXY_NOT_FOUND" {
            "PROXY_NOT_FOUND"
        } else {
            "PROXY_RESOLVE_FAILED"
        };
        ToolError::new(
            code,
            format!(
                "Failed to resolve proxy for profile '{}': {err}",
                profile.name
            ),
        )
    })
}

/// Resolve a proxy id from proxies.json (with its optional secret) into an
/// ssh2-style proxy config. Public so non-agent callers (tunnels / GUI) can
/// share the exact same validation as profile-based connections.
pub fn resolve_proxy_by_id(
    ctx: &ToolContext,
    proxy_id: &str,
) -> Result<Option<SshProxyConfig>, ToolError> {
    let proxy_id = proxy_id.trim();
    if proxy_id.is_empty() {
        return Ok(None);
    }
    let proxies = ctx.load_proxies().map_err(|err| {
        ToolError::new(
            "PROXY_RESOLVE_FAILED",
            format!("Failed to load proxies: {err}"),
        )
    })?;
    let proxy = proxies
        .into_iter()
        .find(|p| p.id == proxy_id)
        .ok_or_else(|| {
            ToolError::new(
                "PROXY_NOT_FOUND",
                format!("Proxy '{proxy_id}' was not found"),
            )
        })?;
    if proxy.host.trim().is_empty() {
        return Err(ToolError::new(
            "PROXY_RESOLVE_FAILED",
            format!("Proxy '{}' has no host configured", proxy.id),
        ));
    }
    let mut username = None;
    let mut password = None;
    if let Some(secret_id) = proxy.secret_id.as_deref().filter(|s| !s.is_empty()) {
        if let Ok(secrets) = ctx.load_secrets() {
            if let Some(secret) = secrets.into_iter().find(|s| s.id == secret_id) {
                if !secret.login.is_empty() {
                    username = Some(secret.login);
                }
                if !secret.password.is_empty() {
                    password = Some(secret.password);
                }
            }
        }
    }
    Ok(Some(SshProxyConfig {
        kind: proxy.proxy_type,
        host: proxy.host,
        port: if proxy.port == 0 { 8080 } else { proxy.port },
        username,
        password,
    }))
}

#[derive(Debug, Clone)]
pub struct ResolvedTunnel {
    pub tunnel_id: String,
    pub tunnel_name: String,
    pub profile_id: String,
    pub profile_name: String,
    pub rule: TunnelRule,
    pub ssh_config: SshConfig,
}

/// Resolve a saved tunnel (re-reading the encrypted tunnels file server-side)
/// into a validated forwarding rule and a ready SSH config. Mirrors v1
/// RuntimeAPI.resolveTunnel: only the tunnel id crosses the IPC boundary.
pub fn resolve_tunnel_by_id(
    tunnel_id: &str,
    ctx: &ToolContext,
) -> Result<ResolvedTunnel, ToolError> {
    let tunnels = ctx.load_tunnels()?;
    let tunnel = tunnels
        .into_iter()
        .find(|t| t.id == tunnel_id)
        .ok_or_else(|| ToolError::new("TUNNEL_NOT_FOUND", format!("Tunnel not found: {tunnel_id}")))?;
    let raw = serde_json::to_value(&tunnel)
        .map_err(|err| ToolError::new("TUNNEL_RESOLVE_FAILED", err.to_string()))?;
    let rule = normalize_tunnel_rule(&raw)
        .map_err(|err| ToolError::new("TUNNEL_INVALID", err.to_string()))?;
    let label = format!("Tunnel '{}'", tunnel.name);
    let conn = &tunnel.connection;
    let mode = conn.mode.as_str();
    let mut ssh_config;
    let profile_id;
    let profile_name;
    if mode.is_empty() || mode == "profile" {
        let pid = conn
            .profile_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                ToolError::new("TUNNEL_INVALID", format!("{label} has no SSH profile selected"))
            })?;
        let profiles = ctx.load_profiles()?;
        let profile = profiles
            .iter()
            .find(|p| p.id == pid)
            .ok_or_else(|| ToolError::new("PROFILE_NOT_FOUND", format!("Profile not found: {pid}")))?;
        if profile.profile_type != "SSH_TERMINAL" {
            return Err(ToolError::new(
                "TUNNEL_INVALID",
                format!(
                    "{label} needs an SSH profile (got {})",
                    if profile.profile_type.is_empty() { "unknown type" } else { &profile.profile_type }
                ),
            ));
        }
        let resolved = resolve_ssh_profile_by_ref(pid, true, ctx)?;
        profile_id = resolved.profile_id.clone();
        profile_name = resolved.profile_name.clone();
        ssh_config = SshConfig {
            profile_id: resolved.profile_id,
            host: resolved.host,
            port: resolved.port,
            username: resolved.username,
            password: resolved.password,
            private_key: resolved.private_key,
            passphrase: resolved.passphrase,
            profile_label: Some(resolved.profile_name),
            proxy: resolved.proxy,
            jumper: resolved.jumper,
        };
    } else if mode == "adhoc" {
        if conn.host.as_deref().unwrap_or("").trim().is_empty() {
            return Err(ToolError::new("TUNNEL_INVALID", format!("{label} has no host configured")));
        }
        let host = conn.host.clone().unwrap_or_default();
        let port = conn.port.filter(|p| *p > 0).unwrap_or(22);
        let mut username = String::new();
        let mut password = None;
        let mut private_key = None;
        let mut passphrase = None;
        if conn.auth_type.as_deref() == Some("secret") {
            let secret_id = conn.secret_id.as_deref().ok_or_else(|| {
                ToolError::new("TUNNEL_INVALID", format!("{label} has no secret selected"))
            })?;
            let secrets = ctx.load_secrets()?;
            let secret = secrets.into_iter().find(|s| s.id == secret_id).ok_or_else(|| {
                ToolError::new("SECRET_NOT_FOUND", format!("Secret not found: {secret_id}"))
            })?;
            username = secret.login.clone();
            match secret.secret_type.to_ascii_lowercase().as_str() {
                "login_password" => {
                    password = Some(secret.password.clone());
                }
                "ssh_key" => {
                    private_key = Some(secret.key.replace("\\n", "\n"));
                    if !secret.passphrase.is_empty() {
                        passphrase = Some(secret.passphrase.clone());
                    }
                }
                "password_only" => {
                    password = Some(secret.password.clone());
                }
                other => {
                    return Err(ToolError::new(
                        "TUNNEL_INVALID",
                        format!("{label}: unsupported secret type '{other}'"),
                    ));
                }
            }
        } else {
            if let Some(login) = conn.login.as_deref() {
                if !login.is_empty() {
                    username = login.to_string();
                }
            }
            password = conn.password.clone().filter(|p| !p.is_empty());
        }
        let proxy = match conn.proxy_id.as_deref() {
            Some(pid) if !pid.trim().is_empty() => resolve_proxy_by_id(ctx, pid)?,
            _ => None,
        };
        ssh_config = SshConfig {
            profile_id: String::new(),
            host,
            port,
            username,
            password,
            private_key,
            passphrase,
            profile_label: Some(tunnel.name.clone()),
            proxy,
            jumper: None,
        };
        profile_id = String::new();
        profile_name = String::new();
    } else {
        return Err(ToolError::new(
            "TUNNEL_INVALID",
            format!("{label} has unknown connection mode '{mode}'"),
        ));
    }
    if ssh_config.profile_label.as_deref().unwrap_or("").is_empty() {
        ssh_config.profile_label = Some(tunnel.name.clone());
    }
    Ok(ResolvedTunnel {
        tunnel_id: tunnel.id.clone(),
        tunnel_name: tunnel.name.clone(),
        profile_id,
        profile_name,
        rule,
        ssh_config,
    })
}

#[derive(Debug, Clone)]
pub struct ResolvedFtpConfig {
    pub profile_id: String,
    pub profile_name: String,
    pub host: String,
    pub port: u32,
    pub username: String,
    pub password: String,
    pub secured: bool,
}

impl ResolvedFtpConfig {
    pub fn label(&self) -> String {
        if !self.profile_name.is_empty() {
            self.profile_name.clone()
        } else {
            self.profile_id.clone()
        }
    }
}

fn is_ftp_profile(profile: &Profile) -> bool {
    profile
        .profile_data
        .get("FTP_FILE_EXPLORER")
        .and_then(Value::as_object)
        .and_then(|data| data.get("host"))
        .and_then(Value::as_str)
        .is_some_and(|host| !host.trim().is_empty())
}

pub fn resolve_ftp_profile_by_ref(
    reference: &str,
    ctx: &ToolContext,
) -> Result<ResolvedFtpConfig, ToolError> {
    let profiles = ctx.load_profiles()?;
    let profile = find_profile_by_ref(reference, &profiles, false)?;
    resolve_ftp_profile(&profile, ctx)
}

fn resolve_ftp_profile(profile: &Profile, ctx: &ToolContext) -> Result<ResolvedFtpConfig, ToolError> {
    if !is_ftp_profile(profile) {
        return Err(ToolError::new(
            "PROFILE_NOT_FTP",
            format!("Profile '{}' is not an FTP profile", profile.name),
        ));
    }
    let data = profile
        .profile_data
        .get("FTP_FILE_EXPLORER")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            ToolError::new(
                "PROFILE_NOT_FTP",
                format!("Profile '{}' is not an FTP profile", profile.name),
            )
        })?;
    let host = str_field(data, "host").ok_or_else(|| {
        ToolError::new(
            "PROFILE_NOT_FTP",
            format!("Profile '{}' is not an FTP profile", profile.name),
        )
    })?;
    let port = data
        .get("port")
        .and_then(Value::as_u64)
        .filter(|p| *p > 0 && *p <= 65535)
        .map(|p| p as u32)
        .unwrap_or(21);
    let secured = match data.get("secured") {
        Some(Value::Bool(v)) => *v,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true") || s == "1",
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        _ => false,
    };

    let auth_type = str_field(data, "authType").unwrap_or_else(|| "login".into());
    let secret_id = str_field(data, "secretId");
    let mut username = "anonymous".to_string();
    let mut password = "anonymous@".to_string();

    if auth_type == "secret" || secret_id.is_some() {
        if let Some(secret_id) = secret_id {
            let secrets = ctx.load_secrets()?;
            let secret = secrets.iter().find(|s| s.id == secret_id).ok_or_else(|| {
                ToolError::new(
                    "SECRET_NOT_FOUND",
                    format!("Secret not found for profile '{}'", profile.name),
                )
            })?;
            let secret_type = secret.secret_type.to_lowercase();
            match secret_type.as_str() {
                "login_password" | "password_only" => {
                    if !secret.login.is_empty() {
                        username = secret.login.clone();
                    }
                    if !secret.password.is_empty() {
                        password = secret.password.clone();
                    } else if !secret.passphrase.is_empty() {
                        password = secret.passphrase.clone();
                    }
                }
                _ => {}
            }
        }
    } else {
        if let Some(login) = str_field(data, "login") {
            username = login;
        }
        if let Some(pw) = str_field(data, "password") {
            password = pw;
        }
    }

    Ok(ResolvedFtpConfig {
        profile_id: profile.id.clone(),
        profile_name: profile.name.clone(),
        host,
        port,
        username,
        password,
        secured,
    })
}

pub fn resolve_agent_ftp_profile_config(
    args: &Value,
    ctx: &ToolContext,
) -> Result<ResolvedFtpConfig, ToolError> {
    assert_profile_connection_args(args)?;
    let profile_id = args.get("profileId").and_then(Value::as_str).unwrap_or("");
    let profile_name = args
        .get("profileName")
        .and_then(Value::as_str)
        .unwrap_or("");
    if profile_id.is_empty() && profile_name.is_empty() {
        return Err(ToolError::new(
            "PROFILE_REQUIRED",
            "Provide profileId or profileName.",
        ));
    }
    let reference = if !profile_id.is_empty() {
        profile_id
    } else {
        profile_name
    };
    resolve_ftp_profile_by_ref(reference, ctx)
}

#[derive(Debug, Clone)]
pub struct ResolvedSambaConfig {
    pub profile_id: String,
    pub profile_name: String,
    pub host: String,
    pub port: u32,
    pub share: String,
    pub username: String,
    pub password: String,
    pub domain: String,
}

impl ResolvedSambaConfig {
    pub fn label(&self) -> String {
        if !self.profile_name.is_empty() { self.profile_name.clone() } else { self.profile_id.clone() }
    }
}

fn is_samba_profile(profile: &Profile) -> bool {
    profile.profile_data.get("SAMBA_FILE_EXPLORER").and_then(Value::as_object)
        .and_then(|d| d.get("share")).and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

pub fn resolve_samba_profile_by_ref(reference: &str, ctx: &ToolContext) -> Result<ResolvedSambaConfig, ToolError> {
    let profiles = ctx.load_profiles()?;
    let profile = find_profile_by_ref(reference, &profiles, false)?;
    resolve_samba_profile(&profile, ctx)
}

fn resolve_samba_profile(profile: &Profile, ctx: &ToolContext) -> Result<ResolvedSambaConfig, ToolError> {
    if !is_samba_profile(profile) {
        return Err(ToolError::new("PROFILE_NOT_SAMBA", format!("Profile '{}' is not a Samba profile", profile.name)));
    }
    let data = profile.profile_data.get("SAMBA_FILE_EXPLORER").and_then(Value::as_object)
        .ok_or_else(|| ToolError::new("PROFILE_NOT_SAMBA", format!("Profile '{}' is not a Samba profile", profile.name)))?;
    let share_raw = str_field(data, "share").unwrap_or_default();
    let (host, share, _rest) = yaet_connectors::split_share_location(&share_raw);
    if host.is_empty() || share.is_empty() {
        return Err(ToolError::new("PROFILE_NOT_SAMBA", format!("Profile '{}' has invalid Samba share location", profile.name)));
    }
    let port = data.get("port").and_then(Value::as_u64).filter(|p| *p > 0 && *p <= 65535).map(|p| p as u32).unwrap_or(445);
    let domain = str_field(data, "domain").unwrap_or_else(|| "WORKGROUP".into());
    let auth_type = str_field(data, "authType").unwrap_or_else(|| "login".into());
    let secret_id = str_field(data, "secretId");
    let mut username = String::new();
    let mut password = String::new();
    if auth_type == "secret" || secret_id.is_some() {
        if let Some(secret_id) = secret_id {
            let secrets = ctx.load_secrets()?;
            let secret = secrets.iter().find(|s| s.id == secret_id).ok_or_else(|| ToolError::new("SECRET_NOT_FOUND", format!("Secret not found for profile '{}'", profile.name)))?;
            match secret.secret_type.to_lowercase().as_str() {
                "login_password" | "password_only" => {
                    if !secret.login.is_empty() { username = secret.login.clone(); }
                    if !secret.password.is_empty() { password = secret.password.clone(); }
                }
                _ => {}
            }
        }
    } else {
        username = str_field(data, "login").unwrap_or_default();
        password = str_field(data, "password").unwrap_or_default();
    }
    if username.is_empty() { username = "guest".into(); }
    Ok(ResolvedSambaConfig { profile_id: profile.id.clone(), profile_name: profile.name.clone(), host, port, share, username, password, domain })
}

pub fn resolve_agent_samba_profile_config(args: &Value, ctx: &ToolContext) -> Result<ResolvedSambaConfig, ToolError> {
    assert_profile_connection_args(args)?;
    let profile_id = args.get("profileId").and_then(Value::as_str).unwrap_or("");
    let profile_name = args.get("profileName").and_then(Value::as_str).unwrap_or("");
    if profile_id.is_empty() && profile_name.is_empty() {
        return Err(ToolError::new("PROFILE_REQUIRED", "Provide profileId or profileName."));
    }
    let reference = if !profile_id.is_empty() { profile_id } else { profile_name };
    resolve_samba_profile_by_ref(reference, ctx)
}

#[derive(Debug, Clone)]
pub struct ResolvedWinrmConfig {
    pub profile_id: String,
    pub profile_name: String,
    pub host: String,
    pub port: u32,
    pub username: String,
    pub password: String,
    pub use_https: bool,
}
impl ResolvedWinrmConfig {
    pub fn label(&self) -> String { if !self.profile_name.is_empty() { self.profile_name.clone() } else { self.profile_id.clone() } }
}
fn is_winrm_profile(profile: &Profile) -> bool {
    profile.profile_data.get("WIN_RM_TERMINAL").and_then(Value::as_object)
        .and_then(|d| d.get("host")).and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty())
}
pub fn resolve_winrm_profile_by_ref(reference: &str, ctx: &ToolContext) -> Result<ResolvedWinrmConfig, ToolError> {
    let profiles = ctx.load_profiles()?;
    let profile = find_profile_by_ref(reference, &profiles, false)?;
    resolve_winrm_profile(&profile, ctx)
}
fn resolve_winrm_profile(profile: &Profile, ctx: &ToolContext) -> Result<ResolvedWinrmConfig, ToolError> {
    if !is_winrm_profile(profile) { return Err(ToolError::new("PROFILE_NOT_WINRM", format!("Profile '{}' is not a WinRM profile", profile.name))); }
    let data = profile.profile_data.get("WIN_RM_TERMINAL").and_then(Value::as_object)
        .ok_or_else(|| ToolError::new("PROFILE_NOT_WINRM", format!("Profile '{}' is not a WinRM profile", profile.name)))?;
    let host = str_field(data, "host").ok_or_else(|| ToolError::new("PROFILE_NOT_WINRM", format!("Profile '{}' is not a WinRM profile", profile.name)))?;
    let port = data.get("port").and_then(Value::as_u64).filter(|p| *p>0 && *p<=65535).map(|p| p as u32).unwrap_or(5985);
    let use_https = matches!(data.get("useHttps"), Some(Value::Bool(true))) || port == 5986;
    let auth_type = str_field(data, "authType").unwrap_or_else(|| "login".into());
    let secret_id = str_field(data, "secretId");
    let mut username = str_field(data, "login").unwrap_or_default();
    let mut password = str_field(data, "password").unwrap_or_default();
    if auth_type == "secret" || secret_id.is_some() {
        if let Some(secret_id) = secret_id {
            let secrets = ctx.load_secrets()?;
            let secret = secrets.iter().find(|s| s.id == secret_id).ok_or_else(|| ToolError::new("SECRET_NOT_FOUND", format!("Secret not found for profile '{}'", profile.name)))?;
            match secret.secret_type.to_lowercase().as_str() {
                "login_password" | "password_only" => { if !secret.login.is_empty() { username = secret.login.clone(); } if !secret.password.is_empty() { password = secret.password.clone(); } }
                _ => {}
            }
        }
    }
    Ok(ResolvedWinrmConfig { profile_id: profile.id.clone(), profile_name: profile.name.clone(), host, port, username, password, use_https })
}

pub fn resolve_agent_winrm_profile_config(args: &Value, ctx: &ToolContext) -> Result<ResolvedWinrmConfig, ToolError> {
    assert_profile_connection_args(args)?;
    let profile_id = args.get("profileId").and_then(Value::as_str).unwrap_or("");
    let profile_name = args.get("profileName").and_then(Value::as_str).unwrap_or("");
    if profile_id.is_empty() && profile_name.is_empty() { return Err(ToolError::new("PROFILE_REQUIRED", "Provide profileId or profileName.")); }
    let reference = if !profile_id.is_empty() { profile_id } else { profile_name };
    resolve_winrm_profile_by_ref(reference, ctx)
}

fn resolve_profile_jumper(
    profile: &Profile,
    profiles: &[Profile],
    ctx: &ToolContext,
) -> Result<Option<Box<SshConfig>>, ToolError> {
    let Some(sh) = ssh_data(profile) else {
        return Ok(None);
    };
    let Some(jumper_id) = str_field(sh, "jumperProfileId") else {
        return Ok(None);
    };
    if jumper_id == profile.id {
        return Ok(None);
    }
    let Some(jumper) = profiles
        .iter()
        .find(|p| p.id == jumper_id && is_ssh_profile(p))
    else {
        return Ok(None);
    };
    let secrets = if profile_needs_secrets(jumper) {
        Some(ctx.load_secrets()?)
    } else {
        None
    };
    let resolved = match resolve_profile(jumper, profiles, secrets.as_deref(), ctx) {
        Ok(resolved) => resolved,
        Err(_) => return Ok(None),
    };
    let proxy = resolve_profile_proxy(jumper, ctx).ok().flatten();
    let label = if resolved.profile_name.is_empty() {
        resolved.profile_id.clone()
    } else {
        resolved.profile_name.clone()
    };
    Ok(Some(Box::new(SshConfig {
        profile_id: resolved.profile_id,
        host: resolved.host,
        port: resolved.port,
        username: resolved.username,
        password: resolved.password,
        private_key: resolved.private_key,
        passphrase: resolved.passphrase,
        profile_label: Some(label),
        proxy,
        jumper: None,
    })))
}

fn expand_home(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = dirs_home() {
            return home.join(rest);
        }
    }
    PathBuf::from(path)
}

fn dirs_home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("USERPROFILE").map(PathBuf::from))
}
