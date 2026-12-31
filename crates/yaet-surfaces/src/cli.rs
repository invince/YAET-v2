//! `yaet2` headless CLI: mcp | acp | masterkey | doctor | known-hosts |
//! profiles | replay | cloud. Human commands are wrapped in `yaet-exec`
//! human execution (ingress/result audit, `cli:<name>` entries).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::{json, Value};
use yaet_core::{ConfigStore, KnownHosts, YaetEnv};
use yaet_exec::{run_human, Actor, ExecutionContext};
use yaet_keyring::{resolve_master_key_with, Keyring};
use yaet_session::parse_asciinema;

use crate::{load_runtime, ssh_config};

pub const HELP: &str = "YAET CLI - MCP/ACP server and headless utilities

Usage:
  yaet2 <command> [options]

Commands:
  mcp           Start MCP server (Model Context Protocol, stdio)
  acp           Start ACP server (Agent Communication Protocol, stdio)
  masterkey     Manage the master key on headless machines (set|check|upgrade)
  doctor        Local self-check for headless machines
  known-hosts   Host-key management (probe|pin|import|list)
  profiles      OpenSSH migration (import-ssh-config|export-ssh-config)
  replay        Replay an asciinema v2 recording (.cast) to stdout
  cloud         Cloud sync (status|plan|download|setup)

Options:
  --help        Show this help
";

fn config_dir() -> PathBuf {
    yaet_core::app_config_path()
}

fn die(message: String) -> ExitCode {
    eprintln!("Error: {message}");
    ExitCode::from(1)
}

pub async fn run(args: Vec<String>) -> ExitCode {
    let mut it = args.into_iter();
    let Some(command) = it.next() else {
        print!("{HELP}");
        return ExitCode::SUCCESS;
    };
    if command == "--help" || command == "-h" {
        print!("{HELP}");
        return ExitCode::SUCCESS;
    }
    let rest: Vec<String> = it.collect();
    match command.as_str() {
        "mcp" => {
            // mcp/acp are servers, not one-shot commands: tool calls are
            // audited per request by the execution lifecycle.
            match load_runtime() {
                Ok(runtime) => {
                    let runtime = Box::leak(Box::new(runtime));
                    match crate::mcp::run_stdio(runtime).await {
                        Ok(()) => ExitCode::SUCCESS,
                        Err(err) => die(err),
                    }
                }
                Err(err) => die(err),
            }
        }
        "acp" => match load_runtime() {
            Ok(runtime) => {
                let runtime = Box::leak(Box::new(runtime));
                match crate::acp::run_stdio(runtime).await {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(err) => die(err),
                }
            }
            Err(err) => die(err),
        },
        "doctor" => run_audited("doctor", &rest, run_doctor).await,
        "masterkey" => run_audited("masterkey", &rest, run_masterkey).await,
        "known-hosts" => run_audited("known-hosts", &rest, run_known_hosts).await,
        "profiles" => run_audited("profiles", &rest, run_profiles).await,
        "replay" => run_audited("replay", &rest, run_replay).await,
        "cloud" => run_audited("cloud", &rest, run_cloud).await,
        other => {
            eprintln!("Unknown command: {other}");
            print!("{HELP}");
            ExitCode::from(1)
        }
    }
}

async fn run_audited<F, Fut>(name: &str, argv: &[String], f: F) -> ExitCode
where
    F: FnOnce(Vec<String>) -> Fut,
    Fut: std::future::Future<Output = Result<i32, String>>,
{
    let tool = format!("cli:{name}");
    let args = Value::Array(argv.iter().map(|a| json!(a)).collect());
    let context = ExecutionContext::new("cli")
        .with_actor(Actor::user())
        .with_tool_name(tool.clone());
    let argv_owned = argv.to_vec();
    let result: Result<Value, _> = run_human(&tool, args, context, move || async move {
        let code = f(argv_owned)
            .await
            .map_err(|e| yaet_exec::ExecutionError::new(e).with_code("CLI_ERROR"))?;
        Ok(json!({ "exitCode": code }))
    })
    .await;
    match result {
        Ok(value) => {
            let code = value
                .get("exitCode")
                .and_then(Value::as_i64)
                .unwrap_or(0) as u8;
            ExitCode::from(code)
        }
        Err(err) => {
            if err.code.as_deref() == Some("AUDIT_UNAVAILABLE") {
                return ExitCode::from(78); // EX_CONFIG
            }
            die(err.message)
        }
    }
}

fn keyring_for_env() -> Keyring {
    let env = YaetEnv::detect();
    Keyring::new(config_dir(), env)
}

fn parse_master_key_flag(argv: &[String]) -> Option<String> {
    let mut i = 0;
    while i < argv.len() {
        if argv[i] == "--master-key" && i + 1 < argv.len() {
            return Some(argv[i + 1].clone());
        }
        i += 1;
    }
    None
}

fn resolve_key(explicit: Option<String>) -> Result<(String, String), String> {
    let ring = keyring_for_env();
    let resolved = resolve_master_key_with(explicit.as_deref(), |name| std::env::var(name).ok(), Some(&ring))
        .map_err(|e| e.to_string())?;
    Ok((resolved.key, resolved.source))
}

fn encrypted_files() -> [&'static str; 5] {
    [
        yaet_core::PROFILES_JSON,
        yaet_core::SECRETS_JSON,
        yaet_core::CLOUD_JSON,
        yaet_core::PROXIES_JSON,
        yaet_core::TUNNELS_JSON,
    ]
}

async fn run_doctor(argv: Vec<String>) -> Result<i32, String> {
    for a in &argv {
        if a != "--fix-shim" {
            return Err(format!("Unknown option: {a}"));
        }
    }
    let dir = config_dir();
    let mut failed = false;
    let mut fail = |m: String| {
        eprintln!("[FAIL] {m}");
        failed = true;
    };
    if dir.exists() {
        println!("[OK]   config dir {}", dir.display());
    } else {
        fail(format!("config dir missing: {}", dir.display()));
        return Ok(1);
    }
    let key = match resolve_key(None) {
        Ok((key, source)) => {
            println!("[OK]   master key resolves from {source} (length {})", key.len());
            key
        }
        Err(err) => {
            eprintln!("[FAIL] master key: {err}");
            return Ok(1);
        }
    };
    let store = ConfigStore::new(&dir);
    let settings_path = dir.join(yaet_core::SETTINGS_JSON);
    if !settings_path.exists() {
        println!("[WARN] settings.json missing (app defaults will apply)");
    } else {
        match store.load_json(yaet_core::SETTINGS_JSON) {
            Ok(_) => println!("[OK]   settings.json parses"),
            Err(_) => fail("settings.json is not valid JSON".into()),
        }
    }
    let mut legacy = Vec::new();
    for file in encrypted_files() {
        let path = dir.join(file);
        if !path.exists() {
            println!("[WARN] {file} missing");
            continue;
        }
        let raw = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
        let version = yaet_cipher::cipher_version_of(raw.trim());
        match yaet_cipher::decrypt_string(raw.trim(), &key) {
            Ok(plain) => {
                if serde_json::from_str::<Value>(&plain).is_err() {
                    fail(format!("{file}: decrypted payload is not valid JSON"));
                } else {
                    println!("[OK]   {file} decrypts (envelope v{version})");
                    if version != yaet_cipher::CIPHER_VERSION {
                        legacy.push(format!("{file}=v{version}"));
                    }
                }
            }
            Err(err) => fail(format!("{file}: {err}")),
        }
    }
    if !legacy.is_empty() {
        println!("[WARN] legacy ciphertext: {} — run 'yaet masterkey upgrade'", legacy.join(", "));
    }
    if failed {
        return Ok(1);
    }
    println!("doctor: all checks passed.");
    Ok(0)
}


async fn run_masterkey(argv: Vec<String>) -> Result<i32, String> {
    let Some(sub) = argv.first() else {
        return Err("Usage: yaet masterkey set|check|upgrade [--key <key>] [--file <path>] [--force]".into());
    };
    let rest = &argv[1..];
    match sub.as_str() {
        "set" => {
            let mut file = std::env::var("YAET_MASTER_KEY_FILE")
                .ok()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| config_dir().join(".masterkey"));
            let mut key: Option<String> = None;
            let mut force = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--file" => {
                        i += 1;
                        file = PathBuf::from(rest.get(i).ok_or("--file requires a value")?);
                    }
                    "--key" => {
                        i += 1;
                        key = Some(rest.get(i).ok_or("--key requires a value")?.clone());
                    }
                    "--force" => force = true,
                    other => return Err(format!("Unknown option: {other}")),
                }
                i += 1;
            }
            let Some(key) = key else {
                return Err("masterkey set requires --key <key> (or run the GUI to use the keyring)".into());
            };
            if key.is_empty() {
                return Err("Empty master key, aborted.".into());
            }
            if file.exists() && !force {
                return Err(format!("Key file exists: {} (use --force to overwrite).", file.display()));
            }
            let profiles_path = config_dir().join(yaet_core::PROFILES_JSON);
            if profiles_path.exists() && !force {
                let raw = std::fs::read_to_string(&profiles_path).map_err(|e| e.to_string())?;
                yaet_cipher::decrypt_string(raw.trim(), &key)
                    .map_err(|_| "Key does not decrypt profiles.json (use --force to overwrite).".to_string())?;
                println!("Verified against profiles.json.");
            }
            if let Some(parent) = file.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&file, format!("{key}\n")).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600));
            }
            println!("Master key written to {} (0600).", file.display());
            Ok(0)
        }
        "check" => {
            let (key, source) = resolve_key(parse_master_key_flag(rest))?;
            let profiles_path = config_dir().join(yaet_core::PROFILES_JSON);
            if !profiles_path.exists() {
                println!("Key resolved from {source} (length {}). No profiles.json yet — nothing to verify against.", key.len());
                return Ok(0);
            }
            let raw = std::fs::read_to_string(&profiles_path).map_err(|e| e.to_string())?;
            yaet_cipher::decrypt_string(raw.trim(), &key)
                .map_err(|e| format!("{e}"))?;
            println!("OK: key from {source} decrypts profiles.json.");
            Ok(0)
        }
        "upgrade" => {
            let (key, source) = resolve_key(parse_master_key_flag(rest))?;
            println!("Master key: from {source}");
            let store = ConfigStore::new(config_dir());
            let mut upgraded = 0;
            for file in encrypted_files() {
                let path = config_dir().join(file);
                if !path.exists() {
                    continue;
                }
                let raw = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
                let trimmed = raw.trim().to_string();
                if yaet_cipher::cipher_version_of(&trimmed) == yaet_cipher::CIPHER_VERSION {
                    continue;
                }
                let plain = yaet_cipher::decrypt_string(&trimmed, &key).map_err(|e| format!("{file}: {e}"))?;
                let fresh = yaet_cipher::encrypt_string(&plain, &key).map_err(|e| format!("{file}: {e}"))?;
                store.save_text(file, &fresh).map_err(|e| e.to_string())?;
                println!("upgraded {file}");
                upgraded += 1;
            }
            println!("done: {upgraded} file(s) upgraded.");
            Ok(0)
        }
        other => Err(format!("Unknown masterkey subcommand: {other}")),
    }
}

async fn run_known_hosts(argv: Vec<String>) -> Result<i32, String> {
    let Some(sub) = argv.first() else {
        return Err("Usage: yaet known-hosts probe|pin|import|list".into());
    };
    let rest = &argv[1..];
    let mut host: Option<String> = None;
    let mut port: Option<u32> = None;
    let mut username: Option<String> = None;
    let mut password: Option<String> = None;
    let mut private_key: Option<String> = None;
    let mut fingerprint: Option<String> = None;
    let mut comment: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let a = rest[i].as_str();
        let next = |i: &mut usize| -> Result<String, String> {
            *i += 1;
            rest.get(*i).cloned().ok_or_else(|| format!("{a} requires a value"))
        };
        match a {
            "--host" => host = Some(next(&mut i)?),
            "--port" => port = next(&mut i)?.parse::<u32>().ok(),
            "--username" => username = Some(next(&mut i)?),
            "--password" => password = Some(next(&mut i)?),
            "--privateKey" => private_key = Some(next(&mut i)?),
            "--fingerprint" => fingerprint = Some(next(&mut i)?),
            "--comment" => comment = Some(next(&mut i)?),
            other if other.starts_with("--") => return Err(format!("Unknown option: {other}")),
            other => positional.push(other.to_string()),
        }
        i += 1;
    }
    let profile_name = positional.first().cloned();
    let ctx = yaet_tools::ToolContext::new(config_dir(), YaetEnv::detect());
    // Human path: manual connection fields are fine here. Build an ad-hoc
    // config either from a saved profile (by name) or from the flags.
    let profile = |name: &str| -> Result<yaet_tools::ResolvedSshConfig, String> {
        yaet_tools::resolve_ssh_profile_by_ref(name, false, &ctx).map_err(|e| e.message)
    };
    match sub.as_str() {
        "list" => {
            let hosts = KnownHosts::new(config_dir());
            let entries = hosts.list().map_err(|e| e.to_string())?;
            for e in entries {
                println!("{}\t{}\t{}\t{}", format_host_port(&e.host, e.port), e.key_type, e.sha256, e.md5);
            }
            Ok(0)
        }
        "import" => {
            let file = positional
                .first()
                .map(PathBuf::from)
                .or_else(|| std::env::var("HOME").ok().map(|h| Path::new(&h).join(".ssh").join("known_hosts")))
                .ok_or("No known_hosts file given")?;
            let hosts = KnownHosts::new(config_dir());
            let counts = hosts.import_open_ssh(&file).map_err(|e| e.to_string())?;
            println!(
                "Imported {} key line(s) from {} ({} skipped: hashed/dupes/comments).",
                counts.added,
                file.display(),
                counts.skipped
            );
            Ok(0)
        }
        "probe" | "pin" => {
            let resolved = match (&profile_name, &host) {
                (Some(name), _) => profile(name)?,
                (None, Some(h)) => yaet_tools::ResolvedSshConfig {
                    profile_id: "cli-adhoc".into(),
                    profile_name: "cli-adhoc".into(),
                    host: h.clone(),
                    port: port.unwrap_or(22),
                    username: username.clone().or_else(|| std::env::var("USER").ok()).unwrap_or_else(|| "root".into()),
                    password: password.clone(),
                    private_key: private_key.as_ref().map(|p| std::fs::read_to_string(expand_home(p)).unwrap_or_default()).filter(|s| !s.is_empty()),
                    passphrase: None,
                    proxy: None,
                    jumper: None,
                },
                _ => return Err("Provide a profileName or --host ...".into()),
            };
            let ssh_config = yaet_connectors::SshConfig {
                profile_id: resolved.profile_id.clone(),
                host: resolved.host.clone(),
                port: resolved.port,
                username: resolved.username.clone(),
                password: resolved.password.clone(),
                private_key: resolved.private_key.clone(),
                passphrase: resolved.passphrase.clone(),
                profile_label: Some(resolved.label()),
                proxy: resolved.proxy.clone(),
                jumper: resolved.jumper.clone(),
            };
            let client = yaet_connectors::SshClient::new(ssh_config, KnownHosts::new(config_dir()));
            println!("Probing {}:{} ...", resolved.host, resolved.port);
            let probe = client.probe_host_key().await.map_err(|e| e.message)?;
            if sub == "probe" {
                println!("  keyType:   {}", probe.key_type);
                println!("  sha256:    {}", probe.sha256);
                println!("  md5:       {}", probe.md5);
                println!("  pin with:  yaet known-hosts pin <target> --fingerprint {}", probe.sha256);
                return Ok(match probe.status {
                    yaet_core::HostKeyStatus::Match => 0,
                    yaet_core::HostKeyStatus::Changed => 3,
                    yaet_core::HostKeyStatus::Unknown => 2,
                });
            }
            let wanted = normalize_fingerprint(fingerprint.as_deref().unwrap_or(""))
                .ok_or("pin requires --fingerprint SHA256:<base64> (the key you trust)")?;
            match probe.status {
                yaet_core::HostKeyStatus::Match => {
                    println!("Host key already pinned and matches — nothing to do.");
                    return Ok(0);
                }
                _ => {}
            }
            let presented = normalize_fingerprint(&probe.sha256).unwrap_or_default();
            if presented != wanted {
                return Err(format!(
                    "Fingerprint mismatch: server presented {}, you asked to pin {}. NOT stored.",
                    probe.sha256,
                    fingerprint.unwrap_or_default()
                ));
            }
            let hosts = KnownHosts::new(config_dir());
            hosts
                .add(
                    &probe.host,
                    Some(probe.port),
                    &probe.key_type,
                    &probe.base64,
                    &comment.unwrap_or_else(|| "pinned via yaet CLI".into()),
                )
                .map_err(|e| e.to_string())?;
            println!(
                "Pinned {} keyType={} ({}).",
                format_host_port(&probe.host, probe.port),
                probe.key_type,
                probe.sha256
            );
            Ok(0)
        }
        other => Err(format!("Unknown known-hosts subcommand: {other}")),
    }
}

fn expand_home(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return Path::new(&home).join(rest);
        }
    }
    PathBuf::from(path)
}

fn format_host_port(host: &str, port: u32) -> String {
    if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    }
}

fn normalize_fingerprint(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut bare = trimmed;
    if bare.len() >= 7 && bare[..7].eq_ignore_ascii_case("sha256:") {
        bare = &bare[7..];
    }
    let bare = bare.trim_end_matches('=');
    if !(40..=50).contains(&bare.len()) {
        return None;
    }
    if !bare
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
    {
        return None;
    }
    Some(bare.to_string())
}

async fn run_profiles(argv: Vec<String>) -> Result<i32, String> {
    let Some(sub) = argv.first() else {
        return Err("Usage: yaet profiles import-ssh-config|export-ssh-config [options]".into());
    };
    let mut file: Option<String> = None;
    let mut overwrite = false;
    let mut dry_run = false;
    let mut i = 1;
    while i < argv.len() {
        match argv[i].as_str() {
            "--file" => {
                i += 1;
                file = Some(argv.get(i).ok_or("--file requires a value")?.clone());
            }
            "--overwrite" => overwrite = true,
            "--dry-run" => dry_run = true,
            other => return Err(format!("Unknown option: {other}")),
        }
        i += 1;
    }
    let (key, _) = resolve_key(None)?;
    let store = ConfigStore::new(config_dir());
    let profiles_path = config_dir().join(yaet_core::PROFILES_JSON);
    let load = || -> Result<Vec<Value>, String> {
        if !profiles_path.exists() {
            return Ok(Vec::new());
        }
        let raw = std::fs::read_to_string(&profiles_path).map_err(|e| e.to_string())?;
        let plain = yaet_cipher::decrypt_string(raw.trim(), &key).map_err(|e| format!("{e}"))?;
        let data: Value = serde_json::from_str(&plain).map_err(|e| e.to_string())?;
        Ok(data
            .get("profiles")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    };
    match sub.as_str() {
        "export-ssh-config" => {
            let profiles = load()?;
            let names: std::collections::HashMap<String, String> = profiles
                .iter()
                .filter_map(|p| {
                    Some((
                        p.get("id")?.as_str()?.to_string(),
                        p.get("name")?.as_str()?.to_string(),
                    ))
                })
                .collect();
            let text = ssh_config::serialize_ssh_config(&profiles, |id| names.get(id).cloned());
            if let Some(file) = file {
                std::fs::write(&file, &text).map_err(|e| e.to_string())?;
                println!("Wrote {file}");
            } else {
                print!("{text}");
            }
            Ok(0)
        }
        "import-ssh-config" => {
            let path = file
                .map(|f| expand_home(&f))
                .unwrap_or_else(|| expand_home("~/.ssh/config"));
            let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let candidates = ssh_config::parse_ssh_config(&text);
            let mut profiles = load()?;
            let mut report = crate::profiles_import::ImportReport::default();
            let mut by_name: std::collections::HashMap<String, usize> = profiles
                .iter()
                .enumerate()
                .filter_map(|(i, p)| Some((p.get("name")?.as_str()?.to_string(), i)))
                .collect();
            let mut planned: std::collections::HashMap<String, (String, Option<String>)> = std::collections::HashMap::new();
            let mut counter = 0u64;
            for candidate in &candidates {
                if let Some(&idx) = by_name.get(&candidate.alias) {
                    let existing_id = profiles[idx].get("id").and_then(Value::as_str).unwrap_or("").to_string();
                    planned.insert(candidate.alias.clone(), (existing_id.clone(), candidate.proxy_jump.clone()));
                    if !overwrite {
                        report.skipped.push(candidate.alias.clone());
                        continue;
                    }
                    counter += 1;
                    let id = format!("{}{}", candidate.alias.len(), counter);
                    let profile = ssh_config::candidate_to_profile(candidate, &id, None);
                    let mut profile = profile;
                    profile["id"] = json!(existing_id);
                    if !dry_run {
                        profiles[idx] = profile;
                    }
                    report.overwritten.push(candidate.alias.clone());
                } else {
                    counter += 1;
                    let id = format!("{}{}", candidate.alias.len(), counter);
                    let profile = ssh_config::candidate_to_profile(candidate, &id, None);
                    planned.insert(candidate.alias.clone(), (id, candidate.proxy_jump.clone()));
                    if !dry_run {
                        by_name.insert(candidate.alias.clone(), profiles.len());
                        profiles.push(profile);
                    }
                    report.imported.push(candidate.alias.clone());
                }
            }
            // Second pass: resolve ProxyJump aliases.
            for candidate in &candidates {
                let Some(proxy_jump) = &candidate.proxy_jump else { continue };
                let target_alias = proxy_jump.split(',').next().unwrap_or("").trim();
                let target_id = planned.get(target_alias).map(|(id, _)| id.clone());
                let self_id = planned.get(&candidate.alias).map(|(id, _)| id.clone());
                let Some(self_id) = self_id else { continue };
                match target_id {
                    Some(target_id) if target_id != self_id => {
                        if !dry_run {
                            if let Some(profile) = profiles.iter_mut().find(|p| p.get("id").and_then(Value::as_str) == Some(self_id.as_str())) {
                                if let Some(ssh) = profile.pointer_mut("/profileData/SSH_TERMINAL").and_then(Value::as_object_mut) {
                                    ssh.insert("jumperProfileId".into(), json!(target_id));
                                }
                            }
                        }
                    }
                    _ => report.unresolved_jumps.push((candidate.alias.clone(), proxy_jump.clone())),
                }
            }
            if !dry_run && (!report.imported.is_empty() || !report.overwritten.is_empty()) {
                let payload = json!({
                    "revision": now_millis(),
                    "profiles": profiles,
                    "version": env!("CARGO_PKG_VERSION"),
                    "compatibleVersion": "1.0.0",
                    "schemaVersion": 1,
                });
                let cipher = yaet_cipher::encrypt_string(&payload.to_string(), &key)
                    .map_err(|e| format!("{e}"))?;
                store.save_text(yaet_core::PROFILES_JSON, &cipher).map_err(|e| e.to_string())?;
            }
            let verb = if dry_run { "would import" } else { "imported" };
            println!("{} {verb}: {}", report.imported.len(), if report.imported.is_empty() { "(none)".to_string() } else { report.imported.join(", ") });
            if !report.overwritten.is_empty() {
                println!("overwritten: {}", report.overwritten.join(", "));
            }
            if !report.skipped.is_empty() {
                println!("skipped (exists, use --overwrite): {}", report.skipped.join(", "));
            }
            for (alias, jump) in &report.unresolved_jumps {
                println!("unresolved ProxyJump for {alias}: {jump}");
            }
            Ok(0)
        }
        other => Err(format!("Unknown profiles subcommand: {other} (import-ssh-config|export-ssh-config)")),
    }
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

async fn run_replay(argv: Vec<String>) -> Result<i32, String> {
    let mut file: Option<String> = None;
    let mut speed = 1.0f64;
    let mut instant = false;
    let mut max_wait = 2.0f64;
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--speed" => {
                i += 1;
                speed = argv.get(i).ok_or("--speed requires a value")?.parse().map_err(|_| "--speed must be a number".to_string())?;
            }
            "--instant" => instant = true,
            "--max-wait" => {
                i += 1;
                max_wait = argv.get(i).ok_or("--max-wait requires a value")?.parse().map_err(|_| "--max-wait must be a number".to_string())?;
            }
            other if other.starts_with("--") => return Err(format!("Unknown option: {other}")),
            other => {
                if file.is_some() {
                    return Err(format!("Unexpected argument: {other}"));
                }
                file = Some(other.to_string());
            }
        }
        i += 1;
    }
    let file = file.ok_or("Usage: yaet replay <file.cast> [--speed <n>] [--instant] [--max-wait <s>]")?;
    if !(speed > 0.0) {
        return Err("--speed must be > 0".into());
    }
    if max_wait < 0.0 {
        return Err("--max-wait must be >= 0".into());
    }
    let text = std::fs::read_to_string(&file).map_err(|e| e.to_string())?;
    let parsed = parse_asciinema(&text)?;
    eprintln!(
        "asciinema {}x{} {}, {} events{}",
        parsed.header["width"],
        parsed.header["height"],
        parsed.header
            .get("title")
            .and_then(|t| t.as_str())
            .map(|t| format!("\"{t}\""))
            .unwrap_or_default(),
        parsed.events.len(),
        if parsed.skipped > 0 { format!(" ({} malformed lines skipped)", parsed.skipped) } else { String::new() }
    );
    let mut last = 0.0f64;
    for event in &parsed.events {
        if event.kind != "o" {
            continue;
        }
        if !instant {
            let delay = ((event.time - last).max(0.0) / speed).min(max_wait);
            if delay > 0.0 {
                tokio::time::sleep(std::time::Duration::from_secs_f64(delay)).await;
            }
        }
        print!("{}", event.data);
        use std::io::Write;
        let _ = std::io::stdout().flush();
        last = event.time;
    }
    Ok(0)
}

async fn run_cloud(argv: Vec<String>) -> Result<i32, String> {
    let Some(sub) = argv.first() else {
        return Err("Usage: yaet cloud status|plan|download|setup".into());
    };
    let args = &argv[1..];
    let mut explicit_key = None;
    let mut force_remote = false;
    let mut force = false;
    let mut url: Option<String> = None;
    let mut login: Option<String> = None;
    let mut password: Option<String> = None;
    let mut password_stdin = false;
    let mut items: Option<Vec<String>> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--master-key" => {
                i += 1;
                explicit_key = args.get(i).cloned();
            }
            "--force-remote" => force_remote = true,
            "--force" => force = true,
            "--url" => {
                i += 1;
                url = args.get(i).cloned();
            }
            "--login" => {
                i += 1;
                login = args.get(i).cloned();
            }
            "--password" => {
                i += 1;
                password = args.get(i).cloned();
            }
            "--password-stdin" => password_stdin = true,
            "--items" => {
                i += 1;
                items = args
                    .get(i)
                    .map(|s| s.split(',').map(str::to_string).collect::<Vec<_>>());
            }
            other => return Err(format!("Unknown option: {other}")),
        }
        i += 1;
    }
    let key = match explicit_key {
        Some(explicit) => explicit,
        None => {
            let (key, source) = resolve_key(None)?;
            println!("Master key: from {source}");
            key
        }
    };
    let dir = config_dir();
    match sub.as_str() {
        "status" => {
            let (config, cloud) = yaet_ops::cloud::load_cloud_settings(&dir, &key)?;
            println!("Config dir: {}", dir.display());
            println!("URL: {}", config.masked_url());
            println!("Login: {}", if config.login.is_empty() { "(none)" } else { config.login.as_str() });
            println!("Items: {}", if config.items.is_empty() { "(none)".to_string() } else { config.items.join(", ") });
            for (name, path) in yaet_ops::cloud::json_files_for_items(&dir, &config.items) {
                println!("  {} {name}", if path.exists() { "[local] " } else { "[missing]" });
            }
            if cloud.get("proxyId").and_then(Value::as_str).is_some_and(|s| !s.is_empty()) {
                println!("Proxy: {}", cloud.get("proxyId").and_then(Value::as_str).unwrap_or(""));
            }
            Ok(0)
        }
        "plan" => {
            let (config, cloud) = yaet_ops::cloud::load_cloud_settings(&dir, &key)?;
            let config = resolve_cloud_credentials(config, &cloud, &key, &dir);
            let plan = yaet_ops::cloud::plan(&config, &dir)?;
            for file in &plan.files {
                println!("  {:<12} {}", file.state, file.name);
            }
            if !plan.diverged.is_empty() {
                eprintln!(
                    "  diverged: {} (choose --force-remote to replace local, or push from the GUI to replace remote)",
                    plan.diverged.join(", ")
                );
            }
            Ok(0)
        }
        "download" => {
            let (config, cloud) = yaet_ops::cloud::load_cloud_settings(&dir, &key)?;
            let config = resolve_cloud_credentials(config, &cloud, &key, &dir);
            let strategy = if force_remote {
                Some(yaet_ops::cloud::STRATEGY_FORCE_REMOTE)
            } else {
                None
            };
            let response = yaet_ops::cloud::download(&config, &dir, strategy);
            for line in &response.ok {
                println!("  {line}");
            }
            for line in &response.ko {
                eprintln!("  {line}");
            }
            Ok(if response.succeed { 0 } else { 1 })
        }
        "setup" => {
            let url = url.ok_or("cloud setup requires --url <git-url>")?;
            let login = login.unwrap_or_default();
            let password = if password_stdin {
                let mut buf = String::new();
                std::io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| e.to_string())?;
                buf.trim_end_matches(['\r', '\n']).to_string()
            } else {
                password.unwrap_or_default()
            };
            let cloud_path = dir.join(yaet_core::CLOUD_JSON);
            if cloud_path.exists() && !force {
                return Err("cloud.json already exists — pass --force to overwrite".into());
            }
            let items = items.unwrap_or_else(|| {
                vec![
                    "Setting".into(),
                    "Profile".into(),
                    "Secret".into(),
                    "Proxy".into(),
                    "Tunnel".into(),
                ]
            });
            let value = json!({
                "url": url,
                "items": items,
                "authType": "login",
                "login": login,
                "password": password,
                "secretId": "",
                "revision": 0,
                "version": "",
                "compatibleVersion": "",
                "schemaVersion": yaet_core::CONFIG_SCHEMA_VERSION,
            });
            let cipher = yaet_cipher::encrypt_string(&value.to_string(), &key)
                .map_err(|e| e.to_string())?;
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            let store = ConfigStore::new(&dir);
            store.save_text(yaet_core::CLOUD_JSON, &cipher).map_err(|e| e.to_string())?;
            println!("cloud.json written ({})", dir.join(yaet_core::CLOUD_JSON).display());
            Ok(0)
        }
        other => Err(format!("Unknown cloud subcommand: {other} (status|plan|download|setup)")),
    }
}

fn resolve_cloud_credentials(
    mut config: yaet_ops::cloud::CloudConfig,
    cloud: &Value,
    key: &str,
    dir: &Path,
) -> yaet_ops::cloud::CloudConfig {
    if config.login.is_empty() && config.password.is_empty() {
        if let Ok(raw) = std::fs::read_to_string(dir.join(yaet_core::SECRETS_JSON)) {
            if let Ok(plain) = yaet_cipher::decrypt_string(raw.trim(), key) {
                if let Ok(secrets) = serde_json::from_str::<Value>(&plain) {
                    if let Some((login, password)) =
                        yaet_ops::cloud::credential_from_secret(cloud, Some(&secrets))
                    {
                        config = config.with_credentials(login, password);
                    }
                }
            }
        }
    }
    if let Some(proxy_id) = config.proxy_id.clone() {
        if let Some(proxy_url) = yaet_ops::cloud::resolve_proxy_url(dir, key, &proxy_id) {
            config = config.with_proxy_url(proxy_url);
        }
    }
    config
}

