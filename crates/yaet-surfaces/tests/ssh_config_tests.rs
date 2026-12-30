#![recursion_limit = "512"]
//! Unit tests for the OpenSSH config import/export helpers.

use serde_json::json;
use yaet_surfaces::ssh_config::{candidate_to_profile, parse_ssh_config, serialize_ssh_config, SshCandidate};

#[test]
fn parse_basic_host_block() {
    let text = "Host myhost\n  HostName 1.2.3.4\n  User bob\n";
    let c = parse_ssh_config(text);
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].alias, "myhost");
    assert_eq!(c[0].host_name, "1.2.3.4");
    assert_eq!(c[0].user.as_deref(), Some("bob"));
    assert_eq!(c[0].port, None);
}

#[test]
fn parse_applies_star_defaults_to_hosts() {
    let text = "Host *\n  Port 2222\n\nHost h1\n";
    let c = parse_ssh_config(text);
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].alias, "h1");
    assert_eq!(c[0].port, Some(2222));
}

#[test]
fn parse_ignores_wildcard_and_negation_patterns() {
    let text = "Host *.example.com\nHost !secret\n";
    assert!(parse_ssh_config(text).is_empty());
}

#[test]
fn parse_extracts_proxy_jump() {
    let text = "Host jump-target\n  HostName 9.9.9.9\n";
    let text = format!("{text}Host other\n  ProxyJump jump-target\n");
    let c = parse_ssh_config(&text);
    assert_eq!(c.len(), 2);
    assert_eq!(c[1].proxy_jump.as_deref(), Some("jump-target"));
}

#[test]
fn serialize_ssh_config_renders_host_blocks() {
    let profiles = vec![json!({
        "id": "p1",
        "name": "prod",
        "profileData": { "SSH_TERMINAL": { "host": "h.example.com", "port": 22, "login": "root" } }
    })];
    let text = serialize_ssh_config(&profiles, |id| match id {
        "p1" => Some("prod".to_string()),
        _ => None,
    });
    assert!(text.contains("Host prod"));
    assert!(text.contains("HostName h.example.com"));
    assert!(text.contains("User root"));
    assert!(!text.contains("ProxyJump"));
}

#[test]
fn candidate_to_profile_maps_ssh_config_to_v1_profile() {
    let text = "Host imported\n  HostName 5.6.7.8\n  User admin\n  Port 2222\n";
    let c = parse_ssh_config(text);
    assert_eq!(c.len(), 1);
    let profile = candidate_to_profile(&c[0], "id-1", None);
    assert_eq!(profile["id"], "id-1");
    assert_eq!(profile["name"], "imported");
    let ssh = profile["profileData"]["SSH_TERMINAL"].clone();
    assert_eq!(ssh["host"], "5.6.7.8");
    assert_eq!(ssh["port"], 2222);
    assert_eq!(ssh["login"], "admin");
    assert_eq!(ssh["authType"], "login");
}

#[test]
fn parse_ignores_include_and_global_defaults_without_host() {
    let text = "Include /etc/ssh/ssh_config.d/*.conf\nPort 22\n";
    assert!(parse_ssh_config(text).is_empty());
}

#[test]
fn parse_extracts_identity_file() {
    let text = "Host h\n  IdentityFile ~/.ssh/id_ed25519\n";
    let c = parse_ssh_config(text);
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].identity_file.as_deref(), Some("~/.ssh/id_ed25519"));
}
