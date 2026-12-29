//! Unit tests moved out of src/ (layout: src source, tests tests).
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use std::fs;
use std::path::PathBuf;
use yaet_core::known_hosts::*;

use yaet_core::*;

use std::sync::atomic::{AtomicUsize, Ordering};

fn key_material(label: &str) -> String {
    STANDARD.encode(label.as_bytes())
}
fn key_a() -> String {
    key_material("test-key-material-a")
}
fn key_b() -> String {
    key_material("test-key-material-b")
}

fn temp_dir() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "yaet-known-hosts-{}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn host_token_uses_brackets_only_for_non_22_ports() {
    assert_eq!(host_token("example.com", Some(22)), "example.com");
    assert_eq!(host_token("example.com", None), "example.com");
    assert_eq!(host_token("example.com", Some(0)), "example.com");
    assert_eq!(host_token("example.com", Some(2222)), "[example.com]:2222");
    assert_eq!(
        parse_host_token("[example.com]:2222"),
        ("example.com".into(), 2222)
    );
    assert_eq!(parse_host_token("example.com"), ("example.com".into(), 22));
}

#[test]
fn parse_line_preserves_comments_hashed_and_malformed() {
    assert!(parse_line("# comment").preserved);
    assert!(parse_line("|1|salt|hash ssh-ed25519 AAAA").preserved);
    assert!(parse_line("@cert-authority example.com ssh-rsa AAAA").preserved);
    assert!(parse_line("only-two fields").preserved);
    let good = parse_line(&format!("example.com ssh-ed25519 {} comment", key_a()));
    assert!(!good.preserved);
    assert_eq!(good.hosts, vec!["example.com".to_string()]);
    assert_eq!(good.comment, "comment");
}

#[test]
fn fingerprints_are_stable_and_openssh_styled() {
    let sha = fingerprint_sha256(&key_a());
    assert!(sha.starts_with("SHA256:"));
    assert!(!sha.contains('='));
    let md5 = fingerprint_md5(&key_a());
    assert_eq!(md5.len(), 47);
    assert_eq!(md5.matches(':').count(), 15);
    assert_ne!(sha, fingerprint_sha256(&key_b()));
}

#[test]
fn randomart_is_a_17_wide_drunken_bishop_box() {
    let art = randomart(&key_a(), "ssh-ed25519");
    let lines: Vec<&str> = art.split('\n').collect();
    assert_eq!(lines.len(), 11);
    assert!(lines[0].starts_with("+") && lines[0].contains("[SSH-ED25519]"));
    assert_eq!(lines[0].len(), 19);
    assert_eq!(lines[1].len(), 19);
    assert_eq!(art, randomart(&key_a(), "ssh-ed25519"));
    assert_ne!(art, randomart(&key_b(), "ssh-ed25519"));
}

#[test]
fn verify_match_changed_unknown_and_ports() {
    let dir = temp_dir();
    let svc = KnownHosts::new(&dir);
    assert_eq!(
        svc.verify("example.com", Some(22), "ssh-ed25519", &key_a())
            .unwrap(),
        HostKeyStatus::Unknown
    );
    svc.add("example.com", Some(22), "ssh-ed25519", &key_a(), "")
        .unwrap();
    assert_eq!(
        svc.verify("example.com", Some(22), "ssh-ed25519", &key_a())
            .unwrap(),
        HostKeyStatus::Match
    );
    assert_eq!(
        svc.verify("example.com", Some(22), "ssh-ed25519", &key_b())
            .unwrap(),
        HostKeyStatus::Changed
    );
    assert_eq!(
        svc.verify("example.com", Some(22), "ssh-rsa", &key_b())
            .unwrap(),
        HostKeyStatus::Unknown
    );

    svc.add("example.com", Some(2222), "ssh-ed25519", &key_a(), "")
        .unwrap();
    assert_eq!(
        svc.verify("example.com", Some(2222), "ssh-ed25519", &key_a())
            .unwrap(),
        HostKeyStatus::Match
    );
    assert_eq!(
        svc.verify("example.com", Some(22), "ssh-ed25519", &key_a())
            .unwrap(),
        HostKeyStatus::Match,
        "existing port 22 entry still matches"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn add_replaces_same_host_and_key_type_and_remove_counts() {
    let dir = temp_dir();
    let svc = KnownHosts::new(&dir);
    svc.add("example.com", Some(22), "ssh-ed25519", &key_a(), "")
        .unwrap();
    svc.add("example.com", Some(22), "ssh-ed25519", &key_b(), "")
        .unwrap();
    assert_eq!(
        svc.verify("example.com", Some(22), "ssh-ed25519", &key_b())
            .unwrap(),
        HostKeyStatus::Match
    );
    assert_eq!(svc.entries().unwrap().len(), 1);

    svc.add("a.com", Some(22), "ssh-ed25519", &key_a(), "")
        .unwrap();
    svc.add("b.com", Some(22), "ssh-ed25519", &key_a(), "")
        .unwrap();
    assert_eq!(svc.remove(Some("a.com"), Some(22), None).unwrap(), 1);
    assert_eq!(
        svc.verify("a.com", Some(22), "ssh-ed25519", &key_a())
            .unwrap(),
        HostKeyStatus::Unknown
    );
    assert_eq!(
        svc.verify("b.com", Some(22), "ssh-ed25519", &key_a())
            .unwrap(),
        HostKeyStatus::Match
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn list_enriches_entries_and_import_skips_hashed_duplicates() {
    let dir = temp_dir();
    let svc = KnownHosts::new(&dir);
    svc.add("example.com", Some(2222), "ssh-ed25519", &key_a(), "")
        .unwrap();
    let list = svc.list().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].host, "example.com");
    assert_eq!(list[0].port, 2222);
    assert!(list[0].sha256.starts_with("SHA256:"));
    assert!(list[0].randomart.contains('+'));

    let src = dir.join("ssh-known_hosts");
    fs::write(
        &src,
        [
            format!("a.com ssh-ed25519 {}", key_a()),
            "|1|salt|hash ssh-ed25519 AAAA".into(),
            format!("a.com ssh-ed25519 {}", key_a()),
            String::new(),
        ]
        .join("\n"),
    )
    .unwrap();
    assert_eq!(
        svc.import_open_ssh(&src).unwrap(),
        ImportCounts {
            added: 1,
            skipped: 2
        }
    );
    assert_eq!(
        svc.verify("a.com", Some(22), "ssh-ed25519", &key_a())
            .unwrap(),
        HostKeyStatus::Match
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn file_round_trips_openssh_line_format() {
    let dir = temp_dir();
    let svc = KnownHosts::new(&dir);
    svc.add("example.com", Some(22), "ssh-ed25519", &key_a(), "")
        .unwrap();
    let raw = fs::read_to_string(dir.join("known_hosts")).unwrap();
    assert_eq!(raw.trim(), format!("example.com ssh-ed25519 {}", key_a()));
    fs::remove_dir_all(dir).unwrap();
}
