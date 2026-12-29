//! Unit tests moved out of src/ (layout: src source, tests tests).
use serde_json::json;
use yaet_core::tunnel_rules::*;

use yaet_core::*;


#[test]
fn port_validation_matches_v1() {
    assert!(is_valid_port(1.0));
    assert!(is_valid_port(22.0));
    assert!(is_valid_port(65535.0));
    assert!(!is_valid_port(0.0));
    assert!(!is_valid_port(65536.0));
    assert!(!is_valid_port(-1.0));
    assert!(!is_valid_port(3.5));
    assert!(!is_valid_port(f64::NAN));
}

#[test]
fn bind_and_remote_host_validation() {
    assert!(is_valid_bind_host(""));
    assert!(is_valid_bind_host("127.0.0.1"));
    assert!(is_valid_bind_host("LOCALHOST"));
    assert!(is_valid_bind_host(" ::1 "));
    assert!(!is_valid_bind_host("0.0.0.0"));
    assert!(!is_valid_bind_host("192.168.1.5"));
    assert!(!is_valid_bind_host("::"));

    assert!(is_valid_remote_host("db.internal"));
    assert!(is_valid_remote_host("10.0.0.5"));
    assert!(is_valid_remote_host("::1"));
    assert!(!is_valid_remote_host(""));
    assert!(!is_valid_remote_host("a b"));
    assert!(!is_valid_remote_host("x\ny"));
}

#[test]
fn normalizes_local_rule_with_defaults() {
    let rule = normalize_tunnel_rule(&json!({
        "id": "r1", "type": "local", "localPort": 13306,
        "remoteHost": "127.0.0.1", "remotePort": 3306
    }))
    .unwrap();
    assert_eq!(rule.id, "r1");
    assert_eq!(rule.bind_host, "127.0.0.1");
    assert_eq!(rule.enabled, true);
    assert_eq!(rule.name, "local 13306 → 127.0.0.1:3306");
}

#[test]
fn normalizes_remote_rule_without_remote_host() {
    let rule = normalize_tunnel_rule(&json!({
        "id": "r2", "type": "remote", "localPort": 8000, "remotePort": 8080
    }))
    .unwrap();
    assert_eq!(rule.local_port, 8000);
    assert_eq!(rule.remote_port, 8080);
    assert_eq!(rule.remote_bind, "127.0.0.1");
}

#[test]
fn normalizes_dynamic_rule_ignoring_remote_fields() {
    let rule = normalize_tunnel_rule(&json!({
        "id": "r3", "type": "dynamic", "localPort": 1080,
        "remoteHost": "ignored", "remotePort": 99999
    }))
    .unwrap();
    assert_eq!(rule.bind_host, "127.0.0.1");
    assert_eq!(
        rule.remote_port, 99999,
        "unused remote fields are parsed but not validated"
    );
    assert_eq!(rule.name, "dynamic 1080");
}

#[test]
fn accepts_ephemeral_port_for_local_and_dynamic_only() {
    assert_eq!(
        normalize_tunnel_rule(&json!({
            "type": "local", "localPort": 0,
            "remoteHost": "h", "remotePort": 80
        }))
        .unwrap()
        .local_port,
        0
    );
    assert_eq!(
        normalize_tunnel_rule(&json!({"type": "dynamic"}))
            .unwrap()
            .local_port,
        0
    );
    assert!(normalize_tunnel_rule(&json!({
        "type": "remote", "localPort": 0, "remotePort": 8080
    }))
    .unwrap_err()
    .0
    .contains("localPort"));
}

#[test]
fn rejects_invalid_rules() {
    assert!(normalize_tunnel_rule(&json!(null))
        .unwrap_err()
        .0
        .contains("must be an object"));
    assert!(normalize_tunnel_rule(&json!("x"))
        .unwrap_err()
        .0
        .contains("must be an object"));
    assert!(
        normalize_tunnel_rule(&json!({"type": "wormhole", "localPort": 1}))
            .unwrap_err()
            .0
            .contains("unknown tunnel type")
    );
    assert!(normalize_tunnel_rule(&json!({
        "type": "local", "localPort": 70000, "remoteHost": "h", "remotePort": 80
    }))
    .unwrap_err()
    .0
    .contains("localPort"));
    assert!(normalize_tunnel_rule(&json!({
        "type": "local", "localPort": 8080, "remoteHost": "", "remotePort": 80
    }))
    .unwrap_err()
    .0
    .contains("remoteHost"));
    assert!(normalize_tunnel_rule(&json!({
        "type": "local", "bindHost": "0.0.0.0",
        "localPort": 8080, "remoteHost": "h", "remotePort": 80
    }))
    .unwrap_err()
    .0
    .contains("loopback"));
    assert!(normalize_tunnel_rule(&json!({
        "type": "remote", "localPort": 8000, "remotePort": 0
    }))
    .unwrap_err()
    .0
    .contains("remotePort"));
    assert!(normalize_tunnel_rule(&json!({
        "type": "remote", "localPort": 8000, "remotePort": 8080,
        "remoteBind": "192.168.1.5"
    }))
    .unwrap_err()
    .0
    .contains("remoteBind"));
}

#[test]
fn remote_bind_loopback_and_public_are_allowed() {
    let defaults = normalize_tunnel_rule(&json!({
        "id": "r", "type": "remote", "localPort": 8000, "remotePort": 8080
    }))
    .unwrap();
    assert_eq!(defaults.remote_bind, "127.0.0.1");
    let public = normalize_tunnel_rule(&json!({
        "id": "r", "type": "remote", "localPort": 8000,
        "remotePort": 8080, "remoteBind": "0.0.0.0"
    }))
    .unwrap();
    assert_eq!(public.remote_bind, "0.0.0.0");
    assert!(PUBLIC_BINDS.contains(&public.remote_bind.as_str()));
}

#[test]
fn coerces_numeric_strings_like_js_number() {
    let rule = normalize_tunnel_rule(&json!({
        "type": "local", "localPort": "8080",
        "remoteHost": "h", "remotePort": "80"
    }))
    .unwrap();
    assert_eq!(rule.local_port, 8080);
    assert_eq!(rule.remote_port, 80);
}
