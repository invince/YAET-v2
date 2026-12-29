//! Tunnel rule validation — port of v1 `tunnelRules.js`.
//!
//! Security: local listeners are loopback-only. Remote (`-R`) server-side
//! binds are loopback by default; `0.0.0.0` is allowed because it marks a
//! public listener that requires per-connection user approval.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const TUNNEL_TYPES: [&str; 3] = ["local", "remote", "dynamic"];
pub const LOOPBACK_HOSTS: [&str; 4] = ["", "127.0.0.1", "localhost", "::1"];
pub const DEFAULT_BIND_HOST: &str = "127.0.0.1";
pub const DEFAULT_REMOTE_BIND: &str = "127.0.0.1";
pub const REMOTE_BIND_HOSTS: [&str; 5] = ["", "127.0.0.1", "localhost", "::1", "0.0.0.0"];
pub const PUBLIC_BINDS: [&str; 1] = ["0.0.0.0"];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct TunnelRuleError(pub String);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TunnelRule {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub tunnel_type: String,
    #[serde(rename = "bindHost")]
    pub bind_host: String,
    #[serde(rename = "localPort")]
    pub local_port: u32,
    #[serde(rename = "remoteHost")]
    pub remote_host: String,
    #[serde(rename = "remotePort")]
    pub remote_port: u32,
    #[serde(rename = "remoteBind")]
    pub remote_bind: String,
    pub enabled: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Default for TunnelRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            tunnel_type: "local".into(),
            bind_host: DEFAULT_BIND_HOST.into(),
            local_port: 0,
            remote_host: String::new(),
            remote_port: 0,
            remote_bind: DEFAULT_REMOTE_BIND.into(),
            enabled: true,
            extra: Map::new(),
        }
    }
}

pub fn is_valid_port(port: f64) -> bool {
    port.is_finite() && port.fract() == 0.0 && (1.0..=65535.0).contains(&port)
}

pub fn is_valid_bind_host(host: &str) -> bool {
    let normalized = host.trim().to_ascii_lowercase();
    LOOPBACK_HOSTS.contains(&normalized.as_str())
}

pub fn is_valid_remote_host(host: &str) -> bool {
    !host.is_empty()
        && host.chars().count() <= 253
        && !host
            .chars()
            .any(|c| c.is_whitespace() || (c as u32) <= 0x1f)
}

pub fn default_rule_name(rule: &TunnelRule) -> String {
    if !rule.name.trim().is_empty() {
        return rule.name.trim().to_string();
    }
    match rule.tunnel_type.as_str() {
        "dynamic" => format!("dynamic {}", rule.local_port),
        "remote" => format!("remote {} → {}", rule.remote_port, rule.local_port),
        _ => format!(
            "local {} → {}:{}",
            rule.local_port, rule.remote_host, rule.remote_port
        ),
    }
}

fn js_number_raw(value: Option<&Value>) -> f64 {
    match value {
        None => f64::NAN,
        Some(Value::Null) => 0.0,
        Some(Value::Bool(b)) => {
            if *b {
                1.0
            } else {
                0.0
            }
        }
        Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                0.0
            } else {
                trimmed.parse::<f64>().unwrap_or(f64::NAN)
            }
        }
        Some(Value::Array(a)) => {
            if a.is_empty() {
                0.0
            } else {
                f64::NAN
            }
        }
        Some(Value::Object(_)) => f64::NAN,
    }
}

fn js_number_or_zero(value: Option<&Value>) -> f64 {
    let n = js_number_raw(value);
    if n == 0.0 || n.is_nan() {
        0.0
    } else {
        n
    }
}

fn js_string(value: Option<&Value>) -> String {
    match value {
        None => "undefined".into(),
        Some(Value::Null) => "null".into(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| match v {
                Value::Null => String::new(),
                other => js_string(Some(other)),
            })
            .collect::<Vec<_>>()
            .join(","),
        Some(Value::Object(_)) => "[object Object]".into(),
    }
}

pub fn normalize_tunnel_rule(raw: &Value) -> Result<TunnelRule, TunnelRuleError> {
    let obj = raw
        .as_object()
        .ok_or_else(|| TunnelRuleError("tunnel rule must be an object".into()))?;

    let type_value = obj.get("type");
    let tunnel_type = type_value.and_then(Value::as_str).unwrap_or("");
    if !TUNNEL_TYPES.contains(&tunnel_type) {
        return Err(TunnelRuleError(format!(
            "unknown tunnel type '{}' (expected one of {})",
            js_string(type_value),
            TUNNEL_TYPES.join(", ")
        )));
    }
    let tunnel_type = tunnel_type.to_string();

    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let mut rule = TunnelRule {
        id,
        name: String::new(),
        tunnel_type,
        bind_host: DEFAULT_BIND_HOST.into(),
        local_port: 0,
        remote_host: String::new(),
        remote_port: 0,
        remote_bind: DEFAULT_REMOTE_BIND.into(),
        enabled: !matches!(obj.get("enabled"), Some(Value::Bool(false))),
        extra: Map::new(),
    };

    let remote_host_value = obj.get("remoteHost");
    if let Some(Value::String(host)) = remote_host_value {
        rule.remote_host = host.trim().to_string();
    }

    let local_port_raw = js_number_or_zero(obj.get("localPort"));
    let remote_port_raw = js_number_or_zero(obj.get("remotePort"));

    if let Some(bind_value) = obj.get("bindHost") {
        if !bind_value.is_null() {
            let bind_str = js_string(Some(bind_value));
            if !bind_str.is_empty() {
                if !is_valid_bind_host(&bind_str) {
                    return Err(TunnelRuleError(format!(
                        "bindHost '{}' is not allowed — local listeners must stay on loopback (127.0.0.1, localhost or ::1)",
                        bind_str
                    )));
                }
                rule.bind_host = bind_str.trim().to_ascii_lowercase();
            }
        }
    }

    let allow_ephemeral_local = rule.tunnel_type != "remote";
    if local_port_raw != 0.0 || !allow_ephemeral_local {
        if !is_valid_port(local_port_raw) {
            return Err(TunnelRuleError(format!(
                "localPort '{}' is invalid — expected an integer 1-65535{}",
                js_string(obj.get("localPort")),
                if allow_ephemeral_local {
                    " (or 0 to auto-pick)"
                } else {
                    ""
                }
            )));
        }
    }
    rule.local_port = if local_port_raw == 0.0 {
        0
    } else {
        local_port_raw as u32
    };

    if rule.tunnel_type == "local" {
        if !is_valid_remote_host(&rule.remote_host) {
            return Err(TunnelRuleError(format!(
                "remoteHost '{}' is invalid — expected a hostname or IP address as seen from the SSH server",
                js_string(remote_host_value)
            )));
        }
        if !is_valid_port(remote_port_raw) {
            return Err(TunnelRuleError(format!(
                "remotePort '{}' is invalid — expected an integer 1-65535",
                js_string(obj.get("remotePort"))
            )));
        }
        rule.remote_port = remote_port_raw as u32;
    } else if rule.tunnel_type == "remote" {
        if !is_valid_port(remote_port_raw) {
            return Err(TunnelRuleError(format!(
                "remotePort '{}' is invalid — expected an integer 1-65535 (the port the server will listen on)",
                js_string(obj.get("remotePort"))
            )));
        }
        rule.remote_port = remote_port_raw as u32;
        if let Some(bind_value) = obj.get("remoteBind") {
            if !bind_value.is_null() {
                let bind_str = js_string(Some(bind_value));
                if !bind_str.is_empty() {
                    let bind = bind_str.trim().to_ascii_lowercase();
                    if !REMOTE_BIND_HOSTS.contains(&bind.as_str()) {
                        return Err(TunnelRuleError(format!(
                            "remoteBind '{}' is not allowed — use 127.0.0.1 (server-local only) or 0.0.0.0 (server LAN, every connection needs approval)",
                            bind_str
                        )));
                    }
                    rule.remote_bind = bind;
                }
            }
        }
    } else {
        rule.remote_port = remote_port_raw as u32;
    }

    rule.name = default_rule_name(&rule);
    Ok(rule)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
}
