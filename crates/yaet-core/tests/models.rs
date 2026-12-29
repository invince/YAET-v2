//! Unit tests moved out of src/ (layout: src source, tests tests).
use serde_json::json;
use yaet_core::models::*;

use yaet_core::*;


#[test]
fn profile_deserializes_v1_shape_with_defaults_and_extra_fields() {
    let raw = json!({
        "id": "p1",
        "name": "host",
        "profileType": "SSH_TERMINAL",
        "tags": ["prod"],
        "profileData": {"SSH_TERMINAL": {"host": "example.com"}},
        "futureField": 42
    });
    let profile: Profile = serde_json::from_value(raw).unwrap();
    assert_eq!(profile.id, "p1");
    assert_eq!(profile.category, "TERMINAL");
    assert_eq!(profile.is_new, true, "missing isNew defaults true");
    assert_eq!(profile.extra.get("futureField"), Some(&json!(42)));
    let out = serde_json::to_value(&profile).unwrap();
    assert_eq!(out.get("futureField"), Some(&json!(42)));
    assert_eq!(out.get("profileType"), Some(&json!("SSH_TERMINAL")));
}

#[test]
fn containers_normalize_missing_list_and_schema_version() {
    let profiles: ProfilesFile = serde_json::from_value(json!({"revision": 5})).unwrap();
    assert_eq!(profiles.revision, 5);
    assert!(profiles.profiles.is_empty());
    assert_eq!(profiles.schema_version, 1);
    let out = serde_json::to_value(&profiles).unwrap();
    assert_eq!(out["schemaVersion"], json!(1));
    assert_eq!(out["profiles"], json!([]));
}

#[test]
fn null_fields_from_v1_secrets_and_profiles_use_defaults() {
    let secret: Secret = serde_json::from_value(json!({
        "id": "s1", "secretType": "LOGIN_PASSWORD", "name": "root",
        "login": null, "password": null, "key": null, "passphrase": null, "isNew": null
    }))
    .unwrap();
    assert_eq!(secret.login, "");
    assert_eq!(secret.password, "");
    assert_eq!(secret.key, "");
    assert_eq!(secret.passphrase, "");
    assert!(secret.is_new);
    let out = serde_json::to_value(&secret).unwrap();
    assert_eq!(out["key"], json!(""));

    let profile: Profile = serde_json::from_value(json!({
        "id": "p1", "name": null, "icon": null, "category": null,
        "profileType": null, "proxyId": null, "tags": null,
        "favoritePaths": null, "isNew": null, "profileData": null
    }))
    .unwrap();
    assert_eq!(profile.name, "");
    assert_eq!(profile.icon, "terminal");
    assert_eq!(profile.category, "TERMINAL");
    assert_eq!(profile.profile_type, "LOCAL_TERMINAL");
    assert!(profile.is_new);
    assert!(profile.profile_data.is_empty());
}

#[test]
fn secret_proxy_and_tunnel_round_trip_expected_keys() {
    let secret: Secret = serde_json::from_value(json!({
        "id": "s1", "secretType": "SSH_KEY", "login": "root", "key": "k"
    }))
    .unwrap();
    assert_eq!(secret.secret_type, "SSH_KEY");
    assert_eq!(secret.is_new, true);
    assert_eq!(
        serde_json::to_value(&secret).unwrap()["secretType"],
        "SSH_KEY"
    );

    let proxy: Proxy = serde_json::from_value(json!({
        "id": "x1", "name": "p", "type": "SOCKS5", "host": "127.0.0.1", "port": 1080
    }))
    .unwrap();
    assert_eq!(proxy.proxy_type, "SOCKS5");
    assert_eq!(proxy.secret_id, None);
    assert!(serde_json::to_value(&proxy)
        .unwrap()
        .get("secretId")
        .is_none());

    let tunnel: Tunnel = serde_json::from_value(json!({
        "id": "t1", "name": "db", "type": "local", "localPort": 5432,
        "remoteHost": "db.internal", "remotePort": 5432,
        "connection": {"mode": "profile", "profileId": "p1"},
        "unknownTunnelField": true
    }))
    .unwrap();
    assert_eq!(tunnel.bind_host, "127.0.0.1");
    assert_eq!(tunnel.connection.profile_id.as_deref(), Some("p1"));
    let out = serde_json::to_value(&tunnel).unwrap();
    assert_eq!(out["localPort"], json!(5432));
    assert_eq!(out["unknownTunnelField"], json!(true));
    assert_eq!(out["connection"]["profileId"], json!("p1"));
}
