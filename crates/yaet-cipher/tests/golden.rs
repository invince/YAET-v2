use serde_json::Value;
use yaet_cipher::{
    decrypt_string, encrypt_legacy_with_salt, encrypt_v2_with_material, inspect_envelope,
    rewrap_string,
};

fn fixture() -> Value {
    let raw = include_str!("../../../integration/fixtures/cipher/golden.json");
    serde_json::from_str(raw).expect("golden fixture is valid JSON")
}

fn s<'a>(f: &'a Value, key: &str) -> &'a str {
    f[key].as_str().unwrap_or_else(|| panic!("missing {key}"))
}

#[test]
fn golden_vectors_cross_both_implementations() {
    let f = fixture();
    let key = s(&f, "key");
    let plaintext = s(&f, "plaintext");

    assert_eq!(
        decrypt_string(s(&f, "js_legacy_v0"), key).unwrap(),
        plaintext
    );
    assert_eq!(
        decrypt_string(s(&f, "js_legacy_v1"), key).unwrap(),
        plaintext
    );

    let deterministic_legacy = encrypt_legacy_with_salt(
        s(&f, "deterministic_legacy_plaintext"),
        s(&f, "deterministic_legacy_key"),
        [1, 2, 3, 4, 5, 6, 7, 8],
    )
    .unwrap();
    assert_eq!(deterministic_legacy, s(&f, "deterministic_legacy_v0"));
    assert_eq!(
        decrypt_string(
            s(&f, "deterministic_legacy_v0"),
            s(&f, "deterministic_legacy_key")
        )
        .unwrap(),
        s(&f, "deterministic_legacy_plaintext")
    );
    assert_eq!(
        decrypt_string(s(&f, "rust_legacy_v0"), key).unwrap(),
        plaintext
    );

    let deterministic_v2 = encrypt_v2_with_material(
        plaintext, key, [0x11; 16], [0x22; 12], [0x33; 32], [0x44; 12],
    )
    .unwrap();
    assert_eq!(deterministic_v2, s(&f, "rust_v2"));
    assert_eq!(decrypt_string(s(&f, "rust_v2"), key).unwrap(), plaintext);
    assert_eq!(decrypt_string(s(&f, "js_v2"), key).unwrap(), plaintext);
}

#[test]
fn golden_rewrap_rotates_key_only() {
    let f = fixture();
    let key = s(&f, "key");
    let new_key = s(&f, "new_key");
    let plaintext = s(&f, "plaintext");

    assert_eq!(
        decrypt_string(s(&f, "js_v2_rewrapped"), new_key).unwrap(),
        plaintext
    );
    assert_eq!(
        decrypt_string(s(&f, "js_v2_rewrapped"), key)
            .unwrap_err()
            .code(),
        "CIPHER_INTEGRITY_FAILED"
    );
    assert_eq!(
        decrypt_string(s(&f, "rust_v2_rewrapped"), new_key).unwrap(),
        plaintext
    );
    assert_eq!(
        decrypt_string(s(&f, "rust_v2_rewrapped"), key)
            .unwrap_err()
            .code(),
        "CIPHER_INTEGRITY_FAILED"
    );

    let before: Vec<&str> = s(&f, "js_v2").split(':').collect();
    let after_fixture: Vec<&str> = s(&f, "js_v2_rewrapped").split(':').collect();
    assert_eq!(after_fixture[5], before[5]);
    assert_eq!(after_fixture[6], before[6]);

    let fresh = rewrap_string(s(&f, "js_v2"), key, new_key).unwrap();
    let fresh_parts: Vec<&str> = fresh.split(':').collect();
    assert_eq!(fresh_parts[5], before[5]);
    assert_eq!(fresh_parts[6], before[6]);
    assert_ne!(fresh_parts[2], before[2]);
    assert_ne!(fresh_parts[4], before[4]);
    assert_eq!(decrypt_string(&fresh, new_key).unwrap(), plaintext);

    let upgraded = rewrap_string(s(&f, "js_legacy_v1"), key, new_key).unwrap();
    assert_eq!(inspect_envelope(&upgraded).version, 2);
    assert_eq!(decrypt_string(&upgraded, new_key).unwrap(), plaintext);
}

#[test]
fn golden_failure_cases() {
    let f = fixture();
    let key = s(&f, "key");

    assert_eq!(
        decrypt_string(s(&f, "js_v2"), s(&f, "wrong_key"))
            .unwrap_err()
            .code(),
        "CIPHER_INTEGRITY_FAILED"
    );
    assert_eq!(
        decrypt_string(s(&f, "rust_v2"), s(&f, "wrong_key"))
            .unwrap_err()
            .code(),
        "CIPHER_INTEGRITY_FAILED"
    );
    assert_eq!(
        decrypt_string(s(&f, "tampered_body"), key)
            .unwrap_err()
            .code(),
        "CIPHER_INTEGRITY_FAILED"
    );
    assert_eq!(
        decrypt_string(s(&f, "tampered_wrapped"), key)
            .unwrap_err()
            .code(),
        "CIPHER_INTEGRITY_FAILED"
    );
    assert_eq!(
        decrypt_string(s(&f, "malformed_v2"), key)
            .unwrap_err()
            .code(),
        "CIPHER_FORMAT_INVALID"
    );
    assert_eq!(
        decrypt_string(s(&f, "unknown_version"), key)
            .unwrap_err()
            .code(),
        "CIPHER_VERSION_UNSUPPORTED"
    );
    assert!(!inspect_envelope(s(&f, "malformed_v2")).valid);
}
