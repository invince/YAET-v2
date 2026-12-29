//! Inline unit tests for the cipher crate, moved out of `src`.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use yaet_cipher::*;



const KAT_ENVELOPE: &str = "v2:600000:AQEBAQEBAQEBAQEBAQEBAQ==:AgICAgICAgICAgIC:9lUUuILq9p6faoxDVuDnvh9t9W9Uk/c4jckbJJE/8ZS2OAM+RjLRcZsNEOuHjEVa:AwMDAwMDAwMDAwMD:uUjmBElagJkNTB8IcCLUTfH5tRVfOAnsmhWmwA==";
const KAT_PLAINTEXT: &str = "{\"kat\":true}";

fn tamper_field(envelope: &str, index: usize) -> String {
    let mut parts: Vec<String> = envelope.split(':').map(str::to_string).collect();
    let mut raw = BASE64.decode(&parts[index]).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0xff;
    parts[index] = BASE64.encode(raw);
    parts.join(":")
}

#[test]
fn fixed_js_vector_decrypts() {
    assert_eq!(
        decrypt_string(KAT_ENVELOPE, "kat-key").unwrap(),
        KAT_PLAINTEXT
    );
}

#[test]
fn v2_round_trips_with_new_ciphertext() {
    let out = encrypt_string("hello", "test-master-key").unwrap();
    assert_eq!(CIPHER_VERSION, 2);
    assert_eq!(CIPHER_PREFIX, "v2:");
    assert!(out.starts_with("v2:"));
    assert_eq!(cipher_version_of(&out), 2);
    assert_eq!(out.split(':').count(), 7);
    assert_eq!(out.split(':').nth(1), Some("600000"));
    assert_eq!(decrypt_string(&out, "test-master-key").unwrap(), "hello");
}

#[test]
fn legacy_round_trips_and_has_no_prefix() {
    let legacy = encrypt_legacy_with_salt("{\"a\":1}", "test-master-key", [7u8; 8]).unwrap();
    assert!(!legacy.starts_with('v'));
    assert_eq!(cipher_version_of(&legacy), 0);
    assert_eq!(
        decrypt_string(&legacy, "test-master-key").unwrap(),
        "{\"a\":1}"
    );
}

#[test]
fn legacy_v1_prefix_decrypts() {
    let legacy = encrypt_legacy_with_salt("{\"a\":2}", "test-master-key", [8u8; 8]).unwrap();
    let v1 = format!("v1:{legacy}");
    assert_eq!(cipher_version_of(&v1), 1);
    assert_eq!(decrypt_string(&v1, "test-master-key").unwrap(), "{\"a\":2}");
}

#[test]
fn deterministic_legacy_vector_matches_expected() {
    let out = encrypt_legacy_with_salt(
        "{\"a\":1}",
        "test-master-key",
        *b"\x01\x02\x03\x04\x05\x06\x07\x08",
    )
    .unwrap();
    assert_eq!(out, "U2FsdGVkX18BAgMEBQYHCAysj6oeQ+z8bf8gXVHfQM0=");
}

#[test]
fn tampered_payload_and_wrapped_key_fail_integrity() {
    let out = encrypt_string("{\"secret\":\"value\"}", "test-master-key").unwrap();
    let broken_body = tamper_field(&out, 6);
    assert_eq!(
        decrypt_string(&broken_body, "test-master-key")
            .unwrap_err()
            .code(),
        "CIPHER_INTEGRITY_FAILED"
    );
    let broken_key = tamper_field(&out, 4);
    assert_eq!(
        decrypt_string(&broken_key, "test-master-key")
            .unwrap_err()
            .code(),
        "CIPHER_INTEGRITY_FAILED"
    );
}

#[test]
fn wrong_key_fails_loudly() {
    let out = encrypt_string("{\"secret\":\"value\"}", "test-master-key").unwrap();
    assert_eq!(
        decrypt_string(&out, "some-other-key").unwrap_err().code(),
        "CIPHER_INTEGRITY_FAILED"
    );
    let legacy =
        encrypt_legacy_with_salt("{\"secret\":\"value\"}", "test-master-key", [9u8; 8])
            .unwrap();
    assert_eq!(
        decrypt_string(&legacy, "some-other-key")
            .unwrap_err()
            .code(),
        "CIPHER_INTEGRITY_FAILED"
    );
}

#[test]
fn malformed_v2_is_format_error() {
    assert_eq!(
        decrypt_string("v2:600000:only-three:fields", "key")
            .unwrap_err()
            .code(),
        "CIPHER_FORMAT_INVALID"
    );
    let low_iter = format!(
        "v2:1:{}:{}:{}:{}:AAAA",
        BASE64.encode([1u8; 16]),
        BASE64.encode([2u8; 12]),
        BASE64.encode([3u8; 48]),
        BASE64.encode([4u8; 12]),
    );
    assert_eq!(
        decrypt_string(&low_iter, "key").unwrap_err().code(),
        "CIPHER_FORMAT_INVALID"
    );
}

#[test]
fn unknown_version_is_explicit() {
    let err = decrypt_string("v99:U2FsdGVkX1+whatever", "key").unwrap_err();
    assert_eq!(err.code(), "CIPHER_VERSION_UNSUPPORTED");
    assert!(err.to_string().contains("v99"));
}

#[test]
fn rewrap_keeps_payload_bytes_and_replaces_key_wrapping() {
    let before = encrypt_string("{\"x\":1}", "test-master-key").unwrap();
    let after = rewrap_string(&before, "test-master-key", "new-master-key").unwrap();
    let b: Vec<&str> = before.split(':').collect();
    let a: Vec<&str> = after.split(':').collect();
    assert_eq!(a.len(), 7);
    assert_eq!(a[5], b[5], "IV must survive rotation");
    assert_eq!(a[6], b[6], "payload ciphertext must be byte-identical");
    assert_ne!(a[2], b[2], "salt must be fresh");
    assert_ne!(a[4], b[4], "wrapped DEK must change");
    assert_eq!(
        decrypt_string(&after, "new-master-key").unwrap(),
        "{\"x\":1}"
    );
    assert_eq!(
        decrypt_string(&after, "test-master-key")
            .unwrap_err()
            .code(),
        "CIPHER_INTEGRITY_FAILED"
    );
}

#[test]
fn rewrap_upgrades_legacy_to_v2() {
    let legacy =
        encrypt_legacy_with_salt("{\"old\":true}", "test-master-key", [10u8; 8]).unwrap();
    let upgraded = rewrap_string(&legacy, "test-master-key", "new-master-key").unwrap();
    assert_eq!(cipher_version_of(&upgraded), 2);
    assert_eq!(
        decrypt_string(&upgraded, "new-master-key").unwrap(),
        "{\"old\":true}"
    );
}

#[test]
fn empty_key_is_rejected() {
    assert_eq!(
        encrypt_string("x", "").unwrap_err().code(),
        "MASTER_KEY_MISSING"
    );
    assert_eq!(
        decrypt_string("v0", "").unwrap_err().code(),
        "MASTER_KEY_MISSING"
    );
}

#[test]
fn inspect_reports_structural_validity() {
    let valid = inspect_envelope(KAT_ENVELOPE);
    assert_eq!(valid.version, 2);
    assert!(valid.valid);
    assert_eq!(valid.error, None);

    let invalid = inspect_envelope("v2:600000:bad");
    assert_eq!(invalid.version, 2);
    assert!(!invalid.valid);
    assert_eq!(invalid.error.as_deref(), Some("CIPHER_FORMAT_INVALID"));

    let legacy = inspect_envelope("U2FsdGVkX1+whatever");
    assert_eq!(legacy.version, 0);
    assert!(legacy.valid);
}
