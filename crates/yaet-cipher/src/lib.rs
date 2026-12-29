//! Versioned encryption format compatible with YAET v1 `cipherFormat.js`.
//!
//! Envelope versions, all readable, newest written:
//!
//! - v0: base64 OpenSSL `Salted__` + salt + AES-256-CBC (CryptoJS legacy, no prefix)
//! - v1: `v1:<base64 OpenSSL envelope>` (same cipher, version-tagged)
//! - v2: `v2:<iter>:<salt>:<wrapIv>:<wrappedDek>:<iv>:<body>` (AES-256-GCM DEK/KEK)
//!
//! Unknown `vN:` versions fail explicitly with `CIPHER_VERSION_UNSUPPORTED`.

use aes::Aes256;
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use md5::{Digest as Md5Digest, Md5};
use pbkdf2::pbkdf2_hmac;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use std::fmt;

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

pub const CIPHER_VERSION: u32 = 2;
pub const CIPHER_PREFIX: &str = "v2:";
pub const KDF_ITERATIONS: u32 = 600_000;
pub const KDF_MIN_ITERATIONS: u32 = 100_000;
const SALT_BYTES: usize = 16;
const IV_BYTES: usize = 12;
const DEK_BYTES: usize = 32;
const TAG_BYTES: usize = 16;
const LEGACY_SALT_BYTES: usize = 8;
const LEGACY_SALT_HEADER: &[u8; 8] = b"Salted__";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CipherError {
    VersionUnsupported(u32),
    FormatInvalid(String),
    IntegrityFailed,
    InputInvalid,
    MasterKeyMissing,
}

impl CipherError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::VersionUnsupported(_) => "CIPHER_VERSION_UNSUPPORTED",
            Self::FormatInvalid(_) => "CIPHER_FORMAT_INVALID",
            Self::IntegrityFailed => "CIPHER_INTEGRITY_FAILED",
            Self::InputInvalid => "CIPHER_INPUT_INVALID",
            Self::MasterKeyMissing => "MASTER_KEY_MISSING",
        }
    }
}

impl fmt::Display for CipherError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VersionUnsupported(version) => write!(
                f,
                "Unsupported ciphertext version v{version} (this build reads v0, v1 and v2)"
            ),
            Self::FormatInvalid(message) => write!(f, "{message}"),
            Self::IntegrityFailed => write!(
                f,
                "Ciphertext failed its integrity check (wrong key or tampering)"
            ),
            Self::InputInvalid => write!(f, "Ciphertext must be a string"),
            Self::MasterKeyMissing => write!(f, "Master key not set"),
        }
    }
}

impl std::error::Error for CipherError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeInspection {
    pub version: u32,
    pub valid: bool,
    pub error: Option<String>,
}

pub fn cipher_version_of(ciphertext: &str) -> u32 {
    if let Some(rest) = ciphertext.strip_prefix('v') {
        if let Some((digits, _)) = rest.split_once(':') {
            if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
                if let Ok(version) = digits.parse::<u32>() {
                    return version;
                }
            }
        }
    }
    0
}

fn required_key(key: &str) -> Result<(), CipherError> {
    if key.is_empty() {
        return Err(CipherError::MasterKeyMissing);
    }
    Ok(())
}

// ── legacy (v0 / v1): CryptoJS AES-CBC with EVP_BytesToKey(MD5) ──────────────

fn evp_bytes_to_key(password: &[u8], salt: &[u8; LEGACY_SALT_BYTES]) -> ([u8; 32], [u8; 16]) {
    let mut material = Vec::with_capacity(48);
    let mut previous: Vec<u8> = Vec::new();
    while material.len() < 48 {
        let mut hasher = Md5::new();
        if !previous.is_empty() {
            hasher.update(&previous);
        }
        hasher.update(password);
        hasher.update(salt);
        previous = hasher.finalize().to_vec();
        material.extend_from_slice(&previous);
    }
    let mut key = [0u8; 32];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&material[..32]);
    iv.copy_from_slice(&material[32..48]);
    (key, iv)
}

/// CryptoJS legacy encryption with an explicit salt (used by golden vectors).
pub fn encrypt_legacy_with_salt(
    plaintext: &str,
    key: &str,
    salt: [u8; LEGACY_SALT_BYTES],
) -> Result<String, CipherError> {
    required_key(key)?;
    let (cipher_key, iv) = evp_bytes_to_key(key.as_bytes(), &salt);
    let encrypted = Aes256CbcEnc::new_from_slices(&cipher_key, &iv)
        .map_err(|_| CipherError::FormatInvalid("invalid legacy key/iv".into()))?
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext.as_bytes());
    let mut envelope = Vec::with_capacity(16 + encrypted.len());
    envelope.extend_from_slice(LEGACY_SALT_HEADER);
    envelope.extend_from_slice(&salt);
    envelope.extend_from_slice(&encrypted);
    Ok(BASE64.encode(envelope))
}

fn decrypt_legacy(envelope: &str, key: &str) -> Result<String, CipherError> {
    required_key(key)?;
    let raw = BASE64
        .decode(envelope)
        .map_err(|_| CipherError::FormatInvalid("legacy envelope is not valid base64".into()))?;
    if raw.len() < 16 || &raw[..8] != LEGACY_SALT_HEADER {
        return Err(CipherError::FormatInvalid(
            "legacy envelope has no Salted__ header".into(),
        ));
    }
    let mut salt = [0u8; LEGACY_SALT_BYTES];
    salt.copy_from_slice(&raw[8..16]);
    let ciphertext = &raw[16..];
    let (cipher_key, iv) = evp_bytes_to_key(key.as_bytes(), &salt);
    let plaintext = Aes256CbcDec::new_from_slices(&cipher_key, &iv)
        .map_err(|_| CipherError::FormatInvalid("invalid legacy key/iv".into()))?
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|_| CipherError::IntegrityFailed)?;
    if plaintext.is_empty() {
        return Err(CipherError::IntegrityFailed);
    }
    String::from_utf8(plaintext).map_err(|_| CipherError::IntegrityFailed)
}

// ── v2: DEK/KEK with AES-256-GCM ─────────────────────────────────────────────

fn derive_kek(key: &str, salt: &[u8], iterations: u32) -> [u8; DEK_BYTES] {
    let mut out = [0u8; DEK_BYTES];
    pbkdf2_hmac::<Sha256>(key.as_bytes(), salt, iterations, &mut out);
    out
}

fn seal(key: &[u8; DEK_BYTES], iv: &[u8; IV_BYTES], plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new_from_slice(key).expect("32-byte AES-256 key");
    let nonce = Nonce::from_slice(iv);
    cipher
        .encrypt(nonce, plaintext)
        .expect("AES-256-GCM encryption with valid nonce")
}

fn open(key: &[u8; DEK_BYTES], iv: &[u8; IV_BYTES], sealed: &[u8]) -> Result<Vec<u8>, CipherError> {
    if sealed.len() < TAG_BYTES {
        return Err(CipherError::FormatInvalid(
            "Sealed payload is too short".into(),
        ));
    }
    let cipher = Aes256Gcm::new_from_slice(key).expect("32-byte AES-256 key");
    let nonce = Nonce::from_slice(iv);
    cipher
        .decrypt(nonce, sealed)
        .map_err(|_| CipherError::IntegrityFailed)
}

struct ParsedV2 {
    iterations: u32,
    salt: [u8; SALT_BYTES],
    wrap_iv: [u8; IV_BYTES],
    wrapped: Vec<u8>,
    iv: [u8; IV_BYTES],
    body: Vec<u8>,
    iv_b64: String,
    body_b64: String,
}

fn decode_b64(field: &str, name: &str) -> Result<Vec<u8>, CipherError> {
    BASE64.decode(field).map_err(|_| {
        CipherError::FormatInvalid(format!("v2 envelope has invalid base64 in {name}"))
    })
}

fn parse_v2(ciphertext: &str) -> Result<ParsedV2, CipherError> {
    let parts: Vec<&str> = ciphertext.split(':').collect();
    if parts.len() != 7 {
        return Err(CipherError::FormatInvalid(format!(
            "v2 envelope must have 7 fields, got {}",
            parts.len()
        )));
    }
    if parts[0] != "v2" {
        return Err(CipherError::FormatInvalid(
            "v2 envelope must start with v2:".into(),
        ));
    }
    let iterations: u32 = parts[1].parse().map_err(|_| {
        CipherError::FormatInvalid(format!(
            "v2 envelope has an unusable KDF iteration count: {}",
            parts[1]
        ))
    })?;
    if iterations < KDF_MIN_ITERATIONS {
        return Err(CipherError::FormatInvalid(format!(
            "v2 envelope has an unusable KDF iteration count: {}",
            parts[1]
        )));
    }
    let salt_vec = decode_b64(parts[2], "salt")?;
    let wrap_iv_vec = decode_b64(parts[3], "wrapIv")?;
    let wrapped = decode_b64(parts[4], "wrappedDek")?;
    let iv_vec = decode_b64(parts[5], "iv")?;
    let body = decode_b64(parts[6], "body")?;
    if salt_vec.len() != SALT_BYTES || wrap_iv_vec.len() != IV_BYTES || iv_vec.len() != IV_BYTES {
        return Err(CipherError::FormatInvalid(
            "v2 envelope has an invalid salt or IV length".into(),
        ));
    }
    let mut salt = [0u8; SALT_BYTES];
    salt.copy_from_slice(&salt_vec);
    let mut wrap_iv = [0u8; IV_BYTES];
    wrap_iv.copy_from_slice(&wrap_iv_vec);
    let mut iv = [0u8; IV_BYTES];
    iv.copy_from_slice(&iv_vec);
    Ok(ParsedV2 {
        iterations,
        salt,
        wrap_iv,
        wrapped,
        iv,
        body,
        iv_b64: parts[5].to_string(),
        body_b64: parts[6].to_string(),
    })
}

fn dek_for(key: &str, parsed: &ParsedV2) -> Result<[u8; DEK_BYTES], CipherError> {
    required_key(key)?;
    let kek = derive_kek(key, &parsed.salt, parsed.iterations);
    let dek_vec = open(&kek, &parsed.wrap_iv, &parsed.wrapped)?;
    if dek_vec.len() != DEK_BYTES {
        return Err(CipherError::FormatInvalid(
            "v2 wrapped key has the wrong length".into(),
        ));
    }
    let mut dek = [0u8; DEK_BYTES];
    dek.copy_from_slice(&dek_vec);
    Ok(dek)
}

fn encode_v2(
    iterations: u32,
    salt: &[u8; SALT_BYTES],
    wrap_iv: &[u8; IV_BYTES],
    wrapped: &[u8],
    iv_b64: &str,
    body_b64: &str,
) -> String {
    format!(
        "v2:{}:{}:{}:{}:{}:{}",
        iterations,
        BASE64.encode(salt),
        BASE64.encode(wrap_iv),
        BASE64.encode(wrapped),
        iv_b64,
        body_b64
    )
}

/// Deterministic v2 envelope builder for golden vectors and tests.
#[doc(hidden)]
pub fn encrypt_v2_with_material(
    plaintext: &str,
    key: &str,
    salt: [u8; SALT_BYTES],
    wrap_iv: [u8; IV_BYTES],
    dek: [u8; DEK_BYTES],
    iv: [u8; IV_BYTES],
) -> Result<String, CipherError> {
    required_key(key)?;
    let kek = derive_kek(key, &salt, KDF_ITERATIONS);
    let wrapped = seal(&kek, &wrap_iv, &dek);
    let body = seal(&dek, &iv, plaintext.as_bytes());
    Ok(encode_v2(
        KDF_ITERATIONS,
        &salt,
        &wrap_iv,
        &wrapped,
        &BASE64.encode(iv),
        &BASE64.encode(body),
    ))
}

fn encrypt_v2(plaintext: &str, key: &str) -> Result<String, CipherError> {
    required_key(key)?;
    let mut salt = [0u8; SALT_BYTES];
    let mut wrap_iv = [0u8; IV_BYTES];
    let mut dek = [0u8; DEK_BYTES];
    let mut iv = [0u8; IV_BYTES];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut wrap_iv);
    OsRng.fill_bytes(&mut dek);
    OsRng.fill_bytes(&mut iv);
    encrypt_v2_with_material(plaintext, key, salt, wrap_iv, dek, iv)
}

fn decrypt_v2(ciphertext: &str, key: &str) -> Result<String, CipherError> {
    let parsed = parse_v2(ciphertext)?;
    let dek = dek_for(key, &parsed)?;
    let body = open(&dek, &parsed.iv, &parsed.body)?;
    String::from_utf8(body).map_err(|_| CipherError::IntegrityFailed)
}

// ── public surface ───────────────────────────────────────────────────────────

pub fn encrypt_string(plaintext: &str, key: &str) -> Result<String, CipherError> {
    encrypt_v2(plaintext, key)
}

pub fn decrypt_string(ciphertext: &str, key: &str) -> Result<String, CipherError> {
    match cipher_version_of(ciphertext) {
        0 => decrypt_legacy(ciphertext, key),
        1 => {
            let envelope = ciphertext
                .strip_prefix("v1:")
                .ok_or_else(|| CipherError::FormatInvalid("missing v1: prefix".into()))?;
            decrypt_legacy(envelope, key)
        }
        2 => decrypt_v2(ciphertext, key),
        version => Err(CipherError::VersionUnsupported(version)),
    }
}

pub fn rewrap_string(
    ciphertext: &str,
    old_key: &str,
    new_key: &str,
) -> Result<String, CipherError> {
    required_key(new_key)?;
    match cipher_version_of(ciphertext) {
        0 | 1 => {
            let plaintext = decrypt_string(ciphertext, old_key)?;
            encrypt_v2(&plaintext, new_key)
        }
        2 => {
            let parsed = parse_v2(ciphertext)?;
            let dek = dek_for(old_key, &parsed)?;
            let mut salt = [0u8; SALT_BYTES];
            let mut wrap_iv = [0u8; IV_BYTES];
            OsRng.fill_bytes(&mut salt);
            OsRng.fill_bytes(&mut wrap_iv);
            let kek = derive_kek(new_key, &salt, KDF_ITERATIONS);
            let wrapped = seal(&kek, &wrap_iv, &dek);
            Ok(encode_v2(
                KDF_ITERATIONS,
                &salt,
                &wrap_iv,
                &wrapped,
                &parsed.iv_b64,
                &parsed.body_b64,
            ))
        }
        version => Err(CipherError::VersionUnsupported(version)),
    }
}

pub fn inspect_envelope(ciphertext: &str) -> EnvelopeInspection {
    let version = cipher_version_of(ciphertext);
    if version == 2 {
        match parse_v2(ciphertext) {
            Ok(_) => EnvelopeInspection {
                version,
                valid: true,
                error: None,
            },
            Err(err) => EnvelopeInspection {
                version,
                valid: false,
                error: Some(err.code().to_string()),
            },
        }
    } else {
        EnvelopeInspection {
            version,
            valid: true,
            error: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
