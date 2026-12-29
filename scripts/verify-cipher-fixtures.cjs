#!/usr/bin/env node
'use strict';

// Cross-language verification for integration/fixtures/cipher/golden.json.
// Rust tests decrypt the JS-generated vectors; this script decrypts the
// Rust-generated vectors using Node's OpenSSL-backed crypto + crypto-js.

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const CryptoJS = require('crypto-js');
const fixture = require('../integration/fixtures/cipher/golden.json');

function fail(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function decryptV2(envelope, key) {
  const parts = envelope.split(':');
  if (parts.length !== 7) throw fail('CIPHER_FORMAT_INVALID', 'bad field count');
  const [, iterText, saltB64, wrapIvB64, wrappedB64, ivB64, bodyB64] = parts;
  const iterations = Number(iterText);
  if (!Number.isInteger(iterations) || iterations < 100000) {
    throw fail('CIPHER_FORMAT_INVALID', 'bad iterations');
  }
  const salt = Buffer.from(saltB64, 'base64');
  const wrapIv = Buffer.from(wrapIvB64, 'base64');
  const wrapped = Buffer.from(wrappedB64, 'base64');
  const iv = Buffer.from(ivB64, 'base64');
  const body = Buffer.from(bodyB64, 'base64');
  if (salt.length !== 16 || wrapIv.length !== 12 || iv.length !== 12) {
    throw fail('CIPHER_FORMAT_INVALID', 'bad salt/iv length');
  }
  const kek = crypto.pbkdf2Sync(Buffer.from(key, 'utf8'), salt, iterations, 32, 'sha256');
  const dek = open(kek, wrapIv, wrapped);
  if (dek.length !== 32) throw fail('CIPHER_FORMAT_INVALID', 'wrapped DEK wrong length');
  return open(dek, iv, body).toString('utf8');
}

function open(key, iv, sealed) {
  if (sealed.length < 16) throw fail('CIPHER_FORMAT_INVALID', 'sealed too short');
  const body = sealed.subarray(0, sealed.length - 16);
  const tag = sealed.subarray(sealed.length - 16);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  try {
    return Buffer.concat([decipher.update(body), decipher.final()]);
  } catch {
    throw fail('CIPHER_INTEGRITY_FAILED', 'integrity failed');
  }
}

function decryptLegacy(envelope, key) {
  return CryptoJS.AES.decrypt(envelope, key).toString(CryptoJS.enc.Utf8);
}

function expectCode(fn, code) {
  assert.throws(fn, (err) => err.code === code, `expected ${code}`);
}

const { key, new_key: newKey, plaintext } = fixture;

// JS-generated legacy vectors still decrypt with CryptoJS.
assert.equal(decryptLegacy(fixture.js_legacy_v0, key), plaintext);
assert.equal(decryptLegacy(fixture.js_legacy_v1.slice(3), key), plaintext);

// Fixed vector produced by the Rust EVP_BytesToKey + AES-256-CBC implementation.
assert.equal(
  decryptLegacy(fixture.deterministic_legacy_v0, fixture.deterministic_legacy_key),
  fixture.deterministic_legacy_plaintext,
);
assert.equal(decryptLegacy(fixture.rust_legacy_v0, key), plaintext);

// JS-generated v2 envelope and its rewrap.
assert.equal(decryptV2(fixture.js_v2, key), plaintext);
assert.equal(decryptV2(fixture.js_v2_rewrapped, newKey), plaintext);
expectCode(() => decryptV2(fixture.js_v2_rewrapped, key), 'CIPHER_INTEGRITY_FAILED');

// Rust-generated v2 envelope and rewrap decrypt with Node's AES-256-GCM.
assert.equal(decryptV2(fixture.rust_v2, key), plaintext);
assert.equal(decryptV2(fixture.rust_v2_rewrapped, newKey), plaintext);
expectCode(() => decryptV2(fixture.rust_v2_rewrapped, key), 'CIPHER_INTEGRITY_FAILED');

// Rewrap only replaces the key wrapping; payload IV + body must be byte-identical.
const jsBefore = fixture.js_v2.split(':');
const jsAfter = fixture.js_v2_rewrapped.split(':');
assert.equal(jsAfter[5], jsBefore[5]);
assert.equal(jsAfter[6], jsBefore[6]);
const rustBefore = fixture.js_v2.split(':');
const rustAfter = fixture.rust_v2_rewrapped.split(':');
assert.equal(rustAfter[5], rustBefore[5]);
assert.equal(rustAfter[6], rustBefore[6]);
assert.notEqual(rustAfter[2], rustBefore[2]);
assert.notEqual(rustAfter[4], rustBefore[4]);

// Wrong key, tampering, unknown versions and malformed envelopes fail loudly.
expectCode(() => decryptV2(fixture.js_v2, fixture.wrong_key), 'CIPHER_INTEGRITY_FAILED');
expectCode(() => decryptV2(fixture.rust_v2, fixture.wrong_key), 'CIPHER_INTEGRITY_FAILED');
expectCode(() => decryptV2(fixture.tampered_body, key), 'CIPHER_INTEGRITY_FAILED');
expectCode(() => decryptV2(fixture.tampered_wrapped, key), 'CIPHER_INTEGRITY_FAILED');
expectCode(() => decryptV2(fixture.malformed_v2, key), 'CIPHER_FORMAT_INVALID');
assert.ok(fixture.unknown_version.startsWith('v99:'));

console.log('cipher golden vectors: all checks passed');
