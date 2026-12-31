# M1 verification notes — core config, cipher, keyring, v1 import

## What is implemented

- `crates/yaet-cipher`: v0/v1 CryptoJS-compatible AES-256-CBC (`Salted__`,
  EVP_BytesToKey-MD5, 1 iteration), v2 PBKDF2-HMAC-SHA256 (600k, min 100k) +
  AES-256-GCM DEK/KEK envelope, rewrap that keeps payload IV/body untouched,
  explicit `CIPHER_VERSION_UNSUPPORTED` / `CIPHER_FORMAT_INVALID` /
  `CIPHER_INTEGRITY_FAILED` errors.
- `crates/yaet-keyring`: production reuses the v1 OS/keyring identity
  (`io.github.invince.YAET` / `ac13ba1ac2f841d19a9f73bd8c335086`), development
  and e2e use isolated identities, OS keyring errors fall back to a 0600
  `.keyring.json`, e2e never touches the OS backend. Master key precedence:
  explicit > `YAET_MASTER_KEY` > `YAET_MASTER_KEY_FILE` (one trailing CRLF
  stripped) > keyring.
- `crates/yaet-core`:
  - `ConfigStore`: atomic `.tmp` + `.bak` rotation, stale `.tmp` cleanup,
    backup recovery for missing/unreadable/corrupt files, encrypted payloads
    treated verbatim, corrupt input errors/defaults without rewriting.
  - Models for profiles/secrets/proxies/tunnels preserving unknown fields;
    schema v1 container normalization helpers.
  - `known_hosts` port: tokens, fingerprints, randomart, parse/format,
    MATCH/CHANGED/UNKNOWN verification, add/remove/import/list.
  - Tunnel rule validation ported from v1 (loopback-only local binds, public
    remote bind gating).
  - `import_v1`: allowlist-only copy from v1 directory (prod `.yaet`,
    dev `.yaet-debug`, e2e `.yaet`) into v2 directory, never writes to v1,
    backs up an existing target to `.bak`, validates plaintext JSON, sets 0600
    on `.keyring.json`/`known_hosts`, skips `plugins/`.
  - `yaet-import-v1` CLI (`--from`, `--to`, `--env`, default paths from
    `YAET_HOME`).
- GUI migration wizard (M7): Settings → Import from v1 (`v1-import` component)
  shows a read-only preview, runs the import and reloads stores; backed by
  audited `v1_import_preview` / `v1_import_run` Tauri commands.

## Fixtures

- `integration/fixtures/cipher/golden.json`: JS/CryptoJS + Rust vectors for legacy
  v0, v1 prefix, v2, rewrap, wrong key, tampered payload/key, malformed v2 and
  unknown version. Verified from both sides by
  `scripts/verify-cipher-fixtures.cjs` and Rust integration tests.
- `integration/fixtures/v1/`: synthetic v1 config dir containing locked plaintext
  files, known_hosts preserving comments/hashed/malformed lines, and encrypted
  profiles (legacy v0), proxies/cloud (v1 prefix), secrets/tunnels (v2), plus
  `.keyring.json` with the production key `fixture-master-key`. Migration
  tests also rewrap migrated ciphertext for a new key and verify payload bytes
  are unchanged.

## Commands

```bash
npm run test:cipher-js
cargo test -p yaet-core -p yaet-cipher -p yaet-keyring -p yaet-connectors
npm run dev        # dev uses ~/.yaet-v2-debug
./target/debug/yaet-import-v1 --help
```

## Notes / deliberate v1 parity

- Tunnel `normalize_tunnel_rule` mirrors v1 exactly, including ignoring
  `raw.name` and computing the default name from type/ports (v1's
  `defaultRuleName` behavior).
- `.keyring.json` keys use the v1 `service\0account` string shape.
- Dev imports from v1 `.yaet-debug` but stores under `.yaet-v2-debug` with the
  v2 dev keyring identity, so it does not pick up the old v1 debug key; the
  production identity is the only one intentionally shared with v1.
