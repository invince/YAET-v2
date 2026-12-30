# Integration tests — real servers in Docker

Integration tests prove the Rust connectors against **real servers**, never
against fakes. OpenSSH, busybox `telnetd`, ProFTPD (FTP), and Samba are wired up so far (M3/M5); later
milestones add VNC/RDP services here as their connectors land.

## Layers

| Layer | Location | Runner | Trigger |
|---|---|---|---|
| Frontend unit tests | `front/src/**/*.spec.ts` (next to the `.ts`) | `npm run test:front` (Karma + headless Chrome) | every push / PR |
| Rust unit tests | `crates/*/src` source, `crates/*/tests/*.rs` | `npm run test:rust` | every push / PR |
| Integration | `integration/` (Docker + `integration/tests/*.rs`) | `npm run test:integration:docker` / `:host` | manual + release tag |
| E2E | `front/e2e/` (tap into the real Tauri app) | `npm run test:e2e` | manual + release tag |

Shared fixtures live in `integration/fixtures/` (`v1/` synthetic config dir,
`cipher/golden.json`). Rust crate unit tests and `scripts/verify-cipher-fixtures.cjs`
read them from there.

## Running

```bash
# In containers (sshd + telnetd + Rust test runner)
npm run test:integration:docker

# Host mode: sshd on 127.0.0.1:2223, telnetd on 127.0.0.1:2323, cargo test on the host
npm run test:integration:host

# Tear down
npm run test:integration:down
```

Host mode uses `/tmp/yaet-v2-it-host/{keys,authkeys}` bind mounts and passes
`YAET_IT_SSH_HOST=127.0.0.1 YAET_IT_SSH_PORT=2223 YAET_IT_SSH_USER=tester
YAET_IT_SSH_PASSWORD=tester`, `YAET_IT_TELNET_HOST=127.0.0.1 YAET_IT_TELNET_PORT=2323
YAET_IT_TELNET_USER=tester YAET_IT_TELNET_PASSWORD=tester`, and `YAET_IT_FTP_HOST=127.0.0.1
YAET_IT_FTP_PORT=2121 YAET_IT_FTP_USER=tester YAET_IT_FTP_PASSWORD=tester`.

## Rules

1. **The other side is real** — OpenSSH in `integration/docker/sshd.Dockerfile`
   and busybox telnetd in `integration/docker/telnetd.Dockerfile`, never an
   in-process mock server.
2. **No green paint** — no `skip`, `assert!(true)`, or fake clients; the tests
   early-return only when the `YAET_IT_SSH_*` env is absent (hermetic unit run).
3. **Assert server-side effects**, not just client opinions (read back files,
   assert banner bytes, check `known_hosts`).
4. **Test credentials only**: `tester`/`tester` from the container image. Never a
   real profile or `~/.yaet*` directory.
5. **Single-threaded**: the connector integration tests open several SSH
   connections at once; `--test-threads=1` keeps sshd below `MaxStartups`.
6. **Mutation check**: break a line in the connector and the relevant test must
   fail before you call it done.

## Fixtures

`integration/fixtures/` is shared by Rust unit tests, the JS cipher harness
(`scripts/verify-cipher-fixtures.cjs`) and the v1 import fixture tests.
