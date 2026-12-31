# Yet Another Endpoint Toolkit (YAET) v2

Tauri 2 + Rust rewrite of YAET — **Yet Another Endpoint Toolkit** (v1 keeps its original **Yet Another Electron Terminal** name). No Electron, no Node runtime in the shipped app.

Status: **M4 complete + P0/P1 agent-tool stubs closed** — M0 shell, M1 core/cipher/keyring/import, M2 execution lifecycle/policy/audit/agent registry, M3 SSH connector loop (PTY, exec/SFTP/SCP, port forwarding, proxies, host-key verification, recording), M4 unified `yaet2` CLI/MCP/ACP entry + approval bridge, plus detached jobs (`exec_detach`/`exec_read`/`exec_kill`) and PTY sessions (`session_attach`/`send`/`read`/`close`/`list`, local + SSH).

- Parity matrix: [`docs/parity-matrix.md`](docs/parity-matrix.md)
- Architecture (layers, crate deps, v1 comparison): [`docs/architecture.md`](docs/architecture.md)

- Rewrite plan: [`docs/tauri-v2-rewrite-plan.md`](docs/tauri-v2-rewrite-plan.md)
- M0 notes: [`docs/m0-spike.md`](docs/m0-spike.md)
- M1 notes: [`docs/m1-verification.md`](docs/m1-verification.md)
- M3 SSH parity: [`docs/m3-ssh-parity.md`](docs/m3-ssh-parity.md)
- Keyboard shortcuts: [`docs/keyboard-shortcuts.md`](docs/keyboard-shortcuts.md)

## Layout

```
Cargo.toml                workspace
crates/yaet-core/         config store, models, known_hosts, tunnels, v1 import
crates/yaet-cipher/       CryptoJS-compatible v0/v1/v2 cipher + rewrap
crates/yaet-keyring/      OS keyring + 0600 file fallback, master key resolution
crates/yaet-policy/       rules, matcher, grants, approvals, policy config
crates/yaet-audit/        JSONL audit trail, redaction, truncation, retention
crates/yaet-exec/         ingress → decision → approval → result lifecycle
crates/yaet-tools/        21 agent tools, profile-only credential guard, local/detached exec, PTY sessions
crates/yaet-session/      asciinema v2 recording and session registry
crates/yaet-connectors/   local PTY and SSH/SFTP/SOCKS5 connectors (portable-pty, russh)
src-tauri/                Tauri shell: window, PTY commands, capabilities
front/                    Angular 22 renderer + Tauri IPC bridge + xterm terminal
docs/                     plan and spike notes
```

## Requirements

- Rust stable
- Node 22+ and npm
- Tauri 2 platform prerequisites — on Ubuntu/Debian:
  `sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev libsoup-3.0-dev librsvg2-dev build-essential libssl-dev file libxdo-dev libayatana-appindicator3-dev`
  (see https://v2.tauri.app/start/prerequisites/)

## Commands

```bash
npm install                 # Tauri CLI
npm --prefix front install  # Angular dependencies

npm run dev                 # Angular dev server + Tauri shell
npm run build               # production build + platform bundles
npm run front:build         # Angular only
npm run check               # Rust check + Angular production build

# Tests (layout: front unit next to .ts, Rust unit+integration in crates, e2e in front/e2e, Docker in integration/)
npm run test:front          # Angular/Karma unit tests (headless Chrome)
npm run test:rust           # cargo unit + integration tests (hermetic)
npm run test:cipher-js      # JS side of cipher golden vectors
npm run test:integration:docker  # real sshd in Docker (integration/)
npm run test:integration:host    # sshd on 127.0.0.1:2223, Rust tests on host
npm run test:e2e            # WebdriverIO + tauri-driver against target/debug/yaet2
```

## Environment

Configuration directories follow plan decision D5:

| Environment | Directory |
|---|---|
| production | `~/.yaet-v2` |
| development (debug build / `YAET_ENV=development`) | `~/.yaet-v2-debug` |
| e2e (`YAET_ENV=e2e`) | `$YAET_HOME/.yaet-v2` |

`YAET_HOME` overrides the base directory everywhere.

## Releases

Releases are published from this repository (single repo: source tags + binaries).
Tag convention: `yaet2-v<semver>` (e.g. `yaet2-v0.1.0`, `yaet2-v0.1.0-beta.1`).
The updater endpoint is `https://github.com/invince/YAET-v2/releases/latest/download/latest.json`.

Release workflow secrets (`.github/workflows/release.yml`):
`TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` (optional),
`TAURI_SIGNING_PUBKEY` (matching public key, injected into `tauri.conf.json` at build time).
Generate the key pair once with `npx tauri signer generate`.

Note: update checks are unauthenticated, so the repository must be public for
the updater to download `latest.json` and artifacts.
