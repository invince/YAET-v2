# Yet Another Endpoint Toolkit (YAET) v2

Tauri 2 + Rust rewrite of YAET — **Yet Another Endpoint Toolkit** (v1 keeps its original **Yet Another Electron Terminal** name). No Electron, no Node runtime in the shipped app.

Status: **M0–M7 implemented; first release `yaet2-v8.3.0` being finalized** — shell/bridge, core/cipher/keyring/v1 import, execution lifecycle/policy/audit/agent registry, SSH connector loop, unified `yaet2` CLI/MCP/ACP entry + AI chat, Telnet/Serial/FTP/Samba/WinRM connectors, VNC/RDP remote desktop (D6 fallback exception recorded), cloud sync/backup, tray/menu/shortcuts/notifications/auto-update, v1 migration wizard, and a 4-platform release workflow (Linux x86_64, Linux aarch64, Windows x64, macOS arm64). See [`docs/milestones.md`](docs/milestones.md) for the per-milestone checklist and gaps.

- Milestone progress & gaps: [`docs/milestones.md`](docs/milestones.md)
- Parity matrix: [`docs/parity-matrix.md`](docs/parity-matrix.md)
- Architecture (layers, crate deps, v1 comparison): [`docs/architecture.md`](docs/architecture.md)
- Rewrite plan: [`docs/tauri-v2-rewrite-plan.md`](docs/tauri-v2-rewrite-plan.md)
- M0 notes: [`docs/m0-spike.md`](docs/m0-spike.md)
- M1 notes: [`docs/m1-verification.md`](docs/m1-verification.md)
- M3 SSH parity: [`docs/m3-ssh-parity.md`](docs/m3-ssh-parity.md)
- M6 remote desktop status: [`docs/m6-status.md`](docs/m6-status.md)
- M6 benchmark: [`docs/m6-benchmark.md`](docs/m6-benchmark.md)
- Keyboard shortcuts: [`docs/keyboard-shortcuts.md`](docs/keyboard-shortcuts.md)

## Layout

```
Cargo.toml                workspace
crates/yaet-core/         config store, models, known_hosts, tunnels, v1 import preview/import
crates/yaet-cipher/       CryptoJS-compatible v0/v1/v2 cipher + rewrap
crates/yaet-keyring/      OS keyring + 0600 file fallback, master key resolution
crates/yaet-policy/       rules, matcher, grants, approvals, policy config
crates/yaet-audit/        JSONL audit trail, redaction, truncation, retention
crates/yaet-exec/         ingress → decision → approval → result lifecycle
crates/yaet-tools/        21 agent tools, profile-only guard, local/detached exec, PTY sessions
crates/yaet-connectors/   local PTY, SSH/SFTP/SOCKS5, telnet, serial, FTP, SMB, WinRM
crates/yaet-session/      asciinema v2 recording and session registry
crates/yaet-ops/          cloud sync, backup archive, file explorer, tunnels, PTY, VNC/RDP proxies
crates/yaet-ai/           OpenAI-compatible provider client
crates/yaet-surfaces/     mcp / acp / cli / ai_chat (shared runtime)
src-tauri/                Tauri shell: commands, audit wrapper, approval bridge, desktop (tray/menu/shortcut/updater)
front/                    Angular 22 renderer + Tauri IPC bridge + xterm terminal
integration/              Docker fixtures and Rust integration tests (sshd, telnetd, ftp, samba, vnc, rdp)
docs/                     plan, milestone progress, parity matrix and verification notes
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
npm --prefix front ci       # Angular dependencies

npm run dev                 # Angular dev server + Tauri shell
npm run build               # production build + platform bundles
npm run front:build         # Angular only
npm run check               # Rust check + Angular production build

# Tests (layout: front unit next to .ts, Rust unit+integration in crates, e2e in front/e2e, Docker in integration/)
npm run test:front          # Angular/Karma unit tests (headless Chrome)
npm run test:rust           # cargo unit + integration tests (hermetic)
npm run test:cipher-js      # JS side of cipher golden vectors
npm run test:integration:docker  # real services in Docker (integration/)
npm run test:integration:host    # host-mapped ports + Rust integration tests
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
Tag convention: `yaet2-v<semver>` (e.g. `yaet2-v8.3.0`, `yaet2-v8.4.0-beta.1`);
a tag containing `-` is published as a prerelease.

The updater endpoint is `https://github.com/invince/YAET-v2/releases/latest/download/latest.json`
(checks are unauthenticated, so the repository must be public).

Release workflow (`.github/workflows/release.yml`) builds four targets:

| Runner | Target | Bundles |
|---|---|---|
| `ubuntu-22.04` | `x86_64-unknown-linux-gnu` | AppImage, deb |
| `ubuntu-24.04-arm` | `aarch64-unknown-linux-gnu` | AppImage, deb |
| `windows-latest` | `x86_64-pc-windows-msvc` | NSIS |
| `macos-latest` | `aarch64-apple-darwin` | app, dmg |

Required repository secrets:
`TAURI_SIGNING_PRIVATE_KEY` (contents of the updater private key),
`TAURI_SIGNING_PUBKEY` (matching public key, injected into `tauri.conf.json` at build time),
and optionally `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` (omit for a passwordless key).
Generate a key pair once with `npx tauri signer generate --ci -w ~/.tauri/yaet2.key`
(use `-w` carefully: it overwrites; keep the private key out of the repo).
