# Yet Another Endpoint Toolkit (YAET) v2

Tauri 2 + Rust rewrite of YAET — **Yet Another Endpoint Toolkit** (v1 keeps its original **Yet Another Electron Terminal** name). No Electron, no Node runtime in the shipped app.

Status: **M2 complete** — M0 shell, M1 core/cipher/keyring/import, and M2 execution lifecycle, policy/approval queue, audit and the 21-tool agent registry.

- Rewrite plan: [`docs/tauri-v2-rewrite-plan.md`](docs/tauri-v2-rewrite-plan.md)
- M0 notes: [`docs/m0-spike.md`](docs/m0-spike.md)
- M1 notes: [`docs/m1-verification.md`](docs/m1-verification.md)

## Layout

```
Cargo.toml                workspace
crates/yaet-core/         config store, models, known_hosts, tunnels, v1 import
crates/yaet-cipher/       CryptoJS-compatible v0/v1/v2 cipher + rewrap
crates/yaet-keyring/      OS keyring + 0600 file fallback, master key resolution
crates/yaet-policy/       rules, matcher, grants, approvals, policy config
crates/yaet-audit/        JSONL audit trail, redaction, truncation, retention
crates/yaet-exec/         ingress → decision → approval → result lifecycle
crates/yaet-tools/        21 agent tools, profile-only credential guard, local exec
crates/yaet-connectors/   local PTY connector (portable-pty)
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
npm run test:cipher-js      # JS side of cipher golden vectors
npm run test:rust           # cargo test for all Rust crates
npm run check               # pure-Rust check + Angular production build
```

## Environment

Configuration directories follow plan decision D5:

| Environment | Directory |
|---|---|
| production | `~/.yaet-v2` |
| development (debug build / `YAET_ENV=development`) | `~/.yaet-v2-debug` |
| e2e (`YAET_ENV=e2e`) | `$YAET_HOME/.yaet-v2` |

`YAET_HOME` overrides the base directory everywhere.
