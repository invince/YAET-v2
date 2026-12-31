# Yet Another Endpoint Toolkit (YAET) v2

Tauri 2 + Rust rewrite of YAET — **Yet Another Endpoint Toolkit** (v1 keeps its original **Yet Another Electron Terminal** name). No Electron, no Node runtime in the shipped app.

Status: **M0–M7 implemented, M8 in progress; `yaet2-v8.3.0` released for 4 platforms** — shell/bridge, core/cipher/keyring/v1 import, execution lifecycle/policy/audit/agent registry, SSH connector loop, unified `yaet2` CLI/MCP/ACP entry + AI chat, Telnet/Serial/FTP/Samba/WinRM connectors, VNC/RDP remote desktop (D6 fallback exception recorded), cloud sync/backup, tray/menu/shortcuts/notifications/auto-update, v1 migration wizard, a 4-platform release workflow (Linux x86_64, Linux aarch64, Windows x64, macOS arm64), and the M8 plugin runtime/SDK (`yaet-plugin` sidecar JSON-RPC + sandboxed iframe, WebDAV example + Docker integration). See [`docs/milestones.md`](docs/milestones.md) for the per-milestone checklist and gaps.

- Milestone progress & gaps: [`docs/milestones.md`](docs/milestones.md)
- Parity matrix: [`docs/parity-matrix.md`](docs/parity-matrix.md)
- Architecture (layers, crate deps, v1 comparison): [`docs/architecture.md`](docs/architecture.md)
- Rewrite plan: [`docs/tauri-v2-rewrite-plan.md`](docs/tauri-v2-rewrite-plan.md)
- M0 notes: [`docs/m0-spike.md`](docs/m0-spike.md)
- M1 notes: [`docs/m1-verification.md`](docs/m1-verification.md)
- M3 SSH parity: [`docs/m3-ssh-parity.md`](docs/m3-ssh-parity.md)
- M6 remote desktop status: [`docs/m6-status.md`](docs/m6-status.md)
- M6 benchmark: [`docs/m6-benchmark.md`](docs/m6-benchmark.md)
- Plugin SDK: [`docs/plugin-sdk.md`](docs/plugin-sdk.md)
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
crates/yaet-plugin/       plugin SDK + host: manifest hash/gate, sidecar JSON-RPC, iframe sessions
crates/yaet-surfaces/     mcp / acp / cli / ai_chat (shared runtime)
ext-plugins-example/      v2 external plugin examples (WebDAV FILE_EXPLORER)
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

## Troubleshooting

### Linux: window opens completely black (WebKitGTK + NVIDIA)

Symptom: the window frame appears but the webview content stays black; the
journal / stderr shows repeated

```
KMS: DRM_IOCTL_MODE_CREATE_DUMB failed: Permission denied
Failed to create GBM buffer of size 1200x800: Permission denied
```

Cause: WebKitGTK's DMA-BUF renderer cannot create GBM buffers with the NVIDIA
proprietary driver (seen on aarch64 GB10 as well as other NVIDIA setups), so
nothing is ever painted. This is not a frontend or packaging failure.

Workaround: disable the DMA-BUF renderer for the GUI process —

```bash
env WEBKIT_DISABLE_DMABUF_RENDERER=1 yaet2          # deb / loose binary
env WEBKIT_DISABLE_DMABUF_RENDERER=1 ./YAET2_*.AppImage
```

For an icon launch, prefix the `Exec=` line of the desktop entry
(`/usr/share/applications/yaet2.desktop` for the deb, or your own copy under
`~/.local/share/applications/`):

```ini
Exec=env WEBKIT_DISABLE_DMABUF_RENDERER=1 yaet2
```

`WEBKIT_DISABLE_DMABUF_RENDERER=1` alone is sufficient —
`WEBKIT_DISABLE_COMPOSITING_MODE=1` is not needed. Only the GUI is affected;
headless subcommands (`yaet2 mcp`, `acp`, `doctor`, …) never open a webview.

CI does not catch this: the bundle/e2e jobs run under Xvfb, whose software
rendering never hits the GBM path.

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
