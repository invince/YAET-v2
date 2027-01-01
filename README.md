# Yet Another Endpoint Toolkit (YAET) v2

English | [Chinese](./README.cn.md)

Tauri 2 + Rust rewrite of YAET — **Yet Another Endpoint Toolkit** (v1 keeps its original **Yet Another Electron Terminal** name). No Electron, no Node runtime in the shipped app.

## Status

**Beta**

- Architecture migration: complete
- v1 feature migration: substantially complete
- MCP/ACP/CLI: available
- External plugin runtime: available (capability-gated + process isolation + sandboxed frontend)
- Performance baseline: established (see [Perf Baseline](https://github.com/invince/YAET-v2/wiki/Perf-Baseline))

Known limitations:
- VNC/RDP use D6 fallback (Rust proxy + WebView decode/render)
- WinRM interactive terminal bridge not wired (command exec available)
- AI chat currently exposes 21 shared tools (smaller than v1 chat surface)
- Plugin sidecar runs as same OS user and network access is not restricted (not a full OS sandbox)
- Cross-platform e2e/perf verification still being expanded

- Milestone progress & gaps: [`docs/milestones.md`](docs/milestones.md)
- Architecture: [GitHub Wiki](https://github.com/invince/YAET-v2/wiki/Architecture)
- Rewrite plan / migration notes: [`docs/tauri-v2-rewrite-plan.md`](docs/tauri-v2-rewrite-plan.md)
- Plugin SDK: [GitHub Wiki](https://github.com/invince/YAET-v2/wiki/Plugin-SDK)
- Keyboard shortcuts: [GitHub Wiki](https://github.com/invince/YAET-v2/wiki/Keyboard-Shortcuts)

## Description

YAET2 is a desktop endpoint toolkit for managing remote servers and devices from one app. It combines terminals, file transfer, remote desktop, tunnels, secrets, cloud sync, AI/MCP tooling, and an external plugin runtime in a Tauri 2 + Angular + Rust stack.

## Downloads

Prebuilt bundles are published from this repository's GitHub Releases (`yaet2-v<semver>` tags):

https://github.com/invince/YAET-v2/releases

| Platform | Bundles |
|---|---|
| Linux x86_64 | AppImage, deb |
| Linux aarch64 | AppImage, deb |
| Windows x64 | NSIS installer |
| macOS arm64 | app, dmg |

### Quick Install

**Linux** (AppImage + desktop entry + `yaet2` CLI):

```bash
curl -sSL https://raw.githubusercontent.com/invince/YAET-v2/main/scripts/install.sh | bash
```

**Windows** (NSIS silent install + `yaet2.cmd` on PATH):

```powershell
irm https://raw.githubusercontent.com/invince/YAET-v2/main/scripts/install.ps1 | iex
```

Both installers default to the newest **stable** release; add `--beta` (`-Beta` on
Windows, or `YAET2_CHANNEL=beta` for the `iex` one-liner) to install the newest
beta/prerelease:

```bash
curl -sSL https://raw.githubusercontent.com/invince/YAET-v2/main/scripts/install.sh | bash -s -- --beta
```

```powershell
$env:YAET2_CHANNEL = 'beta'; irm https://raw.githubusercontent.com/invince/YAET-v2/main/scripts/install.ps1 | iex
```

> Linux note: the installer sets `WEBKIT_DISABLE_DMABUF_RENDERER=1` in the generated desktop entry to avoid black windows on some Linux/NVIDIA WebKitGTK setups.

## Key Features

### 🖥️ Terminal Connections
- **SSH**: Secure shell sessions with profile-based credentials (password / key), host-key handling, and reconnect-aware session management.
- **SSH Port Forwarding**: Local / remote / dynamic (SOCKS5) tunnels managed from the app (status, traffic, uptime, start/stop, auto-reconnect), backed by SSH profiles.
- **Telnet**: Legacy telnet protocol support.
- **Serial**: Serial port terminal for hardware devices (routers, switches, embedded boards, etc.) with configurable baud rate, data bits, stop bits, parity, and flow control.
- **WinRM**: Windows Remote Management for PowerShell sessions.
- **Local Terminal**: Integrated local shell access.

### 📁 Remote File Explorer
- **SCP/SFTP**: Secure file transfer over SSH.
- **FTP**: Standard FTP protocol support.
- **SMB/SAMBA**: Windows file sharing protocol.
- **WebDAV / S3 (plugins)**: External plugin examples for WebDAV and S3/S3-compatible storage (MinIO, R2, etc.).

### 🖼️ Remote Desktop
- **VNC**: Remote desktop access over VNC.
- **RDP**: Remote Desktop Protocol support.
- **SPICE (plugin)**: SPICE remote desktop example plugin for KVM/QEMU environments.

### 🔐 Secrets Management
- Secure credential storage with encrypted config files (CryptoJS-compatible v0/v1/v2 formats, v2 as current write format).
- Master key resolved from OS keyring (with 0600 file fallback where needed); master key is never exposed to the renderer/agent context.
- Reusable secrets across connection profiles (login/password, SSH key, password-only, etc.).
- v1 config/key material can be imported into the v2 config directory (see rewrite plan).

### ☁️ Cloud Sync & Backup
- Synchronize profiles/settings via your own git repository (GitHub/GitLab/self-hosted).
- Backup/archive support for local recovery workflows.

### 🤖 AI Assistant
- Built-in AI chat with OpenAI-compatible provider configuration.
- Context-aware assistance for terminal/session workflows.
- Agent actions run through the shared execution lifecycle (policy decision + approval + audit), not direct ad-hoc execution.

### 🔌 MCP / ACP / CLI
- Unified `yaet2` entry for headless surfaces: CLI, MCP (stdio), and ACP (stdio), sharing the same runtime and tool registry.
- Agent tools cover profile discovery, local execution, SSH exec/sudo, SCP/SFTP file operations, detached exec, and PTY sessions (profile-id based; credentials stay inside YAET).
- Profile-only credential boundary: agent tools accept `profileId`/`profileName`, not raw host/user/password/private key fields.

### 🛡️ Execution Policy & Audit
- Every agent tool call follows `ingress -> decision -> approval? -> result`.
- Policy rules/grants/approvals are enforced in the shared runtime (not in adapters).
- JSONL audit trail records agent and human operations; sensitive values are redacted.

### 🧩 Plugin System (v2)
- External plugins are supported via the v2 plugin runtime (`crates/yaet-plugin`): **capability-gated plugin + process isolation + sandboxed frontend**.
- **Backend**: sidecar executable process (stdio JSON-RPC protocol v1), started on demand and reaped when idle.
- **Frontend**: sandboxed `yaet-plugin://` iframe UI, bridged through `plugins.rpc` / `window.electronAPI` with manifest-declared channel gating.
- **Safety model / threat model**: manifest hash pinning, frontend code hash pinning, declared IPC channel checks, crown-jewel/effect gates, and process isolation. The sidecar runs as the same OS user and network access is not restricted, so this is **not** a full OS sandbox. Installing/enabling a plugin is still a trust decision.
- **Examples**: `ext-plugins-example/webdav-file-explorer`, `ext-plugins-example/s3-file-explorer` (bundled with the app; install them from Settings → Plugins → Install Example Plugins).

Install an external plugin by placing its directory under `<configDir>/plugins/<plugin-id>/`, then enabling it in the app:

```text
~/.yaet2/plugins/<plugin-id>/        (production)
~/.yaet2-debug/plugins/<plugin-id>/  (development)
```

### 🖥️ Desktop UX
- Tabbed interface for multiple concurrent sessions.
- Tray/menu integration, keyboard shortcuts, desktop notifications.
- Auto-update via Tauri updater (`yaet2-v*` release tags).

## Layout

```text
Cargo.toml                workspace
crates/yaet-core/         config store, models, known_hosts, tunnels, v1 import preview/import
crates/yaet-cipher/       CryptoJS-compatible v0/v1/v2 cipher + rewrap
crates/yaet-keyring/      OS keyring + 0600 file fallback, master key resolution
crates/yaet-policy/       rules, matcher, grants, approvals, policy config
crates/yaet-audit/        JSONL audit trail, redaction, truncation, retention
crates/yaet-exec/         ingress -> decision -> approval -> result lifecycle
crates/yaet-tools/        agent tools, profile-only guard, local/detached exec, PTY sessions
crates/yaet-connectors/   local PTY, SSH/SFTP/SOCKS5, telnet, serial, FTP, SMB, WinRM
crates/yaet-session/      asciinema v2 recording and session registry
crates/yaet-ops/          cloud sync, backup archive, file explorer, tunnels, PTY, VNC/RDP proxies
crates/yaet-ai/           OpenAI-compatible provider client
crates/yaet-plugin/       plugin SDK + host: manifest hash/gate, sidecar JSON-RPC, iframe sessions
crates/yaet-surfaces/     mcp / acp / cli / ai_chat (shared runtime)
ext-plugins-example/      external plugin examples (WebDAV/S3/SPICE)
src-tauri/                Tauri shell: commands, audit wrapper, approval bridge, desktop integration
front/                    Angular 22 renderer + Tauri IPC bridge + xterm terminal
integration/              Docker fixtures and Rust integration tests
docs/                     plan, milestones, parity matrix and verification notes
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

# Tests
npm run test:front          # Angular/Karma unit tests (headless Chrome)
npm run test:rust           # cargo unit + integration tests (hermetic)
npm run test:cipher-js      # JS side of cipher golden vectors
npm run test:integration:docker  # real services in Docker (integration/)
npm run test:integration:host    # host-mapped ports + Rust integration tests
npm run test:e2e            # WebdriverIO + tauri-driver against target/debug/yaet2
```

## Environment

Configuration directories (D5):

| Environment | Directory |
|---|---|
| production | `~/.yaet2` |
| development (debug build / `YAET_ENV=development`) | `~/.yaet2-debug` |
| e2e (`YAET_ENV=e2e`) | `$YAET_HOME/.yaet2` |

`YAET_HOME` overrides the base directory everywhere.

## Troubleshooting

### Linux: window opens completely black (WebKitGTK + NVIDIA)

Symptom: the window frame appears but the webview content stays black; the
journal / stderr shows repeated

```text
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

## Releases

Releases are published from this repository (source tags + binaries).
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
