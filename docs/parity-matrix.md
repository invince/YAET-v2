# YAET v1 → v2 Parity Matrix

Status: 2026-12-31, M7 + M8 plugin runtime (`yaet-plugin`) implemented (cloud sync/backup, tray/menu/shortcuts,
notifications, auto-update, v1 migration wizard, 4-platform release workflow, tag `yaet2-v8.3.0`).
Companion to `docs/tauri-v2-rewrite-plan.md`; per-milestone checklist in `docs/milestones.md`.

## Legend

| Status | Meaning |
|---|---|
| ✅ | Implemented and tested (Rust unit/integration test or smoke evidence in this repo) |
| 🟡 | Implemented, only manually smoke-tested or partially wired |
| 🟠 | Partial: crate/API exists but a piece is missing or hardcoded stub |
| ⛔ | Not implemented (v1 capability missing in v2) |
| 🔁 | Intentionally changed (v1 behavior deliberately replaced; documented) |

Columns: **Runtime** = Rust crates; **UI** = Angular front + Tauri commands; **MCP/CLI** = headless
surface (21 shared tools, `yaet-surfaces` CLI); **Test** = automated coverage in v2.

## 1. Core / config / secrets

| v1 capability | Runtime | UI | MCP/CLI | Test | Status |
|---|---|---|---|---|---|
| Profiles/config store, atomic write + `.bak` rotation | `yaet-core/store.rs` | `config_get/save` | `yaet profiles` | `core/tests/store.rs` | ✅ |
| Secrets / master key, OS keyring (prod identity reused from v1) | `yaet-keyring` | `masterkey_*` | `yaet masterkey` | `keyring/tests/*` | ✅ |
| Cipher: v0/v1 CryptoJS compat + v2 PBKDF2/AES-GCM envelope | `yaet-cipher` | `crypto_encrypt/decrypt` | — | `cipher/tests/golden.rs`, `scripts/verify-cipher-fixtures.cjs` | 🔁 new v2 envelope, v1 reads still work |
| v1 → v2 data import (config, known_hosts, encrypted profiles) | `yaet-core/v1_import.rs` (`preview_v1*` read-only + `import_v1*`) | Settings → “Import from v1” wizard (`v1-import` component: preview list, confirm, result, reload stores) | `yaet-import-v1` CLI + `v1-import.preview` / `v1-import.run` commands (audited) | `core/tests/v1_import*.rs`, `import_cli` | ✅ |
| Known hosts (parse/verify/fingerprint/randomart/import) | `yaet-core/known_hosts.rs` | settings tab, `known_hosts_*` | `yaet known-hosts`, `yaet_known_hosts` tool | `core/tests/known_hosts.rs` | ✅ |
| SSH config import/export | `yaet-surfaces/ssh_config.rs` | `profiles_list_ssh` | — | `surfaces/tests/ssh_config_tests.rs` (8) | ✅ |
| Proxies (HTTP/SOCKS4/SOCKS5) for profiles | `yaet-connectors/ssh.rs` `connect_proxy_stream` | profile `proxyId` | via profile | `ssh_integration::http_and_socks5_proxies_carry_ssh` | ✅ |

## 2. Execution safety

| v1 capability | Runtime | UI | MCP/CLI | Test | Status |
|---|---|---|---|---|---|
| Policy engine (verbs, command rules, matcher, deny rules) | `yaet-policy/*` (all action verbs incl. v1 connectors) | rules consumed by exec | all MCP/ACP/CLI calls | `policy/tests/policy_tests.rs`, `exec/tests/exec_tests.rs`, `surfaces/src/tools.rs` dispatch matrix | ✅ includes sanitize/defaults/fail-safe and cross-surface bypass matrix |
| Grants / persisted decisions | `yaet-policy/grants.rs` | — | — | `grants_tests.rs`, `approval_queue_tests.rs` | ✅ structured scopes, persistence, expiry, revoke, corrupt/newer schema ignored |
| Approval queue + rules | `yaet-policy/approval_queue.rs`, `approval_rules.rs`, `src-tauri/approval_bridge.rs` | tunnel public-bind + AI tool approval dialogs (`ai.command-pending` / `policy.approval-pending`, resolved via `tunnels_resolve_approval`) | — | `approval_queue_tests.rs`, tunnels unit test, frontend approval dispatch specs | ✅ GUI tunnel + AI tool loop wired; headless MCP/ACP has no UI channel → `ask` fails closed by design |
| Audit log (`ingress → decision → result`, redaction, retention) | `yaet-audit`, `yaet-exec/audit.rs` | all GUI writes | `yaet-surfaces` audited CLI | `audit/tests/audit_tests.rs` | ✅ including retention 0 and requestId linkage |
| Execution lifecycle (agent / human / toolRunner, single pipeline) | `yaet-exec/*` | — | shared by MCP/ACP/CLI/GUI | `exec/tests/exec_tests.rs` | ✅ |

## 3. Terminals / connectors

| v1 capability | Runtime | UI | MCP/CLI | Test | Status |
|---|---|---|---|---|---|
| Local PTY shell | `yaet-connectors/local.rs` | `pty_*` commands | `local_execute` | `connectors/tests/local.rs` | ✅ |
| Local exec (timeout, kill on timeout, disk capture) | `yaet-tools/local.rs` | — | `local_execute` | `connectors/tests/local.rs`, `tools/tests` | ✅ |
| SSH terminal (key/password, host-key verify, trustOnce, jumper/bastion, initPath/initCmd) | `yaet-connectors/ssh.rs` | `ssh_pty_open/pty_*` | `ssh_execute` | `ssh_integration` (11), real profile smoke | ✅ |
| SSH exec / sudo (agent tools) | `yaet-tools/remote.rs` | — | `ssh_execute`, `ssh_sudo_execute` | `remote_integration` | ✅ |
| SSH metrics (CPU/mem/disk) | src-tauri `ssh_metrics` | `session.metrics.ssh` | — | `ops/tests/ops_tests.rs`, `ssh_integration::ssh_metrics_reports_cpu_mem_and_disk`, `ssh-metrics.service.spec.ts`, `bottom-toolbar.component.spec.ts` | ✅ parser/CPU delta/mem fallback/disk + polling/race/UI formatting |
| SFTP (list/stat/read/write/rename/mkdir/chmod/remove/copy/delete) | `yaet-connectors/ssh.rs` `SftpClient` | `file_explorer_*` | `scp_*` tools (9) | `ssh_integration::exec_pty_and_sftp_round_trip` etc. | ✅ |
| SCP / SFTP file explorer UI (upload/download/zip) | `src-tauri/file_explorer.rs` | `FileSystemApiService` ssh branch | — | unit `stored_zip_contains_readable_entries`, `file-system-api.service.spec.ts`, file-list/file-ops specs, manual smoke | ✅ Tauri IPC branch automated; real SSH upload/download still manual smoke |
| Port forwarding: local `-L`, remote `-R` (public-bind approval), dynamic SOCKS5 `-D`, tunnel manager + reconnect supervisor | `ssh.rs forward_local/forward_remote/start_socks5`, `src-tauri/tunnels.rs` | tunnel manager, `tunnel-approval` | — | `ssh_integration` (banner/bytes/remote reachability), tunnels unit | ✅ |
| Connection pool / reuse / retry | `yaet-connectors/pool.rs` | — | agent tools | `pool_reuses_connections_and_executes` | ✅ |
| Session recording (asciinema v2) + replay | `yaet-session` | `session_record_*` | `yaet replay` | `session/tests/*.rs` | ✅ |
| Detached jobs (`exec_detach` / `exec_kill` / `exec_read(pid)`) | `yaet-tools/detached.rs` | — | implemented | `tools/tests/exec_detached_tests.rs` (5) | ✅ process group kill, paged output, limits/pruning |
| Session attach/list/send/read/close (`session_*`) | `yaet-tools/sessions.rs` | — | implemented (local + SSH + Telnet PTY; `target: "profile"` resolves SSH/Telnet by profile type) | `tools/tests/session_tests.rs` (5), `telnet_profile_tests.rs` (4), `remote_integration::session_tools_attach_ssh_pty`, `telnet_integration` (3) | ✅ buffered output, byte offsets, lastN, idle waits |
| Telnet terminal | `yaet-connectors/telnet.rs`, `yaet-tools/context.rs` | `telnet_pty_open`, `session.open/close.terminal.telnet` bridge | `session_attach` (`target: telnet|profile`, profileId/Name) | `connectors/tests/telnet.rs` (5), `telnet_profile_tests.rs` (4), Docker `telnetd` `telnet_integration` (3) | ✅ negotiation/NAWS/TTYPE, login/password+secret, proxy (fail-closed), recording/lifecycle, 64 KiB cap |
| Serial terminal | `yaet-connectors/serial.rs`, `yaet-tools/context.rs` | `serial_pty_open`, `serial_list_ports`, `session.open/close.terminal.serial` bridge | `session_attach` (`target: serial\|profile`) | `connectors/tests/serial.rs` (3), `serial_profile_tests.rs` (2) | ✅ raw bytes, baud/data/stop/parity/flow, PTY pair + profile session; port list shape matches v1 |
| WinRM terminal | `yaet-connectors/winrm.rs` (winrm-rs 1.1.2, WSMan/NTLM command exec) + profile resolver | v1 UI copied; no interactive PTY bridge wired | `winrm_execute` tool (PowerShell over WSMan) | tool schema/policy tests pass; compile-only (no Windows WinRM integration harness in v2) | 🟠 command-exec + profile/tool parity landed; interactive terminal PTY bridge not wired (v1 WinRM was Windows-only local-PowerShell Enter-PSSession; WSMan is request/response) |
| FTP file explorer | `yaet-connectors/ftp.rs` (suppaftp tokio, FTPS explicit) | `session.fe.ftp.register` + file explorer bridge/UI wired | `ftp_*` tools (10) | connector + tools compile; Docker `ftp_integration` (real ProFTPD) | ✅ basic parity (list/read/write/delete/rename/copy/move/mkdir/search/download); per-op connection model |
| SMB/Samba file explorer | `yaet-connectors/smb.rs` (pure-Rust `smb2`) | `session.fe.samba.register` + file explorer bridge/UI wired | `samba_*` tools (10) | connector/tools compile; Docker `samba_integration` (real Samba) | ✅ basic parity (list/read/write/delete/rename/copy/move/mkdir/search/download); per-op connection model |
| VNC remote desktop | `yaet-ops/vnc.rs` WS proxy (Rust) | v1 UI copied, noVNC in renderer | — | `vnc_integration` (Docker x11vnc), `vnc_benchmark`, WebView bench | 🟡 D6 fallback recorded: Rust proxy + WebView decode; input round-trip / encoding matrix bench missing |
| RDP remote desktop | `yaet-ops/rdp.rs` RDCleanPath proxy (Rust, TLS + TOFU pins) | v1 UI copied, `ironrdp-wasm` in renderer | — | `rdp_integration` (Docker xrdp: X.224+TLS+TOFU), DER unit tests, WebView bench | 🟡 D6 fallback recorded: Rust proxy + WebView decode; sustained high-refresh / input latency bench missing |
| Plugin-provided connectors/desktops (WebDAV/S3/SPICE examples) | `yaet-plugin` sidecar JSON-RPC + `plugins.*` Tauri commands (`src-tauri/src/plugins.rs`) | sandboxed `yaet-plugin://` iframe (`PluginFrameBridgeService`) | — | `plugin_tests.rs` (10), `webdav_integration` (Docker wsgidav), `plugin-frame-bridge.service.spec.ts` | ✅ WebDAV 示例完整迁移；S3/SPICE 仅 v1 示例（v2 SDK 有迁移路径，见 `docs/plugin-sdk.md`） |

## 4. Protocol surfaces (headless)

| v1 capability | Runtime | UI | MCP/CLI | Test | Status |
|---|---|---|---|---|---|
| MCP stdio server: `initialize/ping/tools/list/tools/call`, resources, prompts | `yaet-surfaces/mcp.rs` | — | 21 tools, same names + same result envelope as v1 | `surfaces/tests/mcp_tests.rs` (11) + stdio smoke | ✅ contract parity |
| ACP server: `initialize`, `session/new`, `session/prompt`, `session/close`, `tools/*`, model select | `yaet-surfaces/acp.rs` | — | — | `surfaces/tests/acp_tests.rs` (5) + smoke | ✅ |
| CLI: `mcp | acp | doctor | masterkey | known-hosts | profiles | replay | cloud` | `yaet-surfaces/cli.rs` | — | — | smoke | 🟡 `cloud` has `status|plan|download|setup`; no upload on purpose (edit in GUI) |
| Single `yaet2` binary for GUI + CLI + MCP + ACP | — | — | CLI subcommands route to `yaet_surfaces::cli::run` from `src-tauri/src/main.rs` | smoke | ✅ |
| Agent tool contract: profileId/profileName only, no host/user/password/key | `yaet-tools` | — | 21 tools | `tools_tests.rs` schema-credentials | ✅ |

> **scp_rename args:** takes `source` + (`target` | `newName`); v1 `oldPath`/`newPath`
> are accepted as aliases, so existing v1 callers keep working.

## 5. AI

| v1 capability | Runtime | UI | MCP/CLI | Test | Status |
|---|---|---|---|---|---|
| OpenAI-compatible provider client (models, chat, SSE streaming, `stream_options` retry, buffered fallback, cancel token, timeouts) | `yaet-ai/lib.rs` | `ai.fetch-models` | — | `ai/tests/unit.rs` (8, mock HTTP) | ✅ |
| AI chat streaming + context file (`ai.send-chat-stream`, `ai.read-context-file`) | `yaet-ai` | AI chat panel (v1 UI) | — | — | 🟡 no e2e |
| Agent mode function-call loop through shared runtime/policy | `yaet-exec` + `ai_commands.rs` (`ai.send-with-tools`) + `approval_bridge.rs` | `ai.tool-progress`, tool approval dialog (`ai.command-pending` / `policy.approval-pending`) | dispatch via `yaet-tools` | unit only | 🟠 `ask` approvals wired via GUI bridge; `chatSessionId`/`crossSessionAccess`/`useContext`/`activeTabId` accepted but unused |
| Built-in AI tool set | 21 shared tools | — | — | — | 🟠 v1 AI chat exposed 36 tools incl. profile/file/session helpers; v2 AI only sees the 21 shared tools |
| Persistent chat history / multiple sessions | — | v1 UI copied | — | — | 🟡 untested in v2 |
| ACP-in-app (`acp.send`, `acp.fetch-models`, `acp.close`) | `yaet-surfaces` | AI chat ACP mode | — | — | 🟡 |

## 6. System / ops / polish

| v1 capability | Runtime | UI | MCP/CLI | Test | Status |
|---|---|---|---|---|---|
| Cloud sync via git repo | `yaet-ops/cloud.rs` (git CLI, askpass, `proxyId`→`http.proxy`, plan/upload/download, force-local/remote, backups) | cloud menu (upload/download + E2 decision dialog) via bridge | `yaet cloud status|plan|download|setup` | `yaet-ops` cloud tests (bare repo roundtrip, proxy resolution), v1↔v2 shared-repo manual verification | ✅ |
| Config backup archive export/import | `yaet-ops/backup.rs` (zip of encrypted stores, traversal guard, restore backup dir) | cloud menu backup/restore via native picker | `setting.backup`/`setting.backup.restore` channels | `yaet-ops` backup tests (roundtrip, traversal skip) | ✅ |
| Plugin system (manifest hash, iframe RPC, host isolation, lazy/idle reap, 10 bundled plugins) | `crates/yaet-plugin`: `PluginHost`（discover/enable/disable/merged manifest/frame sessions/idle reap）, `SidecarRuntime`（stdio 行 JSON-RPC）, `channels.rs`（声明 + crown jewel + policy effect 三重门禁） | 10 个 bundled 前端 + 外部插件 `yaet-plugin://` 沙箱 iframe；`plugins.*` 桥接已实现（`plugins.rpc`/`rpcSend` 不再占位） | `plugins.list` 等 12 个 Tauri 命令（已审计，拒绝写 `record_plugin_deny`） | `plugin_tests.rs` (10), `channels.rs`/`manifest.rs` 单测 (11), `webdav_integration`, 前端 specs (40 plugin specs) | ✅ 运行时与 SDK 完成；bundled 插件后端为 Rust crate/ops（按 D3/D4 有意更换）；性能复测/安全回归补齐待做 |
| Tray / app menu / global shortcuts / notifications | `src-tauri/desktop.rs`（托盘 + 关闭到托盘、可选 `general.globalShortcut` 全局快捷键、`terminal.notify` OS 通知 + 按设置的 webhook；应用菜单与 DevTools 仅 dev 构建启用）、插件 `notification/global-shortcut/dialog/process` | 托盘 Show/Hide/Quit；dev 菜单 Quit/Reload/DevTools/Check updates（prod 无菜单） | `desktop.*` 命令 + `terminal.notify`（已审计） | smoke e2e（启动）、单测 webhook/设置解析 | ✅ |
| Auto-update | `tauri-plugin-updater` + `desktop::check_for_updates`（读 `settings.general.updateChannel/autoUpdate`，启动自动检查 + 手动 `check-for-updates`，事件 `updater://update-available`） | 设置页 Check for Updates 按钮（桥接 `check-for-updates`） | `check_for_updates` 命令（已审计） | 未配置签名密钥时返回明确错误；release workflow 注入 pubkey 并签名 `.sig`/`latest.json`；`yaet2-v8.3.0` 四平台产物与 `latest.json` 已发布 | 🟡 代码与发布签名已通过；应用内下载安装更新待实机验证 |
| Packaging & release (AppImage/deb/NSIS/dmg×arm64, updater signing, CI release) | `.github/workflows/release.yml`（4 平台矩阵：Linux x86_64/arm64 AppImage+deb、Windows x64 NSIS、macOS arm64 app+dmg） | — | `yaet2-v*` tag → GitHub Release + `latest.json` | `yaet2-v8.3.0` 已发布：Linux x86_64/arm64 AppImage+deb、Windows x64 NSIS、macOS arm64 dmg/app.tar.gz，均带 `.sig` + `latest.json`；macOS 公证、Windows WebView2 检测未做 | ✅ 自动构建与发布已完成；系统级签名/检测待补 |
| v1 → v2 migration wizard | `yaet-core/v1_import.rs` (`preview_v1*` + `import_v1*`) | Settings → Import from v1 (`v1-import` component: preview/confirm/result/reload) via audited `v1_import_preview`/`v1_import_run` | CLI import surface | `core/tests/v1_import*.rs`, front spec | ✅ |
| Tabs, split-screen, in-terminal search, command palette, themes, profile groups/tags/tree view | — | Angular front ported from v1 | — | front specs (561 pass) | 🟡 ported; not re-verified end-to-end in Tauri |
| Performance baseline v1→v2 (cold start, idle RSS, session scaling, terminal echo, package size) | `scripts/bench/*.cjs` + wdio bench specs | — | CI `perf-gate` (`scripts/bench/check.cjs`, budgets) | `docs/perf-baseline.md` / `.json` (Linux arm64 Xvfb: 427→164 ms, 789→463 MB, 6→3 procs, 430→286 MB session delta, 212→56.5 MB) | 🟡 measured under Xvfb release builds; real-desktop GPU + Windows/macOS pending |
| Custom commands / connections | profile model preserves unknown fields | v1 UI copied | — | — | 🟡 untested |

## 7. Test / verification summary

- Rust unit+integration (workspace, excluding `yaet-integration-tests`): **184 passed, 0 failed** (includes new FTP tool/schema coverage).
- Integration crate (Docker sshd + telnetd): `ssh_integration` 10 passed, `remote_integration` 5 passed
  (including SSH PTY `session_tools_attach_ssh_pty` and cross-process known_hosts pin →
  same-process MCP connect `cross_process_known_hosts_pin_is_seen_by_mcp_connect`),
  `telnet_integration` 3 passed (real busybox `telnetd` login/shell, proxy/dead-proxy fail-closed,
  >64 KiB truncation); run with `--test-threads=1`.
- Frontend (Angular/Vitest-Karma specs): **551 passed**.
- Cipher cross-language golden fixtures verified from JS and Rust.
- E2E: real-shell suite (WebdriverIO + tauri-driver) runs `smoke`/`local-terminal`/`masterkey` on Linux and Windows in `.github/workflows/e2e.yml` (+ optional SSH container, Linux); macOS uses the Playwright + mock-shell renderer suite (`front/e2e/mock`, 9 cases, also in PR CI on Linux/Windows/macOS); bench specs (`remote-desktop-bench`, `terminal-latency-bench`, `session-memory-bench`) gated on `YAET_E2E_BENCH`. See `docs/migration/m8-e2e.md`.
- Missing: macOS/Windows manual real-shell checklist (IME/clipboard/drag), remaining v1 `*.spec.js` security-semantics regression tests, real-desktop (GPU) performance re-test.

## 8. Priority rollout implied by this matrix

1. **Finish M4**: unify entry (`yaet2 mcp|acp`), wire the approval bridge (`policy.approval-pending` + resolution channels), fix `scp_rename` args. *(done in issue #11 worktree changes; keep validating with real GUI smoke.)*
2. **Close P0/P1 stubs** (`session_*`, `exec_detach/kill`, `exec_read(pid)`) — done (`yaet-tools/detached.rs`, `yaet-tools/sessions.rs`).
3. **M5 connector parity**: ~~telnet~~ (done), ~~serial~~ (done), ~~FTP~~ (done), ~~SMB/Samba~~ (done), WinRM command exec landed (interactive PTY bridge still missing); VNC/RDP (M6) done with D6 fallback exception.
4. **M7 runtime survival features**: ~~cloud sync~~, ~~backup archive~~, ~~tray/notifications/shortcuts~~, ~~auto-update~~, ~~v1 migration wizard~~, ~~packaging/release workflow~~ (all done); plugin runtime deferred to M8.
5. **M8**: ~~plugin runtime/SDK~~ (done: `yaet-plugin` sidecar + iframe + WebDAV example/integration), cross-platform e2e CI, remaining security parity tests from v1 `*.spec.js`, release-build performance re-test.
