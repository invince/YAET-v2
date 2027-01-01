# AGENTS.md

Orientation for an AI agent (or a human in a hurry) working in this repo.
It is deliberately short: the rules below are the ones that have tests behind
them. Everything else lives in `docs/` and the [GitHub wiki](https://github.com/invince/YAET-v2/wiki) (links at the bottom).

**YAET v2** is a Rust + Tauri 2 rewrite of YAET (v1 was Electron + Angular).
Five entry points — Tauri IPC (the app UI), the built-in AI chat, MCP (stdio),
ACP (stdio) and the CLI — share one runtime (`yaet-surfaces` → `yaet-exec` →
`yaet-tools` / `yaet-ops`), one policy/approval layer and one audit trail.

---

## Hard rules

Each of these has a failing test if you break it. Do not "temporarily" bypass
one; if the rule is wrong, change the rule and its test in the same commit.

1. **Runtime crates stay Tauri-free.** Nothing under `crates/yaet-*` may depend
   on `tauri`; only `src-tauri/` knows Tauri. Guarded by
   `crates/yaet-exec/tests/boundary_tests.rs::runtime_crates_never_depend_on_tauri`.

2. **Adapters declare intent; execution owns the lifecycle.** Surfaces
   (`yaet-surfaces`) and Tauri commands must not call `yaet_exec::run_tool`,
   `registry.call` or `yaet_audit` writers directly. Agent tools go through
   `crates/yaet-surfaces/src/tools.rs::dispatch()` (which wraps `run_tool`);
   human actions go through the audited Tauri wrapper. Guarded by
   `adapters_never_call_audit_writers_directly`,
   `adapters_do_not_call_run_tool_directly`,
   `surfaces_reach_tool_registry_only_through_dispatch` (same file).

3. **Tools and ops sit below the lifecycle.** `yaet-tools` and `yaet-ops` must
   not depend on `yaet-policy`, `yaet-exec`, `yaet-audit` or `tauri`
   (`tools_do_not_depend_back_on_policy_exec_or_audit`,
   `ops_do_not_depend_on_execution_policy_or_audit`).

4. **Every Tauri command is audited and registered.** A `#[tauri::command]` body
   calls `audit::run_command` / `audit::run_infallible`
   (`src-tauri/src/audit.rs`) and its name appears in `generate_handler!` in
   `src-tauri/src/lib.rs`. Only `pty_write` / `pty_resize` are exempt (keystroke
   storms, same as v1). Guarded by
   `every_tauri_command_goes_through_the_audit_wrapper`,
   `every_tauri_command_is_registered_in_generate_handler`.

5. **The agent surface takes a profile, never a credential.** Tool schemas only
   accept `profileId` / `profileName`; `host`, `port`, `username`, `password`,
   `privateKey` are rejected with `MANUAL_CREDENTIALS_FORBIDDEN`
   (`crates/yaet-tools/src/context.rs`). Human routes (GUI, CLI) still accept
   manual fields — the distinction is *who is calling*. Guarded by
   `crates/yaet-tools/tests/tools_tests.rs::shared_tool_table_has_profile_only_schemas`,
   `manual_fields_are_rejected_at_runtime_without_echoing_secrets`.

6. **`deny` is a floor.** Grants can only relax an `ask`; a builtin rule can be
   retuned but never removed; missing or corrupt policy input degrades to the
   strict table. Guarded by `crates/yaet-policy/tests/policy_tests.rs::grants_relax_ask_but_never_override_deny`,
   `policy_json_validation_and_builtin_floor`,
   `policy_context_for_never_loaded_store_is_strict_fail_safe`.

7. **Fail closed.** An `ask` with no UI, a full queue, an aborted request or a
   timeout is denied immediately; a privilege action whose audit line cannot be
   written does not run. Guarded by
   `crates/yaet-policy/tests/approval_queue_tests.rs::fail_closed_paths_deny_immediately`,
   `timeout_denies_fail_closed`, and
   `crates/yaet-exec/tests/exec_tests.rs::agent_errors_privilege_audit_and_fresh_chain`.

8. **There is exactly one approval queue.**
   `crates/yaet-policy/src/approval_queue.rs` holds the only pending table,
   timeout and grant handling; the Tauri side only bridges it
   (`src-tauri/src/approval_bridge.rs`). Do not add a second map or timer.

9. **Plugin backends run out of process; plugin frontends are sandboxed.**
   `crates/yaet-plugin` spawns the sidecar (`sidecar.rs`), the manifest/channel
   gate (`channels.rs` → `host.rs`) refuses undeclared channels
   (`PLUGIN_CHANNEL_DENIED`) and crown jewels (`PLUGIN_CHANNEL_FORBIDDEN`) before
   the runtime starts, and a plugin frontend is served at `yaet-plugin://<id>/…`
   only with a frame token for an *enabled external* plugin. Guarded by
   `plugin_frame_session_and_frontend_require_enabled_external_plugin`,
   `plugin_rpc_denies_before_starting_runtime` (boundary tests) and
   `host_gate_refuses_unknown_undeclared_and_crown_jewels`,
   `disabled_external_plugin_is_not_reachable_until_enabled`.

10. **Never hand-roll encryption.** Go through `yaet_cipher`
    (`encrypt_string` / `decrypt_string` / `rewrap_string`): v2 envelope is what
    gets written, v0/v1 stay readable, unknown `vN:` fails with
    `CIPHER_VERSION_UNSUPPORTED`; rotating the master key re-wraps the data key
    only. JS↔Rust format parity is pinned by `npm run test:cipher-js`
    (`scripts/verify-cipher-fixtures.cjs`).

11. **`policy.json` / `policy.grants.json` are machine-local and never synced.**
    Cloud sync's item list is fixed (Setting, Profile, Secret, Proxy, Tunnel) and
    neither file is on it (`cloud_sync_never_includes_policy_or_grants`,
    `files_for_items_ignores_policy_and_unknowns` in `crates/yaet-ops/src/cloud.rs`).
    Do not "helpfully" add them.

---

## Layout

```
crates/yaet-core        models, paths (YaetEnv), config store, known_hosts, v1 import
crates/yaet-cipher      versioned cipher envelope (v0/v1/v2), v1-compatible
crates/yaet-keyring     OS keyring + 0600 .keyring.json fallback (v1 identity reused)
crates/yaet-policy      verb table, rules, decide(), grants, approval queue
crates/yaet-audit       audit writers (JSONL) — called by yaet-exec only
crates/yaet-exec        the lifecycle: run_tool / run_agent / run_human, contexts, result
crates/yaet-tools       49 shared agent tools (profile-only schemas) + handlers
crates/yaet-ops         ops: pty, cloud (git CLI), tunnels, vnc/rdp proxies, file explorers
crates/yaet-session     session recording (asciinema .cast)
crates/yaet-connectors  ssh (russh), telnet, ftp, smb, local pty, serial, winrm
crates/yaet-ai          AI chat provider client
crates/yaet-plugin      plugin manifest, channel gate, sidecar process, host
crates/yaet-surfaces    entry points: mcp · acp · cli · ai_chat · tools::dispatch (+ bin `yaet-surfaces`)
src-tauri/src/          Tauri commands (lib.rs, ai_commands.rs, plugins.rs), audit.rs,
                        approval_bridge.rs, desktop.rs, cloud.rs; main.rs routes CLI subcommands first
front/                  Angular UI; front/src/app/bridge/tauri-bridge.ts is the window.electronAPI compat shim
ext-plugins-example/    bundled example plugins (s3 / webdav), shipped as a Tauri resource
integration/            docker-compose connectors + yaet-integration-tests crate
docs/                   milestones, rewrite plan, migration notes (see below)
```

`crates/yaet-*` has no Tauri dependency and must keep it that way: the desktop
app, the headless `yaet2 mcp/acp/doctor/...` binary and the planned mobile shell
all use the same crates.

---

## Commands

```bash
npm run test:rust            # 10 runtime crates — same list as the CI unit job
cargo test --workspace --exclude yaet-integration-tests   # adds yaet-ops/yaet-surfaces/yaet-ai/yaet2 (~260 tests)
cargo test -p yaet-policy --test approval_queue_tests     # a single file
npm --prefix front run build # needed before `cargo check -p yaet2` / any tauri build (embeds front/dist)
npm run dev                  # tauri dev
npm run test:front           # Angular unit tests (ChromeHeadless)
npm run test:e2e:mock        # Playwright mock-shell e2e
npm run test:e2e             # WebdriverIO + tauri-driver against the built app (Linux/Windows)
npm run test:cipher-js       # JS↔Rust cipher fixture parity
npm run test:integration:docker   # connector integration tests in containers
```

Probes worth knowing (real audit trail, not a mock):

```bash
YAET_MASTER_KEY_FILE=/path/to/.masterkey YAET_AUDIT_LOG_PATH=/tmp/a.log yaet2 doctor
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' | yaet2 mcp
```

An allowed agent call writes three audit lines with one `requestId`
(ingress → decision → result); a deny writes two (ingress → decision); an
unknown tool writes two (ingress → result) — `exec_tests::agent_allow_writes_three_phases`,
`agent_deny_writes_two_phases_and_skips_execute`.

---

## Recipes

**Add an agent tool** — define it in `crates/yaet-tools/src/tools.rs`
(`shared_tool_definitions`) with a profile-only schema, add its handler in the
same crate, map its name to a verb in `crates/yaet-policy/src/action.rs`
(`TOOL_VERBS`, checked by `effect_derivation_covers_every_verb_and_tool`). MCP,
ACP and the AI chat all read the same registry, so a tool added twice is a bug.

**Add a Tauri command** — `#[tauri::command]` in `src-tauri/src/`, wrap the body
in `audit::run_command(...)`, and register it in `generate_handler!`. If the v1
renderer should see it, also emit the compat event/channel from
`front/src/app/bridge/tauri-bridge.ts`.

**Add a human action** — put the work in `crates/yaet-ops/`, then a Tauri command
(or CLI subcommand in `crates/yaet-surfaces/src/cli.rs` + `is_cli_subcommand`
in `src-tauri/src/lib.rs`). Policy is not applied to human routes by design;
audit is the wrapper's job.

**Add a policy rule** — `crates/yaet-policy/src/rules.rs` (builtin) or the user
file `~/.yaet2/policy.json` (parsed/validated by `policy_config.rs`). Never
branch on a tool name inside a handler to "make it safer".

**Add an example plugin** — a directory under `ext-plugins-example/<id>` with
`manifest.json` (+ `backend/` sidecar, `frontend/`). It is bundled through
`bundle.resources` in `src-tauri/tauri.conf.json` and resolved at runtime by
`src-tauri/src/plugins.rs::examples_dir()` (`YAET_EXT_PLUGINS_DIR` →
resource dir → dev tree → next to the exe); users install it into
`~/.yaet2/plugins/<id>` from 设置 → 插件 → 安装示例插件.

---

## Traps

- **Do not add a second way into a tool handler.** A path that reaches a handler
  without `dispatch()`/`run_tool` has no policy, no audit, no approval.
- **Do not delete assertions to make a refactor pass.** These tests encode
  security semantics (line counts, redaction, error codes). Change them only when
  the semantics change, and say why in the commit.
- **Config dir is decided by build/env**: release → `~/.yaet2`, debug → `~/.yaet2-debug`,
  `YAET_ENV=e2e` → `$YAET_HOME/.yaet2`; `YAET_HOME` overrides the base everywhere
  (`crates/yaet-core/src/paths.rs`). Never read v1's `~/.yaet` directly — use
  `yaet_core::import_v1` / the `v1_import_preview` + `v1_import_run` commands; its
  allowlist is fixed and it never clobbers an existing `policy.json`.
- **Keyring identity matters.** Production intentionally reuses the v1 service/
  account (`io.github.invince.YAET`) so migrated ciphertext decrypts without
  re-entering the master key; dev and e2e use separate identities
  (`crates/yaet-keyring/src/lib.rs`). Do not point a debug build at prod.
- **`settings.json` is rewritten wholesale by the renderer**, and `ui.theme`
  lives there — it is part of cloud sync (`Setting`), so a local edit is
  overwritten on the next start. Keep security config in `policy.json`.
- **Plugins are not a full OS sandbox**: the sidecar runs as the same OS user
  with unrestricted network. Say that with the qualifiers when documenting.
- **`npm run test:rust` (and the CI unit job) covers 10 crates only** —
  `yaet-ops`, `yaet-surfaces` and `yaet-ai` unit tests run under
  `cargo test --workspace --exclude yaet-integration-tests`. Run that before
  pushing changes to those crates.
- **`src-tauri/src/main.rs` dispatches CLI subcommands before `yaet_lib::run()`**:
  a new subcommand needs both `is_cli_subcommand` (lib.rs) and the match arm in
  `crates/yaet-surfaces/src/cli.rs`.
- **v1 parity gaps are tracked, not accidental** — see
  `docs/milestones.md` and `docs/migration/v1-security-regression-map.md`
  (WinRM interactive terminal not wired, VNC/RDP via Rust proxy + WebView, AI chat
  exposes 21 shared tools).

---

## Read more

- `docs/milestones.md` — M0–M9 progress, gaps, current conclusions
- `docs/tauri-v2-rewrite-plan.md` — architecture decisions (D1–D6) and the migration plan
- `docs/m9-mobile-plan.md` — mobile (Android → iOS) plan
- `docs/migration/v1-security-regression-map.md` — v1 `*.spec.js` security cases → v2 tests
- `docs/migration/*.md` — per-milestone notes (m0 spike, m1 verification, m3 ssh parity, m6 benchmark, m8 e2e)
- `docs/perf-baseline.json` — v1 vs v2 cold start / RSS / latency baseline
- [Architecture](https://github.com/invince/YAET-v2/wiki/Architecture) · [Execution Lifecycle](https://github.com/invince/YAET-v2/wiki/Execution-Lifecycle) · [Approval Gate](https://github.com/invince/YAET-v2/wiki/Approval-Gate)
- [AI Integration](https://github.com/invince/YAET-v2/wiki/AI-Integration) · [Plugin SDK](https://github.com/invince/YAET-v2/wiki/Plugin-SDK) · [Extension Guide](https://github.com/invince/YAET-v2/wiki/Extension-Guide)
- [Headless CLI](https://github.com/invince/YAET-v2/wiki/Headless-CLI) · [Testing](https://github.com/invince/YAET-v2/wiki/Testing) · [V1 vs V2](https://github.com/invince/YAET-v2/wiki/V1-vs-V2)