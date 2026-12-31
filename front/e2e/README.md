# Tauri e2e tests (M8)

Two suites, chosen per platform:

| Suite | Driver | Platforms | What it proves |
|---|---|---|---|
| Real-shell (`specs/*.e2e.ts`, WebdriverIO + tauri-driver) | `tauri-driver` + `WebKitWebDriver` (Linux) / `msedgedriver` (Windows) | Linux, Windows | Real binary, PTY/SSH/Windows WebView2, isolated `YAET_HOME` |
| Mock-shell (`mock/*.spec.ts`, Playwright + `mock/tauri-mock.js`) | Chromium + loopback static server | Linux, Windows, **macOS** | Real built renderer boot, bridge allowlist, menus/settings/plugins/AI/terminal UI paths |

macOS has no native WebDriver for WKWebView (plan §7): the degraded fallback is
Playwright + the mock Tauri shell, which drives the real built renderer. Real
macOS shell behaviour (IME, clipboard, drag-drop) stays on the documented
manual checklist (`docs/migration/m8-e2e.md`).

## Real-shell suite (Linux / Windows)

```bash
# build the debug app with the bundled renderer (devUrl is not used by the debug bundle)
npm --prefix front run build
npx tauri build --debug --no-bundle
# run all real-shell specs (SSH/bench specs skip without their env flags)
npm run test:e2e

# SSH spec against a real sshd on 127.0.0.1:2223 (Linux)
npm run test:e2e:ssh:up
YAET_E2E_SSH_CONTAINER=1 YAET_E2E_SSH_PORT=2223 npm run test:e2e -- --spec front/e2e/specs/ssh.e2e.ts
npm run test:e2e:ssh:down

# single spec on Windows (set MSEDGEDRIVER to msedgedriver.exe matching Edge)
npx wdio run front/e2e/wdio.conf.ts --spec front/e2e/specs/smoke.e2e.ts
```

Environment:

- `YAET_E2E_BINARY` — binary path (default `target/debug/yaet2[.exe]`).
  A release binary needs the `custom-protocol` feature to embed the renderer:
  `cargo build --release -p yaet2 --features tauri/custom-protocol`.
- `TAURI_DRIVER` / `WEBKIT_WEBDRIVER` / `MSEDGEDRIVER` — driver overrides.
- `YAET_E2E_SSH_CONTAINER=1` — enables `ssh.e2e.ts`.
- `YAET_E2E_BENCH=1` — enables the bench specs (`terminal-latency-bench`,
  `session-memory-bench`); see `https://github.com/invince/YAET-v2/wiki/Perf-Baseline` §2.

The config seeds a fresh `$YAET_HOME` temp dir + the e2e file keyring per run
and cleans them up afterwards (never touches the user's `~/.yaet-v2`).

## Mock-shell suite (all platforms)

```bash
npm --prefix front run build
npx playwright install chromium        # once per machine/CI
npm run test:e2e:mock                   # Playwright config: front/e2e/mock/playwright.config.ts
```

`mock/tauri-mock.js` is injected before the app bundle and answers the Tauri
commands the regression spec touches (`app_info`, `config_get/save`,
`masterkey_*`, `crypto_*`, `plugins_*`, `ai_*`, `pty_open/write`, …). Unknown
commands reject with `MOCK_UNIMPLEMENTED` so a new startup command fails loudly
instead of silently returning null. The static server (`serve.cjs`) exists
because sandboxed snap Chromium cannot open `file://` outside its portal; CI
uses Playwright's bundled Chromium and no `YAET_E2E_CHROMIUM` is needed.
`YAET_E2E_CHROMIUM` points at a local Chromium when offline.

## CI

- `.github/workflows/e2e.yml` (push to main / manual):
  - `linux-real-shell` — debug build + tauri-driver + Xvfb; smoke/local-terminal/masterkey; optional SSH container; mock-shell too.
  - `windows-real-shell` — debug build + msedgedriver auto-download matching local Edge; smoke/local-terminal/masterkey.
  - `macos-mock-shell` — built renderer + Playwright + mock shell.
- `.github/workflows/ci.yml` → `e2e-mock` — the mock-shell suite on
  ubuntu/windows/macos for every PR (fast; no Tauri build needed).

## Manual checklist (macOS/Windows real shell)

- [ ] Chinese IME composition in the terminal (macOS WKWebView / Windows WebView2)
- [ ] Clipboard copy/paste (native paste semantics; Ctrl\Shift+C/V)
- [ ] Drag-and-drop file onto terminal
- [ ] Tray icon, close-to-tray, global shortcut, notifications
- [ ] Native file dialogs (backup export/import, example plugin install)
- [ ] Auto-update check against the released `latest.json`
