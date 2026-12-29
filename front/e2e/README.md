# Tauri e2e tests

Real Tauri window driven through `tauri-driver` + `WebKitWebDriver` (Linux) or
`msedgedriver` (Windows). One worker, one fresh `YAET_HOME` per session, seeded
with the e2e file keyring so profile/master-key flows start unlocked.

```bash
# build the debug app with the bundled renderer (devUrl is not used by the debug bundle)
npm --prefix front run build
npx tauri build --debug --no-bundle
# run all specs (SSH spec skips without the container flag)
npm run test:e2e

# SSH spec against a real sshd on 127.0.0.1:2223
npm run test:e2e:ssh:up
YAET_E2E_SSH_CONTAINER=1 YAET_E2E_SSH_PORT=2223 npm run test:e2e -- --spec front/e2e/specs/ssh.e2e.ts
npm run test:e2e:ssh:down
```

Requirements on Linux: `tauri-driver` (`cargo install tauri-driver --locked`),
`WebKitWebDriver` (`webkit2gtk-driver` package, or set `WEBKIT_WEBDRIVER`),
and a display (CI uses `xvfb-run`).
