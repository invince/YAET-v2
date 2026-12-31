import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import { spawn, spawnSync } from 'node:child_process';

/**
 * Real-shell e2e config (tauri-driver + WebKitWebDriver on Linux /
 * msedgedriver on Windows). macOS has no native WebDriver for WKWebView, so
 * the cross-platform renderer regression lives in `front/e2e/mock` (Playwright
 * + mock shell); specs here stay the authoritative suite for PTY/SSH/plugin
 * behaviour on the platforms that support a real driver.
 *
 * Env:
 *   YAET_E2E_BINARY        path to the built binary (default target/debug/yaet2[.exe])
 *   YAET_E2E_DRIVER_PORT   tauri-driver port (default 4444)
 *   YAET_E2E_NATIVE_PORT   native driver port (default 4445)
 *   WEBKIT_WEBDRIVER       Linux WebKitWebDriver path
 *   MSEDGEDRIVER           Windows msedgedriver path (requires Edge matching the
 *                          WebView2 runtime; tauri-driver defaults to PATH)
 *   YAET_E2E_SSH_CONTAINER=1 + YAET_E2E_SSH_PORT (real sshd spec)
 *   YAET_E2E_BENCH=1 (bench specs only)
 */
const repoRoot = path.resolve(__dirname, '..', '..');
const isWindows = process.platform === 'win32';
const exe = isWindows ? '.exe' : '';
const appBinary = process.env.YAET_E2E_BINARY || path.join(repoRoot, 'target', 'debug', `yaet2${exe}`);
const driverPort = Number(process.env.YAET_E2E_DRIVER_PORT || 4444);
const nativePort = Number(process.env.YAET_E2E_NATIVE_PORT || 4445);
const nativeDriver = isWindows
  ? (process.env.MSEDGEDRIVER || undefined)
  : (process.env.WEBKIT_WEBDRIVER
    || (fs.existsSync(path.join(os.homedir(), '.local/bin/WebKitWebDriver'))
      ? path.join(os.homedir(), '.local/bin/WebKitWebDriver')
      : undefined));
const tauriDriverBinary = process.env.TAURI_DRIVER || (isWindows ? 'tauri-driver.exe' : 'tauri-driver');

let tempHome = '';
let driverProc: ReturnType<typeof spawn> | null = null;

function waitForPort(port: number, timeoutMs: number): boolean {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    // `bash -c /dev/tcp` is not available on Windows; use a tiny node probe.
    const probe = spawnSync(process.execPath, [
      '-e',
      `const s=require('net').connect(${port},'127.0.0.1');s.on('connect',()=>{s.destroy();process.exit(0)});s.on('error',()=>process.exit(1));setTimeout(()=>process.exit(1),800);`,
    ], { timeout: 1500 });
    if (probe.status === 0) return true;
    spawnSync(process.execPath, ['-e', 'setTimeout(()=>{}, 250)']);
  }
  return false;
}

export const config: WebdriverIO.Config = {
  runner: 'local',
  specs: ['./specs/**/*.e2e.ts'],
  maxInstances: 1,
  // One app window at a time: parallel workers each launch a WebView window
  // and the shared driver session is not multi-window safe here.
  specFileRetries: 0,
  capabilities: [{
    'tauri:options': {
      application: appBinary,
    },
  } as any],
  logLevel: 'warn',
  waitforTimeout: 30000,
  connectionRetryTimeout: 60000,
  connectionRetryCount: 1,
  framework: 'mocha',
  reporters: ['spec'],
  mochaOpts: {
    ui: 'bdd',
    timeout: 180000,
  },
  hostname: '127.0.0.1',
  port: driverPort,
  path: '/',

  onPrepare: () => {
    if (!fs.existsSync(appBinary)) {
      throw new Error(
        `Tauri e2e binary not found at ${appBinary}. Build it first: npx tauri build --debug --no-bundle`,
      );
    }
    tempHome = fs.mkdtempSync(path.join(os.tmpdir(), 'yaet2-e2e-'));
    process.env.YAET_HOME = tempHome;
    process.env.YAET_ENV = 'e2e';
    // Seed the file keyring for the isolated e2e home so profile/menu flows
    // are unlocked (the e2e keyring identity never touches the OS keychain).
    const configDir = path.join(tempHome, '.yaet2');
    fs.mkdirSync(configDir, { recursive: true });
    fs.writeFileSync(
      path.join(configDir, '.keyring.json'),
      JSON.stringify({ ['io.github.invince.YAET.v2.e2e\u0000local-v2-e2e']: 'e2e-master-key' }),
      { mode: 0o600 },
    );
    const args = ['--port', String(driverPort), '--native-port', String(nativePort)];
    if (nativeDriver) args.push('--native-driver', nativeDriver);
    const env: Record<string, string | undefined> = {
      ...process.env,
      YAET_HOME: tempHome,
      YAET_ENV: 'e2e',
    };
    if (!isWindows) env.DISPLAY = process.env.DISPLAY || ':1';
    driverProc = spawn(tauriDriverBinary, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      env,
    });
    driverProc.stderr?.on('data', (chunk) => {
      const text = String(chunk).trim();
      if (text) console.error(`[tauri-driver] ${text}`);
    });
    if (!waitForPort(driverPort, 20000)) {
      throw new Error(`tauri-driver did not start on 127.0.0.1:${driverPort}`);
    }
  },

  onComplete: () => {
    try { driverProc?.kill('SIGTERM'); } catch { /* already gone */ }
    if (tempHome) fs.rmSync(tempHome, { recursive: true, force: true });
  },
};
