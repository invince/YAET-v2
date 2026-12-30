import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import { spawn, spawnSync } from 'node:child_process';

const repoRoot = path.resolve(__dirname, '..', '..');
const appBinary = process.env.YAET_E2E_BINARY || path.join(repoRoot, 'target', 'debug', 'yaet2');
const driverPort = Number(process.env.YAET_E2E_DRIVER_PORT || 4444);
const nativePort = Number(process.env.YAET_E2E_NATIVE_PORT || 4445);
const nativeDriver = process.env.WEBKIT_WEBDRIVER
  || (fs.existsSync(path.join(os.homedir(), '.local/bin/WebKitWebDriver'))
    ? path.join(os.homedir(), '.local/bin/WebKitWebDriver')
    : undefined);
const tauriDriverBinary = process.env.TAURI_DRIVER || 'tauri-driver';

let tempHome = '';
let driverProc: ReturnType<typeof spawn> | null = null;

export const config: WebdriverIO.Config = {
  runner: 'local',
  specs: ['./specs/**/*.e2e.ts'],
  maxInstances: 1,
  // One app window at a time: parallel workers each launch a WebView window
  // and the shared WebKitWebDriver session is not multi-window safe here.
  specFileRetries: 0,
  capabilities: [{
    'tauri:options': {
      application: appBinary,
    },
  } as any],
  logLevel: 'warn',
  waitforTimeout: 15000,
  connectionRetryTimeout: 60000,
  connectionRetryCount: 1,
  framework: 'mocha',
  reporters: ['spec'],
  mochaOpts: {
    ui: 'bdd',
    timeout: 120000,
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
    tempHome = fs.mkdtempSync(path.join(os.tmpdir(), 'yaet-v2-e2e-'));
    process.env.YAET_HOME = tempHome;
    process.env.YAET_ENV = 'e2e';
    // Seed the file keyring for the isolated e2e home so profile/menu flows
    // are unlocked (the e2e keyring identity never touches the OS keychain).
    const configDir = path.join(tempHome, '.yaet-v2');
    fs.mkdirSync(configDir, { recursive: true });
    fs.writeFileSync(
      path.join(configDir, '.keyring.json'),
      JSON.stringify({ ['io.github.invince.YAET.v2.e2e\u0000local-v2-e2e']: 'e2e-master-key' }),
      { mode: 0o600 },
    );
    const args = ['--port', String(driverPort), '--native-port', String(nativePort)];
    if (nativeDriver) args.push('--native-driver', nativeDriver);
    driverProc = spawn(tauriDriverBinary, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: {
        ...process.env,
        DISPLAY: process.env.DISPLAY || ':1',
        YAET_HOME: tempHome,
        YAET_ENV: 'e2e',
      },
    });
    driverProc.stderr?.on('data', (chunk) => {
      const text = String(chunk).trim();
      if (text) console.error(`[tauri-driver] ${text}`);
    });
    // Give WebKitWebDriver a moment to bind before WebdriverIO connects.
    const deadline = Date.now() + 15000;
    while (Date.now() < deadline) {
      const probe = spawnSync('bash', [
        '-c',
        `exec 3<>/dev/tcp/127.0.0.1/${driverPort}`,
      ], { timeout: 1000 });
      if (probe.status === 0) return;
      spawnSync('sleep', ['0.25']);
    }
    throw new Error(`tauri-driver did not start on 127.0.0.1:${driverPort}`);
  },

  onComplete: () => {
    try { driverProc?.kill('SIGTERM'); } catch { /* already gone */ }
    if (tempHome) fs.rmSync(tempHome, { recursive: true, force: true });
  },
};
