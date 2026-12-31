import { defineConfig } from '@playwright/test';
import path from 'node:path';

/**
 * Cross-platform mock-shell UI regression (macOS has no native WebDriver, and
 * PR CI has no tauri-driver build): Playwright Chromium loads the real built
 * renderer (front/dist/yaet/browser) with `tauri-mock.js` injected, and drives
 * the app UI through its own DOM (no OS window / WebDriver needed).
 *
 * Real-shell e2e (tauri-driver + WebKitWebDriver/msedgedriver) stays the
 * authoritative suite for PTY/SSH/plugin/protocol behaviour; this suite guards
 * the renderer boot, bridge whitelist, menus/settings descriptions and
 * error-handling paths on every platform (Linux/Windows/macOS CI).
 */
const repoRoot = path.resolve(__dirname, '..', '..', '..');

const executablePath = process.env.YAET_E2E_CHROMIUM || '';
const port = Number(process.env.YAET_E2E_MOCK_PORT || 4890);

/**
 * The real built renderer is served over loopback HTTP by `serve.cjs`
 * (Playwright `webServer`). file:// fails on sandboxed snap Chromium, and an
 * HTTP origin matches the Tauri webview origin on Windows
 * (`http://tauri.localhost`).
 */
export default defineConfig({
  testDir: path.resolve(repoRoot, 'front', 'e2e', 'mock'),
  testMatch: ['**/*.spec.ts'],
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  timeout: 60000,
  reporter: process.env.CI ? [['list']] : 'list',
  use: {
    viewport: { width: 1280, height: 800 },
    baseURL: `http://127.0.0.1:${port}`,
    trace: 'on-first-retry',
    screenshot: 'only-on-failure',
    launchOptions: executablePath ? { executablePath } : {},
  },
  projects: [
    {
      name: 'chromium',
      use: { browserName: 'chromium' },
    },
  ],
  webServer: {
    command: `node ${JSON.stringify(path.join(__dirname, 'serve.cjs'))} ${port}`,
    url: `http://127.0.0.1:${port}/index.html`,
    reuseExistingServer: false,
    timeout: 30000,
  },
});
