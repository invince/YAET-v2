#!/usr/bin/env node
/**
 * v1 terminal input latency baseline (Electron + Playwright, same in-page
 * metric as the v2 wdio bench): send time of `terminal.input` → first
 * `terminal.output` chunk.
 *
 * Run from the v1 repo checkout so its Electron + Playwright are used:
 *   cd ../YAET && YAET_V1_REPO=$PWD node ../YAET-v2/scripts/bench/terminal-v1.cjs
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const REPO = process.env.YAET_V1_REPO || path.resolve(__dirname, '..', '..', '..', 'YAET');
const KEYS = Number(process.env.YAET_E2E_BENCH_KEYS || 20);
const DISPLAY = process.env.YAET_BENCH_DISPLAY || process.env.DISPLAY || ':99';

function median(values) {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

async function main() {
  const { _electron: electron } = require(path.join(REPO, 'node_modules', '@playwright/test'));
  const electronBinary = require(path.join(REPO, 'node_modules', 'electron'));
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'yaet-bench-v1-'));
  fs.mkdirSync(path.join(home, '.yaet'), { recursive: true });
  const app = await electron.launch({
    executablePath: electronBinary,
    args: [path.join(REPO, 'back', 'src', 'host', 'electron', 'electronMain.e2e-pty.js')],
    env: { ...process.env, DISPLAY, NODE_ENV: 'e2e', YAET_HOME: home, YAET_API_PORT: '13199' },
  });
  try {
    const win = await app.firstWindow();
    await win.waitForLoadState('domcontentloaded');
    await win.locator('app-sidebar button[aria-label="Local Terminal"]').click();
    await win.locator('app-terminal').waitFor({ timeout: 20000 });
    await win.waitForTimeout(1500);

    // Same in-page probe as the v2 wdio spec: keydown on the terminal's helper
    // textarea → first mutation of xterm's rendered rows.
    await win.evaluate(() => {
      const root = document.querySelector('app-terminal')?.shadowRoot;
      const textarea = root?.querySelector('.xterm-helper-textarea');
      const rows = root?.querySelector('.xterm-rows');
      if (!root || !textarea || !rows) throw new Error('terminal DOM not found');
      const bench = (window.__bench = { keydowns: [], renders: [] });
      textarea.addEventListener('keydown', () => bench.keydowns.push(performance.now()), true);
      const observer = new MutationObserver(() => bench.renders.push(performance.now()));
      observer.observe(rows, { childList: true, subtree: true, characterData: true });
    });
    await win.evaluate(() => {
      const root = document.querySelector('app-terminal')?.shadowRoot;
      const el = root?.querySelector('.xterm-helper-textarea');
      el?.focus();
    });

    for (let i = 0; i < KEYS; i++) {
      await win.keyboard.press('a');
      await win.waitForTimeout(60);
    }
    await win.waitForTimeout(400);

    const measured = await win.evaluate(() => {
      const bench = window.__bench || { keydowns: [], renders: [] };
      const renders = bench.renders.slice().sort((a, b) => a - b);
      const samples = [];
      let cursor = 0;
      for (const keyAt of bench.keydowns) {
        while (cursor < renders.length && renders[cursor] <= keyAt) cursor++;
        if (cursor < renders.length) samples.push(Math.round((renders[cursor] - keyAt) * 100) / 100);
      }
      return { samples, keydowns: bench.keydowns.length, renders: bench.renders.length };
    });
    const samples = measured.samples;
    console.log('BENCH terminal ' + JSON.stringify({
      input: 'local-pty-echo',
      app: 'v1',
      keys: KEYS,
      samples: samples.length,
      keydowns: measured.keydowns,
      renders: measured.renders,
      medianMs: median(samples) !== null ? Math.round(median(samples) * 100) / 100 : null,
      minMs: samples.length ? Math.min(...samples) : null,
      maxMs: samples.length ? Math.max(...samples) : null,
    }));
    if (samples.length === 0) {
      throw new Error(`no samples (keydowns=${measured.keydowns}, renders=${measured.renders})`);
    }
  } finally {
    await app.close().catch(() => undefined);
    fs.rmSync(home, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
