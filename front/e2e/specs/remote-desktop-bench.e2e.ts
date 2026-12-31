/**
 * M6 D6 benchmark: VNC (noVNC) and RDP (ironrdp-wasm) decoding/rendering
 * inside the real Tauri WebView against the Docker fixtures.
 *
 * Gated on YAET_E2E_DESKTOP_CONTAINERS=1 so a plain run skips instead of red.
 *
 *   docker compose -f integration/docker-compose.yml \
 *                  -f integration/docker-compose.host.yml up -d --build --wait vnc rdp
 *   YAET_E2E_DESKTOP_CONTAINERS=1 \
 *   YAET_E2E_VNC_PORT=5900 YAET_E2E_RDP_PORT=3389 \
 *   npx wdio run front/e2e/wdio.conf.ts --spec front/e2e/specs/remote-desktop-bench.e2e.ts
 *
 * Prints one `BENCH ...` line per desktop with: connect ms, first-framebuffer
 * ms, non-background pixel count, canvas size, RSS (via /proc), and a second
 * sample after 2s (does the picture keep updating). The measured numbers are
 * recorded in docs/migration/m6-benchmark.md.
 */

import fs from 'node:fs';
import { spawnSync } from 'node:child_process';

const ENABLED = process.env.YAET_E2E_DESKTOP_CONTAINERS === '1';
const VNC_HOST = process.env.YAET_E2E_VNC_HOST || '127.0.0.1';
const VNC_PORT = process.env.YAET_E2E_VNC_PORT || '5900';
const RDP_HOST = process.env.YAET_E2E_RDP_HOST || '127.0.0.1';
const RDP_PORT = process.env.YAET_E2E_RDP_PORT || '3389';
const BG = [31, 58, 95]; // #1f3a5f, painted by both container entrypoints

interface BenchSample {
  ready: boolean;
  nonBg: number;
  width: number;
  height: number;
  heap?: number;
  t: number;
}

async function sample(canvasSelector: string): Promise<BenchSample> {
  return browser.execute((selector: string) => {
    const canvas = document.querySelector(selector) as HTMLCanvasElement | null;
    const t = performance.now();
    if (!canvas) return { ready: false, nonBg: 0, width: 0, height: 0, t };
    const ctx = canvas.getContext('2d');
    if (!ctx || canvas.width === 0 || canvas.height === 0) {
      return { ready: false, nonBg: 0, width: canvas.width, height: canvas.height, t };
    }
    const { data } = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const bg = [31, 58, 95];
    let nonBg = 0;
    for (let i = 0; i < data.length; i += 4) {
      if (data[i + 3] === 0) continue;
      const distance = Math.abs(data[i] - bg[0]) + Math.abs(data[i + 1] - bg[1]) + Math.abs(data[i + 2] - bg[2]);
      if (distance > 60) nonBg++;
    }
    const perf = (window as any).performance;
    const heap = (performance as any).memory?.usedJSHeapSize ?? perf?.memory?.usedJSHeapSize;
    return { ready: true, nonBg, width: canvas.width, height: canvas.height, heap, t };
  }, canvasSelector);
}

async function waitForCanvas(selector: string, timeoutMs: number): Promise<number> {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    const s = await sample(selector);
    if (s.ready && s.nonBg > 0) return Date.now() - started;
    await browser.pause(100);
  }
  throw new Error(`${selector} never painted a non-background pixel within ${timeoutMs}ms`);
}

async function clickByAriaLabel(label: string) {
  await browser.waitUntil(async () => {
    return browser.execute((l: string) => !!document.querySelector(`app-sidebar button[aria-label="${l}"]`), label);
  }, { timeout: 20000, timeoutMsg: `sidebar button not found: ${label}` });
  const ok = await browser.execute((l: string) => {
    const btn = document.querySelector(`app-sidebar button[aria-label="${l}"]`) as HTMLElement | null;
    btn?.click();
    return !!btn;
  }, label);
  if (!ok) throw new Error(`sidebar button not found: ${label}`);
}

async function waitFor(selector: string, timeoutMs = 15000) {
  await browser.waitUntil(async () => (await browser.$$(selector)).length > 0, {
    timeout: timeoutMs,
    timeoutMsg: `selector not found: ${selector}`,
  });
}

async function fill(selector: string, value: string) {
  const done = await browser.execute((sel: string, val: string) => {
    const input = document.querySelector(sel) as HTMLInputElement | null;
    if (!input) return false;
    const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set;
    setter?.call(input, val);
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
  }, selector, value);
  if (!done) throw new Error(`input not found: ${selector}`);
}

async function pickMatOption(containing: string) {
  await browser.pause(150);
  const done = await browser.execute((needle: string) => {
    const options = Array.from(document.querySelectorAll('mat-option'));
    const target = options.find((el) => (el.textContent || '').includes(needle)) as HTMLElement | undefined;
    target?.click();
    return !!target;
  }, containing);
  if (!done) throw new Error(`mat-option not found: ${containing}`);
  await browser.pause(200);
}

async function createAndConnectProfile(opts: {
  name: string;
  category: string;
  profileType: string;
  formSelector: string;
  host: string;
  port: string;
  authIndex: number;
  login?: string;
  password?: string;
}) {
  await clickByAriaLabel('Quick Connect');
  await waitFor('app-quickconnect-menu .modal-container');
  await fill('app-quickconnect-menu input[formControlName="name"]', opts.name);
  await browser.execute(() => {
    (document.querySelector('app-quickconnect-menu mat-select[formControlName="category"]') as HTMLElement | null)?.click();
  });
  await pickMatOption(opts.category);
  await browser.execute(() => {
    (document.querySelector('app-quickconnect-menu mat-select[formControlName="profileType"]') as HTMLElement | null)?.click();
  });
  await pickMatOption(opts.profileType);

  await waitFor(`${opts.formSelector} input[formControlName="host"]`);
  await fill(`${opts.formSelector} input[formControlName="host"]`, opts.host);
  await fill(`${opts.formSelector} input[formControlName="port"]`, opts.port);
  if (opts.authIndex >= 0) {
    await browser.execute((sel: string, idx: number) => {
      const radios = document.querySelectorAll(`${sel} app-auth-form mat-radio-group[formControlName="authType"] input[type="radio"]`);
      (radios[idx] as HTMLInputElement | undefined)?.click();
    }, opts.formSelector, opts.authIndex);
    await browser.pause(200);
  }
  if (opts.login !== undefined) {
    await fill(`${opts.formSelector} app-auth-form input[formControlName="login"]`, opts.login);
  }
  if (opts.password !== undefined) {
    await fill(`${opts.formSelector} app-auth-form input[formControlName="password"]`, opts.password);
  }

  const saved = await browser.execute(() => {
    const buttons = Array.from(document.querySelectorAll('app-quickconnect-menu button'));
    const button = buttons.find((el) => /save/i.test(el.textContent || '')) as HTMLElement | undefined;
    if (!button) return false;
    button.click();
    return true;
  });
  if (!saved) throw new Error('quick-connect Save button not found');
  await browser.waitUntil(async () => (await browser.$$('app-quickconnect-menu')).length === 0, { timeout: 10000 });

  await clickByAriaLabel('Profiles');
  await waitFor('app-profiles-menu .modal-container');
  let found = false;
  for (let i = 0; i < 30 && !found; i++) {
    found = await browser.execute((name: string) => {
      const menu = document.querySelector('app-profiles-menu');
      if (!menu) return false;
      const leaves = Array.from(menu.querySelectorAll('.sidenav-content button, .group-name')) as HTMLElement[];
      const leaf = leaves.find((el) => (el.textContent || '').includes(name));
      if (leaf) {
        leaf.dispatchEvent(new MouseEvent('dblclick', { bubbles: true }));
        return true;
      }
      return false;
    }, opts.name);
    if (!found) await browser.pause(200);
  }
  if (!found) throw new Error(`profile not found in menu: ${opts.name}`);
}

async function pidOfYaet2(): Promise<number | null> {
  const res = spawnSync('pgrep', ['-n', '-f', 'yaet2'], { encoding: 'utf8' });
  const pid = parseInt((res.stdout || '').trim(), 10);
  return Number.isFinite(pid) ? pid : null;
}

function procMemoryMb(pid: number | null): { rssMb: number | null; cpuTicks: number | null } {
  if (!pid) return { rssMb: null, cpuTicks: null };
  try {
    const statm = fs.readFileSync(`/proc/${pid}/statm`, 'utf8').trim().split(/\s+/);
    const rssPages = parseInt(statm[1], 10);
    const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
    // utime + stime are fields 14 and 15 after the comm field.
    const rest = stat.slice(stat.lastIndexOf(')') + 2).split(/\s+/);
    const cpuTicks = parseInt(rest[11], 10) + parseInt(rest[12], 10);
    return { rssMb: Math.round((rssPages * 4096) / (1024 * 1024) * 10) / 10, cpuTicks };
  } catch {
    return { rssMb: null, cpuTicks: null };
  }
}

async function runDesktopBench(label: string, canvasSelector: string) {
  const started = Date.now();
  const firstMs = await waitForCanvas(canvasSelector, 40000);
  const first = await sample(canvasSelector);
  const pid = await pidOfYaet2();
  const memFirst = procMemoryMb(pid);
  await browser.pause(2000);
  const second = await sample(canvasSelector);
  const totalMs = Date.now() - started;
  const line = `BENCH ${label} ` + JSON.stringify({
    connectToFirstFrameMs: firstMs,
    connectToProofMs: totalMs,
    width: first.width,
    height: first.height,
    nonBgFirst: first.nonBg,
    nonBgAfter2s: second.nonBg,
    nonBgDelta: second.nonBg - first.nonBg,
    heapFirst: first.heap ?? null,
    heapAfter2s: second.heap ?? null,
    rssMb: memFirst.rssMb,
    cpuTicks: memFirst.cpuTicks,
  });
  console.log(line);
  expect(first.ready).toBe(true);
  expect(first.nonBg).toBeGreaterThan(0);
  expect(second.ready).toBe(true);
  expect(second.nonBg).toBeGreaterThan(0);
  expect(second.width).toBeGreaterThan(0);
  expect(second.height).toBeGreaterThan(0);

  // Optional long-run sample (5 minutes) for memory/CPU drift; opt-in so a
  // normal benchmark stays ~15s.
  if (process.env.YAET_E2E_BENCH_LONG === '1') {
    const longLabel = process.env.YAET_E2E_BENCH_LONG_LABEL || 'vnc';
    if (label === longLabel) {
      const rssStart = procMemoryMb(pid).rssMb;
      const ticksStart = procMemoryMb(pid).cpuTicks;
      await browser.pause(300000);
      const after = await sample(canvasSelector);
      const memEnd = procMemoryMb(pid);
      const ticksEnd = memEnd.cpuTicks;
      console.log(`BENCH_LONG ${label} ` + JSON.stringify({
        seconds: 300,
        rssStartMb: rssStart,
        rssEndMb: memEnd.rssMb,
        rssDeltaMb: rssStart !== null && memEnd.rssMb !== null ? Math.round((memEnd.rssMb - rssStart) * 10) / 10 : null,
        cpuTicksDelta: ticksStart !== null && ticksEnd !== null ? ticksEnd - ticksStart : null,
        nonBgAfter5min: after.nonBg,
      }));
    }
  }
}

(ENABLED ? describe : describe.skip)('M6 remote desktop WebView benchmark', () => {
  it('VNC (noVNC) decodes and renders the x11vnc framebuffer', async function () {
    this.timeout(process.env.YAET_E2E_BENCH_LONG === '1' ? 480000 : 120000);
    await createAndConnectProfile({
      name: 'BenchVnc',
      category: 'Remote Desktop',
      profileType: 'VNC',
      formSelector: 'app-vnc-profile-form',
      host: VNC_HOST,
      port: VNC_PORT,
      authIndex: 0, // N/A: the fixture x11vnc runs -nopw
    });
    await waitFor('app-vnc', 15000);
    await runDesktopBench('vnc', 'app-vnc canvas');
    const errors = await browser.execute(() =>
      Array.from(document.querySelectorAll('mat-snack-bar-container'))
        .map((el) => el.textContent || '')
        .filter((text) => /ERROR/i.test(text)),
    );
    if (errors.length) throw new Error(`VNC reported an error: ${JSON.stringify(errors)}`);
  });

  it('RDP (ironrdp-wasm) logs in to xrdp and renders the framebuffer', async function () {
    this.timeout(process.env.YAET_E2E_BENCH_LONG === '1' ? 480000 : 120000);
    await createAndConnectProfile({
      name: 'BenchRdp',
      category: 'Remote Desktop',
      profileType: 'RDP',
      formSelector: 'app-rdp-profile-form',
      host: RDP_HOST,
      port: RDP_PORT,
      authIndex: 1, // login
      login: 'tester',
      password: 'tester',
    });
    await waitFor('app-rdp', 15000);
    await runDesktopBench('rdp', 'app-rdp canvas');
    const errors = await browser.execute(() =>
      Array.from(document.querySelectorAll('mat-snack-bar-container'))
        .map((el) => el.textContent || '')
        .filter((text) => /ERROR/i.test(text)),
    );
    if (errors.length) throw new Error(`RDP reported an error: ${JSON.stringify(errors)}`);
  });
});
