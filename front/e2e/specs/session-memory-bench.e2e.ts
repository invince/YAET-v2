/**
 * M8 session-scaling benchmark: idle RSS baseline, then +5 SSH terminal tabs,
 * +1 SFTP explorer, +1 VNC desktop (plan §1.2 "打开 5 个 SSH 终端 / 1 个 SFTP /
 * 1 个 VNC 后的内存增量").
 *
 * Gated on YAET_E2E_BENCH=1. Needs the Docker fixtures on the host ports:
 *   docker compose -f integration/docker-compose.yml -f integration/docker-compose.host.yml up -d --wait sshd vnc
 *
 *   YAET_E2E_BENCH=1 YAET_E2E_SSH_PORT=2223 YAET_E2E_VNC_PORT=5900 \
 *   YAET_E2E_BINARY=$PWD/target/release/yaet2 \
 *     xvfb-run -a npx wdio run front/e2e/wdio.conf.ts \
 *       --spec front/e2e/specs/session-memory-bench.e2e.ts
 *
 * RSS is read on the bench driver side via /proc (Node fs), not inside the page.
 */
import fs from 'node:fs';
import { execFileSync, spawnSync } from 'node:child_process';

const ENABLED = process.env.YAET_E2E_BENCH === '1';
const SSH_HOST = '127.0.0.1';
const SSH_PORT = process.env.YAET_E2E_SSH_PORT || '2223';
const VNC_PORT = process.env.YAET_E2E_VNC_PORT || '5900';
const SSH_USER = 'tester';
const SSH_PASSWORD = 'tester';
const SSH_COUNT = Number(process.env.YAET_E2E_BENCH_SSH_COUNT || 5);

function sleep(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function pidOfYaet2(): number | null {
  const res = spawnSync('pgrep', ['-n', '-f', 'yaet2'], { encoding: 'utf8' });
  const pid = parseInt((res.stdout || '').trim(), 10);
  return Number.isFinite(pid) ? pid : null;
}

function processTreeRssMb(rootPid: number | null): { totalMb: number; count: number; processes: { pid: number; comm: string; rssMb: number }[] } {
  if (!rootPid) return { totalMb: 0, count: 0, processes: [] };
  try {
    const out = execFileSync('ps', ['-eo', 'pid,ppid,rss,comm', '--sort=pid'], { encoding: 'utf8' });
    const rows = out
      .split('\n')
      .slice(1)
      .map((line) => line.trim().split(/\s+/))
      .filter((parts) => parts.length >= 4)
      .map((parts) => ({
        pid: Number(parts[0]),
        ppid: Number(parts[1]),
        rssKb: Number(parts[2]),
        comm: parts[3],
      }));
    const seen = new Set<number>();
    const stack = [rootPid];
    while (stack.length) {
      const cur = stack.pop()!;
      if (seen.has(cur)) continue;
      seen.add(cur);
      for (const row of rows) if (row.ppid === cur) stack.push(row.pid);
    }
    const processes = rows
      .filter((row) => seen.has(row.pid))
      .map((row) => ({ pid: row.pid, comm: row.comm, rssMb: Math.round((row.rssKb / 1024) * 10) / 10 }));
    const totalMb = Math.round(processes.reduce((sum, p) => sum + p.rssMb, 0) * 10) / 10;
    return { totalMb, count: processes.length, processes };
  } catch {
    return { totalMb: 0, count: 0, processes: [] };
  }
}

async function waitFor(selector: string, timeout = 15000) {
  await browser.waitUntil(async () => (await browser.$$(selector)).length > 0, {
    timeout,
    timeoutMsg: `selector not found: ${selector}`,
  });
}

async function fillIn(rootSelector: string, selector: string, value: string) {
  const done = await browser.execute((rootSel: string, sel: string, val: string) => {
    const root = document.querySelector(rootSel);
    const input = root?.querySelector(sel) as HTMLInputElement | null;
    if (!input) return false;
    const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set;
    setter?.call(input, val);
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
  }, rootSelector, selector, value);
  if (!done) throw new Error(`input not found: ${rootSelector} ${selector}`);
}

async function pickOption(containing: string, selectSelector = '') {
  let found = false;
  for (let attempt = 0; attempt < 6 && !found; attempt++) {
    await browser.pause(250);
    if (selectSelector && attempt > 0) {
      await browser.execute((sel: string) => {
        (document.querySelector(sel) as HTMLElement | null)?.click();
      }, selectSelector);
    }
    found = await browser.execute((needle: string) => {
      const options = Array.from(document.querySelectorAll('mat-option'));
      const target = options.find((el) => (el.textContent || '').trim().toUpperCase().includes(needle.toUpperCase())) as HTMLElement | undefined;
      target?.click();
      return !!target;
    }, containing);
  }
  if (!found) {
    const options = await browser.execute(() => Array.from(document.querySelectorAll('mat-option')).map((el) => (el.textContent || '').trim()));
    const body = await browser.execute(() => document.body.innerText.slice(0, 400));
    throw new Error(`mat-option not found: ${containing} (options=${JSON.stringify(options)}; body=${JSON.stringify(body)})`);
  }
  await browser.pause(200);
}

const DEFAULT_SETTINGS = {
  general: { autoUpdate: false, proxyId: '', language: 'en' },
  terminal: { localTerminal: { type: 'bash', execPath: '', defaultOpen: false } },
};

async function createProfile(opts: {
  name: string;
  category: string;
  profileType: string;
  formSelector: string;
  fillForm: (formSelector: string) => Promise<void>;
}) {
  await browser.execute(() => {
    (document.querySelector('app-sidebar button[aria-label="Quick Connect"]') as HTMLElement | null)?.click();
  });
  await waitFor('app-quickconnect-menu .modal-container', 10000);
  await waitFor('app-quickconnect-menu input[formControlName="name"]', 10000);
  await fillIn('app-quickconnect-menu', 'input[formControlName="name"]', opts.name);
  await browser.execute(() => {
    (document.querySelector('app-quickconnect-menu mat-select[formControlName="category"]') as HTMLElement | null)?.click();
  });
  await pickOption(opts.category, 'app-quickconnect-menu mat-select[formControlName="category"]');
  await browser.execute(() => {
    (document.querySelector('app-quickconnect-menu mat-select[formControlName="profileType"]') as HTMLElement | null)?.click();
  });
  await pickOption(opts.profileType, 'app-quickconnect-menu mat-select[formControlName="profileType"]');
  await waitFor(`${opts.formSelector} input[formControlName="host"]`);
  await opts.fillForm(opts.formSelector);
  const saved = await browser.execute(() => {
    const buttons = Array.from(document.querySelectorAll('app-quickconnect-menu button'));
    const button = buttons.find((el) => /save/i.test(el.textContent || '')) as HTMLElement | undefined;
    if (!button) return false;
    button.click();
    return true;
  });
  if (!saved) throw new Error('quick-connect Save button not found');
  await browser.waitUntil(async () => (await browser.$$('app-quickconnect-menu')).length === 0, { timeout: 10000 });
}

async function connectSavedProfile(name: string) {
  await browser.execute(() => {
    (document.querySelector('app-sidebar button[aria-label="Profiles"]') as HTMLElement | null)?.click();
  });
  await waitFor('app-profiles-menu .modal-container', 10000);
  let found = false;
  for (let i = 0; i < 30 && !found; i++) {
    found = await browser.execute((needle: string) => {
      const menu = document.querySelector('app-profiles-menu');
      if (!menu) return false;
      const leaves = Array.from(menu.querySelectorAll('.sidenav-item button, .group-name, button')) as HTMLElement[];
      const leaf = leaves.find((el) => (el.textContent || '').includes(needle));
      if (leaf) {
        leaf.dispatchEvent(new MouseEvent('dblclick', { bubbles: true }));
        return true;
      }
      const toggles = Array.from(menu.querySelectorAll('button[aria-label^="Toggle"]')) as HTMLElement[];
      toggles.forEach((el) => { if (el.getAttribute('aria-expanded') !== 'true') el.click(); });
      return false;
    }, name);
    if (!found) await browser.pause(200);
  }
  if (!found) throw new Error(`profile not found in menu: ${name}`);
  // Close the menu if it is still open (double-click connects + closes).
  await browser.execute(() => {
    (document.querySelector('app-sidebar button[aria-label="Profiles"]') as HTMLElement | null)?.click();
  });
}

function hostKeyFor(container: string): { keyType: string; base64: string } {
  const out = execFileSync('docker', ['exec', container, 'cat', '/keys/ssh_host_ed25519_key.pub'], {
    encoding: 'utf8',
  }).trim();
  const [keyType, base64] = out.split(/\s+/);
  if (!keyType || !base64) throw new Error(`no host key from ${container}`);
  return { keyType, base64 };
}

(ENABLED ? describe : describe.skip)('M8 session memory scaling benchmark', () => {
  it('measures RSS growth for 5 SSH terminals, 1 SFTP and 1 VNC', async function () {
    this.timeout(300000);
    const pid = pidOfYaet2();
    expect(pid).not.toBeNull();
    const baseline = processTreeRssMb(pid);
    console.log('BENCH sessions baseline ' + JSON.stringify({ rssMb: baseline.totalMb, processes: baseline.count }));

    // Wait for the renderer + bridge to boot before touching window.electronAPI.
    await browser.waitUntil(async () =>
      browser.execute(() => typeof (window as any).electronAPI?.invoke === 'function' && !!document.querySelector('app-sidebar')),
    { timeout: 20000, timeoutMsg: 'app bridge not ready' });

    // Pin the sshd host key through the same path the UI uses.
    const { keyType, base64 } = hostKeyFor('yaet-v2-integration-sshd-1');
    await browser.execute(
      (host: string, port: number, type: string, key: string) =>
        (window as any).electronAPI.invoke('known-hosts.add', { host, port, keyType: type, base64: key }),
      SSH_HOST,
      Number(SSH_PORT),
      keyType,
      base64,
    );

    // The e2e file keyring is seeded by wdio onPrepare; no masterkey.save here
    // (changing the key after profiles load would desync the stores).
    // One SSH profile, connected SSH_COUNT times via clone (independent PTYs).
    await createProfile({
      name: 'BenchSSH',
      category: 'TERMINAL',
      profileType: 'SSH',
      formSelector: 'app-remote-terminal-profile-form',
      fillForm: async (form) => {
        await fillIn(form, 'input[formControlName="host"]', SSH_HOST);
        await fillIn(form, 'input[formControlName="port"]', SSH_PORT);
        await browser.execute((sel: string) => {
          const radios = document.querySelectorAll(`${sel} app-auth-form mat-radio-group[formControlName="authType"] input[type="radio"]`);
          (radios[1] as HTMLInputElement | undefined)?.click();
        }, form);
        await browser.pause(200);
        await fillIn(form, 'app-auth-form input[formControlName="login"]', SSH_USER);
        await fillIn(form, 'app-auth-form input[formControlName="password"]', SSH_PASSWORD);
      },
    });

    await connectSavedProfile('BenchSSH');
    await waitFor('app-terminal', 20000);
    await browser.waitUntil(async () => {
      const text = await browser.execute(() => {
        const root = document.querySelector('app-terminal')?.shadowRoot;
        return Array.from(root?.querySelectorAll('.xterm-rows > div') || []).map((r) => r.textContent || '').join('\n');
      });
      return text.length > 0;
    }, { timeout: 30000 });
    await browser.pause(500);

    for (let i = 1; i < SSH_COUNT; i++) {
      // Clone the active SSH tab (independent session, same profile).
      const cloned = await browser.execute(() => {
        const root = document.querySelector('app-terminal')?.shadowRoot;
        const button = root?.querySelector('button[title="Clone session"]') as HTMLElement | null;
        button?.click();
        return !!button;
      });
      if (!cloned) throw new Error('clone session button not found');
      await browser.pause(1500);
    }
    await browser.pause(2000);
    const afterSsh = processTreeRssMb(pid);
    console.log('BENCH sessions afterSsh ' + JSON.stringify({ tabs: SSH_COUNT, rssMb: afterSsh.totalMb, deltaMb: Math.round((afterSsh.totalMb - baseline.totalMb) * 10) / 10 }));

    // SFTP explorer over the same sshd.
    await createProfile({
      name: 'BenchSftp',
      category: 'FILE EXPLORER',
      profileType: 'SFTP',
      formSelector: 'app-remote-terminal-profile-form',
      fillForm: async (form) => {
        await fillIn(form, 'input[formControlName="host"]', SSH_HOST);
        await fillIn(form, 'input[formControlName="port"]', SSH_PORT);
        await fillIn(form, 'input[formControlName="path"]', '/home/tester');
        await browser.execute((sel: string) => {
          const radios = document.querySelectorAll(`${sel} app-auth-form mat-radio-group[formControlName="authType"] input[type="radio"]`);
          (radios[1] as HTMLInputElement | undefined)?.click();
        }, form);
        await browser.pause(200);
        await fillIn(form, 'app-auth-form input[formControlName="login"]', SSH_USER);
        await fillIn(form, 'app-auth-form input[formControlName="password"]', SSH_PASSWORD);
      },
    });
    await connectSavedProfile('BenchSftp');
    await waitFor('app-file-explorer', 20000);
    await browser.pause(2500);
    const afterSftp = processTreeRssMb(pid);
    console.log('BENCH sessions afterSftp ' + JSON.stringify({ rssMb: afterSftp.totalMb, deltaMb: Math.round((afterSftp.totalMb - afterSsh.totalMb) * 10) / 10 }));

    // VNC desktop against the x11vnc fixture (no password).
    await createProfile({
      name: 'BenchVnc',
      category: 'REMOTE DESKTOP',
      profileType: 'VNC',
      formSelector: 'app-vnc-profile-form',
      fillForm: async (form) => {
        await fillIn(form, 'input[formControlName="host"]', '127.0.0.1');
        await fillIn(form, 'input[formControlName="port"]', VNC_PORT);
        await browser.execute((sel: string) => {
          const radios = document.querySelectorAll(`${sel} app-auth-form mat-radio-group[formControlName="authType"] input[type="radio"]`);
          (radios[0] as HTMLInputElement | undefined)?.click();
        }, form);
        await browser.pause(200);
      },
    });
    await connectSavedProfile('BenchVnc');
    await waitFor('app-vnc canvas', 20000);
    await browser.waitUntil(async () => {
      const painted = await browser.execute(() => {
        const canvas = document.querySelector('app-vnc canvas') as HTMLCanvasElement | null;
        if (!canvas) return false;
        const ctx = canvas.getContext('2d');
        if (!ctx || canvas.width === 0) return false;
        const { data } = ctx.getImageData(0, 0, canvas.width, canvas.height);
        for (let i = 0; i < data.length; i += 4) {
          if (data[i + 3] !== 0) return true;
        }
        return false;
      });
      return painted;
    }, { timeout: 40000 });
    await browser.pause(2000);
    const afterVnc = processTreeRssMb(pid);
    console.log('BENCH sessions afterVnc ' + JSON.stringify({ rssMb: afterVnc.totalMb, deltaMb: Math.round((afterVnc.totalMb - afterSftp.totalMb) * 10) / 10 }));

    const summary = {
      baselineMb: baseline.totalMb,
      afterSshMb: afterSsh.totalMb,
      sshDeltaMb: Math.round((afterSsh.totalMb - baseline.totalMb) * 10) / 10,
      sftpDeltaMb: Math.round((afterSftp.totalMb - afterSsh.totalMb) * 10) / 10,
      vncDeltaMb: Math.round((afterVnc.totalMb - afterSftp.totalMb) * 10) / 10,
      totalDeltaMb: Math.round((afterVnc.totalMb - baseline.totalMb) * 10) / 10,
      processes: afterVnc.count,
    };
    console.log('BENCH sessions SUMMARY ' + JSON.stringify(summary));
    const file = process.env.YAET_E2E_BENCH_OUT;
    if (file) {
      fs.appendFileSync(file, JSON.stringify({ generatedAt: new Date().toISOString(), sshCount: SSH_COUNT, summary, processes: afterVnc.processes }) + '\n');
    }
    expect(afterVnc.totalMb).toBeGreaterThan(baseline.totalMb);
    void DEFAULT_SETTINGS;
    void sleep;
  });
});
