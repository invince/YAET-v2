#!/usr/bin/env node
/**
 * v1 session memory scaling baseline (plan §1.2), same scenario as the v2
 * `front/e2e/specs/session-memory-bench.e2e.ts`: idle → +5 SSH tabs (clone) →
 * +1 SFTP explorer → +1 VNC desktop. RSS is the summed process-tree RSS.
 *
 *   cd ../YAET && node ../YAET-v2/scripts/bench/sessions-v1.cjs
 * Needs the same Docker fixtures on the host ports (sshd 2223, vnc 5900).
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const REPO = process.env.YAET_V1_REPO || path.resolve(__dirname, '..', '..', '..', 'YAET');
const DISPLAY = process.env.YAET_BENCH_DISPLAY || process.env.DISPLAY || ':99';
const SSH_HOST = '127.0.0.1';
const SSH_PORT = process.env.YAET_E2E_SSH_PORT || '2223';
const VNC_PORT = process.env.YAET_E2E_VNC_PORT || '5900';
const SSH_COUNT = Number(process.env.YAET_E2E_BENCH_SSH_COUNT || 5);

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function processTreeRssMb(rootPid) {
  try {
    const out = execFileSync('ps', ['-eo', 'pid,ppid,rss,comm', '--sort=pid'], { encoding: 'utf8' });
    const rows = out
      .split('\n')
      .slice(1)
      .map((line) => line.trim().split(/\s+/))
      .filter((p) => p.length >= 4)
      .map((p) => ({ pid: Number(p[0]), ppid: Number(p[1]), rssKb: Number(p[2]), comm: p[3] }));
    const seen = new Set();
    const stack = [rootPid];
    while (stack.length) {
      const cur = stack.pop();
      if (seen.has(cur)) continue;
      seen.add(cur);
      for (const row of rows) if (row.ppid === cur) stack.push(row.pid);
    }
    const procs = rows
      .filter((row) => seen.has(row.pid))
      .map((row) => ({ pid: row.pid, comm: row.comm, rssMb: Math.round((row.rssKb / 1024) * 10) / 10 }));
    const totalMb = Math.round(procs.reduce((s, p) => s + p.rssMb, 0) * 10) / 10;
    return { totalMb, count: procs.length, processes: procs };
  } catch {
    return { totalMb: 0, count: 0, processes: [] };
  }
}

function dockerHostKey() {
  const out = execFileSync('docker', ['exec', 'yaet-v2-integration-sshd-1', 'cat', '/keys/ssh_host_ed25519_key.pub'], {
    encoding: 'utf8',
  }).trim();
  const [keyType, base64] = out.split(/\s+/);
  return { keyType, base64 };
}

async function main() {
  const { _electron: electron } = require(path.join(REPO, 'node_modules', '@playwright/test'));
  const electronBinary = require(path.join(REPO, 'node_modules', 'electron'));
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'yaet-bench-v1-'));
  const configDir = path.join(home, '.yaet');
  fs.mkdirSync(configDir, { recursive: true });
  // v1 e2e keyring is mocked by electronMain.e2e-pty; the master key needs to
  // exist before profiles can be saved through the UI.
  const app = await electron.launch({
    executablePath: electronBinary,
    args: [path.join(REPO, 'back', 'src', 'host', 'electron', 'electronMain.e2e-pty.js')],
    env: { ...process.env, DISPLAY, NODE_ENV: 'e2e', YAET_HOME: home, YAET_API_PORT: '13198' },
  });
  try {
    const win = await app.firstWindow();
    await win.waitForLoadState('domcontentloaded');
    const bridgeReady = await win.waitForFunction(() => !!window.electronAPI && !!document.querySelector('app-sidebar'), null, { timeout: 20000 });
    void bridgeReady;
    await win.waitForTimeout(1000);
    const pid = app.process().pid;
    const baseline = processTreeRssMb(pid);
    console.log('BENCH v1 sessions baseline ' + JSON.stringify({ rssMb: baseline.totalMb, processes: baseline.count }));

    // Menus are gated on a master key: seed one through the same IPC the UI uses.
    await win.evaluate(() => window.electronAPI.invoke('masterkey.save', 'test-password'));
    await win.waitForTimeout(500);
    await win.evaluate((args) => window.electronAPI.invoke('known-hosts.add', args), {
      host: SSH_HOST,
      port: Number(SSH_PORT),
      ...dockerHostKey(),
    });

    const fill = async (rootSel, sel, value) => {
      const done = await win.evaluate(({ rootSel, sel, value }) => {
        const root = document.querySelector(rootSel);
        const input = root && root.querySelector(sel);
        if (!input) return false;
        const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
        setter.call(input, value);
        input.dispatchEvent(new Event('input', { bubbles: true }));
        input.dispatchEvent(new Event('change', { bubbles: true }));
        return true;
      }, { rootSel, sel, value });
      if (!done) throw new Error(`input not found: ${rootSel} ${sel}`);
    };
    const pickOption = async (needle) => {
      await win.waitForTimeout(200);
      const done = await win.evaluate((n) => {
        const opt = Array.from(document.querySelectorAll('mat-option')).find((el) => (el.textContent || '').toUpperCase().includes(n.toUpperCase()));
        if (!opt) return false;
        opt.click();
        return true;
      }, needle);
      if (!done) throw new Error(`mat-option not found: ${needle}`);
      await win.waitForTimeout(200);
    };
    const createProfile = async (name, category, type, formSel, fillForm) => {
      await win.locator('app-sidebar button[aria-label="Quick Connect"]').click();
      await win.locator('app-quickconnect-menu .modal-container').waitFor({ timeout: 10000 });
      await fill('app-quickconnect-menu', 'input[formControlName="name"]', name);
      await win.locator('app-quickconnect-menu mat-select[formControlName="category"]').click();
      await pickOption(category);
      await win.locator('app-quickconnect-menu mat-select[formControlName="profileType"]').click();
      await pickOption(type);
      await win.locator(`${formSel} input[formControlName="host"]`).waitFor({ timeout: 10000 });
      await fillForm(formSel);
      await win.locator('app-quickconnect-menu button').filter({ hasText: /save/i }).click();
      await win.locator('app-quickconnect-menu').waitFor({ state: 'detached', timeout: 10000 }).catch(() => {});
    };
    const connectProfile = async (name) => {
      await win.locator('app-sidebar button[aria-label="Profiles"]').click();
      await win.locator('app-profiles-menu .modal-container').waitFor({ timeout: 10000 });
      let found = false;
      for (let i = 0; i < 30 && !found; i++) {
        found = await win.evaluate((n) => {
          const menu = document.querySelector('app-profiles-menu');
          if (!menu) return false;
          const leaves = Array.from(menu.querySelectorAll('.sidenav-content button, .group-name')) ;
          const leaf = leaves.find((el) => (el.textContent || '').includes(n));
          if (leaf) {
            leaf.dispatchEvent(new MouseEvent('dblclick', { bubbles: true }));
            return true;
          }
          return false;
        }, name);
        if (!found) await win.waitForTimeout(250);
      }
      if (!found) throw new Error(`profile not found: ${name}`);
    };

    await createProfile('BenchSSH', 'TERMINAL', 'SSH', 'app-remote-terminal-profile-form', async (form) => {
      await fill(form, 'input[formControlName="host"]', SSH_HOST);
      await fill(form, 'input[formControlName="port"]', SSH_PORT);
      await win.evaluate((sel) => {
        const radios = document.querySelectorAll(`${sel} app-auth-form mat-radio-group[formControlName="authType"] input[type="radio"]`);
        radios[1]?.click();
      }, form);
      await win.waitForTimeout(200);
      await fill(form, 'app-auth-form input[formControlName="login"]', 'tester');
      await fill(form, 'app-auth-form input[formControlName="password"]', 'tester');
    });
    await connectProfile('BenchSSH');
    await win.locator('app-terminal').waitFor({ timeout: 20000 });
    await win.waitForFunction(() => {
      const root = document.querySelector('app-terminal')?.shadowRoot;
      if (!root) return false;
      return Array.from(root.querySelectorAll('.xterm-rows > div')).some((r) => (r.textContent || '').trim().length > 0);
    }, null, { timeout: 30000 });
    await win.waitForTimeout(800);
    for (let i = 1; i < SSH_COUNT; i++) {
      const root = win.locator('app-terminal').first();
      // clone via the toolbar button in the active terminal
      const clicked = await win.evaluate(() => {
        const shadows = Array.from(document.querySelectorAll('app-terminal'));
        for (const host of shadows) {
          const btn = host.shadowRoot?.querySelector('button[title="Clone session"]');
          if (btn) { btn.click(); return true; }
        }
        return false;
      });
      if (!clicked) throw new Error('clone session button not found');
      await win.waitForTimeout(1500);
      void root;
    }
    await win.waitForTimeout(2000);
    const afterSsh = processTreeRssMb(pid);
    console.log('BENCH v1 sessions afterSsh ' + JSON.stringify({ tabs: SSH_COUNT, rssMb: afterSsh.totalMb, deltaMb: Math.round((afterSsh.totalMb - baseline.totalMb) * 10) / 10 }));

    await createProfile('BenchSftp', 'FILE EXPLORER', 'SFTP', 'app-remote-terminal-profile-form', async (form) => {
      await fill(form, 'input[formControlName="host"]', SSH_HOST);
      await fill(form, 'input[formControlName="port"]', SSH_PORT);
      await fill(form, 'input[formControlName="path"]', '/home/tester');
      await win.evaluate((sel) => {
        const radios = document.querySelectorAll(`${sel} app-auth-form mat-radio-group[formControlName="authType"] input[type="radio"]`);
        radios[1]?.click();
      }, form);
      await win.waitForTimeout(200);
      await fill(form, 'app-auth-form input[formControlName="login"]', 'tester');
      await fill(form, 'app-auth-form input[formControlName="password"]', 'tester');
    });
    await connectProfile('BenchSftp');
    await win.locator('app-file-explorer').waitFor({ timeout: 20000 });
    await win.waitForTimeout(2500);
    const afterSftp = processTreeRssMb(pid);
    console.log('BENCH v1 sessions afterSftp ' + JSON.stringify({ rssMb: afterSftp.totalMb, deltaMb: Math.round((afterSftp.totalMb - afterSsh.totalMb) * 10) / 10 }));

    await createProfile('BenchVnc', 'REMOTE DESKTOP', 'VNC', 'app-vnc-profile-form', async (form) => {
      await fill(form, 'input[formControlName="host"]', '127.0.0.1');
      await fill(form, 'input[formControlName="port"]', VNC_PORT);
      await win.evaluate((sel) => {
        const radios = document.querySelectorAll(`${sel} app-auth-form mat-radio-group[formControlName="authType"] input[type="radio"]`);
        radios[0]?.click();
      }, form);
      await win.waitForTimeout(200);
    });
    await connectProfile('BenchVnc');
    await win.locator('app-vnc canvas').waitFor({ timeout: 20000 });
    await win.waitForTimeout(3000);
    const afterVnc = processTreeRssMb(pid);
    console.log('BENCH v1 sessions afterVnc ' + JSON.stringify({ rssMb: afterVnc.totalMb, deltaMb: Math.round((afterVnc.totalMb - afterSftp.totalMb) * 10) / 10 }));

    console.log('BENCH v1 sessions SUMMARY ' + JSON.stringify({
      baselineMb: baseline.totalMb,
      afterSshMb: afterSsh.totalMb,
      sshDeltaMb: Math.round((afterSsh.totalMb - baseline.totalMb) * 10) / 10,
      sftpDeltaMb: Math.round((afterSftp.totalMb - afterSsh.totalMb) * 10) / 10,
      vncDeltaMb: Math.round((afterVnc.totalMb - afterSftp.totalMb) * 10) / 10,
      totalDeltaMb: Math.round((afterVnc.totalMb - baseline.totalMb) * 10) / 10,
      processes: afterVnc.count,
    }));
    void sleep;
  } finally {
    await app.close().catch(() => undefined);
    fs.rmSync(home, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
