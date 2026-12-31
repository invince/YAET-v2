/**
 * App launchers used by the performance comparison scripts (v1 Electron /
 * v2 Tauri, release builds). Shared by `bench-apps.cjs` and `bench-terminal.cjs`.
 *
 * Both launchers:
 *  - spawn a fresh app under an isolated temp home (never the user's config)
 *  - measure wall-clock from spawn to "window ready" (X window mapped with the
 *    app title, then a short settle) — the same definition for v1 and v2
 *  - sample the process tree RSS while running
 *  - kill the whole process group on stop
 */
const { spawn, execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const REPO_V2 = path.resolve(__dirname, '..', '..');
const REPO_V1 = process.env.YAET_V1_REPO || path.resolve(REPO_V2, '..', 'YAET');

function tempHome(prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  return dir;
}

/** Read X window tree names via xwininfo (X11 only; Linux benchmark host). */
function windowTitles(display) {
  try {
    const out = execFileSync('xwininfo', ['-root', '-tree'], {
      env: { ...process.env, DISPLAY: display },
      encoding: 'utf8',
      timeout: 2000,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    return out
      .split('\n')
      .map((line) => {
        const match = line.match(/"([^"]+)"/);
        return match ? match[1] : '';
      })
      .filter(Boolean);
  } catch {
    return [];
  }
}

/** Wait until a window title matching `pattern` is mapped. Returns ms. */
async function waitForWindow(display, pattern, timeoutMs) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (windowTitles(display).some((title) => pattern.test(title))) {
      return Date.now() - started;
    }
    await sleep(50);
  }
  throw new Error(`window matching ${pattern} did not appear within ${timeoutMs}ms on ${display}`);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Process tree RSS (KB) rooted at `pid`, via ps (Linux). */
function processTree(pid) {
  try {
    const out = execFileSync('ps', ['-eo', 'pid,ppid,rss,comm,args', '--sort=pid'], {
      encoding: 'utf8',
      timeout: 3000,
    });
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
        args: parts.slice(4).join(' '),
      }));
    const byPid = new Map(rows.map((r) => [r.pid, r]));
    const descendants = [];
    const stack = [pid];
    const seen = new Set();
    while (stack.length) {
      const current = stack.pop();
      if (seen.has(current)) continue;
      seen.add(current);
      for (const row of rows) {
        if (row.ppid === current) stack.push(row.pid);
      }
    }
    for (const id of seen) {
      const row = byPid.get(id);
      if (row) descendants.push(row);
    }
    const totalKb = descendants.reduce((sum, r) => sum + (Number.isFinite(r.rssKb) ? r.rssKb : 0), 0);
    return {
      processes: descendants.map((r) => ({
        pid: r.pid,
        rssMb: Math.round((r.rssKb / 1024) * 10) / 10,
        comm: r.comm,
      })),
      totalMb: Math.round((totalKb / 1024) * 10) / 10,
      count: descendants.length,
    };
  } catch {
    return { processes: [], totalMb: 0, count: 0 };
  }
}

function benchmarkDisplay() {
  return process.env.YAET_BENCH_DISPLAY || ':99';
}

function makeV2Launcher(options = {}) {
  const display = options.display || benchmarkDisplay();
  const binary = options.binary || process.env.YAET_E2E_BINARY
    || path.join(REPO_V2, 'target', 'release', 'yaet2');
  if (!fs.existsSync(binary)) {
    throw new Error(`v2 release binary not found at ${binary} (npm run bench:build)`);
  }
  return {
    name: 'v2',
    home: tempHome('yaet-bench-v2-'),
    env: (home) => ({
      ...process.env,
      DISPLAY: display,
      YAET_HOME: home,
      YAET_ENV: 'e2e',
      WEBKIT_DISABLE_COMPOSITING_MODE: '1',
    }),
    spawn(home, extra = {}) {
      // Seed the e2e file keyring so no master-key dialog blocks startup.
      const configDir = path.join(home, '.yaet-v2');
      fs.mkdirSync(configDir, { recursive: true });
      fs.writeFileSync(
        path.join(configDir, '.keyring.json'),
        JSON.stringify({ ['io.github.invince.YAET.v2.e2e\u0000local-v2-e2e']: 'e2e-master-key' }),
        { mode: 0o600 },
      );
      const child = spawn(binary, extra.args || [], {
        env: { ...this.env(home), ...(extra.env || {}) },
        stdio: ['ignore', 'pipe', 'pipe'],
        detached: true,
      });
      return child;
    },
    title: /\bYAET2\b/,
  };
}

function makeV1Launcher(options = {}) {
  const display = options.display || benchmarkDisplay();
  const repo = options.repo || REPO_V1;
  const electron = path.join(repo, 'node_modules', 'electron', 'dist', 'electron');
  if (!fs.existsSync(electron)) {
    throw new Error(`v1 Electron binary not found at ${electron} (set YAET_V1_REPO)`);
  }
  return {
    name: 'v1',
    home: tempHome('yaet-bench-v1-'),
    env: (home) => ({
      ...process.env,
      DISPLAY: display,
      NODE_ENV: 'e2e',
      YAET_HOME: home,
    }),
    spawn(home, extra = {}) {
      const child = spawn(electron, ['.', '--no-sandbox', '--headless', ...(extra.args || [])], {
        cwd: repo,
        env: { ...this.env(home), ...(extra.env || {}) },
        stdio: ['ignore', 'pipe', 'pipe'],
        detached: true,
      });
      return child;
    },
    title: /YetAnotherElectronTerm/,
  };
}

function killTree(child) {
  if (!child || child.killed) return;
  try {
    process.kill(-child.pid, 'SIGKILL');
  } catch {
    try { child.kill('SIGKILL'); } catch { /* gone */ }
  }
}

module.exports = {
  REPO_V1,
  REPO_V2,
  benchmarkDisplay,
  killTree,
  makeV1Launcher,
  makeV2Launcher,
  processTree,
  sleep,
  tempHome,
  waitForWindow,
  windowTitles,
};
