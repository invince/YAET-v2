#!/usr/bin/env node
/**
 * YAET v1 vs v2 performance baseline (plan §1.2):
 *   - cold start: spawn → window mapped (X11 title probe) → settle
 *   - idle RSS (process tree sum, per-process breakdown)
 *   - package/binary size
 *
 * Usage:
 *   npm run bench:build             # release v2 binary (custom-protocol)
 *   YAET_V1_REPO=../YAET npm run bench:apps
 *   npm run bench:apps -- --runs 3 --json docs/perf-baseline.json
 *
 * Linux + X11 (Xvfb works). Starts its own Xvfb display unless
 * YAET_BENCH_DISPLAY is set. Never touches the user's real config dirs.
 */
const { spawn, execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const {
  REPO_V1,
  REPO_V2,
  killTree,
  makeV1Launcher,
  makeV2Launcher,
  processTree,
  sleep,
  waitForWindow,
} = require('./shells.cjs');

function parseArgs(argv) {
  const out = { runs: 1, json: '', settle: 3000, idle: 8000, display: '' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--runs') out.runs = Math.max(1, Number(argv[++i]) || 1);
    else if (a === '--json') out.json = argv[++i] || '';
    else if (a === '--settle') out.settle = Number(argv[++i]) || 3000;
    else if (a === '--idle') out.idle = Number(argv[++i]) || 8000;
    else if (a === '--display') out.display = argv[++i] || '';
  }
  return out;
}

function ensureDisplay(requested) {
  // Always use a private Xvfb unless one was named explicitly: inheriting the
  // developer's DISPLAY makes the window probe find an already-open app (and
  // gives misleading startup numbers).
  const explicit = requested || process.env.YAET_BENCH_DISPLAY;
  if (explicit) {
    return { display: explicit, proc: null };
  }
  for (let n = 91; n < 120; n++) {
    if (fs.existsSync(`/tmp/.X11-unix/X${n}`)) continue;
    const display = `:${n}`;
    const proc = spawn('Xvfb', [display, '-screen', '0', '1280x800x24', '-nolisten', 'tcp'], {
      stdio: 'ignore',
    });
    try {
      execFileSync('sleep', ['0.5']);
    } catch { /* ignore */ }
    if (fs.existsSync(`/tmp/.X11-unix/X${n}`)) return { display, proc };
    try { proc.kill('SIGKILL'); } catch { /* ignore */ }
  }
  throw new Error('could not start Xvfb; set YAET_BENCH_DISPLAY');
}

function fileSizeMb(file) {
  try {
    const st = fs.statSync(file);
    return Math.round((st.size / (1024 * 1024)) * 10) / 10;
  } catch {
    return null;
  }
}

function v2PackageSizes() {
  const out = {};
  const binary = path.join(REPO_V2, 'target', 'release', 'yaet2');
  out.releaseBinaryMb = fileSizeMb(binary);
  const debDir = path.join(REPO_V2, 'target', 'release', 'bundle', 'deb');
  try {
    const deb = fs.readdirSync(debDir).find((n) => n.endsWith('.deb'));
    if (deb) out.debMb = fileSizeMb(path.join(debDir, deb));
  } catch { /* no bundle */ }
  const appImageDir = path.join(REPO_V2, 'target', 'release', 'bundle', 'appimage');
  try {
    const appimage = fs.readdirSync(appImageDir).find((n) => n.endsWith('.AppImage'));
    if (appimage) out.appImageMb = fileSizeMb(path.join(appImageDir, appimage));
  } catch { /* no bundle */ }
  return out;
}

function v1PackageSizes() {
  const out = {};
  const electron = path.join(REPO_V1, 'node_modules', 'electron', 'dist', 'electron');
  out.electronBinaryMb = fileSizeMb(electron);
  const dist = path.join(REPO_V1, 'dist', 'yet-another-electron-term', 'browser');
  try {
    let total = 0;
    const walk = (dir) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(p);
        else total += fs.statSync(p).size;
      }
    };
    walk(dist);
    out.rendererDistMb = Math.round((total / (1024 * 1024)) * 10) / 10;
  } catch { /* no build */ }
  return out;
}

async function runOnce(launcher, display, options) {
  const home = launcher.home;
  fs.rmSync(home, { recursive: true, force: true });
  fs.mkdirSync(home, { recursive: true });
  const started = Date.now();
  const child = launcher.spawn(home);
  let stderr = '';
  child.stderr?.on('data', (chunk) => {
    if (stderr.length < 4000) stderr += String(chunk);
  });
  try {
    const windowMs = await waitForWindow(display, launcher.title, 30000);
    const readyAt = Date.now();
    await sleep(options.settle);
    const afterSettle = processTree(child.pid);
    await sleep(options.idle);
    const afterIdle = processTree(child.pid);
    return {
      app: launcher.name,
      spawnToWindowMs: readyAt - started,
      windowWaitMs: windowMs,
      settleMs: options.settle,
      idleWaitMs: options.idle,
      rssAfterSettleMb: afterSettle.totalMb,
      rssIdleMb: afterIdle.totalMb,
      processCount: afterIdle.count,
      processes: afterIdle.processes,
      stderrTail: stderr.trim().split('\n').slice(-2).join('\n'),
    };
  } finally {
    killTree(child);
    await sleep(400);
    fs.rmSync(home, { recursive: true, force: true });
  }
}

function summarize(samples) {
  const pick = (key) => samples.map((s) => s[key]).filter((v) => typeof v === 'number');
  const median = (values) => {
    if (!values.length) return null;
    const sorted = [...values].sort((a, b) => a - b);
    const mid = Math.floor(sorted.length / 2);
    return sorted.length % 2 ? sorted[mid] : Math.round((sorted[mid - 1] + sorted[mid]) / 2);
  };
  return {
    runs: samples.length,
    spawnToWindowMsMedian: median(pick('spawnToWindowMs')),
    rssIdleMbMedian: median(pick('rssIdleMb')),
    processCountMedian: median(pick('processCount')),
  };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const which = process.env.YAET_BENCH_APPS || 'v1,v2';
  const wanted = which.split(',').map((s) => s.trim()).filter(Boolean);
  const { display, proc: xvfb } = ensureDisplay(args.display || '');
  process.env.YAET_BENCH_DISPLAY = display;
  console.log(`display=${display} runs=${args.runs} settle=${args.settle}ms idle=${args.idle}ms`);

  const report = {
    generatedAt: new Date().toISOString(),
    platform: `${process.platform}-${process.arch}-xvfb`,
    display,
    apps: {},
    sizes: {},
  };
  try {
    if (wanted.includes('v1')) {
      const launcher = makeV1Launcher({ display });
      report.apps.v1 = [];
      for (let i = 0; i < args.runs; i++) {
        const sample = await runOnce(launcher, display, args);
        report.apps.v1.push(sample);
        console.log(`BENCH v1 run=${i + 1} ${JSON.stringify({ spawnToWindowMs: sample.spawnToWindowMs, rssIdleMb: sample.rssIdleMb, processes: sample.processCount })}`);
      }
      report.sizes.v1 = v1PackageSizes();
    }
    if (wanted.includes('v2')) {
      const launcher = makeV2Launcher({ display });
      report.apps.v2 = [];
      for (let i = 0; i < args.runs; i++) {
        const sample = await runOnce(launcher, display, args);
        report.apps.v2.push(sample);
        console.log(`BENCH v2 run=${i + 1} ${JSON.stringify({ spawnToWindowMs: sample.spawnToWindowMs, rssIdleMb: sample.rssIdleMb, processes: sample.processCount })}`);
      }
      report.sizes.v2 = v2PackageSizes();
    }
    report.summary = {};
    for (const [name, samples] of Object.entries(report.apps)) {
      const summary = summarize(samples);
      report.summary[name] = summary;
      // Flat keys compatible with docs/perf-baseline.json so check.cjs can
      // gate a CI run that only measured startup/RSS/size.
      report[name] = {
        coldStartMsMedian: summary.spawnToWindowMsMedian,
        idleRssMbMedian: summary.rssIdleMbMedian,
        processCountMedian: summary.processCountMedian,
      };
      console.log(`SUMMARY ${name} ${JSON.stringify(summary)}`);
    }
    if (args.json) {
      const target = path.resolve(process.cwd(), args.json);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, JSON.stringify(report, null, 2) + '\n');
      console.log(`wrote ${target}`);
    }
  } finally {
    if (xvfb) {
      try { xvfb.kill('SIGTERM'); } catch { /* ignore */ }
    }
  }
}

main().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
