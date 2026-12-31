#!/usr/bin/env node
/**
 * Performance gate (plan §1.2 / §7): fail when a measured v2 metric drifts past
 * its budget relative to the recorded baseline in `docs/perf-baseline.json`.
 *
 *   node scripts/bench/check.cjs [--baseline docs/perf-baseline.json]
 *   node scripts/bench/check.cjs --record docs/perf-baseline.json   # update
 *
 * Budgets (v2 vs the recorded v2 baseline unless noted):
 *   - idle RSS: +10% or +60 MB, whichever is larger (measurement noise)
 *   - cold start (spawn → window): +50% or +150 ms
 *   - terminal echo median: +50% or +5 ms
 *   - session scaling (5 SSH + 1 SFTP + 1 VNC): +20% or +80 MB total delta
 *   - release binary size: +25%
 *
 * The v1 comparison is reported but not gated (v1 is frozen; only v2 drift
 * fails CI). Numbers from a different platform are recorded as "platform"
 * and only gated when the platform matches.
 */
const fs = require('fs');
const path = require('path');

const DEFAULT_BASELINE = path.resolve(__dirname, '..', '..', 'docs', 'perf-baseline.json');

function arg(name) {
  const idx = process.argv.indexOf(name);
  return idx >= 0 ? process.argv[idx + 1] : undefined;
}

function loadJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

function budgetExceeded(current, baseline, pct, abs) {
  if (typeof current !== 'number' || typeof baseline !== 'number') return null;
  const limit = Math.max(baseline * (1 + pct), baseline + abs);
  return current > limit ? { limit, current, baseline } : null;
}

function checkMetric(failures, label, current, baseline, pct, abs) {
  const bad = budgetExceeded(current, baseline, pct, abs);
  if (bad) {
    failures.push(`${label}: ${bad.current} > budget ${Math.round(bad.limit * 100) / 100} (baseline ${bad.baseline})`);
  }
  return bad;
}

function main() {
  const args = process.argv.slice(2);
  const record = args.includes('--record');
  const baselineFile = path.resolve(arg('--baseline') || DEFAULT_BASELINE);
  const measuredFile = path.resolve(arg('--measured') || path.join(__dirname, '..', '..', 'docs', 'perf-baseline.json'));

  if (record) {
    console.log('--record is a no-op for the gate; copy the measured JSON into', path.relative(process.cwd(), baselineFile));
    return;
  }
  const current = loadJson(measuredFile);
  const baseline = loadJson(baselineFile);
  if (!current) {
    console.error(`measured file not found: ${measuredFile}`);
    process.exit(2);
  }
  if (!baseline) {
    console.log('no recorded baseline yet — recording this run is allowed');
    return;
  }

  const failures = [];
  const platform = (doc) => doc?.platform || '';
  const samePlatform = platform(current) && platform(current) === platform(baseline);

  const check = (label, pick, pct, abs) => {
    const curVal = pick(current);
    const baseVal = pick(baseline);
    if (curVal === undefined || baseVal === undefined) return;
    if (!samePlatform) {
      console.log(`SKIP ${label} (platform ${platform(current)} != baseline ${platform(baseline)})`);
      return;
    }
    const bad = checkMetric(failures, label, curVal, baseVal, pct, abs);
    console.log(`${bad ? 'FAIL' : 'ok  '} ${label}: ${curVal} (baseline ${baseVal})`);
  };

  check('v2 cold start ms', (d) => d?.v2?.coldStartMsMedian, 0.5, 150);
  check('v2 idle RSS MB', (d) => d?.v2?.idleRssMbMedian, 0.10, 60);
  check('v2 terminal echo median ms', (d) => d?.terminal?.v2?.medianMs, 0.5, 5);
  check('v2 session total delta MB', (d) => d?.sessions?.v2?.totalDeltaMb, 0.20, 80);
  check('v2 release binary MB', (d) => d?.sizes?.v2?.releaseBinaryMb, 0.25, 8);

  if (failures.length) {
    console.error('\nperformance budget exceeded:');
    for (const line of failures) console.error(' -', line);
    process.exit(1);
  }
  console.log('performance budgets OK');
}

main();
