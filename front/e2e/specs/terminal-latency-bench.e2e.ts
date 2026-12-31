/**
 * M8 terminal input latency benchmark (v2, Tauri WebView + real local PTY).
 *
 * Measures in-page: time from `terminal.input` send to the first echoed
 * `terminal.output` chunk. The WebDriver round trip is NOT part of the number:
 * the timestamps are taken inside the page's own performance clock.
 *
 * Gated on YAET_E2E_BENCH=1 so a plain e2e run skips it.
 *
 *   YAET_E2E_BENCH=1 YAET_E2E_BINARY=$PWD/target/release/yaet2 \
 *     xvfb-run -a npx wdio run front/e2e/wdio.conf.ts \
 *       --spec front/e2e/specs/terminal-latency-bench.e2e.ts
 */
import { clickSidebar, waitForSelector, xtermText } from '../helpers';

const ENABLED = process.env.YAET_E2E_BENCH === '1';
const KEYS = Number(process.env.YAET_E2E_BENCH_KEYS || 20);

function median(values: number[]): number {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

(ENABLED ? describe : describe.skip)('M8 terminal input latency benchmark', () => {
  it('measures local PTY echo round trip inside the page', async () => {
    await clickSidebar('Local Terminal');
    await waitForSelector('app-terminal', 20000);
    await browser.waitUntil(async () => (await xtermText()).length > 0, {
      timeout: 20000,
      timeoutMsg: 'terminal did not render output',
    });
    // Wait for the shell prompt to settle before measuring.
    await browser.pause(1000);

    // Same in-page probe as the v1 baseline (keydown on the helper textarea →
    // first mutation of xterm's rendered rows).
    await browser.execute(() => {
      const root = document.querySelector('app-terminal')?.shadowRoot;
      const textarea = root?.querySelector('.xterm-helper-textarea');
      const rows = root?.querySelector('.xterm-rows');
      if (!root || !textarea || !rows) throw new Error('terminal DOM not found');
      const bench = ((window as any).__bench = { keydowns: [] as number[], renders: [] as number[] });
      (window as any).__benchInstalled = true;
      textarea.addEventListener('keydown', () => {
        bench.keydowns.push(performance.now());
      }, true);
      const observer = new MutationObserver(() => {
        bench.renders.push(performance.now());
      });
      observer.observe(rows, { childList: true, subtree: true, characterData: true });
    });

    await browser.execute(() => {
      const root = document.querySelector('app-terminal')?.shadowRoot;
      const el = root?.querySelector('.xterm-helper-textarea') as HTMLElement | null;
      el?.focus();
    });

    for (let i = 0; i < KEYS; i++) {
      await browser.keys(['a']);
      await browser.pause(60);
    }
    await browser.pause(400);

    const measured = await browser.execute(() => {
      const bench = (window as any).__bench as { keydowns: number[]; renders: number[] };
      const renders = bench.renders.slice().sort((a: number, b: number) => a - b);
      const samples: number[] = [];
      let cursor = 0;
      for (const keyAt of bench.keydowns) {
        while (cursor < renders.length && renders[cursor] <= keyAt) cursor++;
        if (cursor < renders.length) samples.push(Math.round((renders[cursor] - keyAt) * 100) / 100);
      }
      return { samples, keydowns: bench.keydowns.length, renders: bench.renders.length };
    });

    const samples = measured.samples as number[];
    const line = 'BENCH terminal ' + JSON.stringify({
      input: 'local-pty-echo',
      app: 'v2',
      keys: KEYS,
      samples: samples.length,
      keydowns: measured.keydowns,
      renders: measured.renders,
      medianMs: Math.round(median(samples) * 100) / 100,
      p95Ms: samples.length
        ? Math.round([...samples].sort((a, b) => a - b)[Math.min(samples.length - 1, Math.floor(samples.length * 0.95))] * 100) / 100
        : null,
      minMs: samples.length ? Math.min(...samples) : null,
      maxMs: samples.length ? Math.max(...samples) : null,
    });
    console.log(line);
    expect(samples.length).toBeGreaterThan(Math.floor(KEYS / 2));
    expect(median(samples)).toBeGreaterThanOrEqual(0);
    expect(median(samples)).toBeLessThan(500);
  });
});
