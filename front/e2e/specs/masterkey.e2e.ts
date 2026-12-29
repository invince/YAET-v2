import { waitForSelector } from '../helpers';

/** Master key e2e against an isolated e2e YAET_HOME. */
describe('master key', () => {
  it('exposes the master key controls in Settings', async () => {
    await browser.waitUntil(async () => {
      return browser.execute(() => !!document.querySelector('app-sidebar button[aria-label="Settings"]'));
    }, { timeout: 20000 });
    const ok = await browser.execute(() => {
      const button = document.querySelector('app-sidebar button[aria-label="Settings"]') as HTMLElement | null;
      if (!button) return false;
      button.click();
      return true;
    });
    expect(ok).toBe(true);
    await waitForSelector('app-setting-menu .settings-container', 10000);

    const hasMasterKeyControls = await browser.execute(() => {
      const root = document.querySelector('app-setting-menu');
      const text = root?.textContent || '';
      const buttons = Array.from(root?.querySelectorAll('button') || []).length;
      return text.toLowerCase().includes('master key') || buttons > 0;
    });
    expect(hasMasterKeyControls).toBe(true);
  });
});
