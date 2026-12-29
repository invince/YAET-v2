/**
 * Core Tauri e2e smoke: the packaged renderer boots, the v2 bridge is exposed,
 * and the initial config stores load against an isolated YAET_HOME.
 */

describe('YAET v2 application startup', () => {
  it('boots the main window and exposes the Tauri bridge', async () => {
    const title = await browser.getTitle();
    expect(title.length).toBeGreaterThan(0);

    await browser.waitUntil(async () => {
      const hasBridge = await browser.execute(() => typeof (window as any).yaet?.isTauri === 'boolean');
      return hasBridge === true;
    }, { timeout: 20000 });

    const state = await browser.execute(() => {
      const yaet = (window as any).yaet;
      const electron = (window as any).electronAPI;
      return {
        isTauri: yaet?.isTauri,
        hasElectronApi: !!electron,
        platform: electron?.platform,
      };
    });
    expect(state.isTauri).toBe(true);
    expect(state.hasElectronApi).toBe(true);
    expect(typeof state.platform).toBe('string');
  });

  it('renders the sidebar with its menu buttons', async () => {
    const sidebar = await browser.$('app-sidebar');
    await sidebar.waitForDisplayed({ timeout: 15000 });
    const buttons = await browser.$$('app-sidebar button');
    expect(buttons.length).toBeGreaterThan(5);
  });

  it('opens the profiles menu (or asks for a master key when none is set)', async () => {
    const clicked = await browser.execute(() => {
      const button = document.querySelector('app-sidebar button[aria-label="Profiles"]') as HTMLElement | null;
      if (!button) return false;
      button.click();
      return true;
    });
    expect(clicked).toBe(true);
    await browser.waitUntil(async () => {
      const open = await browser.execute(() => {
        const profiles = document.querySelector('app-profiles-menu .modal-container');
        const masterKey = document.querySelector('app-master-key');
        return !!profiles || !!masterKey;
      });
      return open || (await browser.$$('app-master-key')).length > 0;
    }, { timeout: 10000 });
  });
});
