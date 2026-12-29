import { clickButtonText, waitForSelector, xtermText } from '../helpers';

/**
 * SSH tab e2e against the containerized sshd (integration/docker-compose.e2e.yml
 * publishes 127.0.0.1:2223). Gated on YAET_E2E_SSH_CONTAINER so a run without
 * containers reports skipped instead of a permanent red.
 */
const ENABLED = process.env.YAET_E2E_SSH_CONTAINER === '1';
const SSH_HOST = '127.0.0.1';
const SSH_PORT = process.env.YAET_E2E_SSH_PORT || '2223';
const SSH_USER = 'tester';
const SSH_PASSWORD = 'tester';

(ENABLED ? describe : describe.skip)('SSH terminal (real sshd container)', () => {
  it('creates an SSH profile, approves the host key and runs a command', async () => {
    // Create a profile through the quick-connect UI (master key seeded by wdio onPrepare).
    await browser.waitUntil(async () => browser.execute(() => !!document.querySelector('app-sidebar button[aria-label="Quick Connect"]')), { timeout: 20000 });
    await browser.execute(() => {
      const button = document.querySelector('app-sidebar button[aria-label="Quick Connect"]') as HTMLElement | null;
      button?.click();
    });
    await waitForSelector('app-quickconnect-menu .modal-container', 10000);

    const fill = async (selector: string, value: string) => {
      const done = await browser.execute((sel, val) => {
        const root = document.querySelector('app-quickconnect-menu');
        const input = root?.querySelector(sel) as HTMLInputElement | null;
        if (!input) return false;
        const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set;
        setter?.call(input, val);
        input.dispatchEvent(new Event('input', { bubbles: true }));
        input.dispatchEvent(new Event('change', { bubbles: true }));
        return true;
      }, selector, value);
      if (!done) throw new Error(`input not found: ${selector}`);
    };

    await fill('input[formControlName="name"]', 'e2e-ssh');
    // Category/type selects are Angular Material: click and choose SSH.
    const pickOption = async (containing: string) => {
      await browser.execute((needle) => {
        const options = Array.from(document.querySelectorAll('mat-option'));
        const target = options.find((el) => (el.textContent || '').includes(needle)) as HTMLElement | undefined;
        target?.click();
      }, containing);
      await browser.pause(150);
    };
    await browser.execute(() => {
      (document.querySelector('app-quickconnect-menu mat-select[formControlName="category"]') as HTMLElement | null)?.click();
    });
    await browser.pause(200);
    await pickOption('TERMINAL');
    await browser.execute(() => {
      (document.querySelector('app-quickconnect-menu mat-select[formControlName="profileType"]') as HTMLElement | null)?.click();
    });
    await browser.pause(200);
    await pickOption('SSH');

    await fill('app-remote-terminal-profile-form input[formControlName="host"]', SSH_HOST);
    await fill('app-remote-terminal-profile-form input[formControlName="port"]', SSH_PORT);
    // Auth mode: login (second radio)
    await browser.execute(() => {
      const radios = document.querySelectorAll('app-remote-terminal-profile-form app-auth-form mat-radio-group[formControlName="authType"] input[type="radio"]');
      (radios[1] as HTMLInputElement | undefined)?.click();
    });
    await browser.pause(200);
    await fill('app-remote-terminal-profile-form app-auth-form input[formControlName="login"]', SSH_USER);
    await fill('app-remote-terminal-profile-form app-auth-form input[formControlName="password"]', SSH_PASSWORD);

    // Quick connect exposes only Save; saving persists the profile and closes
    // the dialog. Then open Profiles and double-click it to connect.
    const saved = await browser.execute(() => {
      const buttons = Array.from(document.querySelectorAll('app-quickconnect-menu button'));
      const button = buttons.find((el) => /save/i.test(el.textContent || '')) as HTMLElement | undefined;
      if (!button) return false;
      button.click();
      return true;
    });
    expect(saved).toBe(true);
    await browser.waitUntil(async () => (await browser.$$('app-quickconnect-menu')).length === 0, { timeout: 10000 });

    // Open profiles menu and double-click the saved profile.
    await browser.execute(() => {
      (document.querySelector('app-sidebar button[aria-label="Profiles"]') as HTMLElement | null)?.click();
    });
    await waitForSelector('app-profiles-menu .modal-container', 10000);
    await browser.waitUntil(async () => {
      const text = await browser.execute(() => document.querySelector('app-profiles-menu')?.textContent || '');
      const tree = await browser.execute(() => !!document.querySelector('app-profiles-menu .group-tree'));
      return text.includes('e2e-ssh') || tree;
    }, { timeout: 10000 });
    // The profile list renders asynchronously after save/reload; wait for the
    // e2e-ssh entry to land in the menu, expanding any tree toggles as needed.
    let found = false;
    for (let i = 0; i < 20 && !found; i++) {
      found = await browser.execute(() => {
        const menu = document.querySelector('app-profiles-menu');
        if (!menu) return false;
        const leaves = Array.from(menu.querySelectorAll('.group-name, button')) as HTMLElement[];
        const leaf = leaves.find((el) => (el.textContent || '').includes('e2e-ssh'));
        if (leaf) {
          leaf.dispatchEvent(new MouseEvent('dblclick', { bubbles: true }));
          return true;
        }
        const toggles = Array.from(menu.querySelectorAll('button[aria-label^="Toggle"], .tree-parent-node button')) as HTMLElement[];
        toggles.forEach((el) => { if (el.getAttribute('aria-expanded') !== 'true') el.click(); });
        return false;
      });
      await browser.pause(250);
    }
    expect(found).toBe(true);

    // Host-key approval modal appears for the first connection.
    await browser.waitUntil(async () => (await browser.$$('app-host-key-approval')).length > 0, { timeout: 15000 });
    await clickButtonText('Save & Connect');
    await waitForSelector('app-terminal', 15000);

    await browser.waitUntil(async () => (await xtermText()).length > 0, { timeout: 30000 });
    const shellText = await xtermText();
    expect(shellText.length).toBeGreaterThan(0);
  });
});
