import { clickSidebar, waitForSelector, xtermText } from '../helpers';

/** Local terminal e2e: opens the sidebar terminal tab and runs a command. */
describe('local terminal', () => {
  it('opens a local terminal and echoes a shell command', async () => {
    await clickSidebar('Local Terminal');
    await browser.waitUntil(async () => {
      const state = await browser.execute(() => ({
        tabs: document.querySelectorAll('mat-tab').length,
        terminal: document.querySelectorAll('app-terminal').length,
        text: document.body.innerText.slice(0, 200),
      }));
      return state.tabs > 0 || state.terminal > 0;
    }, { timeout: 20000, timeoutMsg: 'local terminal tab did not appear' });
    await waitForSelector('app-terminal', 20000);

    await browser.waitUntil(async () => (await xtermText()).length > 0, {
      timeout: 20000,
      timeoutMsg: 'terminal did not render any output',
    });

    // Focus the terminal canvas and type a marker command through WebDriver
    // keyboard events (goes through xterm onData → terminal.input → PTY).
    await browser.execute(() => {
      const root = document.querySelector('app-terminal')?.shadowRoot;
      const el = root?.querySelector('.xterm-helper-textarea') as HTMLElement | null;
      el?.focus();
    });
    await browser.keys(['e', 'c', 'h', 'o', ' ', 'E', '2', 'E', '_', 'P', 'T', 'Y', 'Enter']);

    await browser.waitUntil(async () => (await xtermText()).includes('E2E_PTY'), {
      timeout: 20000,
      timeoutMsg: 'command output did not appear in the terminal',
    });
  });
});
