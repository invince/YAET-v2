/**
 * Helpers shared by the Tauri e2e specs (WebdriverIO + tauri-driver on Linux).
 */

export async function waitForText(needle: string, timeout = 15000): Promise<void> {
  await browser.waitUntil(async () => {
    const text = await browser.execute(() => document.body.innerText || '');
    return text.includes(needle);
  }, { timeout, timeoutMsg: `expected page text to contain ${JSON.stringify(needle)}` });
}

export async function clickSidebar(ariaLabel: string): Promise<void> {
  await browser.waitUntil(async () => {
    const ready = await browser.execute((label) => !!document.querySelector(`app-sidebar button[aria-label="${label}"]`), ariaLabel);
    return ready;
  }, { timeout: 20000, timeoutMsg: `sidebar button not found: ${ariaLabel}` });
  await browser.execute((label) => {
    const button = document.querySelector(`app-sidebar button[aria-label="${label}"]`) as HTMLElement | null;
    button?.click();
  }, ariaLabel);
}

/** Click the first visible material button/snackbar action whose text matches. */
export async function clickButtonText(text: string): Promise<boolean> {
  return browser.execute((needle) => {
    const buttons = Array.from(document.querySelectorAll('button'));
    const target = buttons.find((el) => (el as HTMLElement).offsetParent !== null && (el.textContent || '').includes(needle)) as HTMLElement | undefined;
    if (!target) return false;
    target.click();
    return true;
  }, text);
}

export async function setInputValue(selector: string, value: string): Promise<boolean> {
  return browser.execute((sel, val) => {
    const input = document.querySelector(sel) as HTMLInputElement | null;
    if (!input) return false;
    const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set;
    setter?.call(input, val);
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
  }, selector, value);
}

/** Wait until an element selector exists (Shadow DOM not pierced). */
export async function waitForSelector(selector: string, timeout = 15000): Promise<void> {
  await browser.waitUntil(async () => (await browser.$$(selector)).length > 0, {
    timeout,
    timeoutMsg: `expected selector ${selector}`,
  });
}

export async function xtermText(): Promise<string> {
  return browser.execute(() => {
    const root = document.querySelector('app-terminal')?.shadowRoot;
    if (!root) return '';
    return Array.from(root.querySelectorAll('.xterm-rows > div'))
      .map((row) => row.textContent || '')
      .join('\n');
  });
}
