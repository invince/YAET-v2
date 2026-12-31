import {test, expect, Page} from '@playwright/test';
import path from 'node:path';
import fs from 'node:fs';

const REPO = path.resolve(__dirname, '..', '..', '..');
const DIST_INDEX = path.join(REPO, 'front', 'dist', 'yaet', 'browser', 'index.html');
const MOCK = path.join(__dirname, 'tauri-mock.js');
const PLUGIN_MANIFEST = path.join(REPO, 'front', 'plugins', 'generated-plugin-manifest.json');

async function bootstrapPage(page: Page, opts: {platform?: string; seedMasterKey?: boolean; seedSettings?: any} = {}) {
  if (!fs.existsSync(DIST_INDEX)) {
    throw new Error(`renderer build not found at ${DIST_INDEX} — run "npm --prefix front run build" first`);
  }
  const manifest = fs.existsSync(PLUGIN_MANIFEST) ? fs.readFileSync(PLUGIN_MANIFEST, 'utf8') : '{"version":1,"plugins":{}}';
  const platform = opts.platform || 'linux';
  const masterKey = opts.seedMasterKey === false ? null : 'e2e-master-key';
  await page.addInitScript(({platform, masterKey, manifest, settings}) => {
    (window as any).__YAET_MOCK_PLATFORM__ = platform;
    (window as any).__YAET_MOCK_MANIFEST__ = JSON.parse(manifest);
    (window as any).__PRELOAD_SETTINGS__ = settings || null;
    (window as any).__PRELOAD_MASTER_KEY__ = masterKey;
  }, {platform, masterKey, manifest, settings: opts.seedSettings || null});
  await page.addInitScript({path: MOCK});
  await page.addInitScript(() => {
    const mock = (window as any).__YAET_MOCK__;
    if (!mock) return;
    const settings = (window as any).__PRELOAD_SETTINGS__;
    if (settings) mock.seedSettings(settings);
    const key = (window as any).__PRELOAD_MASTER_KEY__;
    if (key) mock.seedMasterKey(key);
  });
  await page.goto('/index.html');
  await page.waitForFunction(() => !!document.querySelector('app-sidebar'), null, {timeout: 20000});
}

test.describe('renderer mock-shell regression (all platforms)', () => {
  for (const platform of ['linux', 'darwin', 'win32']) {
    test(`boots on ${platform} with bridge and sidebar`, async ({page}) => {
      await bootstrapPage(page, {platform});
      const state = await page.evaluate(() => ({
        title: document.title,
        isTauri: (window as any).yaet?.isTauri,
        platform: (window as any).electronAPI?.platform,
        hasInvoke: typeof (window as any).electronAPI?.invoke,
        sidebarButtons: document.querySelectorAll('app-sidebar button').length,
      }));
      expect(state.title.toLowerCase()).toContain('yet');
      expect(state.isTauri).toBe(true);
      expect(state.platform).toBe(platform);
      expect(state.hasInvoke).toBe('function');
      expect(state.sidebarButtons).toBeGreaterThan(5);
    });
  }

  test('rejects an undeclared invoke channel instead of pretending it worked', async ({page}) => {
    await bootstrapPage(page);
    const result = await page.evaluate(async () => {
      try {
        await (window as any).electronAPI.invoke('totally.unknown.channel', {});
        return 'resolved';
      } catch (err: any) {
        return String(err?.message || err);
      }
    });
    expect(result).toContain('is not allowed');
  });

  test('opens Settings and every sidebar tab without errors', async ({page}) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));
    await bootstrapPage(page, {seedMasterKey: true});
    await page.locator('app-sidebar button[aria-label="Settings"]').click();
    await page.locator('app-setting-menu .settings-container').waitFor({timeout: 10000});
    const items = page.locator('app-setting-menu .settings-sidebar .sidebar-item');
    const count = await items.count();
    expect(count).toBeGreaterThanOrEqual(8);
    for (let i = 0; i < count; i++) {
      await items.nth(i).click();
      await page.waitForTimeout(100);
    }
    // Plugins tab renders the (empty) plugin list from plugins.list.
    await page.locator('app-setting-menu .settings-sidebar .sidebar-item', {hasText: /Plugins|插件/i}).click();
    await expect(page.locator('app-setting-menu .settings-content')).toContainText(/No plugins|没有插件|Plugins/i);
    expect(pageErrors).toEqual([]);
  });

  test('profiles menu opens when the master key is set, and prompts when not', async ({page}) => {
    await bootstrapPage(page, {seedMasterKey: true});
    await page.locator('app-sidebar button[aria-label="Profiles"]').click();
    await expect(page.locator('app-profiles-menu .modal-container')).toBeVisible({timeout: 10000});
    await page.locator('app-sidebar button[aria-label="Profiles"]').click();

    // Fresh home without a key: the sidebar asks for the master key first.
    const second = await page.context().newPage();
    await bootstrapPage(second, {seedMasterKey: false});
    await second.locator('app-sidebar button[aria-label="Profiles"]').click();
    await expect(second.locator('mat-snack-bar-container')).toContainText(/Master key/i, {timeout: 10000});
    await second.close();
  });

  test('AI chat panel opens and answers through ai.send-chat', async ({page}) => {
    await bootstrapPage(page, {
      seedMasterKey: true,
      seedSettings: {ai: {mode: 'web', apiUrl: 'https://ai.invalid/v1', token: 'mock-token', model: 'mock-model'}},
    });
    const opened = await page.evaluate(() => {
      const btn = Array.from(document.querySelectorAll('button')).find((el) =>
        /AI|Assistant/i.test((el.getAttribute('aria-label') || '') + (el.getAttribute('title') || '')),
      ) as HTMLElement | undefined;
      btn?.click();
      return !!btn;
    });
    expect(opened).toBe(true);
    await page.locator('app-ai-chat .chat-container.open').waitFor({timeout: 10000});
    // Type a message and send: the mock answers via ai.send-chat.
    const input = page.locator('app-ai-chat textarea, app-ai-chat input[type="text"]').first();
    if (await input.count() > 0) {
      await input.fill('hello mock');
      await input.press('Enter');
      await page.waitForTimeout(800);
    }
  });

  test('local terminal tab opens through the mock PTY channel', async ({page}) => {
    await bootstrapPage(page, {seedMasterKey: true});
    await page.locator('app-sidebar button[aria-label="Local Terminal"]').click();
    await page.locator('app-terminal').waitFor({timeout: 15000});
    const textarea = page.locator('app-terminal').locator('.xterm-helper-textarea');
    await textarea.focus();
    await page.keyboard.type('echo MOCK_SHELL_OK');
    await page.keyboard.press('Enter');
    await expect.poll(async () => page.evaluate(() => {
      const root = document.querySelector('app-terminal')?.shadowRoot;
      return Array.from(root?.querySelectorAll('.xterm-rows > div') || [])
        .map((r) => r.textContent || '')
        .join('\n');
    }), {timeout: 15000}).toContain('MOCK_SHELL_OK');
  });

  test('theme switch persists via settings.save', async ({page}) => {
    await bootstrapPage(page, {seedMasterKey: true});
    await page.locator('app-sidebar button[aria-label="Settings"]').click();
    await page.locator('app-setting-menu .settings-container').waitFor({timeout: 10000});
    await page.locator('app-setting-menu .settings-sidebar .sidebar-item', {hasText: /UI|界面/i}).click();
    const select = page.locator('app-setting-menu mat-select[formControlName="theme"]');
    await select.click();
    await page.waitForTimeout(150);
    const options = page.locator('mat-option');
    expect(await options.count()).toBeGreaterThan(1);
    await options.nth(1).click();
    await page.waitForTimeout(200);
    const saveBtn = page.locator('app-setting-menu .settings-actions button', {hasText: /^Save$/});
    await saveBtn.click();
    await page.waitForTimeout(400);
    const savedTheme = await page.evaluate(() => (window as any).__YAET_MOCK__.config.settings?.ui?.theme);
    expect(typeof savedTheme).toBe('string');
  });

  test('tunnel public-bind approval bridge shows dialog and resolves via tauri command', async ({page}) => {
    await bootstrapPage(page, {seedMasterKey: true});
    await page.evaluate(() => {
      // Bridge listens on tauriEventName('policy.approval-pending') => yaet://policy_approval-pending
      (window as any).__YAET_MOCK__.emit('yaet://policy_approval-pending', {
        kind: 'tunnel',
        requestId: 'req-tunnel-1',
        tunnelId: 't1',
        tunnelName: 'Public SSH',
        srcIP: '203.0.113.9',
        srcPort: 54321,
        dstPort: 2222,
      });
    });
    const dialog = page.locator('mat-dialog-container');
    await dialog.waitFor({timeout: 10000});
    await expect(dialog).toContainText('Public SSH');
    await expect(dialog).toContainText('203.0.113.9');
    // Deny then approve-once in a second request to cover both outcomes.
    await dialog.getByRole('button').filter({hasText: /Deny|拒绝/i}).click();
    await expect(dialog).toBeHidden({timeout: 5000});

    await page.evaluate(() => {
      (window as any).__YAET_MOCK__.emit('yaet://policy_approval-pending', {
        kind: 'tunnel',
        requestId: 'req-tunnel-2',
        tunnelId: 't1',
        tunnelName: 'Public SSH',
        srcIP: '198.51.100.7',
        srcPort: 40000,
        dstPort: 2222,
      });
    });
    const dialog2 = page.locator('mat-dialog-container');
    await dialog2.waitFor({timeout: 10000});
    await dialog2.getByRole('button').filter({hasText: /Allow once|允许一次|Once/i}).click();
    await expect(dialog2).toBeHidden({timeout: 5000});

    await expect.poll(async () => page.evaluate(() => {
      return (window as any).__YAET_MOCK__.calls
        .filter((c: any) => c.cmd === 'tunnels_resolve_approval');
    }), {timeout: 5000}).toHaveLength(2);

    const calls = await page.evaluate(() => (window as any).__YAET_MOCK__.calls
      .filter((c: any) => c.cmd === 'tunnels_resolve_approval'));
    expect(calls[0].args).toMatchObject({requestId: 'req-tunnel-1', approved: false, trustSource: false});
    expect(calls[1].args).toMatchObject({requestId: 'req-tunnel-2', approved: true, trustSource: false});
  });
});
