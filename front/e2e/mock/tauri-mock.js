/**
 * Injected before the app bundle (Playwright addInitScript): provides the
 * Tauri IPC surface the renderer expects without a real Tauri shell.
 *
 * `.github/workflows/e2e.yml` runs the real app under tauri-driver on Linux and
 * Windows. macOS has no native WebDriver (WKWebView), so the fallback decided
 * in the plan (§7) is Playwright Chromium + this mock shell: it loads the real
 * built renderer (front/dist/yaet/browser/index.html) and answers the Tauri
 * commands the renderer actually calls during the regression spec.
 *
 * The mocked command set is explicit (an unknown command rejects loudly) so a
 * new startup command is noticed instead of silently returning null. It is NOT
 * a substitute for the real-shell specs for PTY/SSH/plugin/protocol behaviour.
 */
(function () {
  'use strict';

  const listeners = new Map(); // event name -> Set<callbackId>
  const callbacks = new Map();
  let nextCallback = 1;
  let nextEventId = 1;

  const config = {
    settings: null,
    profiles: null,
    secrets: null,
    proxies: null,
    tunnels: null,
    cloud: null,
    masterKey: null,
    keyringUnlocked: false,
    masterKeyExists: false,
  };
  let profilesSeq = 0;

  function cbRegister(fn, once) {
    const id = nextCallback++;
    callbacks.set(id, (data) => {
      if (once) callbacks.delete(id);
      if (fn) fn(data);
    });
    return id;
  }

  function runCallback(id, data) {
    const cb = callbacks.get(id);
    if (cb) cb(data);
  }

  function emitEvent(event, payload) {
    const ids = listeners.get(event);
    if (!ids) return;
    for (const id of [...ids]) {
      runCallback(id, { event, id, payload });
    }
  }

  function plain(value) {
    return JSON.parse(JSON.stringify(value));
  }

  function requireMaster() {
    if (!config.keyringUnlocked) {
      throw { code: 'MASTER_KEY_MISSING', message: 'Master key is not configured in this mock shell (use the e2e keyring seed)' };
    }
  }

  const calls = [];
  const handlers = {
    tunnels_resolve_approval: (_args) => null,
    app_info: () => ({
      name: 'YAET2',
      version: '8.3.0',
      platform: window.__YAET_MOCK_PLATFORM__ || 'linux',
      arch: 'x64',
      configDir: '/tmp/yaet-e2e-mock',
      apiPort: 13012,
    }),
    config_get: (args) => {
      const name = args.name;
      switch (name) {
        case 'settings':
          return plain(config.settings);
        case 'profiles':
          return config.keyringUnlocked ? (config.profiles === null ? null : `mock-enc:${JSON.stringify(config.profiles)}`) : null;
        case 'secrets':
          return config.keyringUnlocked ? (config.secrets === null ? null : `mock-enc:${JSON.stringify(config.secrets)}`) : null;
        case 'proxies':
          return config.keyringUnlocked ? (config.proxies === null ? null : `mock-enc:${JSON.stringify(config.proxies)}`) : null;
        case 'tunnels':
          return config.keyringUnlocked ? (config.tunnels === null ? null : `mock-enc:${JSON.stringify(config.tunnels)}`) : null;
        case 'cloud':
          return config.keyringUnlocked ? (config.cloud === null ? null : `mock-enc:${JSON.stringify(config.cloud)}`) : null;
        default:
          throw { code: 'CONFIG_UNKNOWN', message: `unknown config ${name}` };
      }
    },
    config_save: (args) => {
      if (args.name === 'settings') config.settings = plain(args.data);
      else if (args.name === 'profiles') config.profiles = JSON.parse(String(args.data).replace(/^mock-enc:/, ''));
      else if (args.name === 'secrets') config.secrets = JSON.parse(String(args.data).replace(/^mock-enc:/, ''));
      else if (args.name === 'proxies') config.proxies = JSON.parse(String(args.data).replace(/^mock-enc:/, ''));
      else if (args.name === 'tunnels') config.tunnels = JSON.parse(String(args.data).replace(/^mock-enc:/, ''));
      else if (args.name === 'cloud') config.cloud = JSON.parse(String(args.data).replace(/^mock-enc:/, ''));
      return null;
    },
    crypto_encrypt: (args) => {
      requireMaster();
      return `mock-enc:${args.plaintext}`;
    },
    crypto_decrypt: (args) => {
      requireMaster();
      const text = String(args.ciphertext);
      if (!text.startsWith('mock-enc:')) throw { code: 'CIPHER_DECRYPT_FAILED', message: 'bad ciphertext' };
      return text.slice('mock-enc:'.length);
    },
    masterkey_exists: () => config.masterKeyExists,
    masterkey_match: (args) => config.masterKeyExists && args.key === config.masterKey,
    masterkey_save: (args) => {
      config.masterKey = args.key;
      config.masterKeyExists = true;
      config.keyringUnlocked = true;
      emitEvent('yaet://masterkey-changed', null);
      return null;
    },
    masterkey_delete: () => {
      config.masterKey = null;
      config.masterKeyExists = false;
      config.keyringUnlocked = false;
      emitEvent('yaet://masterkey-changed', null);
      return null;
    },
    masterkey_change: (args) => {
      if (args.oldPassword !== config.masterKey) return { ok: false, reason: 'mismatch' };
      config.masterKey = args.newPassword;
      emitEvent('yaet://masterkey-changed', null);
      return { ok: true };
    },
    get_api_token: () => 'mock-token',
    cipher_status: () => ({ current: 2, files: [], legacy: [] }),
    cipher_upgrade: () => ({ upgraded: 0 }),
    policy_get: () => ({ rules: [], grants: [] }),
    policy_set_builtin_decision: () => ({ ok: true }),
    policy_revoke_grant: () => ({ ok: true }),
    policy_revoke_grant_prefix: () => ({ ok: true }),
    known_hosts_list: () => [],
    known_hosts_add: () => null,
    known_hosts_remove: () => 0,
    plugins_list: () => [],
    plugins_get_merged_manifest: () => window.__YAET_MOCK_MANIFEST__ || { version: 1, plugins: {}, ipc: { send: [], invoke: [], on: [] } },
    plugins_get_external_dir: () => '/tmp/yaet-e2e-mock/plugins',
    plugins_read_frontend: () => null,
    plugins_frame_session: () => null,
    plugins_reload_external: () => null,
    plugins_enable: () => ({ ok: false, reason: 'not-external' }),
    plugins_disable: () => ({ ok: false, reason: 'not-external' }),
    plugins_list_examples: () => [],
    plugins_install_examples: () => ({ installed: [] }),
    plugins_rpc: () => ({ ok: false, error: { code: 'PLUGIN_UNKNOWN', message: 'no plugins in mock shell' } }),
    plugins_rpc_send: () => ({ ok: false, error: { code: 'PLUGIN_UNKNOWN', message: 'no plugins in mock shell' } }),
    profiles_list_ssh: () => [],
    serial_list_ports: () => [],
    tunnels_list: () => [],
    tunnels_start: () => false,
    tunnels_stop: () => false,
    tunnels_stop_all: () => false,
    tunnels_resolve_approval: () => false,
    cloud_status: () => ({ configured: false }),
    cloud_plan: () => ({ ok: false, error: 'not configured' }),
    cloud_download: () => ({ ok: false, reason: 'not configured' }),
    cloud_upload: () => ({ ok: false, reason: 'not configured' }),
    setting_backup: () => ({ ok: false }),
    setting_backup_restore: () => ({ ok: false }),
    v1_import_preview: () => ({ sourceExists: false, importable: 0, items: [] }),
    v1_import_run: () => ({ imported: 0, items: [] }),
    ai_fetch_models: () => [],
    ai_send_chat: () => ({ choices: [{ message: { role: 'assistant', content: 'mock reply' } }] }),
    ai_send_chat_stream: () => ({ choices: [{ message: { role: 'assistant', content: 'mock stream' } }] }),
    ai_read_context_file: () => ({ success: false, error: 'not found' }),
    ai_send_with_tools: () => ({ choices: [{ message: { role: 'assistant', content: 'mock tools reply' } }] }),
    acp_send: () => 'mock acp reply',
    acp_fetch_models: () => [],
    acp_close: () => ({}),
    session_record_status: () => ({ active: false }),
    session_record_start: () => ({ ok: true }),
    session_record_stop: () => ({ ok: true }),
    ssh_metrics: () => ({ available: false }),
    desktop_set_close_to_tray: () => null,
    desktop_show_window: () => null,
    desktop_hide_window: () => null,
    check_for_updates: () => ({ checked: false }),
    terminal_notify: () => ({ ok: true }),
    open_native_url: () => null,
    open_devtools: () => null,
    local_file_read: () => ({ success: false, error: 'not found' }),
    local_file_open: () => ({ success: false }),
    local_file_save_temp: () => ({ success: false }),
    local_file_watch: () => ({ success: true }),
    local_file_unwatch: () => ({ success: true }),
    // PTY: a tiny in-page shell emulator is installed for the local-terminal
    // spec; these commands are the transport it drives.
    pty_open: (args) => handlePtyOpen(args),
    pty_write: (args) => handlePtyWrite(args),
    pty_resize: () => null,
    pty_close: (args) => {
      ptySessions.delete(args.id);
      return true;
    },
    file_explorer_close: () => true,
    file_explorer_op: () => ({ files: [] }),
    file_explorer_upload: () => ({ ok: true }),
    file_explorer_download: () => ({ files: [] }),
    vnc_open: () => 0,
    vnc_close: () => true,
    rdp_open: () => 0,
    rdp_close: () => true,
  };

  // Minimal PTY shell emulator: enough for the "type a command, see the
  // marker in xterm" regression. Real PTY/SSH paths are covered by the
  // tauri-driver specs on Linux/Windows.
  const ptySessions = new Map();
  function handlePtyOpen(args) {
    ptySessions.set(args.id, { input: '' });
    // The renderer passes a Tauri `Channel` object for onEvent (it has an `id`
    // callback id and a `__TAURI_TO_IPC_KEY__` serializer). A real IPC would
    // call the serializer and route messages by the channel id; here we deliver
    // directly through that callback id.
    let channelId = null;
    if (args.onEvent && typeof args.onEvent === 'object' && typeof args.onEvent.id === 'number') {
      channelId = args.onEvent.id;
    } else if (typeof args.onEvent === 'string' && args.onEvent.startsWith('__CHANNEL__:')) {
      channelId = Number(args.onEvent.split(':')[1]);
    }
    let msgIndex = 0;
    const send = (text) => {
      if (channelId === null) return;
      runCallback(channelId, { index: msgIndex++, message: { type: 'data', data: btoa(text) } });
    };
    const session = ptySessions.get(args.id);
    session.send = send;
    setTimeout(() => send('mock-shell$ '), 10);
    return null;
  }
  function handlePtyWrite(args) {
    const session = ptySessions.get(args.id);
    if (!session) return null;
    const data = String(args.data ?? '');
    session.input += data;
    if (data.includes('\r') || data.includes('\n')) {
      const command = session.input.replace(/[\r\n]/g, '').trim();
      session.input = '';
      if (command.startsWith('echo ')) {
        setTimeout(() => session.send(`\r\n${command.slice(5)}\r\nmock-shell$ `), 5);
      } else if (command === 'pwd') {
        setTimeout(() => session.send('\r\n/tmp\r\nmock-shell$ '), 5);
      } else {
        setTimeout(() => session.send(`\r\n${command}: not mocked\r\nmock-shell$ `), 5);
      }
    } else {
      session.send(data);
    }
    return null;
  }

  function dispatch(cmd, args) {
    if (cmd === 'plugin:event|listen') {
      const set = listeners.get(args.event) || new Set();
      set.add(args.handler);
      listeners.set(args.event, set);
      return nextEventId++;
    }
    if (cmd === 'plugin:event|unlisten') {
      const set = listeners.get(args.event);
      if (set) set.delete(args.handler);
      return null;
    }
    if (cmd === 'plugin:event|emit') {
      emitEvent(args.event, args.payload);
      return null;
    }
    if (cmd.startsWith('plugin:')) return null;
    calls.push({ cmd, args: plain(args || {}) });
    const handler = handlers[cmd];
    if (!handler) {
      return Promise.reject({ code: 'MOCK_UNIMPLEMENTED', message: `mock shell has no handler for '${cmd}'` });
    }
    try {
      return handler(args || {});
    } catch (err) {
      return Promise.reject(typeof err === 'string' ? { code: 'MOCK_ERROR', message: err } : err);
    }
  }

  window.__TAURI_INTERNALS__ = {
    metadata: {
      currentWindow: { label: 'main' },
      currentWebview: { windowLabel: 'main', label: 'main' },
    },
    transformCallback: cbRegister,
    unregisterCallback: (id) => callbacks.delete(id),
    runCallback,
    callbacks,
    convertFileSrc: (path, protocol = 'asset') => `${protocol}://localhost/${encodeURIComponent(path)}`,
    invoke: (cmd, args = {}) => {
      const outcome = dispatch(cmd, args);
      return outcome && typeof outcome.then === 'function' ? outcome : Promise.resolve(outcome);
    },
    ipc: () => {},
    postMessage: () => {},
  };
  window.__TAURI_EVENT_PLUGIN_INTERNALS__ = {
    unregisterListener: (_event, id) => callbacks.delete(id),
  };
  // The bridge checks `isTauriRuntime()` via `'__TAURI_INTERNALS__' in window`,
  // and @tauri-apps/api's isTauri() checks this global.
  window.isTauri = true;

  window.__YAET_MOCK__ = {
    config,
    calls,
    seedMasterKey(key) {
      config.masterKey = key;
      config.keyringUnlocked = true;
      config.masterKeyExists = true;
    },
    seedSettings(settings) {
      config.settings = settings;
    },
    emit(event, payload) {
      emitEvent(event, payload);
    },
  };
})();
