import { Channel, invoke } from '@tauri-apps/api/core';

/**
 * M0 bridge between the Angular renderer and the Rust/Tauri shell.
 *
 * Two surfaces share one implementation:
 *  - `window.yaet`      typed API for new v2 code
 *  - `window.electronAPI` v1-compatible shape so components copied from v1 can
 *    be migrated incrementally. Channels are allowlisted like the old preload;
 *    channels not yet ported reject loudly instead of pretending to work.
 */

export interface AppInfo {
  name: string;
  version: string;
  platform: string;
  arch: string;
  configDir: string;
  apiPort: number;
}

export type PtyEvent =
  | { type: 'data'; data: string }
  | { type: 'exit'; code: number | null }
  | { type: 'error'; message: string };

export interface PtyOpenRequest {
  id: string;
  cols: number;
  rows: number;
  exec?: string | null;
  cwd?: string | null;
}

export interface ElectronApi {
  platform: string;
  apiPort: number;
  apiBaseUrl: string;
  send(channel: string, data?: unknown): void;
  invoke(channel: string, data?: unknown): Promise<unknown>;
  on(channel: string, callback: (event: { sender: null }, data: any) => void): void;
  removeAllListeners(channel: string): void;
  pluginRpc(request: unknown): Promise<unknown>;
  pluginRpcSend(request: unknown): void;
}

export interface YaetBridge {
  readonly isTauri: boolean;
  readonly info: AppInfo | null;
  readonly pty: {
    open(request: PtyOpenRequest, onEvent: (event: PtyEvent) => void): Promise<void>;
    write(id: string, data: string): Promise<void>;
    resize(id: string, cols: number, rows: number): Promise<void>;
    close(id: string): Promise<boolean>;
  };
  on(channel: string, callback: (event: { sender: null }, data: any) => void): () => void;
  electronAPI: ElectronApi;
}

declare global {
  interface Window {
    electronAPI: ElectronApi;
    yaet: YaetBridge;
  }
}

// Same core channel allowlists as v1 preload.js. Bundled plugin channels are
// added as plugins are ported in later milestones.
const CORE_SEND_CHANNELS = [
  'plugins.rpcSend',
  'log',
  'open-url',
  'session.open.terminal.local',
  'session.close.terminal.local',
  'session.open.terminal.winrm',
  'session.close.terminal.winrm',
  'terminal.input',
  'terminal.resize',
  'session.open.rd.rdp',
  'session.open.rd.spice',
  'session.disconnect.rd.vnc',
  'session.disconnect.rd.spice',
  'session.open.custom',
  'session.close.custom',
  'settings.save',
  'settings.reload',
  'profiles.save',
  'profiles.reload',
  'secrets.save',
  'secrets.reload',
  'cloud.save',
  'cloud.reload',
  'proxies.save',
  'proxies.reload',
  'tunnels.save',
  'tunnels.reload',
  'trigger-native-clipboard-paste',
  'check-for-updates',
  'ai.command-approved',
  'ai.command-rejected',
  'policy.approval-approved',
  'policy.approval-rejected',
  'ai.cancel-chat',
  'session.close.fe.webdav',
];

const CORE_INVOKE_CHANNELS = [
  'settings.get',
  'terminal.notify',
  'session.record.start',
  'session.record.stop',
  'session.record.status',
  'app.startup-error',
  'plugins.list',
  'plugins.getMergedManifest',
  'plugins.rpc',
  'plugins.getExternalDir',
  'plugins.readFrontend',
  'plugins.frameSession',
  'plugins.reloadExternal',
  'plugins.listExamples',
  'plugins.installExamples',
  'plugins.enable',
  'plugins.disable',
  'acp.send',
  'acp.fetch-models',
  'acp.close',
  'ai.fetch-models',
  'ai.send-chat',
  'ai.send-with-tools',
  'ai.send-chat-stream',
  'ai.read-context-file',
  'session.open.rd.vnc',
  'session.open.rd.spice',
  'session.fe.scp.register',
  'session.fe.ftp.register',
  'session.fe.samba.register',
  'session.fe.sftp.register',
  'session.fe.webdav.register',
  'fe.list.webdav',
  'fe.read.webdav',
  'fe.write.webdav',
  'fe.delete.webdav',
  'fe.rename.webdav',
  'masterkey.save',
  'masterkey.exists',
  'masterkey.match',
  'masterkey.change',
  'masterkey.delete',
  'crypto.encrypt',
  'crypto.decrypt',
  'cloud.upload',
  'cloud.download',
  'setting.backup',
  'setting.backup.restore',
  'local-file.save-temp',
  'local-file.open',
  'local-file.read',
  'local-file.watch',
  'local-file.unwatch',
  'get-api-token',
  'tunnels.list',
  'tunnels.start',
  'tunnels.stop',
  'tunnels.stop-all',
  'known-hosts.list',
  'known-hosts.add',
  'known-hosts.remove',
  'known-hosts.import',
  'cipher.status',
  'cipher.upgrade',
  'policy.get',
  'policy.set-builtin-decision',
  'policy.revoke-grant',
  'policy.revoke-grant-prefix',
];

const CORE_ON_CHANNELS = [
  'error',
  'terminal.output',
  'clipboard-paste',
  'local-file.changed',
  'settings.loaded',
  'profiles.loaded',
  'secrets.loaded',
  'cloud.loaded',
  'proxies.loaded',
  'tunnels.loaded',
  'masterkey-changed',
  'acp.chunk',
  'ai.tool-progress',
  'ai.command-pending',
  'policy.approval-pending',
  'policy.approval-approved',
  'policy.approval-rejected',
  'ai.web-chunk',
  'tunnels.status-changed',
];

type Listener = (event: { sender: null }, data: any) => void;

const listeners = new Map<string, Set<Listener>>();
const ptyChannels = new Map<string, Channel<PtyEvent>>();

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

function emit(channel: string, data: unknown): void {
  const set = listeners.get(channel);
  if (!set) return;
  for (const callback of [...set]) {
    try {
      callback({ sender: null }, data);
    } catch (err) {
      console.error(`[yaet bridge] listener for '${channel}' failed`, err);
    }
  }
}

export function base64ToBytes(data: string): Uint8Array {
  const binary = atob(data);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function detectPlatform(): string {
  if (typeof navigator === 'undefined') return 'unknown';
  const ua = navigator.userAgent.toLowerCase();
  if (ua.includes('win')) return 'win32';
  if (ua.includes('mac')) return 'darwin';
  if (ua.includes('linux')) return 'linux';
  return 'unknown';
}

const pty = {
  async open(
    request: PtyOpenRequest,
    onEvent: (event: PtyEvent) => void,
  ): Promise<void> {
    if (!isTauriRuntime()) {
      throw new Error('Local PTY is only available inside the Tauri runtime');
    }
    if (ptyChannels.has(request.id)) {
      throw new Error(`PTY session '${request.id}' is already open`);
    }
    const channel = new Channel<PtyEvent>();
    channel.onmessage = (message) => {
      if (message.type === 'exit') {
        ptyChannels.delete(request.id);
      }
      onEvent(message);
    };
    ptyChannels.set(request.id, channel);
    try {
      await invoke('pty_open', {
        id: request.id,
        cols: request.cols,
        rows: request.rows,
        exec: request.exec ?? null,
        cwd: request.cwd ?? null,
        onEvent: channel,
      });
    } catch (err) {
      ptyChannels.delete(request.id);
      throw err;
    }
  },

  async write(id: string, data: string): Promise<void> {
    await invoke('pty_write', { id, data });
  },

  async resize(id: string, cols: number, rows: number): Promise<void> {
    await invoke('pty_resize', { id, cols, rows });
  },

  async close(id: string): Promise<boolean> {
    ptyChannels.delete(id);
    return invoke<boolean>('pty_close', { id });
  },
};

function allow(channel: string, allowed: string[]): boolean {
  if (allowed.includes(channel)) return true;
  console.warn(`[yaet bridge] channel '${channel}' is not allowed`);
  return false;
}

function compatSend(channel: string, data?: unknown): void {
  if (!allow(channel, CORE_SEND_CHANNELS)) return;
  if (!isTauriRuntime()) {
    emit('error', { category: 'bridge', error: 'Tauri runtime is not available' });
    return;
  }
  const payload = (data ?? {}) as Record<string, any>;

  switch (channel) {
    case 'session.open.terminal.local': {
      const id = String(payload['id'] ?? '');
      if (!id) return;
      const decoder = new TextDecoder();
      void pty
        .open(
          {
            id,
            cols: Number(payload['cols']) || 80,
            rows: Number(payload['rows']) || 24,
            exec: payload['terminalExec'] ?? null,
            cwd: payload['cwd'] ?? null,
          },
          (event) => {
            if (event.type === 'data') {
              const text = decoder.decode(base64ToBytes(event.data), { stream: true });
              emit('terminal.output', { id, data: text });
            } else if (event.type === 'error') {
              emit('error', { category: 'local', id, error: event.message });
            } else if (event.type === 'exit') {
              emit('error', {
                category: 'local',
                id,
                error: `shell exited with code ${event.code ?? 'unknown'}`,
              });
            }
          },
        )
        .catch((err) => {
          emit('error', { category: 'local', id, error: String(err) });
        });
      break;
    }
    case 'terminal.input': {
      if (payload['id'] == null) return;
      void pty
        .write(String(payload['id']), String(payload['input'] ?? ''))
        .catch((err) => emit('error', { category: 'local', id: payload['id'], error: String(err) }));
      break;
    }
    case 'terminal.resize': {
      if (payload['id'] == null) return;
      void pty
        .resize(String(payload['id']), Number(payload['cols']) || 80, Number(payload['rows']) || 24)
        .catch((err) => emit('error', { category: 'local', id: payload['id'], error: String(err) }));
      break;
    }
    case 'session.close.terminal.local': {
      if (payload['id'] == null) return;
      void pty.close(String(payload['id'])).catch(() => undefined);
      break;
    }
    default:
      console.info(`[yaet bridge] send('${channel}') is not implemented yet`);
  }
}

async function compatInvoke(channel: string, data?: unknown): Promise<unknown> {
  if (!allow(channel, CORE_INVOKE_CHANNELS)) {
    throw new Error(`Invoke channel '${channel}' is not allowed`);
  }
  void data;
  throw new Error(`Invoke channel '${channel}' is not implemented in YAET v2 yet`);
}

function addListener(
  channel: string,
  callback: Listener,
  allowed: string[],
): () => void {
  if (!allow(channel, allowed)) return () => undefined;
  let set = listeners.get(channel);
  if (!set) {
    set = new Set();
    listeners.set(channel, set);
  }
  set.add(callback);
  return () => {
    set?.delete(callback);
  };
}

function removeAllListeners(channel: string): void {
  if (![...CORE_SEND_CHANNELS, ...CORE_ON_CHANNELS].includes(channel)) {
    console.warn(`[yaet bridge] removeAllListeners('${channel}') is not allowed`);
    return;
  }
  listeners.delete(channel);
}

export async function initTauriBridge(): Promise<YaetBridge> {
  let info: AppInfo | null = null;
  const inTauri = isTauriRuntime();
  if (inTauri) {
    try {
      info = await invoke<AppInfo>('app_info');
    } catch (err) {
      console.error('[yaet bridge] app_info failed', err);
    }
  }

  const apiPort = info?.apiPort ?? 13012;
  const electronAPI: ElectronApi = {
    platform: info?.platform ?? detectPlatform(),
    apiPort,
    apiBaseUrl: `http://localhost:${apiPort}/api`,
    send: compatSend,
    invoke: compatInvoke,
    on(channel, callback) {
      if (!allow(channel, CORE_ON_CHANNELS)) return;
      addListener(channel, callback, CORE_ON_CHANNELS);
    },
    removeAllListeners,
    pluginRpc() {
      return Promise.reject(new Error('plugins.rpc is not implemented in M0'));
    },
    pluginRpcSend() {
      console.info('[yaet bridge] pluginRpcSend is not implemented yet');
    },
  };

  const bridge: YaetBridge = {
    isTauri: inTauri,
    info,
    pty,
    on(channel, callback) {
      return addListener(channel, callback, CORE_ON_CHANNELS);
    },
    electronAPI,
  };

  window.electronAPI = electronAPI;
  window.yaet = bridge;
  return bridge;
}
