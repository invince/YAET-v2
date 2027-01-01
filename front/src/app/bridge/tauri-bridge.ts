import { Channel, invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import pluginManifest from '../../../plugins/generated-plugin-manifest.json';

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
  profileId?: string | null;
  profileName?: string | null;
  initPath?: string | null;
  initCmd?: string | null;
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

export interface SshTrustOnce {
  host?: string | null;
  port?: number | null;
  keyType: string;
  base64: string;
  sha256?: string | null;
}

export interface SshPtyOpenRequest extends PtyOpenRequest {
  profileId?: string | null;
  profileName?: string | null;
  initPath?: string | null;
  initCmd?: string | null;
  trustOnce?: SshTrustOnce | null;
}

export interface TelnetPtyOpenRequest extends PtyOpenRequest {
  profileId?: string | null;
  profileName?: string | null;
}

export interface SerialPtyOpenRequest extends PtyOpenRequest {
  profileId?: string | null;
  profileName?: string | null;
}

export interface WinrmPtyOpenRequest extends PtyOpenRequest {
  profileId?: string | null;
  profileName?: string | null;
}

export interface SshProfileInfo {
  id: string;
  name: string;
  host: string;
  port: number;
  username: string;
}

export interface YaetBridge {
  readonly isTauri: boolean;
  readonly info: AppInfo | null;
  readonly pty: {
    open(request: PtyOpenRequest, onEvent: (event: PtyEvent) => void): Promise<void>;
    openSsh(request: SshPtyOpenRequest, onEvent: (event: PtyEvent) => void): Promise<void>;
    openTelnet(request: TelnetPtyOpenRequest, onEvent: (event: PtyEvent) => void): Promise<void>;
    openSerial(request: SerialPtyOpenRequest, onEvent: (event: PtyEvent) => void): Promise<void>;
    openWinrm(request: WinrmPtyOpenRequest, onEvent: (event: PtyEvent) => void): Promise<void>;
    write(id: string, data: string): Promise<void>;
    resize(id: string, cols: number, rows: number): Promise<void>;
    close(id: string): Promise<boolean>;
  };
  listSshProfiles(): Promise<SshProfileInfo[]>;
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
  'desktop.close-to-tray',
  'desktop.show-window',
  'desktop.hide-window',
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
  'v1-import.preview',
  'v1-import.run',
  'cipher.status',
  'cipher.upgrade',
  'policy.get',
  'policy.set-builtin-decision',
  'policy.revoke-grant',
  'policy.revoke-grant-prefix',
  'file-explorer.op',
  'file-explorer.upload',
  'file-explorer.download',
  'file-explorer.close',
  'file-explorer.register',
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

// v1 preload merged the bundled plugins' declared channels into its
// allowlists. Do the same from the generated manifest so ported plugin
// frontends (SSH, SCP, SFTP, RDP, ...) can use window.electronAPI.
type ChannelSide = 'send' | 'invoke' | 'on';
function bundledPluginChannels(side: ChannelSide): string[] {
  const out = new Set<string>();
  const plugins = ((pluginManifest as any)?.plugins ?? {}) as Record<string, any>;
  for (const plugin of Object.values(plugins)) {
    const channels = plugin?.ipcChannels || plugin?.ipc || {};
    for (const ch of channels?.[side] ?? []) {
      if (typeof ch === 'string') out.add(ch);
    }
  }
  return [...out];
}
for (const ch of bundledPluginChannels('send')) {
  if (!CORE_SEND_CHANNELS.includes(ch)) CORE_SEND_CHANNELS.push(ch);
}
for (const ch of bundledPluginChannels('invoke')) {
  if (!CORE_INVOKE_CHANNELS.includes(ch)) CORE_INVOKE_CHANNELS.push(ch);
}
for (const ch of bundledPluginChannels('on')) {
  if (!CORE_ON_CHANNELS.includes(ch)) CORE_ON_CHANNELS.push(ch);
}

type Listener = (event: { sender: null }, data: any) => void;

const listeners = new Map<string, Set<Listener>>();
const ptyChannels = new Map<string, Channel<PtyEvent>>();

// Tauri event names reject dots; the Rust side maps channel names the same way.
function tauriEventName(channel: string): string {
  return `yaet://${channel.replace(/\./g, '_')}`;
}
// Last host-key prompt per session, so a "connect once" retry can be matched
// to the exact host/port/key the user just reviewed.
const hostKeyPrompts = new Map<string, any>();
// The renderer sends resize/input immediately after session.open, before the
// async Tauri pty_open/ssh_pty_open invoke has registered the session in Rust.
// Hold those operations until the open settles instead of surfacing a
// spurious "pty session not found" snackbar.
const ptyOpenPromises = new Map<string, Promise<void>>();
/**
 * Local-pty ids closed on purpose by `session.close.terminal.local`. Closing the
 * tab kills the shell, so its exit status (commonly 1 / SIGTERM) must not be
 * reported as an error popup — v1 only reported `error` when the pty failed to
 * open, never on exit.
 */
const locallyClosedPtys = new Set<string>();

async function runAfterPtyOpen(id: string, op: () => Promise<void>): Promise<void> {
  const opening = ptyOpenPromises.get(id);
  if (opening) {
    try { await opening; } catch { return; }
  }
  try {
    await op();
  } catch (err) {
    const message = String(err);
    // A close/exit race is expected; not worth an error notification.
    if (message.includes('not found')) return;
    throw err;
  }
}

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

async function openPtyChannel(
  command: 'pty_open' | 'ssh_pty_open' | 'telnet_pty_open' | 'serial_pty_open' | 'winrm_pty_open',
  request: PtyOpenRequest | SshPtyOpenRequest | TelnetPtyOpenRequest | SerialPtyOpenRequest,
  onEvent: (event: PtyEvent) => void,
): Promise<void> {
  if (!isTauriRuntime()) {
    throw new Error('PTY is only available inside the Tauri runtime');
  }
  if (ptyChannels.has(request.id)) {
    throw new Error(`PTY session '${request.id}' is already open`);
  }
  const channel = new Channel<PtyEvent>();
  channel.onmessage = (message) => {
    if (message.type === 'exit') {
      ptyChannels.delete(request.id);
      ptyOpenPromises.delete(request.id);
    }
    onEvent(message);
  };
  ptyChannels.set(request.id, channel);
  const opening = invoke(command, {
    ...request,
    onEvent: channel,
  }).then(() => undefined);
  ptyOpenPromises.set(request.id, opening);
  void opening.catch(() => undefined);
  try {
    await opening;
  } catch (err) {
    ptyChannels.delete(request.id);
    ptyOpenPromises.delete(request.id);
    throw err;
  }
  // Keep the settled promise until close/exit: the renderer queues resize for
  // up to 2s after open and later waiters still need to observe that the Rust
  // session registration completed.
}

const pty = {
  async open(request: PtyOpenRequest, onEvent: (event: PtyEvent) => void): Promise<void> {
    await openPtyChannel('pty_open', request, onEvent);
  },
  async openSsh(request: SshPtyOpenRequest, onEvent: (event: PtyEvent) => void): Promise<void> {
    const pending = request.trustOnce && !request.trustOnce.host
      ? hostKeyPrompts.get(request.id)
      : null;
    const trustOnce = request.trustOnce
      ? {
          ...request.trustOnce,
          host: request.trustOnce.host ?? pending?.host ?? null,
          port: request.trustOnce.port ?? pending?.port ?? null,
        }
      : null;
    await openPtyChannel('ssh_pty_open', { ...request, trustOnce }, onEvent);
  },
  async openTelnet(request: TelnetPtyOpenRequest, onEvent: (event: PtyEvent) => void): Promise<void> {
    await openPtyChannel('telnet_pty_open', request, onEvent);
  },
  async openSerial(request: SerialPtyOpenRequest, onEvent: (event: PtyEvent) => void): Promise<void> {
    await openPtyChannel('serial_pty_open', request, onEvent);
  },
  async openWinrm(request: WinrmPtyOpenRequest, onEvent: (event: PtyEvent) => void): Promise<void> {
    await openPtyChannel('winrm_pty_open', request, onEvent);
  },

  async write(id: string, data: string): Promise<void> {
    await invoke('pty_write', { id, data });
  },

  async resize(id: string, cols: number, rows: number): Promise<void> {
    await invoke('pty_resize', { id, cols, rows });
  },

  async close(id: string): Promise<boolean> {
    ptyChannels.delete(id);
    ptyOpenPromises.delete(id);
    return invoke<boolean>('pty_close', { id });
  },
};

function allow(channel: string, allowed: string[]): boolean {
  if (allowed.includes(channel)) return true;
  console.warn(`[yaet bridge] channel '${channel}' is not allowed`);
  return false;
}

function asBridgeError(err: unknown): { code?: string; message: string; details?: any } {
  let value: any = err;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed.startsWith('{')) {
      try { value = JSON.parse(trimmed); } catch { /* plain message */ }
    }
  }
  if (value && typeof value === 'object') {
    const details = value.details ?? null;
    return {
      code: typeof value.code === 'string' ? value.code : undefined,
      message: typeof value.message === 'string' ? value.message : String(err),
      details,
    };
  }
  const message = String(err);
  const codeMatch = message.match(/\b(HOST_KEY_UNKNOWN|HOST_KEY_CHANGED)\b/);
  return { code: codeMatch?.[1], message };
}

function openSshCompat(payload: Record<string, any>): void {
  const id = String(payload['id'] ?? '');
  if (!id) return;
  const decoder = new TextDecoder();
  const config = (payload['config'] ?? {}) as Record<string, any>;
  const request: SshPtyOpenRequest = {
    id,
    cols: Number(payload['cols']) || 80,
    rows: Number(payload['rows']) || 24,
    profileId: payload['profileId'] ?? config['profileId'] ?? null,
    profileName: payload['profileName'] ?? config['profileName'] ?? null,
    initPath: payload['initPath'] ?? config['initPath'] ?? null,
    initCmd: payload['initCmd'] ?? config['initCmd'] ?? null,
    trustOnce: payload['trustOnce'] ?? null,
  };
  void pty
    .openSsh(request, (event) => {
      if (event.type === 'data') {
        const text = decoder.decode(base64ToBytes(event.data), { stream: true });
        emit('terminal.output', { id, data: text });
      } else if (event.type === 'error') {
        emit('error', { category: 'ssh', id, error: event.message });
      } else if (event.type === 'exit') {
        hostKeyPrompts.delete(id);
        emit('session.disconnect.terminal.ssh', { id, error: false });
      }
    })
    .then(() => {
      hostKeyPrompts.delete(id);
    })
    .catch((err) => {
      const info = asBridgeError(err);
      const details = info.details;
      if ((info.code === 'HOST_KEY_UNKNOWN' || info.code === 'HOST_KEY_CHANGED') && details) {
        const prompt = {
          id,
          status: details.status ?? (info.code === 'HOST_KEY_CHANGED' ? 'CHANGED' : 'UNKNOWN'),
          leg: details.leg ?? 'target',
          host: details.host ?? '',
          port: details.port ?? 22,
          keyType: details.keyType ?? details.key_type ?? '',
          base64: details.base64 ?? '',
          sha256: details.sha256 ?? '',
          md5: details.md5 ?? '',
          randomart: details.randomart ?? '',
        };
        hostKeyPrompts.set(id, prompt);
        emit('ssh.hostkey.prompt', prompt);
        return;
      }
      hostKeyPrompts.delete(id);
      emit('error', {
        category: 'ssh',
        id,
        error: info.message,
        ...(info.code ? { code: info.code } : {}),
      });
    });
}

function openTelnetCompat(payload: Record<string, any>): void {
  const id = String(payload['id'] ?? '');
  if (!id) return;
  const decoder = new TextDecoder();
  const config = (payload['config'] ?? {}) as Record<string, any>;
  const request: TelnetPtyOpenRequest = {
    id,
    cols: Number(payload['cols']) || 80,
    rows: Number(payload['rows']) || 24,
    profileId: payload['profileId'] ?? config['profileId'] ?? null,
    profileName: payload['profileName'] ?? config['profileName'] ?? null,
  };
  let hadError = false;
  void pty
    .openTelnet(request, (event) => {
      if (event.type === 'data') {
        const text = decoder.decode(base64ToBytes(event.data), { stream: true });
        emit('terminal.output', { id, data: text });
      } else if (event.type === 'error') {
        hadError = true;
        emit('error', { category: 'telnet', id, error: event.message });
      } else if (event.type === 'exit') {
        emit('session.disconnect.terminal.telnet', { id, error: hadError });
      }
    })
    .catch((err) => {
      const info = asBridgeError(err);
      emit('error', {
        category: 'telnet',
        id,
        error: info.message,
        ...(info.code ? { code: info.code } : {}),
      });
    });
}

function openWinrmCompat(payload: Record<string, any>): void {
  const id = String(payload['id'] ?? '');
  if (!id) return;
  const decoder = new TextDecoder();
  const config = (payload['config'] ?? {}) as Record<string, any>;
  const request: WinrmPtyOpenRequest = {
    id,
    cols: Number(payload['cols']) || 80,
    rows: Number(payload['rows']) || 24,
    profileId: payload['profileId'] ?? config['profileId'] ?? null,
    profileName: payload['profileName'] ?? config['profileName'] ?? null,
  };
  let hadError = false;
  void pty
    .openWinrm(request, (event) => {
      if (event.type === 'data') {
        const text = decoder.decode(base64ToBytes(event.data), { stream: true });
        emit('terminal.output', { id, data: text });
      } else if (event.type === 'error') {
        hadError = true;
        emit('error', { category: 'winrm', id, error: event.message });
      } else if (event.type === 'exit') {
        emit('session.disconnect.terminal.winrm', { id, error: hadError });
      }
    })
    .catch((err) => {
      const info = asBridgeError(err);
      emit('error', {
        category: 'winrm',
        id,
        error: info.message,
        ...(info.code ? { code: info.code } : {}),
      });
    });
}

function openSerialCompat(payload: Record<string, any>): void {
  const id = String(payload['id'] ?? '');
  if (!id) return;
  const decoder = new TextDecoder();
  const config = (payload['config'] ?? {}) as Record<string, any>;
  const request: SerialPtyOpenRequest = {
    id,
    cols: Number(payload['cols']) || 80,
    rows: Number(payload['rows']) || 24,
    profileId: payload['profileId'] ?? config['profileId'] ?? null,
    profileName: payload['profileName'] ?? config['profileName'] ?? null,
  };
  let hadError = false;
  void pty
    .openSerial(request, (event) => {
      if (event.type === 'data') {
        const text = decoder.decode(base64ToBytes(event.data), { stream: true });
        emit('terminal.output', { id, data: text });
      } else if (event.type === 'error') {
        hadError = true;
        emit('error', { category: 'serial', id, error: event.message });
      } else if (event.type === 'exit') {
        emit('session.disconnect.terminal.serial', { id, error: hadError || (event.code ?? 0) !== 0 });
      }
    })
    .catch((err) => {
      const info = asBridgeError(err);
      emit('error', {
        category: 'serial',
        id,
        error: info.message,
        ...(info.code ? { code: info.code } : {}),
      });
      emit('session.disconnect.terminal.serial', { id, error: true });
    });
}

function compatSend(channel: string, data?: unknown): void {
  if (!allow(channel, CORE_SEND_CHANNELS)) return;
  // Never bounce a log message into the generic error listener: that listener
  // logs its own errors and would recurse before the runtime check below.
  if (channel === 'log') return;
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
              // Closing the tab kills the shell, and a shell can also exit on
              // its own (`exit`, Ctrl-D). Neither is an error worth a modal —
              // emit the disconnect channel like ssh/telnet/serial do.
              const userClosed = locallyClosedPtys.delete(id);
              emit('session.disconnect.terminal.local', {
                id,
                error: !userClosed && (event.code ?? 0) !== 0,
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
      const id = String(payload['id']);
      void runAfterPtyOpen(id, () => pty.write(id, String(payload['input'] ?? '')));
      break;
    }
    case 'terminal.resize': {
      if (payload['id'] == null) return;
      const id = String(payload['id']);
      const cols = Number(payload['cols']) || 80;
      const rows = Number(payload['rows']) || 24;
      void runAfterPtyOpen(id, () => pty.resize(id, cols, rows))
        .catch((err) => emit('error', { category: 'local', id, error: String(err) }));
      break;
    }
    case 'session.close.terminal.local': {
      if (payload['id'] == null) return;
      const id = String(payload['id']);
      locallyClosedPtys.add(id);
      // Drop the marker if no exit event arrives (close of an already gone pty).
      setTimeout(() => locallyClosedPtys.delete(id), 15000);
      void pty.close(id).catch(() => undefined);
      break;
    }
    case 'session.open.terminal.ssh': {
      openSshCompat(payload);
      break;
    }
    case 'session.close.terminal.ssh': {
      if (payload['id'] == null) return;
      const id = String(payload['id']);
      hostKeyPrompts.delete(id);
      void pty.close(id).catch(() => undefined);
      break;
    }
    case 'session.open.terminal.telnet': {
      openTelnetCompat(payload);
      break;
    }
    case 'session.close.terminal.telnet': {
      if (payload['id'] == null) return;
      void pty.close(String(payload['id'])).catch(() => undefined);
      break;
    }
    case 'session.open.terminal.winrm': {
      openWinrmCompat(payload);
      break;
    }
    case 'session.close.terminal.winrm': {
      if (payload['id'] == null) return;
      void pty.close(String(payload['id'])).catch(() => undefined);
      break;
    }
    case 'session.disconnect.rd.vnc': {
      const id = String(payload?.['id'] ?? payload ?? '');
      if (!id) return;
      void invoke('vnc_close', { id }).catch(() => undefined);
      break;
    }
    case 'session.disconnect.rd.rdp': {
      const id = String(payload?.['id'] ?? payload ?? '');
      if (!id) return;
      void invoke('rdp_close', { id }).catch(() => undefined);
      break;
    }
    case 'plugins.rpcSend': {
      void invoke('plugins_rpc_send', { request: payload }).catch((err) => {
        console.warn('[yaet bridge] plugins_rpc_send failed', err);
      });
      break;
    }
    case 'session.open.terminal.serial': {
      openSerialCompat(payload);
      break;
    }
    case 'session.close.terminal.serial': {
      if (payload['id'] == null) return;
      void pty.close(String(payload['id'])).catch(() => undefined);
      break;
    }
    case 'settings.reload':
    case 'profiles.reload':
    case 'secrets.reload':
    case 'cloud.reload':
    case 'proxies.reload':
    case 'tunnels.reload': {
      const name = channel.split('.')[0];
      void reloadConfig(name);
      break;
    }
    case 'settings.save':
    case 'profiles.save':
    case 'secrets.save':
    case 'cloud.save':
    case 'proxies.save':
    case 'tunnels.save': {
      const name = channel.split('.')[0];
      const value = payload['data'] ?? payload;
      void invoke('config_save', { name, data: value })
        .then(() => {
          // v1 reloads secrets and proxies from main after saving them.
          if (name === 'secrets' || name === 'proxies') {
            void reloadConfig(name);
          }
        })
        .catch((err) => {
          console.warn(`[yaet bridge] ${channel} failed`, err);
          emit('error', { category: name, error: String(err) });
        });
      break;
    }
    case 'desktop.close-to-tray':
      void invoke('desktop_set_close_to_tray', { enabled: Boolean((payload as any)?.['enabled']) }).catch(() => undefined);
      return;
    case 'desktop.show-window':
      void invoke('desktop_show_window').catch(() => undefined);
      return;
    case 'desktop.hide-window':
      void invoke('desktop_hide_window').catch(() => undefined);
      return;
    case 'check-for-updates':
      void invoke('check_for_updates')
        .then((result: any) => emit('updater.checked', result))
        .catch((err) => emit('error', { category: 'updater', error: String(err) }));
      return;
    case 'open-url': {
      const url = String(payload['url'] ?? '');
      if (url) void invoke('open_native_url', { url }).catch(() => undefined);
      break;
    }
    case 'policy.approval-approved':
    case 'policy.approval-rejected': {
      const requestId = String(payload['requestId'] ?? '');
      if (!requestId) return;
      void invoke('tunnels_resolve_approval', {
        requestId,
        approved: channel === 'policy.approval-approved',
        trustSource: Boolean(payload['trustSource']),
      }).catch(() => undefined);
      break;
    }
    case 'log':
      return; // noisy, ignore for now
    default:
      console.info(`[yaet bridge] send('${channel}') is not implemented yet`);
  }
}

async function compatInvoke(channel: string, data?: unknown): Promise<unknown> {
  if (!allow(channel, CORE_INVOKE_CHANNELS)) {
    throw new Error(`Invoke channel '${channel}' is not allowed`);
  }
  const payload = (data ?? {}) as any;
  switch (channel) {
    case 'terminal.notify':
      return await invoke('terminal_notify', { payload: payload ?? {} });
    case 'desktop.close-to-tray':
      return await invoke('desktop_set_close_to_tray', { enabled: Boolean(payload?.enabled) });
    case 'desktop.show-window':
      return await invoke('desktop_show_window');
    case 'desktop.hide-window':
      return await invoke('desktop_hide_window');
    case 'cloud.upload':
      return await invoke('cloud_upload', { data: payload, strategy: payload?.['strategy'] });
    case 'cloud.download':
      return await invoke('cloud_download', { data: payload, strategy: payload?.['strategy'] });
    case 'setting.backup':
      return await invoke('setting_backup', { items: Array.from((payload?.['items'] ?? []) as string[]) });
    case 'setting.backup.restore':
      return await invoke('setting_backup_restore');
    case 'serial.list-ports':
      return await invoke('serial_list_ports');
    case 'masterkey.exists':
      return await invoke<boolean>('masterkey_exists');
    case 'masterkey.save': {
      const key = String(payload?.password ?? payload?.key ?? payload ?? '');
      const result = await invoke('masterkey_save', { key });
      emit('masterkey-changed', null);
      return result;
    }
    case 'masterkey.match':
      return await invoke<boolean>('masterkey_match', { key: String(payload?.password ?? payload?.key ?? payload ?? '') });
    case 'masterkey.delete': {
      const result = await invoke('masterkey_delete');
      emit('masterkey-changed', null);
      return result;
    }
    case 'masterkey.change': {
      const result = await invoke<{ ok: boolean; reason?: string }>('masterkey_change', {
        oldPassword: String(payload?.oldPassword ?? ''),
        newPassword: String(payload?.newPassword ?? ''),
      });
      if (result?.ok) emit('masterkey-changed', null);
      return result;
    }
    case 'session.record.start':
      return await invoke('session_record_start', {
        id: String(payload?.id ?? ''),
        cols: payload?.cols == null ? null : Number(payload.cols),
        rows: payload?.rows == null ? null : Number(payload.rows),
        title: payload?.title == null ? null : String(payload.title),
      });
    case 'session.record.stop':
      return await invoke('session_record_stop', { id: String(payload?.id ?? '') });
    case 'session.record.status':
      return await invoke('session_record_status', { id: String(payload?.id ?? '') });
    case 'session.metrics.ssh':
      return await invoke('ssh_metrics', { id: String(payload?.id ?? '') });
    case 'session.fe.scp.register':
    case 'session.fe.sftp.register': {
      const id = String(payload?.id ?? '');
      const profileId = String(payload?.profileId ?? payload?.config?.profileId ?? '');
      if (!id || !profileId) throw new Error('file explorer registration requires id and profileId');
      try {
        await invoke('file_explorer_register', {
          id,
          profileId,
          trustOnce: payload?.trustOnce ?? null,
        });
      } catch (err) {
        const info = asBridgeError(err);
        const details = info.details;
        if ((info.code === 'HOST_KEY_UNKNOWN' || info.code === 'HOST_KEY_CHANGED') && details) {
          const prompt = {
            id,
            status: details.status ?? (info.code === 'HOST_KEY_CHANGED' ? 'CHANGED' : 'UNKNOWN'),
            leg: details.leg ?? 'target',
            host: details.host ?? '',
            port: details.port ?? 22,
            keyType: details.keyType ?? details.key_type ?? '',
            base64: details.base64 ?? '',
            sha256: details.sha256 ?? '',
            md5: details.md5 ?? '',
            randomart: details.randomart ?? '',
          };
          hostKeyPrompts.set(id, prompt);
          emit('ssh.hostkey.prompt', prompt);
        }
        throw err;
      }
      hostKeyPrompts.delete(id);
      return null;
    }
    case 'session.fe.ftp.register': {
      const id = String(payload?.id ?? '');
      const profileId = String(payload?.profileId ?? '');
      if (!id || !profileId) throw new Error('FTP file explorer registration requires id and profileId');
      await invoke('file_explorer_register_ftp', { id, profileId });
      return null;
    }
    case 'session.fe.samba.register': {
      const id = String(payload?.id ?? '');
      const profileId = String(payload?.profileId ?? '');
      if (!id || !profileId) throw new Error('Samba file explorer registration requires id and profileId');
      await invoke('file_explorer_register_samba', { id, profileId });
      return null;
    }

    case 'session.open.rd.vnc': {
      const id = String(payload?.id ?? '');
      const host = String(payload?.host ?? '');
      const port = Number(payload?.port ?? 5900);
      if (!id || !host) throw new Error('VNC open requires id and host');
      return await invoke('vnc_open', { id, host, port });
    }

    case 'session.open.rd.rdp.wasm': {
      const id = String(payload?.id ?? '');
      const host = String(payload?.host ?? '');
      const port = Number(payload?.port ?? 3389);
      if (!id || !host) throw new Error('RDP open requires id and host');
      return await invoke('rdp_open', { id, host, port });
    }
    case 'file-explorer.op':
      return await invoke('file_explorer_op', {
        id: String(payload?.id ?? ''),
        action: String(payload?.action ?? 'read'),
        path: String(payload?.path ?? '/'),
        targetPath: payload?.targetPath ?? null,
        name: payload?.name ?? null,
        newName: payload?.newName ?? null,
        names: payload?.names ?? null,
        items: payload?.items ?? payload?.data ?? null,
        searchString: payload?.searchString ?? null,
        caseSensitive: Boolean(payload?.caseSensitive),
        showHiddenItems: Boolean(payload?.showHiddenItems),
      });
    case 'file-explorer.upload':
      return await invoke('file_explorer_upload', {
        id: String(payload?.id ?? ''),
        path: String(payload?.path ?? '/'),
        filename: String(payload?.filename ?? ''),
        dataBase64: String(payload?.dataBase64 ?? ''),
        overwrite: Boolean(payload?.overwrite),
      });
    case 'file-explorer.download':
      return await invoke('file_explorer_download', {
        id: String(payload?.id ?? ''),
        path: String(payload?.path ?? '/'),
        names: Array.isArray(payload?.names) ? payload.names.map(String) : [],
      });
    case 'file-explorer.close':
      return await invoke('file_explorer_close', { id: String(payload?.id ?? '') });
    case 'tunnels.list':
      return await invoke('tunnels_list');
    case 'tunnels.start':
      return await invoke('tunnels_start', { tunnelId: String(payload?.tunnelId ?? '') });
    case 'tunnels.stop':
      return await invoke('tunnels_stop', { tunnelId: String(payload?.tunnelId ?? '') });
    case 'tunnels.stop-all':
      return await invoke('tunnels_stop_all');
    case 'known-hosts.import':
      return await invoke('known_hosts_import');
    case 'v1-import.preview':
      return await invoke('v1_import_preview');
    case 'v1-import.run':
      return await invoke('v1_import_run');
    case 'get-api-token':
      return await invoke<string>('get_api_token');
    case 'local-file.save-temp': {
      const buffer = payload?.buffer;
      let bytes: number[] = [];
      if (buffer instanceof ArrayBuffer) {
        bytes = Array.from(new Uint8Array(buffer));
      } else if (ArrayBuffer.isView(buffer)) {
        bytes = Array.from(new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength));
      } else if (Array.isArray(buffer)) {
        bytes = buffer;
      }
      return await invoke('local_file_save_temp', {
        filename: String(payload?.filename ?? ''),
        buffer: bytes,
        folder: payload?.folder == null ? null : String(payload.folder),
      });
    }
    case 'local-file.open':
      return await invoke('local_file_open', {
        filePath: typeof payload === 'string' ? payload : String(payload?.filePath ?? payload ?? ''),
      });
    case 'local-file.read':
      return await invoke('local_file_read', {
        filePath: typeof payload === 'string' ? payload : String(payload?.filePath ?? payload ?? ''),
      });
    case 'local-file.watch':
      return await invoke('local_file_watch', {
        filePath: typeof payload === 'string' ? payload : String(payload?.filePath ?? payload ?? ''),
      });
    case 'local-file.unwatch':
      return await invoke('local_file_unwatch', {
        filePath: typeof payload === 'string' ? payload : String(payload?.filePath ?? payload ?? ''),
      });
    case 'crypto.encrypt':
      return await invoke<string>('crypto_encrypt', { plaintext: String(payload ?? '') });
    case 'crypto.decrypt':
      return await invoke<string>('crypto_decrypt', { ciphertext: String(payload ?? '') });
    case 'settings.get':
    case 'settings.reload':
      return await invoke('config_get', { name: 'settings' });
    case 'profiles.reload':
      return await invoke('config_get', { name: 'profiles' });
    case 'secrets.reload':
      return await invoke('config_get', { name: 'secrets' });
    case 'cloud.reload':
      return await invoke('config_get', { name: 'cloud' });
    case 'proxies.reload':
      return await invoke('config_get', { name: 'proxies' });
    case 'tunnels.reload':
      return await invoke('config_get', { name: 'tunnels' });
    case 'known-hosts.list':
      return await invoke('known_hosts_list');
    case 'known-hosts.add':
      return await invoke('known_hosts_add', {
        host: String(payload?.host ?? ''),
        port: payload?.port == null ? null : Number(payload.port),
        keyType: String(payload?.keyType ?? payload?.key_type ?? ''),
        base64: String(payload?.base64 ?? ''),
      });
    case 'known-hosts.remove':
      return await invoke('known_hosts_remove', {
        host: payload?.host ?? null,
        port: payload?.port == null ? null : Number(payload.port),
        keyType: payload?.keyType ?? payload?.key_type ?? null,
      });
    case 'policy.get':
      return { rules: [], grants: [] };
    case 'cipher.status':
      return { current: 2, files: [], legacy: [] };
    case 'app.startup-error':
      return null;
    case 'plugins.getMergedManifest':
      return await invoke('plugins_get_merged_manifest');
    case 'plugins.list':
      return await invoke('plugins_list');
    case 'plugins.getExternalDir':
      return await invoke('plugins_get_external_dir');
    case 'plugins.readFrontend':
      return await invoke('plugins_read_frontend', { pluginId: String(payload ?? '') });
    case 'plugins.frameSession':
      return await invoke('plugins_frame_session', { pluginId: String(payload ?? '') });
    case 'plugins.reloadExternal':
      return await invoke('plugins_reload_external');
    case 'plugins.enable':
      return await invoke('plugins_enable', { pluginId: String(payload ?? '') });
    case 'plugins.disable':
      return await invoke('plugins_disable', { pluginId: String(payload ?? '') });
    case 'plugins.listExamples':
      return await invoke('plugins_list_examples');
    case 'plugins.installExamples':
      return await invoke('plugins_install_examples', { ids: Array.isArray(payload) ? payload.map(String) : [] });
    case 'plugins.rpc':
      return await invoke('plugins_rpc', { request: payload });
    default:
      console.info(`[yaet bridge] invoke('${channel}') not implemented`, data);
      return null;
  }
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

function configLoadedEvent(name: string): string {
  return `${name}.loaded`;
}

function reloadConfig(name: string): Promise<void> {
  return invoke('config_get', { name })
    .then((value) => {
      emit(configLoadedEvent(name), value);
    })
    .catch((err) => {
      console.warn(`[yaet bridge] ${name}.reload failed`, err);
      emit('error', { category: name, error: String(err) });
      // Keep the UI responsive: null means "nothing stored / blank config".
      emit(configLoadedEvent(name), null);
    });
}

/**
 * v1 Electron main pushed every `*.loaded` event once at did-finish-load.
 * Call this after the Angular app has bootstrapped so all stores have
 * registered their listeners.
 */
export async function loadInitialConfigs(): Promise<void> {
  if (!isTauriRuntime()) return;
  const names = ['settings', 'profiles', 'secrets', 'cloud', 'proxies', 'tunnels'];
  for (const name of names) {
    await reloadConfig(name);
  }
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
    pluginRpc(request) {
      return invoke('plugins_rpc', { request });
    },
    pluginRpcSend(request) {
      void invoke('plugins_rpc_send', { request }).catch((err) => {
        console.warn('[yaet bridge] plugins_rpc_send failed', err);
      });
    },
  };

  const bridge: YaetBridge = {
    isTauri: inTauri,
    info,
    pty,
    async listSshProfiles(): Promise<SshProfileInfo[]> {
      if (!inTauri) return [];
      return await invoke<SshProfileInfo[]>('profiles_list_ssh');
    },
    on(channel, callback) {
      return addListener(channel, callback, CORE_ON_CHANNELS);
    },
    electronAPI,
  };

  window.electronAPI = electronAPI;
  window.yaet = bridge;

  if (inTauri) {
    for (const channel of CORE_ON_CHANNELS) {
      const eventName = tauriEventName(channel);
      void listen(eventName, (event) => {
        emit(channel, (event as any).payload);
      }).catch((err) => {
        console.warn(`[yaet bridge] failed to listen for ${eventName}`, err);
      });
    }
  }
  return bridge;
}
