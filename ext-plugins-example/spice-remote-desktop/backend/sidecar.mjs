#!/usr/bin/env node
/**
 * YAET v2 external plugin sidecar: SPICE remote desktop.
 *
 * Provides a local WebSocket -> TCP (or TLS) proxy for the SPICE frontend.
 * Protocol: line-delimited JSON on stdin/stdout (https://github.com/invince/YAET-v2/wiki/Plugin-SDK).
 */
import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import http from 'node:http';
import readline from 'node:readline';

const SESSIONS = new Map(); // id -> { server, wssClients, tcp, port }
let SECRETS = [];

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}
function log(level, text) { send({ t: 'log', level, parts: [text] }); }
function emitEvent(channel, data) { send({ t: 'event', channel, data }); }

function wsAccept(key) {
  return crypto.createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11', 'binary')
    .digest('base64');
}

function encodeWsFrame(data, opcode = 0x2) {
  const payload = Buffer.isBuffer(data) ? data : Buffer.from(data);
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | opcode;
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

function decodeWsFrames(buffer) {
  const messages = [];
  let offset = 0;
  while (offset + 2 <= buffer.length) {
    const b0 = buffer[offset];
    const b1 = buffer[offset + 1];
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let len = b1 & 0x7f;
    let pos = offset + 2;
    if (len === 126) {
      if (pos + 2 > buffer.length) break;
      len = buffer.readUInt16BE(pos); pos += 2;
    } else if (len === 127) {
      if (pos + 8 > buffer.length) break;
      const big = buffer.readBigUInt64BE(pos);
      len = Number(big); pos += 8;
    }
    const maskLen = masked ? 4 : 0;
    if (pos + maskLen + len > buffer.length) break;
    let payload = buffer.slice(pos + maskLen, pos + maskLen + len);
    if (masked) {
      const mask = buffer.slice(pos, pos + 4);
      payload = Buffer.from(payload); // copy
      for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
    }
    messages.push({ opcode, payload });
    offset = pos + maskLen + len;
  }
  return { messages, rest: buffer.slice(offset) };
}

async function startProxy(id, { host, port, tls: useTls }) {
  if (SESSIONS.has(id)) {
    try { await stopProxy(id); } catch {}
  }
  const server = http.createServer((_, res) => { res.writeHead(426); res.end(); });
  const sockets = new Set();

  server.on('upgrade', (req, socket) => {
    const key = req.headers['sec-websocket-key'];
    if (!key) { socket.destroy(); return; }
    const accept = wsAccept(String(key));
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n` +
      '\r\n'
    );
    sockets.add(socket);
    log('info', `[spice] WS client connected for ${id}`);

    let tcpSocket = null;
    let messageBuffer = [];
    let wsBuf = Buffer.alloc(0);

    const flushBuffer = () => {
      if (!tcpSocket) return;
      for (const msg of messageBuffer) {
        try { tcpSocket.write(msg); } catch {}
      }
      messageBuffer = [];
    };

    const onConnect = () => {
      log('info', `[spice] TCP connected to ${host}:${port}`);
      flushBuffer();
      emitEvent('session.connect.rd.spice', { id });
    };

    try {
      if (useTls) {
        tcpSocket = tls.connect({ host, port: Number(port), rejectUnauthorized: false }, onConnect);
      } else {
        tcpSocket = net.createConnection(Number(port), host, onConnect);
      }
    } catch (err) {
      emitEvent('error', { category: 'spice', id, error: String(err?.message || err) });
      try { socket.destroy(); } catch {}
      return;
    }

    tcpSocket.on('data', (data) => {
      try { socket.write(encodeWsFrame(data, 0x2)); } catch {}
    });
    tcpSocket.on('close', () => {
      log('info', `[spice] TCP closed for ${id}`);
      try { socket.write(encodeWsFrame(Buffer.alloc(0), 0x8)); } catch {}
      try { socket.destroy(); } catch {}
      emitEvent('session.disconnect.rd.spice', { id });
    });
    tcpSocket.on('error', (err) => {
      emitEvent('error', { category: 'spice', id, error: String(err?.message || err) });
      try { socket.destroy(); } catch {}
    });

    socket.on('data', (chunk) => {
      wsBuf = Buffer.concat([wsBuf, chunk]);
      const { messages, rest } = decodeWsFrames(wsBuf);
      wsBuf = rest;
      for (const m of messages) {
        if (m.opcode === 0x8) { // close
          try { tcpSocket.end(); } catch {}
          try { socket.end(); } catch {}
          return;
        }
        if (m.opcode === 0x9) { // ping
          try { socket.write(encodeWsFrame(m.payload, 0xA)); } catch {}
          continue;
        }
        if (m.opcode === 0x2 || m.opcode === 0x1) {
          if (tcpSocket && !tcpSocket.connecting && tcpSocket.writable) {
            try { tcpSocket.write(m.payload); } catch {}
          } else {
            messageBuffer.push(m.payload);
          }
        }
      }
    });
    socket.on('close', () => { sockets.delete(socket); try { tcpSocket.end(); } catch {} });
    socket.on('error', (err) => { sockets.delete(socket); emitEvent('error', { category: 'spice', id, error: String(err?.message || err) }); try { tcpSocket.end(); } catch {} });
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });
  const addr = server.address();
  const proxyPort = typeof addr === 'object' && addr ? addr.port : 0;
  SESSIONS.set(id, { server, sockets, port: proxyPort });
  log('info', `[spice] WS proxy for ${id} on ws://127.0.0.1:${proxyPort}`);
  return proxyPort;
}

async function stopProxy(id) {
  const entry = SESSIONS.get(id);
  if (!entry) return;
  SESSIONS.delete(id);
  for (const s of entry.sockets || []) { try { s.destroy(); } catch {} }
  await new Promise((resolve) => {
    try { entry.server.close(() => resolve()); } catch { resolve(); }
  });
}

async function handleCall(channel, data) {
  switch (channel) {
    case 'session.open.rd.spice': {
      const id = data?.id;
      const host = data?.host;
      const port = data?.port || 5900;
      const useTls = !!data?.tls;
      if (!id) throw new Error('session id is required');
      if (!host) throw new Error('host is required');
      const proxyPort = await startProxy(id, { host, port, tls: useTls });
      return proxyPort;
    }
    case 'session.disconnect.rd.spice': {
      const id = data?.id;
      if (id) await stopProxy(id);
      return { ok: true };
    }
    default:
      throw Object.assign(new Error(`Unknown channel: ${channel}`), { code: 'PLUGIN_HANDLER_MISSING' });
  }
}

async function main() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let msg;
    try { msg = JSON.parse(trimmed); } catch { continue; }
    const kind = msg?.t;
    if (kind === 'init') {
      // No secrets needed for spice connect itself (password handled by frontend),
      // but follow the protocol pattern.
      send({ t: 'cap', id: 'init-secrets', cap: 'secrets.list', args: [] });
      continue;
    }
    if (kind === 'cap.result' && msg?.id === 'init-secrets') {
      const value = msg?.value || {};
      SECRETS = Array.isArray(value.secrets) ? value.secrets : [];
      send({ t: 'ready' });
      continue;
    }
    if (kind === 'call') {
      try {
        const value = await handleCall(msg?.channel, msg?.data || {});
        send({ t: 'call.result', id: msg?.id, ok: true, value });
      } catch (err) {
        const code = err?.code === 'PLUGIN_HANDLER_MISSING' ? 'PLUGIN_HANDLER_MISSING' : 'PLUGIN_CALL_FAILED';
        send({ t: 'call.result', id: msg?.id, ok: false, error: { code, message: String(err?.message || err) } });
      }
    }
  }
}

main().catch((err) => {
  try { send({ t: 'fatal', error: { code: 'PLUGIN_RUNTIME_START_FAILED', message: String(err?.message || err) } }); } catch {}
  process.exit(1);
});
