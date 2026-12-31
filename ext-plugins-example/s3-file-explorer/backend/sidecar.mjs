#!/usr/bin/env node
/**
 * YAET v2 external plugin sidecar: S3 / S3-compatible file explorer.
 *
 * Protocol: line-delimited JSON on stdin/stdout (see https://github.com/invince/YAET-v2/wiki/Plugin-SDK).
 * No external npm dependencies (uses Node built-ins + SigV4 signing).
 */
import crypto from 'node:crypto';
import readline from 'node:readline';

const SESSIONS = new Map();
let SECRETS = [];

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

function log(level, text) {
  send({ t: 'log', level, parts: [text] });
}

function resolveAuth(data) {
  if (data?.authType === 'secret' && data?.secretId) {
    const secret = SECRETS.find((s) => s?.id === data.secretId);
    if (secret) {
      return {
        accessKeyId: secret.login || secret.username || '',
        secretAccessKey: secret.password || '',
      };
    }
  }
  return {
    accessKeyId: data?.accessKeyId || data?.username || '',
    secretAccessKey: data?.secretAccessKey || data?.password || '',
  };
}

function encodeRfc3986(str) {
  return encodeURIComponent(str).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function encodePath(path) {
  return path.split('/').map((seg) => encodeRfc3986(seg)).join('/');
}

function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function hmac(key, data, enc) {
  return crypto.createHmac('sha256', key).update(data).digest(enc);
}

function getSignatureKey(secretKey, dateStamp, region, service) {
  const kDate = hmac('AWS4' + secretKey, dateStamp);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, service);
  return hmac(kService, 'aws4_request');
}

function buildQuery(params) {
  return Object.keys(params)
    .sort()
    .map((k) => `${encodeRfc3986(k)}=${encodeRfc3986(String(params[k]))}`)
    .join('&');
}

function parseXmlTags(xml, tag) {
  const out = [];
  const re = new RegExp(`<${tag}>([\\s\\S]*?)<\\/${tag}>`, 'g');
  let m;
  while ((m = re.exec(xml))) out.push(m[1]);
  return out;
}

function parseXmlTag(xml, tag) {
  const m = xml.match(new RegExp(`<${tag}>([\\s\\S]*?)<\\/${tag}>`));
  return m ? m[1] : '';
}

class S3Session {
  constructor(config) {
    this.bucket = (config.bucket || '').trim();
    if (!this.bucket) throw new Error('S3 bucket name is required');
    const auth = resolveAuth(config);
    this.accessKeyId = auth.accessKeyId;
    this.secretAccessKey = auth.secretAccessKey;
    if (!this.accessKeyId || !this.secretAccessKey) {
      throw new Error('S3 credentials (accessKeyId / secretAccessKey) are required');
    }
    this.region = (config.region || 'us-east-1').trim() || 'us-east-1';
    this.forcePathStyle = config.forcePathStyle !== false;
    const ep = (config.endpoint || '').trim().replace(/\/+$/, '');
    this.endpoint = ep;
  }

  _endpointForKey(key) {
    const encodedKey = encodePath(key);
    if (this.endpoint) {
      const base = this.endpoint;
      if (this.forcePathStyle) {
        return { url: `${base}/${encodeRfc3986(this.bucket)}/${encodedKey}`.replace(/\/$/, ''), host: new URL(base).host };
      }
      const u = new URL(base);
      return { url: `${u.protocol}//${this.bucket}.${u.host}/${encodedKey}`.replace(/\/$/, ''), host: `${this.bucket}.${u.host}` };
    }
    if (this.forcePathStyle) {
      const host = `s3.${this.region}.amazonaws.com`;
      return { url: `https://${host}/${encodeRfc3986(this.bucket)}/${encodedKey}`.replace(/\/$/, ''), host };
    }
    const host = `${this.bucket}.s3.${this.region}.amazonaws.com`;
    return { url: `https://${host}/${encodedKey}`.replace(/\/$/, ''), host };
  }

  async _request(method, key, { query = {}, body = Buffer.alloc(0), headers = {} } = {}) {
    const { url: baseUrl, host } = this._endpointForKey(key);
    const qs = buildQuery(query);
    const url = qs ? `${baseUrl}?${qs}` : baseUrl;
    const now = new Date();
    const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
    const dateStamp = amzDate.slice(0, 8);
    const payloadHash = sha256Hex(body);
    const hdrs = {
      host,
      'x-amz-date': amzDate,
      'x-amz-content-sha256': payloadHash,
      ...headers,
    };
    const signedHeaderKeys = Object.keys(hdrs).map((k) => k.toLowerCase()).sort();
    const canonicalHeaders = signedHeaderKeys.map((k) => {
      const orig = Object.keys(hdrs).find((h) => h.toLowerCase() === k);
      return `${k}:${String(hdrs[orig]).trim().replace(/\s+/g, ' ')}\n`;
    }).join('');
    const signedHeaders = signedHeaderKeys.join(';');
    // canonical query string must be sorted
    const canonicalQuery = qs;
    const canonicalUri = new URL(baseUrl).pathname || '/';
    const canonicalRequest = [method, canonicalUri, canonicalQuery, canonicalHeaders, signedHeaders, payloadHash].join('\n');
    const algorithm = 'AWS4-HMAC-SHA256';
    const credentialScope = `${dateStamp}/${this.region}/s3/aws4_request`;
    const stringToSign = [algorithm, amzDate, credentialScope, sha256Hex(canonicalRequest)].join('\n');
    const signingKey = getSignatureKey(this.secretAccessKey, dateStamp, this.region, 's3');
    const signature = hmac(signingKey, stringToSign, 'hex');
    const authorization = `${algorithm} Credential=${this.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

    const res = await fetch(url, {
      method,
      headers: { ...hdrs, Authorization: authorization },
      body: ['GET', 'HEAD'].includes(method) ? undefined : body,
    });
    const buf = Buffer.from(await res.arrayBuffer());
    if (!res.ok) {
      const text = buf.toString('utf8');
      const msg = parseXmlTag(text, 'Message') || text.slice(0, 300) || res.statusText;
      throw new Error(`S3 ${method} ${key || '/'} failed (${res.status}): ${msg}`);
    }
    return { status: res.status, body: buf, headers: res.headers };
  }

  _toPrefix(remotePath) {
    if (!remotePath || remotePath === '/') return '';
    return remotePath.replace(/^\/+|\/+$/g, '') + '/';
  }

  async list(path) {
    const prefix = this._toPrefix(path);
    const { body } = await this._request('GET', '', { query: { 'list-type': '2', prefix, delimiter: '/', 'max-keys': '1000' } });
    const xml = body.toString('utf8');
    const files = [];
    for (const block of parseXmlTags(xml, 'CommonPrefixes')) {
      const p = parseXmlTag(block, 'Prefix').replace(prefix, '').replace(/\/$/, '');
      if (p) files.push({ name: p, type: 'folder', isFile: false, size: 0, dateModified: '' });
    }
    for (const block of parseXmlTags(xml, 'Contents')) {
      const key = parseXmlTag(block, 'Key');
      if (key === prefix && key.endsWith('/')) continue;
      const name = key.replace(prefix, '');
      if (name && !name.includes('/')) {
        const size = parseInt(parseXmlTag(block, 'Size') || '0', 10) || 0;
        const lm = parseXmlTag(block, 'LastModified');
        files.push({ name, type: 'file', isFile: true, size, dateModified: lm || '' });
      }
    }
    return files;
  }

  async read(path) {
    const key = String(path || '').replace(/^\//, '');
    const { body } = await this._request('GET', key);
    return body;
  }

  async write(path, data) {
    const key = String(path || '').replace(/^\//, '');
    await this._request('PUT', key, { body: data, headers: { 'content-length': String(data.length) } });
  }

  async delete(path) {
    const key = String(path || '').replace(/^\//, '');
    await this._request('DELETE', key);
  }

  async rename(oldPath, newPath) {
    const src = String(oldPath || '').replace(/^\//, '');
    const dst = String(newPath || '').replace(/^\//, '');
    // copy then delete
    const copySource = `/${encodeRfc3986(this.bucket)}/${encodePath(src)}`;
    await this._request('PUT', dst, { headers: { 'x-amz-copy-source': copySource, 'content-length': '0' }, body: Buffer.alloc(0) });
    await this._request('DELETE', src);
  }
}

async function handleCall(channel, data) {
  switch (channel) {
    case 'session.fe.s3.register': {
      const sessionId = data?.id;
      if (!sessionId) throw new Error('session id is required');
      SESSIONS.set(sessionId, new S3Session(data?.config || {}));
      return { ok: true };
    }
    case 'fe.list.s3': {
      const session = SESSIONS.get(data?.sessionId);
      if (!session) throw new Error('S3 session not found');
      return await session.list(data?.path || '/');
    }
    case 'fe.read.s3': {
      const session = SESSIONS.get(data?.sessionId);
      if (!session) throw new Error('S3 session not found');
      const buf = await session.read(data?.path || '/');
      return buf.toString('base64');
    }
    case 'fe.write.s3': {
      const session = SESSIONS.get(data?.sessionId);
      if (!session) throw new Error('S3 session not found');
      const raw = Buffer.from(data?.content || '', 'base64');
      await session.write(data?.path || '/', raw);
      return { ok: true };
    }
    case 'fe.delete.s3': {
      const session = SESSIONS.get(data?.sessionId);
      if (!session) throw new Error('S3 session not found');
      await session.delete(data?.path || '/');
      return { ok: true };
    }
    case 'fe.rename.s3': {
      const session = SESSIONS.get(data?.sessionId);
      if (!session) throw new Error('S3 session not found');
      await session.rename(data?.oldPath || '/', data?.newPath || '/');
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
      // request secrets before declaring ready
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
      continue;
    }
    // ignore unknown messages
  }
}

main().catch((err) => {
  try { send({ t: 'fatal', error: { code: 'PLUGIN_RUNTIME_START_FAILED', message: String(err?.message || err) } }); } catch {}
  process.exit(1);
});
