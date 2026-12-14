/**
 * Keyfold Chrome Extension — Origin Security, Homograph Defense, Base64,
 * Unbiased Web Crypto CSPRNG Generator & RFC 6238 TOTP.
 */

const EXACT_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/**
 * Validates both top-level tab URL and sender frame URL from Chrome's trusted sender metadata.
 *
 * Security invariants:
 * - Enforces HTTPS (permits HTTP strictly on `localhost` / `127.0.0.1` for local dev).
 * - Blocks cross-origin iframes (prevents invisible third-party iframe credential harvesting).
 * - Blocks Punycode (`xn--`) and non-ASCII IDN homograph phishing domains.
 * - Returns exact lowercase ASCII hostname only (zero fuzzy or wildcard matching).
 */
export function validateOriginAndDomain(tabUrl, frameUrl) {
  if (!tabUrl || typeof tabUrl !== 'string') {
    return { ok: false, reason: 'no_active_url', message: '当前标签页无有效网页地址' };
  }
  let top;
  try {
    top = new URL(tabUrl);
  } catch {
    return { ok: false, reason: 'invalid_url', message: '无法解析当前页面 URL' };
  }

  const host = top.hostname.toLowerCase();
  const isLoopback = host === 'localhost' || host === '127.0.0.1';
  if (top.protocol !== 'https:' && !(top.protocol === 'http:' && isLoopback)) {
    return {
      ok: false,
      reason: 'insecure_scheme',
      domain: host,
      message: '已禁止在非 HTTPS 明文连接上自动填充密码'
    };
  }

  if (frameUrl && typeof frameUrl === 'string') {
    try {
      const frame = new URL(frameUrl);
      if (frame.origin !== top.origin) {
        return {
          ok: false,
          reason: 'cross_origin_iframe',
          domain: host,
          message: '已阻断跨源 iframe 自动填充请求'
        };
      }
    } catch {
      return { ok: false, reason: 'invalid_frame_url', message: '无效的 iframe 来源' };
    }
  }

  const domainCheck = normalizeExactDomain(host);
  if (!domainCheck.ok) {
    return domainCheck;
  }

  return {
    ok: true,
    domain: domainCheck.domain,
    origin: top.origin,
    isLoopback
  };
}

export function normalizeExactDomain(input) {
  const clean = String(input || '').trim().toLowerCase();
  if (!clean || clean.length > 253) {
    return { ok: false, reason: 'invalid_domain', message: '无效域名格式' };
  }
  for (let i = 0; i < clean.length; i++) {
    if (clean.charCodeAt(i) > 127) {
      return {
        ok: false,
        reason: 'homograph_non_ascii',
        domain: clean,
        message: '检测到非 ASCII 同形字钓鱼域名，已阻断自动填充'
      };
    }
  }
  if (clean === 'localhost' || clean === '127.0.0.1') {
    return { ok: true, domain: clean };
  }
  const labels = clean.split('.');
  if (labels.length < 2) {
    return { ok: false, reason: 'invalid_domain', domain: clean, message: '需为完整域名（如 github.com）' };
  }
  for (const label of labels) {
    if (label.startsWith('xn--')) {
      return {
        ok: false,
        reason: 'homograph_punycode',
        domain: clean,
        message: '检测到 Punycode (xn--) 国际化同形字域名，已阻止自动填充'
      };
    }
    if (!EXACT_LABEL_RE.test(label)) {
      return { ok: false, reason: 'invalid_domain', domain: clean, message: '域名包含非法字符' };
    }
  }
  return { ok: true, domain: clean };
}

export function bytesToBase64(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = '';
  for (let i = 0; i < u8.length; i++) {
    bin += String.fromCharCode(u8[i]);
  }
  return btoa(bin);
}

export function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function randomBytes(n) {
  const out = new Uint8Array(n);
  crypto.getRandomValues(out);
  return out;
}

function uniformInt(maxExclusive) {
  if (maxExclusive <= 1) return 0;
  const range = 0x100000000;
  const limit = range - (range % maxExclusive);
  const buf = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % maxExclusive;
  }
}

const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const LOWER = 'abcdefghijkmnopqrstuvwxyz';
const DIGITS = '23456789';
const SYMBOLS = '!@#$%^&*-_=+?';

const WORDLIST = [
  'amber', 'anchor', 'apple', 'atlas', 'aurora', 'bamboo', 'beacon', 'breeze',
  'canyon', 'cedar', 'cinder', 'cipher', 'cobalt', 'compass', 'coral', 'crest',
  'delta', 'drift', 'ember', 'falcon', 'fjord', 'flint', 'forest', 'glacier',
  'granite', 'harbor', 'hazel', 'horizon', 'indigo', 'ivory', 'jasper', 'juniper',
  'kayak', 'lantern', 'laurel', 'linden', 'lotus', 'marble', 'meadow', 'meteor',
  'mistral', 'mosaic', 'nebula', 'nectar', 'oasis', 'obsidian', 'olive', 'opal',
  'orbit', 'orchid', 'osprey', 'pebble', 'phoenix', 'pine', 'prism', 'quartz',
  'quill', 'raven', 'redwood', 'ridge', 'river', 'saffron', 'sierra', 'silver',
  'solstice', 'spruce', 'summit', 'timber', 'topaz', 'trident', 'tundra', 'velvet',
  'verbena', 'voyager', 'walnut', 'willow', 'zenith', 'zephyr'
];

export function generateWebCryptoPassword({ mode = 'random', length = 22, includeSymbols = true, wordCount = 4 } = {}) {
  if (mode === 'passphrase') {
    const count = Math.min(10, Math.max(4, Number(wordCount) || 4));
    const parts = [];
    for (let i = 0; i < count; i++) {
      parts.push(WORDLIST[uniformInt(WORDLIST.length)]);
    }
    let digits = '';
    for (let i = 0; i < 4; i++) digits += String(uniformInt(10));
    const sym = SYMBOLS[uniformInt(SYMBOLS.length)];
    parts.push(digits + sym);
    return parts.join('-');
  }

  const len = Math.min(64, Math.max(12, Number(length) || 22));
  const pool = UPPER + LOWER + DIGITS + (includeSymbols ? SYMBOLS : '');
  const chars = [
    UPPER[uniformInt(UPPER.length)],
    LOWER[uniformInt(LOWER.length)],
    DIGITS[uniformInt(DIGITS.length)]
  ];
  if (includeSymbols) chars.push(SYMBOLS[uniformInt(SYMBOLS.length)]);
  while (chars.length < len) {
    chars.push(pool[uniformInt(pool.length)]);
  }
  // Fisher-Yates shuffle with unbiased CSPRNG
  for (let i = chars.length - 1; i > 0; i--) {
    const j = uniformInt(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  return chars.join('');
}

export function decodeBase32(input) {
  const cleaned = String(input || '').toUpperCase().replace(/[\s=-]/g, '');
  if (!cleaned) return null;
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const out = [];
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < cleaned.length; i++) {
    const val = alphabet.indexOf(cleaned[i]);
    if (val === -1) return null;
    buffer = (buffer << 5) | val;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((buffer >>> bits) & 0xff);
    }
  }
  if (out.length < 10 || out.length > 128) return null;
  return new Uint8Array(out);
}

export function encodeBase32(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (u8.length < 10 || u8.length > 128) return null;
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let out = '';
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < u8.length; i++) {
    buffer = (buffer << 8) | u8[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += alphabet[(buffer >>> bits) & 31];
    }
  }
  if (bits > 0) {
    out += alphabet[(buffer << (5 - bits)) & 31];
  }
  return out;
}

function readPbVarint(data, state) {
  let result = 0;
  let shift = 0;
  while (shift < 35 && state.pos < data.length) {
    const b = data[state.pos++];
    result |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) return result >>> 0;
    shift += 7;
  }
  return null;
}

function readPbBytes(data, state) {
  const len = readPbVarint(data, state);
  if (len === null || state.pos + len > data.length) return null;
  const slice = data.subarray(state.pos, state.pos + len);
  state.pos += len;
  return slice;
}

function splitOtpLabel(label) {
  const clean = String(label || '').trim();
  if (!clean) return { issuer: null, account: null };
  const idx = clean.indexOf(':');
  if (idx >= 0) {
    const iss = clean.slice(0, idx).trim();
    const acc = clean.slice(idx + 1).trim();
    return { issuer: iss || null, account: acc || null };
  }
  return { issuer: null, account: clean };
}

function parseGoogleMigrationUri(uri) {
  let url;
  try {
    url = new URL(uri);
  } catch {
    return null;
  }
  const dataParam = url.searchParams.get('data');
  if (!dataParam) return null;
  let payload;
  try {
    const norm = dataParam.replace(/-/g, '+').replace(/_/g, '/').replace(/\s/g, '');
    payload = base64ToBytes(norm);
  } catch {
    return null;
  }
  const st = { pos: 0 };
  while (st.pos < payload.length) {
    const tag = readPbVarint(payload, st);
    if (tag === null) break;
    const field = tag >>> 3;
    const wire = tag & 7;
    if (field === 1 && wire === 2) {
      const entry = readPbBytes(payload, st);
      if (!entry) break;
      const est = { pos: 0 };
      let secretRaw = null;
      let name = null;
      let issuer = null;
      let algorithm = 'SHA1';
      let digits = 6;
      let otpType = 2;
      while (est.pos < entry.length) {
        const etag = readPbVarint(entry, est);
        if (etag === null) break;
        const ef = etag >>> 3;
        const ew = etag & 7;
        if (ef === 1 && ew === 2) secretRaw = readPbBytes(entry, est);
        else if (ef === 2 && ew === 2) {
          const b = readPbBytes(entry, est);
          if (b) name = new TextDecoder().decode(b).trim() || null;
        } else if (ef === 3 && ew === 2) {
          const b = readPbBytes(entry, est);
          if (b) issuer = new TextDecoder().decode(b).trim() || null;
        } else if (ef === 4 && ew === 0) {
          const v = readPbVarint(entry, est);
          if (v === 2) algorithm = 'SHA256';
          else if (v !== 0 && v !== 1) return null;
        } else if (ef === 5 && ew === 0) {
          const v = readPbVarint(entry, est);
          if (v === 2) digits = 8;
        } else if (ef === 6 && ew === 0) {
          otpType = readPbVarint(entry, est) ?? 2;
        } else if (ew === 0) {
          readPbVarint(entry, est);
        } else if (ew === 2) {
          readPbBytes(entry, est);
        } else if (ew === 1) {
          est.pos += 8;
        } else if (ew === 5) {
          est.pos += 4;
        } else {
          break;
        }
      }
      if (otpType !== 1 && secretRaw) {
        const secret = encodeBase32(secretRaw);
        if (secret) {
          const lbl = splitOtpLabel(name);
          return { secret, issuer: issuer || lbl.issuer, account: lbl.account, algorithm, period: 30, digits };
        }
      }
    } else if (wire === 0) {
      readPbVarint(payload, st);
    } else if (wire === 2) {
      readPbBytes(payload, st);
    } else if (wire === 1) {
      st.pos += 8;
    } else if (wire === 5) {
      st.pos += 4;
    } else {
      break;
    }
  }
  return null;
}

/**
 * Parses an OTP secret from:
 * - `otpauth://totp/...` URI (standalone or embedded inside pasted text)
 * - `otpauth-migration://offline?data=...` (Google Authenticator export QR)
 * - Raw RFC 4648 Base32 secret (case-insensitive, spaces/hyphens allowed)
 */
export function parseOtpInput(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed || trimmed.length > 4096) return null;

  const otpauthMatch = trimmed.match(/otpauth:\/\/[^\s"'<>)\]]+/i);
  if (otpauthMatch) {
    const uri = otpauthMatch[0];
    if (!uri.toLowerCase().startsWith('otpauth://totp/')) return null;
    let parsed;
    try {
      parsed = new URL(uri);
    } catch {
      return null;
    }
    const rawSecret = parsed.searchParams.get('secret') || '';
    if (!decodeBase32(rawSecret)) return null;
    const secret = rawSecret.toUpperCase().replace(/[\s=-]/g, '');
    const algRaw = (parsed.searchParams.get('algorithm') || 'SHA1').toUpperCase();
    if (algRaw !== 'SHA1' && algRaw !== 'SHA-1' && algRaw !== 'SHA256' && algRaw !== 'SHA-256') return null;
    const algorithm = algRaw.includes('256') ? 'SHA256' : 'SHA1';
    const period = Number(parsed.searchParams.get('period') || 30);
    if (!Number.isInteger(period) || period < 1 || period > 300) return null;
    const digits = Number(parsed.searchParams.get('digits') || 6);
    if (digits !== 6 && digits !== 8) return null;

    const labelDecoded = decodeURIComponent(parsed.pathname.replace(/^\/+/, ''));
    const lbl = splitOtpLabel(labelDecoded);
    const qIssuer = (parsed.searchParams.get('issuer') || '').trim() || null;
    return { secret, issuer: qIssuer || lbl.issuer, account: lbl.account, algorithm, period, digits };
  }

  const migMatch = trimmed.match(/otpauth-migration:\/\/[^\s"'<>)\]]+/i);
  if (migMatch) {
    return parseGoogleMigrationUri(migMatch[0]);
  }

  if (!decodeBase32(trimmed)) return null;
  const secret = trimmed.toUpperCase().replace(/[\s=-]/g, '');
  return { secret, issuer: null, account: null, algorithm: 'SHA1', period: 30, digits: 6 };
}

export async function computeWebCryptoTotp(secretOrUri, nowUnixSecs = Math.floor(Date.now() / 1000), period = 30) {
  const parsed = parseOtpInput(secretOrUri);
  if (!parsed) return null;
  const keyBytes = decodeBase32(parsed.secret);
  if (!keyBytes) return null;
  const effPeriod = parsed.period || period;
  const hashName = parsed.algorithm === 'SHA256' ? 'SHA-256' : 'SHA-1';
  const counter = Math.floor(nowUnixSecs / effPeriod);
  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  view.setUint32(0, Math.floor(counter / 0x100000000), false);
  view.setUint32(4, counter >>> 0, false);

  const hmacKey = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: hashName },
    false,
    ['sign']
  );
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, counterBuf));
  const offset = sig[sig.length - 1] & 0x0f;
  const binary =
    ((sig[offset] & 0x7f) << 24) |
    ((sig[offset + 1] & 0xff) << 16) |
    ((sig[offset + 2] & 0xff) << 8) |
    (sig[offset + 3] & 0xff);
  const mod = parsed.digits === 8 ? 100_000_000 : 1_000_000;
  const digits = String(binary % mod).padStart(parsed.digits || 6, '0');
  const remaining = effPeriod - (nowUnixSecs % effPeriod);
  return { digits, remaining };
}

function defaultDbPort(engine) {
  const lower = String(engine || '').trim().toLowerCase();
  if (lower.includes('mysql') || lower.includes('maria')) return '3306';
  if (lower.includes('redis')) return '6379';
  if (lower.includes('mongo')) return '27017';
  return '5432';
}

function splitHostPort(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return { host: '', port: '' };
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx > 0) {
      const h = trimmed.slice(1, closeIdx);
      const after = trimmed.slice(closeIdx + 1);
      if (after.startsWith(':')) {
        const p = after.slice(1);
        if (/^\d{1,5}$/.test(p)) return { host: h, port: p };
      }
      return { host: h, port: '' };
    }
  }
  const colons = trimmed.split(':').length - 1;
  if (colons === 1) {
    const idx = trimmed.lastIndexOf(':');
    const h = trimmed.slice(0, idx).trim();
    const p = trimmed.slice(idx + 1).trim();
    if (/^\d{1,5}$/.test(p)) return { host: h, port: p };
  }
  return { host: trimmed, port: '' };
}

function safePercentDecode(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

export function formatServerAddress(meta = {}) {
  const h = String(meta?.host || '').trim();
  if (!h) return '';
  const p = String(meta?.port || '').trim();
  if (!p || p === '22') return h;
  return h.includes(':') && !h.startsWith('[') ? `[${h}]:${p}` : `${h}:${p}`;
}

export function parseServerAddress(baseMeta = {}, raw = '', currentUsername = '') {
  let resolvedUser = String(currentUsername || '').trim();
  let s = String(raw || '').trim();
  if (s.toLowerCase().startsWith('ssh://')) s = s.slice(6);
  const slashIdx = s.indexOf('/');
  if (slashIdx >= 0) s = s.slice(0, slashIdx);
  const atIdx = s.lastIndexOf('@');
  if (atIdx >= 0) {
    const u = s.slice(0, atIdx).trim();
    if (!resolvedUser && u) resolvedUser = u;
    s = s.slice(atIdx + 1);
  }
  const { host, port } = splitHostPort(s);
  return {
    meta: { ...baseMeta, host, port: host ? (port || '22') : '' },
    username: resolvedUser
  };
}

export function formatDatabaseAddress(meta = {}) {
  const h = String(meta?.host || '').trim();
  if (!h) return '';
  const p = String(meta?.port || '').trim();
  const db = String(meta?.databaseName || '').trim();
  const hostPart = p ? (h.includes(':') && !h.startsWith('[') ? `[${h}]:${p}` : `${h}:${p}`) : h;
  return db ? `${hostPart}/${db}` : hostPart;
}

export function parseDatabaseAddress(
  baseMeta = {},
  raw = '',
  selectedEngine = '',
  currentUsername = '',
  currentPassword = ''
) {
  const meta = { ...baseMeta };
  let engine = String(selectedEngine || '').trim() || String(meta.dbEngine || '').trim();
  let resolvedUser = String(currentUsername || '').trim();
  let resolvedPass = String(currentPassword || '');
  let s = String(raw || '').trim();

  const schemeIdx = s.indexOf('://');
  if (schemeIdx >= 0) {
    const scheme = s.slice(0, schemeIdx).toLowerCase();
    if (scheme.startsWith('postgres')) engine = 'PostgreSQL';
    else if (scheme.startsWith('mysql') || scheme.startsWith('maria')) engine = 'MySQL';
    else if (scheme.startsWith('redis')) {
      engine = 'Redis';
      if (scheme === 'rediss' && !meta.sslMode) meta.sslMode = 'require';
    } else if (scheme.startsWith('mongo')) engine = 'MongoDB';
    s = s.slice(schemeIdx + 3);
  }

  const qIdx = s.indexOf('?');
  if (qIdx >= 0) {
    const query = s.slice(qIdx + 1);
    s = s.slice(0, qIdx);
    for (const pair of query.split('&')) {
      const eq = pair.indexOf('=');
      if (eq <= 0) continue;
      const k = pair.slice(0, eq).toLowerCase();
      const v = safePercentDecode(pair.slice(eq + 1));
      if (k === 'sslmode' && v) meta.sslMode = v;
      else if ((k === 'ssl' || k === 'tls') && (v.toLowerCase() === 'true' || v === '1') && !meta.sslMode) {
        meta.sslMode = 'require';
      }
    }
  }

  let dbName = '';
  const slashIdx = s.indexOf('/');
  if (slashIdx >= 0) {
    dbName = s.slice(slashIdx + 1).trim().replace(/^\/+|\/+$/g, '');
    s = s.slice(0, slashIdx);
  }

  const atIdx = s.lastIndexOf('@');
  if (atIdx >= 0) {
    const userInfo = s.slice(0, atIdx);
    s = s.slice(atIdx + 1);
    const colonIdx = userInfo.indexOf(':');
    if (colonIdx >= 0) {
      const u = safePercentDecode(userInfo.slice(0, colonIdx));
      const pw = safePercentDecode(userInfo.slice(colonIdx + 1));
      if (!resolvedUser && u) resolvedUser = u;
      if (!resolvedPass && pw) resolvedPass = pw;
    } else {
      const u = safePercentDecode(userInfo);
      if (!resolvedUser && u) resolvedUser = u;
    }
  }

  const { host, port } = splitHostPort(s);
  if (!engine) {
    if (port === '3306') engine = 'MySQL';
    else if (port === '6379') engine = 'Redis';
    else if (port === '27017') engine = 'MongoDB';
    else if (port === '5432') engine = 'PostgreSQL';
  }
  meta.dbEngine = engine;
  meta.host = host;
  meta.port = !host ? '' : (port || (engine ? defaultDbPort(engine) : ''));
  meta.databaseName = dbName;
  return { meta, username: resolvedUser, password: resolvedPass };
}
