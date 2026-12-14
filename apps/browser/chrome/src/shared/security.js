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
  if (out.length < 10) return null;
  return new Uint8Array(out);
}

export async function computeWebCryptoTotp(base32Secret, nowUnixSecs = Math.floor(Date.now() / 1000), period = 30) {
  const keyBytes = decodeBase32(base32Secret);
  if (!keyBytes) return null;
  const counter = Math.floor(nowUnixSecs / period);
  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  view.setUint32(0, Math.floor(counter / 0x100000000), false);
  view.setUint32(4, counter >>> 0, false);

  const hmacKey = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-1' },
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
  const digits = String(binary % 1_000_000).padStart(6, '0');
  const remaining = period - (nowUnixSecs % period);
  return { digits, remaining };
}
