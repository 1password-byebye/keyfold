/**
 * Zero-Plaintext Browser-Local Encrypted Vault (Web Crypto PBKDF2-SHA-256 600k + AES-256-GCM).
 *
 * Legacy browser format, opened only for an explicit read-only import.
 * The writer is retained for compatibility fixtures, never used for live logins.
 */

import {
  base64ToBytes,
  bytesToBase64,
  computeWebCryptoTotp,
  domainsMatchRank,
  generateWebCryptoPassword,
  normalizeDomains,
  normalizeExactDomain,
  randomBytes,
  registrableDomain,
  suggestPlatformName
} from './security.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const STORAGE_KEY = 'keyfold_local_encrypted_vault_v1';
const PBKDF2_ITERATIONS = 600_000;
const VALID_KINDS = new Set(['login', 'apiCredential', 'server', 'database', 'secureNote']);

function normalizeItemKind(kind) {
  const k = String(kind || '').trim();
  return VALID_KINDS.has(k) ? k : 'login';
}

function sanitizeDevMeta(raw, includeSecrets = true) {
  const out = {};
  if (!raw || typeof raw !== 'object') return out;
  for (const [k, v] of Object.entries(raw)) {
    if (!includeSecrets && k === 'sshPrivateKey') continue;
    if (typeof v === 'string' && v.trim() !== '') {
      out[k] = v;
    }
  }
  return out;
}

function computeSubtitle(item) {
  const kind = normalizeItemKind(item.itemKind);
  const m = item.devMeta || {};
  switch (kind) {
    case 'apiCredential': {
      const parts = [m.provider || '', item.username || ''].map((s) => s.trim()).filter(Boolean);
      return parts.length ? parts.join(' · ') : 'API / AK-SK 密钥';
    }
    case 'server': {
      const host = (m.host || item.domain || '').trim();
      const port = (m.port || '22').trim() || '22';
      return item.username ? `${item.username}@${host}:${port}` : `${host}:${port}`;
    }
    case 'database': {
      const eng = (m.dbEngine || 'DB').trim() || 'DB';
      const host = (m.host || '').trim();
      const db = (m.databaseName || '').trim();
      return db ? `${eng} · ${host}/${db}` : `${eng} · ${host}`;
    }
    case 'secureNote': {
      const fmt = (m.noteFormat || 'text').trim().toUpperCase();
      return `加密笔记 (${fmt})`;
    }
    default:
      return item.username || '';
  }
}

async function deriveWrappingKey(masterPassword, salt) {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    encoder.encode(masterPassword.normalize('NFC')),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function importRootKey(raw32) {
  return crypto.subtle.importKey('raw', raw32, { name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt'
  ]);
}

function makeHexId(prefix, byteLen = 16) {
  const bytes = randomBytes(byteLen);
  return (
    prefix +
    Array.from(bytes)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
  );
}

export class LocalEncryptedVault {
  constructor(storageAdapter) {
    this._storage = storageAdapter;
    this._activeProfileId = null;
    this._rootKey = null;
    this._items = [];
  }

  async _loadStore() {
    const raw = await this._storage.get(STORAGE_KEY);
    if (raw && Array.isArray(raw.profiles) && typeof raw.spaces === 'object') {
      return raw;
    }
    return { profiles: [], spaces: {} };
  }

  async _saveStore(store) {
    await this._storage.set(STORAGE_KEY, store);
  }

  isUnlocked() {
    return this._rootKey !== null;
  }

  lock() {
    this._rootKey = null;
    this._items = [];
  }

  async status() {
    const store = await this._loadStore();
    if (!this._activeProfileId && store.profiles.length > 0) {
      this._activeProfileId = store.profiles[0].id;
    }
    return {
      locked: !this.isUnlocked(),
      activeIdentityId: this._activeProfileId,
      identities: store.profiles.map((p) => ({
        id: p.id,
        displayName: p.displayName,
        glyph: p.glyph,
        spaceId: p.spaceId,
        keyGeneration: 1
      })),
      itemCount: this._items.length
    };
  }

  // Read-only legacy import. Never send the old wrapping password to the desktop.
  async copyToDesktop({ identityId, masterPassword }, save) {
    let copied = 0;
    let skipped = 0;
    try {
      await this.unlock({ identityId, masterPassword });
      const store = await this._loadStore();
      const profile = store.profiles.find((p) => p.id === identityId);
      const total = Object.keys(store.spaces[profile.spaceId] || {}).length;
      for (const item of this._items) {
        try {
          await save(item);
          copied++;
        } catch (e) {
          if (e.message === 'duplicate') skipped++;
          if (['identity_changed', 'vault_locked', 'approval_required'].includes(e.message)) break;
        }
      }
      return { copied, skipped, failed: total - copied - skipped };
    } finally {
      this.lock();
    }
  }

  async createIdentity({ displayName, glyph = 'user', masterPassword }) {
    const name = String(displayName || '').trim();
    if (!name || !masterPassword) throw new Error('empty_name_or_password');
    const store = await this._loadStore();
    if (store.profiles.some((p) => p.displayName === name)) {
      throw new Error('duplicate_identity_name');
    }

    this.lock();
    const id = makeHexId('id_', 12);
    const spaceId = makeHexId('sp_', 16);
    const salt = randomBytes(16);
    const iv = randomBytes(12);
    const rawRoot = randomBytes(32);

    const wrapKey = await deriveWrappingKey(masterPassword, salt);
    const aad = encoder.encode(`KFBW1|${spaceId}|1`);
    const wrappedRoot = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
        wrapKey,
        rawRoot
      )
    );

    const profile = {
      id,
      displayName: name,
      glyph,
      spaceId,
      saltB64: bytesToBase64(salt),
      ivB64: bytesToBase64(iv),
      wrappedRootB64: bytesToBase64(wrappedRoot)
    };
    store.profiles.push(profile);
    store.spaces[spaceId] = {};
    await this._saveStore(store);

    this._rootKey = await importRootKey(rawRoot);
    rawRoot.fill(0);
    this._activeProfileId = id;
    this._items = [];

    return {
      profile: { id, displayName: name, glyph, spaceId, keyGeneration: 1 }
    };
  }

  async unlock({ identityId, masterPassword }) {
    if (!masterPassword) throw new Error('empty_password');
    const store = await this._loadStore();
    const targetId = identityId || this._activeProfileId || store.profiles[0]?.id;
    const profile = store.profiles.find((p) => p.id === targetId);
    if (!profile) throw new Error('identity_not_found');

    this.lock();
    const salt = base64ToBytes(profile.saltB64);
    const iv = base64ToBytes(profile.ivB64);
    const wrapped = base64ToBytes(profile.wrappedRootB64);
    const wrapKey = await deriveWrappingKey(masterPassword, salt);
    const aad = encoder.encode(`KFBW1|${profile.spaceId}|1`);

    let rawRoot;
    try {
      rawRoot = new Uint8Array(
        await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
          wrapKey,
          wrapped
        )
      );
    } catch {
      throw new Error('auth_failed');
    }

    const rootKey = await importRootKey(rawRoot);
    rawRoot.fill(0);

    // Decrypt all sealed items in this identity's isolated space
    const spaceMap = store.spaces[profile.spaceId] || {};
    const items = [];
    for (const [itemId, sealed] of Object.entries(spaceMap)) {
      try {
        const recIv = base64ToBytes(sealed.ivB64);
        const recCt = base64ToBytes(sealed.ctB64);
        const recAad = encoder.encode(`KFBR1|${profile.spaceId}|${itemId}`);
        const pt = new Uint8Array(
          await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: recIv, additionalData: recAad, tagLength: 128 },
            rootKey,
            recCt
          )
        );
        const parsed = JSON.parse(decoder.decode(pt));
        parsed.itemKind = normalizeItemKind(parsed.itemKind);
        parsed.devMeta = sanitizeDevMeta(parsed.devMeta, true);
        items.push(parsed);
        pt.fill(0);
      } catch {
        // Ignore corrupted entries fail-closed
      }
    }
    items.sort((a, b) => (b.updatedAtMs || 0) - (a.updatedAtMs || 0));

    this._rootKey = rootKey;
    this._activeProfileId = profile.id;
    this._items = items;

    return {
      unlocked: true,
      profile: {
        id: profile.id,
        displayName: profile.displayName,
        glyph: profile.glyph,
        spaceId: profile.spaceId,
        keyGeneration: 1
      },
      itemCount: items.length
    };
  }

  queryDomain(domain) {
    if (!this.isUnlocked()) throw new Error('vault_locked');
    const check = normalizeExactDomain(domain);
    if (!check.ok) throw new Error(check.reason);
    const getDomains = (i) => (Array.isArray(i.domains) ? i.domains : (i.domain ? [i.domain] : []));
    const scored = this._items
      .filter((i) => normalizeItemKind(i.itemKind) === 'login')
      .map((i) => ({ i, rank: domainsMatchRank(getDomains(i), check.domain) }))
      .filter((x) => x.rank !== null)
      .sort((a, b) => b.rank - a.rank);
    const accounts = scored.map(({ i }, idx) => {
      const doms = getDomains(i);
      return {
        id: i.id,
        itemKind: 'login',
        title: i.title,
        domain: doms[0] || '',
        domains: doms,
        username: i.username,
        subtitle: computeSubtitle(i),
        devMeta: {},
        hasPassword: Boolean(i.password),
        hasTotp: Boolean(i.totpSecret && i.totpSecret.trim()),
        isDefault: idx === 0,
        updatedAtMs: i.updatedAtMs || 0
      };
    });
    return { domain: check.domain, accounts };
  }

  listItems(query = '', itemKind = '') {
    if (!this.isUnlocked()) throw new Error('vault_locked');
    const q = String(query || '').trim().toLowerCase();
    const kf = String(itemKind || '').trim();
    const getDomains = (i) => (Array.isArray(i.domains) ? i.domains : (i.domain ? [i.domain] : []));
    const items = this._items
      .filter((i) => !kf || kf === 'all' || normalizeItemKind(i.itemKind) === kf)
      .filter((i) => {
        if (!q) return true;
        const sub = computeSubtitle(i).toLowerCase();
        const metaMatch = Object.entries(i.devMeta || {})
          .filter(([k]) => k !== 'sshPrivateKey')
          .some(([, v]) => String(v || '').toLowerCase().includes(q));
        return (
          (i.title || '').toLowerCase().includes(q) ||
          getDomains(i).some((d) => d.toLowerCase().includes(q)) ||
          (i.username || '').toLowerCase().includes(q) ||
          sub.includes(q) ||
          metaMatch ||
          (normalizeItemKind(i.itemKind) === 'secureNote' && (i.notes || '').toLowerCase().includes(q))
        );
      })
      .map((i) => {
        const doms = getDomains(i);
        return {
          id: i.id,
          itemKind: normalizeItemKind(i.itemKind),
          title: i.title,
          domain: doms[0] || '',
          domains: doms,
          username: i.username || '',
          subtitle: computeSubtitle(i),
          devMeta: sanitizeDevMeta(i.devMeta, false),
          hasPassword: Boolean(i.password),
          hasTotp: Boolean(i.totpSecret && i.totpSecret.trim()),
          updatedAtMs: i.updatedAtMs || 0
        };
      });
    return { items };
  }

  async getCredentials(itemId, expectedDomain = null) {
    if (!this.isUnlocked()) throw new Error('vault_locked');
    const item = this._items.find((i) => i.id === itemId);
    if (!item) throw new Error('item_not_found');
    const kind = normalizeItemKind(item.itemKind);
    const doms = Array.isArray(item.domains) ? item.domains : (item.domain ? [item.domain] : []);
    if (expectedDomain) {
      const check = normalizeExactDomain(expectedDomain);
      if (!check.ok || kind !== 'login' || domainsMatchRank(doms, check.domain) === null) {
        throw new Error('domain_mismatch_blocked');
      }
    }
    let totpCode = null;
    let totpRemaining = 0;
    if (item.totpSecret && item.totpSecret.trim()) {
      const t = await computeWebCryptoTotp(item.totpSecret.trim());
      if (t) {
        totpCode = t.digits;
        totpRemaining = t.remaining;
      }
    }
    return {
      id: item.id,
      itemKind: kind,
      title: item.title,
      domain: doms[0] || '',
      domains: doms,
      username: item.username || '',
      password: item.password || '',
      notes: item.notes || '',
      devMeta: sanitizeDevMeta(item.devMeta, true),
      totpCode,
      totpRemaining,
      hasTotp: Boolean(item.totpSecret && item.totpSecret.trim())
    };
  }

  checkCapture({ domain, username, password }) {
    if (!this.isUnlocked()) throw new Error('vault_locked');
    const check = normalizeExactDomain(domain);
    if (!check.ok) throw new Error(check.reason);
    const user = String(username || '').trim();
    if (!user || !password) return { action: 'ignore' };
    const getDomains = (i) => (Array.isArray(i.domains) ? i.domains : (i.domain ? [i.domain] : []));
    const existing = this._items.find(
      (i) => normalizeItemKind(i.itemKind) === 'login' && domainsMatchRank(getDomains(i), check.domain) !== null && i.username === user
    );
    if (existing) {
      if (existing.password === password) return { action: 'unchanged' };
      return {
        action: 'update',
        existingId: existing.id,
        title: existing.title,
        domain: check.domain
      };
    }
    return { action: 'new', domain: check.domain };
  }

  async saveItem({
    existingId,
    itemKind = 'login',
    title,
    domain = '',
    domains = null,
    username = '',
    password = '',
    notes = '',
    totpSecret = '',
    devMeta = {}
  }) {
    if (!this.isUnlocked()) throw new Error('vault_locked');
    const existingById = existingId ? this._items.find((i) => i.id === existingId) : null;
    const kind = normalizeItemKind(itemKind || existingById?.itemKind);
    const cleanTitle = String(title || '').trim();
    const cleanUser = String(username || '').trim();
    const cleanNotes = String(notes || '');
    const cleanMeta = sanitizeDevMeta(devMeta, true);
    const rawDomains = Array.isArray(domains) ? domains : (domain ? [domain] : []);
    let cleanDomains = [];

    if (kind === 'login') {
      const parsed = normalizeDomains(rawDomains);
      if (parsed === null) throw new Error('invalid_domain');
      cleanDomains = parsed;
      // Username and password are optional; a login only needs a name or a domain.
      if (!cleanTitle && !cleanDomains.length && !existingById?.title) throw new Error('empty_title');
    } else {
      if (!cleanTitle) throw new Error('empty_title');
      if (rawDomains.some((d) => String(d || '').trim())) {
        const parsed = normalizeDomains(rawDomains);
        if (parsed === null) throw new Error('invalid_domain');
        cleanDomains = parsed;
      }
      if (kind === 'server' && !(cleanMeta.host || cleanDomains[0])) {
        throw new Error('empty_host');
      }
      if (kind === 'database' && !cleanMeta.host) {
        throw new Error('empty_host');
      }
      if (kind === 'secureNote' && !cleanNotes.trim() && !password) {
        throw new Error('empty_note');
      }
    }

    const cleanDomain = cleanDomains[0] || '';
    const store = await this._loadStore();
    const profile = store.profiles.find((p) => p.id === this._activeProfileId);
    if (!profile) throw new Error('identity_not_found');

    const targetReg = cleanDomain ? registrableDomain(cleanDomain) : '';
    const existing =
      existingById ||
      // Without an id, a save updates the account with the same username on that site.
      // Username-less accounts never match each other, so they are always added.
      (kind === 'login' && targetReg && cleanUser
        ? this._items.find((i) => {
            const doms = Array.isArray(i.domains) ? i.domains : (i.domain ? [i.domain] : []);
            return normalizeItemKind(i.itemKind) === 'login' && doms[0] && registrableDomain(doms[0]) === targetReg && i.username === cleanUser;
          })
        : null) ||
      null;

    const item = {
      id: existing ? existing.id : makeHexId('itm_', 12),
      itemKind: kind,
      title: cleanTitle || existing?.title || (cleanDomain ? (suggestPlatformName(cleanDomain) || cleanDomain) : '未命名凭据'),
      domain: cleanDomain,
      domains: cleanDomains,
      username: cleanUser,
      password: String(password || ''),
      notes: cleanNotes || (existingId ? '' : existing?.notes || ''),
      totpSecret: String(totpSecret || '').trim() || existing?.totpSecret || '',
      devMeta: kind === 'login' ? {} : cleanMeta,
      updatedAtMs: Date.now()
    };

    const iv = randomBytes(12);
    const aad = encoder.encode(`KFBR1|${profile.spaceId}|${item.id}`);
    const pt = encoder.encode(JSON.stringify(item));
    const ct = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
        this._rootKey,
        pt
      )
    );
    pt.fill(0);

    if (!store.spaces[profile.spaceId]) store.spaces[profile.spaceId] = {};
    store.spaces[profile.spaceId][item.id] = {
      ivB64: bytesToBase64(iv),
      ctB64: bytesToBase64(ct)
    };
    await this._saveStore(store);

    const idx = this._items.findIndex((i) => i.id === item.id);
    if (idx >= 0) this._items[idx] = item;
    else this._items.unshift(item);

    return {
      saved: true,
      item: {
        id: item.id,
        itemKind: item.itemKind,
        title: item.title,
        domain: item.domain,
        domains: item.domains,
        username: item.username,
        subtitle: computeSubtitle(item),
        devMeta: sanitizeDevMeta(item.devMeta, false),
        hasTotp: Boolean(item.totpSecret),
        updatedAtMs: item.updatedAtMs
      }
    };
  }

  generatePassword(opts) {
    return { password: generateWebCryptoPassword(opts) };
  }
}
