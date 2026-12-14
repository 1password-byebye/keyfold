/**
 * Zero-Plaintext Browser-Local Encrypted Vault (Web Crypto PBKDF2-SHA-256 600k + AES-256-GCM).
 *
 * Used automatically when `keyfold-native-host` is not yet installed so users can
 * test & use the extension out of the box with ZERO plaintext ever written to `chrome.storage.local`.
 * Decrypted root keys and items live strictly in volatile Service Worker memory and clear on lock.
 */

import {
  base64ToBytes,
  bytesToBase64,
  computeWebCryptoTotp,
  generateWebCryptoPassword,
  normalizeExactDomain,
  randomBytes
} from './security.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const STORAGE_KEY = 'keyfold_local_encrypted_vault_v1';
const PBKDF2_ITERATIONS = 600_000;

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
        items.push(JSON.parse(decoder.decode(pt)));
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
    const accounts = this._items
      .filter((i) => i.domain === check.domain)
      .map((i, idx) => ({
        id: i.id,
        title: i.title,
        domain: i.domain,
        username: i.username,
        hasTotp: Boolean(i.totpSecret && i.totpSecret.trim()),
        isDefault: idx === 0,
        updatedAtMs: i.updatedAtMs || 0
      }));
    return { domain: check.domain, accounts };
  }

  listItems(query = '') {
    if (!this.isUnlocked()) throw new Error('vault_locked');
    const q = String(query || '').trim().toLowerCase();
    const items = this._items
      .filter(
        (i) =>
          !q ||
          i.title.toLowerCase().includes(q) ||
          i.domain.includes(q) ||
          i.username.toLowerCase().includes(q)
      )
      .map((i) => ({
        id: i.id,
        title: i.title,
        domain: i.domain,
        username: i.username,
        hasTotp: Boolean(i.totpSecret && i.totpSecret.trim()),
        updatedAtMs: i.updatedAtMs || 0
      }));
    return { items };
  }

  async getCredentials(itemId, expectedDomain = null) {
    if (!this.isUnlocked()) throw new Error('vault_locked');
    const item = this._items.find((i) => i.id === itemId);
    if (!item) throw new Error('item_not_found');
    if (expectedDomain) {
      const check = normalizeExactDomain(expectedDomain);
      if (!check.ok || check.domain !== item.domain) {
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
      title: item.title,
      domain: item.domain,
      username: item.username,
      password: item.password,
      notes: item.notes || '',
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
    const existing = this._items.find((i) => i.domain === check.domain && i.username === user);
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

  async saveItem({ existingId, title, domain, username, password, notes = '', totpSecret = '' }) {
    if (!this.isUnlocked()) throw new Error('vault_locked');
    const check = normalizeExactDomain(domain);
    if (!check.ok) throw new Error(check.reason);
    const cleanUser = String(username || '').trim();
    if (!cleanUser || !password) throw new Error('empty_required_fields');

    const store = await this._loadStore();
    const profile = store.profiles.find((p) => p.id === this._activeProfileId);
    if (!profile) throw new Error('identity_not_found');

    const existing =
      (existingId && this._items.find((i) => i.id === existingId)) ||
      this._items.find((i) => i.domain === check.domain && i.username === cleanUser) ||
      null;

    const item = {
      id: existing ? existing.id : makeHexId('itm_', 12),
      title: String(title || '').trim() || existing?.title || check.domain,
      domain: check.domain,
      username: cleanUser,
      password,
      notes: notes || existing?.notes || '',
      totpSecret: String(totpSecret || '').trim() || existing?.totpSecret || '',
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
        title: item.title,
        domain: item.domain,
        username: item.username,
        hasTotp: Boolean(item.totpSecret),
        updatedAtMs: item.updatedAtMs
      }
    };
  }

  generatePassword(opts) {
    return { password: generateWebCryptoPassword(opts) };
  }
}
