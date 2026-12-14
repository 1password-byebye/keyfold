// Persistent proof of pairing belongs to this browser profile. IndexedDB
// stores a non-exportable CryptoKey, never a vault key or a session key.
import { Kfnm1TunnelClient } from './kfnm1.js';
import { bytesToBase64, base64ToBytes, concatBytes, randomBytes } from './security.js';

function pairingStore(action) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open('keyfold-desktop', 1);
    open.onupgradeneeded = () => open.result.createObjectStore('pairing');
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const db = open.result;
      const tx = db.transaction('pairing', 'readwrite');
      const op = action(tx.objectStore('pairing'));
      tx.oncomplete = () => resolve(op.result);
      tx.onabort = () => reject(tx.error);
      db.close();
    };
  });
}

async function browserName() {
  if (/Edg\//.test(navigator.userAgent)) return 'Edge';
  if (await navigator.brave?.isBrave?.()) return 'Brave';
  const brands = navigator.userAgentData?.brands || [];
  if (brands.some(({ brand }) => brand === 'Google Chrome')) return 'Chrome';
  return brands.some(({ brand }) => brand === 'Chromium') ? 'Chromium' : 'Chrome';
}

async function makeProfile(tunnel) {
  const existing = await pairingStore((store) => store.get('desktop'));
  if (existing) return { ...existing, saved: true };
  const clientId = Array.from(randomBytes(16), (v) => v.toString(16).padStart(2, '0')).join('');
  const key = await crypto.subtle.importKey('raw', tunnel.pairingKey,
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
  return { clientId, key };
}

export class DesktopLink {
  #link;
  #queue = Promise.resolve();
  #retryAt = 0;
  #state = 'missing';

  #close() {
    const link = this.#link;
    this.#link = undefined;
    if (link) {
      link.tunnel.onDisconnect();
      try { link.port.disconnect(); } catch {}
    }
  }

  async #open() {
    const port = chrome.runtime.connectNative('app.keyfold.native_host');
    const tunnel = new Kfnm1TunnelClient((frame) => port.postMessage(frame));
    port.onMessage.addListener((frame) => tunnel.onHostFrame(frame));
    port.onDisconnect.addListener(() => {
      const unavailable = chrome.runtime.lastError?.message;
      tunnel.onDisconnect(unavailable ? 'missing' : 'desktop_offline');
    });
    this.#link = { port, tunnel };
    await tunnel.handshake();
    const profile = await makeProfile(tunnel);
    const browser = await browserName();
    const message = (role) => concatBytes(
      new TextEncoder().encode('keyfold/browser/v1/' + role + '/' + profile.clientId + '/' + browser + '/'),
      tunnel.binding
    );
    tunnel.pairingKey.fill(0);
    const proof = bytesToBase64(new Uint8Array(await crypto.subtle.sign('HMAC', profile.key, message('extension'))));
    Object.assign(this.#link, { profile, browser, proof, challenge: message('desktop') });
  }

  // One connection attempt at a time, even when the popup and tabs wake the worker together.
  status(options = {}) {
    const task = this.#queue.then(() => this.#check(options));
    this.#queue = task.catch(() => {});
    return task;
  }

  async #check({ request = false, retry = false, reset = false } = {}) {
    if (retry) {
      this.#close();
      if (reset) await pairingStore((store) => store.delete('desktop'));
    }
    try {
      if (!this.#link?.tunnel.connected) {
        if (!retry && !request && Date.now() < this.#retryAt) return { locked: true, state: this.#state };
        this.#close();
        await this.#open();
      }
      const { tunnel, profile, browser, proof, challenge } = this.#link;
      // The desktop checks lock and revocation for every request. A live,
      // authorized tunnel needs no further reads from the system keychain.
      if (this.#link.authorized) {
        try {
          const status = await tunnel.call('status');
          if (status.desktopBridge === true && status.locked === false) {
            return { ...status, state: 'ready', sasCode: tunnel.sasCode };
          }
        } catch (err) {
          if (!['vault_locked', 'approval_required'].includes(err.message)) throw err;
        }
        this.#link.authorized = false;
      }
      const reply = await tunnel.call('connect', { clientId: profile.clientId, browser, proof, request });
      this.#link.authorized = false;
      if (reply.state !== 'ready') {
        const state = ['locked', 'pair', 'pending', 'disabled', 'revoked', 'denied'].includes(reply.state)
          ? reply.state : 'missing';
        // A grant can be revoked while its original pairing tunnel is still open.
        if (profile.saved && ['denied', 'pair'].includes(state)) return { locked: true, state: 'revoked' };
        if (state === 'pending' && request) profile.requested = true;
        return { locked: true, state, sasCode: state === 'pending' ? tunnel.sasCode : null };
      }
      if (!await crypto.subtle.verify('HMAC', profile.key, base64ToBytes(reply.proof), challenge)) {
        throw new Error('unverified');
      }
      if (!profile.saved) {
        if (!profile.requested) throw new Error('unverified');
        const { clientId, key } = profile;
        await pairingStore((store) => store.put({ clientId, key }, 'desktop'));
        profile.saved = true;
      }
      const status = await tunnel.call('status');
      if (status.desktopBridge !== true || status.locked !== false) return { locked: true, state: 'locked' };
      this.#link.authorized = true;
      this.#retryAt = 0;
      return { ...status, state: 'ready', sasCode: tunnel.sasCode };
    } catch (err) {
      this.#close();
      this.#retryAt = Date.now() + 2000;
      this.#state = err.message === 'missing' ? 'missing' :
        err.message === 'vault_locked' ? 'locked' :
        ['unverified', 'unknown_op', 'sas_code_mismatch'].includes(err.message) ? 'unverified' : 'offline';
      return { locked: true, state: this.#state };
    }
  }

  async call(op, params) {
    await this.#queue;
    const link = this.#link;
    if (!link?.authorized || !link.tunnel.connected) throw new Error('vault_locked');
    // Do not transparently replay a write or a secret on a new connection.
    return link.tunnel.call(op, params);
  }
}
