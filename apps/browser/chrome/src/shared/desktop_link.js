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

function hmacKey(bytes) {
  return crypto.subtle.importKey('raw', bytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

async function enrollKey(key, code) {
  const data = new TextEncoder().encode('keyfold/browser/v1/code/' + code);
  const bytes = new Uint8Array(await crypto.subtle.sign('HMAC', key, data));
  try { return await hmacKey(bytes); } finally { bytes.fill(0); }
}

async function makeProfile(tunnel) {
  const existing = await pairingStore((store) => store.get('desktop'));
  if (existing) return { ...existing, saved: true };
  const clientId = Array.from(randomBytes(16), (v) => v.toString(16).padStart(2, '0')).join('');
  const key = await hmacKey(tunnel.pairingKey);
  return { clientId, key };
}

// Keep capabilities on the authorized connection. A newly opened tunnel
// may lead to a different desktop version, so never replay a write on it.
export async function callConnectedDesktop(link, op, params) {
  if (!link?.authorized || !link.tunnel.connected) throw new Error('vault_locked');
  const editsAddress = (params?.itemKind === 'database' && Object.hasOwn(params.devMeta ?? {}, 'dbEditorAddress')) ||
    (params?.itemKind === 'server' && Object.hasOwn(params.devMeta ?? {}, 'serverEditorAddress'));
  if (op === 'save_item' && editsAddress && !link.supportsEndpointAddressEdit) {
    throw new Error('editor.addressUpgrade');
  }
  return link.tunnel.call(op, params);
}

// A debug desktop bundles these scripts with a manifest that marks the version. Each build
// has its own host name and port, so this extension never reaches the other desktop.
export function desktopEndpoints({ version_name: version } = chrome.runtime.getManifest()) {
  return version?.endsWith('-debug')
    ? { host: 'app.keyfold.debug.native_host', local: 'ws://127.0.0.1:42852/' }
    : { host: 'app.keyfold.native_host', local: 'ws://127.0.0.1:42851/' };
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
      try { link.close(); } catch {}
    }
  }

  async #openNative() {
    const port = chrome.runtime.connectNative(desktopEndpoints().host);
    const tunnel = new Kfnm1TunnelClient((frame) => port.postMessage(frame));
    port.onMessage.addListener((frame) => tunnel.onHostFrame(frame));
    port.onDisconnect.addListener(() => {
      const unavailable = chrome.runtime.lastError?.message;
      tunnel.onDisconnect(unavailable ? 'missing' : 'desktop_offline');
    });
    this.#link = { tunnel, close: () => port.disconnect() };
    await tunnel.handshake();
  }

  async #openLocal() {
    const socket = new WebSocket(desktopEndpoints().local, 'keyfold.kfnm1.v1');
    const tunnel = new Kfnm1TunnelClient((frame) => socket.send(JSON.stringify(frame)));
    this.#link = { tunnel, local: true, close: () => socket.close() };
    socket.onmessage = ({ data }) => {
      try {
        if (typeof data !== 'string' || data.length > 1048576) throw new Error();
        tunnel.onHostFrame(JSON.parse(data));
      } catch { tunnel.onDisconnect('unverified'); socket.close(); }
    };
    socket.onclose = () => tunnel.onDisconnect('desktop_offline');
    const timeout = setTimeout(() => socket.close(), 2500);
    try {
      await new Promise((resolve, reject) => {
        socket.onopen = resolve;
        socket.onerror = () => reject(new Error('missing'));
      });
      if (socket.protocol !== 'keyfold.kfnm1.v1') throw new Error('unverified');
      await tunnel.handshake();
    } finally {
      clearTimeout(timeout);
    }
  }

  async #open() {
    try {
      await this.#openNative();
    } catch (err) {
      this.#close();
      if (!/Macintosh/.test(navigator.userAgent)) throw err;
      await this.#openLocal();
    }
    const { tunnel } = this.#link;
    const profile = await makeProfile(tunnel);
    const browser = await browserName();
    const message = (role) => concatBytes(
      new TextEncoder().encode('keyfold/browser/v1/' + role + '/' + profile.clientId + '/' + browser + '/'),
      tunnel.binding
    );
    tunnel.pairingKey.fill(0);
    const proof = bytesToBase64(new Uint8Array(await crypto.subtle.sign('HMAC', profile.key, message('extension'))));
    Object.assign(this.#link, { profile, browser, proof, signing: message('extension'), challenge: message('desktop') });
  }

  // One connection attempt at a time, even when the popup and tabs wake the worker together.
  status(options = {}) {
    const task = this.#queue.then(() => this.#check(options));
    this.#queue = task.catch(() => {});
    return task;
  }

  // `unlock` asks the desktop to verify the user: 'device' or 'password'. `active` marks a
  // request made by the user, which restarts the desktop's idle timer. Polls set neither.
  async #check({ request = false, retry = false, reset = false, code, attempt, unlock, active } = {}) {
    if (retry) {
      this.#close();
      if (reset) await pairingStore((store) => store.delete('desktop'));
    }
    try {
      if (!this.#link?.tunnel.connected) {
        if (!retry && !request && !unlock && Date.now() < this.#retryAt) return { locked: true, state: this.#state };
        this.#close();
        await this.#open();
      }
      const { tunnel, profile, browser, proof, challenge } = this.#link;
      // The desktop checks lock and revocation for every request. A live,
      // authorized tunnel needs no further reads from the system keychain.
      if (this.#link.authorized) {
        try {
          const status = await tunnel.call('status', active ? { active } : {});
          if (status.desktopBridge === true && status.locked === false) {
            this.#link.supportsEndpointAddressEdit = status.supportsEndpointAddressEdit === true;
            return { ...status, state: 'ready' };
          }
        } catch (err) {
          if (!['vault_locked', 'approval_required'].includes(err.message)) throw err;
        }
        this.#link.authorized = false;
      }
      // Never replay a one-time code on a new connection. Send only proof of
      // the derived key to the desktop, and require a proof in return.
      const confirm = Boolean(profile.byCode && attempt === profile.clientId &&
        !profile.saved && typeof code === 'string' && /^[0-9]{6}$/.test(code));
      const key = confirm ? await enrollKey(profile.key, code) : profile.key;
      const tag = confirm ? bytesToBase64(new Uint8Array(
        await crypto.subtle.sign('HMAC', key, this.#link.signing))) : proof;
      const reply = await tunnel.call('connect', {
        clientId: profile.clientId, browser, proof: tag, request, pairByCode: true, confirm,
        ...(unlock && profile.saved ? { unlock } : {})
      });
      if (reply.state !== 'ready') {
        const state = ['locked', 'pair', 'pending', 'disabled', 'revoked', 'denied', 'code', 'incorrect', 'cooldown']
          .includes(reply.state) ? reply.state : 'unverified';
        if (profile.saved && ['denied', 'pair', 'code', 'pending'].includes(state)) {
          return { locked: true, state: 'revoked' };
        }
        if (state === 'code' || state === 'incorrect') {
          if (request && !profile.saved) profile.byCode = true;
          return { locked: true, state: 'code', incorrect: state === 'incorrect', attempt: profile.clientId };
        }
        // Compatibility with older desktop apps is limited to Native Messaging.
        if (state === 'pending') {
          if (this.#link.local || profile.byCode) throw new Error('unverified');
          if (request) profile.requested = true;
        }
        return {
          locked: true, state, sasCode: state === 'pending' ? tunnel.sasCode : null,
          canUnlock: state === 'locked' && Boolean(profile.saved),
          // Older desktop apps ignore the request and leave this empty.
          unlock: state === 'locked' && ['prompting', 'window'].includes(reply.unlock) ? reply.unlock : null
        };
      }
      if (!profile.saved && !confirm && (!profile.requested || profile.byCode || this.#link.local)) {
        throw new Error('unverified');
      }
      if (!await crypto.subtle.verify('HMAC', key, base64ToBytes(reply.proof), challenge)) {
        throw new Error('unverified');
      }
      if (!profile.saved) {
        const { clientId } = profile;
        await pairingStore((store) => store.put({ clientId, key }, 'desktop'));
        profile.saved = true;
        profile.key = key;
        this.#link.proof = tag;
      }
      const status = await tunnel.call('status');
      if (status.desktopBridge !== true || status.locked !== false) return { locked: true, state: 'locked' };
      this.#link.supportsEndpointAddressEdit = status.supportsEndpointAddressEdit === true;
      this.#link.authorized = true;
      this.#retryAt = 0;
      return { ...status, state: 'ready' };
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
    return callConnectedDesktop(this.#link, op, params);
  }
}
