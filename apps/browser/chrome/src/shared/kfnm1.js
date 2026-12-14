/**
 * `KFNM1` End-to-End Encrypted Chrome Native Messaging Client (Web Crypto).
 *
 * Byte-for-byte wire-compatible with Rust `core/native-host/src/tunnel.rs`:
 * - Ephemeral ECDH P-256 key agreement (forward secrecy per browser session)
 * - HKDF-SHA-256 directional key derivation bound to full handshake transcript
 * - Independent 6-digit Short Authentication String (`sasCode`) cross-check
 * - AES-256-GCM authenticated RPC envelopes with strictly monotonic 64-bit seq AAD
 */

import { base64ToBytes, bytesToBase64, concatBytes, randomBytes } from './security.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const TRANSCRIPT_DOMAIN = encoder.encode('keyfold/v0/native-messaging/kfnm1');
const INFO_EXT_TO_HOST = encoder.encode('keyfold/kfnm1/ext-to-host');
const INFO_HOST_TO_EXT = encoder.encode('keyfold/kfnm1/host-to-ext');
const INFO_SAS_CODE = encoder.encode('keyfold/kfnm1/sas-code');

export function buildKfnm1Aad(direction, seqBigInt) {
  const dirBytes = encoder.encode(direction); // "C2H" or "H2C"
  const out = new Uint8Array(18);
  out.set(encoder.encode('KFNM1|'), 0);
  out.set(dirBytes, 6);
  out[9] = '|'.charCodeAt(0);
  const view = new DataView(out.buffer);
  view.setBigUint64(10, BigInt(seqBigInt), false);
  return out;
}

/**
 * Low-level `KFNM1` crypto session usable over Chrome `runtime.connectNative` Port
 * OR directly over a stdio pipe in Node.js interoperability tests!
 */
export class Kfnm1TunnelClient {
  constructor(sendFrameFn) {
    this._sendFrame = sendFrameFn;
    this._c2hKey = null;
    this._h2cKey = null;
    this._nextC2hSeq = 1n;
    this._nextH2cSeq = 1n;
    this.pairingKey?.fill(0);
    this.pairingKey = null;
    this.binding = null;
    this.sasCode = null;
    this.connected = false;
    this._pendingResolve = null;
    this._pendingReject = null;
    this._queue = Promise.resolve();
  }

  /**
   * Must be invoked by the transport adapter whenever a JSON frame arrives from the Rust host.
   */
  onHostFrame(frame) {
    const resolve = this._pendingResolve;
    this._pendingResolve = null;
    this._pendingReject = null;
    if (resolve) resolve(frame);
  }

  onDisconnect(reason = 'native_host_disconnected') {
    this.connected = false;
    this._c2hKey = null;
    this._h2cKey = null;
    this.pairingKey?.fill(0);
    this.pairingKey = null;
    this.binding = null;
    this.sasCode = null;
    const reject = this._pendingReject;
    this._pendingResolve = null;
    this._pendingReject = null;
    if (reject) reject(new Error(reason));
  }

  _roundTrip(outgoingFrame, timeoutMs = 15000) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this._pendingReject) {
          this._pendingResolve = null;
          this._pendingReject = null;
          reject(new Error('native_host_timeout'));
        }
      }, timeoutMs);

      this._pendingResolve = (frame) => {
        clearTimeout(timer);
        resolve(frame);
      };
      this._pendingReject = (err) => {
        clearTimeout(timer);
        reject(err);
      };

      try {
        this._sendFrame(outgoingFrame);
      } catch (e) {
        clearTimeout(timer);
        this._pendingResolve = null;
        this._pendingReject = null;
        reject(e);
      }
    });
  }

  async handshake() {
    const kp = await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      true,
      ['deriveBits']
    );
    const clientEpkBytes = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
    const clientNonce = randomBytes(16);

    const resp = await this._roundTrip({
      v: 1,
      type: 'hello',
      client_epk_b64: bytesToBase64(clientEpkBytes),
      client_nonce_b64: bytesToBase64(clientNonce)
    });

    if (!resp || resp.type !== 'hello_ok' || resp.protocol !== 'KFNM1') {
      throw new Error(resp?.error || 'handshake_failed');
    }

    const hostEpkBytes = base64ToBytes(resp.host_epk_b64);
    const hostNonce = base64ToBytes(resp.host_nonce_b64);
    if (hostEpkBytes.length !== 65 || hostNonce.length !== 16) {
      throw new Error('invalid_host_handshake_bytes');
    }

    const hostPubKey = await crypto.subtle.importKey(
      'raw',
      hostEpkBytes,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      []
    );
    const sharedSecret = new Uint8Array(
      await crypto.subtle.deriveBits({ name: 'ECDH', public: hostPubKey }, kp.privateKey, 256)
    );

    const transcriptSalt = new Uint8Array(
      await crypto.subtle.digest(
        'SHA-256',
        concatBytes(TRANSCRIPT_DOMAIN, clientEpkBytes, hostEpkBytes, clientNonce, hostNonce)
      )
    );

    const hkdfBaseKey = await crypto.subtle.importKey('raw', sharedSecret, 'HKDF', false, ['deriveBits', 'deriveKey']);
    sharedSecret.fill(0);

    this._c2hKey = await crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: transcriptSalt, info: INFO_EXT_TO_HOST },
      hkdfBaseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt']
    );
    this._h2cKey = await crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: transcriptSalt, info: INFO_HOST_TO_EXT },
      hkdfBaseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );

    this.binding = transcriptSalt;
    this.pairingKey = new Uint8Array(await crypto.subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt: transcriptSalt, info: encoder.encode('keyfold/kfnm1/browser-pairing-v1') },
      hkdfBaseKey, 256
    ));
    const sasRaw = new Uint8Array(
      await crypto.subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: transcriptSalt, info: INFO_SAS_CODE },
        hkdfBaseKey,
        32
      )
    );
    const sasNum = new DataView(sasRaw.buffer).getUint32(0, false) % 1_000_000;
    const localSas = `${String(Math.floor(sasNum / 1000)).padStart(3, '0')} ${String(sasNum % 1000).padStart(3, '0')}`;

    if (localSas !== resp.sas_code) {
      this.onDisconnect('sas_code_mismatch');
      throw new Error('sas_code_mismatch');
    }

    this.sasCode = localSas;
    this._nextC2hSeq = 1n;
    this._nextH2cSeq = 1n;
    this.connected = true;
    return { sasCode: localSas, protocol: 'KFNM1' };
  }

  /**
   * Serializes encrypted RPC requests over the single-flight Native Messaging pipe
   * so monotonic sequence counters stay strictly ordered without races.
   */
  call(op, params = {}) {
    const task = this._queue.then(() => this._callSerialized(op, params));
    this._queue = task.catch(() => {});
    return task;
  }

  async _callSerialized(op, params) {
    if (!this.connected || !this._c2hKey || !this._h2cKey) {
      throw new Error('tunnel_not_connected');
    }

    const seq = this._nextC2hSeq;
    const reqId = `r_${seq.toString()}`;
    const plaintext = encoder.encode(JSON.stringify({ ...params, id: reqId, op }));
    const iv = randomBytes(12);
    const aad = buildKfnm1Aad('C2H', seq);

    const ct = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
        this._c2hKey,
        plaintext
      )
    );
    this._nextC2hSeq = seq + 1n;

    const respFrame = await this._roundTrip({
      v: 1,
      type: 'enc',
      seq: Number(seq),
      iv_b64: bytesToBase64(iv),
      ct_b64: bytesToBase64(ct)
    });

    if (!respFrame || respFrame.type !== 'enc') {
      this.onDisconnect(respFrame?.error || 'unexpected_frame');
      throw new Error(respFrame?.error || 'unexpected_frame');
    }

    const expectedRespSeq = this._nextH2cSeq;
    if (BigInt(respFrame.seq) !== expectedRespSeq) {
      this.onDisconnect('host_seq_replay_detected');
      throw new Error('host_seq_replay_detected');
    }

    const rIv = base64ToBytes(respFrame.iv_b64);
    const rCt = base64ToBytes(respFrame.ct_b64);
    const rAad = buildKfnm1Aad('H2C', expectedRespSeq);

    let opened;
    try {
      opened = new Uint8Array(
        await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: rIv, additionalData: rAad, tagLength: 128 },
          this._h2cKey,
          rCt
        )
      );
    } catch {
      this.onDisconnect('host_frame_auth_failed');
      throw new Error('host_frame_auth_failed');
    }
    this._nextH2cSeq = expectedRespSeq + 1n;

    const decoded = JSON.parse(decoder.decode(opened));
    opened.fill(0);
    if (decoded.id !== reqId) throw new Error('unexpected_reply');
    if (!decoded.ok) {
      throw new Error(decoded.error || 'rpc_failed');
    }
    return decoded.data;
  }
}
