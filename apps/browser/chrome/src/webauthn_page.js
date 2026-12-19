/**
 * Keyfold Chrome MV3 WebAuthn Page Bridge (MAIN world, `document_start`).
 *
 * Intercepts `navigator.credentials.create` and `navigator.credentials.get` for
 * `publicKey` (Passkey) ceremonies and delegates to Keyfold's Isolated content script
 * -> Background Service Worker -> KFNM1 Encrypted Desktop Bridge.
 *
 * Security & Compatibility Guarantees:
 * - Private keys NEVER enter the browser or page JS; signing occurs strictly in
 *   Keyfold's unlocked desktop Rust core (`keyfold-crypto`).
 * - Whenever Keyfold is locked, has no matching passkey, or the user clicks
 *   "Use System / Hardware Key", this bridge transparently falls back to the
 *   browser's native `navigator.credentials` implementation.
 * - Plain-data gate: Keyfold only takes over a call whose arguments are ordinary plain data
 *   (`snapshotOptions`). Anything else is handed to the browser untouched, with none of its
 *   getters invoked.
 *
 * Layout: helpers -> plain-data snapshot -> request classification -> bridge call ->
 * response construction -> the two wrappers.
 */
(() => {
  if (window.__KEYFOLD_WEBAUTHN_HOOKED__) return;
  // A sandboxed document can have an HTTPS URL and an opaque origin. A
  // postMessage addressed to that URL's origin cannot reach this document.
  if (window.origin === 'null') return;
  if (!navigator.credentials || typeof navigator.credentials.create !== 'function') return;
  window.__KEYFOLD_WEBAUTHN_HOOKED__ = true;

  const CHANNEL = 'keyfold-webauthn-v1';
  const origCreate = navigator.credentials.create.bind(navigator.credentials);
  const origGet = navigator.credentials.get.bind(navigator.credentials);
  const origPostMessage = window.postMessage.bind(window);
  const NativeMessageChannel = typeof MessageChannel === 'function' ? MessageChannel : null;
  let seq = 0;

  // ---------------------------------------------------------------------------------------------
  // Helpers. Everything that inspects a caller-supplied object goes through these references,
  // captured before any page script runs.
  // ---------------------------------------------------------------------------------------------

  const { ownKeys, apply } = Reflect;
  const { getOwnPropertyDescriptor, getPrototypeOf, keys: objectKeys, create: objectCreate } = Object;
  const ObjectProto = Object.prototype;
  const ArrayProto = Array.prototype;
  const objectHasOwn = ObjectProto.hasOwnProperty;
  const { isArray } = Array;
  const { isView } = ArrayBuffer;
  const NativeUint8Array = Uint8Array;

  const hasOwn = (obj, key) => apply(objectHasOwn, obj, [key]);

  /** `obj => value` reading an internal slot through its intrinsic accessor, or null if absent. */
  function slotReader(proto, name) {
    const get = proto ? getOwnPropertyDescriptor(proto, name)?.get : null;
    return get ? (obj) => apply(get, obj, []) : null;
  }

  function viewSlotReaders(proto) {
    return {
      buffer: slotReader(proto, 'buffer'),
      byteOffset: slotReader(proto, 'byteOffset'),
      byteLength: slotReader(proto, 'byteLength')
    };
  }

  const typedArrayProto = getPrototypeOf(Uint8Array.prototype);
  const typedArraySlots = viewSlotReaders(typedArrayProto);
  const typedArrayLength = slotReader(typedArrayProto, 'length');
  const dataViewSlots = viewSlotReaders(typeof DataView === 'function' ? DataView.prototype : null);
  const arrayBufferByteLength = slotReader(ArrayBuffer.prototype, 'byteLength');
  const arrayBufferResizable = slotReader(ArrayBuffer.prototype, 'resizable');

  const hasAbortSignal = typeof AbortSignal === 'function' && typeof EventTarget === 'function';
  const signalAborted = hasAbortSignal ? slotReader(AbortSignal.prototype, 'aborted') : null;
  const signalReason = hasAbortSignal ? slotReader(AbortSignal.prototype, 'reason') : null;
  const addListener = hasAbortSignal ? EventTarget.prototype.addEventListener : null;
  const removeListener = hasAbortSignal ? EventTarget.prototype.removeEventListener : null;

  /** Brand check: only a real `AbortSignal` has the internal slot behind the `aborted` getter. */
  function isAbortSignal(val) {
    if (!signalAborted || val === null || typeof val !== 'object') return false;
    try {
      return typeof signalAborted(val) === 'boolean';
    } catch {
      return false;
    }
  }

  /** Byte length of a non-shared, fixed-length `ArrayBuffer`; throws for anything else. */
  function fixedArrayBufferLength(buf) {
    const len = arrayBufferByteLength(buf); // Throws for SharedArrayBuffer and non-buffers.
    if (arrayBufferResizable && arrayBufferResizable(buf)) throw new TypeError('resizable');
    return len;
  }

  /**
   * Resolves a `BufferSource` (ArrayBuffer, typed array, DataView) to its real backing store
   * through internal slots only, so a subclass or own `buffer` / `byteLength` property cannot
   * lie about it. Returns null for everything else, including views over a `SharedArrayBuffer`
   * or a resizable buffer (WebAuthn `BufferSource` members allow neither).
   */
  function bufferSourceSlice(val) {
    if (val === null || typeof val !== 'object') return null;
    try {
      if (!isView(val)) {
        return { buffer: val, byteOffset: 0, byteLength: fixedArrayBufferLength(val), indices: 0 };
      }
      let slots = typedArraySlots;
      let buffer;
      try {
        buffer = slots.buffer(val);
      } catch {
        slots = dataViewSlots;
        buffer = slots.buffer(val);
      }
      fixedArrayBufferLength(buffer);
      return {
        buffer, byteOffset: slots.byteOffset(val), byteLength: slots.byteLength(val),
        indices: slots === typedArraySlots ? typedArrayLength(val) : 0
      };
    } catch {
      return null;
    }
  }

  function toBase64Url(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function fromBase64Url(str) {
    if (!str) return new ArrayBuffer(0);
    let s = String(str).replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4 !== 0) s += '=';
    const bin = atob(s);
    const out = new NativeUint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }

  // ---------------------------------------------------------------------------------------------
  // Plain-data snapshot (the gate).
  // ---------------------------------------------------------------------------------------------

  const MAX_DEPTH = 12;
  const MAX_NODES = 10000;
  const MAX_BYTES = 4 * 1024 * 1024;
  const UTF8_BYTES_PER_UNIT = 3;
  const NOT_PLAIN = { notPlain: true };

  /**
   * Deep-copies `options` in a single reflective pass over own-property descriptors. No ordinary
   * property read is performed on any caller object, so no page getter runs. Returns the copy,
   * or null when the graph is not plain data. Plain data is:
   *   - string / number / boolean / undefined / null;
   *   - an object whose prototype is `Object.prototype` or null and whose own properties are all
   *     string-keyed, enumerable data properties (copied to a null-prototype object);
   *   - a dense `Array` with nothing but its elements and `length`;
   *   - a `BufferSource` with no extra own keys (bytes copied to a fresh `Uint8Array`);
   *   - an `AbortSignal`, only as the top-level `signal` member (kept by reference).
   * Accessors, symbol keys, class instances, functions, Maps/Sets, custom iterables, cyclic or
   * oversized graphs and anything unrecognised are not plain. "Oversized" counts copied bytes,
   * text and member names together against one 4 MiB allowance. Text is counted at three bytes
   * per UTF-16 unit, the most its UTF-8 form can take, so the count never falls short of what
   * is forwarded and needs nothing a page could have replaced.
   *
   * Accepted boundary: a transparent `Proxy` around a plain object cannot be told apart from the
   * object itself and is copied through this same pass. That is harmless: a page can only shape
   * its own request, and the service worker validates origin and rpId independently.
   */
  function snapshotOptions(options) {
    if (options === null || typeof options !== 'object') return null;
    try {
      return copyObject(options, 0, { nodes: 0, bytes: 0 });
    } catch {
      return null; // NOT_PLAIN, or a Proxy trap that threw.
    }
  }

  function copyValue(val, depth, budget) {
    budget.nodes += 1;
    if (budget.nodes > MAX_NODES || depth > MAX_DEPTH) throw NOT_PLAIN;
    if (val === null || val === undefined) return val;
    const type = typeof val;
    if (type === 'string') {
      // Text is forwarded like bytes are, so it draws on the same allowance.
      budget.bytes += val.length * UTF8_BYTES_PER_UNIT;
      if (budget.bytes > MAX_BYTES) throw NOT_PLAIN;
      return val;
    }
    if (type === 'number' || type === 'boolean') return val;
    if (type !== 'object') throw NOT_PLAIN; // function, symbol, bigint

    const slice = bufferSourceSlice(val);
    if (slice) {
      budget.bytes += slice.byteLength;
      // Only a typed array has intrinsic own keys, one per element (not per byte).
      // Check the byte budget before enumerating, and never read an extra property.
      if (budget.bytes > MAX_BYTES || ownKeys(val).length !== slice.indices) throw NOT_PLAIN;
      return new NativeUint8Array(
        new NativeUint8Array(slice.buffer, slice.byteOffset, slice.byteLength)
      );
    }
    if (isView(val)) throw NOT_PLAIN; // View over a shared, resizable or detached buffer.
    return isArray(val) ? copyArray(val, depth, budget) : copyObject(val, depth, budget);
  }

  function copyObject(obj, depth, budget) {
    const proto = getPrototypeOf(obj);
    if (proto !== ObjectProto && proto !== null) throw NOT_PLAIN;
    const keys = ownKeys(obj);
    if (keys.length > MAX_NODES) throw NOT_PLAIN;
    const out = objectCreate(null);
    for (let i = 0; i < keys.length; i++) {
      const key = keys[i];
      if (typeof key !== 'string') throw NOT_PLAIN;
      budget.bytes += key.length * UTF8_BYTES_PER_UNIT;
      if (budget.bytes > MAX_BYTES) throw NOT_PLAIN;
      const desc = getOwnPropertyDescriptor(obj, key);
      if (!desc || !hasOwn(desc, 'value') || !desc.enumerable) throw NOT_PLAIN;
      out[key] =
        depth === 0 && key === 'signal' && isAbortSignal(desc.value)
          ? desc.value
          : copyValue(desc.value, depth + 1, budget);
    }
    return out;
  }

  function copyArray(arr, depth, budget) {
    if (getPrototypeOf(arr) !== ArrayProto) throw NOT_PLAIN;
    const lengthDesc = getOwnPropertyDescriptor(arr, 'length');
    const length = lengthDesc && hasOwn(lengthDesc, 'value') ? lengthDesc.value : -1;
    if (typeof length !== 'number' || length < 0 || length > MAX_NODES) throw NOT_PLAIN;
    // Dense and nothing extra: exactly the indices `0..length-1` plus `length`.
    if (ownKeys(arr).length !== length + 1) throw NOT_PLAIN;
    const out = [];
    for (let i = 0; i < length; i++) {
      const desc = getOwnPropertyDescriptor(arr, `${i}`);
      if (!desc || !hasOwn(desc, 'value') || !desc.enumerable) throw NOT_PLAIN;
      out[i] = copyValue(desc.value, depth + 1, budget);
    }
    return out;
  }

  // ---------------------------------------------------------------------------------------------
  // Request classification: pure functions over the snapshot. Each returns the payload for the
  // content bridge, or null when the browser must handle the request.
  // ---------------------------------------------------------------------------------------------

  // In a snapshot every view is one of our byte copies and every other non-array object is a
  // null-prototype dictionary copy (the top-level `signal` is never passed to these).
  const isBytes = (v) => isView(v);
  const isDict = (v) => typeof v === 'object' && v !== null && !isArray(v) && !isView(v);
  const optBytes = (v) => v === undefined || isBytes(v);
  const optList = (v) => v === undefined || isArray(v);

  /** `v` is absent (or null, where the dictionary has no required member) or satisfies `check`. */
  function optDict(v, nullable, check) {
    if (v === undefined || (nullable && v === null)) return true;
    return isDict(v) && check(v);
  }

  /** True when `v` is `expected`, or an object only the browser's own conversion can interpret. */
  const mayMean = (v, expected) => v === expected || (typeof v === 'object' && v !== null);

  // Keyfold's interactive UI covers the default / `optional` / `required` mediation modes.
  // `conditional`, `silent` and anything else belong to the browser.
  function isSupportedMediation(mediation) {
    return mediation === undefined || mediation === 'optional' || mediation === 'required';
  }

  const isUsableSignal = (signal) => signal === undefined || isAbortSignal(signal);

  const isUsableRpId = (id) => id === undefined || (typeof id === 'string' && id.trim().length > 0);

  function isStringList(v) {
    if (!isArray(v)) return false;
    for (let i = 0; i < v.length; i++) if (typeof v[i] !== 'string') return false;
    return true;
  }

  function isCredParam(p) {
    return isDict(p) && typeof p.alg === 'number' && Number.isFinite(p.alg) && typeof p.type === 'string';
  }

  function isCredParamList(v) {
    if (!isArray(v)) return false;
    for (let i = 0; i < v.length; i++) if (!isCredParam(v[i])) return false;
    return true;
  }

  /** Keyfold signs with ES256 only. An empty list means "authenticator default", which is fine. */
  function offersEs256(params) {
    if (!isCredParamList(params)) return false;
    if (params.length === 0) return true;
    for (let i = 0; i < params.length; i++) {
      if (params[i].type === 'public-key' && params[i].alg === -7) return true;
    }
    return false;
  }

  /**
   * base64url ids of an `allowCredentials` / `excludeCredentials` list, or null when the list
   * is not an array of well-formed `public-key` descriptors (absent means empty).
   */
  function descriptorIds(list) {
    if (list === undefined) return [];
    if (!isArray(list)) return null;
    const ids = [];
    for (let i = 0; i < list.length; i++) {
      const d = list[i];
      if (!isDict(d) || d.type !== 'public-key' || !isBytes(d.id) || d.id.length < 1) return null;
      if (d.transports !== undefined && !isStringList(d.transports)) return null;
      ids[i] = toBase64Url(d.id);
    }
    return ids;
  }

  // Extensions. Keyfold implements none: optional ones are ignored, exactly as an authenticator
  // without them would, and the ones a caller can depend on send the request to the browser.

  const isPrfValues = (v) => isDict(v) && isBytes(v.first) && optBytes(v.second);

  function isPrfRecord(rec) {
    if (!isDict(rec)) return false;
    const keys = objectKeys(rec);
    for (let i = 0; i < keys.length; i++) if (!isPrfValues(rec[keys[i]])) return false;
    return true;
  }

  /**
   * An extension input the browser would reject as malformed (wrong type, required member
   * missing) must reach the browser so the caller gets that error, instead of being silently
   * ignored by Keyfold. This lists the shape of every structured extension input.
   */
  function extensionsWellFormed(extensions) {
    return optDict(extensions, true, (ext) =>
      optBytes(ext.credBlob) &&
      optList(ext.relatedOrigins) &&
      optDict(ext.largeBlob, true, (d) => optBytes(d.write)) &&
      optDict(ext.prf, true, (d) =>
        (d.eval === undefined || isPrfValues(d.eval)) &&
        (d.evalByCredential === undefined || isPrfRecord(d.evalByCredential))) &&
      optDict(ext.payment, true, (d) =>
        (d.browserBoundPubKeyCredParams === undefined || isCredParamList(d.browserBoundPubKeyCredParams)) &&
        optDict(d.instrument, false, (i) => i.displayName !== undefined && i.icon !== undefined) &&
        optDict(d.total, false, (t) => t.currency !== undefined && t.value !== undefined)) &&
      optDict(ext.devicePubKey, true, (d) => optList(d.attestationFormats)) &&
      optDict(ext.supplementalPubKeys, false, (d) => isArray(d.scopes) && optList(d.attestationFormats)) &&
      optDict(ext.remoteDesktopClientOverride, false, (d) =>
        d.origin !== undefined && d.sameOriginWithAncestors !== undefined) &&
      optDict(ext.txAuthGeneric, false, (d) => isBytes(d.content) && d.contentType !== undefined)
    );
  }

  /** Registration extensions a software authenticator cannot satisfy. */
  function createNeedsBrowserExtension(ext) {
    if (!ext) return false;
    const largeBlob = ext.largeBlob;
    return (
      ext.appid !== undefined ||
      (!!largeBlob &&
        (mayMean(largeBlob.support, 'required') ||
          largeBlob.read !== undefined ||
          largeBlob.write !== undefined)) ||
      ext.prf?.evalByCredential !== undefined ||
      Boolean(ext.enforceCredentialProtectionPolicy) ||
      Boolean(ext.minPinLength) ||
      Boolean(ext.payment?.isPayment)
    );
  }

  /** Assertion extensions that are invalid in `get()` or that Keyfold cannot satisfy. */
  function getNeedsBrowserExtension(ext, allowedCredentialIds) {
    if (!ext) return false;
    if (ext.appidExclude !== undefined) return true;
    const largeBlob = ext.largeBlob;
    if (
      largeBlob &&
      (largeBlob.support !== undefined ||
        (Boolean(largeBlob.read) && largeBlob.write !== undefined) ||
        (largeBlob.write !== undefined && allowedCredentialIds.length !== 1))
    ) {
      return true;
    }
    // `prf.evalByCredential` needs a non-empty `allowCredentials` that covers every key.
    const byCredential = ext.prf?.evalByCredential;
    if (byCredential !== undefined) {
      if (allowedCredentialIds.length === 0) return true;
      const keys = objectKeys(byCredential);
      for (let i = 0; i < keys.length; i++) {
        if (!allowedCredentialIds.includes(keys[i])) return true;
      }
    }
    return false;
  }

  function classifyCreate(opts) {
    if (opts.digital !== undefined || opts.federated !== undefined || opts.password !== undefined) {
      return null;
    }
    if (!isSupportedMediation(opts.mediation) || !isUsableSignal(opts.signal)) return null;
    const pk = opts.publicKey;
    if (!isDict(pk)) return null;

    const { rp, user, authenticatorSelection: selection, extensions } = pk;
    if (!isBytes(pk.challenge) || pk.challenge.length < 1) return null;
    if (!isDict(rp) || typeof rp.name !== 'string' || !isUsableRpId(rp.id)) return null;
    if (!isDict(user) || typeof user.name !== 'string' || typeof user.displayName !== 'string') {
      return null;
    }
    if (!isBytes(user.id) || user.id.length < 1 || user.id.length > 64) return null;
    if (!offersEs256(pk.pubKeyCredParams)) return null;
    if (!optList(pk.hints) || !optList(pk.attestationFormats)) return null;
    // A hardware / roaming authenticator was asked for.
    if (!optDict(selection, true, (s) => !mayMean(s.authenticatorAttachment, 'cross-platform'))) {
      return null;
    }
    if (!extensionsWellFormed(extensions) || createNeedsBrowserExtension(extensions)) return null;
    const excludeCredentialIds = descriptorIds(pk.excludeCredentials);
    if (!excludeCredentialIds) return null;

    return {
      rpId: rp.id || '',
      rpName: rp.name,
      challenge: toBase64Url(pk.challenge),
      userName: user.name,
      userDisplayName: user.displayName,
      userHandle: toBase64Url(user.id),
      excludeCredentialIds
    };
  }

  function classifyGet(opts) {
    if (
      opts.digital !== undefined ||
      opts.federated !== undefined ||
      opts.identity !== undefined ||
      opts.otp !== undefined ||
      opts.password !== undefined
    ) {
      return null;
    }
    if (!isSupportedMediation(opts.mediation) || !isUsableSignal(opts.signal)) return null;
    const pk = opts.publicKey;
    if (!isDict(pk)) return null;

    if (!isBytes(pk.challenge) || pk.challenge.length < 1 || !isUsableRpId(pk.rpId)) return null;
    if (!optList(pk.hints)) return null;
    // Absent or empty `allowCredentials` is a discoverable-credential request.
    const allowedCredentialIds = descriptorIds(pk.allowCredentials);
    if (!allowedCredentialIds) return null;
    if (
      !extensionsWellFormed(pk.extensions) ||
      getNeedsBrowserExtension(pk.extensions, allowedCredentialIds)
    ) {
      return null;
    }

    return {
      rpId: pk.rpId || '',
      challenge: toBase64Url(pk.challenge),
      allowedCredentialIds
    };
  }

  // ---------------------------------------------------------------------------------------------
  // Bridge call.
  // ---------------------------------------------------------------------------------------------

  /**
   * Sends a WebAuthn bridge request to `webauthn_content.js` along with a dedicated per-request
   * `MessageChannel` port (`F236`) so replies NEVER traverse `window.postMessage` (preventing
   * webpage scripts from observing `{ fallback: true }` / match responses or spoofing replies).
   */
  function requestContentBridge(action, payload, signal) {
    return new Promise((resolve) => {
      if (signal && signalAborted(signal)) {
        resolve({ aborted: true });
        return;
      }
      if (!NativeMessageChannel) {
        resolve({ fallback: true });
        return;
      }
      const reqId = `kf-wa-${++seq}-${Math.random().toString(36).slice(2, 10)}`;
      const mc = new NativeMessageChannel();
      let settled = false;
      const finish = (resp) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (signal) apply(removeListener, signal, ['abort', onAbort]);
        mc.port1.onmessage = null;
        try {
          mc.port1.close();
        } catch {}
        resolve(resp || { fallback: true });
      };

      const sendCancel = () => {
        origPostMessage(
          { channel: CHANNEL, direction: 'to-content', reqId, action: 'cancel' },
          window.location.origin
        );
      };

      const timer = setTimeout(() => {
        sendCancel();
        finish({ fallback: true });
      }, 120000);

      const onAbort = () => {
        sendCancel();
        finish({ aborted: true });
      };
      if (signal) apply(addListener, signal, ['abort', onAbort, { once: true }]);

      mc.port1.onmessage = (event) => {
        const envelope = event.data;
        if (!envelope || envelope.reqId !== reqId || !envelope.response || typeof envelope.response !== 'object') {
          sendCancel();
          finish({ fallback: true });
          return;
        }
        finish(envelope.response);
      };

      origPostMessage(
        { channel: CHANNEL, direction: 'to-content', reqId, action, payload },
        window.location.origin,
        [mc.port2]
      );
    });
  }

  // ---------------------------------------------------------------------------------------------
  // Response construction.
  // ---------------------------------------------------------------------------------------------

  function buildRegistrationCredential(res) {
    const rawId = fromBase64Url(res.credentialId);
    const clientDataJSON = fromBase64Url(res.clientDataJSON);
    const attestationObject = fromBase64Url(res.attestationObject);
    const authenticatorData = fromBase64Url(res.authenticatorData);
    const publicKeySpki = fromBase64Url(res.publicKeySpki);
    const transports = ['internal', 'hybrid'];

    const response = {
      clientDataJSON,
      attestationObject,
      getTransports: () => transports.slice(),
      getAuthenticatorData: () => authenticatorData.slice(0),
      getPublicKey: () => publicKeySpki.slice(0),
      getPublicKeyAlgorithm: () => -7
    };
    if (typeof AuthenticatorAttestationResponse !== 'undefined') {
      try {
        Object.setPrototypeOf(response, AuthenticatorAttestationResponse.prototype);
      } catch {}
    }

    const cred = {
      id: res.credentialId,
      rawId,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response,
      getClientExtensionResults: () => ({}),
      toJSON: () => ({
        id: res.credentialId,
        rawId: res.credentialId,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        clientExtensionResults: {},
        response: {
          clientDataJSON: res.clientDataJSON,
          attestationObject: res.attestationObject,
          authenticatorData: res.authenticatorData,
          publicKey: res.publicKeySpki,
          publicKeyAlgorithm: -7,
          transports
        }
      })
    };
    if (typeof PublicKeyCredential !== 'undefined') {
      try {
        Object.setPrototypeOf(cred, PublicKeyCredential.prototype);
      } catch {}
    }
    return cred;
  }

  function buildAssertionCredential(res) {
    const rawId = fromBase64Url(res.credentialId);
    const clientDataJSON = fromBase64Url(res.clientDataJSON);
    const authenticatorData = fromBase64Url(res.authenticatorData);
    const signature = fromBase64Url(res.signature);
    const userHandle = res.userHandle ? fromBase64Url(res.userHandle) : null;

    const response = {
      clientDataJSON,
      authenticatorData,
      signature,
      userHandle
    };
    if (typeof AuthenticatorAssertionResponse !== 'undefined') {
      try {
        Object.setPrototypeOf(response, AuthenticatorAssertionResponse.prototype);
      } catch {}
    }

    const cred = {
      id: res.credentialId,
      rawId,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response,
      getClientExtensionResults: () => ({}),
      toJSON: () => ({
        id: res.credentialId,
        rawId: res.credentialId,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        clientExtensionResults: {},
        response: {
          clientDataJSON: res.clientDataJSON,
          authenticatorData: res.authenticatorData,
          signature: res.signature,
          userHandle: res.userHandle || null
        }
      })
    };
    if (typeof PublicKeyCredential !== 'undefined') {
      try {
        Object.setPrototypeOf(cred, PublicKeyCredential.prototype);
      } catch {}
    }
    return cred;
  }

  function abortReasonError(signal) {
    const reason = signal && signalReason ? signalReason(signal) : undefined;
    if (reason !== undefined) return reason;
    return new DOMException('The operation was aborted.', 'AbortError');
  }

  // ---------------------------------------------------------------------------------------------
  // The two wrappers.
  //
  // Delegation rule: while still synchronous inside the call the browser receives the caller's
  // own `options` object; after an `await` it receives the call-time snapshot (which carries the
  // original `signal`), so page mutations made meanwhile cannot change what the browser sees.
  // ---------------------------------------------------------------------------------------------

  navigator.credentials.create = async function keyfoldCredentialsCreate(options) {
    const snapshot = snapshotOptions(options);
    const payload = snapshot && classifyCreate(snapshot);
    if (!payload) return origCreate(options);

    const resp = await requestContentBridge('create', payload, snapshot.signal);
    if (resp?.ok && resp.result) {
      return buildRegistrationCredential(resp.result);
    }
    if (resp?.aborted) {
      throw abortReasonError(snapshot.signal);
    }
    if (resp?.excluded) {
      throw new DOMException('The user attempted to register an authenticator that contains one of the credentials already registered with the relying party.', 'InvalidStateError');
    }
    if (resp?.cancelled) {
      throw new DOMException('The operation either timed out or was not allowed.', 'NotAllowedError');
    }
    return origCreate(snapshot);
  };

  navigator.credentials.get = async function keyfoldCredentialsGet(options) {
    const snapshot = snapshotOptions(options);
    const payload = snapshot && classifyGet(snapshot);
    if (!payload) return origGet(options);

    const resp = await requestContentBridge('get', payload, snapshot.signal);
    if (resp?.ok && resp.result) {
      return buildAssertionCredential(resp.result);
    }
    if (resp?.aborted) {
      throw abortReasonError(snapshot.signal);
    }
    if (resp?.cancelled) {
      throw new DOMException('The operation either timed out or was not allowed.', 'NotAllowedError');
    }
    return origGet(snapshot);
  };
})();
