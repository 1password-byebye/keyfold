/**
 * Keyfold Chrome MV3 Isolated WebAuthn Relay (`document_start`).
 *
 * Runs at `document_start` alongside `webauthn_page.js` so early WebAuthn calls
 * initiated during page load are never missed.
 *
 * Security invariants:
 * - Zero Passkey UI is ever mounted into the webpage DOM (immune to page CSS/opacity
 *   clickjacking). All Passkey confirmations happen in a dedicated `chrome-extension://`
 *   popup window controlled exclusively by `background.js`.
 * - Forwards AbortSignal / timeout / pagehide cancellations to `background.js` so
 *   expired or superseded confirmation windows close immediately.
 */
(() => {
  if (window.__KEYFOLD_WEBAUTHN_CONTENT_READY__) return;
  window.__KEYFOLD_WEBAUTHN_CONTENT_READY__ = true;

  const CHANNEL = 'keyfold-webauthn-v1';
  const activeReqIds = new Set();

  function sendBg(payload) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(payload, (resp) => {
          if (chrome.runtime.lastError) {
            resolve({ ok: false, error: chrome.runtime.lastError.message });
          } else {
            resolve(resp || { ok: false, error: 'empty_response' });
          }
        });
      } catch (e) {
        resolve({ ok: false, error: e?.message || 'runtime_error' });
      }
    });
  }

  function postReply(replyPort, reqId, response) {
    if (replyPort && typeof replyPort.postMessage === 'function') {
      try {
        replyPort.postMessage({ reqId: String(reqId), response });
      } finally {
        try {
          replyPort.close();
        } catch {}
      }
    }
  }

  /**
   * Respect the document's Permissions-Policy (`publickey-credentials-get` /
   * `publickey-credentials-create`) strictly inside this ISOLATED content-script world
   * so page JS cannot tamper with it (`F217`). Only treats `allowsFeature(feature) === false`
   * as disallowed when the browser recognizes the feature token in `policy.features()`.
   */
  function isWebAuthnPolicyAllowed(action) {
    const feature =
      action === 'create'
        ? 'publickey-credentials-create'
        : 'publickey-credentials-get';
    try {
      const policy = document.permissionsPolicy || document.featurePolicy;
      if (!policy || typeof policy.allowsFeature !== 'function') return true;
      if (typeof policy.features === 'function') {
        const supported = policy.features();
        if (Array.isArray(supported) && !supported.includes(feature)) {
          return true;
        }
      }
      return policy.allowsFeature(feature) !== false;
    } catch {
      return true;
    }
  }

  // Register at `document_start` in CAPTURE phase and immediately call `stopImmediatePropagation()`
  // on Keyfold bridge messages so webpage `message` listeners can NEVER inspect or hijack the
  // transferred `MessagePort` (`F320`).
  window.addEventListener(
    'message',
    async (event) => {
      if (event.source !== window) return;
      const msg = event.data;
      if (!msg || msg.channel !== CHANNEL || msg.direction !== 'to-content') return;
      if (typeof event.stopImmediatePropagation === 'function') {
        event.stopImmediatePropagation();
      }
      const { reqId, action, payload } = msg;
      if (!reqId) return;

      if (action === 'cancel') {
        activeReqIds.delete(reqId);
        sendBg({ type: 'CONTENT_PASSKEY_CANCEL', reqId });
        return;
      }

      const replyPort = event.ports && event.ports[0];
      if (!replyPort) return;

      if ((action !== 'create' && action !== 'get') || !payload) {
        postReply(replyPort, reqId, { fallback: true });
        return;
      }

      // Fail closed immediately for CSP-sandboxed / opaque origins or non-secure contexts (`F272`).
      if (window.origin === 'null' || window.isSecureContext === false) {
        postReply(replyPort, reqId, { fallback: true });
        return;
      }

      if (!isWebAuthnPolicyAllowed(action)) {
        postReply(replyPort, reqId, { fallback: true });
        return;
      }

      activeReqIds.add(reqId);
      try {
        const resp = await sendBg({
          type: 'CONTENT_PASSKEY_BEGIN',
          reqId: String(reqId),
          action,
          payload
        });
        activeReqIds.delete(reqId);
        if (resp && resp.ok && resp.data) {
          postReply(replyPort, reqId, resp.data);
        } else {
          postReply(replyPort, reqId, { fallback: true });
        }
      } catch {
        activeReqIds.delete(reqId);
        postReply(replyPort, reqId, { fallback: true });
      }
    },
    true
  );

  window.addEventListener('pagehide', () => {
    for (const reqId of activeReqIds) {
      sendBg({ type: 'CONTENT_PASSKEY_CANCEL', reqId });
    }
    activeReqIds.clear();
  });
})();
