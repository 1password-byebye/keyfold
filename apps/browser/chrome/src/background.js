/**
 * Keyfold Chrome MV3 Background Service Worker.
 *
 * Security boundaries:
 * 1. Sole trusted authority for tab origin / exact domain verification (`sender.tab.url`, `sender.url`).
 * 2. Prefers OS-isolated Native Messaging over our `KFNM1` (ECDH P-256 + HKDF-SHA-256 + AES-256-GCM)
 *    encrypted tunnel to the shared Rust `keyfold-native-host`; falls back cleanly to zero-plaintext
 *    `LocalEncryptedVault` when the native host is not yet installed.
 * 3. NEVER sends passwords on domain queries — only on explicit user-gesture fill requests matching exact domain.
 * 4. Automatic idle vault lock via `chrome.alarms` wiping all in-memory keys and decrypted records.
 */

import { Kfnm1TunnelClient } from './shared/kfnm1.js';
import { LocalEncryptedVault } from './shared/local_vault.js';
import { validateOriginAndDomain } from './shared/security.js';

const NATIVE_HOST_NAME = 'app.keyfold.native_host';
const AUTO_LOCK_ALARM = 'keyfold_auto_lock';
const SETTINGS_KEY = 'keyfold_ext_settings_v1';

const chromeStorageAdapter = {
  async get(key) {
    const res = await chrome.storage.local.get([key]);
    return res[key];
  },
  async set(key, value) {
    await chrome.storage.local.set({ [key]: value });
  }
};

const localVault = new LocalEncryptedVault(chromeStorageAdapter);

let nativePort = null;
let nativeTunnel = null;
let backendMode = 'local'; // 'native_kfnm1' | 'local'
let nativeLastError = null;
let autoLockMinutes = 5;

// A short-lived hint for the next sign-in step, never a saved credential or an
// instruction to fill. The desktop's default order stays unchanged.
const recentChoices = new Map();
chrome.tabs.onRemoved.addListener((tabId) => recentChoices.delete(tabId));

function recentChoice(tabId, origin) {
  const choice = recentChoices.get(tabId);
  if (choice?.origin === origin && choice.expires > Date.now()) return choice.itemId;
  recentChoices.delete(tabId);
  return null;
}

async function loadSettings() {
  const saved = await chromeStorageAdapter.get(SETTINGS_KEY);
  if (saved && typeof saved.autoLockMinutes === 'number') {
    autoLockMinutes = Math.min(60, Math.max(1, saved.autoLockMinutes));
  }
}

async function touchActivityAlarm() {
  await chrome.alarms.clear(AUTO_LOCK_ALARM);
  await chrome.alarms.create(AUTO_LOCK_ALARM, { delayInMinutes: autoLockMinutes });
}

async function tryConnectNativeHost() {
  if (nativeTunnel && nativeTunnel.connected) {
    backendMode = 'native_kfnm1';
    return true;
  }
  try {
    const port = chrome.runtime.connectNative(NATIVE_HOST_NAME);
    const tunnel = new Kfnm1TunnelClient((frame) => port.postMessage(frame));
    port.onMessage.addListener((msg) => tunnel.onHostFrame(msg));
    port.onDisconnect.addListener(() => {
      const err = chrome.runtime.lastError?.message || 'disconnected';
      nativeLastError = err;
      tunnel.onDisconnect(err);
      if (nativeTunnel === tunnel) {
        nativeTunnel = null;
        nativePort = null;
        backendMode = 'local';
      }
    });

    await tunnel.handshake();
    nativePort = port;
    nativeTunnel = tunnel;
    backendMode = 'native_kfnm1';
    nativeLastError = null;
    return true;
  } catch (e) {
    nativeLastError = e?.message || 'native_host_unavailable';
    if (nativePort) {
      try {
        nativePort.disconnect();
      } catch {}
    }
    nativePort = null;
    nativeTunnel = null;
    backendMode = 'local';
    return false;
  }
}

async function callBackend(op, params = {}) {
  if (op === 'lock') recentChoices.clear();
  if (backendMode === 'native_kfnm1' && nativeTunnel?.connected) {
    try {
      return await nativeTunnel.call(op, params);
    } catch (e) {
      if (e.message === 'tunnel_not_connected' || e.message === 'native_host_disconnected') {
        backendMode = 'local';
      } else {
        throw e;
      }
    }
  }

  switch (op) {
    case 'status':
      return localVault.status();
    case 'lock':
      localVault.lock();
      return { locked: true };
    case 'create_identity':
      return localVault.createIdentity(params);
    case 'unlock':
      return localVault.unlock(params);
    case 'query_domain':
      return localVault.queryDomain(params.domain);
    case 'list_items':
      return localVault.listItems(params.query || '', params.itemKind || '');
    case 'get_credentials':
      return localVault.getCredentials(params.itemId, params.expectedDomain || null);
    case 'check_capture':
      return localVault.checkCapture(params);
    case 'save_item':
      return localVault.saveItem(params);
    case 'generate_password':
      return localVault.generatePassword(params);
    default:
      throw new Error('unknown_op');
  }
}

async function updateTabBadge(tabId, tabUrl) {
  if (typeof tabId !== 'number') return;
  try {
    const st = await callBackend('status');
    if (st.locked) {
      await chrome.action.setBadgeText({ tabId, text: '' });
      return;
    }
    const check = validateOriginAndDomain(tabUrl);
    if (!check.ok) {
      await chrome.action.setBadgeText({ tabId, text: '!' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#C32B41' });
      return;
    }
    const res = await callBackend('query_domain', { domain: check.domain });
    const count = res.accounts?.length || 0;
    await chrome.action.setBadgeText({ tabId, text: count > 0 ? String(count) : '' });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: '#3E5176' });
  } catch {
    try {
      await chrome.action.setBadgeText({ tabId, text: '' });
    } catch {}
  }
}

async function refreshActiveTabBadge() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.id) await updateTabBadge(tab.id, tab.url);
  } catch {}
}

async function popupSite(tab) {
  const site = tab?.url ? validateOriginAndDomain(tab.url) : null;
  if (site && !site.ok) return site;
  if (tab?.id) {
    // Chrome may omit tab.url when the popup opens without an activeTab grant.
    // The top frame can ask this worker to verify its browser-supplied sender.
    const context = await chrome.tabs.sendMessage(tab.id, {
      type: 'KEYFOLD_SITE_CONTEXT', verifySender: !site
    }, { frameId: 0 }).catch(() => null);
    if (site) return { ...site, otpOnly: Boolean(context?.otpOnly) };
    if (context?.site) return { ...context.site, otpOnly: context.otpOnly };
  }
  return { ok: false, reason: 'no_tab', message: '无活动网页' };
}

async function connectOnStartup() {
  await loadSettings();
  if (await tryConnectNativeHost()) {
    // The host attaches to the desktop on its first RPC. Report the real
    // connection to the installer without waiting for the popup to be opened.
    await callBackend('status').catch(() => {});
  }
}

chrome.runtime.onInstalled.addListener(connectOnStartup);
chrome.runtime.onStartup.addListener(connectOnStartup);

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === AUTO_LOCK_ALARM) {
    try {
      await callBackend('lock');
    } catch {}
    await refreshActiveTabBadge();
  }
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  try {
    const tab = await chrome.tabs.get(tabId);
    await updateTabBadge(tabId, tab.url);
  } catch {}
});

chrome.tabs.onUpdated.addListener((tabId, info, tab) => {
  if (info.status === 'complete' && tab.url) {
    updateTabBadge(tabId, tab.url);
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  handleMessage(msg, sender)
    .then((data) => sendResponse({ ok: true, data }))
    .catch((err) => sendResponse({ ok: false, error: err?.message || 'error' }));
  return true;
});

async function handleMessage(msg, sender) {
  await loadSettings();
  const isFromContentScript = Boolean(sender.tab);

  switch (msg?.type) {
    // --- Content Script Messages (STRICT origin authority from `sender.tab.url` & `sender.url`) ---
    case 'CONTENT_SITE': {
      if (!isFromContentScript || sender.frameId !== 0) throw new Error('tab_context_required');
      return validateOriginAndDomain(sender.tab.url, sender.url);
    }
    case 'CONTENT_QUERY_DOMAIN': {
      if (!isFromContentScript) throw new Error('tab_context_required');
      const originCheck = validateOriginAndDomain(sender.tab.url, sender.url);
      if (!originCheck.ok) {
        return { locked: false, blocked: true, reason: originCheck.reason, message: originCheck.message, accounts: [] };
      }
      const st = await callBackend('status');
      if (st.locked) {
        recentChoices.clear();
        return { locked: true, blocked: false, domain: originCheck.domain, accounts: [] };
      }
      const res = await callBackend('query_domain', { domain: originCheck.domain });
      const accounts = res.accounts || [];
      const previousId = recentChoice(sender.tab.id, originCheck.origin);
      return {
        locked: false, blocked: false, domain: originCheck.domain, accounts,
        previousId: accounts.some((account) => account.id === previousId) ? previousId : null
      };
    }

    case 'CONTENT_REQUEST_FILL': {
      if (!isFromContentScript) throw new Error('tab_context_required');
      if (msg.userGesture !== true) throw new Error('user_gesture_required');
      const originCheck = validateOriginAndDomain(sender.tab.url, sender.url);
      if (!originCheck.ok) throw new Error(originCheck.reason);
      const creds = await callBackend('get_credentials', {
        itemId: msg.itemId,
        expectedDomain: originCheck.domain
      });
      await touchActivityAlarm();
      // Only release the fields present on this step to the content script.
      const values = {};
      for (const key of ['username', 'password', 'totpCode']) {
        if (msg.fields?.includes(key)) values[key] = creds[key] || null;
      }
      if (Object.values(values).some(Boolean)) {
        recentChoices.set(sender.tab.id, {
          origin: originCheck.origin, itemId: msg.itemId, expires: Date.now() + 120000
        });
      }
      return values;
    }

    case 'CONTENT_GENERATE_PASSWORD': {
      if (!isFromContentScript) throw new Error('tab_context_required');
      if (msg.userGesture !== true) throw new Error('user_gesture_required');
      return callBackend('generate_password', {
        mode: msg.mode || 'random',
        length: msg.length || 22,
        includeSymbols: msg.includeSymbols !== false,
        wordCount: msg.wordCount || 4
      });
    }

    case 'CONTENT_FORM_SUBMIT': {
      if (!isFromContentScript) throw new Error('tab_context_required');
      const originCheck = validateOriginAndDomain(sender.tab.url, sender.url);
      if (!originCheck.ok) return { action: 'ignore' };
      const st = await callBackend('status');
      if (st.locked) return { action: 'locked' };
      const res = await callBackend('check_capture', {
        domain: originCheck.domain,
        username: msg.username || '',
        password: msg.password || ''
      });
      return { ...res, domain: originCheck.domain };
    }

    case 'CONTENT_SAVE_CAPTURED': {
      if (!isFromContentScript) throw new Error('tab_context_required');
      if (msg.userGesture !== true) throw new Error('user_gesture_required');
      const originCheck = validateOriginAndDomain(sender.tab.url, sender.url);
      if (!originCheck.ok) throw new Error(originCheck.reason);
      const saved = await callBackend('save_item', {
        existingId: msg.existingId || undefined,
        itemKind: 'login',
        title: msg.title || originCheck.domain,
        domain: originCheck.domain,
        username: msg.username,
        password: msg.password
      });
      await touchActivityAlarm();
      await updateTabBadge(sender.tab.id, sender.tab.url);
      return saved;
    }

    // --- Extension Popup Messages (Extension-origin only; reject content scripts!) ---
    case 'POPUP_STATUS': {
      if (isFromContentScript) throw new Error('popup_only');
      if (backendMode !== 'native_kfnm1') {
        await tryConnectNativeHost();
      }
      const st = await callBackend('status');
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      const site = await popupSite(tab);
      let siteAccounts = [];
      if (!st.locked && site.ok) {
        const q = await callBackend('query_domain', { domain: site.domain });
        siteAccounts = (q.accounts || []).filter((account) => !site.otpOnly || account.hasTotp);
      }
      return {
        ...st,
        backendMode,
        sasCode: nativeTunnel?.sasCode || null,
        nativeLastError,
        autoLockMinutes,
        activeTabId: tab?.id || null,
        activeSite: site,
        siteAccounts
      };
    }

    case 'POPUP_RECONNECT_NATIVE': {
      if (isFromContentScript) throw new Error('popup_only');
      const ok = await tryConnectNativeHost();
      return { connected: ok, backendMode, sasCode: nativeTunnel?.sasCode || null, error: nativeLastError };
    }

    case 'POPUP_CREATE_IDENTITY': {
      if (isFromContentScript) throw new Error('popup_only');
      const res = await callBackend('create_identity', msg);
      await touchActivityAlarm();
      await refreshActiveTabBadge();
      return res;
    }

    case 'POPUP_UNLOCK': {
      if (isFromContentScript) throw new Error('popup_only');
      const res = await callBackend('unlock', msg);
      await touchActivityAlarm();
      await refreshActiveTabBadge();
      return res;
    }

    case 'POPUP_LOCK': {
      if (isFromContentScript) throw new Error('popup_only');
      const res = await callBackend('lock');
      await chrome.alarms.clear(AUTO_LOCK_ALARM);
      await refreshActiveTabBadge();
      return res;
    }

    case 'POPUP_LIST_ITEMS': {
      if (isFromContentScript) throw new Error('popup_only');
      await touchActivityAlarm();
      return callBackend('list_items', {
        query: msg.query || '',
        itemKind: msg.itemKind || ''
      });
    }

    case 'POPUP_GET_CREDENTIALS': {
      if (isFromContentScript) throw new Error('popup_only');
      await touchActivityAlarm();
      return callBackend('get_credentials', {
        itemId: msg.itemId,
        expectedDomain: msg.expectedDomain || undefined
      });
    }

    case 'POPUP_SAVE_ITEM': {
      if (isFromContentScript) throw new Error('popup_only');
      const res = await callBackend('save_item', msg);
      await touchActivityAlarm();
      await refreshActiveTabBadge();
      return res;
    }

    case 'POPUP_GENERATE_PASSWORD': {
      if (isFromContentScript) throw new Error('popup_only');
      return callBackend('generate_password', msg);
    }

    case 'POPUP_FILL_ACTIVE_TAB': {
      if (isFromContentScript) throw new Error('popup_only');
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab?.id || tab.id !== msg.tabId) throw new Error('no_active_tab');
      const site = await popupSite(tab);
      if (!site.ok) throw new Error(site.message || site.reason);
      if (site.origin !== msg.origin) throw new Error('site_changed');
      // Ask the page to use the same domain-checked request as the inline picker.
      const reply = await chrome.tabs.sendMessage(tab.id, {
        type: 'KEYFOLD_FILL_FROM_POPUP',
        itemId: msg.itemId,
        origin: site.origin
      }, { frameId: 0 });
      if (!reply?.ok) throw new Error(reply?.error || 'fill_failed');
      return { result: reply.result };
    }

    case 'POPUP_SET_AUTO_LOCK': {
      if (isFromContentScript) throw new Error('popup_only');
      autoLockMinutes = Math.min(60, Math.max(1, Number(msg.minutes) || 5));
      await chromeStorageAdapter.set(SETTINGS_KEY, { autoLockMinutes });
      await touchActivityAlarm();
      return { autoLockMinutes };
    }

    default:
      throw new Error('unknown_message_type');
  }
}
