/**
 * Keyfold Chrome MV3 Background Service Worker.
 *
 * Security boundaries:
 * 1. Sole trusted authority for tab origin / safe domain verification (`sender.tab.url`, `sender.url`).
 * 2. The extension only serves requests from a paired desktop session. Never
 *    silently switch vaults on disconnect, timeout, lock or an authorization error.
 */
import { DesktopLink } from './shared/desktop_link.js';
import { suggestPlatformName, validateOriginAndDomain } from './shared/security.js';

const desktop = new DesktopLink();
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

let autoLockMinutes = 5;

// A short-lived hint for the next sign-in step, never a saved credential or an
// instruction to fill. The desktop's default order stays unchanged.
const recentChoices = new Map();

// A submitted login waiting for the user's answer, per tab. Held here so the question
// survives the navigation that follows a sign-in, and so the page that shows it only
// receives labels. Dropped on an answer, a lock, a closed tab, or two unattended minutes.
const pendingCaptures = new Map();
const CAPTURE_TTL = 120000;
// Remembers the login a tab declined, as a salted digest, so the same form is not asked twice.
const declinedCaptures = new Map();
// The check of a submitted login that is still on its way to the desktop, per tab.
const captureChecks = new Map();
const captureSalt = crypto.getRandomValues(new Uint8Array(16));

chrome.tabs.onRemoved.addListener((tabId) => {
  recentChoices.delete(tabId);
  pendingCaptures.delete(tabId);
  declinedCaptures.delete(tabId);
  captureChecks.delete(tabId);
});

function forgetTabHints() {
  recentChoices.clear();
  pendingCaptures.clear();
}

function pendingCapture(tabId) {
  const pending = pendingCaptures.get(tabId);
  if (pending?.expires > Date.now()) return pending;
  pendingCaptures.delete(tabId);
  return null;
}

async function captureDigest(domain, username, password) {
  const text = new TextEncoder().encode(JSON.stringify([domain, username, password]));
  const hash = await crypto.subtle.digest('SHA-256', new Uint8Array([...captureSalt, ...text]));
  return Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

// Everything the save card may show. The password is not part of it.
function captureOffer({ action, domain, title, username, viewToken }) {
  return { action, domain, title, username, viewToken };
}

async function checkCapture(tabId, domain, username, password) {
  const st = await callBackend('status');
  if (st.locked) return { action: 'locked' };
  const res = await callBackend('check_capture', { domain, username, password });
  if (res.action !== 'new' && res.action !== 'update') return { action: res.action };
  const digest = await captureDigest(domain, username, password);
  if (declinedCaptures.get(tabId) === digest) return { action: 'declined' };
  const pending = {
    action: res.action,
    existingId: res.existingId || null,
    domain,
    title: res.title || suggestPlatformName(domain) || domain,
    username, password, digest, viewToken,
    expires: Date.now() + CAPTURE_TTL
  };
  pendingCaptures.set(tabId, pending);
  return captureOffer(pending);
}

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

let approvalTimer;
let activeIdentity;
let viewToken;

async function callBackend(op, params = {}) {
  if (op === 'status') {
    const status = await desktop.status(params);
    // A popup closes as soon as the user switches to the desktop. Finish
    // enrollment on the same tunnel even when the popup is no longer visible.
    clearTimeout(approvalTimer);
    if (['pending', 'code'].includes(status.state)) {
      approvalTimer = setTimeout(() => callBackend('status').catch(() => {}), status.state === 'code' ? 10000 : 1200);
    }
    if (status.locked || status.activeIdentityId !== activeIdentity) {
      forgetTabHints();
      activeIdentity = status.locked ? null : status.activeIdentityId;
      viewToken = activeIdentity ? crypto.randomUUID() : null;
    }
    return status;
  }
  if (op === 'lock') forgetTabHints();
  return desktop.call(op, params);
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
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#C41E3A' });
      return;
    }
    const res = await callBackend('query_domain', { domain: check.domain });
    const count = res.accounts?.length || 0;
    await chrome.action.setBadgeText({ tabId, text: count > 0 ? String(count) : '' });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: '#1865FA' });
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
  await callBackend('status');
}

chrome.runtime.onInstalled.addListener(({ reason }) => {
  // The first-run tab stays open when the user switches to the desktop.
  if (reason === 'install') {
    chrome.tabs.create({ url: chrome.runtime.getURL('popup/popup.html#connect') })
      .catch(connectOnStartup);
  } else {
    connectOnStartup();
  }
});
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
  const popupURL = chrome.runtime.getURL('popup/popup.html');
  const welcome = sender.url === popupURL + '#connect';
  const popup = sender.id === chrome.runtime.id && (sender.url === popupURL || welcome);
  const isFromContentScript = !popup && Boolean(sender.tab);
  if (msg.type.startsWith('POPUP_') && !popup) throw new Error('popup_only');
  if (isFromContentScript && sender.frameId !== 0) throw new Error('tab_context_required');

  switch (msg?.type) {
    // --- Content Script Messages (STRICT origin authority from `sender.tab.url` & `sender.url`) ---
    case 'CONTENT_SITE': {
      if (!isFromContentScript || sender.frameId !== 0) throw new Error('tab_context_required');
      return validateOriginAndDomain(sender.tab.url, sender.url);
    }
    case 'CONTENT_SESSION': {
      if (!isFromContentScript) throw new Error('tab_context_required');
      const st = await callBackend('status');
      const active = !st.locked && viewToken === msg.viewToken;
      // A save card that is still on screen keeps its login waiting.
      const pending = active && pendingCapture(sender.tab.id);
      if (pending) pending.expires = Date.now() + CAPTURE_TTL;
      return { active };
    }
    case 'CONTENT_QUERY_DOMAIN': {
      if (!isFromContentScript) throw new Error('tab_context_required');
      const originCheck = validateOriginAndDomain(sender.tab.url, sender.url);
      if (!originCheck.ok) {
        return { locked: false, blocked: true, reason: originCheck.reason, message: originCheck.message, accounts: [] };
      }
      const st = await callBackend('status');
      if (st.locked) {
        forgetTabHints();
        return { locked: true, state: st.state, blocked: false, domain: originCheck.domain, accounts: [] };
      }
      const res = await callBackend('query_domain', { domain: originCheck.domain });
      const accounts = res.accounts || [];
      const previousId = recentChoice(sender.tab.id, originCheck.origin);
      return {
        locked: false, blocked: false, domain: originCheck.domain, accounts, viewToken,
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
        expectedDomain: originCheck.domain,
        fields: ['username', 'password', 'totpCode'].filter((f) => Array.isArray(msg.fields) && msg.fields.includes(f))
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
      // The next page may ask for this login before the desktop has answered. Let it wait.
      const tabId = sender.tab.id;
      const check = checkCapture(tabId, originCheck.domain, String(msg.username || '').trim(), String(msg.password || ''));
      captureChecks.set(tabId, check);
      try {
        return await check;
      } finally {
        if (captureChecks.get(tabId) === check) captureChecks.delete(tabId);
      }
    }

    // Asked by each new page, so a sign-in that navigates still gets its save card.
    case 'CONTENT_PENDING_CAPTURE': {
      if (!isFromContentScript) throw new Error('tab_context_required');
      await captureChecks.get(sender.tab.id)?.catch(() => {});
      const pending = pendingCapture(sender.tab.id);
      if (!pending || !validateOriginAndDomain(sender.tab.url, sender.url).ok) return null;
      const st = await callBackend('status');
      if (st.locked || pending.viewToken !== viewToken) {
        pendingCaptures.delete(sender.tab.id);
        return null;
      }
      pending.expires = Date.now() + CAPTURE_TTL;
      return captureOffer(pending);
    }

    case 'CONTENT_DISMISS_CAPTURE': {
      if (!isFromContentScript) throw new Error('tab_context_required');
      const pending = pendingCaptures.get(sender.tab.id);
      if (pending) declinedCaptures.set(sender.tab.id, pending.digest);
      pendingCaptures.delete(sender.tab.id);
      return {};
    }

    case 'CONTENT_SAVE_CAPTURED': {
      if (!isFromContentScript) throw new Error('tab_context_required');
      if (msg.userGesture !== true) throw new Error('user_gesture_required');
      const originCheck = validateOriginAndDomain(sender.tab.url, sender.url);
      if (!originCheck.ok) throw new Error(originCheck.reason);
      const pending = pendingCapture(sender.tab.id);
      if (!pending) throw new Error('capture_expired');
      if (!viewToken || msg.viewToken !== viewToken || pending.viewToken !== viewToken) {
        pendingCaptures.delete(sender.tab.id);
        throw new Error('vault_locked');
      }
      // The domain and password are the ones checked at submit time, whatever page asks now.
      // An update keeps the saved name and username. A new login may carry the user's edits.
      const edited = (value) => (pending.action === 'new' && String(value || '').trim()) || '';
      const saved = await callBackend('save_item', {
        existingId: pending.existingId || undefined,
        capture: true,
        itemKind: 'login',
        title: edited(msg.title) || pending.title,
        domain: pending.domain,
        domains: [pending.domain],
        username: edited(msg.username) || pending.username,
        password: pending.password
      });
      pendingCaptures.delete(sender.tab.id);
      await touchActivityAlarm();
      await updateTabBadge(sender.tab.id, sender.tab.url);
      return saved;
    }

    // --- Extension Popup Messages (Extension-origin only; reject content scripts!) ---
    case 'POPUP_POLL':
    case 'POPUP_STATUS': {
      const st = await callBackend('status', {
        request: Boolean(msg.request), retry: Boolean(msg.retry), reset: Boolean(msg.reset),
        code: msg.code, attempt: msg.attempt
      });
      if (st.locked || welcome || msg.type === 'POPUP_POLL') return st;
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      const site = await popupSite(tab);
      let siteAccounts = [];
      if (!st.locked && site.ok) {
        const q = await callBackend('query_domain', { domain: site.domain });
        siteAccounts = (q.accounts || []).filter((account) => !site.otpOnly || account.hasTotp);
      }
      return {
        ...st,
        autoLockMinutes,
        activeTabId: tab?.id || null,
        activeSite: site,
        siteAccounts
      };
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
        itemKind: msg.itemKind || '',
        vaultId: msg.vaultId || ''
      });
    }

    case 'POPUP_CREATE_VAULT': {
      if (isFromContentScript) throw new Error('popup_only');
      await touchActivityAlarm();
      return callBackend('create_vault', {
        name: msg.name || '',
        icon: msg.icon || 'lock',
        color: msg.color || 'indigo',
        notes: msg.notes || '',
        isDefault: Boolean(msg.isDefault)
      });
    }

    case 'POPUP_GET_CREDENTIALS': {
      if (isFromContentScript) throw new Error('popup_only');
      if (!msg.otpOnly) await touchActivityAlarm();
      return callBackend('get_credentials', {
        itemId: msg.itemId,
        expectedDomain: msg.expectedDomain || undefined,
        fields: msg.expectedDomain ? ['password'] : undefined,
        purpose: msg.otpOnly ? 'otp' : 'detail'
      });
    }

    case 'POPUP_MIGRATE': {
      if (!msg.migrationTarget) throw new Error('missing_target');
      const { itemKind, title, domain, domains, username, password, notes, totpSecret, devMeta } = msg.item;
      await callBackend('save_item', {
        itemKind, title, domain, domains: Array.isArray(domains) ? domains : (domain ? [domain] : []),
        username, password, notes, totpSecret, devMeta,
        migrationTarget: msg.migrationTarget
      });
      return { saved: true };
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
