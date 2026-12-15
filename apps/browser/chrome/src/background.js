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
      recentChoices.clear();
      activeIdentity = status.locked ? null : status.activeIdentityId;
      viewToken = activeIdentity ? crypto.randomUUID() : null;
    }
    return status;
  }
  if (op === 'lock') recentChoices.clear();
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
      return { active: !st.locked && viewToken === msg.viewToken };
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
      const st = await callBackend('status');
      if (st.locked) return { action: 'locked' };
      const res = await callBackend('check_capture', {
        domain: originCheck.domain,
        username: msg.username || '',
        password: msg.password || ''
      });
      const suggestedTitle = res.title || suggestPlatformName(originCheck.domain) || '';
      return { ...res, domain: originCheck.domain, suggestedTitle, viewToken };
    }

    case 'CONTENT_SAVE_CAPTURED': {
      if (!isFromContentScript) throw new Error('tab_context_required');
      if (msg.userGesture !== true) throw new Error('user_gesture_required');
      const originCheck = validateOriginAndDomain(sender.tab.url, sender.url);
      if (!originCheck.ok) throw new Error(originCheck.reason);
      if (!viewToken || msg.viewToken !== viewToken) throw new Error('vault_locked');
      const saved = await callBackend('save_item', {
        existingId: msg.existingId || undefined,
        capture: true,
        itemKind: 'login',
        title: msg.title || suggestPlatformName(originCheck.domain) || originCheck.domain,
        domain: originCheck.domain,
        domains: [originCheck.domain],
        username: msg.username,
        password: msg.password
      });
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
