/**
 * Keyfold Chrome MV3 Background Service Worker.
 *
 * Security boundaries:
 * 1. Sole trusted authority for tab origin / safe domain verification (`sender.tab.url`, `sender.url`).
 * 2. The extension only serves requests from a paired desktop session. Never
 *    silently switch vaults on disconnect, timeout, lock or an authorization error.
 */
import { DesktopLink } from './shared/desktop_link.js';
import { accountsForFill, suggestPlatformName, validateOriginAndDomain } from './shared/security.js';

const desktop = new DesktopLink();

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

// Active WebAuthn / Passkey confirmation ceremonies managed exclusively inside
// trusted `chrome-extension://` popup windows (zero webpage DOM exposure).
// Keyed strictly by Service-Worker-generated `promptId` (NEVER by untrusted page `reqId`).
const pendingPasskeys = new Map(); // promptId -> ceremony state
const pageReqToPromptId = new Map(); // `${tabId}:${frameId}:${pageReqId}` -> promptId

function makePageReqKey(tabId, frameId, pageReqId) {
  return `${tabId}:${frameId || 0}:${pageReqId}`;
}

function closePasskeyWindow(windowId) {
  if (typeof windowId === 'number') {
    chrome.windows?.remove?.(windowId).catch(() => {});
  }
}

function settlePendingPasskey(promptId, response) {
  const entry = pendingPasskeys.get(promptId);
  if (!entry) return;
  entry.cancelled = true;
  pendingPasskeys.delete(promptId);
  if (entry.pageReqKey && pageReqToPromptId.get(entry.pageReqKey) === promptId) {
    pageReqToPromptId.delete(entry.pageReqKey);
  }
  clearTimeout(entry.timer);
  const winId = entry.windowId;
  entry.windowId = null;
  closePasskeyWindow(winId);
  try {
    entry.resolve(response);
  } catch {}
}

function cancelPasskeysForTab(tabId, response = { cancelled: true }) {
  for (const [promptId, entry] of Array.from(pendingPasskeys.entries())) {
    if (entry.tabId === tabId) settlePendingPasskey(promptId, response);
  }
}

function cancelAllPendingPasskeys(response = { fallback: true }, onlyBoundToSession = false) {
  for (const [promptId, entry] of Array.from(pendingPasskeys.entries())) {
    if (onlyBoundToSession && entry.viewToken === null) continue;
    settlePendingPasskey(promptId, response);
  }
}

chrome.tabs.onRemoved.addListener((tabId) => {
  recentChoices.delete(tabId);
  pendingCaptures.delete(tabId);
  declinedCaptures.delete(tabId);
  captureChecks.delete(tabId);
  cancelPasskeysForTab(tabId, { cancelled: true });
});

chrome.windows?.onRemoved?.addListener((windowId) => {
  for (const [reqId, entry] of Array.from(pendingPasskeys.entries())) {
    if (entry.windowId === windowId) {
      entry.windowId = null;
      settlePendingPasskey(reqId, { cancelled: true });
    }
  }
});

function forgetTabHints(includeUnboundPasskeys = false) {
  recentChoices.clear();
  pendingCaptures.clear();
  cancelAllPendingPasskeys({ fallback: true }, !includeUnboundPasskeys);
}

function base64UrlDecodedByteLength(str) {
  if (typeof str !== 'string' || !str) return 0;
  if (!/^[A-Za-z0-9_-]+=*$/.test(str)) return -1;
  const unpadded = str.replace(/=+$/, '');
  const rem = unpadded.length % 4;
  if (rem === 1) return -1;
  return Math.floor((unpadded.length * 3) / 4);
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

function bytesToBase64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function buildWebAuthnClientData(type, challengeB64Url, trustedOrigin) {
  const clientDataObj = {
    type,
    challenge: String(challengeB64Url || ''),
    origin: trustedOrigin,
    crossOrigin: false
  };
  const bytes = new TextEncoder().encode(JSON.stringify(clientDataObj));
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return {
    clientDataJSON: bytesToBase64Url(bytes),
    clientDataHash: bytesToBase64Url(digest)
  };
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

// The toolbar shows the locked art unless the desktop has just confirmed that the vault is
// open. The manifest default is locked too, so a new browser session never looks ready early.
// Root-relative paths: setIcon in a worker does not resolve them against the extension root.
const TOOLBAR_ICONS = {
  ready: { 16: '/icons/icon16.png', 24: '/icons/icon24.png', 32: '/icons/ready32.png' },
  locked: { 16: '/icons/locked16.png', 24: '/icons/locked24.png', 32: '/icons/locked32.png' }
};
let toolbar; // 'ready', 'locked', 'offline' or 'connect'
let watchTimer;

function showToolbar(status) {
  const next = !status.locked ? 'ready' : status.state === 'locked' ? 'locked' :
    ['missing', 'offline'].includes(status.state) ? 'offline' : 'connect';
  if (next === toolbar) return;
  toolbar = next;
  const ready = next === 'ready';
  const title = ready ? 'Keyfold' : chrome.i18n.getMessage(
    { locked: 'chrome_tipLocked', offline: 'chrome_tipOffline', connect: 'chrome_tipConnect' }[next]);
  chrome.action.setIcon({ path: ready ? TOOLBAR_ICONS.ready : TOOLBAR_ICONS.locked }).catch(() => {});
  chrome.action.setTitle({ title }).catch(() => {});
  if (ready) refreshActiveTabBadge();
  else clearTabBadges(title);
  reloadIfReplaced();
}

// A desktop update also replaces the unpacked copy of this extension. Until it reloads, the browser
// runs the old worker next to the new popup. The desktop writes the manifest last.
async function reloadIfReplaced() {
  try {
    const onDisk = await (await fetch(chrome.runtime.getURL('manifest.json'))).json();
    if (onDisk.version === chrome.runtime.getManifest().version) return;
    // An open popup would close. The next change of state tries again.
    const open = await chrome.runtime.getContexts({ contextTypes: ['POPUP'] });
    if (!open.length) chrome.runtime.reload();
  } catch {}
}

// Badges and titles set for one tab outlive a global change, so clear them tab by tab.
async function clearTabBadges(title) {
  const tabs = await chrome.tabs.query({}).catch(() => []);
  if (toolbar === 'ready') return;
  for (const { id: tabId } of tabs) {
    chrome.action.setBadgeText({ tabId, text: null }).catch(() => {});
    chrome.action.setTitle({ tabId, title }).catch(() => {});
  }
}

// Notice a lock made on the desktop while the user is looking at the browser. The desktop
// checks every request itself, so this only keeps the icon honest.
function watchDesktop() {
  clearTimeout(watchTimer);
  if (toolbar !== 'ready') return;
  watchTimer = setTimeout(async () => {
    const window = await chrome.windows.getLastFocused().catch(() => null);
    if (window?.focused) callBackend('status').catch(() => {});
  }, 5000);
}

// Set while the desktop is verifying the user. The popup closes as soon as the system prompt
// takes focus, so the worker follows the request and picks up where the user left off.
let unlocking = null; // { password, tabId, expires }
let unlockTimer;
let reopenUntil = 0;

async function requestUnlock(unlock, tabId) {
  clearTimeout(unlockTimer);
  unlocking = null;
  const status = await callBackend('status', { unlock });
  if (!status.locked || !status.unlock) return status;
  unlocking = { password: status.unlock === 'window', tabId, expires: Date.now() + 120000 };
  followUnlock(status);
  return status;
}

function followUnlock(status) {
  if (!unlocking) return;
  clearTimeout(unlockTimer);
  // Unlocked, dismissed in the system prompt, or not answered in time.
  if (status.state !== 'locked' || Date.now() > unlocking.expires || !(unlocking.password || status.unlock)) {
    const { tabId } = unlocking;
    unlocking = null;
    if (tabId) {
      chrome.tabs.sendMessage(tabId, { type: 'KEYFOLD_UNLOCK_ENDED' }, { frameId: 0 }).catch(() => {});
    } else if (!status.locked) {
      reopenUntil = Date.now() + 15000;
      reopenPopup();
    }
    return;
  }
  status.unlock = unlocking.password ? 'window' : 'prompting';
  unlockTimer = setTimeout(() => callBackend('status').catch(() => {}), 1000);
}

// Needs Chrome 127. Fails while the browser is in the background or the popup is still open.
async function reopenPopup() {
  const until = reopenUntil;
  if (Date.now() > until || !chrome.action.openPopup) return;
  reopenUntil = 0;
  try {
    const open = await chrome.runtime.getContexts({ contextTypes: ['POPUP'] });
    if (!open.length) await chrome.action.openPopup();
  } catch {
    reopenUntil = until;
  }
}

let approvalTimer;
let activeIdentity;
let desktopSessionToken;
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
    const nextSession = status.locked ? null : (status.sessionToken ? String(status.sessionToken) : null);
    if (
      status.locked ||
      status.activeIdentityId !== activeIdentity ||
      (nextSession !== null && nextSession !== desktopSessionToken)
    ) {
      forgetTabHints(Boolean(status.locked));
      activeIdentity = status.locked ? null : status.activeIdentityId;
      desktopSessionToken = nextSession;
      viewToken = activeIdentity ? crypto.randomUUID() : null;
    }
    showToolbar(status);
    watchDesktop();
    followUnlock(status);
    return status;
  }
  if (op === 'lock') {
    desktopSessionToken = null;
    forgetTabHints(true);
  }
  try {
    return await desktop.call(op, params);
  } catch (err) {
    // The desktop locked between two checks. Show it now instead of at the next poll.
    if (['vault_locked', 'approval_required'].includes(err.message)) callBackend('status').catch(() => {});
    throw err;
  }
}

// Something the user did. The desktop restarts its idle timer; background reads must not.
function callForUser(op, params = {}) {
  return callBackend(op, { ...params, active: true });
}

async function updateTabBadge(tabId) {
  if (typeof tabId !== 'number') return;
  try {
    const st = await callBackend('status');
    if (st.locked) return;
    const check = await popupSite(await chrome.tabs.get(tabId));
    if (toolbar !== 'ready') return;
    // A browser page, or one that Keyfold does not run on.
    if (check.reason === 'no_tab') {
      await chrome.action.setTitle({ tabId, title: 'Keyfold' });
      await chrome.action.setBadgeText({ tabId, text: null });
      return;
    }
    if (!check.ok) {
      await chrome.action.setTitle({ tabId, title: 'Keyfold' });
      await chrome.action.setBadgeText({ tabId, text: '!' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#C41E3A' });
      return;
    }
    const res = await callBackend('query_domain', { domain: check.domain });
    // The vault may have locked during the query.
    if (toolbar !== 'ready') return;
    const count = res.accounts?.length || 0;
    await chrome.action.setTitle({
      tabId, title: count ? chrome.i18n.getMessage('chrome_tipAccounts').replace('{count}', count) : 'Keyfold'
    });
    await chrome.action.setBadgeText({ tabId, text: count > 0 ? String(count) : '' });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: '#1865FA' });
  } catch {
    chrome.action.setBadgeText({ tabId, text: null }).catch(() => {});
  }
}

async function refreshActiveTabBadge() {
  try {
    const tabs = await chrome.tabs.query({ active: true });
    await Promise.all(tabs.map((tab) => updateTabBadge(tab.id)));
  } catch {}
}

async function popupSite(tab) {
  const site = tab?.url ? validateOriginAndDomain(tab.url) : null;
  if (site && !site.ok) return site;
  if (tab?.id) {
    // Chrome omits tab.url without an activeTab grant, so badges never see it.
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

// The user may have locked or unlocked the desktop before coming back to the browser.
chrome.windows.onFocusChanged.addListener((windowId) => {
  if (windowId === chrome.windows.WINDOW_ID_NONE) return;
  callBackend('status').then(reopenPopup).catch(() => {});
});

chrome.tabs.onActivated.addListener(({ tabId }) => updateTabBadge(tabId));

chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (info.status === 'complete') updateTabBadge(tabId);
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  handleMessage(msg, sender)
    .then((data) => sendResponse({ ok: true, data }))
    .catch((err) => sendResponse({ ok: false, error: err?.message || 'error' }));
  return true;
});

async function handleMessage(msg, sender) {
  const popupURL = chrome.runtime.getURL('popup/popup.html');
  const passkeyPromptURL = chrome.runtime.getURL('popup/passkey.html');
  const welcome = sender.url === popupURL + '#connect';
  const popup = sender.id === chrome.runtime.id && (sender.url === popupURL || welcome);
  const isPasskeyPrompt =
    sender.id === chrome.runtime.id &&
    typeof sender.url === 'string' &&
    sender.url.startsWith(passkeyPromptURL);
  const isFromContentScript = !popup && !isPasskeyPrompt && Boolean(sender.tab);
  if (msg.type.startsWith('POPUP_') && !popup) throw new Error('popup_only');
  if (msg.type.startsWith('PASSKEY_PROMPT_') && !isPasskeyPrompt) throw new Error('passkey_prompt_only');
  if (isFromContentScript && sender.frameId !== 0) throw new Error('tab_context_required');

  switch (msg?.type) {
    // --- Content Script Messages (STRICT origin authority from `sender.tab.url` & `sender.url`) ---
    case 'CONTENT_SITE': {
      if (!isFromContentScript || sender.frameId !== 0) throw new Error('tab_context_required');
      return validateOriginAndDomain(sender.tab.url, sender.url, sender.origin ?? '');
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
      const originCheck = validateOriginAndDomain(sender.tab.url, sender.url, sender.origin ?? '');
      if (!originCheck.ok) {
        return { locked: false, blocked: true, reason: originCheck.reason, message: originCheck.message, accounts: [] };
      }
      const st = await callBackend('status', msg.userGesture === true ? { active: true } : {});
      if (st.locked) {
        forgetTabHints();
        return {
          locked: true, state: st.state, canUnlock: st.canUnlock, unlock: st.unlock,
          blocked: false, domain: originCheck.domain, accounts: []
        };
      }
      const res = await callBackend('query_domain', { domain: originCheck.domain });
      const accounts = accountsForFill(res.accounts, msg.otpOnly);
      const previousId = recentChoice(sender.tab.id, originCheck.origin);
      return {
        locked: false, blocked: false, domain: originCheck.domain, accounts, viewToken,
        hasSiteAccounts: Boolean(res.accounts?.length),
        previousId: accounts.some((account) => account.id === previousId) ? previousId : null
      };
    }

    // Only opens the desktop's own verification. The page learns nothing about the vault.
    case 'CONTENT_UNLOCK': {
      if (!isFromContentScript) throw new Error('tab_context_required');
      if (msg.userGesture !== true) throw new Error('user_gesture_required');
      const { locked, unlock } = await requestUnlock('device', sender.tab.id);
      return { locked, unlock: unlock || null };
    }

    case 'CONTENT_REQUEST_FILL': {
      if (!isFromContentScript) throw new Error('tab_context_required');
      if (msg.userGesture !== true) throw new Error('user_gesture_required');
      const originCheck = validateOriginAndDomain(sender.tab.url, sender.url, sender.origin ?? '');
      if (!originCheck.ok) throw new Error(originCheck.reason);
      const creds = await callForUser('get_credentials', {
        itemId: msg.itemId,
        expectedDomain: originCheck.domain,
        fields: ['username', 'password', 'totpCode'].filter((f) => Array.isArray(msg.fields) && msg.fields.includes(f))
      });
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
      return callForUser('generate_password', {
        mode: msg.mode || 'random',
        length: msg.length || 22,
        includeSymbols: msg.includeSymbols !== false,
        wordCount: msg.wordCount || 4
      });
    }

    case 'CONTENT_FORM_SUBMIT': {
      if (!isFromContentScript) throw new Error('tab_context_required');
      const originCheck = validateOriginAndDomain(sender.tab.url, sender.url, sender.origin ?? '');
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
      if (!pending || !validateOriginAndDomain(sender.tab.url, sender.url, sender.origin ?? '').ok) return null;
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
      const originCheck = validateOriginAndDomain(sender.tab.url, sender.url, sender.origin ?? '');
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
      const saved = await callForUser('save_item', {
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
      await updateTabBadge(sender.tab.id);
      return saved;
    }

    // --- WebAuthn / FIDO2 Passkey Trusted Extension Window Bridge ---
    // Private keys stay in desktop Rust core; confirmation UI runs strictly inside
    // an extension-origin popup window (`popup/passkey.html`) immune to webpage DOM tampering.
    case 'CONTENT_PASSKEY_CANCEL': {
      if (!isFromContentScript) throw new Error('tab_context_required');
      const pageReqId = String(msg.reqId || '');
      const pageKey = makePageReqKey(sender.tab.id, sender.frameId, pageReqId);
      const promptId = pageReqToPromptId.get(pageKey);
      if (promptId) {
        const existing = pendingPasskeys.get(promptId);
        if (existing && existing.tabId === sender.tab.id) {
          settlePendingPasskey(promptId, { cancelled: true });
        }
      }
      return { cancelled: true };
    }

    case 'CONTENT_PASSKEY_BEGIN': {
      if (!isFromContentScript) throw new Error('tab_context_required');
      const pageReqId = String(msg.reqId || '');
      const action = msg.action === 'create' ? 'create' : (msg.action === 'get' ? 'get' : '');
      const payload = msg.payload || {};
      if (!pageReqId || !action) return { fallback: true };
      if (typeof payload.challenge !== 'string' || !payload.challenge) return { fallback: true };

      const originCheck = validateOriginAndDomain(sender.tab.url, sender.url, sender.origin ?? '', 'passkey');
      if (!originCheck.ok) return { fallback: true };

      if (action === 'create') {
        const uhLen = base64UrlDecodedByteLength(String(payload.userHandle || ''));
        if (uhLen < 1 || uhLen > 64) return { fallback: true };
      }

      // Supersede any older open/in-flight Passkey ceremony on this tab immediately
      // without letting the superseded ceremony silently fall back to native WebAuthn.
      cancelPasskeysForTab(sender.tab.id, { cancelled: true });

      // Generate an unguessable Service-Worker-owned promptId and register BEFORE any
      // async desktop IPC so AbortSignal / navigation / supersede cancels in-flight IPC too.
      const promptId = crypto.randomUUID();
      const pageReqKey = makePageReqKey(sender.tab.id, sender.frameId, pageReqId);

      return await new Promise((resolve) => {
        const timer = setTimeout(() => {
          settlePendingPasskey(promptId, { fallback: true });
        }, 120000);
        const entry = {
          promptId,
          pageReqKey,
          tabId: sender.tab.id,
          origin: originCheck.origin,
          originHost: originCheck.domain,
          rpId: originCheck.domain,
          action,
          payload,
          matches: [],
          excludedMatch: false,
          viewToken: null,
          desktopSessionToken: null,
          windowId: null,
          cancelled: false,
          deciding: false,
          timer,
          resolve
        };
        pendingPasskeys.set(promptId, entry);
        pageReqToPromptId.set(pageReqKey, promptId);

        (async () => {
          try {
            const st = await callBackend('status');
            if (entry.cancelled || pendingPasskeys.get(promptId) !== entry) return;
            if (st.locked || !viewToken) {
              forgetTabHints(true);
              settlePendingPasskey(promptId, { fallback: true });
              return;
            }
            // Bind this ceremony to the active desktop unlock session immediately before querying
            // so any subsequent lock/re-unlock or identity switch cancels it deterministically (`F162`).
            const sessionToken = viewToken;
            entry.viewToken = sessionToken;
            entry.desktopSessionToken = desktopSessionToken;

            const queryRes = await callBackend('passkey_query', {
              originHost: originCheck.domain,
              rpId: String(payload.rpId || originCheck.domain),
              allowedCredentialIds: Array.isArray(payload.allowedCredentialIds) ? payload.allowedCredentialIds : []
            });
            if (entry.cancelled || pendingPasskeys.get(promptId) !== entry) return;
            if (entry.viewToken !== viewToken || entry.desktopSessionToken !== desktopSessionToken) {
              settlePendingPasskey(promptId, { fallback: true });
              return;
            }

            entry.rpId = queryRes.rpId || originCheck.domain;
            entry.matches = Array.isArray(queryRes.passkeys) ? queryRes.passkeys : [];

            if (action === 'create') {
              const excludeSet = new Set(Array.isArray(payload.excludeCredentialIds) ? payload.excludeCredentialIds : []);
              // Keep trusted authenticator choice visible when excluded so users can still fall back
              // to System / Hardware Key (e.g. adding a 2nd key) without leaking existence silently.
              entry.excludedMatch = excludeSet.size > 0 && entry.matches.some((pk) => excludeSet.has(pk.credentialId));
            } else if (entry.matches.length === 0) {
              settlePendingPasskey(promptId, { fallback: true });
              return;
            }

            const promptUrl = `${passkeyPromptURL}?promptId=${encodeURIComponent(promptId)}`;
            chrome.windows.create(
              { url: promptUrl, type: 'popup', focused: true, width: 420, height: 520 },
              (win) => {
                if (chrome.runtime.lastError || !win?.id) {
                  settlePendingPasskey(promptId, { fallback: true });
                  return;
                }
                if (entry.cancelled || pendingPasskeys.get(promptId) !== entry) {
                  closePasskeyWindow(win.id);
                  return;
                }
                entry.windowId = win.id;
              }
            );
          } catch {
            settlePendingPasskey(promptId, { fallback: true });
          }
        })();
      });
    }

    case 'PASSKEY_PROMPT_GET': {
      const promptId = String(msg.promptId || '');
      const entry = pendingPasskeys.get(promptId);
      if (!entry || entry.cancelled) return { active: false };
      if (typeof entry.windowId === 'number' && typeof sender.tab?.windowId === 'number' && sender.tab.windowId !== entry.windowId) {
        return { active: false };
      }
      const st = await callBackend('status');
      if (entry.cancelled || pendingPasskeys.get(promptId) !== entry) return { active: false };
      if (st.locked || entry.viewToken !== viewToken || entry.desktopSessionToken !== desktopSessionToken) {
        settlePendingPasskey(promptId, { fallback: true });
        return { active: false };
      }
      return {
        active: true,
        action: entry.action,
        origin: entry.origin,
        rpId: entry.rpId,
        userName: String(entry.payload?.userName || ''),
        excludedMatch: Boolean(entry.excludedMatch),
        passkeys: entry.matches
      };
    }

    case 'PASSKEY_PROMPT_POLL': {
      const promptId = String(msg.promptId || '');
      const entry = pendingPasskeys.get(promptId);
      if (!entry || entry.cancelled) return { active: false };
      if (typeof entry.windowId === 'number' && typeof sender.tab?.windowId === 'number' && sender.tab.windowId !== entry.windowId) {
        return { active: false };
      }
      const st = await callBackend('status');
      if (entry.cancelled || pendingPasskeys.get(promptId) !== entry) return { active: false };
      if (st.locked || entry.viewToken !== viewToken || entry.desktopSessionToken !== desktopSessionToken) {
        settlePendingPasskey(promptId, { fallback: true });
        return { active: false };
      }
      return { active: true };
    }

    case 'PASSKEY_PROMPT_DECIDE': {
      if (msg.userGesture !== true) throw new Error('user_gesture_required');
      const promptId = String(msg.promptId || '');
      const entry = pendingPasskeys.get(promptId);
      if (!entry || entry.cancelled || entry.deciding) return { settled: false };
      if (typeof entry.windowId === 'number' && typeof sender.tab?.windowId === 'number' && sender.tab.windowId !== entry.windowId) {
        return { settled: false };
      }

      if (msg.decision === 'cancel') {
        settlePendingPasskey(promptId, { cancelled: true });
        return { settled: true };
      }
      if (msg.decision === 'fallback') {
        settlePendingPasskey(promptId, { fallback: true });
        return { settled: true };
      }
      if (msg.decision === 'report_excluded' && entry.action === 'create' && entry.excludedMatch) {
        settlePendingPasskey(promptId, { excluded: true });
        return { settled: true };
      }

      entry.deciding = true;
      try {
        const st = await callBackend('status');
        if (entry.cancelled || pendingPasskeys.get(promptId) !== entry) return { settled: false };
        if (st.locked || entry.viewToken !== viewToken || entry.desktopSessionToken !== desktopSessionToken) {
          settlePendingPasskey(promptId, { fallback: true });
          throw new Error('vault_locked');
        }

        if (msg.decision === 'approve_create' && entry.action === 'create' && !entry.excludedMatch) {
          const excludeSet = new Set(
            Array.isArray(entry.payload?.excludeCredentialIds) ? entry.payload.excludeCredentialIds : []
          );
          if (excludeSet.size > 0) {
            const freshQuery = await callBackend('passkey_query', {
              originHost: entry.originHost,
              rpId: entry.rpId,
              allowedCredentialIds: []
            });
            if (entry.cancelled || pendingPasskeys.get(promptId) !== entry) return { settled: false };
            const freshMatches = Array.isArray(freshQuery.passkeys) ? freshQuery.passkeys : [];
            entry.matches = freshMatches;
            if (freshMatches.some((pk) => excludeSet.has(pk.credentialId))) {
              entry.excludedMatch = true;
              return { settled: false, excludedMatch: true };
            }
          }
          const { clientDataJSON } = await buildWebAuthnClientData(
            'webauthn.create',
            entry.payload?.challenge,
            entry.origin
          );
          if (entry.cancelled || pendingPasskeys.get(promptId) !== entry) return { settled: false };
          let created;
          try {
            created = await callForUser('passkey_create', {
              origin: entry.origin,
              originHost: entry.originHost,
              rpId: entry.rpId,
              rpName: String(entry.payload?.rpName || ''),
              userName: String(entry.payload?.userName || ''),
              userDisplayName: String(entry.payload?.userDisplayName || ''),
              userHandle: String(entry.payload?.userHandle || ''),
              excludeCredentialIds: Array.from(excludeSet),
              expectedSessionToken: entry.desktopSessionToken || '',
              attachToItemId: ''
            });
          } catch (err) {
            if (String(err?.message || '').includes('excluded_credential_exists')) {
              entry.excludedMatch = true;
              return { settled: false, excludedMatch: true };
            }
            throw err;
          }
          await updateTabBadge(entry.tabId);
          // Strip internal vault `itemId`; return strictly public WebAuthn fields to the webpage.
          const publicResult = {
            credentialId: created.credentialId,
            rpId: created.rpId,
            attestationObject: created.attestationObject,
            authenticatorData: created.authenticatorData,
            publicKeySpki: created.publicKeySpki,
            clientDataJSON
          };
          settlePendingPasskey(promptId, { ok: true, result: publicResult });
          return { settled: true };
        }

        if (msg.decision === 'approve_assert' && entry.action === 'get') {
          const chosen = entry.matches.find(
            (m) => m.itemId === String(msg.itemId || '') && m.credentialId === String(msg.credentialId || '')
          );
          if (!chosen) throw new Error('passkey_not_found');
          const { clientDataJSON, clientDataHash } = await buildWebAuthnClientData(
            'webauthn.get',
            entry.payload?.challenge,
            entry.origin
          );
          if (entry.cancelled || pendingPasskeys.get(promptId) !== entry) return { settled: false };
          const asserted = await callForUser('passkey_assert', {
            itemId: chosen.itemId,
            credentialId: chosen.credentialId,
            originHost: entry.originHost,
            rpId: chosen.rpId,
            clientDataHash,
            expectedSessionToken: entry.desktopSessionToken || ''
          });
          const publicResult = {
            credentialId: asserted.credentialId,
            authenticatorData: asserted.authenticatorData,
            signature: asserted.signature,
            userHandle: asserted.userHandle || '',
            clientDataJSON
          };
          settlePendingPasskey(promptId, { ok: true, result: publicResult });
          return { settled: true };
        }

        settlePendingPasskey(promptId, { fallback: true });
        return { settled: true };
      } finally {
        entry.deciding = false;
      }
    }

    // --- Extension Popup Messages (Extension-origin only; reject content scripts!) ---
    case 'POPUP_POLL':
    case 'POPUP_STATUS': {
      const st = await callBackend('status', {
        request: Boolean(msg.request), retry: Boolean(msg.retry), reset: Boolean(msg.reset),
        code: msg.code, attempt: msg.attempt, active: msg.userGesture === true
      });
      if (st.locked || welcome || msg.type === 'POPUP_POLL') return st;
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      const site = await popupSite(tab);
      let siteAccounts = [];
      if (!st.locked && site.ok) {
        const q = await callBackend('query_domain', { domain: site.domain });
        siteAccounts = accountsForFill(q.accounts, site.otpOnly);
      }
      return {
        ...st,
        activeTabId: tab?.id || null,
        activeSite: site,
        siteAccounts
      };
    }

    case 'POPUP_UNLOCK':
      return requestUnlock(msg.password === true ? 'password' : 'device');

    // Reading, scrolling or typing in the popup also keeps the vault open.
    case 'POPUP_ACTIVITY':
      await callForUser('status');
      return {};

    case 'POPUP_LOCK': {
      if (isFromContentScript) throw new Error('popup_only');
      const res = await callBackend('lock');
      await callBackend('status');
      return res;
    }

    case 'POPUP_LIST_ITEMS': {
      if (isFromContentScript) throw new Error('popup_only');
      return callForUser('list_items', {
        query: msg.query || '',
        itemKind: msg.itemKind || '',
        vaultId: msg.vaultId || ''
      });
    }

    case 'POPUP_CREATE_VAULT': {
      if (isFromContentScript) throw new Error('popup_only');
      return callForUser('create_vault', {
        name: msg.name || '',
        icon: msg.icon || 'lock',
        color: msg.color || 'indigo',
        notes: msg.notes || '',
        isDefault: Boolean(msg.isDefault)
      });
    }

    case 'POPUP_GET_CREDENTIALS': {
      if (isFromContentScript) throw new Error('popup_only');
      // The detail view refreshes one-time codes by itself, so those reads are not activity.
      return (msg.otpOnly ? callBackend : callForUser)('get_credentials', {
        itemId: msg.itemId,
        expectedDomain: msg.expectedDomain || undefined,
        fields: msg.expectedDomain ? ['password'] : undefined,
        purpose: msg.otpOnly ? 'otp' : msg.sshOnly ? 'ssh' : 'detail'
      });
    }

    case 'POPUP_MIGRATE': {
      if (!msg.migrationTarget) throw new Error('missing_target');
      const { itemKind, title, domain, domains, username, password, notes, totpSecret, devMeta } = msg.item;
      await callForUser('save_item', {
        itemKind, title, domain, domains: Array.isArray(domains) ? domains : (domain ? [domain] : []),
        username, password, notes, totpSecret, devMeta,
        migrationTarget: msg.migrationTarget
      });
      return { saved: true };
    }

    case 'POPUP_PREVIEW_OTP': {
      if (isFromContentScript) throw new Error('popup_only');
      return callForUser('preview_otp', { raw: msg.raw });
    }

    case 'POPUP_SAVE_ITEM': {
      if (isFromContentScript) throw new Error('popup_only');
      const res = await callForUser('save_item', msg);
      await refreshActiveTabBadge();
      return res;
    }

    case 'POPUP_GENERATE_PASSWORD': {
      if (isFromContentScript) throw new Error('popup_only');
      return callForUser('generate_password', msg);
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

    default:
      throw new Error('unknown_message_type');
  }
}
