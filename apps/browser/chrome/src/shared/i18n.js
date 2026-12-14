/**
 * Keyfold Chrome Extension — 5-Locale Runtime backed directly by MV3 `_locales/{zh_CN,zh_TW,en,ja,ru}/messages.json`.
 */

const STORAGE_KEY = 'keyfold_locale';
const LOCALE_TO_DIR = {
  'zh-Hans': 'zh_CN',
  'zh-Hant': 'zh_TW',
  en: 'en',
  ja: 'ja',
  ru: 'ru'
};

const cache = {};
let pref = 'system';
let activeLocale = 'zh-Hans';
let dict = {};
let fallbackDict = {};
const listeners = new Set();

function detectSystemLocale() {
  const raw = (
    (typeof chrome !== 'undefined' && chrome.i18n?.getUILanguage?.()) ||
    (typeof navigator !== 'undefined' && navigator.language) ||
    'en'
  ).toLowerCase();
  if (raw.startsWith('zh')) {
    if (raw.includes('tw') || raw.includes('hk') || raw.includes('mo') || raw.includes('hant')) {
      return 'zh-Hant';
    }
    return 'zh-Hans';
  }
  if (raw.startsWith('ja')) return 'ja';
  if (raw.startsWith('ru')) return 'ru';
  return 'en';
}

function resolveLocale(choice) {
  if (choice && choice !== 'system' && LOCALE_TO_DIR[choice]) return choice;
  return detectSystemLocale();
}

function chromeKey(k) {
  return String(k).replace(/[^a-zA-Z0-9]/g, '_');
}

async function loadMessages(localeId) {
  if (cache[localeId]) return cache[localeId];
  const dir = LOCALE_TO_DIR[localeId] || 'en';
  const url =
    typeof chrome !== 'undefined' && chrome.runtime?.getURL
      ? chrome.runtime.getURL(`_locales/${dir}/messages.json`)
      : new URL(`../../_locales/${dir}/messages.json`, import.meta.url).href;
  const resp = await fetch(url);
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  const raw = await resp.json();
  const flat = {};
  for (const [k, v] of Object.entries(raw)) {
    if (v && typeof v.message === 'string') flat[k] = v.message;
  }
  cache[localeId] = flat;
  return flat;
}

export function t(key, params) {
  const ck = chromeKey(key);
  const template = dict[ck] ?? fallbackDict[ck] ?? key;
  if (!params) return template;
  return String(template).replace(/\{([a-zA-Z0-9_]+)\}/g, (_, k) =>
    params[k] !== undefined && params[k] !== null ? String(params[k]) : `{${k}}`
  );
}

export function applyDomI18n(root = document) {
  if (typeof document !== 'undefined') {
    document.documentElement.lang =
      activeLocale === 'zh-Hans' ? 'zh-CN' : activeLocale === 'zh-Hant' ? 'zh-TW' : activeLocale;
  }
  root.querySelectorAll('[data-i18n]').forEach((el) => {
    const k = el.getAttribute('data-i18n');
    if (k) el.textContent = t(k);
  });
  root.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
    const k = el.getAttribute('data-i18n-placeholder');
    if (k) el.setAttribute('placeholder', t(k));
  });
  root.querySelectorAll('select.kf-lang-select').forEach((sel) => {
    sel.innerHTML = [
      ['system', `🌐 ${t('lang.system')}`],
      ['zh-Hans', '简体中文'],
      ['zh-Hant', '繁體中文'],
      ['en', 'English'],
      ['ja', '日本語'],
      ['ru', 'Русский']
    ]
      .map(([v, lbl]) => `<option value="${v}" ${pref === v ? 'selected' : ''}>${lbl}</option>`)
      .join('');
  });
}

export async function initI18n() {
  if (typeof chrome !== 'undefined' && chrome.storage?.local) {
    try {
      const saved = await chrome.storage.local.get(STORAGE_KEY);
      if (saved && typeof saved[STORAGE_KEY] === 'string') pref = saved[STORAGE_KEY];
    } catch {}
  } else if (typeof localStorage !== 'undefined') {
    pref = localStorage.getItem(STORAGE_KEY) || 'system';
  }

  fallbackDict = await loadMessages('en').catch(() => ({}));
  activeLocale = resolveLocale(pref);
  dict = await loadMessages(activeLocale).catch(() => fallbackDict);
  if (typeof document !== 'undefined') {
    applyDomI18n(document);
    document.querySelectorAll('select.kf-lang-select').forEach((sel) => {
      sel.addEventListener('change', (e) => setLocale(e.target.value));
    });
  }
  return activeLocale;
}

export async function setLocale(nextPref) {
  pref = nextPref === 'system' || LOCALE_TO_DIR[nextPref] ? nextPref : 'system';
  if (typeof chrome !== 'undefined' && chrome.storage?.local) {
    try {
      await chrome.storage.local.set({ [STORAGE_KEY]: pref });
    } catch {}
  } else if (typeof localStorage !== 'undefined') {
    localStorage.setItem(STORAGE_KEY, pref);
  }
  activeLocale = resolveLocale(pref);
  dict = await loadMessages(activeLocale).catch(() => fallbackDict);
  if (typeof document !== 'undefined') applyDomI18n(document);
  listeners.forEach((fn) => fn(activeLocale));
  return activeLocale;
}

export function onLocaleChange(fn) {
  listeners.add(fn);
}

export function getActiveLocale() {
  return activeLocale;
}
