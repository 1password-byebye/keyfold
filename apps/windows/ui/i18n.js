/* Keyfold for Windows — 5-Locale Runtime (zh-Hans, zh-Hant, en, ja, ru) */
'use strict';

window.KeyfoldI18n = (() => {
  const SUPPORTED = ['zh-Hans', 'zh-Hant', 'en', 'ja', 'ru'];
  const cache = {};
  let pref = 'system';
  let activeLocale = 'zh-Hans';
  let dict = {};
  let fallbackDict = {};
  const listeners = new Set();

  function detectSystemLocale() {
    const raw = (navigator.language || 'en').toLowerCase();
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
    if (choice && choice !== 'system' && SUPPORTED.includes(choice)) return choice;
    return detectSystemLocale();
  }

  async function fetchLocale(id) {
    if (cache[id]) return cache[id];
    const resp = await fetch(`/locales/${id}.json`, { credentials: 'same-origin' });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    cache[id] = data;
    return data;
  }

  function format(template, params) {
    if (!params) return template;
    return String(template).replace(/\{([a-zA-Z0-9_]+)\}/g, (_, k) =>
      params[k] !== undefined && params[k] !== null ? String(params[k]) : `{${k}}`
    );
  }

  function t(key, params) {
    const raw = dict[key] ?? fallbackDict[key] ?? key;
    return format(raw, params);
  }

  function applyDom(root = document) {
    document.documentElement.lang = activeLocale === 'zh-Hans' ? 'zh-CN' : activeLocale === 'zh-Hant' ? 'zh-TW' : activeLocale;
    root.querySelectorAll('[data-i18n]').forEach((el) => {
      const k = el.getAttribute('data-i18n');
      if (k) el.textContent = t(k);
    });
    root.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
      const k = el.getAttribute('data-i18n-placeholder');
      if (k) el.setAttribute('placeholder', t(k));
    });
    root.querySelectorAll('[data-i18n-title]').forEach((el) => {
      const k = el.getAttribute('data-i18n-title');
      if (k) el.setAttribute('title', t(k));
    });
    root.querySelectorAll('select.kf-lang-select').forEach((sel) => {
      sel.innerHTML = [
        ['system', t('lang.system')],
        ['zh-Hans', '简体中文'],
        ['zh-Hant', '繁體中文'],
        ['en', 'English'],
        ['ja', '日本語'],
        ['ru', 'Русский']
      ].map(([v, lbl]) => `<option value="${v}" ${pref === v ? 'selected' : ''}>${lbl}</option>`).join('');
    });
  }

  async function init(language) {
    if (SUPPORTED.includes(language)) pref = language;
    fallbackDict = await fetchLocale('en').catch(() => ({}));
    activeLocale = resolveLocale(pref);
    dict = await fetchLocale(activeLocale).catch(() => fallbackDict);
    applyDom();
    document.querySelectorAll('select.kf-lang-select').forEach((sel) => {
      sel.addEventListener('change', (e) => {
        setLocale(e.target.value);
      });
    });
  }

  async function setLocale(nextPref) {
    pref = nextPref === 'system' || SUPPORTED.includes(nextPref) ? nextPref : 'system';
    const requested = resolveLocale(pref);
    const next = await fetchLocale(requested).catch(() => fallbackDict);
    if (requested !== resolveLocale(pref)) return;
    activeLocale = requested;
    dict = next;
    applyDom();
    listeners.forEach((fn) => fn(activeLocale));
  }

  function onChange(fn) {
    listeners.add(fn);
  }

  return {
    init,
    t,
    setLocale,
    applyDom,
    onChange,
    getLocale: () => activeLocale,
    getPreference: () => pref
  };
})();
