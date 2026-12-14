/**
 * Keyfold Chrome Extension Popup Controller (Indigo 21).
 */

import {
  computeWebCryptoTotp,
  formatDatabaseAddress,
  formatServerAddress,
  parseDatabaseAddress,
  parseOtpInput,
  parseServerAddress
} from '../src/shared/security.js';
import { decodeQrFromImageBlob } from '../src/shared/qr_decoder.js';
import { initI18n, onLocaleChange, t } from '../src/shared/i18n.js';

const $ = (id) => document.getElementById(id);

const VAULT_COLOR_HEX = {
  indigo: '#3E5176',
  emerald: '#087567',
  amber: '#C4710E',
  rose: '#C32B41',
  violet: '#6D44B8',
  teal: '#0E7C86',
  slate: '#5A6577'
};

let appState = null;
let currentTab = 'Site';
let vaultFilterId = 'all';
let vaultKindFilter = 'all';
let editorKind = 'login';
let genMode = 'random';
let editingItemId = null;
let editingBaseDevMeta = {};
let editingBaseDomain = '';
let editingBaseUsername = '';
let detailItem = null;
let totpTimer = null;

function vaultColorHex(color) {
  return VAULT_COLOR_HEX[color] || VAULT_COLOR_HEX.indigo;
}

function renderVaultTag(name, color) {
  if (!name) return '';
  return `<span class="vault-tag"><span class="vault-dot" style="background:${vaultColorHex(color)}"></span>${esc(name)}</span>`;
}

function kindMeta(kind) {
  const k = ['login', 'apiCredential', 'server', 'database', 'secureNote'].includes(kind) ? kind : 'login';
  return {
    title: t(`kind.${k}`),
    short: t(`kind.${k}Short`),
    titleLabel: t(`kind.${k}`),
    titlePlaceholder: t(`kind.titleHint.${k}`),
    domainLabel: k === 'login' ? t('kind.domainExactNotice') : t('kind.isolationNotice'),
    userLabel: t(`kind.userLabel.${k}`),
    passwordLabel: t(`kind.pwLabel.${k}`)
  };
}

function buildQuickCopySnippet(creds) {
  const kind = creds.itemKind || 'login';
  const m = creds.devMeta || {};
  if (kind === 'apiCredential') {
    const p = (m.envPrefix || 'API').trim().toUpperCase() || 'API';
    if (creds.username) {
      const lines = [
        `export ${p}_ACCESS_KEY_ID='${creds.username}'`,
        `export ${p}_SECRET_ACCESS_KEY='${creds.password || ''}'`
      ];
      if (m.endpoint) lines.push(`export ${p}_REGION='${m.endpoint.trim()}'`);
      return {
        label: t('dev.quickCopyExport'),
        hint: `export ${p}_ACCESS_KEY_ID / SECRET_ACCESS_KEY`,
        value: lines.join('\n')
      };
    }
    if (creds.password) {
      return {
        label: t('dev.quickCopyExport'),
        hint: `export ${p}_API_KEY='••••••'`,
        value: `export ${p}_API_KEY='${creds.password}'`
      };
    }
    return null;
  }
  if (kind === 'server') {
    const host = (m.host || '').trim();
    if (!host) return null;
    const user = (creds.username || 'root').trim() || 'root';
    const port = (m.port || '').trim();
    const portArg = port && port !== '22' ? ` -p ${port}` : '';
    const jumpArg = m.jumpHost ? ` -J ${m.jumpHost.trim()}` : '';
    const cmd = `ssh${jumpArg} ${user}@${host}${portArg}`;
    return { label: t('dev.quickCopySsh'), hint: cmd, value: cmd };
  }
  if (kind === 'database') {
    const host = (m.host || '').trim();
    if (!host) return null;
    const eng = (m.dbEngine || 'PostgreSQL').toLowerCase();
    const port = (m.port || '').trim();
    const db = (m.databaseName || '').trim();
    const u = creds.username || '';
    const pw = creds.password || '';
    if (eng.includes('redis')) {
      const p = port || '6379';
      const auth = pw ? `:${pw}@` : '';
      return {
        label: `${t('dev.quickCopyDb')} (Redis)`,
        hint: `redis://${pw ? ':••••@' : ''}${host}:${p}/${db || '0'}`,
        value: `redis://${auth}${host}:${p}/${db || '0'}`
      };
    }
    if (eng.includes('mongo')) {
      const p = port || '27017';
      return {
        label: `${t('dev.quickCopyDb')} (MongoDB)`,
        hint: `mongodb://${u}:••••@${host}:${p}/${db}`,
        value: `mongodb://${u}:${pw}@${host}:${p}/${db}`
      };
    }
    if (eng.includes('mysql')) {
      const p = port || '3306';
      return {
        label: `${t('dev.quickCopyDb')} (MySQL)`,
        hint: `mysql://${u}:••••@${host}:${p}/${db}`,
        value: `mysql://${u}:${pw}@${host}:${p}/${db}`
      };
    }
    const p = port || '5432';
    const ssl = m.sslMode ? `?sslmode=${m.sslMode.trim()}` : '';
    return {
      label: `${t('dev.quickCopyDb')} (PostgreSQL)`,
      hint: `postgresql://${u}:••••@${host}:${p}/${db}${ssl}`,
      value: `postgresql://${u}:${pw}@${host}:${p}/${db}${ssl}`
    };
  }
  if (kind === 'secureNote' && creds.notes) {
    return {
      label: t('dev.quickCopyNote'),
      hint: `${(m.noteFormat || 'TEXT').toUpperCase()} · ${creds.notes.length}`,
      value: creds.notes
    };
  }
  return null;
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function sendBg(msg) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(msg, (resp) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
      } else if (!resp || !resp.ok) {
        reject(new Error(resp?.error || 'request_failed'));
      } else {
        resolve(resp.data);
      }
    });
  });
}

let toastHandle = null;
function showToast(text) {
  const el = $('toast');
  el.textContent = text;
  el.classList.remove('hidden');
  clearTimeout(toastHandle);
  toastHandle = setTimeout(() => el.classList.add('hidden'), 2400);
}

async function copySecret(text, label) {
  await navigator.clipboard.writeText(text);
  showToast(`✓ ${t('app.copied', { label })}`);
}

const welcome = location.hash === '#connect';
document.documentElement.classList.toggle('welcome', welcome);
let refreshing = false;
let legacyVault;
let legacyIdentities = [];

async function refreshState(options = {}) {
  if (refreshing && options.poll) return;
  refreshing = true;
  try {
    let next = await sendBg({ type: options.poll ? 'POPUP_POLL' : 'POPUP_STATUS', ...options });
    if (options.poll && next.state === appState?.state && next.sasCode === appState?.sasCode
        && next.attempt === appState?.attempt && next.activeIdentityId === appState?.activeIdentityId) return;
    if (options.poll && !next.locked) next = await sendBg({ type: 'POPUP_STATUS' });
    if (appState?.activeIdentityId !== next.activeIdentityId) {
      closeSheet();
      vaultFilterId = 'all';
    }
    appState = next;
    if (vaultFilterId !== 'all' && !(appState.vaults || []).some((v) => v.id === vaultFilterId)) {
      vaultFilterId = 'all';
    }
    if (!welcome && !next.locked && !legacyVault) {
      const { LocalEncryptedVault } = await import('../src/shared/local_vault.js');
      legacyVault = new LocalEncryptedVault({ get: async (key) => (await chrome.storage.local.get(key))[key] });
      legacyIdentities = (await legacyVault.status()).identities;
      $('legacyIdentity').replaceChildren(...legacyIdentities.map((id) => new Option(id.displayName, id.id)));
    }
  } catch {
    appState = { locked: true, state: 'offline' };
  } finally {
    refreshing = false;
  }
  render();
}

function render() {
  if (!appState) return;
  const channel = $('channelPill');
  channel.textContent = t(!appState.locked ? 'chrome.channelDesktop' :
    ['locked', 'pending', 'code', 'pair'].includes(appState.state) ? 'bridge.found' : 'bridge.notConnected');
  channel.classList.toggle('connected', !appState.locked);
  channel.classList.toggle('found', ['code', 'pending', 'locked', 'pair'].includes(appState.state));
  $('btnAddTop').title = t('app.add');
  $('btnLockTop').title = t('app.lock');
  $('topLangSelect').parentElement.title = t('lang.label');

  $('autoLockSelect').value = String(appState.autoLockMinutes || 5);

  $('welcomeDone').classList.toggle('hidden', !welcome || appState.locked);
  if (appState.state !== 'code') $('pairInput').value = '';
  if (welcome && !appState.locked) {
    $('lockedView').classList.add('hidden');
    return;
  }
  if (appState.locked) {
    closeSheet();
    vaultFilterId = 'all';
    $('vaultFilterBar').replaceChildren();
    $('vaultFilterBar').classList.add('hidden');
    $('quickCreateVaultForm').classList.add('hidden');
    $('siteAccountsList').replaceChildren();
    $('vaultItemsList').replaceChildren();
    $('siteStatusCard').replaceChildren();
    $('genPreview').textContent = '';
    $('siteSearch').value = '';
    $('btnAddTop').classList.add('hidden');
    $('btnLockTop').classList.add('hidden');
    $('unlockedView').classList.add('hidden');
    $('bottomNav').classList.add('hidden');
    $('lockedView').classList.remove('hidden');

    for (const el of $('editorForm').querySelectorAll('input, textarea')) el.value = '';
    $('legacyPassword').value = '';
    $('vaultSearch').value = '';
    $('migrationResult').textContent = '';
    $('migrationHint').textContent = '';
    $('bridgeDetails').replaceChildren();
    $('sheetTitle').textContent = '';
    $('edErr').textContent = '';
    $('toast').classList.add('hidden');
    const state = appState.state;
    const code = state === 'pending' && appState.sasCode;
    $('lockedTitle').textContent = t('bridge.' + state);
    $('lockedSub').textContent = t('bridge.' + state + 'Hint');
    $('pairCode').classList.toggle('hidden', !code);
    $('pairCode').textContent = code || '';
    const manual = ['denied', 'revoked', 'pair'].includes(state);
    const entering = state === 'code';
    $('pairForm').classList.toggle('hidden', !entering);
    if (entering) {
      $('pairInput').value = '';
      $('pairError').classList.toggle('hidden', !appState.incorrect);
      $('submitCode').disabled = true;
      $('pairInput').focus();
    }
    $('connectHelp').classList.toggle('hidden', manual || entering || state === 'cooldown');
    $('connectHelp').textContent = t(code ? 'bridge.compare' : 'bridge.auto');
    $('btnConnect').classList.toggle('hidden', Boolean(code) || entering || state === 'cooldown');
    $('getDesktop').classList.toggle('hidden', state !== 'missing');
    $('btnConnect').textContent = t(manual
      ? 'bridge.request' : 'chrome.reconnectNative');
    return;
  }

  $('migrationCard').classList.toggle('hidden', !legacyIdentities.length);
  $('showMigration').classList.toggle('hidden', !legacyIdentities.length);
  $('migrationHint').textContent = t('bridge.migrateHint', { name: appState.identityName });
  // Unlocked view
  $('lockedView').classList.add('hidden');
  $('btnAddTop').classList.remove('hidden');
  $('btnLockTop').classList.remove('hidden');
  $('unlockedView').classList.remove('hidden');
  $('bottomNav').classList.remove('hidden');

  renderSiteTab();
  renderVaultFilterBar();
  renderSecurityTab();
  if (currentTab === 'Vault') loadVaultItems();
  if (currentTab === 'Gen') runGenerator();
}

function renderVaultFilterBar() {
  const bar = $('vaultFilterBar');
  if (!bar) return;
  const vaults = appState?.vaults || [];
  if (!vaults.length) {
    bar.classList.add('hidden');
    bar.replaceChildren();
    return;
  }
  bar.classList.remove('hidden');
  bar.innerHTML = [
    `<button type="button" class="chip vault-chip ${vaultFilterId === 'all' ? 'active' : ''}" data-vid="all">${esc(t('vault.allVaults'))}</button>`,
    ...vaults.map((v) => `
      <button type="button" class="chip vault-chip ${vaultFilterId === v.id ? 'active' : ''}" data-vid="${esc(v.id)}">
        <span class="vault-dot" style="background:${vaultFilterId === v.id ? '#fff' : vaultColorHex(v.color)}"></span>
        <span>${esc(v.name)}</span>
      </button>`),
    `<button type="button" class="chip vault-chip" id="btnChipCreateVault" title="${esc(t('vault.create'))}">＋</button>`
  ].join('');

  bar.querySelectorAll('[data-vid]').forEach((btn) => {
    btn.addEventListener('click', () => {
      vaultFilterId = btn.dataset.vid || 'all';
      renderVaultFilterBar();
      loadVaultItems();
    });
  });
  $('btnChipCreateVault')?.addEventListener('click', () => {
    const form = $('quickCreateVaultForm');
    form.classList.toggle('hidden');
    if (!form.classList.contains('hidden')) {
      $('quickVaultErr').textContent = '';
      $('quickVaultName').value = '';
      $('quickVaultName').focus();
    }
  });
}

function renderSiteTab() {
  const site = appState.activeSite || { ok: false, message: '无活动标签页' };
  const statusEl = $('siteStatusCard');
  const listEl = $('siteAccountsList');
  const newBtn = $('btnNewForSite');

  const search = $('siteSearch');
  const accounts = appState.siteAccounts || [];
  const searchable = site.ok && accounts.length > 4;
  newBtn.classList.toggle('hidden', !site.ok);
  search.classList.toggle('hidden', !searchable);
  if (!searchable) search.value = '';
  if (!site.ok) {
    const blocked = ['insecure_scheme', 'homograph_non_ascii', 'homograph_punycode', 'cross_origin_iframe'].includes(site.reason);
    statusEl.className = `callout ${blocked ? 'danger' : 'neutral'}`;
    statusEl.innerHTML = `<strong>${esc(t(blocked ? 'chrome.blocked' : 'chrome.unavailable'))}</strong><br/>${esc(site.message)}`;
    listEl.replaceChildren();
    return;
  }

  const commonTitle = accounts[0]?.title;
  const shared = commonTitle && accounts.every((acc) => acc.title === commonTitle);
  statusEl.className = 'site-heading';
  statusEl.innerHTML = `
    <div class="site-name">
      <h1>${esc(shared ? commonTitle : site.domain)}</h1>
      <div class="domain">
        <svg viewBox="0 0 24 24"><path d="m12 2 8 3v6q0 6-8 11-8-5-8-11V5zM9 12l2 2 4-4"/></svg>
        <bdi>${esc(shared && commonTitle !== site.domain ? site.domain : t('chrome.tabSite'))}</bdi>
      </div>
    </div>
    <span class="account-count">${esc(t('chrome.accountCount', { count: accounts.length }))}</span>`;

  const query = search.value.trim().toLowerCase();
  const visible = accounts.filter((acc) => [acc.username, acc.title].some((v) => v?.toLowerCase().includes(query)));
  if (!visible.length) {
    const key = accounts.length ? 'chrome.noMatches' : site.otpOnly ? 'chrome.content.noTotp' : 'chrome.content.noAccounts';
    listEl.innerHTML = `<p class="empty-site">${esc(t(key))}</p>`;
    return;
  }
  const multiVault = (appState.vaults || []).length > 1;
  listEl.innerHTML = visible.map((acc) => {
    const name = acc.username || acc.title || site.domain;
    const letter = Array.from(name)[0].toUpperCase();
    const info = [
      !shared && acc.title && acc.title !== name ? esc(acc.title) : '',
      multiVault && acc.vaultName ? renderVaultTag(acc.vaultName, acc.vaultColor) : '',
      acc.isDefault && accounts.length > 1 ? esc(t('chrome.defaultAccount')) : '',
      acc.hasTotp ? `<span class="totp-tag"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>${esc(t('otp.code'))}</span>` : ''
    ].filter(Boolean);
    return `<div class="site-row">
      <button class="account" data-open-id="${esc(acc.id)}" title="${esc(t('chrome.sheetDetail'))} · ${esc(name)}">
        <span aria-hidden="true" class="avatar" data-tone="${letter.codePointAt(0) % 5}">${esc(letter)}</span>
        <span class="account-info">
          <bdi>${esc(name)}</bdi>
          ${info.length ? `<span class="account-meta">${info.join('<i></i>')}</span>` : ''}
        </span>
      </button>
      <button class="icon-btn" data-copy-pw-id="${esc(acc.id)}" title="${esc(t('chrome.copyPassword'))}" aria-label="${esc(t('chrome.copyPassword'))} · ${esc(name)}">
        <svg viewBox="0 0 24 24"><rect x="8" y="8" width="12" height="13" rx="3"/><path d="M15 5a2 2 0 0 0-2-2H6a3 3 0 0 0-3 3v8a2 2 0 0 0 2 2"/></svg>
      </button>
      <button class="fill-btn" data-fill-id="${esc(acc.id)}" aria-label="${esc(t('chrome.fillNow'))} · ${esc(name)}">${esc(t('chrome.fillNow'))}</button>
    </div>`;
  }).join('');

  listEl.querySelectorAll('[data-open-id]').forEach((el) => {
    el.addEventListener('click', () => openDetail(el.getAttribute('data-open-id')));
  });
  listEl.querySelectorAll('[data-fill-id]').forEach((btn) => {
    btn.addEventListener('click', async (event) => {
      if (!event.isTrusted) return;
      try {
        const res = await sendBg({
          type: 'POPUP_FILL_ACTIVE_TAB', itemId: btn.getAttribute('data-fill-id'),
          tabId: appState.activeTabId, origin: site.origin
        });
        showToast(t(`chrome.content.${res.result}`));
      } catch (e) {
        showToast(`填充失败：${e.message}`);
      }
    });
  });
  listEl.querySelectorAll('[data-copy-pw-id]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        const creds = await sendBg({
          type: 'POPUP_GET_CREDENTIALS',
          itemId: btn.getAttribute('data-copy-pw-id'),
          expectedDomain: site.domain
        });
        await copySecret(creds.password, '密码');
      } catch (e) {
        showToast(`读取失败：${e.message}`);
      }
    });
  });
}

async function loadVaultItems() {
  const query = $('vaultSearch').value || '';
  try {
    const res = await sendBg({
      type: 'POPUP_LIST_ITEMS',
      query,
      itemKind: vaultKindFilter === 'all' ? '' : vaultKindFilter,
      vaultId: vaultFilterId === 'all' ? '' : vaultFilterId
    });
    const items = res.items || [];
    if (appState?.locked) return;
    const listEl = $('vaultItemsList');
    if (items.length === 0) {
      listEl.innerHTML = '<div class="card"><p class="muted-sm" style="margin:0">这个分类里没有匹配的记录。</p></div>';
      return;
    }
    const showVaultTag = vaultFilterId === 'all' && (appState?.vaults || []).length > 1;
    listEl.innerHTML = items
      .map((it) => {
        const kind = it.itemKind || 'login';
        const km = kindMeta(kind);
        const sub = kind === 'login'
          ? `${it.username || ''}${it.domain ? ` · ${it.domain}` : ''}`
          : (it.subtitle || it.username || km.title);
        const badge = kind !== 'login'
          ? `<span class="pill dev">${esc(km.short)}</span>`
          : (it.hasTotp ? `<span class="pill ok">${esc(t('otp.code'))}</span>` : '<span class="pill">查看 ›</span>');
        const vTag = showVaultTag && it.vaultName ? renderVaultTag(it.vaultName, it.vaultColor) : '';
        return `
        <div class="item-card">
          <button class="item-top" data-open-id="${esc(it.id)}">
            <div>
              <div class="item-title">${esc(it.title)}</div>
              <div class="item-sub">${esc(sub)}</div>
            </div>
            <div style="display:flex;flex-direction:column;align-items:flex-end;gap:4px;flex:none">
              ${badge}
              ${vTag}
            </div>
          </button>
        </div>`;
      })
      .join('');
    listEl.querySelectorAll('[data-open-id]').forEach((el) => {
      el.addEventListener('click', () => openDetail(el.getAttribute('data-open-id')));
    });
  } catch (e) {
    showToast(`加载失败：${e.message}`);
  }
}

async function openDetail(itemId) {
  clearInterval(totpTimer);
  try {
    const creds = await sendBg({ type: 'POPUP_GET_CREDENTIALS', itemId });
    if (appState?.locked) return;
    const kind = creds.itemKind || 'login';
    const km = kindMeta(kind);
    const m = creds.devMeta || {};
    detailItem = creds;
    editingItemId = creds.id;
    $('sheetTitle').textContent = creds.title || creds.domain || km.title;
    $('btnEditMode').classList.remove('hidden');
    $('editorForm').classList.add('hidden');
    $('detailContent').classList.remove('hidden');
    $('editorSheet').classList.remove('hidden');
    $('editorSheet').scrollTop = 0;

    let revealed = false;
    let revealedSshKey = false;
    const snippet = buildQuickCopySnippet(creds);

    const buildMetaRows = () => {
      const rows = [];
      const add = (label, val, mono = false) => {
        const clean = String(val || '').trim();
        if (clean) rows.push({ label, val: clean, mono });
      };
      if (kind === 'apiCredential') {
        add(t('dev.provider'), m.provider);
        add(t('dev.endpoint'), m.endpoint, true);
        add(t('dev.envPrefix'), (m.envPrefix || '').toUpperCase(), true);
        add(t('dev.scope'), m.scope);
        add(t('dev.expiresAt'), m.expiresAt, true);
        add(t('field.url'), creds.domain, true);
      } else if (kind === 'server') {
        add(t('dev.host'), m.host, true);
        add(t('dev.port'), m.port || '22', true);
        add(t('dev.jumpHost'), m.jumpHost, true);
        add(t('dev.sshPublicKey'), m.sshPublicKey, true);
      } else if (kind === 'database') {
        add(t('dev.dbEngine'), m.dbEngine);
        add(t('dev.host'), m.host, true);
        add(t('dev.port'), m.port, true);
        add(t('dev.dbName'), m.databaseName, true);
        add(t('dev.sslMode'), m.sslMode, true);
      } else if (kind === 'secureNote') {
        add(t('dev.noteFormat'), (m.noteFormat || 'text').toUpperCase(), true);
        add(t('field.url'), creds.domain, true);
      }
      return rows;
    };

    const renderDetailBody = () => {
      const showUser = kind === 'login' || Boolean(creds.username);
      const showPw = kind === 'login' || Boolean(creds.password);
      const metaRows = buildMetaRows();
      const hasSshPem = kind === 'server' && Boolean(m.sshPrivateKey && m.sshPrivateKey.trim());

      $('detailContent').innerHTML = `
        ${creds.vaultName && (appState?.vaults || []).length > 1 ? `<div style="margin-bottom:8px;display:flex;align-items:center;gap:6px"><span class="muted-sm" style="margin:0">${esc(t('vault.belongsTo'))}:</span>${renderVaultTag(creds.vaultName, creds.vaultColor)}</div>` : ''}
        ${kind !== 'login' ? `<div class="iso-note">🛡️ <strong>${esc(km.title)}</strong> · ${esc(t('kind.isolationNotice'))}</div>` : ''}
        ${
          snippet
            ? `<button id="dtQuickCopy" class="quick-copy-card" type="button">
                <div>
                  <div class="quick-copy-title">${esc(snippet.label)}</div>
                  <div class="quick-copy-hint">${esc(snippet.hint)}</div>
                </div>
                <span class="pill">${esc(t('app.copy'))}</span>
              </button>`
            : ''
        }
        ${
          showUser || showPw || kind === 'login'
            ? `<div class="card">
                ${
                  kind === 'login'
                    ? `<div class="field-label">${esc(t('field.url'))}</div>
                       <div style="font-family:ui-monospace,monospace;font-size:13px;margin-bottom:10px">${esc(creds.domain)}</div>`
                    : ''
                }
                ${
                  showUser
                    ? `<div class="field-label">${esc(km.userLabel)}</div>
                       <div class="row-between" style="margin-bottom:${showPw ? '10px' : '0'}">
                         <span style="word-break:break-all;${kind !== 'login' ? 'font-family:ui-monospace,monospace;font-size:12.5px' : ''}">${esc(creds.username)}</span>
                         <button id="dtCopyUser" class="btn secondary" style="width:62px;flex:none;padding:6px">${esc(t('app.copy'))}</button>
                       </div>`
                    : ''
                }
                ${
                  showPw
                    ? `<div class="field-label">${esc(km.passwordLabel)}</div>
                       <div class="row-between">
                         <span style="font-family:ui-monospace,monospace;word-break:break-all">${revealed ? esc(creds.password) : '••••••••••••••••'}</span>
                         <div class="row-gap">
                           <button id="dtTogglePw" class="btn secondary" style="width:52px;padding:6px">${esc(revealed ? t('app.hide') : t('app.show'))}</button>
                           <button id="dtCopyPw" class="btn primary" style="width:56px;padding:6px">${esc(t('app.copy'))}</button>
                         </div>
                       </div>`
                    : ''
                }
              </div>`
            : ''
        }
        ${
          metaRows.length > 0 || hasSshPem
            ? `<div class="card">
                <div class="spec-list">
                  ${metaRows
                    .map(
                      (r, idx) => `
                    <div class="spec-row" style="align-items:center">
                      <div style="min-width:0;flex:1">
                        <div class="field-label" style="margin-bottom:2px">${esc(r.label)}</div>
                        <div style="word-break:break-all;${r.mono ? 'font-family:ui-monospace,monospace;font-size:12px' : ''}">${esc(r.val)}</div>
                      </div>
                      <button class="btn secondary" data-copy-meta-idx="${idx}" style="width:54px;flex:none;padding:5px">${esc(t('app.copy'))}</button>
                    </div>`
                    )
                    .join('')}
                  ${
                    hasSshPem
                      ? `<div class="spec-row" style="flex-direction:column;align-items:stretch;gap:6px">
                          <div class="row-between">
                            <span class="field-label" style="margin:0">${esc(t('dev.sshPrivateKey'))}</span>
                            <div class="row-gap">
                              <button id="dtToggleSsh" class="btn secondary" style="width:52px;padding:5px">${esc(revealedSshKey ? t('app.hide') : t('app.show'))}</button>
                              <button id="dtCopySsh" class="btn primary" style="width:74px;padding:5px">${esc(t('app.copy'))}</button>
                            </div>
                          </div>
                          ${
                            revealedSshKey
                              ? `<div class="code-box" style="white-space:pre-wrap;max-height:130px;overflow-y:auto">${esc(m.sshPrivateKey)}</div>`
                              : `<div style="font-family:ui-monospace,monospace;color:var(--sub)">${esc(t('dev.sshPemHidden'))}</div>`
                          }
                        </div>`
                      : ''
                  }
                </div>
              </div>`
            : ''
        }
        ${
          creds.hasTotp
            ? `<div class="card">
                <div class="row-between">
                  <div>
                    <div class="field-label">${esc(t('otp.labelDefault'))}</div>
                    <div id="dtTotpDigits" style="font-family:ui-monospace,monospace;font-size:24px;font-weight:700;color:#3E5176">${esc(creds.totpCode || '------')}</div>
                  </div>
                  <div class="row-gap">
                    <span id="dtTotpRem" class="pill">${creds.totpRemaining || 30}s</span>
                    <button id="dtCopyTotp" class="btn secondary" style="width:64px;padding:6px">${esc(t('app.copy'))}</button>
                  </div>
                </div>
              </div>`
            : ''
        }
        ${
          creds.notes
            ? `<div class="card">
                <div class="row-between" style="margin-bottom:6px">
                  <div class="field-label" style="margin:0">${esc(kind === 'secureNote' ? t('dev.noteBody') : t('dev.notes'))}</div>
                  ${kind === 'secureNote' ? `<button id="dtCopyNote" class="btn secondary" style="width:68px;padding:5px">${esc(t('app.copy'))}</button>` : ''}
                </div>
                <div style="white-space:pre-wrap;word-break:break-all;${kind === 'secureNote' ? 'font-family:ui-monospace,monospace;font-size:12px' : ''}">${esc(creds.notes)}</div>
              </div>`
            : ''
        }
      `;

      $('dtQuickCopy')?.addEventListener('click', () => copySecret(snippet.value, snippet.label));
      $('dtCopyUser')?.addEventListener('click', () => copySecret(creds.username, km.userLabel));
      $('dtCopyPw')?.addEventListener('click', () => copySecret(creds.password, km.passwordLabel));
      $('dtTogglePw')?.addEventListener('click', () => {
        revealed = !revealed;
        renderDetailBody();
      });
      $('dtToggleSsh')?.addEventListener('click', () => {
        revealedSshKey = !revealedSshKey;
        renderDetailBody();
      });
      $('dtCopySsh')?.addEventListener('click', () => copySecret(m.sshPrivateKey, 'SSH 私钥'));
      $('dtCopyNote')?.addEventListener('click', () => copySecret(creds.notes, '加密正文'));
      $('dtCopyTotp')?.addEventListener('click', () => copySecret(creds.totpCode || '', '动态验证码'));
      $('detailContent').querySelectorAll('[data-copy-meta-idx]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const row = metaRows[Number(btn.getAttribute('data-copy-meta-idx'))];
          if (row) copySecret(row.val, row.label);
        });
      });
    };

    renderDetailBody();
    if (creds.hasTotp) {
      totpTimer = setInterval(async () => {
        try {
          const fresh = await sendBg({ type: 'POPUP_GET_CREDENTIALS', itemId, otpOnly: true });
          creds.totpCode = fresh.totpCode;
          creds.totpRemaining = fresh.totpRemaining;
          const dEl = $('dtTotpDigits');
          const rEl = $('dtTotpRem');
          if (dEl) dEl.textContent = fresh.totpCode || '------';
          if (rEl) rEl.textContent = `${fresh.totpRemaining || 30}s`;
        } catch {
          clearInterval(totpTimer);
        }
      }, 1000);
    }
  } catch (e) {
    showToast(`打开详情失败：${e.message}`);
  }
}

function applyEditorKind(kind) {
  editorKind = ['login', 'apiCredential', 'server', 'database', 'secureNote'].includes(kind) ? kind : 'login';
  const km = kindMeta(editorKind);
  document.querySelectorAll('#edKindChips .chip').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.edKind === editorKind);
  });

  $('sheetTitle').textContent = editingItemId ? `${t('chrome.sheetEdit')} · ${km.short}` : `${t('chrome.sheetNew')} · ${km.short}`;
  $('edTitleLabel').textContent = km.titleLabel;
  $('edTitle').placeholder = km.titlePlaceholder;
  $('edDomainLabel').textContent = km.domainLabel;
  $('edUserLabel').textContent = km.userLabel;
  $('edPasswordLabel').textContent = km.passwordLabel;

  $('edDomainGroup').classList.toggle('hidden', editorKind !== 'login');
  $('edUserGroup').classList.toggle('hidden', editorKind === 'secureNote');
  $('edPasswordGroup').classList.toggle('hidden', editorKind === 'secureNote');
  $('edTotpGroup').classList.toggle('hidden', editorKind !== 'login');
  $('edUsername').placeholder = editorKind === 'apiCredential' ? t('dev.apiKeyOptionalHint') : '';

  $('edMetaServer').classList.toggle('hidden', editorKind !== 'server');
  $('edMetaDatabase').classList.toggle('hidden', editorKind !== 'database');

  $('edNotesLabel').textContent = editorKind === 'secureNote' ? t('dev.noteBody') : t('dev.notes');
  $('edNotes').rows = editorKind === 'secureNote' ? 6 : 2;
  $('edNotes').classList.toggle('textarea-mono', editorKind === 'secureNote');
}

function openEditor(prefill = {}) {
  clearInterval(totpTimer);
  editingItemId = prefill.id || null;
  const initialKind = prefill.itemKind || (vaultKindFilter !== 'all' && !prefill.domain ? vaultKindFilter : 'login');
  const m = prefill.devMeta || {};
  editingBaseDevMeta = { ...m };
  editingBaseDomain = prefill.domain || '';
  editingBaseUsername = prefill.username || '';

  $('btnEditMode').classList.add('hidden');
  $('detailContent').classList.add('hidden');
  $('editorForm').classList.remove('hidden');
  $('editorSheet').classList.remove('hidden');
  $('editorSheet').scrollTop = 0;
  $('edKindSection').classList.toggle('hidden', Boolean(editingItemId || prefill.lockKind));

  const vaults = appState?.vaults || [];
  const edVaultGroup = $('edVaultGroup');
  const edVault = $('edVault');
  if (vaults.length > 0 && edVault && edVaultGroup) {
    edVaultGroup.classList.remove('hidden');
    const chosenVaultId = prefill.vaultId
      || (vaultFilterId !== 'all' ? vaultFilterId : '')
      || appState?.defaultVaultId
      || vaults[0].id;
    edVault.innerHTML = vaults
      .map((v) => `<option value="${esc(v.id)}" ${v.id === chosenVaultId ? 'selected' : ''}>${esc(v.name)}${v.isDefault ? ` (${t('vault.defaultBadge')})` : ''}</option>`)
      .join('');
  } else if (edVaultGroup) {
    edVaultGroup.classList.add('hidden');
  }

  $('edTitle').value = prefill.title || '';
  $('edDomain').value = prefill.domain ?? (initialKind === 'login' && appState?.activeSite?.ok ? appState.activeSite.domain : '');
  $('edUsername').value = prefill.username || '';
  $('edPassword').value = prefill.password || '';
  $('edTotp').value = '';
  $('edTotpPreview').textContent = t('otp.hintChrome');
  $('edTotpPreview').style.color = '';
  $('edNotes').value = prefill.notes || '';

  $('edSrvAddr').value = initialKind === 'server' ? formatServerAddress(m) : '';
  $('edDbAddr').value = initialKind === 'database' ? formatDatabaseAddress(m) : '';
  $('edErr').textContent = '';

  applyEditorKind(initialKind);
}

function closeSheet() {
  clearInterval(totpTimer);
  $('editorSheet').classList.add('hidden');
  detailItem = null;
  $('detailContent').replaceChildren();
  $('edPassword').value = '';
  $('edTotp').value = '';
  $('edTotpPreview').textContent = '';
  $('edNotes').value = '';
}

async function runGenerator() {
  try {
    const res = await sendBg({
      type: 'POPUP_GENERATE_PASSWORD',
      mode: genMode,
      length: Number($('genLenRange').value),
      includeSymbols: $('genSymbols').checked,
      wordCount: Number($('genWordsRange').value)
    });
    if (appState?.locked) return;
    $('genPreview').textContent = res.password;
    $('genLenVal').textContent = t('gen.length', { count: $('genLenRange').value });
    $('genWordsVal').textContent = t('gen.words', { count: $('genWordsRange').value });
  } catch (e) {
    $('genPreview').textContent = `生成失败: ${e.message}`;
  }
}

function renderSecurityTab() {
  const rows = [
    [t('chrome.connectionMode'), t('chrome.channelDesktop')],
    [t('chrome.deviceName'), appState.desktopDeviceName]
  ];
  $('bridgeDetails').innerHTML = rows.filter(([, value]) => value)
    .map(([key, value]) => `<div class="spec-row"><span>${esc(key)}</span><strong>${esc(value)}</strong></div>`).join('');
  for (const option of $('autoLockSelect').options) {
    option.textContent = t('chrome.autoLockMin', { count: option.value });
  }
}

function switchTab(name) {
  currentTab = name;
  $('unlockedView').scrollTop = 0;
  $('toast').classList.add('hidden');
  document.querySelectorAll('.nav-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.tab === name);
    if (b.dataset.tab === name) b.setAttribute('aria-current', 'page');
    else b.removeAttribute('aria-current');
  });
  ['Site', 'Vault', 'Gen', 'Security'].forEach((t) => $('tab' + t).classList.toggle('hidden', t !== name));
  closeSheet();
  if (name === 'Vault') loadVaultItems();
  if (name === 'Gen') runGenerator();
}

// --- Wire Events ---

document.querySelectorAll('.nav-btn').forEach((btn) => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

$('finishWelcome').onclick = () => window.close();

$('pairInput').oninput = ({ target }) => {
  target.value = target.value.replace(/\D/g, '').slice(0, 6);
  $('pairError').classList.add('hidden');
  $('submitCode').disabled = target.value.length !== 6;
};
$('pairForm').onsubmit = (event) => {
  event.preventDefault();
  const code = $('pairInput').value;
  if (appState.state !== 'code' || !/^[0-9]{6}$/.test(code)) return;
  $('submitCode').disabled = true;
  $('pairInput').value = '';
  refreshState({ request: true, code, attempt: appState.attempt });
};

$('btnConnect').onclick = () => refreshState({
  request: true, retry: true, reset: appState.state === 'revoked'
});

$('showMigration').onclick = () => {
  switchTab('Security');
  $('migrationCard').open = true;
  $('migrationCard').scrollIntoView();
};
$('btnMigrate').onclick = async () => {
  const migrationTarget = appState?.activeIdentityId;
  if (!migrationTarget || appState.locked) return;
  const identityId = $('legacyIdentity').value;
  const masterPassword = $('legacyPassword').value;
  $('legacyPassword').value = '';
  $('btnMigrate').disabled = true;
  $('migrationResult').textContent = t('bridge.copying');
  try {
    const result = await legacyVault.copyToDesktop({ identityId, masterPassword }, (item) =>
      sendBg({ type: 'POPUP_MIGRATE', migrationTarget, item }));
    $('migrationResult').textContent = t('bridge.copied', result);
    await refreshState();
  } catch {
    $('migrationResult').textContent = t('auth.errWrongPw');
  } finally {
    $('btnMigrate').disabled = false;
  }
};

const doLock = async () => {
  await sendBg({ type: 'POPUP_LOCK' });
  closeSheet();
  $('toast').classList.add('hidden');
  await refreshState();
};
$('btnLockTop').addEventListener('click', doLock);
$('btnLockNow').addEventListener('click', doLock);

$('btnAddTop').addEventListener('click', () => openEditor());
$('btnNewForSite').addEventListener('click', () =>
  openEditor({
    itemKind: 'login',
    lockKind: true,
    domain: appState?.activeSite?.domain || '',
    title: appState?.activeSite?.domain || ''
  })
);
$('btnCloseSheet').addEventListener('click', closeSheet);
$('btnEditMode').addEventListener('click', () => {
  if (detailItem) openEditor(detailItem);
});

document.querySelectorAll('#kindFilterBar .chip').forEach((btn) => {
  btn.addEventListener('click', () => {
    vaultKindFilter = btn.dataset.kind || 'all';
    document.querySelectorAll('#kindFilterBar .chip').forEach((b) => {
      b.classList.toggle('active', b === btn);
    });
    loadVaultItems();
  });
});

document.querySelectorAll('#edKindChips .chip').forEach((btn) => {
  btn.addEventListener('click', () => {
    const nextKind = btn.dataset.edKind || 'login';
    if (nextKind !== 'login' && !editingItemId) {
      $('edDomain').value = '';
    }
    applyEditorKind(nextKind);
  });
});

$('btnEdGen').addEventListener('click', async () => {
  const res = await sendBg({ type: 'POPUP_GENERATE_PASSWORD', mode: 'random', length: 22, includeSymbols: true });
  $('edPassword').value = res.password;
});

$('btnEdSave').addEventListener('click', async () => {
  $('edErr').textContent = '';
  let resolvedUser = editorKind === 'secureNote' ? editingBaseUsername : $('edUsername').value.trim();
  let resolvedPass = editorKind === 'secureNote' ? '' : $('edPassword').value;
  let devMeta = { ...editingBaseDevMeta };
  if (editorKind === 'login') {
    devMeta = {};
  } else if (editorKind === 'server') {
    const parsed = parseServerAddress(devMeta, $('edSrvAddr').value, resolvedUser);
    devMeta = parsed.meta;
    resolvedUser = parsed.username;
  } else if (editorKind === 'database') {
    const parsed = parseDatabaseAddress(devMeta, $('edDbAddr').value, '', resolvedUser, resolvedPass);
    devMeta = parsed.meta;
    resolvedUser = parsed.username;
    resolvedPass = parsed.password;
  } else if (editorKind === 'secureNote') {
    devMeta.noteFormat = devMeta.noteFormat || 'text';
  }

  try {
    const rawTotp = editorKind === 'login' ? $('edTotp').value.trim() : '';
    const parsedOtp = rawTotp ? parseOtpInput(rawTotp) : null;
    if (rawTotp && !parsedOtp) {
      $('edErr').textContent = t('otp.invalidFormat');
      return;
    }
    await sendBg({
      type: 'POPUP_SAVE_ITEM',
      existingId: editingItemId || undefined,
      vaultId: $('edVault')?.value || undefined,
      itemKind: editorKind,
      title: $('edTitle').value.trim(),
      domain: editorKind === 'login' ? $('edDomain').value.trim() : editingBaseDomain,
      username: resolvedUser,
      password: resolvedPass,
      totpSecret: parsedOtp ? parsedOtp.secret : '',
      notes: $('edNotes').value.trim(),
      devMeta
    });
    closeSheet();
    showToast(t('app.savedEncrypted'));
    await refreshState();
  } catch (e) {
    $('edErr').textContent = `保存失败：${e.message}`;
  }
});

// MARK: - OTP Import (Clipboard Text/Image + Active Tab QR + File + Ctrl+V Paste)
async function applyParsedOtpToEditor(rawText, sourceLabel) {
  const parsed = parseOtpInput(rawText);
  if (!parsed) {
    $('edTotpPreview').textContent = t('otp.invalidFormat');
    $('edTotpPreview').style.color = '#c43e3e';
    showToast(t('otp.invalidFormat'));
    return false;
  }
  $('edTotp').value = parsed.secret;
  if (!$('edTitle').value.trim() && parsed.issuer) $('edTitle').value = parsed.issuer;
  if (!$('edUsername').value.trim() && parsed.account) $('edUsername').value = parsed.account;
  const live = await computeWebCryptoTotp(parsed.secret);
  const formatted = live ? `${live.digits.slice(0, 3)} ${live.digits.slice(3)}` : '------';
  const msg = t('otp.importedSuccess', { source: sourceLabel, code: formatted, seconds: live?.remaining || 30 });
  $('edTotpPreview').textContent = msg;
  $('edTotpPreview').style.color = '#1e7e57';
  showToast(msg);
  return true;
}

$('edTotp')?.addEventListener('input', async () => {
  const val = $('edTotp').value.trim();
  if (!val) {
    $('edTotpPreview').textContent = '';
    return;
  }
  const parsed = parseOtpInput(val);
  if (!parsed) {
    $('edTotpPreview').textContent = t('otp.invalidFormat');
    $('edTotpPreview').style.color = '#c43e3e';
    return;
  }
  const live = await computeWebCryptoTotp(parsed.secret);
  const formatted = live ? `${live.digits.slice(0, 3)} ${live.digits.slice(3)}` : '------';
  $('edTotpPreview').textContent = t('otp.liveValid', { code: formatted, seconds: live?.remaining || 30 });
  $('edTotpPreview').style.color = '#1e7e57';
});

$('btnEdTotpClipboard')?.addEventListener('click', async () => {
  try {
    if (navigator.clipboard?.read) {
      const items = await navigator.clipboard.read();
      for (const item of items) {
        const imgType = item.types.find((tp) => tp.startsWith('image/'));
        if (imgType) {
          const blob = await item.getType(imgType);
          const qrText = await decodeQrFromImageBlob(blob);
          if (qrText) {
            await applyParsedOtpToEditor(qrText, t('otp.srcClipboardImage'));
            return;
          }
        }
        if (item.types.includes('text/plain')) {
          const blob = await item.getType('text/plain');
          const txt = (await blob.text()).trim();
          if (txt && parseOtpInput(txt)) {
            await applyParsedOtpToEditor(txt, t('otp.srcClipboardText'));
            return;
          }
        }
      }
    }
    if (navigator.clipboard?.readText) {
      const txt = (await navigator.clipboard.readText()).trim();
      if (txt) {
        await applyParsedOtpToEditor(txt, t('otp.srcClipboardText'));
        return;
      }
    }
    showToast(t('otp.errClipboardInvalid'));
  } catch (e) {
    showToast(e.message || t('otp.errClipboardEmpty'));
  }
});

$('btnEdTotpTabQr')?.addEventListener('click', async () => {
  try {
    const dataUrl = await new Promise((resolve, reject) => {
      chrome.tabs.captureVisibleTab(null, { format: 'png' }, (url) => {
        if (chrome.runtime.lastError || !url) reject(new Error(chrome.runtime.lastError?.message || t('otp.errNoQrInTab')));
        else resolve(url);
      });
    });
    const resp = await fetch(dataUrl);
    const blob = await resp.blob();
    const qrText = await decodeQrFromImageBlob(blob);
    if (!qrText) {
      $('edTotpPreview').textContent = t('otp.errNoQrInTab');
      $('edTotpPreview').style.color = '#c43e3e';
      showToast(t('otp.errNoQrInTab'));
      return;
    }
    await applyParsedOtpToEditor(qrText, t('otp.srcActiveTab'));
  } catch (e) {
    showToast(e.message);
  }
});

$('btnEdTotpFile')?.addEventListener('click', () => $('edTotpFileInput')?.click());
$('edTotpFileInput')?.addEventListener('change', async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  try {
    const qrText = await decodeQrFromImageBlob(file);
    if (!qrText) {
      showToast(t('otp.errNoQrInImage'));
      return;
    }
    await applyParsedOtpToEditor(qrText, t('otp.srcImageFile'));
  } catch (err) {
    showToast(err.message);
  } finally {
    e.target.value = '';
  }
});

$('editorSheet')?.addEventListener('paste', async (e) => {
  if ($('editorForm').classList.contains('hidden')) return;
  const items = Array.from(e.clipboardData?.items || []);
  const imgItem = items.find((it) => it.type.startsWith('image/'));
  if (!imgItem) return;
  const blob = imgItem.getAsFile();
  if (!blob) return;
  e.preventDefault();
  try {
    const qrText = await decodeQrFromImageBlob(blob);
    if (!qrText) {
      showToast(t('otp.errNoQrInImage'));
      return;
    }
    await applyParsedOtpToEditor(qrText, t('otp.srcClipboardImage'));
  } catch (err) {
    showToast(err.message);
  }
});

$('siteSearch').addEventListener('input', renderSiteTab);
$('vaultSearch').addEventListener('input', loadVaultItems);

$('btnQuickVaultCancel')?.addEventListener('click', () => {
  $('quickCreateVaultForm').classList.add('hidden');
  $('quickVaultErr').textContent = '';
});
$('btnQuickVaultCreate')?.addEventListener('click', async () => {
  const name = $('quickVaultName').value.trim();
  if (!name) {
    $('quickVaultErr').textContent = t('vault.errEmptyName');
    return;
  }
  $('quickVaultErr').textContent = '';
  try {
    const res = await sendBg({ type: 'POPUP_CREATE_VAULT', name, icon: 'lock', color: 'indigo' });
    $('quickCreateVaultForm').classList.add('hidden');
    $('quickVaultName').value = '';
    if (res?.vault?.id) vaultFilterId = res.vault.id;
    showToast(t('vault.createdToast', { name }));
    await refreshState();
  } catch (e) {
    $('quickVaultErr').textContent = e.message;
  }
});
$('quickVaultName')?.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') $('btnQuickVaultCreate').click();
});

$('genModeRandom').addEventListener('click', () => {
  genMode = 'random';
  $('genModeRandom').classList.add('active');
  $('genModePhrase').classList.remove('active');
  $('genRandomOpts').classList.remove('hidden');
  $('genPhraseOpts').classList.add('hidden');
  runGenerator();
});
$('genModePhrase').addEventListener('click', () => {
  genMode = 'passphrase';
  $('genModePhrase').classList.add('active');
  $('genModeRandom').classList.remove('active');
  $('genPhraseOpts').classList.remove('hidden');
  $('genRandomOpts').classList.add('hidden');
  runGenerator();
});
$('genLenRange').addEventListener('input', () => {
  $('genLenVal').textContent = $('genLenRange').value;
  runGenerator();
});
$('genSymbols').addEventListener('change', runGenerator);
$('genWordsRange').addEventListener('input', () => {
  $('genWordsVal').textContent = $('genWordsRange').value;
  runGenerator();
});
$('btnRegenerate').addEventListener('click', runGenerator);
$('btnCopyGen').addEventListener('click', () => copySecret($('genPreview').textContent, '生成的密码'));

$('btnReconnectNative').onclick = () => refreshState({ retry: true });

$('autoLockSelect').addEventListener('change', async () => {
  await sendBg({ type: 'POPUP_SET_AUTO_LOCK', minutes: Number($('autoLockSelect').value) });
  showToast(`✓ ${t('chrome.autoLock')}: ${t('chrome.autoLockMin', { count: $('autoLockSelect').value })}`);
});

(async () => {
  await initI18n();
  onLocaleChange(() => {
    if (appState) render();
  });
  await refreshState({ request: true });
  const timer = setInterval(() => {
    if (welcome && !appState?.locked) { clearInterval(timer); return; }
    refreshState({ poll: true, request: !['denied', 'revoked'].includes(appState?.state) });
  }, 1000);
})();
