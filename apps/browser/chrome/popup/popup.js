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

let appState = null;
let currentTab = 'Site';
let vaultKindFilter = 'all';
let editorKind = 'login';
let genMode = 'random';
let editingItemId = null;
let editingBaseDevMeta = {};
let editingBaseDomain = '';
let editingBaseUsername = '';
let detailItem = null;
let totpTimer = null;

// Display-only grouping for one-time codes (482913 -> 482 913); copying always uses the raw digits.
function groupOtp(code) {
  const c = String(code || '');
  return /^\d{6,8}$/.test(c) ? c.slice(0, c.length / 2 | 0) + ' ' + c.slice(c.length / 2 | 0) : c;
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

/* KDS icon helper: sprite symbols are inlined in popup.html (<!-- <kds-icons> -->). */
function ic(name, cls = '') {
  return `<svg class="icon${cls ? ` ${cls}` : ''}" aria-hidden="true"><use href="#i-${name}"/></svg>`;
}
const KIND_ICON = { login: 'globe', apiCredential: 'key', server: 'terminal', database: 'database', secureNote: 'note' };
// Locale strings may start with a status glyph (✓ ✗ ⚠ 🔐 🔗 🛡️); places that already show an icon strip it.
const LEAD_GLYPH = /^(?:\u2713|\u2717|\u26A0\uFE0F?|\u{1F510}|\u{1F517}|\u{1F6E1}\uFE0F?)\s*/u;
const stripGlyph = (str) => String(str ?? '').replace(LEAD_GLYPH, '');

function itemLogo(title, kind = 'login') {
  if (kind && kind !== 'login') {
    const label = { apiCredential: 'AK', server: '>_', database: 'DB', secureNote: 'ENV' }[kind] || 'KF';
    return `<span class="item-logo mono ${label.length >= 3 ? 'long' : ''} ${esc(kind)}" aria-hidden="true">${esc(label)}</span>`;
  }
  const ch = (String(title || 'K').trim().charAt(0) || 'K').toUpperCase();
  return `<span class="item-logo" aria-hidden="true">${esc(ch)}</span>`;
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
// Leading status glyphs in toast copy are rendered as KDS icons instead of text.
const TOAST_GLYPHS = [['✓', 'check'], ['✗', 'alert'], ['⚠', 'alert'], ['🔒', 'lock']];
function showToast(text) {
  const el = $('toast');
  let msg = String(text ?? '');
  let icon = '';
  for (const [g, name] of TOAST_GLYPHS) {
    if (msg.startsWith(g)) {
      msg = msg.slice(g.length).replace(/^\uFE0F?\s*/, '');
      icon = ic(name, 'sm');
      break;
    }
  }
  el.innerHTML = `${icon}<span>${esc(msg)}</span>`;
  el.classList.remove('hidden');
  clearTimeout(toastHandle);
  toastHandle = setTimeout(() => el.classList.add('hidden'), 2400);
}

async function copySecret(text, label) {
  await navigator.clipboard.writeText(text);
  showToast(`✓ ${t('app.copied', { label })}`);
}

async function refreshState() {
  try {
    appState = await sendBg({ type: 'POPUP_STATUS' });
    render();
  } catch (e) {
    showToast(`状态加载失败：${e.message}`);
  }
}

function render() {
  if (!appState) return;
  const isNative = appState.backendMode === 'native_kfnm1';
  const isDesktopBridge = Boolean(appState.desktopBridge);
  const isWindows = /Windows/i.test(navigator.userAgent || '');

  $('channelPill').textContent = stripGlyph(isNative
    ? (isDesktopBridge
        ? `${t('chrome.channelDesktop', { device: appState.desktopDeviceName || 'Keyfold Desktop' })} (SAS ${appState.sasCode || '---'})`
        : `${t('chrome.channelNative')} (SAS ${appState.sasCode || '---'})`)
    : t('chrome.channelLocal'));
  $('channelPill').className = `channel-pill ${isNative ? 'ok' : 'pending'}`;

  const extId = chrome.runtime.id || '<CHROME_EXTENSION_ID>';
  $('installCmdBox').textContent = isWindows
    ? `.\\scripts\\install-chrome-native-host.ps1 ${extId}`
    : `./scripts/install-chrome-native-host.sh ${extId}`;
  $('autoLockSelect').value = String(appState.autoLockMinutes || 5);

  if (appState.locked) {
    $('btnAddTop').classList.add('hidden');
    $('btnLockTop').classList.add('hidden');
    $('unlockedView').classList.add('hidden');
    $('bottomNav').classList.add('hidden');
    $('lockedView').classList.remove('hidden');

    const ids = appState.identities || [];
    if (ids.length === 0) {
      $('lockedTitle').textContent = t('app.name');
      $('lockedSub').textContent = t('auth.createFirst');
      $('unlockFormCard').classList.add('hidden');
      $('createFormCard').classList.remove('hidden');
      $('btnBackUnlock').classList.add('hidden');
    } else {
      $('lockedTitle').textContent = t('auth.unlockTitle');
      $('lockedSub').textContent = t('auth.unlockSubtitle');
      $('identitySelect').innerHTML = ids
        .map((p) => `<option value="${esc(p.id)}" ${p.id === appState.activeIdentityId ? 'selected' : ''}>${esc(p.displayName)} (${esc((p.spaceId || '').slice(0, 10))}…)</option>`)
        .join('');
      if ($('kitCard').classList.contains('hidden') && $('createFormCard').classList.contains('hidden')) {
        $('unlockFormCard').classList.remove('hidden');
      }
      $('btnBackUnlock').classList.remove('hidden');
    }
    return;
  }

  // Unlocked view
  $('lockedView').classList.add('hidden');
  $('btnAddTop').classList.remove('hidden');
  $('btnLockTop').classList.remove('hidden');
  $('unlockedView').classList.remove('hidden');
  $('bottomNav').classList.remove('hidden');

  renderSiteTab();
  renderSecurityTab();
  if (currentTab === 'Vault') loadVaultItems();
  if (currentTab === 'Gen') runGenerator();
}

function renderSiteTab() {
  const site = appState.activeSite || { ok: false, message: '无活动标签页' };
  const statusEl = $('siteStatusCard');
  const listEl = $('siteAccountsList');
  const newBtn = $('btnNewForSite');

  if (!site.ok) {
    const isDanger = ['insecure_scheme', 'homograph_non_ascii', 'homograph_punycode', 'cross_origin_iframe'].includes(site.reason);
    statusEl.className = `callout ${isDanger ? 'danger' : 'neutral'}`;
    statusEl.innerHTML = `${ic(isDanger ? 'shield' : 'info')}<div class="callout-body"><strong>${isDanger ? '安全策略已阻断自动填充' : '当前页面不可自动填充'}</strong>${esc(site.message)}</div>`;
    listEl.innerHTML = '';
    newBtn.classList.add('hidden');
    return;
  }

  statusEl.className = 'callout ok';
  statusEl.innerHTML = `${ic('shield-check')}<div class="callout-body"><strong>精确 HTTPS 域名校验通过</strong>仅匹配 <code>${esc(site.domain)}</code>（零子域模糊匹配）</div>`;
  newBtn.classList.remove('hidden');

  const accounts = appState.siteAccounts || [];
  if (accounts.length === 0) {
    listEl.innerHTML = `<div class="empty-note">站点 <strong>${esc(site.domain)}</strong> 暂无已保存账号。点击下方按钮新增，或直接登录网页由 Keyfold 捕获保存。</div>`;
    return;
  }

  listEl.innerHTML = accounts
    .map(
      (acc) => `
      <div class="item-card">
        <div class="item-top" data-open-id="${esc(acc.id)}">
          ${itemLogo(acc.title, 'login')}
          <div class="row-text">
            <div class="item-title">${esc(acc.title)}</div>
            <div class="item-sub">${esc(acc.username)}</div>
          </div>
          <div class="pill-row">
            ${acc.isDefault ? '<span class="pill">默认</span>' : ''}
            ${acc.hasTotp ? '<span class="pill ok">TOTP</span>' : ''}
          </div>
          ${ic('chevron-right', 'sm row-chev')}
        </div>
        <div class="item-actions">
          <button class="btn primary" data-fill-id="${esc(acc.id)}">${ic('key')}${esc(t('chrome.fillNow'))}</button>
          <button class="btn secondary" data-copy-pw-id="${esc(acc.id)}">${ic('copy')}${esc(t('chrome.copyPassword'))}</button>
        </div>
      </div>`
    )
    .join('');

  listEl.querySelectorAll('[data-open-id]').forEach((el) => {
    el.addEventListener('click', () => openDetail(el.getAttribute('data-open-id')));
  });
  listEl.querySelectorAll('[data-fill-id]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        const res = await sendBg({ type: 'POPUP_FILL_ACTIVE_TAB', itemId: btn.getAttribute('data-fill-id') });
        if (res.totpCode) {
          await navigator.clipboard.writeText(res.totpCode).catch(() => {});
          showToast(`✓ 已填充 · 验证码 ${res.totpCode} 已复制`);
        } else {
          showToast('✓ 已安全填充至当前网页');
        }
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
      itemKind: vaultKindFilter === 'all' ? '' : vaultKindFilter
    });
    const items = res.items || [];
    const listEl = $('vaultItemsList');
    if (items.length === 0) {
      listEl.innerHTML = '<div class="empty-note">当前分类没有匹配的加密凭据。</div>';
      return;
    }
    listEl.innerHTML = `<div class="list-group">${items
      .map((it) => {
        const kind = it.itemKind || 'login';
        const km = kindMeta(kind);
        const sub = kind === 'login'
          ? `${it.username || ''}${it.domain ? ` · ${it.domain}` : ''}`
          : (it.subtitle || it.username || km.title);
        const badge = kind !== 'login'
          ? `<span class="pill dev">${esc(km.short)}</span>`
          : (it.hasTotp ? '<span class="pill ok">TOTP</span>' : '');
        return `
        <button class="list-row" data-open-id="${esc(it.id)}">
          ${itemLogo(it.title, kind)}
          <div class="row-text">
            <div class="item-title">${esc(it.title)}</div>
            <div class="item-sub">${esc(sub)}</div>
          </div>
          ${badge}
          ${ic('chevron-right', 'sm row-chev')}
        </button>`;
      })
      .join('')}</div>`;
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

      const copyBtn = (attrs, primary = false) => `<button class="btn ${primary ? 'primary' : 'secondary'} sm" ${attrs}>${ic('copy', 'sm')}${esc(t('app.copy'))}</button>`;
      const userMono = kind !== 'login' ? 'mono' : '';

      $('detailContent').innerHTML = `
        ${kind !== 'login' ? `<div class="iso-note">${ic('shield', 'sm')}<div><strong>${esc(km.title)}</strong> · ${esc(t('kind.isolationNotice'))}</div></div>` : ''}
        ${
          snippet
            ? `<button id="dtQuickCopy" class="quick-copy-card" type="button">
                <span class="qc-icon">${ic(KIND_ICON[kind] || 'copy')}</span>
                <div class="row-text">
                  <div class="quick-copy-title">${esc(snippet.label)}</div>
                  <div class="quick-copy-hint">${esc(snippet.hint)}</div>
                </div>
                <span class="pill">${ic('copy', 'sm')}${esc(t('app.copy'))}</span>
              </button>`
            : ''
        }
        ${
          showUser || showPw || kind === 'login'
            ? `<div class="card field-rows">
                ${
                  kind === 'login'
                    ? `<div class="field-row">
                         <div class="row-text">
                           <div class="field-label">${esc(t('field.url'))}</div>
                           <div class="field-value mono">${esc(creds.domain)}</div>
                         </div>
                       </div>`
                    : ''
                }
                ${
                  showUser
                    ? `<div class="field-row">
                         <div class="row-text">
                           <div class="field-label">${esc(km.userLabel)}</div>
                           <div class="field-value ${userMono}">${esc(creds.username)}</div>
                         </div>
                         <div class="field-actions">${copyBtn('id="dtCopyUser"')}</div>
                       </div>`
                    : ''
                }
                ${
                  showPw
                    ? `<div class="field-row">
                         <div class="row-text">
                           <div class="field-label">${esc(km.passwordLabel)}</div>
                           <div class="field-value secret">${revealed ? esc(creds.password) : '••••••••••••••••'}</div>
                         </div>
                         <div class="field-actions">
                           <button id="dtTogglePw" class="btn secondary sm">${esc(revealed ? t('app.hide') : t('app.show'))}</button>
                           ${copyBtn('id="dtCopyPw"', true)}
                         </div>
                       </div>`
                    : ''
                }
              </div>`
            : ''
        }
        ${
          metaRows.length > 0 || hasSshPem
            ? `<div class="card field-rows">
                ${metaRows
                  .map(
                    (r, idx) => `
                  <div class="field-row">
                    <div class="row-text">
                      <div class="field-label">${esc(r.label)}</div>
                      <div class="field-value ${r.mono ? 'mono' : ''}">${esc(r.val)}</div>
                    </div>
                    <div class="field-actions">${copyBtn(`data-copy-meta-idx="${idx}"`)}</div>
                  </div>`
                  )
                  .join('')}
                ${
                  hasSshPem
                    ? `<div class="field-row stacked">
                        <div class="row-between">
                          <span class="field-label">${esc(t('dev.sshPrivateKey'))}</span>
                          <div class="field-actions">
                            <button id="dtToggleSsh" class="btn secondary sm">${esc(revealedSshKey ? t('app.hide') : t('app.show'))}</button>
                            ${copyBtn('id="dtCopySsh"')}
                          </div>
                        </div>
                        ${
                          revealedSshKey
                            ? `<div class="code-box scroll">${esc(m.sshPrivateKey)}</div>`
                            : `<div class="field-value hint">${esc(t('dev.sshPemHidden'))}</div>`
                        }
                      </div>`
                    : ''
                }
              </div>`
            : ''
        }
        ${
          creds.hasTotp
            ? `<div class="otp-card">
                <div>
                  <div class="field-label">${esc(t('otp.labelDefault'))} (RFC 6238)</div>
                  <div id="dtTotpDigits" class="otp-digits">${esc(groupOtp(creds.totpCode) || '------')}</div>
                </div>
                <div class="otp-side">
                  <span id="dtTotpRem" class="pill neutral">${creds.totpRemaining || 30}s</span>
                  ${copyBtn('id="dtCopyTotp"')}
                </div>
              </div>`
            : ''
        }
        ${
          creds.notes
            ? `<div class="card stack">
                <div class="card-head">
                  <div class="field-label">${esc(kind === 'secureNote' ? t('dev.noteBody') : t('dev.notes'))}</div>
                  ${kind === 'secureNote' ? copyBtn('id="dtCopyNote"') : ''}
                </div>
                <div class="${kind === 'secureNote' ? 'code-box' : 'note-body'}">${esc(creds.notes)}</div>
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
          const fresh = await sendBg({ type: 'POPUP_GET_CREDENTIALS', itemId });
          creds.totpCode = fresh.totpCode;
          creds.totpRemaining = fresh.totpRemaining;
          const dEl = $('dtTotpDigits');
          const rEl = $('dtTotpRem');
          if (dEl) dEl.textContent = groupOtp(fresh.totpCode) || '------';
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
  $('edKindSection').classList.toggle('hidden', Boolean(editingItemId || prefill.lockKind));

  $('edTitle').value = prefill.title || '';
  $('edDomain').value = prefill.domain ?? (initialKind === 'login' && appState?.activeSite?.ok ? appState.activeSite.domain : '');
  $('edUsername').value = prefill.username || '';
  $('edPassword').value = prefill.password || '';
  $('edTotp').value = '';
  setTotpPreview(t('otp.hintChrome'));
  $('edNotes').value = prefill.notes || '';

  $('edSrvAddr').value = initialKind === 'server' ? formatServerAddress(m) : '';
  $('edDbAddr').value = initialKind === 'database' ? formatDatabaseAddress(m) : '';
  $('edErr').textContent = '';

  applyEditorKind(initialKind);
}

function closeSheet() {
  clearInterval(totpTimer);
  $('editorSheet').classList.add('hidden');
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
    $('genPreview').textContent = res.password;
  } catch (e) {
    $('genPreview').textContent = `生成失败: ${e.message}`;
  }
}

function renderSecurityTab() {
  const isNative = appState.backendMode === 'native_kfnm1';
  const isDesktopBridge = Boolean(appState.desktopBridge);
  $('bridgeDetails').innerHTML = `
    <div class="spec-row"><span>通讯后端</span><strong>${isDesktopBridge ? `桌面端实时桥接 (${esc(appState.desktopDeviceName || 'Keyfold Desktop')})` : (isNative ? 'Rust keyfold-native-host' : '浏览器本地加密库')}</strong></div>
    <div class="spec-row"><span>隧道协议</span><strong>${isNative ? (isDesktopBridge ? `KFNM1 + ${esc(appState.desktopTransport || 'Named Pipe')}` : 'KFNM1 (ECDH P-256 + AES-256-GCM)') : 'Web Crypto PBKDF2 600k + AES-256-GCM'}</strong></div>
    <div class="spec-row"><span>会话核对码 (SAS)</span><strong class="mono">${esc(appState.sasCode || '未建立 Native 隧道')}</strong></div>
    ${isDesktopBridge && appState.desktopSasCode ? `<div class="spec-row"><span>桌面管道 SAS</span><strong class="mono">${esc(appState.desktopSasCode)}</strong></div>` : ''}
    <div class="spec-row"><span>防重放与隔离</span><strong>单调递增 64-bit seq · Closed Shadow DOM</strong></div>
    <div class="spec-row"><span>域名防钓鱼</span><strong>严格精确 HTTPS · 阻断 Punycode/跨源 iframe</strong></div>
  `;
}

function switchTab(name) {
  currentTab = name;
  document.querySelectorAll('.nav-btn').forEach((b) => b.classList.toggle('active', b.dataset.tab === name));
  ['Site', 'Vault', 'Gen', 'Security'].forEach((t) => $('tab' + t).classList.toggle('hidden', t !== name));
  closeSheet();
  if (name === 'Vault') loadVaultItems();
  if (name === 'Gen') runGenerator();
}

// --- Wire Events ---

document.querySelectorAll('.nav-btn').forEach((btn) => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

$('btnUnlock').addEventListener('click', async () => {
  $('unlockErr').textContent = '';
  const pw = $('unlockPassword').value;
  const id = $('identitySelect').value;
  if (!pw) {
    $('unlockErr').textContent = t('auth.masterPasswordPlaceholder');
    return;
  }
  $('btnUnlock').disabled = true;
  $('btnUnlock').textContent = t('auth.unlocking');
  try {
    await sendBg({ type: 'POPUP_UNLOCK', identityId: id, masterPassword: pw });
    $('unlockPassword').value = '';
    await refreshState();
  } catch (e) {
    $('unlockErr').textContent = e.message === 'auth_failed' ? t('auth.errWrongPw') : `${e.message}`;
  } finally {
    $('btnUnlock').disabled = false;
    $('btnUnlock').textContent = t('auth.unlockBtn');
  }
});

$('unlockPassword').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') $('btnUnlock').click();
});

$('btnShowCreate').addEventListener('click', () => {
  $('unlockFormCard').classList.add('hidden');
  $('createFormCard').classList.remove('hidden');
});

$('btnBackUnlock').addEventListener('click', () => {
  $('createFormCard').classList.add('hidden');
  $('unlockFormCard').classList.remove('hidden');
});

$('btnCreateIdentity').addEventListener('click', async () => {
  $('createErr').textContent = '';
  const name = $('createName').value.trim();
  const pw = $('createPassword').value;
  const cf = $('createPasswordConfirm').value;
  if (!name || !pw) {
    $('createErr').textContent = t('auth.errEmptyNameOrPw');
    return;
  }
  if (pw !== cf) {
    $('createErr').textContent = t('auth.errPwMismatch');
    return;
  }
  $('btnCreateIdentity').disabled = true;
  try {
    const res = await sendBg({ type: 'POPUP_CREATE_IDENTITY', displayName: name, glyph: 'user', masterPassword: pw });
    $('createPassword').value = '';
    $('createPasswordConfirm').value = '';
    if (res.emergencyKit) {
      $('createFormCard').classList.add('hidden');
      $('kitCode').textContent = res.emergencyKit;
      $('kitCard').classList.remove('hidden');
    } else {
      await refreshState();
    }
  } catch (e) {
    $('createErr').textContent = `创建失败：${e.message}`;
  } finally {
    $('btnCreateIdentity').disabled = false;
  }
});

$('btnKitDone').addEventListener('click', async () => {
  $('kitCard').classList.add('hidden');
  await refreshState();
});

const doLock = async () => {
  await sendBg({ type: 'POPUP_LOCK' });
  closeSheet();
  showToast(`✓ ${t('auth.lockedToast')}`);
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
    showToast('✓ 已加密保存至保险库');
    await refreshState();
  } catch (e) {
    $('edErr').textContent = `保存失败：${e.message}`;
  }
});

// MARK: - OTP Import (Clipboard Text/Image + Active Tab QR + File + Ctrl+V Paste)
function setTotpPreview(text, tone = '') {
  const el = $('edTotpPreview');
  el.classList.toggle('is-ok', tone === 'ok');
  el.classList.toggle('is-error', tone === 'error');
  if (!tone) { el.textContent = text; return; }
  el.innerHTML = `${ic(tone === 'ok' ? 'check' : 'alert', 'sm')} ${esc(stripGlyph(text))}`;
}

async function applyParsedOtpToEditor(rawText, sourceLabel) {
  const parsed = parseOtpInput(rawText);
  if (!parsed) {
    setTotpPreview(t('otp.invalidFormat'), 'error');
    showToast(t('otp.invalidFormat'));
    return false;
  }
  $('edTotp').value = parsed.secret;
  if (!$('edTitle').value.trim() && parsed.issuer) $('edTitle').value = parsed.issuer;
  if (!$('edUsername').value.trim() && parsed.account) $('edUsername').value = parsed.account;
  const live = await computeWebCryptoTotp(parsed.secret);
  const formatted = live ? `${live.digits.slice(0, 3)} ${live.digits.slice(3)}` : '------';
  const msg = t('otp.importedSuccess', { source: sourceLabel, code: formatted, seconds: live?.remaining || 30 });
  setTotpPreview(msg, 'ok');
  showToast(msg);
  return true;
}

$('edTotp')?.addEventListener('input', async () => {
  const val = $('edTotp').value.trim();
  if (!val) {
    setTotpPreview('');
    return;
  }
  const parsed = parseOtpInput(val);
  if (!parsed) {
    setTotpPreview(t('otp.invalidFormat'), 'error');
    return;
  }
  const live = await computeWebCryptoTotp(parsed.secret);
  const formatted = live ? `${live.digits.slice(0, 3)} ${live.digits.slice(3)}` : '------';
  setTotpPreview(t('otp.liveValid', { code: formatted, seconds: live?.remaining || 30 }), 'ok');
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
      setTotpPreview(t('otp.errNoQrInTab'), 'error');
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

$('vaultSearch').addEventListener('input', loadVaultItems);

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

$('btnReconnectNative').addEventListener('click', async () => {
  const res = await sendBg({ type: 'POPUP_RECONNECT_NATIVE' });
  showToast(res.connected ? `✓ Native Host 隧道已建立 (SAS ${res.sasCode})` : '未检测到本地 Native Host，继续使用本地加密模式');
  await refreshState();
});

$('btnCopyInstallCmd').addEventListener('click', () => copySecret($('installCmdBox').textContent, '安装命令'));

$('autoLockSelect').addEventListener('change', async () => {
  await sendBg({ type: 'POPUP_SET_AUTO_LOCK', minutes: Number($('autoLockSelect').value) });
  showToast(`✓ ${t('chrome.autoLock')}: ${t('chrome.autoLockMin', { count: $('autoLockSelect').value })}`);
});

(async () => {
  await initI18n();
  onLocaleChange(() => {
    if (appState) render();
  });
  await refreshState();
})();
