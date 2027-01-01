/* Keyfold for Windows — Indigo 21 Desktop App Controller (macOS 3-Column Parity + Windows Chrome Bridge) */
'use strict';

const CSRF = document.querySelector('meta[name="kf-csrf"]')?.getAttribute('content') || '';
const $ = (id) => document.getElementById(id);
const t = (key, params) => (window.KeyfoldI18n ? window.KeyfoldI18n.t(key, params) : key);

// The migration core names its own refusals by code. Each code has a text in every UI language.
const MERGE_ERROR_KEYS = {
  'merge.passkey_conflict': 'migrate.errPasskeyConflict',
  'merge.target_changed': 'migrate.errTargetChanged',
  'merge.target_missing': 'migrate.errTargetMissing',
  'merge.store_unreadable': 'migrate.errStoreUnreadable',
  'merge.session_closed': 'migrate.errSessionClosed'
};
function migrationWarningMessage(warning) {
  if (warning === 'credential_not_imported') return t('migrate.credentialSkipped');
  const separator = warning.indexOf(':');
  if (separator < 0) return warning;
  const title = warning.slice(separator + 1) || t('migrate.untitledItem');
  const kind = warning.slice(0, separator);
  switch (kind) {
    case 'empty_password_conflict': return t('migrate.emptyPasswordConflict', { title });
    case 'multiple_connections': return t('migrate.reviewConnections', { title });
    case 'url_embedded_userinfo': return t('migrate.protectedURL', { title });
    case 'review_input':
    case 'retained_values': {
      const split = title.indexOf(':');
      if (split < 0) return warning;
      const reason = title.slice(0, split);
      const name = title.slice(split + 1) || t('migrate.untitledItem');
      if (kind === 'review_input') return t('migrate.reviewInput.' + reason, { title: name });
      return t('migrate.reviewValues', { field: t('migrate.reviewField.' + reason), title: name });
    }
    default: return warning;
  }
}
function migrationWarningsHtml(warnings) {
  const line = (warning) => `<div>• ${esc(migrationWarningMessage(warning))}</div>`;
  const summary = warnings.slice(0, 8).map(line).join('');
  if (warnings.length <= 8) return summary;
  return summary + `<details><summary style="cursor:pointer">${esc(t('migrate.showMoreWarnings'))}</summary>
    <div style="max-height:220px;overflow:auto">${warnings.slice(8).map(line).join('')}</div></details>`;
}
function localizeMergeError(message) {
  return Object.entries(MERGE_ERROR_KEYS).reduce(
    (text, [code, key]) => text.split(code).join(t(key)),
    String(message ?? '')
  );
}

// Icon system lives in icons.js (single module for glyphs, brand marks and emblems).
const Icons = window.KeyfoldIcons;
const ico = (name, opts) => Icons.icon(name, opts);
const IDENTITY_GLYPHS = Object.keys(Icons.IDENTITY_GLYPH);
const VAULT_ICONS = Object.keys(Icons.VAULT_GLYPH);
const VAULT_COLOR_HEX = {
  // Same values as VaultColor.hex on iOS / Android, so a vault keeps its color on every device.
  indigo: '#3157EB',
  emerald: '#10B981',
  amber: '#F59E0B',
  rose: '#F43F5E',
  violet: '#8B5CF6',
  teal: '#14B8A6',
  slate: '#64748B'
};
const KIND_KEYS = ['login', 'apiCredential', 'server', 'database', 'secureNote'];
function kindMeta(kind) {
  const k = KIND_KEYS.includes(kind) ? kind : 'login';
  return {
    title: t(`kind.${k}`),
    short: t(`kind.${k}Short`),
    userLabel: t(`kind.userLabel.${k}`),
    pwLabel: t(`kind.pwLabel.${k}`),
    titleHint: t(`kind.titleHint.${k}`)
  };
}
function getFieldTypes() {
  return [
    { id: 'question', title: t('field.question'), secret: true },
    { id: 'password', title: t('field.password'), secret: true },
    { id: 'otp', title: t('field.otp'), secret: false },
    { id: 'text', title: t('field.text'), secret: false },
    { id: 'url', title: t('field.url'), secret: false },
    { id: 'email', title: t('field.email'), secret: false },
    { id: 'tel', title: t('field.tel'), secret: false },
    { id: 'address', title: t('field.address'), secret: false }
  ];
}

let state = null;
let groupsCache = [];
let nav = 'all';
let searchText = '';
let sortAlpha = false;
let selectedGroupKey = null;
let selectedAccountId = null;
let selectedArchivedId = null;
let selectedTrashId = null;
let revealPassword = false;
let revealSshKey = false;
let revealedExtraIds = new Set();
let lastDetailItemId = null;
let lastLifecycleItemId = null;
const extraRevealKey = (itemId, fieldId) => `${itemId}:${fieldId}`;
function resetDetailRevealState() {
  revealPassword = false;
  revealSshKey = false;
  revealedExtraIds.clear();
}
let collapsedSectionIds = new Set();
let totpTimer = null;
let otpRenderGen = 0;
let toastTimer = null;
let migrationState = {
  providersData: null,
  selectedProvider: 'onepassword',
  tab: 'file', // 'file' | 'cli'
  preview: null,
  previewSeq: 0,
  selectionId: null,
  pendingClear: null,
  dedupPolicy: 'skip',
  vaultMode: 'preserve', // 'preserve' | 'single'
  targetVaultId: '',
  localPath: '',
  busy: false,
  shredding: false,
  lastReport: null
};

function activeVaultFilterId() {
  return nav.startsWith('vault:') ? nav.slice(6) : null;
}

function vaultById(id) {
  return (state?.vaults || []).find((v) => v.id === id) || null;
}

function defaultVaultId() {
  return state?.defaultVaultId || state?.vaults?.find((v) => v.isDefault)?.id || state?.vaults?.[0]?.id || '';
}

function vaultItemCount(vaultId) {
  return (state?.items || []).filter((i) => i.vaultId === vaultId).length;
}

function vaultColorHex(color) {
  return VAULT_COLOR_HEX[color] || VAULT_COLOR_HEX.indigo;
}

function vaultIconSvg(icon, opts) {
  return ico(Icons.VAULT_GLYPH[icon] || 'lockFill', opts);
}

function identityGlyphSvg(glyph, opts) {
  return ico(Icons.IDENTITY_GLYPH[glyph] || 'personFill', opts);
}

function renderVaultPill(vault) {
  if (!vault) return '';
  const col = vaultColorHex(vault.color);
  return `<span class="vault-pill"><span class="vault-dot" style="background:${col}"></span>${esc(vault.name)}</span>`;
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function showToast(msg) {
  const el = $('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 2600);
}

async function api(path, body = null) {
  const opts = {
    method: body === null ? 'GET' : 'POST',
    headers: { 'X-Keyfold-CSRF': CSRF },
    credentials: 'same-origin'
  };
  if (body !== null) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const resp = await fetch(path, opts);
  const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
  // An error that names a locale key (`migrate.busy`) is shown in the UI language.
  if (!data.ok) throw new Error((data.errorKey && t(data.errorKey)) || localizeMergeError(data.error) || `HTTP ${resp.status}`);
  return data.data;
}

let copySensitiveSeq = 0;

// Reserve the copy when the user clicks, even when getting the value is asynchronous.
function beginSensitiveCopy() {
  // Align each window's monotonic clock before starting any asynchronous work.
  // A local increment also orders clicks that fall in one timer tick.
  const clicked = Number.isFinite(performance.timeOrigin)
    ? Math.floor((performance.timeOrigin + performance.now()) * 1000) : 0;
  copySensitiveSeq = Math.max(copySensitiveSeq + 1, clicked);
  const seq = copySensitiveSeq;
  return () => seq === copySensitiveSeq;
}

async function copySensitive(secret, label, accountId = null, {
  stillValid = beginSensitiveCopy(), otpWindow, sessionEpoch = state?.sessionEpoch, sshCommand = false
} = {}) {
  const current = () => stillValid() && state?.isUnlocked && state.sessionEpoch === sessionEpoch;
  if (!current()) return;
  let nativeCopied = false;
  try {
    const response = await api('/api/clipboard/copy', {
      secret, ttlSeconds: 45, accountId, otpWindow, sessionEpoch, copySequence: copySensitiveSeq, sshCommand
    });
    if (response?.expired || response?.superseded) return;
    nativeCopied = response?.copied === true;
    if (sshCommand) secret = response?.sshCommand;
  } catch {}
  // Re-verify session/expiry/superseding copy before touching fallback clipboard (`F939`),
  // and skip redundant WebView clipboard writes when the native ephemeral clipboard succeeded.
  if (!current()) return;
  if (!nativeCopied) {
    if (sshCommand && !secret) {
      showToast(t('app.copyFailed'));
      return;
    }
    try {
      await navigator.clipboard.writeText(secret);
    } catch {
      if (current()) showToast(t('app.copyFailed'));
      return;
    }
  }
  if (current()) {
    showToast(t(nativeCopied ? 'app.copiedEphemeral' : 'app.copied', { label, seconds: 45 }));
  }
}

function itemDomains(item) {
  if (Array.isArray(item?.domains)) return item.domains.filter(Boolean);
  return item?.domain ? [item.domain] : [];
}

function primaryDomain(item) {
  return itemDomains(item)[0] || '';
}

function renderLogo(domainOrList, title, size, kind = 'login') {
  if (Array.isArray(domainOrList)) {
    return Icons.emblem({ domains: domainOrList, title, size, kind });
  }
  return Icons.emblem({ domain: domainOrList, title, size, kind });
}

function honestStatusText(s) {
  switch (s?.kind) {
    case 'queued': return t('sync.state.pending', { count: s.count });
    case 'p2pVerified': return t('settings.syncWith', { peer: s.peerName });
    case 'peerDeliveredPendingUnlock': return t('sync.state.peerDeliveredPeer', { peer: s.peerName });
    case 'hubUnverified': return t('sync.state.hubUnverified');
    case 'hubOffline': return t('sync.state.hubOffline');
    case 'concurrentConflict': return t('sync.state.conflict');
    case 'historyGapPaused': return t('sync.state.gap');
    default: return t(state.activeProfile?.trustedPeers?.length ? 'settings.paired' : 'settings.local');
  }
}

function computeQuickCopy(acc) {
  const kind = acc.itemKind || 'login';
  const m = acc.devMeta || {};
  if (kind === 'apiCredential') {
    const p = (m.envPrefix || 'API').trim().toUpperCase() || 'API';
    if (acc.username) {
      const lines = [`export ${p}_ACCESS_KEY_ID='${acc.username}'`, `export ${p}_SECRET_ACCESS_KEY='${acc.password || ''}'`];
      if (m.endpoint) lines.push(`export ${p}_REGION='${m.endpoint.trim()}'`);
      return { label: t('dev.quickCopyExport'), hint: `export ${p}_ACCESS_KEY_ID / SECRET_ACCESS_KEY`, value: lines.join('\n') };
    }
    if (acc.password) return { label: t('dev.quickCopyExport'), hint: `export ${p}_API_KEY='••••••'`, value: `export ${p}_API_KEY='${acc.password}'` };
  }
  if (kind === 'server' && acc.resolvedEndpoint?.sshHint) {
    return { label: t('dev.quickCopySsh'), hint: acc.resolvedEndpoint.sshHint, sshCommand: true };
  }
  if (kind === 'secureNote' && acc.notes) {
    return { label: t('dev.quickCopyNote'), hint: `${(m.noteFormat || 'TEXT').toUpperCase()} · ${acc.notes.length}`, value: acc.notes };
  }
  return null;
}

let lastSessionEpoch = null;
let lockGeneration = 0;
// Covers the round trip before the shared vault has acquired its import hold.
let localImportSeq = null;

function clearSensitiveUiState() {
  localImportSeq = null;
  searchText = '';
  setImportOverlay(false);
  copySensitiveSeq += 1;
  otpRenderGen += 1;
  if (totpTimer) {
    clearTimeout(totpTimer);
    totpTimer = null;
  }
  groupsCache = [];
  selectedGroupKey = null;
  selectedAccountId = null;
  selectedArchivedId = null;
  selectedTrashId = null;
  lastDetailItemId = null;
  lastLifecycleItemId = null;
  resetDetailRevealState();
  migrationState.previewSeq = (migrationState.previewSeq || 0) + 1;
  migrationState.preview = null;
  migrationState.lastReport = null;
  migrationState.localPath = '';
  migrationState.busy = false;
  migrationState.shredding = false;
  if ($('middleColumn')) $('middleColumn').replaceChildren();
  if ($('detailColumn')) $('detailColumn').replaceChildren();
}

async function refreshAll() {
  const generation = lockGeneration;
  const prevEpoch = lastSessionEpoch;
  const fresh = await api('/api/state');
  // An older refresh can finish after a global lock has already cleared the workspace.
  if (generation !== lockGeneration || (lastSessionEpoch !== null && fresh.sessionEpoch < lastSessionEpoch)) return;
  state = fresh;
  copySensitiveSeq = Math.max(copySensitiveSeq, state?.lastCopySequence ?? 0);
  const curEpoch = state?.sessionEpoch ?? null;
  if (!state.isUnlocked || (prevEpoch !== null && curEpoch !== prevEpoch)) {
    if (prevEpoch !== null && curEpoch !== prevEpoch) {
      closeSettings();
      lastSettingsPage = 'syncCenter';
    }
    clearSensitiveUiState();
  }
  lastSessionEpoch = curEpoch;
  syncImportOverlay();
  if (state.isUnlocked && nav === 'chromeBridge') {
    try {
      extensionOptions = await api('/api/chrome/installer');
      selectedBrowser ??= (extensionOptions.find((opt) => opt.detected) || extensionOptions[0])?.browser;
    } catch (e) {
      extensionOptions = [];
      extensionError = e.message;
    }
  } else if (state.isUnlocked) {
    if (nav.startsWith('vault:') && !(state.vaults || []).some((v) => v.id === nav.slice(6))) {
      nav = 'all';
    }
    const kindFilter = nav.startsWith('kind:') ? nav.slice(5) : null;
    const vaultId = activeVaultFilterId();
    const groups = await api('/api/items/groups', { query: searchText, sortAlphabetical: sortAlpha, kindFilter, vaultId });
    if (state !== fresh) return;
    groupsCache = groups;
  } else {
    groupsCache = [];
  }
  render();
}

function filteredGroups() {
  if (nav === 'favorites') return groupsCache.filter((g) => g.isFavorite);
  if (nav === 'multi') return groupsCache.filter((g) => g.isMultiAccount);
  return groupsCache;
}

function render() {
  if (!state) return;
  if (!state.isUnlocked) {
    extensionSetup = null;
    extensionError = '';
  }

  const settings = isSettingsPage();
  $('workspace').classList.toggle('in-settings', settings);
  $('workspace').classList.toggle('locked-settings', settings && !state.isUnlocked);
  if (!state.isUnlocked && settings) {
    $('welcomeScreen').classList.add('hidden');
    $('unlockScreen').classList.add('hidden');
    $('workspace').classList.remove('hidden');
    renderMiddleColumn();
    renderDetailColumn();
    return;
  }
  if (!state.profiles || state.profiles.length === 0) {
    $('welcomeScreen').classList.remove('hidden');
    $('unlockScreen').classList.add('hidden');
    $('workspace').classList.add('hidden');
    return;
  }

  if (!state.isUnlocked) {
    $('welcomeScreen').classList.add('hidden');
    $('workspace').classList.add('hidden');
    $('unlockScreen').classList.remove('hidden');
    $('unlockIdentitySelect').innerHTML = state.profiles
      .map((p) => `<option value="${esc(p.id)}" ${p.id === state.selectedProfileId ? 'selected' : ''}>${esc(p.displayName)}</option>`)
      .join('');
    if (state.lastPairedNotice) {
      $('unlockPairedNotice').textContent = `✓ ${state.lastPairedNotice}`;
      $('unlockPairedNotice').classList.remove('hidden');
    } else {
      $('unlockPairedNotice').classList.add('hidden');
    }
    renderDeviceUnlock(state.quickUnlock);
    const activeLocked = state.activeProfile;
    const lockedBox = $('unlockLockedSyncBox');
    if (activeLocked && activeLocked.syncWhileLocked &&
        ((activeLocked.unverifiedLockedObjectCount || 0) > 0 ||
         (activeLocked.trustedPeers && activeLocked.trustedPeers.length > 0) ||
         activeLocked.synologyHub?.isApprovedByDSM)) {
      lockedBox.classList.remove('hidden');
      const cnt = activeLocked.unverifiedLockedObjectCount || 0;
      const badge = $('unlockLockedSyncBadge');
      badge.className = cnt > 0 ? 'pill ok' : 'pill';
      badge.textContent = cnt > 0
        ? t('sync.lockedWaitingBadge', { count: cnt })
        : t('sync.lockedStandby');
      const hubWrap = $('unlockLockedHubWrap');
      if (activeLocked.synologyHub?.isApprovedByDSM) {
        hubWrap.classList.remove('hidden');
      } else {
        hubWrap.classList.add('hidden');
      }
      $('unlockLockedSyncNotice').textContent = state.lockedSyncNotice || '';
    } else {
      lockedBox.classList.add('hidden');
    }
    return;
  }

  // Unlocked 3-Column Desktop Workspace
  $('welcomeScreen').classList.add('hidden');
  $('unlockScreen').classList.add('hidden');
  $('workspace').classList.remove('hidden');

  const p = state.activeProfile;
  $('sideAvatar').innerHTML = identityGlyphSvg(p?.glyph);
  $('sideIdName').textContent = p?.displayName || '个人';
  $('sideSpaceId').textContent = p ? t('auth.activeIdentity') : '';
  $('sideIdentitySwitch').innerHTML = state.profiles
    .map((pr) => `<option value="${esc(pr.id)}" ${pr.id === state.selectedProfileId ? 'selected' : ''}>${esc(pr.displayName)}</option>`)
    .join('') + `<optgroup label="${esc(t('desktop.identity'))}">
      <option value="create">${esc(t('auth.createNew'))}…</option>
      <option value="receive">${esc(t('auth.receivePairing'))}…</option>
    </optgroup>`;

  // Sidebar live counts
  const items = state.items || [];
  const allGroups = groupsCache || [];
  const loginGroups = allGroups.filter((g) => g.itemKind === 'login');
  const multiGroups = loginGroups.filter((g) => g.isMultiAccount);
  const nonLoginCount = items.filter((i) => i.itemKind !== 'login').length;
  $('cntAll').textContent = loginGroups.length + nonLoginCount;
  $('cntFav').textContent = items.filter((i) => i.isFavorite).length;
  $('cntMulti').textContent = multiGroups.length;
  $('cntLogin').textContent = loginGroups.length;
  $('cntApi').textContent = items.filter((i) => i.itemKind === 'apiCredential').length;
  $('cntServer').textContent = items.filter((i) => i.itemKind === 'server').length;
  $('cntDb').textContent = items.filter((i) => i.itemKind === 'database').length;
  $('cntNote').textContent = items.filter((i) => i.itemKind === 'secureNote').length;
  if ($('cntArchive')) $('cntArchive').textContent = (state.archivedItems || []).length;
  if ($('cntTrash')) $('cntTrash').textContent = (state.deletedItems || []).length;

  const confCount = (state.conflicts || []).length;
  $('cntConflicts').textContent = confCount;
  $('cntConflicts').classList.toggle('hidden', confCount === 0);

  const status = honestStatusText(state.honestSyncState);
  const localOnly = state.honestSyncState?.kind === 'localOnly' && !p?.trustedPeers?.length;
  const warning = ['historyGapPaused', 'concurrentConflict', 'hubOffline'].includes(state.honestSyncState?.kind);
  const syncButton = $('sideSyncCard');
  const remindBackup = localOnly && state.backup?.remind;
  const sideText = remindBackup ? t('backup.onlyHere') : status;
  const attention = warning || remindBackup;
  syncButton.title = remindBackup ? `${sideText}\n${backupText()}` : status;
  syncButton.innerHTML = `${ico(warning ? 'branch' : remindBackup ? 'docArrowDown' : 'shieldCheck', { color: attention ? 'var(--pending)' : 'var(--ok)' })}
    <span>${esc(sideText)}</span>
    ${localOnly ? `<strong>${esc(t(remindBackup ? 'backup.title' : 'settings.configure'))}</strong>` : ico('chevronRight')}`;

  // Render Vaults list in sidebar
  const vaults = state.vaults || [];
  const sideVaultList = $('sideVaultList');
  if (sideVaultList) {
    sideVaultList.innerHTML = vaults.map((v) => {
      const cnt = vaultItemCount(v.id);
      const isAct = nav === `vault:${v.id}`;
      return `
        <button class="side-item ${isAct ? 'active' : ''}" data-nav="vault:${esc(v.id)}" title="${esc(v.notes || v.name)}">
          <span class="side-vault-label">
            <span class="vault-dot" style="background:${vaultColorHex(v.color)}"></span>
            ${vaultIconSvg(v.icon, { color: vaultColorHex(v.color) })}
            <span class="side-vault-name">${esc(v.name)}</span>
          </span>
          <span class="side-count">${cnt}</span>
        </button>`;
    }).join('');
    sideVaultList.querySelectorAll('[data-nav]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        nav = btn.dataset.nav;
        await refreshAll();
      });
    });
  }

  document.querySelectorAll('.side-item[data-nav]').forEach(el => el.classList.toggle('active', el.dataset.nav === nav));
  $('sideSettings').classList.toggle('active', settings);
  $('sideSettings').setAttribute('aria-current', settings ? 'page' : 'false');

  renderMiddleColumn();
  renderDetailColumn();
}

function renderMiddleColumn() {
  const mid = $('middleColumn');
  if (nav === 'archive') { renderLifecycleMiddleColumn(mid, 'archive'); return; }
  if (nav === 'trash') { renderLifecycleMiddleColumn(mid, 'trash'); return; }
  if (nav === 'conflicts') {
    const conflicts = state.conflicts || [];
    mid.innerHTML = `
      <div class="mid-search-bar" style="justify-content:space-between;align-items:center">
        <strong>${esc(t('sync.conflictsTitle'))} (${conflicts.length})</strong>
        <button id="btnMidDemoConflict" class="btn secondary sm">${esc(t('sync.conflictsDemo'))}</button>
      </div>
      <div class="mid-list">
        ${conflicts.length === 0
          ? `<div class="empty-state">${ico('shieldCheck', { cls: 'empty-ico' })}<strong>没有需要处理的版本冲突</strong><span style="font-size:12px">如果不同设备修改了同一条记录，你可以在这里比较两个版本。</span></div>`
          : conflicts.map((c) => `
            <div class="card" style="padding:12px;border-color:rgba(196,30,58,0.35);background:var(--danger-bg)">
              <div style="font-weight:700">${esc(c.itemTitle)}</div>
              <div style="font-size:12px;color:var(--danger);margin-top:3px">${c.branches.length} 个版本待确认</div>
            </div>`).join('')}
      </div>`;
    $('btnMidDemoConflict')?.addEventListener('click', async () => {
      try {
        await api('/api/conflicts/demo', {});
        showToast('已生成两个测试版本，请选择要保留的版本。');
        await refreshAll();
      } catch (e) { showToast(e.message); }
    });
    return;
  }

  if (isSettingsPage()) { renderSettingsList(mid); return; }

  const groups = filteredGroups();
  if (!selectedGroupKey || !groups.some((g) => g.domain === selectedGroupKey)) {
    selectedGroupKey = groups[0]?.domain || null;
    selectedAccountId = groups[0]?.accounts?.[0]?.id || null;
  }

  const activeVaultId = activeVaultFilterId();
  const activeVault = activeVaultId ? vaultById(activeVaultId) : null;
  const vaults = state.vaults || [];
  const showRowVaultBadge = !activeVault && vaults.length > 1;

  mid.innerHTML = `
    ${activeVault ? `
      <div class="vault-header-bar">
        <div class="vault-header-left">
          <div class="vault-icon-badge" style="background:${vaultColorHex(activeVault.color)}">${vaultIconSvg(activeVault.icon)}</div>
          <div style="min-width:0">
            <div class="row-gap" style="gap:6px">
              <strong style="font-size:14.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(activeVault.name)}</strong>
              ${activeVault.isDefault ? `<span class="pill ok">${esc(t('vault.defaultBadge'))}</span>` : ''}
            </div>
            <div style="font-size:12px;color:var(--sub)">${esc(t('vault.itemCount', { count: vaultItemCount(activeVault.id) }))}${activeVault.notes ? ` · ${esc(activeVault.notes)}` : ''}</div>
          </div>
        </div>
        <div class="row-gap" style="gap:4px;flex:none">
          <button id="btnVaultHeaderEdit" class="ghost-icon" type="button" title="${esc(t('vault.edit'))}">${ico('pencil')}</button>
          ${vaults.length > 1 ? `<button id="btnVaultHeaderDelete" class="ghost-icon" type="button" title="${esc(t('vault.deleteTitle'))}">${ico('trash')}</button>` : ''}
        </div>
      </div>` : ''}
    <div class="mid-search-bar">
      <input id="midSearch" class="input" title="${esc(shortcutTitle('find'))}" placeholder="${esc(t('win.searchPlaceholder'))}" value="${esc(searchText)}" />
      <select id="midSort" class="input" style="width:94px;flex:none">
        <option value="recent" ${!sortAlpha ? 'selected' : ''}>最近</option>
        <option value="alpha" ${sortAlpha ? 'selected' : ''}>名称</option>
      </select>
    </div>
    <div class="mid-list">
      ${groups.length === 0
        ? `<div class="empty-state">
             ${ico('key', { cls: 'empty-ico' })}
             <strong>${searchText ? '没有找到匹配的记录' : '这个分类还没有记录'}</strong>
             <button id="btnMidAdd" class="btn primary sm" style="margin-top:6px">+ 添加记录</button>
           </div>`
        : groups.map((g) => {
          const itemVault = showRowVaultBadge ? vaultById(g.accounts[0]?.vaultId) : null;
          const groupDomains = [...new Set((g.accounts || []).flatMap((a) => itemDomains(a)))];
          return `
          <button class="plat-row ${g.domain === selectedGroupKey ? 'active' : ''}" data-gkey="${esc(g.domain)}">
            ${renderLogo(groupDomains.length ? groupDomains : g.domain, g.title, 38, g.itemKind)}
            <div class="plat-info">
              <div class="plat-title-row">
                <span class="plat-title">${esc(g.title)}</span>
                ${g.isFavorite ? ico('starFill', { cls: 'fav-star' }) : ''}
              </div>
              <div class="plat-sub">${esc(g.subtitle)}</div>
            </div>
            <div style="display:flex;flex-direction:column;align-items:flex-end;gap:4px;flex:none">
              ${g.isMultiAccount
                ? `<span class="pill">${g.accounts.length} 账号</span>`
                : (g.itemKind !== 'login' ? `<span class="pill">${esc(kindMeta(g.itemKind).short)}</span>` : '')}
              ${itemVault ? renderVaultPill(itemVault) : ''}
            </div>
          </button>`;
        }).join('')}
    </div>`;

  $('btnVaultHeaderEdit')?.addEventListener('click', () => { if (activeVault) openVaultEditorModal(activeVault); });
  $('btnVaultHeaderDelete')?.addEventListener('click', () => { if (activeVault) openDeleteVaultModal(activeVault); });

  $('midSearch')?.addEventListener('input', async (e) => {
    searchText = e.target.value;
    const pos = e.target.selectionStart;
    await refreshAll();
    const inp = $('midSearch');
    if (inp) { inp.focus(); inp.setSelectionRange(pos, pos); }
  });
  $('midSort')?.addEventListener('change', async (e) => {
    sortAlpha = e.target.value === 'alpha';
    await refreshAll();
  });
  $('btnMidAdd')?.addEventListener('click', () => openItemEditorModal(null));
  mid.querySelectorAll('[data-gkey]').forEach((btn) => {
    btn.addEventListener('click', () => {
      selectedGroupKey = btn.getAttribute('data-gkey');
      const g = groups.find((x) => x.domain === selectedGroupKey);
      selectedAccountId = g?.accounts?.[0]?.id || null;
      revealPassword = false;
      revealSshKey = false;
      revealedExtraIds.clear();
      renderMiddleColumn();
      renderDetailColumn();
    });
  });
}

function renderDetailColumn() {
  otpRenderGen += 1;
  clearTimeout(totpTimer);
  totpTimer = null;
  const det = $('detailColumn');

  if (nav !== 'shortcuts') stopRecordingShortcut();
  if (nav === 'general') { renderGeneral(det); return; }
  if (nav === 'shortcuts') { renderShortcutSettings(); return; }
  if (nav === 'autofill') { renderAutofill(det); return; }
  if (!state.isUnlocked) return;
  if (nav === 'archive') { renderLifecycleDetailColumn(det, 'archive'); return; }
  if (nav === 'trash') { renderLifecycleDetailColumn(det, 'trash'); return; }
  if (nav === 'conflicts') { renderConflictWorkbench(det); return; }
  if (nav === 'syncCenter') { renderSyncCenter(det); return; }
  if (nav === 'chromeBridge') { renderChromeBridgePanel(det); return; }
  if (nav === 'cliAgent') { renderCliAgentPanel(det); return; }
  if (nav === 'migration') { renderMigrationCenter(det); return; }
  if (nav === 'identitySecurity') { renderIdentitySecurity(det); return; }

  const groups = filteredGroups();
  const group = groups.find((g) => g.domain === selectedGroupKey) || groups[0];
  if (!group) {
    lastDetailItemId = null;
    resetDetailRevealState();
    det.innerHTML = `<div class="empty-state"><img src="/keyfold.svg" width="112" height="112" alt=""><strong>${esc(t('win.emptySelectTitle'))}</strong><span>${esc(t('win.emptySelectSub'))}</span></div>`;
    return;
  }

  const acc = group.accounts.find((a) => a.id === selectedAccountId) || group.accounts[0];
  selectedAccountId = acc.id;
  if (lastDetailItemId !== acc.id) {
    lastDetailItemId = acc.id;
    resetDetailRevealState();
  }
  const kind = acc.itemKind || 'login';
  const km = kindMeta(kind);
  const snippet = computeQuickCopy(acc);
  const m = acc.devMeta || {};
  const accVault = vaultById(acc.vaultId);
  const allVaults = state.vaults || [];

  // Usernames and passwords are optional for every kind: only show the rows that have a value.
  const showUser = Boolean(acc.username);
  const showPw = Boolean(acc.password);

  const metaRows = [];
  const addMeta = (label, val, mono = false, preserveSpaces = false) => {
    const clean = preserveSpaces ? String(val || '') : String(val || '').trim();
    if (clean) metaRows.push({ label, val: clean, mono });
  };
  if (kind === 'apiCredential') {
    addMeta('云厂商 / 服务商', m.provider);
    addMeta('Region / Endpoint', m.endpoint, true);
    addMeta('环境变量前缀', (m.envPrefix || '').toUpperCase(), true);
    addMeta('权限范围 (Scope)', m.scope);
    addMeta('有效期 / 轮换提醒', m.expiresAt, true);
    addMeta('关联控制台域名', itemDomains(acc).join(', '), true);
  } else if (kind === 'server') {
    addMeta('主机地址 (Host / IP)', m.host, true);
    addMeta('端口 (Port)', acc.resolvedEndpoint?.sshDisplayPort, true);
    addMeta('跳板机 (JumpHost)', m.jumpHost, true);
    addMeta('SSH 公钥', m.sshPublicKey, true);
  } else if (kind === 'database') {
    const ep = acc.resolvedEndpoint ?? m;
    addMeta('数据库引擎', ep.dbEngine);
    addMeta('主机地址', ep.host, true);
    addMeta('端口', ep.dbDisplayPort ?? ep.port, true);
    addMeta('数据库名', ep.databaseName, true, true);
    addMeta('SSL 模式', m.sslMode, true);
  } else if (kind === 'secureNote') {
    addMeta('内容格式', (m.noteFormat || 'TEXT').toUpperCase(), true);
    addMeta('关联标识', primaryDomain(acc), true);
  }
  const hasSshPem = kind === 'server' && Boolean(m.sshPrivateKey && m.sshPrivateKey.trim());
  const accDomains = itemDomains(acc);
  const isMultiAccount = kind === 'login' && group.accounts.length > 1;

  // Collect ALL OTP fields across sections so primary AND 2nd+ OTP fields compute live codes
  // and NEVER display or copy raw TOTP seeds as plaintext (`F367`).
  const allOtpFields = [];
  for (const sec of (acc.sections || [])) {
    for (const f of (sec.fields || [])) {
      if (f.type === 'otp' && f.value?.trim()) { allOtpFields.push(f); }
    }
  }
  const primaryOtp = allOtpFields[0] || null;
  let copyOtp;
  const failedOtpIds = new Set();

  det.innerHTML = `
    <div class="detail-wrap">
      <div class="detail-head">
        <div class="detail-head-left">
          ${renderLogo(accDomains, acc.title, 58, kind)}
          <div>
            <div class="row-gap">
              <h1 class="detail-title">${esc(acc.title)}</h1>
              <button id="btnDetFav" class="ghost-icon" title="收藏" aria-pressed="${group.isFavorite}">${group.isFavorite ? ico('starFill', { cls: 'fav-on' }) : ico('star')}</button>
            </div>
            <div class="detail-sub">
              <span class="ico-label">${kind === 'login' ? (accDomains.length ? `${ico('globe')}${esc(accDomains.join(' · '))}` : esc(km.title)) : `${ico('shieldCheck')}${esc(km.title)} · 不会自动填入网页`}</span>
            </div>
          </div>
        </div>
      </div>

      <!-- Account card: switcher + "add account" + the actions for the selected account. -->
      <div class="card tight account-card">
        ${kind === 'login' ? `
          <div class="account-switch">
            <div class="row-label">${esc(t('account.samePlatformCount', { count: group.accounts.length }))}</div>
            <div class="account-pills">
              ${group.accounts.map((a, idx) => `
                <button class="acc-pill ${a.id === acc.id ? 'active' : ''}" data-acc-id="${esc(a.id)}" aria-pressed="${a.id === acc.id}">
                  <span class="acc-pill-name">${esc(a.username || t('account.noUsername'))}</span>${idx === 0 && isMultiAccount ? `<span class="acc-default">${esc(t('chrome.defaultAccount'))}</span>` : ''}
                </button>`).join('')}
              <button id="btnDetAddSame" class="acc-pill add">${ico('plus')}<span>${esc(t('account.add'))}</span></button>
            </div>
          </div>` : ''}
        <div class="account-bar">
          <div class="account-bar-info">
            ${isMultiAccount ? `
              <span class="account-bar-name">${esc(acc.username || t('account.noUsername'))}</span>
              ${acc.id === group.accounts[0].id
                ? `<span class="pill">${esc(t('account.defaultBadge'))}</span>`
                : `<button id="btnSetDefaultAcc" class="btn link sm">${esc(t('account.setDefault'))}</button>`}` : ''}
            ${allVaults.length > 1 ? `
              <select id="detMoveVault" class="input" style="width:auto;max-width:168px;padding:7px 10px" title="${esc(t('vault.moveTo'))}">
                ${allVaults.map((v) => `<option value="${esc(v.id)}" ${v.id === acc.vaultId ? 'selected' : ''}>${esc(v.name)}</option>`).join('')}
              </select>` : (accVault ? renderVaultPill(accVault) : '')}
          </div>
          <div class="detail-actions">
            <button id="btnDetArchive" class="btn secondary" title="${esc(t('item.archiveEmptySub'))}">${ico('archive')}<span>${esc(t('item.archive'))}</span></button>
            <button id="btnDetDelete" class="btn danger" title="${esc(t('item.recentlyDeletedNotice'))}">${ico('trash')}<span>${esc(t('app.delete'))}</span></button>
            <button id="btnDetEdit" class="btn primary">${ico('pencil')}<span>${esc(t('app.edit'))}</span></button>
          </div>
        </div>
      </div>

      ${showUser || showPw ? `
        <div class="card tight">
          ${showUser ? `
            <div class="card-row">
              <div>
                <div class="row-label">${esc(km.userLabel)}</div>
                <div class="row-value ${kind !== 'login' ? 'mono' : ''}">${esc(acc.username)}</div>
              </div>
              <button id="btnCopyUser" class="btn secondary sm">复制</button>
            </div>` : ''}
          ${showPw ? `
            <div class="card-row">
              <div>
                <div class="row-label">${esc(km.pwLabel)}</div>
                <div class="row-value mono">${revealPassword ? esc(acc.password) : '••••••••••••••••'}</div>
              </div>
              <div class="row-gap">
                <button id="btnRevealPw" class="btn secondary sm">${revealPassword ? '隐藏' : '显示'}</button>
                <button id="btnCopyPw" class="btn primary sm">安全复制</button>
              </div>
            </div>` : ''}
        </div>` : ''}

      ${Array.isArray(acc.passkeys) && acc.passkeys.length > 0 ? `
        <div class="card tight">
          <div class="card-row" style="padding-bottom:8px">
            <div style="display:flex;align-items:center;gap:8px">
              <strong style="font-size:14px">${esc(t('passkey.title'))}</strong>
              ${!acc.password ? `<span class="pill ok">${esc(t('passkey.passwordlessBadge'))}</span>` : ''}
            </div>
          </div>
          ${acc.passkeys.map((pk) => `
            <div class="card-row">
              <div>
                <div class="row-value" style="font-weight:650">${esc(pk.userName || pk.userDisplayName || pk.rpId)}</div>
                <div class="mono" style="font-size:12px;color:var(--brand);margin-top:2px">${esc(t('passkey.rpId'))}: ${esc(pk.rpId)}</div>
                <div style="font-size:11.5px;color:var(--sub);margin-top:3px">${esc(t('passkey.privateKeyProtected'))}</div>
              </div>
              <button class="btn secondary sm" data-remove-passkey="${esc(pk.credentialId)}" data-remove-rp="${esc(pk.rpId)}">${esc(t('passkey.delete'))}</button>
            </div>`).join('')}
        </div>` : ''}

      ${snippet ? `
        <button id="btnQuickCopy" class="quick-copy-banner" type="button">
          <div>
            <div style="font-weight:750;font-size:14.5px">${esc(snippet.label)}</div>
            <div class="mono" style="font-size:12px;color:var(--sub);margin-top:2px">${esc(snippet.hint)}</div>
          </div>
          <span class="pill">一键安全复制</span>
        </button>` : ''}

      ${metaRows.length > 0 || hasSshPem ? `
        <div class="card tight">
          ${metaRows.map((r, idx) => `
            <div class="card-row">
              <div>
                <div class="row-label">${esc(r.label)}</div>
                <div class="row-value ${r.mono ? 'mono' : ''}">${esc(r.val)}</div>
              </div>
              <button class="btn secondary sm" data-copy-meta="${idx}">复制</button>
            </div>`).join('')}
          ${hasSshPem ? `
            <div class="card-row" style="flex-direction:column;align-items:stretch">
              <div class="row-between">
                <div>
                  <div class="row-label">SSH 私钥 (PEM)</div>
                  <div class="mono" style="font-size:12.5px;color:${revealSshKey ? 'var(--danger)' : 'var(--sub)'}">
                    ${revealSshKey ? '私钥已显示，请勿截图' : '••••••••••••••（已加密隐藏）'}
                  </div>
                </div>
                <div class="row-gap">
                  <button id="btnRevealSsh" class="btn secondary sm">${revealSshKey ? '隐藏' : '显示'}</button>
                  <button id="btnCopySsh" class="btn primary sm">复制私钥</button>
                </div>
              </div>
              ${revealSshKey ? `<div class="code-box" style="margin-top:10px;max-height:200px;overflow:auto">${esc(m.sshPrivateKey)}</div>` : ''}
            </div>` : ''}
        </div>` : ''}

      ${primaryOtp ? `
        <div id="otpHeroCard" class="otp-card" role="button" tabindex="0">
          <div>
            <div class="row-label">${esc(primaryOtp.label || t('otp.labelDefault'))}</div>
            <div id="otpDigits" class="otp-digits">--- ---</div>
          </div>
          <div class="row-gap" style="gap:12px">
            <span id="otpRing" class="otp-ring">
              <svg viewBox="0 0 42 42" aria-hidden="true"><circle class="track" cx="21" cy="21" r="18.4"/><circle id="otpRingArc" class="arc" cx="21" cy="21" r="18.4" pathLength="30" stroke-dasharray="30 31"/></svg>
              <span id="otpRem">30</span>
            </span>
            <span class="otp-copy">${ico('copy')}点击复制</span>
          </div>
        </div>` : ''}

      ${(acc.sections || []).map((sec) => {
        const fields = (sec.fields || []).filter((f) => !primaryOtp || f.id !== primaryOtp.id);
        if (!fields.length) return '';
        const collapsed = collapsedSectionIds.has(sec.id);
        return `
          <div>
            ${sec.name ? `
              <button class="btn link" data-toggle-sec="${esc(sec.id)}" style="width:100%;display:flex;justify-content:space-between;padding:4px 2px">
                <strong>${esc(sec.name)}</strong>${ico(collapsed ? 'chevronRight' : 'chevronDown')}
              </button>` : ''}
            ${collapsed ? '' : `
              <div class="card tight">
                ${fields.map((f) => {
                  const isOtp = f.type === 'otp';
                  const isSecret = f.type === 'password' || f.type === 'question';
                  const shown = revealedExtraIds.has(extraRevealKey(acc.id, f.id));
                  const val = f.type === 'address' ? [f.region, f.value, f.postal].filter(Boolean).join(' ') : f.value;
                  if (isOtp) {
                    return `
                    <div class="card-row">
                      <div>
                        <div class="row-label">${esc(f.label || t('otp.labelDefault'))}</div>
                        <div class="row-gap" style="gap:8px;align-items:center">
                          <div class="row-value mono" data-otp-code="${esc(f.id)}">••••••••••</div>
                          <span class="pill" data-otp-rem="${esc(f.id)}" style="display:none"></span>
                        </div>
                      </div>
                      <div class="row-gap">
                        <button class="btn secondary sm" data-reveal-field="${esc(f.id)}" data-otp-reveal="${esc(f.id)}" style="display:none">${esc(shown ? t('app.hide') : t('app.show'))}</button>
                        <button class="btn secondary sm" data-copy-field="${esc(f.id)}">${esc(t('app.copy'))}</button>
                      </div>
                    </div>`;
                  }
                  return `
                    <div class="card-row">
                      <div>
                        <div class="row-label">${esc(f.label || f.type)}</div>
                        <div class="row-value ${f.type === 'password' ? 'mono' : ''}">${isSecret && !shown ? '••••••••••' : esc(val)}</div>
                      </div>
                      <div class="row-gap">
                        ${isSecret ? `<button class="btn secondary sm" data-reveal-field="${esc(f.id)}">${esc(shown ? t('app.hide') : t('app.show'))}</button>` : ''}
                        <button class="btn secondary sm" data-copy-field="${esc(f.id)}">${esc(t('app.copy'))}</button>
                      </div>
                    </div>`;
                }).join('')}
              </div>`}
          </div>`;
      }).join('')}

      ${acc.notes ? `
        <div class="card">
          <div class="row-between" style="margin-bottom:6px">
            <span class="row-label" style="margin:0">${kind === 'secureNote' ? '加密内容' : '备注'}</span>
            ${kind === 'secureNote' ? '<button id="btnCopyNote" class="btn secondary sm">复制正文</button>' : ''}
          </div>
          <div class="${kind === 'secureNote' ? 'code-box' : ''}" style="white-space:pre-wrap">${esc(acc.notes)}</div>
        </div>` : ''}

      <div class="card" style="padding:12px 16px">
        <div class="row-between">
          <span class="ico-label" style="color:var(--ok);font-weight:700;font-size:13px">${ico('lockShield')}${esc(t('app.savedEncrypted'))}</span>
          <span class="mono" style="font-size:12px;color:var(--sub)">版本 ${esc((acc.objectIDHex || '').slice(0, 10))}</span>
        </div>
      </div>
    </div>`;

  // Wire inspector actions
  $('btnDetFav')?.addEventListener('click', async () => {
    try {
      const r = await api('/api/items/favorite', { groupKey: group.domain });
      showToast(r.isFavorite ? '已加入收藏' : '已取消收藏');
      await refreshAll();
    } catch (e) { showToast(e.message); }
  });
  $('btnDetEdit')?.addEventListener('click', () => openItemEditorModal(acc));
  $('btnDetAddSame')?.addEventListener('click', () => openItemEditorModal(null, { title: acc.title, domains: accDomains, vaultId: acc.vaultId }));
  $('detMoveVault')?.addEventListener('change', async (e) => {
    const targetId = e.target.value;
    if (!targetId || targetId === acc.vaultId) return;
    try {
      await api('/api/items/move', { itemId: acc.id, targetVaultId: targetId });
      const target = vaultById(targetId);
      showToast(t('vault.movedToast', { name: target?.name || '' }));
      await refreshAll();
    } catch (err) {
      showToast(err.message);
      await refreshAll();
    }
  });
  $('btnDetArchive')?.addEventListener('click', async () => {
    try {
      await api('/api/items/archive', { itemId: acc.id });
      selectedAccountId = null;
      showToast(t('item.archivedToast', { title: acc.title }));
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });
  $('btnDetDelete')?.addEventListener('click', async () => {
    if (!confirm(t('item.moveToTrashMsg', { title: acc.title }))) return;
    try {
      await api('/api/items/delete', { itemId: acc.id });
      selectedAccountId = null;
      showToast(t('item.movedToTrashToast', { title: acc.title }));
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });
  $('btnSetDefaultAcc')?.addEventListener('click', async () => {
    await api('/api/items/default-account', { accountId: acc.id, domain: group.domain });
    showToast(t('account.setDefaultToast', { name: acc.username || t('account.noUsername') }));
    await refreshAll();
  });
  det.querySelectorAll('[data-acc-id]').forEach((b) => {
    b.addEventListener('click', () => {
      selectedAccountId = b.getAttribute('data-acc-id');
      resetDetailRevealState();
      renderDetailColumn();
    });
  });
  $('btnCopyUser')?.addEventListener('click', () => copySensitive(acc.username, km.userLabel, acc.id));
  $('btnCopyPw')?.addEventListener('click', () => copySensitive(acc.password, km.pwLabel, acc.id));
  det.querySelectorAll('[data-remove-passkey]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const credId = btn.getAttribute('data-remove-passkey');
      const rpId = btn.getAttribute('data-remove-rp') || '';
      if (!confirm(t('passkey.deleteMsg', { rpId }))) return;
      try {
        await api('/api/items/remove-passkey', { itemId: acc.id, rpId, credentialId: credId });
        showToast(t('passkey.deletedToast', { rpId }));
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });
  });
  $('btnRevealPw')?.addEventListener('click', () => { revealPassword = !revealPassword; renderDetailColumn(); });
  if (snippet) $('btnQuickCopy')?.addEventListener('click', () =>
    copySensitive(snippet.value ?? '', snippet.label, acc.id, { sshCommand: snippet.sshCommand }));
  $('btnRevealSsh')?.addEventListener('click', () => { revealSshKey = !revealSshKey; renderDetailColumn(); });
  $('btnCopySsh')?.addEventListener('click', () => copySensitive(m.sshPrivateKey, 'SSH 私钥 PEM', acc.id));
  $('btnCopyNote')?.addEventListener('click', () => copySensitive(acc.notes, '加密正文', acc.id));
  det.querySelectorAll('[data-copy-meta]').forEach((b) => {
    b.addEventListener('click', () => {
      const row = metaRows[Number(b.getAttribute('data-copy-meta'))];
      if (row) copySensitive(row.val, row.label, acc.id);
    });
  });
  det.querySelectorAll('[data-toggle-sec]').forEach((b) => {
    b.addEventListener('click', () => {
      const sid = b.getAttribute('data-toggle-sec');
      if (collapsedSectionIds.has(sid)) collapsedSectionIds.delete(sid);
      else collapsedSectionIds.add(sid);
      renderDetailColumn();
    });
  });
  det.querySelectorAll('[data-reveal-field]').forEach((b) => {
    b.addEventListener('click', () => {
      const key = extraRevealKey(acc.id, b.getAttribute('data-reveal-field'));
      if (revealedExtraIds.has(key)) revealedExtraIds.delete(key);
      else revealedExtraIds.add(key);
      renderDetailColumn();
    });
  });
  det.querySelectorAll('[data-copy-field]').forEach((b) => {
    b.addEventListener('click', async () => {
      const fid = b.getAttribute('data-copy-field');
      for (const s of (acc.sections || [])) {
        const f = (s.fields || []).find((x) => x.id === fid);
        if (f) {
          if (f.type === 'otp') {
            if (copyOtp) return copyOtp(f);
            showToast(t('otp.invalidFormat'));
            return;
          }
          const val = f.type === 'address' ? [f.region, f.value, f.postal].filter(Boolean).join(' ') : f.value;
          copySensitive(val, f.label || f.type, acc.id);
          return;
        }
      }
    });
  });

  if (allOtpFields.length > 0) {
    const renderGen = otpRenderGen;
    const renderEpoch = state?.sessionEpoch;
    // Both display and copy use only this detail view's entries.
    const otpCache = Object.create(null);
    let otpBatchInFlight = false;
    let retryAfterMs = 0;

    // Reject both forward expiry AND backward OS clock jumps across a period boundary (`F938`).
    const isFreshTotp = (entry, nowMs = Date.now()) => Boolean(
      entry?.digits
      && Number(entry.expiresAtMs) > nowMs
      && nowMs >= entry.validFromMs
    );

    const normalizeTotpResponse = (res, fetchedMs) => {
      if (!res?.digits) return null;
      const expiresAtMs = Number(res.expiresAtMs);
      const periodMs = Number(res.period) * 1000;
      if (!Number.isFinite(expiresAtMs) || !Number.isFinite(periodMs) || periodMs <= 0) return null;
      const validFromMs = expiresAtMs - periodMs;
      const remMs = Math.max(0, expiresAtMs - fetchedMs);
      return {
        ...res,
        remainingSeconds: Math.max(0, Math.ceil(remMs / 1000)),
        remainingMs: remMs,
        expiresAtMs,
        validFromMs,
      };
    };

    // Cache all OTP DOM references ONCE per detail render (`F883`) so countdown ticks never
    // rescan the detail subtree with attribute selectors and skip unchanged DOM writes.
    const primaryOtpDom = primaryOtp ? {
      digitsEl: $('otpDigits'),
      remEl: $('otpRem'),
      ringEl: $('otpRing'),
      ringArcEl: $('otpRingArc'),
      lastDigits: null,
      lastRem: null,
      lastUrgent: null,
    } : null;
    const secondaryOtpDom = Object.create(null);
    const ensureSecondarySlot = (id) => (secondaryOtpDom[id] ||= {
      codeEl: null,
      remEl: null,
      revEl: null,
      lastMode: null,
      lastText: null,
      lastRem: null,
    });
    det.querySelectorAll('[data-otp-code]').forEach((el) => {
      const id = el.getAttribute('data-otp-code');
      if (id) ensureSecondarySlot(id).codeEl = el;
    });
    det.querySelectorAll('[data-otp-rem]').forEach((el) => {
      const id = el.getAttribute('data-otp-rem');
      if (id) ensureSecondarySlot(id).remEl = el;
    });
    det.querySelectorAll('[data-otp-reveal]').forEach((el) => {
      const id = el.getAttribute('data-otp-reveal');
      if (id) ensureSecondarySlot(id).revEl = el;
    });

    const renderOtpEntry = (otpField, entry, remSec, expired = false) => {
      const isPrimary = primaryOtp && otpField.id === primaryOtp.id;
      if (entry) {
        const displayRem = Math.max(1, remSec);
        if (isPrimary) {
          if (!primaryOtpDom) return;
          const urgent = displayRem <= 5;
          if (primaryOtpDom.lastDigits !== entry.formatted) {
            primaryOtpDom.lastDigits = entry.formatted;
            if (primaryOtpDom.digitsEl) primaryOtpDom.digitsEl.textContent = entry.formatted;
          }
          const remText = `${displayRem}`;
          if (primaryOtpDom.lastRem !== remText) {
            primaryOtpDom.lastRem = remText;
            if (primaryOtpDom.remEl) primaryOtpDom.remEl.textContent = remText;
            primaryOtpDom.ringArcEl?.setAttribute('stroke-dasharray', `${30 * displayRem / entry.period} 31`);
          }
          if (primaryOtpDom.lastUrgent !== urgent) {
            primaryOtpDom.lastUrgent = urgent;
            primaryOtpDom.ringEl?.classList.toggle('urgent', urgent);
          }
        } else {
          const slot = secondaryOtpDom[otpField.id];
          if (!slot) return;
          if (slot.lastText !== entry.formatted) {
            slot.lastText = entry.formatted;
            if (slot.codeEl) slot.codeEl.textContent = entry.formatted;
          }
          const remText = `${displayRem}s`;
          if (slot.lastRem !== remText) {
            slot.lastRem = remText;
            if (slot.remEl) slot.remEl.textContent = remText;
          }
          if (slot.lastMode !== 'live') {
            slot.lastMode = 'live';
            if (slot.remEl) slot.remEl.style.display = '';
            if (slot.revEl) slot.revEl.style.display = 'none';
          }
        }
      } else {
        if (isPrimary) {
          if (!primaryOtpDom) return;
          const placeholder = '--- ---';
          if (primaryOtpDom.lastDigits !== placeholder) {
            primaryOtpDom.lastDigits = placeholder;
            if (primaryOtpDom.digitsEl) primaryOtpDom.digitsEl.textContent = placeholder;
          }
          if (primaryOtpDom.lastRem !== '--') {
            primaryOtpDom.lastRem = '--';
            if (primaryOtpDom.remEl) primaryOtpDom.remEl.textContent = '--';
            primaryOtpDom.ringArcEl?.setAttribute('stroke-dasharray', '0 31');
          }
          if (primaryOtpDom.lastUrgent !== false) {
            primaryOtpDom.lastUrgent = false;
            primaryOtpDom.ringEl?.classList.remove('urgent');
          }
        } else {
          const slot = secondaryOtpDom[otpField.id];
          if (!slot) return;
          const nextMode = expired ? 'expired' : 'invalid';
          const nextText = expired
            ? '--- ---'
            : (revealedExtraIds.has(extraRevealKey(acc.id, otpField.id)) ? otpField.value : '••••••••••');
          if (slot.lastText !== nextText) {
            slot.lastText = nextText;
            if (slot.codeEl) slot.codeEl.textContent = nextText;
          }
          if (slot.lastMode !== nextMode) {
            slot.lastMode = nextMode;
            slot.lastRem = null;
            if (slot.remEl) slot.remEl.style.display = 'none';
            if (slot.revEl) slot.revEl.style.display = expired ? 'none' : '';
          }
        }
      }
    };

    const scheduleNextOtpTick = () => {
      if (totpTimer) {
        clearTimeout(totpTimer);
        totpTimer = null;
      }
      if (renderGen !== otpRenderGen) return;
      const nowMs = Date.now();
      const retryWait = retryAfterMs - performance.now();
      let delayMs = Infinity;
      for (const otpField of allOtpFields) {
        if (failedOtpIds.has(otpField.id)) continue;
        const cached = otpCache[otpField.id];
        if (!cached) {
          // Track network retry backoff separately without postponing earlier local expiries (`F904`).
          delayMs = Math.min(delayMs, retryWait > 0 ? retryWait : 1000);
          continue;
        }
        if (!isFreshTotp(cached, nowMs)) {
          delayMs = 50;
          break;
        }
        const remMs = cached.expiresAtMs - nowMs;
        // Wake right at the next integer-second decrement OR exact period boundary (`F880`).
        const stepMs = ((remMs - 1) % 1000) + 1;
        delayMs = Math.min(delayMs, stepMs + 20);
      }
      if (!Number.isFinite(delayMs)) return;
      totpTimer = setTimeout(tickAllOtps, Math.max(50, Math.min(1000, delayMs)));
    };

    const refreshDueOtps = async (forceAll) => {
      if (otpBatchInFlight || renderGen !== otpRenderGen) return;
      const nowMs = Date.now();
      const due = allOtpFields.filter((f) => {
        if (forceAll) return true;
        if (failedOtpIds.has(f.id)) return false;
        const cached = otpCache[f.id];
        return !cached || !isFreshTotp(cached, nowMs);
      });
      if (due.length === 0) return;
      otpBatchInFlight = true;
      let batchFailed = false;
      try {
        const CHUNK = 256;
        for (let off = 0; off < due.length; off += CHUNK) {
          if (renderGen !== otpRenderGen) return;
          const slice = due.slice(off, off + CHUNK);
          const batchRes = await api('/api/items/totp/batch', {
            secrets: slice.map((f) => f.value)
          });
          if (renderGen !== otpRenderGen) return;
          const fetchedMs = Date.now();
          const results = Array.isArray(batchRes?.results) ? batchRes.results : [];
          for (let i = 0; i < slice.length; i += 1) {
            const otpField = slice[i];
            const res = results[i];
            if (res && res.digits) {
              const entry = normalizeTotpResponse(res, fetchedMs);
              if (isFreshTotp(entry, fetchedMs)) {
                otpCache[otpField.id] = entry;
                failedOtpIds.delete(otpField.id);
                renderOtpEntry(otpField, entry, Math.max(1, Math.ceil((entry.expiresAtMs - fetchedMs) / 1000)));
              } else {
                // Boundary race: response already expired by arrival time; invalidate and retry.
                delete otpCache[otpField.id];
                renderOtpEntry(otpField, null, 0, true);
              }
            } else {
              delete otpCache[otpField.id];
              failedOtpIds.add(otpField.id);
              renderOtpEntry(otpField, null, 0, false);
            }
          }
          // Keep local countdown & expiry active for already-updated entries while later chunks
          // are still in flight (`F893`).
          scheduleNextOtpTick();
        }
      } catch {
        batchFailed = true;
        if (renderGen !== otpRenderGen) return;
        // On transient refresh error, clear every already-expired code so stale digits are NEVER
        // retained on screen or copied (`F880`), while keeping non-expired codes and already-confirmed
        // invalid fields intact (`F919`).
        const errNowMs = Date.now();
        for (const otpField of due) {
          if (failedOtpIds.has(otpField.id)) continue;
          const cached = otpCache[otpField.id];
          if (!cached || !isFreshTotp(cached, errNowMs)) {
            delete otpCache[otpField.id];
            renderOtpEntry(otpField, null, 0, true);
          }
        }
      } finally {
        otpBatchInFlight = false;
        if (renderGen === otpRenderGen) {
          const finNowMs = Date.now();
          const hasStillDue = allOtpFields.some((f) => {
            if (failedOtpIds.has(f.id)) return false;
            const c = otpCache[f.id];
            return !c || !isFreshTotp(c, finNowMs);
          });
          if (hasStillDue) {
            retryAfterMs = performance.now() + (batchFailed ? 1000 : 50);
          } else {
            retryAfterMs = 0;
          }
          scheduleNextOtpTick();
        }
      }
    };

    const tickAllOtps = () => {
      if (renderGen !== otpRenderGen) return;
      const nowMs = Date.now();
      let needRefresh = false;
      let freshlyExpired = false;
      for (const otpField of allOtpFields) {
        if (failedOtpIds.has(otpField.id)) continue;
        const cached = otpCache[otpField.id];
        if (!cached) {
          needRefresh = true;
          continue;
        }
        if (!isFreshTotp(cached, nowMs)) {
          // Expire immediately at exact period boundary OR backward clock jump (`F880`/`F938`).
          delete otpCache[otpField.id];
          needRefresh = true;
          freshlyExpired = true;
          renderOtpEntry(otpField, null, 0, true);
        } else {
          const remMs = cached.expiresAtMs - nowMs;
          renderOtpEntry(otpField, cached, Math.max(1, Math.ceil(remMs / 1000)));
        }
      }
      // Always keep local countdown & expiry scheduled independently of in-flight network
      // refreshes and retry backoffs (`F893`/`F904`).
      scheduleNextOtpTick();
      if (freshlyExpired || (needRefresh && performance.now() >= retryAfterMs)) {
        refreshDueOtps(false);
      }
    };

    copyOtp = async (field) => {
      const latest = beginSensitiveCopy();
      const current = () => latest() && renderGen === otpRenderGen
        && state?.isUnlocked && state.sessionEpoch === renderEpoch;
      if (!current()) return;
      let entry = otpCache[field.id];
      if (!isFreshTotp(entry)) {
        try {
          const live = await api('/api/items/totp', { secret: field.value });
          if (!current()) return;
          const now = Date.now();
          entry = normalizeTotpResponse(live, now);
          if (isFreshTotp(entry, now)) {
            otpCache[field.id] = entry;
            failedOtpIds.delete(field.id);
            renderOtpEntry(field, entry, entry.remainingSeconds);
            scheduleNextOtpTick();
          }
        } catch {}
      }
      if (!current()) return;
      if (isFreshTotp(entry)) {
        return copySensitive(entry.digits, field.label || t('otp.labelDefault'), acc.id, {
          stillValid: () => current() && isFreshTotp(entry),
          otpWindow: { start: entry.validFromMs, end: entry.expiresAtMs }
        });
      }
      // Only invalid secondary fields explicitly revealed in this view can copy their raw value.
      if (field !== primaryOtp && failedOtpIds.has(field.id)) {
        const revealed = () => failedOtpIds.has(field.id) && revealedExtraIds.has(extraRevealKey(acc.id, field.id));
        if (revealed()) {
          return copySensitive(field.value, field.label || t('otp.rawSecretLabel'), acc.id, {
            stillValid: () => current() && revealed()
          });
        }
        showToast(t('otp.errRevealRawSecret'));
      } else {
        showToast(t('otp.errComputeRetry'));
      }
    };
    refreshDueOtps(true);
    if (primaryOtp) {
      $('otpHeroCard')?.addEventListener('click', () => copyOtp(primaryOtp));
      $('otpHeroCard')?.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); copyOtp(primaryOtp); }
      });
    }
  }
}

// MARK: - Archive & Recently Deleted Views
const TRASH_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;

function daysRemainingInTrash(item) {
  const deletedAt = Number(item?.deletedAtMs || 0);
  if (!deletedAt) return 30;
  const rem = TRASH_RETENTION_MS - (Date.now() - deletedAt);
  if (rem <= 0) return 0;
  return Math.min(30, Math.max(1, Math.ceil(rem / (24 * 60 * 60 * 1000))));
}

function filterLifecycleItems(list) {
  const q = String(searchText || '').trim().toLowerCase();
  if (!q) return list;
  return list.filter((it) => {
    const doms = itemDomains(it);
    const m = it.devMeta || {};
    return (
      String(it.title || '').toLowerCase().includes(q) ||
      String(it.username || '').toLowerCase().includes(q) ||
      doms.some((d) => d.toLowerCase().includes(q)) ||
      String(m.provider || '').toLowerCase().includes(q) ||
      String(m.host || '').toLowerCase().includes(q) ||
      String(it.resolvedEndpoint?.databaseName ?? m.databaseName ?? '').toLowerCase().includes(q)
    );
  });
}

function lifecycleSubtitle(it) {
  const kind = it.itemKind || 'login';
  if (kind === 'login') return it.username || primaryDomain(it) || '';
  const m = it.devMeta || {};
  if (kind === 'apiCredential') return [m.provider, it.username].filter(Boolean).join(' · ') || 'API / AK-SK';
  if (kind === 'server') {
    const host = m.host || primaryDomain(it);
    return it.username ? `${it.username}@${host}` : host;
  }
  if (kind === 'database') {
    const ep = it.resolvedEndpoint || null;
    const eng = String(ep?.dbEngine || m.dbEngine || '').trim();
    const host = String(ep?.host || m.host || '').trim();
    const db = String(ep && ep.databaseName !== undefined ? ep.databaseName : (m.databaseName || '')).trim();
    return [eng, db ? `${host}/${db}` : host].filter(Boolean).join(' · ');
  }
  return kindMeta(kind).title;
}

function renderLifecycleEmptyHtml(mode) {
  if (mode === 'trash') {
    return `
      <div class="lifecycle-empty">
        ${ico('recentlyDeleted', { cls: 'lifecycle-ico' })}
        <h2>${esc(t('item.recentlyDeleted'))}</h2>
        <p>${esc(t('item.recentlyDeletedEmptySub'))}</p>
      </div>`;
  }
  return `
    <div class="lifecycle-empty">
      ${ico('archive', { cls: 'lifecycle-ico' })}
      <h2>${esc(t('item.archiveEmptyTitle'))}</h2>
      <p>${esc(t('item.archiveEmptySub'))}</p>
    </div>`;
}

function renderLifecycleMiddleColumn(mid, mode) {
  const all = mode === 'trash' ? (state.deletedItems || []) : (state.archivedItems || []);
  const filtered = filterLifecycleItems(all);
  let selectedId = mode === 'trash' ? selectedTrashId : selectedArchivedId;
  if (!selectedId || !filtered.some((x) => x.id === selectedId)) {
    selectedId = filtered[0]?.id || null;
    if (mode === 'trash') selectedTrashId = selectedId;
    else selectedArchivedId = selectedId;
  }

  mid.innerHTML = `
    <div class="mid-search-bar">
      <input id="midLifecycleSearch" class="input" placeholder="${esc(t('win.searchPlaceholder'))}" value="${esc(searchText)}" />
      ${mode === 'trash' && all.length > 0 ? `<button id="btnEmptyTrash" class="btn danger sm" type="button" style="flex:none">${esc(t('item.emptyTrash'))}</button>` : ''}
    </div>
    ${mode === 'trash' && all.length > 0 ? `<div class="trash-notice-bar">${esc(t('item.recentlyDeletedNotice'))}</div>` : ''}
    ${all.length === 0
      ? renderLifecycleEmptyHtml(mode)
      : filtered.length === 0
        ? `<div class="empty-state">${ico('key', { cls: 'empty-ico' })}<strong>${esc(t('ui.searchEmpty'))}</strong></div>`
        : `<div class="mid-list">
            ${filtered.map((it) => {
              const doms = itemDomains(it);
              const kind = it.itemKind || 'login';
              const days = mode === 'trash' ? daysRemainingInTrash(it) : 0;
              const v = (state.vaults || []).length > 1 ? vaultById(it.vaultId) : null;
              return `
                <button class="plat-row ${it.id === selectedId ? 'active' : ''}" data-lc-id="${esc(it.id)}">
                  ${renderLogo(doms.length ? doms : primaryDomain(it), it.title, 38, kind)}
                  <div class="plat-info">
                    <div class="plat-title-row">
                      <span class="plat-title">${esc(it.title)}</span>
                    </div>
                    <div class="plat-sub">${esc(lifecycleSubtitle(it))}</div>
                  </div>
                  <div style="display:flex;flex-direction:column;align-items:flex-end;gap:4px;flex:none">
                    ${mode === 'trash' ? `<span class="pill ${days <= 3 ? 'danger' : ''}">${esc(t('item.daysRemaining', { days }))}</span>` : ''}
                    ${v ? renderVaultPill(v) : ''}
                  </div>
                </button>`;
            }).join('')}
          </div>`}`;

  $('midLifecycleSearch')?.addEventListener('input', (e) => {
    searchText = e.target.value;
    const pos = e.target.selectionStart;
    renderLifecycleMiddleColumn(mid, mode);
    renderLifecycleDetailColumn($('detailColumn'), mode);
    const inp = $('midLifecycleSearch');
    if (inp) { inp.focus(); inp.setSelectionRange(pos, pos); }
  });

  $('btnEmptyTrash')?.addEventListener('click', async () => {
    if (!confirm(t('item.emptyTrashMsg', { count: all.length }))) return;
    try {
      const r = await api('/api/items/empty-trash', {});
      selectedTrashId = null;
      showToast(t('item.emptiedTrashToast', { count: r.emptied ?? all.length }));
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  mid.querySelectorAll('[data-lc-id]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.getAttribute('data-lc-id');
      if (mode === 'trash') selectedTrashId = id;
      else selectedArchivedId = id;
      revealPassword = false;
      revealSshKey = false;
      revealedExtraIds.clear();
      renderLifecycleMiddleColumn(mid, mode);
      renderLifecycleDetailColumn($('detailColumn'), mode);
    });
  });
}

function renderLifecycleDetailColumn(det, mode) {
  const all = mode === 'trash' ? (state.deletedItems || []) : (state.archivedItems || []);
  const filtered = filterLifecycleItems(all);
  const selectedId = mode === 'trash' ? selectedTrashId : selectedArchivedId;
  const acc = filtered.find((x) => x.id === selectedId) || filtered[0];

  if (!acc) {
    lastLifecycleItemId = null;
    resetDetailRevealState();
    det.innerHTML = renderLifecycleEmptyHtml(mode);
    return;
  }
  const lcKey = `${mode}:${acc.id}`;
  if (lastLifecycleItemId !== lcKey) {
    lastLifecycleItemId = lcKey;
    resetDetailRevealState();
  }

  const kind = acc.itemKind || 'login';
  const km = kindMeta(kind);
  const accDomains = itemDomains(acc);
  const accVault = vaultById(acc.vaultId);
  const days = mode === 'trash' ? daysRemainingInTrash(acc) : 0;
  // Usernames and passwords are optional for every kind: only show the rows that have a value.
  const showUser = Boolean(acc.username);
  const showPw = Boolean(acc.password);

  const bannerHtml = mode === 'trash'
    ? `<div class="lifecycle-banner danger">${ico('recentlyDeleted')}<span>${esc(t('item.deletedBanner', { days }))}</span></div>`
    : `<div class="lifecycle-banner">${ico('archive')}<span>${esc(t('item.archiveBanner'))}</span></div>`;

  const actionsHtml = mode === 'trash'
    ? `<button id="btnLcRestore" class="btn primary">${ico('restore')}<span>${esc(t('item.restore'))}</span></button>
       <button id="btnLcPermDelete" class="btn danger">${ico('trash')}<span>${esc(t('item.permanentDelete'))}</span></button>`
    : `<button id="btnLcUnarchive" class="btn primary">${ico('restore')}<span>${esc(t('item.unarchive'))}</span></button>
       <button id="btnLcMoveToTrash" class="btn danger">${ico('trash')}<span>${esc(t('app.delete'))}</span></button>`;

  det.innerHTML = `
    <div class="detail-wrap">
      ${bannerHtml}
      <div class="detail-head">
        <div class="detail-head-left">
          ${renderLogo(accDomains, acc.title, 58, kind)}
          <div>
            <h1 class="detail-title">${esc(acc.title)}</h1>
            <div class="detail-sub" style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
              <span class="ico-label">${kind === 'login' ? (accDomains.length ? `${ico('globe')}${esc(accDomains.join(' · '))}` : esc(km.title)) : esc(km.title)}</span>
              ${accVault ? renderVaultPill(accVault) : ''}
            </div>
          </div>
        </div>
        <div class="detail-actions">
          ${actionsHtml}
        </div>
      </div>

      ${showUser || showPw ? `
        <div class="card tight">
          ${showUser ? `
            <div class="card-row">
              <div>
                <div class="row-label">${esc(km.userLabel)}</div>
                <div class="row-value ${kind !== 'login' ? 'mono' : ''}">${esc(acc.username || t('app.empty'))}</div>
              </div>
              ${acc.username ? `<button id="btnLcCopyUser" class="btn secondary sm">${esc(t('app.copy'))}</button>` : ''}
            </div>` : ''}
          ${showPw ? `
            <div class="card-row">
              <div>
                <div class="row-label">${esc(km.pwLabel)}</div>
                <div class="row-value mono">${revealPassword ? esc(acc.password) : '••••••••••••••••'}</div>
              </div>
              ${acc.password ? `
                <div class="row-gap">
                  <button id="btnLcRevealPw" class="btn secondary sm">${revealPassword ? esc(t('app.hide')) : esc(t('app.show'))}</button>
                  <button id="btnLcCopyPw" class="btn secondary sm">${esc(t('app.copy'))}</button>
                </div>` : ''}
            </div>` : ''}
        </div>` : ''}

      ${(acc.sections || []).map((sec) => {
        const fields = sec.fields || [];
        if (!fields.length) return '';
        return `
          <div>
            ${sec.name ? `<div class="row-label" style="margin:0 0 6px 2px">${esc(sec.name)}</div>` : ''}
            <div class="card tight">
              ${fields.map((f) => {
                const isSecret = f.type === 'password' || f.type === 'question';
                const shown = revealedExtraIds.has(extraRevealKey(acc.id, f.id));
                const val = f.type === 'address' ? [f.region, f.value, f.postal].filter(Boolean).join(' ') : f.value;
                return `
                  <div class="card-row">
                    <div>
                      <div class="row-label">${esc(f.label || f.type)}</div>
                      <div class="row-value ${f.type === 'password' ? 'mono' : ''}">${isSecret && !shown ? '••••••••••' : esc(val || t('app.empty'))}</div>
                    </div>
                    <div class="row-gap">
                      ${isSecret && f.value ? `<button class="btn secondary sm" data-lc-reveal="${esc(f.id)}">${shown ? esc(t('app.hide')) : esc(t('app.show'))}</button>` : ''}
                      ${val ? `<button class="btn secondary sm" data-lc-copy="${esc(f.id)}">${esc(t('app.copy'))}</button>` : ''}
                    </div>
                  </div>`;
              }).join('')}
            </div>
          </div>`;
      }).join('')}

      ${acc.notes ? `
        <div class="card">
          <div class="row-label" style="margin-bottom:6px">${kind === 'secureNote' ? esc(t('dev.noteBody')) : esc(t('dev.notes'))}</div>
          <div class="${kind === 'secureNote' ? 'code-box' : ''}" style="white-space:pre-wrap">${esc(acc.notes)}</div>
        </div>` : ''}
    </div>`;

  $('btnLcUnarchive')?.addEventListener('click', async () => {
    try {
      await api('/api/items/unarchive', { itemId: acc.id });
      selectedArchivedId = null;
      showToast(t('item.unarchivedToast', { title: acc.title }));
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });
  $('btnLcMoveToTrash')?.addEventListener('click', async () => {
    if (!confirm(t('item.moveToTrashMsg', { title: acc.title }))) return;
    try {
      await api('/api/items/delete', { itemId: acc.id });
      selectedArchivedId = null;
      showToast(t('item.movedToTrashToast', { title: acc.title }));
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });
  $('btnLcRestore')?.addEventListener('click', async () => {
    try {
      await api('/api/items/restore', { itemId: acc.id });
      selectedTrashId = null;
      showToast(t('item.restoredToast', { title: acc.title }));
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });
  $('btnLcPermDelete')?.addEventListener('click', async () => {
    if (!confirm(t('item.permanentDeleteMsg', { title: acc.title }))) return;
    try {
      await api('/api/items/permanent-delete', { itemId: acc.id });
      selectedTrashId = null;
      showToast(t('item.permanentDeletedToast', { title: acc.title }));
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });
  $('btnLcCopyUser')?.addEventListener('click', () => copySensitive(acc.username, km.userLabel));
  $('btnLcCopyPw')?.addEventListener('click', () => copySensitive(acc.password, km.pwLabel));
  $('btnLcRevealPw')?.addEventListener('click', () => { revealPassword = !revealPassword; renderLifecycleDetailColumn(det, mode); });
  det.querySelectorAll('[data-lc-reveal]').forEach((b) => {
    b.addEventListener('click', () => {
      const key = extraRevealKey(acc.id, b.getAttribute('data-lc-reveal'));
      if (revealedExtraIds.has(key)) revealedExtraIds.delete(key);
      else revealedExtraIds.add(key);
      renderLifecycleDetailColumn(det, mode);
    });
  });
  det.querySelectorAll('[data-lc-copy]').forEach((b) => {
    b.addEventListener('click', () => {
      const fid = b.getAttribute('data-lc-copy');
      for (const s of (acc.sections || [])) {
        const f = (s.fields || []).find((x) => x.id === fid);
        if (f) {
          const val = f.type === 'address' ? [f.region, f.value, f.postal].filter(Boolean).join(' ') : f.value;
          copySensitive(val, f.label || f.type);
          return;
        }
      }
    });
  });
}

// MARK: - Conflict Merge Workbench (2-Parent Merge)
function renderConflictWorkbench(det) {
  const conflicts = state.conflicts || [];
  det.innerHTML = `
    <div class="detail-wrap">
      <div>
        <h1 class="detail-title">${esc(t('sync.conflictsTitle'))}</h1>
        ${conflicts.length ? `<p class="detail-sub">${esc(t('sync.conflictsSub'))}</p>` : ''}
      </div>
      ${conflicts.length === 0
        ? `<div class="callout ok"><strong>${esc(t('sync.conflictsClean'))}</strong></div>`
        : conflicts.map((c) => `
          <div class="card">
            <div class="row-between" style="margin-bottom:12px">
              <strong>${esc(c.itemTitle)} · ${esc(c.domain || t('kind.apiCredentialShort'))}</strong>
              <span class="pill danger">${c.branches.length}</span>
            </div>
            <div class="grid-2">
              ${c.branches.map((b, idx) => `
                <div class="card" style="background:var(--bg)">
                  <div class="row-between" style="margin-bottom:8px">
                    <strong style="color:var(--brand)">${idx === 0 ? 'A' : 'B'} · ${esc(b.authorDeviceName)}</strong>
                    <span class="mono" style="font-size:11.5px;color:var(--sub)">${esc((b.objectIDHex || '').slice(0, 8))}</span>
                  </div>
                  <div class="row-label">${esc(t('kind.userLabel.login'))}</div>
                  <div class="row-value mono" style="font-size:13px;margin-bottom:8px">${esc(b.username)}</div>
                  <div class="row-label">${esc(t('kind.pwLabel.login'))}</div>
                  <div class="row-value mono" style="font-size:13px;margin-bottom:8px">${esc(b.password)}</div>
                  <div class="row-label">${esc(t('dev.notes'))}</div>
                  <div style="font-size:13px;margin-bottom:12px;white-space:pre-wrap">${esc(b.notes || t('app.empty'))}</div>
                  <button class="btn primary sm" style="width:100%" data-merge-id="${esc(c.id)}" data-merge-idx="${idx}">${esc(t('sync.conflictsAdopt'))}</button>
                </div>`).join('')}
            </div>
          </div>`).join('')}
    </div>`;

  det.querySelectorAll('[data-merge-id]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const cid = btn.getAttribute('data-merge-id');
      const idx = Number(btn.getAttribute('data-merge-idx'));
      const c = conflicts.find((x) => x.id === cid);
      const b = c?.branches?.[idx];
      if (!b) return;
      try {
        await api('/api/conflicts/resolve', {
          itemId: cid,
          selectedRevision: b.revisionIDBase64,
          title: b.title,
          domains: itemDomains(b),
          username: b.username,
          password: b.password,
          notes: b.notes,
          sections: b.sections || [],
          itemKind: b.itemKind,
          devMeta: b.devMeta
        });
        showToast(t('sync.resolved'));
        await refreshAll();
      } catch (e) { showToast(e.message); }
    });
  });
}

// MARK: - Dual-Channel Sync Center (LAN KFS1 + Synology Syncd)
function hasLocalRecords() {
  return !!(state?.isUnlocked && (state.items?.length || state.conflicts?.length || (state.vaults?.length || 0) > 1));
}

function backupText() {
  const { lastAtMs, changed } = state?.backup || {};
  if (lastAtMs == null) return t('backup.never');
  const date = new Date(lastAtMs).toLocaleString(document.documentElement.lang, { dateStyle: 'medium', timeStyle: 'short' });
  return t(changed ? 'backup.changed' : 'backup.last', { date });
}

async function exportBackup() {
  const sessionEpoch = state.sessionEpoch;
  const now = new Date();
  const date = [now.getFullYear(), now.getMonth() + 1, now.getDate()].map(n => String(n).padStart(2, '0')).join('-');
  try {
    const name = await api('/api/backup/export', { sessionEpoch, date });
    if (!name) return;
    showToast(t('backup.saved', { name }));
    await refreshAll();
  } catch (e) { showToast(e.message); }
}

function pairingTitle() {
  return t(hasLocalRecords() ? 'sync.pairTabSend' : 'auth.receivePairing');
}

function isWaitingForHub(hub) {
  return Boolean(hub?.requestCode) && !hub.isApprovedByDSM;
}

/** The address stays after a rejected or cancelled request, so asking again needs no retyping. */
let lastHubRequest = null;
function hubAddressToRetry(profile) {
  const hub = profile?.synologyHub;
  if (hub) lastHubRequest = isWaitingForHub(hub) ? { profile: profile.id, url: hub.endpointURL } : null;
  return !hub && lastHubRequest && lastHubRequest.profile === profile?.id ? lastHubRequest.url : '';
}

/** Runs while the page shows a request that an administrator has not answered yet. */
let checkingHub = false;
async function checkHubRequest() {
  if (checkingHub || document.hidden || !$('btnHubCancel') || !isWaitingForHub(state?.activeProfile?.synologyHub)) return;
  checkingHub = true;
  try {
    const { answer } = await api('/api/sync/synology/request/check', {});
    if (answer === 'approved') {
      showToast(t('sync.hubAskApproved'));
      await refreshAll();
      await api('/api/sync/synology/sync', {});
      await refreshAll();
    } else if (answer === 'rejected') {
      showToast(t('sync.hubAskRejected'));
      await refreshAll();
    }
  } catch (err) {
    showToast(err.message);
    await refreshAll();
  } finally {
    checkingHub = false;
  }
}
setInterval(checkHubRequest, 5000);

function renderSyncCenter(det) {
  const p = state.activeProfile;
  const hub = p?.synologyHub;
  const retryUrl = hubAddressToRetry(p);
  const waiting = isWaitingForHub(hub);
  const status = honestStatusText(state.honestSyncState);
  const isLocal = state.honestSyncState?.kind === 'localOnly' && !p?.trustedPeers?.length;
  const devices = t('settings.deviceCount', { count: (p?.trustedPeers?.length || 0) + 1 });
  const conflicts = state.conflicts?.length || 0;
  const near = `
    <div class="setting-row">
      ${settingLabel('dotRadiowaves', 'sync.lanTitle', t('desktop.nearby'))}
      <button class="btn primary" data-expand="nearbyOptions" aria-expanded="false" aria-controls="nearbyOptions">
        ${esc(t(hasLocalRecords() ? 'desktop.pair' : p?.trustedPeers?.length ? 'sync.getRecords' : 'auth.receivePairing'))}
      </button>
    </div>
    <div class="sync-options" id="nearbyOptions" hidden>
      <div class="row-between">
        <span class="pill">${esc(t('sync.lanListening', { port: state.lanListeningPort || '—' }))}</span>
        ${hasLocalRecords() || !p?.trustedPeers?.length ? `<button id="btnOpenPairFromSync" class="btn secondary">${esc(pairingTitle())}</button>` : ''}
      </div>
      <details ${p?.trustedPeers?.length ? 'open' : ''}>
        <summary>${esc(t(hasLocalRecords() ? 'sync.lanSyncNow' : 'sync.getRecords'))}</summary>
        <p>${esc(t('sync.lanDesc'))}</p>
        <div class="row-gap">
          <input id="lanHost" class="input mono" placeholder="192.168.1.10" />
          <input id="lanPort" class="input mono" placeholder="${esc(t('dev.port'))}" />
        </div>
        <button id="btnLanSyncNow" class="btn primary">${esc(t(hasLocalRecords() ? 'sync.tab' : 'sync.getRecords'))}</button>
      </details>
    </div>`;
  const center = `
    <div class="setting-row">
      ${settingLabel('serverRack', 'sync.hubTitle', hub?.isApprovedByDSM ? hub.endpointURL : t(waiting ? 'sync.hubAskWaiting' : 'desktop.hub'))}
      <button class="btn secondary" data-expand="hubOptions" aria-controls="hubOptions" aria-expanded="${Boolean(waiting || retryUrl)}">
        ${esc(t(hub?.isApprovedByDSM ? 'sync.hubBound' : waiting ? 'desktop.view' : 'desktop.connect'))}
      </button>
    </div>
    <div class="sync-options" id="hubOptions" ${waiting || retryUrl ? '' : 'hidden'}>
      ${hub?.isApprovedByDSM ? `
        <p>${esc(hub.isSimulatedOffline ? t('sync.state.hubOffline') : t('sync.state.hubUnverified'))}</p>
        <div class="row-gap">
          <button id="btnHubSyncNow" class="btn primary">${esc(t('sync.hubSyncNow'))}</button>
          <button id="btnHubUnbind" class="btn secondary">${esc(t('sync.hubUnbindBtn'))}</button>
        </div>` : waiting ? `
        <p class="mono">${esc(hub.endpointURL)}</p>
        <p>${esc(t('sync.hubAskCode'))}<strong class="hub-code mono">${esc(hub.requestCode)}</strong></p>
        <p>${esc(t('sync.hubAskWaitingHint'))}</p>
        <button id="btnHubCancel" class="btn secondary">${esc(t('sync.hubAskCancel'))}</button>` : `
        <p>${esc(t('sync.hubZeroKnowledge'))}</p>
        <input id="hubUrl" class="input mono" aria-label="${esc(t('sync.hubAddress'))}" placeholder="https://nas.home.arpa:8443" value="${esc(retryUrl)}" />
        <button id="btnHubAsk" class="btn primary">${esc(t('sync.hubAsk'))}</button>
        <p>${esc(t('sync.hubAskHint'))}</p>
        <details>
          <summary>${esc(t('sync.hubUseToken'))}</summary>
          <input id="hubToken" type="password" autocomplete="off" class="input mono" placeholder="${esc(t('desktop.hubToken'))}" />
          <button id="btnHubBind" class="btn secondary">${esc(t('sync.hubBind'))}</button>
        </details>`}
    </div>`;

  det.innerHTML = `<div class="detail-wrap">
    ${settingsTitle('win.navSyncCenter', t('desktop.syncIntro'))}
    <section class="sync-card">
      <div class="status-copy">
        <div class="identity-tag">${ico('personFill')}${esc(p?.displayName)}</div>
        <h3>${esc(status)}</h3>
        <p>${esc(t('settings.summary', { vaults: state.vaults?.length || 0, items: state.items?.length || 0 }))}</p>
        ${isLocal ? `<p>${esc(t('backup.onlyHere'))} · ${esc(backupText())}</p><p>${esc(t('desktop.localHint'))}</p>` : ''}
      </div>
      <div class="device-art" aria-hidden="true"><div class="display"><i></i></div><div class="outline-link"></div>
        <div class="orb">${ico('sync')}</div><div class="handset"><i></i></div></div>
    </section>
    ${settingsGroup('settings.methods', near + center)}
    ${settingsGroup('settings.options', `<label class="setting-row" title="${esc(t('sync.whileLockedSub'))}">
      ${settingLabel('lockShield', 'sync.whileLockedTitle', t('settings.lockedHint'))}
      <input id="chkSyncWhileLocked" class="setting-switch" type="checkbox" role="switch" ${p?.syncWhileLocked ? 'checked' : ''} />
    </label>`)}
    ${settingsGroup('settings.devicesRecords',
      settingLink('laptop', 'desktop.trusted', 'data-settings-page="identitySecurity"', devices) +
      settingLink('branch', 'sync.conflictsTitle', 'id="syncConflicts"', conflicts ? String(conflicts) : t('settings.noConflict')))}
    ${state.syncActivityLog?.length ? settingsGroup('sync.auditLog',
      `<div class="code-box">${state.syncActivityLog.map(esc).join('\n')}</div>`) : ''}
  </div>`;

  const expanders = det.querySelectorAll('[data-expand]');
  expanders.forEach(button => {
    button.dataset.label = button.textContent.trim();
    button.onclick = () => {
      for (const control of expanders) {
        const content = $(control.dataset.expand);
        const show = control === button && content.hidden;
        content.hidden = !show;
        control.setAttribute('aria-expanded', String(show));
        control.textContent = show ? t('desktop.collapse') : control.dataset.label;
        if (show) content.scrollIntoView({ block: 'nearest' });
      }
    };
  });
  $('syncConflicts').onclick = () => { nav = 'conflicts'; refreshAll(); };
  $('chkSyncWhileLocked')?.addEventListener('change', async (e) => {
    try {
      await api('/api/sync/locked-mode', { enabled: e.target.checked });
      showToast(e.target.checked ? t('sync.lockedStandby') : '已关闭锁定同步');
      await refreshAll();
    } catch (err) { showToast(err.message); await refreshAll(); }
  });
  $('btnLanSyncNow')?.addEventListener('click', async () => {
    const host = $('lanHost').value.trim();
    const port = Number($('lanPort').value.trim());
    if (!host || !port) { showToast('请填写有效 IP 和端口'); return; }
    try {
      const sum = await api('/api/sync/lan/sync', { host, port });
      if (sum.peerLockedDelivered) {
        showToast(t('sync.state.peerDelivered'));
      } else if (!sum.checkpointVerified) {
        showToast('两台设备的记录还不一致，请再次同步。');
      } else {
        showToast(`已上传 ${sum.uploadedCount} 项，下载 ${sum.downloadedCount} 项`);
      }
      await refreshAll();
    } catch (e) { showToast(`同步失败：${e.message}`); }
  });
  $('btnOpenPairFromSync')?.addEventListener('click', openPairingModal);
  $('btnHubAsk')?.addEventListener('click', async (e) => {
    const button = e.currentTarget;
    button.disabled = true;
    try {
      await api('/api/sync/synology/request', { endpointUrl: $('hubUrl').value.trim() });
      await refreshAll();
    } catch (err) { showToast(err.message); }
    button.disabled = false;
  });
  $('btnHubCancel')?.addEventListener('click', async () => {
    try { await api('/api/sync/synology/request/cancel', {}); } catch (err) { showToast(err.message); }
    await refreshAll();
  });
  $('btnHubBind')?.addEventListener('click', async () => {
    const endpointUrl = $('hubUrl').value.trim();
    const authToken = $('hubToken').value.trim();
    if (!endpointUrl) { showToast('请输入同步中心地址'); return; }
    try {
      const s = await api('/api/sync/synology/safety', { endpointUrl });
      if (s.safety === 'invalidUrl') { showToast('地址无效（非本机地址必须使用 HTTPS）'); return; }
      await api('/api/sync/synology/bind', { endpointUrl, authToken, approveImmediately: true });
      showToast(s.safety === 'publicExposureWarning' ? '⚠ 已绑定（建议仅在内网/VPN 使用）' : '✓ 已绑定群晖/自建同步中心');
      await refreshAll();
    } catch (e) { showToast(e.message); }
  });
  $('btnHubSyncNow')?.addEventListener('click', async () => {
    try {
      const sum = await api('/api/sync/synology/sync', {});
      showToast(`已上传 ${sum.uploadedCount} 项，下载 ${sum.downloadedCount} 项`);
      await refreshAll();
    } catch (e) { showToast(e.message); await refreshAll(); }
  });
  $('btnHubUnbind')?.addEventListener('click', async () => {
    await api('/api/sync/synology/unbind', {});
    showToast(t('desktop.unbound'));
    await refreshAll();
  });
}

// MARK: - Browser extension setup
let extensionOptions = [];
let selectedBrowser = null;
let extensionSetup = null;
let extensionError = '';
let installing = false;
let checkingConnection = false;

function renderConnection(cb) {
  const connected = cb.shareSessionWithBrowser && cb.activeConnections > 0;
  const label = t('win.chromePipeConnected', { count: cb.activeConnections });
  const status = $('extensionConnection');
  if (status) {
    status.hidden = !cb.shareSessionWithBrowser;
    status.className = 'callout ' + (connected ? 'ok' : 'neutral');
    status.textContent = connected ? label : t('win.chromePipeWaiting');
  }
}

async function updateConnection() {
  if (checkingConnection || !state?.isUnlocked || document.hidden) return;
  checkingConnection = true;
  const cb = state.chromeBridge;
  try {
    const status = await api('/api/chrome/connections');
    if (state?.chromeBridge !== cb) return;
    if (status.locked || status.sessionEpoch !== lastSessionEpoch) {
      closeModal();
      await refreshAll();
      return;
    }
    if (status.isImportInProgress) {
      state.isImportInProgress = true;
      syncImportOverlay();
      return;
    }
    // Refresh even if the entire import took place while this window was hidden.
    const previewChanged = nav === 'migration' && migrationState.preview &&
      status.contentGeneration !== state.contentGeneration;
    if (state.isImportInProgress || status.importGeneration !== state.importGeneration || previewChanged) {
      await refreshAll();
      return;
    }
    if (localImportSeq !== null) return;
    const pending = status.pending;
    if ($('denyBrowser') && $('denyBrowser').dataset.request !== pending?.request) {
      modalCleanup = null;
      closeModal();
    }
    if (pending && !recordingShortcut && $('modalBackdrop').classList.contains('hidden')) {
      const { request, code, browser, enterInBrowser } = pending;
      let decided = false;
      const decide = (allow) => {
        if (decided) return;
        decided = true;
        api('/api/chrome/decide', { request, allow }).catch(() => showToast(t('bridge.expired')));
      };
      showModal(t(enterInBrowser ? 'bridge.codeTitle' : 'bridge.allowTitle', { browser }),
        `<h2 id="desktopCode" style="text-align:center;letter-spacing:5px;font-size:32px;font-variant-numeric:tabular-nums">${esc(code)}</h2>
          <p>${esc(t(enterInBrowser ? 'bridge.codeHelp' : 'bridge.compare'))}</p>
          <div class="row-between"><button id="denyBrowser" class="btn secondary">${esc(t('bridge.deny'))}</button>
          ${enterInBrowser ? '' : `<button id="allowBrowser" class="btn primary">${esc(t('bridge.allow'))}</button>`}</div>`);
      modalCleanup = () => decide(false);
      $('denyBrowser').dataset.request = request;
      if (!enterInBrowser) $('allowBrowser').onclick = () => { decide(true); closeModal(); };
      $('denyBrowser').onclick = closeModal;
    }
    if (status.activeConnections > cb.activeConnections && $('extensionSteps')) {
      $('extensionSteps').open = false;
    }
    Object.assign(cb, status);
    renderConnection(cb);
  } catch (e) {
    if ($('extensionConnection')) $('extensionConnection').textContent = e.message;
  } finally {
    checkingConnection = false;
  }
}
setInterval(updateConnection, 1200);
document.addEventListener('visibilitychange', updateConnection);

let checkingCli = false;
let latestCliStatus = null;

// What the command line asks for, as rows of a definition list. All of it is untrusted text.
function cliPromptRows(pending) {
  const list = (values, separator) => esc((values || []).filter(Boolean).join(separator));
  const change = (c) => {
    const after = c.secret && !c.cleared ? t('cli.changeSecret') : c.after || t('cli.changeCleared');
    return `${c.before ? `<span class="sub">${esc(c.before)}</span> → ` : ''}<strong>${esc(after)}</strong>`;
  };
  const source = [pending.terminalHint || 'CLI', pending.clientCwd, pending.clientPid && `PID ${pending.clientPid}`];
  // Names may be long, and must not push what follows out of sight.
  const name = (html) => html && `<div class="cli-name">${html}</div>`;
  const place = (values, separator) => pending.changes?.length ? name(list(values, separator)) : list(values, separator);
  const rows = [
    ['cli.fieldSession', name(esc(pending.proposedSessionName || pending.agentName))],
    ['cli.fieldCaps', list(pending.proposedCapabilities, ', ')],
    ['cli.fieldTTL', pending.proposedTtlSecs ? `${Math.ceil(pending.proposedTtlSecs / 60)}m` : ''],
    ['cli.fieldVault', place(pending.targetVaults, ', ')],
    // The changes of a new item name it in full.
    ['cli.fieldTarget', pending.op === 'save_item' ? '' : place(pending.targetItems, ' · ')],
    ...(pending.changes || []).map((c) => [`cli.field.${c.field}`, change(c)]),
    ['cli.fieldCommand', esc(pending.commandPreview)],
    ['cli.fieldSource', list(source, ' · ')],
  ];
  return rows.filter(([, html]) => html).map(([key, html]) => `<dt>${esc(t(key))}</dt><dd>${html}</dd>`).join('');
}

async function pollCliBridge() {
  if (checkingCli || !state || document.hidden || importOverlayShown()) return;
  checkingCli = true;
  try {
    const status = await api('/api/cli/status');
    if (importOverlayShown()) return;
    latestCliStatus = status;
    const pending = status.pending;
    if ($('denyCliApproval') && $('denyCliApproval').dataset.request !== pending?.id) {
      modalCleanup = null;
      closeModal();
    }
    if (pending && !recordingShortcut && $('modalBackdrop').classList.contains('hidden')) {
      let decided = false;
      const sendDeny = () => {
        if (decided) return;
        decided = true;
        api('/api/cli/decide', { requestId: pending.id, allow: false }).catch(() => {});
      };
      const winMins = Math.max(1, Math.floor((pending.defaultWindowSecs || 600) / 60));
      const winToggle = pending.allowWindowOption
        ? `<label style="display:flex;align-items:center;gap:8px;margin:10px 0"><input type="checkbox" id="cliGrantWindow" ${pending.tier !== 'L2' ? 'checked' : ''}><span>${esc(t('cli.grantWindowToggle', { minutes: String(winMins) }))}</span></label>`
        : '';
      showModal(
        t(pending.titleKey),
        `<dl class="cli-request">${cliPromptRows(pending)}</dl>
         ${pending.op === 'delete_item' ? `<p class="sub">${esc(t('item.recentlyDeletedNotice'))}</p>` : ''}
         ${pending.isVaultLocked ? `<p class="callout warn">${esc(t('cli.lockedWillUnlock'))}</p>` : ''}
         ${winToggle}
         <label class="field-label" for="cliMasterPw">${esc(t('cli.masterPasswordHint'))}</label>
         <input id="cliMasterPw" type="password" class="input" autocomplete="current-password" placeholder="${esc(t('auth.masterPasswordPlaceholder'))}" />
         <div id="cliApprovalErr" role="alert" style="color:var(--danger);font-size:12px;margin:6px 0 10px"></div>
         <div class="row-between">
           <button id="denyCliApproval" class="btn secondary">${esc(t('bridge.deny'))}</button>
           <button id="allowCliApproval" class="btn primary">${esc(t('cli.approvePassword'))}</button>
         </div>`
      );
      modalCleanup = sendDeny;
      $('denyCliApproval').dataset.request = pending.id;
      $('denyCliApproval').onclick = closeModal;
      const submit = async () => {
        if (decided) return;
        const pw = $('cliMasterPw')?.value || '';
        const grantWindow = Boolean($('cliGrantWindow')?.checked);
        try {
          await api('/api/cli/decide', {
            requestId: pending.id,
            allow: true,
            masterPassword: pw,
            grantWindow,
            allowPlainRead: pending.tier === 'L2' && !status.settings?.alwaysConfirmSecretRead,
          });
          decided = true;
          modalCleanup = null;
          closeModal();
          if (pending.isVaultLocked) await refreshAll();
        } catch (err) {
          if ($('cliApprovalErr')) $('cliApprovalErr').textContent = err.message;
        }
      };
      $('allowCliApproval').onclick = submit;
      $('cliMasterPw')?.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter') submit();
      });
    }
  } catch {} finally {
    checkingCli = false;
  }
}
setInterval(pollCliBridge, 1000);
document.addEventListener('visibilitychange', pollCliBridge);

async function renderCliAgentPanel(det) {
  if (nav !== 'cliAgent' || !state?.isUnlocked) return;
  det.innerHTML = `<div class="detail-wrap">${settingsTitle('cli.navTitle', t('cli.subtitle'))}<div id="cliPanelBody">…</div></div>`;
  const panel = $('cliPanelBody');
  try {
    const status = await api('/api/cli/status');
    if (panel !== $('cliPanelBody') || !state?.isUnlocked || nav !== 'cliAgent') return;
    latestCliStatus = status;
    const s = status.settings || {};
    const inst = status.install || {};
    const vaults = state.vaults || [];
    const allowedSet = new Set(s.allowedVaultIds || []);
    const sessions = status.sessions || [];
    const audit = status.auditLog || [];

    const vaultChecks = vaults.map((v) => `
      <label style="display:flex;align-items:center;gap:8px;margin:4px 0">
        <input type="checkbox" class="cliVaultCb" value="${esc(v.id)}" ${allowedSet.has(v.id) ? 'checked' : ''}>
        <span>${esc(v.name)}</span>
      </label>`).join('');

    const sessRows = sessions.length === 0
      ? `<p class="sub">${esc(t('cli.noActiveSessions'))}</p>`
      : sessions.map((x) => `
        <div class="row-between" style="padding:6px 0;border-bottom:1px solid var(--line)">
          <div><strong>${esc(x.name)}</strong> <span class="sub">(${esc(x.kind)} · ${(x.capabilities || []).join(', ')} · ${x.useCount || 0} calls)</span></div>
          <button class="btn secondary btnRevokeCli" data-id="${esc(x.id)}">${esc(t('cli.revokeOne'))}</button>
        </div>`).join('');

    const auditRows = audit.length === 0
      ? `<p class="sub">${esc(t('cli.auditEmpty'))}</p>`
      : audit.map((a) => `
        <div class="row-between" style="font-size:12px;padding:4px 0;border-bottom:1px solid var(--line)">
          <span><strong>${esc(a.actor)}</strong> · <span class="mono">${esc(a.operation)}</span> · ${esc(a.targetSummary)}</span>
          <span class="mono">${esc(a.outcome)}</span>
        </div>`).join('');

    const statusText = t(s.enabled ? 'cli.statusReady' : 'cli.statusDisabled');
    const toggle = (id, icon, title, enabled, hint = '') => `<label class="setting-row">
      ${settingLabel(icon, title, hint)}
      <input class="setting-switch" type="checkbox" role="switch" id="${id}" ${enabled ? 'checked' : ''}>
    </label>`;
    panel.innerHTML = `
      <section class="card tight">
        ${toggle('cliEnableToggle', 'terminal', 'cli.enableTitle', s.enabled,
          status.endpoint ? `${statusText} · ${status.endpoint}` : statusText)}
        ${toggle('cliAlwaysConfirmRead', 'shieldCheck', 'cli.alwaysConfirmRead', s.alwaysConfirmSecretRead !== false)}
        <label class="setting-row">
          ${settingLabel('timer', 'cli.authWindowTitle')}
          <select id="cliWindowSelect">
            ${[[0, 'cli.windowEveryTime'], [300, 'cli.window5m'], [600, 'cli.window10m'], [1800, 'cli.window30m']]
              .map(([secs, key]) => `<option value="${secs}" ${(s.authWindowSecs ?? 600) === secs ? 'selected' : ''}>${esc(t(key))}</option>`).join('')}
          </select>
        </label>
        ${toggle('cliRestrictVaults', 'squareStack', 'cli.restrictVaultsTitle', s.restrictVaults)}
        <div id="cliVaultList" ${s.restrictVaults ? '' : 'hidden'}>${vaultChecks}</div>
        <div class="setting-row cli-save"><button id="btnSaveCliSettings" class="btn primary">${esc(t('app.save'))}</button></div>
      </section>
      <section class="card tight">
        <div class="setting-row">
          ${settingLabel('importTray', 'cli.installTitle', t(inst.bundledAvailable ? 'cli.installBundledDesc' : 'cli.installMissingDesc'))}
          ${inst.bundledAvailable ? `<button id="btnInstallCli" class="btn secondary">${esc(t('cli.installButton'))}</button>` : ''}
        </div>
        ${inst.installed ? `<p class="setting-note mono">${esc(t('cli.installedAt', { path: inst.installedPath || '' }))}</p>` : ''}
      </section>
      <section class="card">
        <div class="row-between">
          <strong>${esc(t('cli.activeSessionsTitle'))}</strong>
          ${sessions.length ? `<button id="btnRevokeAllCli" class="btn secondary">${esc(t('cli.revokeAll'))}</button>` : ''}
        </div>
        ${sessRows}
      </section>
      <section class="card">
        <strong>${esc(t('cli.quickStartTitle'))}</strong>
        <pre class="code-box mono">kfold status --json
kfold run --env-file .env.kfold -- pytest
eval $(kfold auth --name "Agent" --vault "Work" --allow list,run --ttl 30m)</pre>
      </section>
      <section class="card">
        <strong>${esc(t('cli.auditLogTitle'))}</strong>
        ${auditRows}
      </section>`;

    $('cliRestrictVaults').onchange = () => {
      $('cliVaultList').hidden = !$('cliRestrictVaults').checked;
    };
    $('btnSaveCliSettings').onclick = async () => {
      const allowedVaultIds = Array.from(document.querySelectorAll('.cliVaultCb:checked')).map((el) => el.value);
      await api('/api/cli/settings', {
        enabled: $('cliEnableToggle').checked,
        restrictVaults: $('cliRestrictVaults').checked,
        allowedVaultIds,
        authWindowSecs: Number($('cliWindowSelect').value || 600),
        alwaysConfirmSecretRead: $('cliAlwaysConfirmRead').checked,
      });
      renderCliAgentPanel(det);
    };
    $('btnInstallCli')?.addEventListener('click', async () => {
      try {
        const res = await api('/api/cli/install', {});
        showToast(t('cli.installedAt', { path: res.installedPath || '' }));
        renderCliAgentPanel(det);
      } catch (err) {
        showToast(err.message || t('cli.installFailed'));
      }
    });
    $('btnRevokeAllCli')?.addEventListener('click', async () => {
      await api('/api/cli/revoke', { all: true });
      showToast(t('cli.revokedAllToast'));
      renderCliAgentPanel(det);
    });
    document.querySelectorAll('.btnRevokeCli').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await api('/api/cli/revoke', { sessionId: btn.dataset.id, all: false });
        renderCliAgentPanel(det);
      });
    });
  } catch (e) {
    if (panel === $('cliPanelBody')) panel.textContent = e.message;
  }
}

function renderBrowserList(container) {
  container.innerHTML = extensionOptions.map(opt => `
    <button type="button" class="browser-choice" data-browser="${esc(opt.browser)}"
      aria-pressed="${opt.browser === selectedBrowser}" ${installing ? 'disabled' : ''}>
      ${esc(opt.name)}
      <small>${esc(t(opt.detected ? 'extension.detected' : 'extension.notDetected'))}</small>
    </button>`).join('');
  container.querySelectorAll('[data-browser]').forEach(btn => {
    btn.onclick = () => {
      if (selectedBrowser === btn.dataset.browser) return;
      selectedBrowser = btn.dataset.browser;
      extensionSetup = null;
      extensionError = '';
      renderDetailColumn();
    };
  });
}

function renderChromeBridgePanel(det) {
  const cb = state.chromeBridge;
  const opt = extensionOptions.find((item) => item.browser === selectedBrowser);
  const setup = extensionSetup;
  const configured = cb.browsers.some((entry) => entry.browser === opt?.name && entry.installed);
  const action = opt?.store ? 'extension.openStore' : configured ? 'extension.reopen' : 'extension.prepare';
  const advanced = $('extensionAdvanced')?.open;
  det.innerHTML = `
    <div class="detail-wrap extension-panel">
      ${settingsTitle('win.navChromeBridge', t('desktop.browserIntro'))}
      ${settingsGroup('extension.choose', '<div id="browserChoices"></div>')}
      ${opt ? `
      <section class="card">
        <div class="row-between">
          <strong>${esc(opt.name)}</strong>
          <button type="button" id="btnInstallExtension" class="btn primary" ${installing ? 'disabled' : ''}>
            ${esc(t(installing ? 'extension.preparing' : action))}
          </button>
        </div>
        ${setup ? `<p role="status">${esc(t('extension.prepared', { browser: opt.name }))}</p>` : ''}
        ${configured ? `<details id="extensionSteps" ${setup || !cb.activeConnections ? 'open' : ''}><summary>${esc(t('extension.steps'))}</summary>` : ''}
        <p>${esc(t(opt.store ? 'extension.storeGuide' : 'extension.localGuide'))}</p>
        ${!opt.store ? `<ol><li>${esc(t('extension.developer'))}</li><li>${esc(t('extension.drag'))}</li></ol>` : ''}
        ${setup || !opt.detected ? `
          <div class="extension-fallback">
            ${(!opt.detected || (setup && !setup.browserOpened)) ? `<p>${esc(t('extension.openManually', {browser: opt.name}))}</p>` : ''}
            <div class="row-between"><code>${esc(opt.page)}</code>
              <button type="button" id="copyExtensionPage" class="btn secondary sm">${esc(t('extension.copyPage'))}</button>
            </div>
            ${setup?.directory ? `
            <details ${setup.revealed ? '' : 'open'}>
              <summary>${esc(t('extension.fallback'))}</summary>
              <div class="row-between"><code>${esc(setup.directory)}</code>
                <button type="button" id="copyExtensionPath" class="btn secondary sm">${esc(t('extension.copyPath'))}</button>
              </div>
            </details>` : ''}
          </div>` : ''}
        ${configured ? '</details>' : ''}
      </section>` : ''}
      ${extensionError ? `<div role="alert" class="callout danger">${esc(t(extensionError))}</div>` : ''}
      <section class="card">
        <div class="switch-row">
          <div>
            <strong>${esc(t('win.chromeShareTitle'))}</strong>
            <p>${esc(t('win.chromeShareSub'))}</p>
          </div>
          <button id="btnToggleChromeShare" class="toggle-btn ${cb.shareSessionWithBrowser ? 'on' : ''}" type="button"
            role="switch" aria-checked="${cb.shareSessionWithBrowser}" aria-label="${esc(t('win.chromeShareTitle'))}"></button>
        </div>
        <div id="extensionConnection" role="status"></div>
        <button class="btn secondary sm" id="forgetBrowsers">${esc(t('bridge.forget'))}</button>
      </section>
      <details class="card" id="extensionAdvanced" ${advanced ? 'open' : ''}>
        <summary>${esc(t('win.chromeRegTitle'))}</summary>
        <label class="field-label" for="chromeExtId">${esc(t('extension.customId'))}</label>
        <input id="chromeExtId" class="input mono" maxlength="32" placeholder="abcdefghijklmnopabcdefghijklmnop" />
        <div class="row-gap">
          <button id="btnChromeReg" class="btn secondary">${esc(t('win.chromeRegBtn'))}</button>
          <button id="btnChromeUnreg" class="btn danger">${esc(t('win.chromeUnregBtn'))}</button>
        </div>
        ${cb.browsers.map((b) => `
          <div class="row-between">
            <span title="${esc(b.targetPath)}">${esc(b.browser)}</span>
            <span class="pill ${b.installed ? 'ok' : ''}">${esc(t(b.installed ? 'win.chromeInstalled' : 'win.chromeNotInstalled'))}</span>
          </div>`).join('')}
        <p>连接组件 · <code>${esc(cb.nativeHostBinary)}</code><br/>
        通信地址 (${esc(cb.ipcTransport)}) · <code>${esc(cb.ipcEndpoint)}</code></p>
      </details>
      ${settingLink('keyboard', 'shortcut.browser', 'data-settings-page="autofill"', t('shortcut.title'))}
    </div>`;

  renderBrowserList($('browserChoices'));
  renderConnection(cb);
  $('btnInstallExtension')?.addEventListener('click', async () => {
    if (installing) return;
    installing = true;
    extensionError = '';
    extensionSetup = null;
    render();
    try {
      const result = await api('/api/chrome/install', { browser: opt.browser });
      if (state?.isUnlocked) extensionSetup = result;
    } catch (e) {
      extensionError = e.message;
    } finally {
      installing = false;
      if (nav === 'chromeBridge' && state?.isUnlocked) await refreshAll();
    }
  });
  function copyButton(id, value) {
    $(id)?.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(value);
        showToast(t('app.copied', { label: value }));
      } catch {
        const range = document.createRange();
        range.selectNodeContents($(id).previousElementSibling);
        window.getSelection().removeAllRanges();
        window.getSelection().addRange(range);
      }
    });
  }
  copyButton('copyExtensionPage', opt?.page);
  copyButton('copyExtensionPath', setup?.directory);

  $('forgetBrowsers').onclick = async () => {
    if (!confirm(t('bridge.forgetConfirm'))) return;
    await api('/api/chrome/forget', {});
    await refreshAll();
  };
  $('btnToggleChromeShare').addEventListener('click', async () => {
    try {
      await api('/api/chrome/share-session', { enabled: !cb.shareSessionWithBrowser });
      await refreshAll();
    } catch (e) { showToast(e.message); }
  });
  $('btnChromeReg').addEventListener('click', async () => {
    try {
      const results = await api('/api/chrome/register', { extensionId: $('chromeExtId').value.trim() });
      if (results.some((entry) => !entry.installed)) showToast(t('extension.registerFailed'));
      extensionSetup = null;
      await refreshAll();
    } catch (e) { showToast(e.message); }
  });
  $('btnChromeUnreg').addEventListener('click', async () => {
    try {
      await api('/api/chrome/unregister', {});
      extensionSetup = null;
      await refreshAll();
    } catch (e) { showToast(e.message); }
  });
}

// MARK: - Identity & Security Settings
// Prompt on a foreground visit, never on render or the lock event itself.
let automaticUnlockSession = null;
let deviceUnlockPending = false;
let browserUnlockSession = null; // a paired browser asked for Windows Hello in this session

function deviceUnlockAvailable() {
  const quick = state?.quickUnlock;
  return !state?.isUnlocked && quick?.supported && quick.enabled && quick.remaining > 0;
}

async function requestDeviceUnlock(automatic = true) {
  if (!deviceUnlockAvailable() || deviceUnlockPending || $('btnUnlockSubmit').disabled ||
      document.hidden || !document.hasFocus() || isSettingsPage() ||
      $('unlockScreen').classList.contains('hidden') || !$('modalBackdrop').classList.contains('hidden') ||
      $('unlockPassword').value) return;
  const { selectedProfileId: identityId, sessionEpoch } = state;
  if (!identityId || $('unlockIdentitySelect').value !== identityId ||
      (automatic && automaticUnlockSession === sessionEpoch)) return;

  // Windows Hello takes focus. Record the attempt before the native dialog
  // opens so focus restoration, cancellation or polling cannot open it again.
  automaticUnlockSession = sessionEpoch;
  browserUnlockSession = null;
  deviceUnlockPending = true;
  $('btnUnlockSubmit').disabled = true;
  $('unlockErr').textContent = '';
  try {
    await api('/api/identities/device-unlock', { identityId, sessionEpoch });
    $('unlockPassword').value = '';
    await refreshAll();
    askAboutUpdates();
  } catch (error) {
    if (state?.sessionEpoch === sessionEpoch && state.selectedProfileId === identityId && !state.isUnlocked) {
      $('unlockErr').textContent = error.message;
      $('unlockPassword').focus();
    }
  } finally {
    deviceUnlockPending = false;
    $('btnUnlockSubmit').disabled = false;
  }
}

// The window may still be on its way to the front, so the prompt waits for focus.
async function showBrowserUnlock(device) {
  if (state?.isUnlocked) clearLockedWorkspace();
  else closeSettings();
  await refreshAll();
  if (!state || state.isUnlocked) return;
  automaticUnlockSession = state.sessionEpoch;
  if (device) {
    browserUnlockSession = state.sessionEpoch;
    await requestDeviceUnlock(false);
  } else {
    $('unlockPassword').focus();
  }
}

let deviceExpiryTimer;
function renderDeviceUnlock(quick) {
  clearTimeout(deviceExpiryTimer);
  const enabled = quick?.supported && quick.enabled;
  $('quickExpired').classList.toggle('hidden', !enabled || quick.remaining > 0);
  if (enabled && quick.remaining > 0) {
    // Long periods can exceed setTimeout's signed 32 bit millisecond limit.
    deviceExpiryTimer = setTimeout(() => {
      if (!state?.isUnlocked && state?.quickUnlock === quick) refreshAll().catch(() => {});
    }, Math.min(quick.remaining * 1000, 2147483647));
  }
}

function deviceUnlockSettings(quick) {
  if (!quick?.supported) return '';
  const choices = quick.periods.map(hours =>
    `<option value="${hours}" ${hours === quick.hours ? 'selected' : ''}>${esc(t('quick.h' + hours))}</option>`).join('');
  return settingsGroup('quick.title', `
    <label class="setting-row">
      ${settingLabel('lockShield', 'quick.hello', t('quick.helloHint'))}
      <input id="helloEnabled" class="setting-switch" type="checkbox" role="switch"
        ${quick.enabled ? 'checked' : ''} ${!quick.editable && !quick.enabled ? 'disabled' : ''}>
    </label>
    ${quick.enabled ? `<label class="setting-row">
      ${settingLabel('timer', 'quick.period')}
      <select id="helloHours" ${quick.editable ? '' : 'disabled'}>${choices}</select>
    </label>` : ''}
    <div class="setting-row"><span class="setting-label"><small>${esc(t(quick.editable ? 'quick.hint' : 'quick.passwordFirst'))}</small></span></div>`);
}

function autoLockSettings() {
  const choices = state.autoLockChoices.map(count =>
    `<option value="${count}" ${count === state.autoLockMinutes ? 'selected' : ''}>${esc(t('chrome.autoLockMin', { count }))}</option>`).join('');
  return `<label class="setting-row">
    ${settingLabel('timer', 'chrome.autoLock', t('chrome.autoLockHint'))}
    <select id="autoLockMinutes">${choices}</select>
  </label>`;
}

async function saveAutoLock() {
  const select = $('autoLockMinutes');
  const { sessionEpoch } = state;
  select.disabled = true;
  try {
    await api('/api/auto-lock', { minutes: Number(select.value), sessionEpoch });
  } catch (e) {
    if (state?.sessionEpoch === sessionEpoch) showToast(e.message);
  } finally {
    await refreshAll();
  }
}

async function saveDeviceUnlock() {
  const toggle = $('helloEnabled');
  const hours = $('helloHours');
  const epoch = state.sessionEpoch;
  const identityId = state.activeProfile.id;
  toggle.disabled = true;
  if (hours) hours.disabled = true;
  try {
    await api('/api/identities/quick-unlock', {
      identityId, sessionEpoch: epoch, enabled: toggle.checked,
      hours: hours ? Number(hours.value) : state.quickUnlock.hours
    });
  } catch (e) {
    if (state?.sessionEpoch === epoch) showToast(e.message);
  } finally {
    await refreshAll();
  }
}

function renderIdentitySecurity(det) {
  const p = state.activeProfile;
  const lock = shortcutKeys(shortcuts.rows.find(row => row.action === 'lock')?.code);
  det.innerHTML = `<div class="detail-wrap">
    ${settingsTitle('win.navSecurity', t('desktop.securityIntro', { name: p.displayName }))}
    ${deviceUnlockSettings(state.quickUnlock)}
    ${settingsGroup('settings.protection', autoLockSettings() +
      settingLink('key', 'auth.changePassword', 'id="secChangePw"', t('app.edit'),
        t(state.weakPassword ? 'masterPassword.weakNow' : 'auth.changePasswordSub'), state.weakPassword) +
      settingLink('creditcard', 'settings.kit', 'id="secViewKit"', t('desktop.view'), t('settings.kitHint')))}
    ${settingsGroup('backup.title', `
      <div class="setting-row">
        ${settingLabel('docArrowDown', 'backup.export', t('backup.exportHint'))}
        <button id="secBackup" class="btn primary">${esc(t('backup.exportButton'))}</button>
      </div>
      <p class="setting-note"${state.backup?.remind ? ' style="color:var(--pending)"' : ''}>${esc(backupText())}</p>`)}
    ${settingsGroup('desktop.trusted', `
      <div class="setting-row">
        <span class="settings-icon">${ico('laptop')}</span>
        <span class="setting-label"><strong>${esc(state.deviceName)}</strong><small>${esc(p.displayName)}</small></span>
        <span class="current-device">${esc(t('settings.current'))}</span>
      </div>
      ${(p.trustedPeers || []).map(peer => `<div class="setting-row">
        <span class="settings-icon">${ico('phone')}</span>
        <span class="setting-label"><strong>${esc(peer.name)}</strong><small class="mono">${esc(peer.mldsa65Fingerprint)}</small></span>
      </div>`).join('')}
      ${settingLink('sync', 'win.navSyncCenter', 'data-settings-page="syncCenter"', t('settings.configure'))}
      ${settingLink('dotRadiowaves', hasLocalRecords() ? 'sync.pairTabSend' : 'auth.receivePairing', 'id="secOpenPair"')}`)}
    ${settingsGroup('desktop.identity', `
      ${settingLink('personBadgePlus', 'auth.createNew', 'id="secNewId"', t('app.add'), t('desktop.separate'))}
      ${settingLink('squareStack', 'vault.manage', 'id="secManageVaults"', t('settings.vaultCount', {count: state.vaults?.length || 0}), state.vaultDir)}
      <button id="secLockNow" class="setting-row">${settingLabel('lock', 'app.lockNow')}${keycaps(lock)}</button>`)}
  </div>`;

  $('helloEnabled')?.addEventListener('change', saveDeviceUnlock);
  $('helloHours')?.addEventListener('change', saveDeviceUnlock);
  $('autoLockMinutes')?.addEventListener('change', saveAutoLock);
  $('secManageVaults')?.addEventListener('click', openVaultManagerModal);
  $('secChangePw')?.addEventListener('click', openChangePasswordModal);
  $('secViewKit')?.addEventListener('click', openEmergencyKitModal);
  $('secBackup')?.addEventListener('click', exportBackup);
  $('secOpenPair')?.addEventListener('click', openPairingModal);
  $('secNewId')?.addEventListener('click', openCreateIdentityModal);
  $('secLockNow')?.addEventListener('click', doLock);
}

// MARK: - Modals (Create Identity, 5-Kind + 8-Field Editor, X-Wing Pairing, Recovery, Change PW, Kit)
let modalCleanup = null;
function showModal(title, html) {
  if (typeof modalCleanup === 'function') {
    modalCleanup();
    modalCleanup = null;
  }
  $('modalTitle').textContent = title;
  $('modalBody').innerHTML = html;
  $('modalBackdrop').classList.remove('hidden');
}
function closeModal() {
  if (typeof modalCleanup === 'function') {
    modalCleanup();
    modalCleanup = null;
  }
  $('modalBackdrop').classList.add('hidden');
  // Pairing codes and new master passwords must not stay in the hidden page.
  if ($('desktopCode') || $('pwStrength')) $('modalBody').replaceChildren();
}

function bytesToBase64Chunked(u8) {
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < u8.length; i += chunk) {
    bin += String.fromCharCode(...u8.subarray(i, i + chunk));
  }
  return btoa(bin);
}

async function decodeOtpFromImageBlob(blob, source = 'clipboard_image') {
  const bmp = await createImageBitmap(blob);
  try {
    // 1. Try browser native BarcodeDetector if available
    if (typeof window.BarcodeDetector === 'function') {
      try {
        const det = new window.BarcodeDetector({ formats: ['qr_code'] });
        const codes = await det.detect(bmp);
        for (const c of codes) {
          if (c.rawValue) {
            return await api('/api/otp/parse', { text: c.rawValue });
          }
        }
      } catch {}
    }

    // 2. Offline pure-Rust ISO/IEC 18004 QR decoder (works everywhere, incl. Windows Edge/Chrome)
    const maxDim = 1024;
    const scale = Math.min(1, maxDim / Math.max(bmp.width, bmp.height, 1));
    const w = Math.max(1, Math.round(bmp.width * scale));
    const h = Math.max(1, Math.round(bmp.height * scale));
    const canvas = document.createElement('canvas');
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, w, h);
    ctx.drawImage(bmp, 0, 0, w, h);
    const imgData = ctx.getImageData(0, 0, w, h);
    const rgbaBase64 = bytesToBase64Chunked(imgData.data);
    return await api('/api/otp/decode-image', { width: w, height: h, rgbaBase64, source });
  } finally {
    bmp.close?.();
  }
}

async function readOtpFromSystemOrBrowserClipboard() {
  // 1. Native Win32 Clipboard (CF_UNICODETEXT + CF_DIBV5/CF_DIB screenshots via Win+Shift+S)
  let nativeErr = null;
  try {
    return await api('/api/otp/from-clipboard', {});
  } catch (e) {
    nativeErr = e;
  }

  // 2. Fallback to Web Clipboard API (handles PNG/JPEG clipboard items & non-Windows preview)
  if (navigator.clipboard?.read) {
    try {
      const items = await navigator.clipboard.read();
      for (const item of items) {
        const imgType = item.types.find((t) => t.startsWith('image/'));
        if (imgType) {
          const blob = await item.getType(imgType);
          return await decodeOtpFromImageBlob(blob, 'clipboard_image');
        }
        if (item.types.includes('text/plain')) {
          const blob = await item.getType('text/plain');
          const txt = (await blob.text()).trim();
          if (txt) return await api('/api/otp/parse', { text: txt });
        }
      }
    } catch {}
  }
  if (navigator.clipboard?.readText) {
    try {
      const txt = (await navigator.clipboard.readText()).trim();
      if (txt) return await api('/api/otp/parse', { text: txt });
    } catch {}
  }
  throw nativeErr || new Error('剪贴板里没有可用的验证码密钥或二维码图片。');
}

function sanitizePdfFilename(name) {
  const stem = String(name || '')
    .trim()
    .replace(/[^a-zA-Z0-9\u4e00-\u9fff_-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 32);
  return `Keyfold-Emergency-Kit-${stem || 'Identity'}.pdf`;
}

function wrapCanvasText(ctx, text, x, y, maxWidth, lineHeight) {
  let curY = y;
  for (const para of String(text || '').split('\n')) {
    let line = '';
    for (const ch of Array.from(para)) {
      const test = line + ch;
      if (ctx.measureText(test).width > maxWidth && line) {
        ctx.fillText(line, x, curY);
        line = ch;
        curY += lineHeight;
      } else {
        line = test;
      }
    }
    if (line) {
      ctx.fillText(line, x, curY);
      curY += lineHeight;
    } else {
      curY += lineHeight * 0.6;
    }
  }
  return curY;
}

function buildSinglePageJpegPdf(jpegBytes, imgW, imgH) {
  const pageW = 595.28;
  const pageH = 841.89;
  const enc = new TextEncoder();
  const chunks = [];
  let offset = 0;
  const pushStr = (s) => {
    const b = enc.encode(s);
    chunks.push(b);
    offset += b.length;
  };
  const pushBytes = (b) => {
    chunks.push(b);
    offset += b.length;
  };
  const offsets = [0];

  pushStr('%PDF-1.4\n%\xFF\xFF\xFF\xFF\n');

  offsets.push(offset);
  pushStr('1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');

  offsets.push(offset);
  pushStr('2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n');

  offsets.push(offset);
  pushStr(`3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${pageW.toFixed(2)} ${pageH.toFixed(2)}] /Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>\nendobj\n`);

  offsets.push(offset);
  pushStr(`4 0 obj\n<< /Type /XObject /Subtype /Image /Width ${imgW} /Height ${imgH} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${jpegBytes.length} >>\nstream\n`);
  pushBytes(jpegBytes);
  pushStr('\nendstream\nendobj\n');

  const contentStream = `q ${pageW.toFixed(2)} 0 0 ${pageH.toFixed(2)} 0 0 cm /Im0 Do Q\n`;
  offsets.push(offset);
  pushStr(`5 0 obj\n<< /Length ${contentStream.length} >>\nstream\n${contentStream}endstream\nendobj\n`);

  const xrefOffset = offset;
  pushStr(`xref\n0 ${offsets.length}\n0000000000 65535 f \n`);
  for (let i = 1; i < offsets.length; i++) {
    pushStr(`${String(offsets[i]).padStart(10, '0')} 00000 n \n`);
  }
  pushStr(`trailer\n<< /Size ${offsets.length} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`);

  return new Blob(chunks, { type: 'application/pdf' });
}

function downloadEmergencyKitPdf({ profileName, spaceId, emergencyKitString, groups, createdAtMs }) {
  const scale = 2;
  const W = Math.round(595 * scale);
  const H = Math.round(842 * scale);
  const canvas = document.createElement('canvas');
  canvas.width = W;
  canvas.height = H;
  const ctx = canvas.getContext('2d');
  ctx.scale(scale, scale);

  const margin = 42;
  const contentW = 595 - margin * 2;
  const sans = '"Segoe UI Variable", "Segoe UI", "Microsoft YaHei UI", "PingFang SC", sans-serif';
  const mono = '"Cascadia Mono", "Consolas", ui-monospace, monospace';

  const roundRect = (x, y, w, h, r, fill, stroke, lw = 1, dashed = false) => {
    ctx.save();
    ctx.beginPath();
    ctx.roundRect(x, y, w, h, r);
    if (fill) { ctx.fillStyle = fill; ctx.fill(); }
    if (stroke) {
      ctx.strokeStyle = stroke;
      ctx.lineWidth = lw;
      if (dashed) ctx.setLineDash([6, 4]);
      ctx.stroke();
    }
    ctx.restore();
  };

  ctx.fillStyle = '#FFFFFF';
  ctx.fillRect(0, 0, 595, 842);

  // 1. Navy hero banner (heroStart → heroMid → heroEnd)
  const heroFill = ctx.createLinearGradient(margin, 36, margin + contentW, 132);
  heroFill.addColorStop(0, '#0D1B38');
  heroFill.addColorStop(0.5, '#1B3459');
  heroFill.addColorStop(1, '#2D4A7C');
  roundRect(margin, 36, contentW, 96, 14, heroFill);
  const d = new Date(createdAtMs || Date.now());
  const dateStr = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')} ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  ctx.fillStyle = '#FFFFFF';
  ctx.font = `700 24px ${sans}`;
  ctx.fillText('Keyfold', margin + 22, 74);
  ctx.fillStyle = '#DCE8FC';
  ctx.font = `400 10px ${sans}`;
  ctx.fillText(t('kit.pdfCreatedAt', { date: dateStr }), margin + contentW - 188, 72);
  ctx.fillStyle = '#DCE8FC';
  ctx.font = `400 11.5px ${sans}`;
  wrapCanvasText(ctx, t('kit.pdfSubtitle'), margin + 22, 102, contentW - 44, 15);

  // 2. Metadata Card
  roundRect(margin, 148, contentW, 72, 12, '#F2F4F8', '#E1E5ED', 1);
  ctx.fillStyle = '#586480';
  ctx.font = `600 10px ${sans}`;
  ctx.fillText(t('kit.fieldIdentity'), margin + 18, 172);
  ctx.fillText(t('kit.fieldSpaceId'), margin + 240, 172);
  ctx.fillStyle = '#0B1733';
  ctx.font = `700 15px ${sans}`;
  ctx.fillText(profileName || 'Keyfold', margin + 18, 198);
  ctx.font = `700 11px ${mono}`;
  ctx.fillText(spaceId || '', margin + 240, 198);

  // 3. 14-Group Grid
  ctx.fillStyle = '#0B1733';
  ctx.font = `700 13.5px ${sans}`;
  ctx.fillText(t('kit.fieldSecretKey'), margin, 254);

  const gridTop = 266;
  const colGap = 14;
  const rowGap = 9;
  const cellW = (contentW - colGap) / 2;
  const cellH = 34;
  (groups || []).slice(0, 14).forEach((g, idx) => {
    const col = idx % 2;
    const row = Math.floor(idx / 2);
    const x = margin + col * (cellW + colGap);
    const y = gridTop + row * (cellH + rowGap);
    roundRect(x, y, cellW, cellH, 8, '#F2F4F8', '#E1E5ED', 1);
    ctx.fillStyle = '#586480';
    ctx.font = `400 11px ${mono}`;
    ctx.fillText(`#${String(idx + 1).padStart(2, '0')}`, x + 14, y + 21);
    ctx.fillStyle = '#0B1733';
    ctx.font = `700 15px ${mono}`;
    ctx.fillText(g, x + 64, y + 22);
  });

  // 4. Full One-Line Key Box
  const fullY = gridTop + 7 * (cellH + rowGap) + 10;
  roundRect(margin, fullY, contentW, 48, 10, '#FFFFFF', '#1556E0', 1.2);
  ctx.fillStyle = '#0B1733';
  ctx.font = `700 10.2px ${mono}`;
  wrapCanvasText(ctx, emergencyKitString || '', margin + 14, fullY + 21, contentW - 28, 15);

  // 5. Blank Handwritten Master Password Box (NEVER contains password!)
  const pwY = fullY + 66;
  ctx.fillStyle = '#0B1733';
  ctx.font = `700 11px ${sans}`;
  wrapCanvasText(ctx, t('kit.pdfMasterPwBlank'), margin, pwY + 12, contentW, 15);
  roundRect(margin, pwY + 34, contentW, 52, 10, '#F2F4F8', '#1556E0', 1.2, true);

  // 6. Warning Footer
  const warnY = pwY + 104;
  roundRect(margin, warnY, contentW, 106, 12, '#FFF1D9', '#975800', 1);
  ctx.fillStyle = '#975800';
  ctx.font = `400 10.5px ${sans}`;
  wrapCanvasText(ctx, `${t('kit.pdfRecoveryHint')}\n\n${t('kit.pdfSavedWarn')}`, margin + 16, warnY + 24, contentW - 32, 15);

  const dataUrl = canvas.toDataURL('image/jpeg', 0.94);
  const b64 = dataUrl.split(',')[1];
  const bin = atob(b64);
  const jpegBytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) jpegBytes[i] = bin.charCodeAt(i);

  const blob = buildSinglePageJpegPdf(jpegBytes, W, H);
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = sanitizePdfFilename(profileName);
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

async function saveEmergencyKitToVaultApi(profileName) {
  return api('/api/identities/emergency-kit/save-to-vault', {
    title: t('kit.itemTitle', { name: profileName || '' }),
    sectionName: t('auth.emergencyKit'),
    keyLabel: t('kit.fieldSecretKey'),
    spaceLabel: t('kit.fieldSpaceId'),
    identityLabel: t('kit.fieldIdentity'),
    notes: t('kit.itemNotes')
  });
}

const newPasswordMeter = () => `
    <div id="pwStrength" class="strength" role="status"><span class="strength-bars">${'<i></i>'.repeat(4)}</span><p></p></div>
    <button id="btnPwSuggest" type="button" class="btn secondary sm">${ico('dice')}${esc(t('masterPassword.suggest'))}</button>`;

/** Shows the core's verdict on a new master password and allows `submit` only once it passes. */
function bindNewPassword(password, repeat, submit, error, identityName) {
  const box = $('pwStrength');
  let turn = 0;
  const update = async () => {
    const mine = ++turn;
    const typed = password.value;
    error.textContent = '';
    let found = { level: 0, missing: 0, accepted: false };
    let text = t('masterPassword.hint');
    try {
      if (typed) {
        found = await api('/api/master-password/assess', { password: typed, identityName: identityName() });
        text = found.missing ? t('masterPassword.missing', { count: found.missing })
          : t(`masterPassword.${['guessable', 'guessable', 'fair', 'good', 'strong'][found.level]}`);
      }
    } catch (e) { text = e.message; }
    if (mine !== turn || !box.isConnected) return;
    box.className = `strength${found.accepted ? ' ok' : typed && !found.missing ? ' weak' : ''}`;
    box.querySelectorAll('i').forEach((bar, i) => bar.classList.toggle('on', i < found.level));
    box.querySelector('p').textContent = text;
    submit.disabled = !found.accepted || !repeat.value;
  };
  password.addEventListener('input', update);
  repeat.addEventListener('input', update);
  $('btnPwSuggest').addEventListener('click', async () => {
    const r = await api('/api/master-password/suggest', {}).catch((e) => { showToast(e.message); });
    if (!r || !box.isConnected) return;
    // Shown in full: it is only useful once the user has written it down.
    for (const field of [password, repeat]) { field.type = 'text'; field.value = r.password; }
    update();
  });
  update();
  return update;
}

function openCreateIdentityModal() {
  showModal(t('auth.createNew'), `
    <label class="field-label">${esc(t('auth.identityName'))}</label>
    <input id="ciName" class="input" placeholder="${esc(t('auth.identityNamePlaceholder'))}" value="${state?.profiles?.length ? '' : '个人'}" />
    <label class="field-label">${esc(t('auth.identityIcon'))}</label>
    <div class="chip-bar" id="ciGlyphs">
      ${IDENTITY_GLYPHS.map((k, i) => `<button type="button" class="chip ${i === 0 ? 'active' : ''}" data-g="${k}">${identityGlyphSvg(k)}${k}</button>`).join('')}
    </div>
    <label class="field-label" for="ciPw">${esc(t('auth.masterPassword'))}</label>
    <input id="ciPw" type="password" class="input" autocomplete="new-password" aria-describedby="pwStrength" />
    ${newPasswordMeter()}
    <label class="field-label" for="ciPw2">${esc(t('auth.confirmPassword'))}</label>
    <input id="ciPw2" type="password" class="input" autocomplete="new-password" placeholder="${esc(t('auth.confirmPasswordPlaceholder'))}" />
    <p id="ciErr" class="err-text"></p>
    <button id="btnCiSubmit" class="btn primary lg" style="margin-top:8px">${esc(t('auth.createNew'))}</button>
  `);
  let glyph = 'user';
  document.querySelectorAll('#ciGlyphs .chip').forEach((b) => b.addEventListener('click', () => {
    glyph = b.dataset.g;
    document.querySelectorAll('#ciGlyphs .chip').forEach((x) => x.classList.toggle('active', x === b));
  }));
  const recheck = bindNewPassword($('ciPw'), $('ciPw2'), $('btnCiSubmit'), $('ciErr'), () => $('ciName').value);
  $('ciName').addEventListener('input', recheck);
  $('btnCiSubmit').addEventListener('click', async () => {
    const displayName = $('ciName').value.trim();
    const pw = $('ciPw').value;
    const pw2 = $('ciPw2').value;
    if (!displayName || !pw) { $('ciErr').textContent = t('auth.errEmptyNameOrPw'); return; }
    if (pw !== pw2) { $('ciErr').textContent = t('auth.errPwMismatch'); return; }
    $('btnCiSubmit').disabled = true;
    $('btnCiSubmit').textContent = t('auth.creating');
    try {
      const receipt = await api('/api/identities/create', { displayName, glyph, masterPassword: pw });
      const kitInfo = await api('/api/identities/emergency-kit').catch(() => ({
        profileName: displayName,
        spaceId: receipt.profile?.spaceId || '',
        emergencyKitString: receipt.emergencyKitString,
        groups: receipt.emergencyKitGroups,
        createdAtMs: Date.now()
      }));
      // Creating the identity starts a new unlocked session. Retire
      // old copy requests before exposing the new receipt's actions.
      await refreshAll();
      if (!state?.isUnlocked || state.sessionEpoch !== receipt.sessionEpoch) {
        closeModal();
        return;
      }
      showModal(t('auth.emergencyKitTitle'), `
        <p style="font-size:13px;color:var(--sub);margin:0 0 12px">${esc(t('auth.emergencyKitSub'))}</p>
        <div class="kit-grid">${receipt.emergencyKitGroups.map((g, i) => `<div class="kit-cell"><span>#${String(i + 1).padStart(2, '0')}</span><strong>${esc(g)}</strong></div>`).join('')}</div>
        <div class="code-box" style="margin-top:10px">${esc(receipt.emergencyKitString)}</div>
        <div class="row-gap" style="margin-top:12px">
          <button id="btnKitSavePdf" type="button" class="btn secondary" style="flex:1">${ico('docArrowDown')}${esc(t('kit.savePdf'))}</button>
          <button id="btnKitCopySec" type="button" class="btn secondary" style="flex:1">${ico('copy')}${esc(t('kit.copySecret'))}</button>
        </div>
        <div id="kitPdfWarnBox" class="callout warn hidden" style="margin-top:10px">${esc(t('kit.pdfSavedWarn'))}</div>
        <label style="display:flex;align-items:flex-start;gap:9px;margin-top:12px;padding:10px 12px;border-radius:12px;background:var(--wash);cursor:pointer">
          <input id="chkStoreKitInVault" type="checkbox" checked style="margin-top:3px" />
          <div>
            <strong style="font-size:13px">${esc(t('kit.storeInVaultToggle'))}</strong>
            <div style="font-size:12px;color:var(--sub);margin-top:2px;line-height:1.45">${esc(t('kit.storeInVaultSub'))}</div>
          </div>
        </label>
        <button id="btnKitSaved" class="btn primary lg" style="margin-top:12px">${esc(t('auth.emergencyKitSaved'))}</button>
      `);
      $('btnKitSavePdf')?.addEventListener('click', () => {
        downloadEmergencyKitPdf(kitInfo);
        $('kitPdfWarnBox')?.classList.remove('hidden');
        showToast(t('kit.pdfSavedToast'));
      });
      $('btnKitCopySec')?.addEventListener('click', () => {
        copySensitive(receipt.emergencyKitString, t('kit.fieldSecretKey'), null, { sessionEpoch: receipt.sessionEpoch });
      });
      $('btnKitSaved').addEventListener('click', async () => {
        if ($('chkStoreKitInVault')?.checked) {
          try {
            await saveEmergencyKitToVaultApi(kitInfo.profileName || displayName);
          } catch {}
        }
        closeModal();
        showToast(t('auth.created'));
        await refreshAll();
      });
    } catch (e) {
      if (!$('ciErr')) { showToast(e.message); return; }
      $('ciErr').textContent = e.message;
      $('btnCiSubmit').disabled = false;
      $('btnCiSubmit').textContent = t('auth.createNew');
    }
  });
}

function formatServerAddress(meta = {}, resolvedEndpoint = null) {
  if (resolvedEndpoint) {
    const h = String(resolvedEndpoint.host || '').trim();
    if (!h) return '';
    const p = String(resolvedEndpoint.port || '').trim();
    if (!p || p === '22') return h;
    const uriHost = String(resolvedEndpoint.uriHost || h).trim();
    return `${uriHost}:${p}`;
  }
  const h = String(meta.host || '').trim();
  if (!h) return '';
  const p = String(meta.port || '').trim();
  if (!p || p === '22') return h;
  return h.includes(':') && !h.startsWith('[') ? `[${h}]:${p}` : `${h}:${p}`;
}

function formatDatabaseAddress(meta = {}, resolvedEndpoint = null) {
  const db = String(
    resolvedEndpoint && resolvedEndpoint.databaseName !== undefined
      ? (resolvedEndpoint.dbUriPath ?? resolvedEndpoint.databaseName)
      : (meta.databaseName || '')
  ).trim();
  if (resolvedEndpoint) {
    const uriHost = String(resolvedEndpoint.uriHost || resolvedEndpoint.host || '').trim();
    if (!uriHost) return '';
    const p = String(resolvedEndpoint.port || '').trim();
    const hostPart = (resolvedEndpoint.dbHostPrefix || '') + (p ? `${uriHost}:${p}` : uriHost);
    return db ? `${hostPart}/${db}` : hostPart;
  }
  const h = String(meta.host || '').trim();
  if (!h) return '';
  const p = String(meta.port || '').trim();
  const hostPart = p ? (h.includes(':') && !h.startsWith('[') ? `[${h}]:${p}` : `${h}:${p}`) : h;
  return db ? `${hostPart}/${db}` : hostPart;
}

function databaseEditorMeta(baseMeta = {}, raw = '') {
  return { ...baseMeta, dbEditorAddress: raw };
}

function openVaultEditorModal(existingVault = null) {
  const isEdit = Boolean(existingVault);
  let icon = existingVault?.icon || 'lock';
  let color = existingVault?.color || 'indigo';
  const isOnlyVault = isEdit && (state?.vaults || []).length <= 1;
  const isDefaultInit = existingVault ? Boolean(existingVault.isDefault) : false;

  showModal(isEdit ? t('vault.edit') : t('vault.create'), `
    <label class="field-label">${esc(t('vault.nameLabel'))}</label>
    <input id="veName" class="input" placeholder="${esc(t('vault.namePlaceholder'))}" value="${esc(existingVault?.name || '')}" />

    <label class="field-label">${esc(t('vault.iconLabel'))}</label>
    <div class="chip-bar" id="veIcons">
      ${VAULT_ICONS.map((k) => `<button type="button" class="chip ${k === icon ? 'active' : ''}" data-vi="${k}" aria-label="${k}" title="${k}">${vaultIconSvg(k)}</button>`).join('')}
    </div>

    <label class="field-label">${esc(t('vault.colorLabel'))}</label>
    <div class="vault-color-bar" id="veColors">
      ${Object.entries(VAULT_COLOR_HEX).map(([k, hex]) => `<button type="button" class="vault-color-swatch ${k === color ? 'active' : ''}" data-vc="${k}" style="background:${hex}" title="${k}"></button>`).join('')}
    </div>

    <label class="field-label">${esc(t('vault.notesLabel'))}</label>
    <input id="veNotes" class="input" placeholder="${esc(t('vault.notesPlaceholder'))}" value="${esc(existingVault?.notes || '')}" />

    <label style="display:flex;align-items:center;gap:8px;margin-top:12px;font-size:13px;cursor:pointer">
      <input id="veDefault" type="checkbox" ${isDefaultInit ? 'checked' : ''} ${isOnlyVault || isDefaultInit ? 'disabled' : ''} />
      <span>${esc(t('vault.setAsDefault'))}</span>
    </label>

    <p id="veErr" class="err-text"></p>
    <button id="btnVeSave" class="btn primary lg" style="margin-top:8px">${esc(isEdit ? t('app.save') : t('vault.create'))}</button>
  `);

  document.querySelectorAll('#veIcons [data-vi]').forEach((b) => b.addEventListener('click', () => {
    icon = b.dataset.vi;
    document.querySelectorAll('#veIcons [data-vi]').forEach((x) => x.classList.toggle('active', x === b));
  }));
  document.querySelectorAll('#veColors [data-vc]').forEach((b) => b.addEventListener('click', () => {
    color = b.dataset.vc;
    document.querySelectorAll('#veColors [data-vc]').forEach((x) => x.classList.toggle('active', x === b));
  }));
  $('btnVeSave').addEventListener('click', async () => {
    $('veErr').textContent = '';
    const name = $('veName').value.trim();
    if (!name) { $('veErr').textContent = t('vault.errEmptyName'); return; }
    const notes = $('veNotes').value.trim();
    const isDefault = Boolean($('veDefault').checked);
    try {
      if (isEdit) {
        const updated = await api('/api/vaults/update', {
          id: existingVault.id,
          name,
          icon,
          color,
          notes,
          isDefault: isDefault ? true : null
        });
        closeModal();
        showToast(t('vault.updatedToast', { name: updated.name }));
      } else {
        const created = await api('/api/vaults/create', { name, icon, color, notes, isDefault });
        nav = `vault:${created.id}`;
        closeModal();
        showToast(t('vault.createdToast', { name: created.name }));
      }
      await refreshAll();
    } catch (e) {
      $('veErr').textContent = e.message;
    }
  });
}

function openDeleteVaultModal(targetVault) {
  const vaults = state?.vaults || [];
  if (vaults.length <= 1) {
    showToast(t('vault.errLastVault'));
    return;
  }
  const otherVaults = vaults.filter((v) => v.id !== targetVault.id);
  const count = vaultItemCount(targetVault.id);
  let mode = 'move';
  let destId = otherVaults.find((v) => v.isDefault)?.id || otherVaults[0]?.id || '';

  const renderDelete = () => {
    showModal(t('vault.deleteTitle'), `
      ${count === 0 ? `
        <div class="callout warn" style="margin-bottom:12px">
          ${esc(t('vault.deleteEmptyConfirm', { name: targetVault.name }))}
        </div>
      ` : `
        <p style="margin:0 0 12px;font-size:13.5px;color:var(--sub)">${esc(t('vault.deleteNonEmptyDesc', { name: targetVault.name, count }))}</p>
        <label class="vault-radio-card ${mode === 'move' ? 'active' : ''}" id="vdOptMove">
          <input type="radio" name="vdMode" value="move" ${mode === 'move' ? 'checked' : ''} />
          <div style="flex:1">
            <strong>${esc(t('vault.deleteMoveOption'))}</strong>
            ${mode === 'move' ? `
              <label class="field-label">${esc(t('vault.deleteTargetLabel'))}</label>
              <select id="vdTargetSelect" class="input">
                ${otherVaults.map((v) => `<option value="${esc(v.id)}" ${v.id === destId ? 'selected' : ''}>${esc(v.name)}</option>`).join('')}
              </select>` : ''}
          </div>
        </label>
        <label class="vault-radio-card danger ${mode === 'delete' ? 'active' : ''}" id="vdOptDelete">
          <input type="radio" name="vdMode" value="delete" ${mode === 'delete' ? 'checked' : ''} />
          <div style="flex:1">
            <strong style="color:var(--danger)">${esc(t('vault.deleteWithItemsOption', { count }))}</strong>
            ${mode === 'delete' ? `
              <label style="display:flex;align-items:flex-start;gap:8px;margin-top:10px;font-size:12.5px;color:var(--danger);cursor:pointer">
                <input id="vdConfirmDanger" type="checkbox" />
                <span>${esc(t('vault.deleteWithItemsConfirm', { name: targetVault.name, count }))}</span>
              </label>` : ''}
          </div>
        </label>
      `}
      <p id="vdErr" class="err-text"></p>
      <div class="row-gap" style="justify-content:flex-end;margin-top:10px">
        <button id="btnVdCancel" class="btn secondary">${esc(t('app.cancel'))}</button>
        <button id="btnVdConfirm" class="btn danger" ${count > 0 && mode === 'delete' ? 'disabled' : ''}>${esc(t('vault.deleteBtn'))}</button>
      </div>
    `);

    $('vdOptMove')?.addEventListener('click', (e) => {
      if (e.target.tagName === 'SELECT' || e.target.tagName === 'OPTION') return;
      if (mode !== 'move') { mode = 'move'; renderDelete(); }
    });
    $('vdOptDelete')?.addEventListener('click', (e) => {
      if (e.target.id === 'vdConfirmDanger') return;
      if (mode !== 'delete') { mode = 'delete'; renderDelete(); }
    });
    $('vdTargetSelect')?.addEventListener('change', (e) => { destId = e.target.value; });
    $('vdConfirmDanger')?.addEventListener('change', (e) => {
      $('btnVdConfirm').disabled = !e.target.checked;
    });
    $('btnVdCancel')?.addEventListener('click', closeModal);
    $('btnVdConfirm')?.addEventListener('click', async () => {
      $('vdErr').textContent = '';
      try {
        await api('/api/vaults/delete', {
          id: targetVault.id,
          mode: count === 0 ? 'delete' : mode,
          targetVaultId: mode === 'move' ? destId : null
        });
        if (nav === `vault:${targetVault.id}`) nav = 'all';
        closeModal();
        showToast(t('vault.deletedToast', { name: targetVault.name }));
        await refreshAll();
      } catch (e) {
        $('vdErr').textContent = e.message;
      }
    });
  };
  renderDelete();
}

function openVaultManagerModal() {
  const vaults = state?.vaults || [];
  showModal(t('vault.manage'), `
    <div style="display:flex;flex-direction:column;gap:8px;margin-bottom:14px">
      ${vaults.map((v) => `
        <div class="card" style="padding:11px 14px;display:flex;align-items:center;justify-content:space-between;gap:10px">
          <div class="row-gap" style="min-width:0">
            <div class="vault-icon-badge" style="background:${vaultColorHex(v.color)}">${vaultIconSvg(v.icon)}</div>
            <div style="min-width:0">
              <div class="row-gap" style="gap:6px">
                <strong>${esc(v.name)}</strong>
                ${v.isDefault ? `<span class="pill ok">${esc(t('vault.defaultBadge'))}</span>` : ''}
              </div>
              <div style="font-size:12px;color:var(--sub)">${esc(t('vault.itemCount', { count: vaultItemCount(v.id) }))}${v.notes ? ` · ${esc(v.notes)}` : ''}</div>
            </div>
          </div>
          <div class="row-gap" style="flex:none">
            <button class="btn secondary sm" data-vm-edit="${esc(v.id)}">${esc(t('app.edit'))}</button>
            ${vaults.length > 1 ? `<button class="btn danger sm" data-vm-del="${esc(v.id)}">${esc(t('app.delete'))}</button>` : ''}
          </div>
        </div>`).join('')}
    </div>
    <button id="btnVmCreate" class="btn primary lg">${ico('plus')}${esc(t('vault.create'))}</button>
  `);
  $('btnVmCreate')?.addEventListener('click', () => openVaultEditorModal(null));
  document.querySelectorAll('[data-vm-edit]').forEach((b) => b.addEventListener('click', () => {
    const v = vaultById(b.dataset.vmEdit);
    if (v) openVaultEditorModal(v);
  }));
  document.querySelectorAll('[data-vm-del]').forEach((b) => b.addEventListener('click', () => {
    const v = vaultById(b.dataset.vmDel);
    if (v) openDeleteVaultModal(v);
  }));
}

// A single-line input strips pasted line breaks before the input event.
// Keep free text editable as lines even when the initial value is short.
function itemTextControl(attributes) {
  return `<textarea ${attributes} rows="1" data-item-text autocomplete="off" spellcheck="false"></textarea>`;
}

// A textarea exposes LF regardless of the original line endings. Splice
// just the changed range into the raw value. Undo can restore the complete
// initial text even after every character has been removed.
function editedItemText(original, text, previous, selection, caret) {
  if (!original?.includes('\r')) return text;
  if (text === original || text === original.replace(/\r\n?/g, '\n')) return original;
  const before = previous.replace(/\r\n?/g, '\n');
  if (text === before) return previous;
  // Equal lines can have different separators. Neither unchanged run
  // may cross the selected range, even when the visible text repeats.
  const leftLimit = selection ? Math.min(selection.start, caret) : before.length;
  let start = 0, end = before.length, nextEnd = text.length;
  while (start < leftLimit && start < end && before[start] === text[start]) start++;
  const rightLimit = Math.max(start, selection?.end ?? 0);
  while (end > rightLimit && nextEnd > start && before[end - 1] === text[nextEnd - 1]) {
    end--;
    nextEnd--;
  }
  // Offsets after CRLF differ by one code unit per such separator.
  let rawStart = start, rawEnd = end;
  for (let i = 0; i < rawEnd; i++) {
    if (previous[i] !== '\r' || previous[i + 1] !== '\n') continue;
    if (i < rawStart) rawStart++;
    rawEnd++;
  }
  return previous.slice(0, rawStart) + text.slice(start, nextEnd) + previous.slice(rawEnd);
}

// Track native edits in order, including for fields only read on save.
// Programmatic fills (e.g. the generator) do not dispatch input events.
function trackItemText(input, initial, onEdit) {
  const original = initial ?? '';
  let raw = original;
  if (!input) return () => raw;
  let selection;
  input.addEventListener('beforeinput', (event) => {
    selection = event.inputType?.startsWith('history') ? undefined
      : { start: input.selectionStart, end: input.selectionEnd };
  });
  input.addEventListener('input', (event) => {
    if (input.readOnly) return;
    raw = editedItemText(original, event.target.value, raw, selection, input.selectionStart);
    selection = undefined;
    onEdit?.(raw);
  });
  return () => editedItemText(original, input.value, raw);
}

function openItemEditorModal(existing, prefill = {}) {
  const isEdit = Boolean(existing);
  let kind = existing?.itemKind || prefill.itemKind || (nav.startsWith('kind:') ? nav.slice(5) : 'login');
  const m = existing?.devMeta || {};
  const customSections = structuredClone(existing?.sections?.length ? existing.sections : [{ id: crypto.randomUUID(), name: '', fields: [] }]);
  let selectedVaultId = existing?.vaultId || prefill.vaultId || activeVaultFilterId() || defaultVaultId();
  const initDomains = existing ? itemDomains(existing) : (Array.isArray(prefill.domains) ? prefill.domains : (prefill.domain ? [prefill.domain] : []));
  let domainInputs = initDomains.length ? [...initDomains] : [''];
  let titleValue = existing?.title || prefill.title || '';
  let titleManuallyEdited = Boolean(titleValue.trim());
  let lastAutoTitle = '';
  let suggestSeq = 0;

  const initialServerAddr = isEdit && kind === 'server'
    ? formatServerAddress(m, existing?.resolvedEndpoint || null)
    : '';
  const initialDatabaseAddr = isEdit && kind === 'database'
    ? formatDatabaseAddress(m, existing?.resolvedEndpoint || null)
    : '';

  const renderForm = () => {
    const km = kindMeta(kind);
    const srvAddrInit = kind === 'server'
      ? (isEdit ? initialServerAddr : formatServerAddress(m, existing?.resolvedEndpoint || null))
      : '';
    const dbAddrInit = kind === 'database'
      ? (isEdit ? initialDatabaseAddr : formatDatabaseAddress(m, existing?.resolvedEndpoint || null))
      : '';
    const hasCustomFields = customSections.some((sec) => sec.fields && sec.fields.length > 0);
    const vaults = state?.vaults || [];
    showModal(isEdit ? `${t('app.edit')} · ${km.short}` : `${t('app.add')} · ${km.short}`, `
      ${!isEdit && !prefill.lockDomain ? `
        <div class="chip-bar" id="edKindBar">
          ${KIND_KEYS.map((k) => `<button type="button" class="chip ${k === kind ? 'active' : ''}" data-ek="${k}">${esc(kindMeta(k).short)}</button>`).join('')}
        </div>` : ''}

      ${vaults.length > 0 ? `
        <label class="field-label">${esc(t('vault.belongsTo'))}</label>
        <select id="edVault" class="input">
          ${vaults.map((v) => `<option value="${esc(v.id)}" ${v.id === selectedVaultId ? 'selected' : ''}>${esc(v.name)}${v.isDefault ? ` (${t('vault.defaultBadge')})` : ''}</option>`).join('')}
        </select>` : ''}

      ${kind === 'login' ? `
        <label class="field-label">${esc(t('editor.domains'))}</label>
        <div id="edDomainsWrap" style="display:flex;flex-direction:column;gap:6px"></div>
        <div style="display:flex;justify-content:space-between;align-items:center;margin-top:6px;gap:8px">
          <button id="btnAddDomainRow" type="button" class="btn secondary sm">+ ${esc(t('editor.addDomain'))}</button>
          <span style="font-size:11.5px;color:var(--sub)">${esc(t('editor.domainsOptionalHint'))}</span>
        </div>

        <label class="field-label" style="margin-top:10px;display:flex;align-items:center;justify-content:space-between">
          <span>${esc(t('editor.platformName'))}</span>
          <span id="edAutoHint" style="font-size:11.5px;color:var(--brand);font-weight:500">${lastAutoTitle && titleValue === lastAutoTitle && !titleManuallyEdited ? esc(t('editor.autoNameHint')) : ''}</span>
        </label>
        <div class="row-gap" style="align-items:center">
          <div id="edLogoPreview" style="flex:none">${renderLogo(domainInputs.filter(Boolean), titleValue, 36, 'login')}</div>
          ${itemTextControl(`id="edTitle" class="input" placeholder="${esc(km.titleHint)}"`)}
        </div>` : `
        <label class="field-label">${esc(t('editor.itemName'))}</label>
        ${itemTextControl(`id="edTitle" class="input" placeholder="${esc(km.titleHint)}"`)}`}

      ${kind === 'server' ? `
        <label class="field-label">${esc(t('dev.serverAddress'))}</label>
        <input id="edSrvAddr" class="input mono" placeholder="${esc(t('dev.serverAddressHint'))}" value="${esc(srvAddrInit)}" />` : ''}

      ${kind === 'database' ? `
        <label class="field-label">${esc(t('dev.dbAddress'))}</label>
        <input id="edDbAddr" class="input mono" placeholder="${esc(t('dev.dbAddressHint'))}" value="${esc(dbAddrInit)}" />` : ''}

      ${kind !== 'secureNote' ? `
        <label class="field-label">${esc(km.userLabel)}</label>
        ${itemTextControl(`id="edUser" class="input ${kind !== 'login' ? 'mono' : ''}" placeholder="${kind === 'apiCredential' ? esc(t('dev.apiKeyOptionalHint')) : ''}"`)}

        <label class="field-label">${esc(km.pwLabel)}</label>
        <div class="row-gap">
          ${itemTextControl('id="edPw" class="input mono"')}
          <button id="btnEdGen" type="button" class="btn secondary" style="flex:none">${ico('dice')}${esc(t('app.generate'))}</button>
          <button id="btnEdPhrase" type="button" class="btn secondary" style="flex:none">${ico('dice')}${esc(t('gen.passphrase'))}</button>
        </div>` : ''}

      ${kind === 'login' ? `
        <div class="card" style="margin-top:12px;background:var(--wash)">
          <div class="row-between" style="gap:8px;flex-wrap:wrap">
            <strong class="ico-label" style="font-size:12.5px;color:var(--brand)">${ico('timer')}${esc(t('otp.sectionTitle'))}</strong>
            <div class="row-gap">
              <button id="btnOtpFromClipboard" type="button" class="btn secondary sm">${ico('clipboard')}${esc(t('otp.readClipboard'))}</button>
              <button id="btnOtpFromFile" type="button" class="btn secondary sm">${ico('photo')}${esc(t('otp.importImageFile'))}</button>
              <input id="otpFileInput" type="file" accept="image/*" class="hidden" />
            </div>
          </div>
          <div id="otpImportHint" style="font-size:12px;color:var(--sub);margin-top:6px">
            ${esc(t('otp.hintWin'))}
          </div>
        </div>` : ''}

      ${kind !== 'secureNote' || hasCustomFields ? `
        <div class="card" style="margin-top:12px;background:var(--wash)">
          <div class="row-between">
            <strong style="font-size:12.5px;color:var(--brand)">${esc(t('field.customSectionHeader'))}</strong>
            <div class="row-gap">
              <select id="edNewFieldType" class="input" style="width:150px;padding:4px 8px;font-size:12px">
                ${getFieldTypes().map((ft) => `<option value="${ft.id}">${esc(ft.title)}</option>`).join('')}
              </select>
              <button id="btnAddCustomField" type="button" class="btn secondary sm">${esc(t('field.addField'))}</button>
            </div>
          </div>
          <div id="customFieldsWrap" style="margin-top:8px;display:flex;flex-direction:column;gap:8px"></div>
        </div>` : ''}

      <label class="field-label">${kind === 'secureNote' ? esc(t('dev.noteBody')) : esc(t('dev.notes'))}</label>
      <textarea id="edNotes" class="input ${kind === 'secureNote' ? 'mono' : ''}" rows="${kind === 'secureNote' ? 6 : 2}"></textarea>
      <p id="edErr" class="err-text"></p>
      <button id="btnEdSave" class="btn primary lg" style="margin-top:6px">${esc(t('win.saveEncrypted'))}</button>
    `);

    $('edTitle').value = titleValue;
    $('edNotes').value = existing?.notes ?? '';
    if (kind !== 'secureNote') {
      $('edUser').value = existing?.username ?? '';
      $('edPw').value = existing?.password ?? '';
    }

    const readTitle = trackItemText($('edTitle'), titleValue);
    const readNotes = trackItemText($('edNotes'), existing?.notes);
    const readUser = trackItemText($('edUser'), existing?.username);
    const readPassword = trackItemText($('edPw'), existing?.password);

    const refreshLogoAndSuggest = async () => {
      if (kind !== 'login') return;
      const seq = ++suggestSeq;
      const nonEmpty = domainInputs.map((d) => d.trim()).filter(Boolean);
      const logoEl = $('edLogoPreview');
      const titleEl = $('edTitle');
      const hintEl = $('edAutoHint');
      if (logoEl) logoEl.innerHTML = renderLogo(nonEmpty, titleEl?.value || titleValue, 36, 'login');
      const canAuto = !titleManuallyEdited || !(titleEl?.value?.trim()) || titleEl?.value === lastAutoTitle;
      if (!nonEmpty.length) {
        if (canAuto && titleEl) {
          lastAutoTitle = '';
          titleValue = '';
          titleEl.value = '';
          if (hintEl) hintEl.textContent = '';
          if (logoEl) logoEl.innerHTML = renderLogo([], '', 36, 'login');
        }
        return;
      }
      try {
        const res = await api('/api/domains/suggest', {
          domains: nonEmpty,
          vaultId: selectedVaultId || null,
          locale: window.KeyfoldI18n?.getLocale?.() || 'zh-Hans'
        });
        if (seq !== suggestSeq) return;
        const normDoms = Array.isArray(res.normalizedDomains) ? res.normalizedDomains : nonEmpty;
        if (canAuto && titleEl) {
          const suggested = res.suggestedTitle || '';
          lastAutoTitle = suggested;
          titleValue = suggested;
          titleEl.value = suggested;
          titleManuallyEdited = false;
          if (hintEl) hintEl.textContent = suggested ? t('editor.autoNameHint') : '';
        }
        if (logoEl) logoEl.innerHTML = renderLogo(normDoms, titleEl?.value || titleValue, 36, 'login');
      } catch {}
    };

    const renderDomainRows = () => {
      const wrap = $('edDomainsWrap');
      if (!wrap) return;
      wrap.innerHTML = domainInputs.map((d, idx) => `
        <div class="row-gap" style="align-items:center">
          <input class="input mono" data-dom-idx="${idx}" placeholder="${esc(t('editor.domainPlaceholder'))}" value="${esc(d)}" />
          ${domainInputs.length > 1 ? `<button type="button" class="ghost-icon" data-dom-del="${idx}" aria-label="${esc(t('editor.removeDomain'))}">${ico('xmark')}</button>` : ''}
        </div>`).join('');
      wrap.querySelectorAll('[data-dom-idx]').forEach((inp) => {
        inp.addEventListener('input', (e) => {
          domainInputs[Number(inp.dataset.domIdx)] = e.target.value;
          refreshLogoAndSuggest();
        });
      });
      wrap.querySelectorAll('[data-dom-del]').forEach((btn) => {
        btn.addEventListener('click', () => {
          domainInputs.splice(Number(btn.dataset.domDel), 1);
          if (!domainInputs.length) domainInputs = [''];
          renderDomainRows();
          refreshLogoAndSuggest();
        });
      });
    };
    if (kind === 'login') {
      renderDomainRows();
      $('btnAddDomainRow')?.addEventListener('click', () => {
        domainInputs.push('');
        renderDomainRows();
        const inputs = $('edDomainsWrap')?.querySelectorAll('[data-dom-idx]');
        inputs?.[inputs.length - 1]?.focus();
      });
    }
    $('edTitle')?.addEventListener('input', (e) => {
      titleValue = e.target.value;
      if (titleValue !== lastAutoTitle) {
        titleManuallyEdited = Boolean(titleValue.trim());
        const hintEl = $('edAutoHint');
        if (hintEl) hintEl.textContent = '';
      }
      const logoEl = $('edLogoPreview');
      if (logoEl && kind === 'login') {
        logoEl.innerHTML = renderLogo(domainInputs.filter(Boolean), titleValue, 36, 'login');
      }
    });

function sectionsHaveProtectedPrimaryUsername(sections) {
  const sentinel = String(state?.primaryProtectedUsernameFieldId || '').toLowerCase();
  if (!sentinel) return false;
  return (sections || []).some((sec) =>
    (sec.fields || []).some(
      (f) =>
        f.type === 'password' &&
        String(f.id || '').toLowerCase() === sentinel &&
        String(f.value || '').trim().length > 0
    )
  );
}

    const otpTargets = new WeakMap();
    const pendingImports = new WeakMap();
    const editorEpoch = state?.sessionEpoch;
    let editorOpen = true;

    // Clipboard buttons, files and pasted images all capture their destination
    // before decoding. A late result must never fall back to another field.
    const importOtp = async (read, row) => {
      const fields = row?.fields ?? customSections[0].fields;
      const field = row?.field ?? fields.find((f) => f.type === 'otp');
      const prior = field?.value;
      const key = field ?? fields;
      const request = {};
      pendingImports.set(key, request);
      const current = () => editorOpen && state?.isUnlocked && state.sessionEpoch === editorEpoch &&
        pendingImports.get(key) === request &&
        (field ? fields.includes(field) && field.value === prior : !fields.some((f) => f.type === 'otp'));
      let res;
      try {
        res = await read();
      } catch (err) {
        if (!current()) return;
        if ($('otpImportHint')) $('otpImportHint').innerHTML = `<span style="color:var(--danger)">${esc(err.message)}</span>`;
        showToast(err.message);
        return;
      }
      if (!current()) return;
      if (field) {
        field.value = res.secret;
        if (!field.label) field.label = t('otp.labelDefault');
      } else {
        fields.push({ id: crypto.randomUUID(), type: 'otp', label: t('otp.labelDefault'), value: res.secret, region: '', postal: '' });
      }
      if (!row && $('edTitle') && !$('edTitle').value.trim() && res.issuer) {
        $('edTitle').value = res.issuer;
      }
      if (
        !row && $('edUser') &&
        !$('edUser').value.trim() &&
        !sectionsHaveProtectedPrimaryUsername(customSections) &&
        res.account
      ) {
        $('edUser').value = res.account;
      }
      const srcLabel = res.source === 'clipboard_image'
        ? t('otp.srcClipboardImage')
        : res.source === 'image'
          ? t('otp.srcImageFile')
          : t('otp.srcClipboardText');
      const okMsg = t('otp.importedSuccess', { source: srcLabel, code: res.liveFormatted, seconds: res.remainingSeconds });
      if ($('otpImportHint')) {
        $('otpImportHint').innerHTML = `<span style="color:var(--ok);font-weight:600">${esc(okMsg)}</span>`;
      }
      renderCustomFields();
      showToast(okMsg);
    };

    const renderCustomFields = () => {
      const wrap = $('customFieldsWrap');
      if (!wrap) return;
      // Display every section in order. Each row edits the original field
      // in its owning section, including when an earlier row is removed.
      const rows = [];
      const secretTypes = new Set(getFieldTypes().filter((type) => type.secret).map((type) => type.id));
      wrap.innerHTML = customSections.map(({ name, fields }) => {
        if (!fields?.length) return '';
        const heading = name ? `<strong class="field-label">${esc(name)}</strong>` : '';
        return heading + fields.map((field) => {
          const secret = secretTypes.has(field.type);
          const idx = rows.push({ fields, field, secret }) - 1;
          const otp = field.type === 'otp';
          return `
            <div class="row-gap" style="background:var(--card);padding:8px;border-radius:10px;border:1px solid var(--line)">
              ${itemTextControl(`class="input" style="width:115px;flex:none" data-cf-lbl="${idx}" placeholder="字段名"`)}
              ${itemTextControl(`class="input mono" data-cf-val="${idx}" placeholder="${otp ? 'Base32 密钥或 otpauth:// 链接' : '字段内容'}"`)}
              ${secret ? `<button type="button" class="btn secondary sm" data-cf-reveal="${idx}">${esc(t(field.value ? 'app.show' : 'app.edit'))}</button>` : ''}
              ${otp ? `<button type="button" class="btn secondary sm" style="flex:none" data-cf-otp-clip="${idx}" title="${esc(t('otp.readClipboard'))}">${ico('clipboard')}</button>` : ''}
              <button type="button" class="ghost-icon" data-cf-del="${idx}" aria-label="${esc(t('app.delete'))}">${ico('xmark')}</button>
            </div>`;
        }).join('');
      }).join('') || '<span style="font-size:12px;color:var(--sub)">可以在上方粘贴验证码密钥，或在右上角添加更多信息。</span>';
      wrap.querySelectorAll('[data-cf-lbl]').forEach((input) => {
        const row = rows[input.dataset.cfLbl];
        const { field } = row;
        if (field.type === 'otp') otpTargets.set(input, row);
        input.value = field.label ?? '';
        trackItemText(input, field.label, (label) => { field.label = label; });
      });
      // A textarea has no password mode. Keep concealed text out of the
      // control until the user chooses to show it, including after a redraw.
      const values = wrap.querySelectorAll('[data-cf-val]');
      const displayValue = (index, concealed) => {
        const input = values[index];
        input.readOnly = concealed;
        const value = rows[index].field.value ?? '';
        input.value = concealed && value ? '••••••••' : value;
      };
      values.forEach((input, index) => {
        const { field, secret } = rows[index];
        if (field.type === 'otp') otpTargets.set(input, rows[index]);
        displayValue(index, secret);
        trackItemText(input, field.value, (value) => { field.value = value; });
      });
      wrap.querySelectorAll('[data-cf-reveal]').forEach((button) => button.addEventListener('click', () => {
        const index = button.dataset.cfReveal;
        const show = values[index].readOnly;
        displayValue(index, !show);
        button.textContent = t(show ? 'app.hide' : rows[index].field.value ? 'app.show' : 'app.edit');
        if (show) values[index].focus();
      }));
      wrap.querySelectorAll('[data-cf-otp-clip]').forEach((button) => {
        const row = rows[button.dataset.cfOtpClip];
        otpTargets.set(button, row);
        button.addEventListener('click', () => importOtp(readOtpFromSystemOrBrowserClipboard, row));
      });
      wrap.querySelectorAll('[data-cf-del]').forEach((button) => button.addEventListener('click', () => {
        const { fields, field } = rows[button.dataset.cfDel];
        const index = fields.indexOf(field);
        if (index !== -1) fields.splice(index, 1);
        renderCustomFields();
      }));
    };
    renderCustomFields();

    $('btnOtpFromClipboard')?.addEventListener('click', () => importOtp(readOtpFromSystemOrBrowserClipboard));
    $('btnOtpFromFile')?.addEventListener('click', () => $('otpFileInput')?.click());
    $('otpFileInput')?.addEventListener('change', (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      e.target.value = '';
      return importOtp(() => decodeOtpFromImageBlob(file, 'image'));
    });

    const onModalPaste = (e) => {
      const items = Array.from(e.clipboardData?.items || []);
      const blob = items.find((it) => it.type.startsWith('image/'))?.getAsFile();
      if (!blob) return;
      e.preventDefault();
      return importOtp(() => decodeOtpFromImageBlob(blob, 'clipboard_image'), otpTargets.get(e.target));
    };
    document.addEventListener('paste', onModalPaste);
    modalCleanup = () => {
      editorOpen = false;
      document.removeEventListener('paste', onModalPaste);
    };

    document.querySelectorAll('#edKindBar .chip').forEach((b) => b.addEventListener('click', () => { kind = b.dataset.ek; renderForm(); }));
    $('edVault')?.addEventListener('change', (e) => { selectedVaultId = e.target.value; });
    $('btnEdGen')?.addEventListener('click', async () => {
      const r = await api('/api/generator', { mode: 'random', length: 22, includeSymbols: true });
      $('edPw').value = r.password;
    });
    $('btnEdPhrase')?.addEventListener('click', async () => {
      const r = await api('/api/generator', { mode: 'passphrase', wordCount: 4 });
      $('edPw').value = r.password;
    });
    $('btnAddCustomField')?.addEventListener('click', () => {
      const ftype = $('edNewFieldType').value;
      const meta = getFieldTypes().find((x) => x.id === ftype);
      customSections[0].fields.push({ id: crypto.randomUUID(), type: ftype, label: meta?.title || ftype, value: '', region: '', postal: '' });
      renderCustomFields();
    });
    $('btnEdSave').addEventListener('click', async () => {
      $('edErr').textContent = '';
      let devMeta = {
        provider: m.provider || '',
        endpoint: m.endpoint || '',
        envPrefix: m.envPrefix || '',
        expiresAt: m.expiresAt || '',
        scope: m.scope || '',
        host: m.host || '',
        port: m.port || '',
        sshPrivateKey: m.sshPrivateKey || '',
        sshPublicKey: m.sshPublicKey || '',
        jumpHost: m.jumpHost || '',
        dbEngine: m.dbEngine || '',
        databaseName: m.databaseName || '',
        sslMode: m.sslMode || '',
        noteFormat: m.noteFormat || ''
      };
      if (kind === 'login') {
        devMeta = {};
      } else if (kind === 'server') {
        const rawSrv = $('edSrvAddr')?.value || '';
        if (!isEdit || rawSrv.trim() !== initialServerAddr.trim()) {
          devMeta.serverEditorAddress = rawSrv;
        }
      } else if (kind === 'database') {
        const rawDb = $('edDbAddr')?.value || '';
        if (!isEdit || rawDb.trim() !== initialDatabaseAddr.trim()) {
          devMeta = databaseEditorMeta(devMeta, rawDb);
        }
      } else if (kind === 'secureNote') {
        devMeta.noteFormat = devMeta.noteFormat || 'text';
      }
      try {
        const savedDomains = kind === 'login' ? domainInputs.map((d) => d.trim()).filter(Boolean) : itemDomains(existing);
        const saved = await api('/api/items/save', {
          existingId: existing?.id || null,
          vaultId: $('edVault')?.value || selectedVaultId || null,
          itemKind: kind,
          title: readTitle().trim(),
          domain: savedDomains[0] || '',
          domains: savedDomains,
          username: $('edUser') ? readUser().trim() : readUser(),
          password: readPassword(),
          notes: readNotes().trim(),
          devMeta,
          // A field left unnamed takes the name of its type.
          sections: customSections.map((sec) => ({
            ...sec,
            fields: (sec.fields || []).map((f) => ({
              ...f,
              label: String(f.label || '').trim() || getFieldTypes().find((x) => x.id === f.type)?.title || f.type
            }))
          }))
        });
        closeModal();
        revealedExtraIds.clear();
        selectedAccountId = saved.id;
        showToast(t('app.savedEncrypted'));
        await refreshAll();
        const foundGroup = (groupsCache || []).find((g) => (g.accounts || []).some((a) => a.id === saved.id));
        if (foundGroup) {
          selectedGroupKey = foundGroup.domain;
          renderMiddleColumn();
          renderDetailColumn();
        }
      } catch (e) {
        $('edErr').textContent = e.message;
      }
    });
  };
  renderForm();
}

function openPairingModal() {
  if (!hasLocalRecords()) {
    openReceivePairing();
    return;
  }
  let fetched = null;
  showModal(t('sync.pairTabSend'), `
    <p style="font-size:13px;color:var(--sub)">在另一台设备上开启接收，在这里输入它的局域网 IP 和端口。请当面核对 6 组核对码。</p>
    <div class="row-gap">
      <input id="psHost" class="input mono" placeholder="192.168.1.20" />
      <input id="psPort" class="input mono" placeholder="端口" style="width:100px;flex:none" />
    </div>
    <button id="btnFetchOffer" class="btn secondary lg" style="margin-top:10px">${esc(t('sync.pairFetchOffer'))}</button>
    <div id="pairSendVerify" class="hidden" style="margin-top:12px">
      <div class="callout ok"><strong>确认两台设备的 6 组核对码完全一致</strong><div id="psFp" class="mono" style="font-size:17px;font-weight:800;margin-top:6px"></div></div>
      <label class="field-label" style="margin-top:10px">输入对端显示的 8 位配对数字码</label>
      <input id="psCode" class="input mono" placeholder="00000000" maxlength="8" inputmode="numeric" />
      <button id="btnConfirmPairSend" class="btn primary lg" style="margin-top:10px">${esc(t('sync.pairConfirmSend'))}</button>
    </div>
    <p id="psErr" class="err-text"></p>
  `);

  $('btnFetchOffer').addEventListener('click', async () => {
    $('psErr').textContent = '';
    try {
      const r = await api('/api/sync/pairing/fetch-offer', { host: $('psHost').value.trim(), port: Number($('psPort').value.trim()) });
      fetched = r.offer;
      $('psFp').textContent = r.fingerprint;
      $('pairSendVerify').classList.remove('hidden');
    } catch (e) { $('psErr').textContent = e.message; }
  });
  $('btnConfirmPairSend').addEventListener('click', async () => {
    if (!fetched) return;
    const code = ($('psCode')?.value || '').trim();
    if (!/^[0-9]{8}$/.test(code)) { $('psErr').textContent = '请输入对端显示的 8 位数字配对码'; return; }
    try {
      const r = await api('/api/sync/pairing/send', { host: $('psHost').value.trim(), port: Number($('psPort').value.trim()), offer: fetched, code });
      closeModal();
      showToast(`✓ 已与 ${r.peerName} 配对，可随时同步加密记录`);
      await refreshAll();
    } catch (e) { $('psErr').textContent = e.message; }
  });
}

function openReceivePairing() {
  showModal(t('auth.receivePairing'), `
    <p style="font-size:13px;color:var(--sub)">开启接收后，在存有记录的设备上输入本机 IP、端口和 8 位数字配对码，并核对 6 组核对码。</p>
    <div id="pairRecvStatus"></div>
    <button id="btnStartPairRecv" class="btn primary lg" style="margin-top:10px">${esc(t('sync.pairStartRecv'))}</button>
  `);
  $('btnStartPairRecv').addEventListener('click', async () => {
    try {
      const r = await api('/api/sync/pairing/start', {});
      $('pairRecvStatus').innerHTML = `
        <div class="callout ok" style="margin-top:10px">
          <strong>本机端口 ${r.port} · 仅可使用一次，3 分钟后失效</strong>
          <div style="font-size:12.5px;color:var(--sub);margin-top:6px">8 位配对数字码</div>
          <div class="mono" style="font-size:22px;font-weight:800;letter-spacing:2px;margin-top:2px">${esc(r.code || '')}</div>
          <div style="font-size:12.5px;color:var(--sub);margin-top:8px">6 组核对指纹</div>
          <div class="mono" style="font-size:15px;font-weight:700;margin-top:2px">${esc(r.fingerprint)}</div>
        </div>`;
      showToast(`已开启接收 (:${r.port})`);
    } catch (e) { showToast(e.message); }
  });
}

function openRecoveryModal() {
  let backupPath = null;
  showModal(t('backup.restore'), `
    <p class="detail-sub">${esc(t('backup.restoreHint'))}</p>
    <button id="btnRcFile" class="btn secondary lg" style="margin-top:10px;overflow-wrap:anywhere">${esc(t('backup.choose'))}</button>
    <label class="field-label" for="rcKit">${esc(t('backup.kit'))}</label>
    <textarea id="rcKit" class="input mono" rows="2" placeholder="KF1-XXXX-XXXX-..."></textarea>
    <label class="field-label" for="rcPw">${esc(t('backup.password'))}</label>
    <input id="rcPw" type="password" class="input" />
    <details id="rcOther" style="margin-top:12px">
      <summary>${esc(t('backup.noFile'))}</summary>
      <label class="field-label">恢复后的身份名称</label>
      <input id="rcName" class="input" value="恢复的个人库" />
      <label class="field-label">同步中心地址（用本机备份恢复时可留空）</label>
      <input id="rcHubUrl" class="input mono" placeholder="https://nas.home.arpa:8443" />
      <div class="grid-2" style="gap:8px">
        <div><label class="field-label">同步空间 ID</label><input id="rcSpace" class="input mono" placeholder="sp_..." /></div>
        <div><label class="field-label">设备令牌（不要填主密码）</label><input id="rcTok" class="input mono" placeholder="keyfold-dev-token" /></div>
      </div>
      <label class="field-label">或粘贴备份文件 root-key.kfwrap 的内容（Base64）</label>
      <textarea id="rcWrap" class="input mono" rows="2"></textarea>
    </details>
    <p id="rcErr" class="err-text"></p>
    <button id="btnRcSubmit" class="btn primary lg" style="margin-top:8px" disabled>${esc(t('backup.restore'))}</button>
  `);
  // The two sources are exclusive: opening the hub section means no file is used.
  const ready = () => { $('btnRcSubmit').disabled = !backupPath && !$('rcOther').open; };
  $('rcOther').addEventListener('toggle', () => {
    if ($('rcOther').open) {
      backupPath = null;
      $('btnRcFile').textContent = t('backup.choose');
    }
    ready();
  });
  $('btnRcFile').addEventListener('click', async () => {
    $('rcErr').textContent = '';
    try {
      const path = await api('/api/backup/choose', {});
      if (!path || !$('btnRcFile')) return;
      backupPath = path;
      $('rcOther').open = false;
      $('btnRcFile').textContent = path.split(/[\\/]/).pop();
      ready();
    } catch (e) { if ($('rcErr')) $('rcErr').textContent = e.message; }
  });
  $('btnRcSubmit').addEventListener('click', async () => {
    $('rcErr').textContent = '';
    $('btnRcSubmit').disabled = true;
    const emergencyKit = $('rcKit').value.trim();
    const masterPassword = $('rcPw').value;
    try {
      if (backupPath) {
        await api('/api/backup/restore', { path: backupPath, emergencyKit, masterPassword });
      } else {
        await api('/api/identities/recover', {
          displayName: $('rcName').value.trim(),
          glyph: 'shield',
          emergencyKit,
          masterPassword,
          endpointUrl: $('rcHubUrl').value.trim() || null,
          spaceId: $('rcSpace').value.trim() || null,
          authToken: $('rcTok').value.trim() || null,
          wrappedRootBase64: $('rcWrap').value.trim() || null
        });
      }
      const restored = backupPath ? t('backup.restored') : '保险库已恢复并解锁。';
      closeModal();
      showToast(restored);
      await refreshAll();
    } catch (e) {
      $('rcErr').textContent = e.message;
      ready();
    }
  });
}

function openChangePasswordModal() {
  showModal(t('auth.changePassword'), `
    <label class="field-label" for="cpOld">${esc(t('auth.currentPassword'))}</label>
    <input id="cpOld" type="password" class="input" autocomplete="current-password" />
    <label class="field-label" for="cpNew">${esc(t('auth.newPassword'))}</label>
    <input id="cpNew" type="password" class="input" autocomplete="new-password" aria-describedby="pwStrength" />
    ${newPasswordMeter()}
    <label class="field-label" for="cpNew2">${esc(t('auth.confirmPassword'))}</label>
    <input id="cpNew2" type="password" class="input" autocomplete="new-password" placeholder="${esc(t('auth.confirmPasswordPlaceholder'))}" />
    <p id="cpErr" class="err-text"></p>
    <button id="btnCpSave" class="btn primary lg" style="margin-top:8px">${esc(t('auth.changePassword'))}</button>
  `);
  bindNewPassword($('cpNew'), $('cpNew2'), $('btnCpSave'), $('cpErr'), () => state.activeProfile?.displayName || '');
  $('btnCpSave').addEventListener('click', async () => {
    if ($('cpNew').value !== $('cpNew2').value) { $('cpErr').textContent = t('auth.errPwMismatch'); return; }
    try {
      await api('/api/identities/change-password', { currentPassword: $('cpOld').value, newPassword: $('cpNew').value });
      closeModal();
      showToast(t('auth.passwordChanged'));
      await refreshAll();
    } catch (e) {
      if ($('cpErr')) $('cpErr').textContent = e.message; else showToast(e.message);
    }
  });
}

async function openEmergencyKitModal() {
  try {
    const r = await api('/api/identities/emergency-kit');
    showModal(t('auth.emergencyKit'), `
      <div class="kit-grid">${r.groups.map((g, i) => `<div class="kit-cell"><span>#${String(i + 1).padStart(2, '0')}</span><strong>${esc(g)}</strong></div>`).join('')}</div>
      <div class="code-box" style="margin-top:10px">${esc(r.emergencyKitString)}</div>
      <div class="row-gap" style="margin-top:12px">
        <button id="btnViewKitPdf" type="button" class="btn secondary" style="flex:1">${ico('docArrowDown')}${esc(t('kit.savePdf'))}</button>
        <button id="btnViewKitCopy" type="button" class="btn secondary" style="flex:1">${ico('copy')}${esc(t('kit.copySecret'))}</button>
      </div>
      <div id="viewKitPdfWarn" class="callout warn hidden" style="margin-top:10px">${esc(t('kit.pdfSavedWarn'))}</div>
      <div style="margin-top:12px">
        ${r.storedInVault
          ? `<span class="pill ok ico-label" style="gap:5px">${ico('shieldCheckFill')}${esc(t('kit.storedInVaultBadge'))}</span>`
          : `<button id="btnViewKitStore" type="button" class="btn primary sm">${ico('lockDoc')}${esc(t('kit.storeInVaultBtn'))}</button>`}
      </div>
      <div class="callout warn" style="margin-top:10px">${esc(t('auth.emergencyKitSub'))}</div>
    `);
    $('btnViewKitPdf')?.addEventListener('click', () => {
      downloadEmergencyKitPdf(r);
      $('viewKitPdfWarn')?.classList.remove('hidden');
      showToast(t('kit.pdfSavedToast'));
    });
    $('btnViewKitCopy')?.addEventListener('click', () => {
      copySensitive(r.emergencyKitString, t('kit.fieldSecretKey'));
    });
    $('btnViewKitStore')?.addEventListener('click', async () => {
      try {
        await saveEmergencyKitToVaultApi(r.profileName);
        showToast(t('kit.storedInVaultToast'));
        await refreshAll();
        await openEmergencyKitModal();
      } catch (e) { showToast(e.message); }
    });
  } catch (e) { showToast(e.message); }
}

function providerDescKey(id) {
  return {
    onepassword: 'migrate.provider.onepasswordDesc',
    apple_passwords: 'migrate.provider.appleDesc',
    cxf: 'migrate.provider.cxfDesc',
    chrome_edge: 'migrate.provider.chromeDesc',
    bitwarden: 'migrate.provider.bitwardenDesc',
    keepass: 'migrate.provider.keepassDesc'
  }[id] || 'migrate.comingSoonNotice';
}

function providerTitleKey(id, fallback) {
  const k = {
    onepassword: 'migrate.provider.onepassword',
    apple_passwords: 'migrate.provider.apple',
    cxf: 'migrate.provider.cxf',
    chrome_edge: 'migrate.provider.chrome',
    bitwarden: 'migrate.provider.bitwarden',
    keepass: 'migrate.provider.keepass'
  }[id];
  return k ? t(k) : fallback;
}

function retireMigrationSelection() {
  const previewId = migrationState.preview?.previewId || null;
  const selectionId = migrationState.selectionId;
  migrationState.previewSeq += 1;
  migrationState.preview = null;
  migrationState.localPath = '';
  if (migrationState.lastReport) migrationState.lastReport.canShredSourceFile = false;
  // Clear requests can complete out of order. Wait for all of this window's
  // earlier clears before requesting a new ticket for the same selection.
  const clear = api('/api/migration/clear-preview', {
    previewId, selectionId, selectionSeq: migrationState.previewSeq, sessionEpoch: lastSessionEpoch
  }).catch(() => {});
  const pending = Promise.all([migrationState.pendingClear, clear]);
  migrationState.pendingClear = pending;
  pending.then(() => {
    if (migrationState.pendingClear === pending) migrationState.pendingClear = null;
  });
}

function migrationCommitMessage(report) {
  const counts = {
    imported: report.importedCount,
    skipped: report.skippedCount, failed: report.failedCount
  };
  if (report.refreshFailed) return t('migrate.commitRefreshFailed', counts);
  if (!counts.failed) return t('migrate.commitSuccess', counts);
  return t(counts.imported || counts.skipped
    ? 'migrate.commitPartial' : 'migrate.commitFailed', counts);
}

async function renderMigrationCenter(det) {
  if (nav !== 'migration' || !state?.isUnlocked) return;
  if (!migrationState.providersData) {
    try {
      migrationState.providersData = await api('/api/migration/providers');
    } catch {
      migrationState.providersData = { providers: [], opCli: { installed: false } };
    }
  }
  // The detail column may have been reused while loading providers.
  if (nav !== 'migration' || !state?.isUnlocked) return;
  const providers = migrationState.providersData.providers || [];
  const opCli = migrationState.providersData.opCli || { installed: false };
  const selected = migrationState.selectedProvider || 'onepassword';
  const isAvailable = (providers.find((p) => p.id === selected)?.status || 'available') === 'available';
  const prev = migrationState.preview;
  const single = migrationState.vaultMode === 'single';
  const targetVaultId = migrationState.targetVaultId || defaultVaultId();
  // A duplicate badge belongs to one preview, destination and vault snapshot.
  // Source-vault flags from the original preview expire along with that snapshot.
  const destination = single ? targetVaultId : null;
  const generation = state.contentGeneration;
  if (prev && !single && prev.contentGeneration === generation) {
    prev.duplicateView = null;
  } else if (prev && (prev.duplicateView?.id !== destination || prev.duplicateView.generation !== generation)) {
    const target = { id: destination, generation, flags: [] };
    prev.duplicateView = target;
    api('/api/migration/duplicate-flags', {
      previewId: prev.previewId, sessionEpoch: prev.sessionEpoch, targetVaultId: destination
    }).then(flags => {
      if (migrationState.preview !== prev || prev.duplicateView !== target || !state?.isUnlocked ||
          lastSessionEpoch !== prev.sessionEpoch || state.contentGeneration !== generation || !Array.isArray(flags)) return;
      target.flags = flags;
      if (nav !== 'migration') return;
      det.querySelectorAll('[data-mig-duplicate]').forEach(badge => {
        badge.hidden = !flags[badge.dataset.migDuplicate];
      });
    }).catch(() => {
      if (prev.duplicateView === target) prev.duplicateView = null;
    });
  }

  det.innerHTML = `
    <div class="detail-wrap">
      ${settingsTitle('settings.migration', t('migrate.subtitle'))}

      <div class="card">
        <div class="row-label" style="margin-bottom:10px">${esc(t('migrate.sourcesTitle'))}</div>
        <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:10px">
          ${providers.map((p) => {
            const active = p.id === selected;
            const ready = p.status === 'available';
            return `
              <button class="card" data-mig-provider="${esc(p.id)}" style="text-align:left;cursor:pointer;padding:12px;border:1.5px solid ${active ? 'var(--action)' : 'var(--line)'};background:${active ? 'var(--tint)' : 'var(--card)'};opacity:${ready ? '1' : '0.78'}">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:6px">
                  <strong style="font-size:14px">${esc(providerTitleKey(p.id, p.displayName))}</strong>
                  <span class="pill ${ready ? 'ok' : ''}">${esc(ready ? t('migrate.statusAvailable') : t('migrate.statusComingSoon'))}</span>
                </div>
                <div style="font-size:12px;color:var(--sub);margin-top:6px;line-height:1.45">${esc(t(providerDescKey(p.id)))}</div>
              </button>`;
          }).join('')}
        </div>
      </div>

      ${!isAvailable ? `
        <div class="callout neutral">
          <strong>${esc(t('migrate.statusComingSoon'))}</strong><br/>
          ${esc(t('migrate.comingSoonNotice'))}
        </div>
      ` : `
        <div class="card" style="display:flex;flex-direction:column;gap:14px">
          <div style="display:flex;gap:8px;flex-wrap:wrap">
            <button id="btnMigTabFile" class="btn ${migrationState.tab === 'file' ? 'primary' : 'secondary'} sm">${esc(t('migrate.tabFile'))}</button>
            <button id="btnMigTabCli" class="btn ${migrationState.tab === 'cli' ? 'primary' : 'secondary'} sm">${esc(t('migrate.tabCli'))}</button>
          </div>

          ${migrationState.tab === 'file' ? `
            <div class="callout neutral" style="font-size:12.5px;line-height:1.6">
              <strong>${esc(t('migrate.guideTitle'))}</strong><br/>
              ${esc(t('migrate.guideStep1'))}<br/>
              ${esc(t('migrate.guideStep2'))}<br/>
              ${esc(t('migrate.guideStep3'))}
            </div>

            <div id="migDropZone" style="border:2px dashed var(--brand);border-radius:16px;padding:24px;text-align:center;background:var(--wash);cursor:pointer">
              <div style="margin-bottom:6px">${ico('importTray', { cls: 'empty-ico' })}</div>
              <div style="font-weight:700;font-size:14.5px">${esc(t('migrate.dropTitle'))}</div>
              <div style="font-size:12.5px;color:var(--sub);margin-top:4px">${esc(t('migrate.dropSub'))}</div>
              <button id="btnMigChooseFile" class="btn primary sm" style="margin-top:12px">${esc(t('migrate.chooseFile'))}</button>
            </div>

            <div style="display:flex;gap:8px;align-items:center">
              <input id="migLocalPath" class="input mono" placeholder="如需导入后删除文件，请粘贴文件的完整路径" value="${esc(migrationState.localPath)}" />
              <button id="btnMigReadLocalPath" class="btn secondary sm" style="flex:none">从路径读取</button>
            </div>
          ` : `
            <div style="display:flex;flex-direction:column;gap:10px">
              <strong style="font-size:15px">${esc(t('migrate.cliTitle'))}</strong>
              <p style="margin:0;color:var(--sub);font-size:13px;line-height:1.55">${esc(t('migrate.cliDesc'))}</p>
              <div class="callout ${opCli.installed ? 'ok' : 'neutral'}" style="font-size:12.5px">
                ${opCli.installed
                  ? esc(t('migrate.cliDetected', { path: `${opCli.binaryPath} (v${opCli.version || ''})` }))
                  : esc(t('migrate.cliNotFound'))}
              </div>
              <div>
                <button id="btnMigRunOpCli" class="btn primary" ${migrationState.busy ? 'disabled' : ''}>
                  ${esc(migrationState.busy ? t('migrate.cliRunning') : t('migrate.cliRunBtn'))}
                </button>
              </div>
            </div>
          `}
        </div>
      `}

      <div class="card" style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap">
        <div>
          <strong style="font-size:14.5px">${esc(t('migrate.exportCxfBtn'))}</strong>
          <div style="font-size:12.5px;color:var(--sub);margin-top:3px">${esc(t('migrate.exportCxfSub'))}</div>
        </div>
        <button id="btnMigExportCxf" class="btn secondary sm">${esc(t('migrate.exportCxfFileBtn'))}</button>
      </div>

      ${prev ? `
        <div class="card" style="display:flex;flex-direction:column;gap:12px;border:1.5px solid var(--action)">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
            <div>
              <strong style="font-size:16px">${esc(t('migrate.previewTitle'))}</strong>
              <div style="font-size:12.5px;color:var(--sub);margin-top:3px">
                ${esc(t('migrate.previewFormat', { format: prev.detectedFormat, count: prev.summary.totalItems }))}
              </div>
            </div>
            <button id="btnMigClear" class="btn secondary sm">${esc(t('migrate.clearPreview'))}</button>
          </div>

          <div style="display:flex;gap:8px;flex-wrap:wrap">
            ${(prev.summary.passkeyCount || 0) > 0 ? `<span class="pill ok">${esc(t('migrate.previewPasskey', { count: prev.summary.passkeyCount }))}</span>` : ''}
            <span class="pill ico-label" style="gap:5px">${ico('globe')}${esc(t('kind.loginShort'))}: ${prev.summary.loginCount}</span>
            <span class="pill ico-label" style="gap:5px">${ico('keyH')}${esc(t('kind.apiCredentialShort'))}: ${prev.summary.apiCredentialCount}</span>
            <span class="pill ico-label" style="gap:5px">${ico('terminal')}${esc(t('kind.serverShort'))}: ${prev.summary.serverCount}</span>
            <span class="pill ico-label" style="gap:5px">${ico('cylinder')}${esc(t('kind.databaseShort'))}: ${prev.summary.databaseCount}</span>
            <span class="pill ico-label" style="gap:5px">${ico('docText')}${esc(t('kind.secureNoteShort'))}: ${prev.summary.secureNoteCount}</span>
            <span class="pill ok ico-label" style="gap:5px">${ico('timer')}${esc(t('migrate.previewTotp', { count: prev.summary.totpCount }))}</span>
            ${prev.summary.skippedCount > 0 ? `<span class="pill">${esc(t('migrate.previewSkipped', { count: prev.summary.skippedCount }))}</span>` : ''}
          </div>
          ${(prev.summary.warnings || []).length > 0 ? `
            <div class="callout warn" style="font-size:12px;line-height:1.5">
              ${migrationWarningsHtml(prev.summary.warnings)}
            </div>` : ''}

          <div style="max-height:220px;overflow:auto;border:1px solid var(--line);border-radius:12px;padding:6px">
            ${(prev.items || []).slice(0, 60).map((it, index) => `
              <div style="display:flex;justify-content:space-between;align-items:center;padding:7px 10px;border-bottom:1px solid var(--line);gap:10px;font-size:12.5px">
                <div style="min-width:0;flex:1">
                  <strong>${esc(it.title || t('migrate.untitledItem'))}</strong>
                  <span style="color:var(--sub);margin-left:8px">${esc(itemDomains(it).join(', ') || it.devMeta?.host || it.username || '')}</span>
                </div>
                <div style="display:flex;gap:6px;align-items:center;flex:none">
                  ${it.totpSecret ? `<span class="pill ok">${esc(t('otp.code'))}</span>` : ''}
                  <span class="pill" data-mig-duplicate="${index}" ${(prev.duplicateView ? prev.duplicateView.flags[index] : it.isDuplicate) ? '' : 'hidden'}>DUP</span>
                  <span class="pill">${esc(kindMeta(it.itemKind).short)}</span>
                </div>
              </div>
            `).join('')}
          </div>

          <div style="display:flex;gap:12px;align-items:center;flex-wrap:wrap">
            <label style="font-size:13px;font-weight:600">${esc(t('migrate.dedupLabel'))}:</label>
            <select id="migDedupSelect" class="input" style="max-width:260px">
              <option value="skip" ${migrationState.dedupPolicy === 'skip' ? 'selected' : ''}>${esc(t('migrate.dedupSkip'))}</option>
              <option value="keep_both" ${migrationState.dedupPolicy === 'keep_both' ? 'selected' : ''}>${esc(t('migrate.dedupKeepBoth'))}</option>
            </select>
          </div>

          ${(prev.summary.vaultNames || []).length > 0 ? `
            <div class="callout neutral" style="font-size:12.5px">
              <span class="ico-label">${ico('squareStack')}${esc(t('migrate.sourceVaultsDetected', { vaults: prev.summary.vaultNames.join(' · ') }))}</span>
            </div>` : ''}

          <div style="display:flex;gap:12px;align-items:center;flex-wrap:wrap">
            <label style="font-size:13px;font-weight:600">${esc(t('migrate.vaultModeLabel'))}:</label>
            <select id="migVaultModeSelect" class="input" style="max-width:280px">
              <option value="preserve" ${migrationState.vaultMode === 'preserve' ? 'selected' : ''}>${esc(t('migrate.vaultModePreserve'))}</option>
              <option value="single" ${migrationState.vaultMode === 'single' ? 'selected' : ''}>${esc(t('migrate.vaultModeSingle'))}</option>
            </select>
            ${migrationState.vaultMode === 'single' ? `
              <select id="migTargetVaultSelect" class="input" style="max-width:220px">
                ${(state.vaults || []).map((v) => {
                  const chosen = migrationState.targetVaultId || defaultVaultId();
                  return `<option value="${esc(v.id)}" ${v.id === chosen ? 'selected' : ''}>${esc(v.name)}</option>`;
                }).join('')}
              </select>` : ''}
          </div>

          <div>
            <button id="btnMigCommit" class="btn primary" ${migrationState.busy || (prev.items || []).length === 0 ? 'disabled' : ''}>
              ${esc(migrationState.busy ? t('migrate.committing') : t('migrate.commitBtn', { count: (prev.items || []).length }))}
            </button>
          </div>
        </div>
      ` : ''}

      ${migrationState.lastReport ? `
        <div class="callout ${migrationState.lastReport.refreshFailed || migrationState.lastReport.failedCount > 0 ? 'warn' : 'ok'}">
          <strong>${esc(migrationCommitMessage(migrationState.lastReport))}</strong>
          ${(migrationState.lastReport.errors || []).length > 0 ? `<div style="margin-top:6px;font-size:12px">${migrationState.lastReport.errors.map((e) => `<div>• ${esc(e)}</div>`).join('')}</div>` : ''}
          ${(migrationState.lastReport.warnings || []).length > 0 ? `<div style="margin-top:6px;font-size:12px">${migrationWarningsHtml(migrationState.lastReport.warnings)}</div>` : ''}
          ${migrationState.lastReport.shreddedSourceFile ? `<div style="margin-top:8px;font-size:12.5px">✓ ${esc(t('migrate.shredSuccess'))}</div>` : (migrationState.lastReport.canShredSourceFile && migrationState.lastReport.shredToken ? `<div style="margin-top:10px"><button id="btnMigShredSource" class="btn danger sm" ${migrationState.shredding ? 'disabled' : ''}>${esc(t('migrate.shredManualBtn'))}</button></div>` : '')}
        </div>
      ` : ''}
    </div>
  `;

  det.querySelectorAll('[data-mig-provider]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (migrationState.busy || migrationState.shredding) return;
      migrationState.selectedProvider = btn.getAttribute('data-mig-provider');
      retireMigrationSelection();
      renderMigrationCenter(det);
    });
  });

  $('btnMigTabFile')?.addEventListener('click', () => {
    migrationState.tab = 'file';
    renderMigrationCenter(det);
  });
  $('btnMigTabCli')?.addEventListener('click', () => {
    migrationState.tab = 'cli';
    renderMigrationCenter(det);
  });

  // Detach the displayed preview before opening a picker or waiting for I/O.
  // The same request revokes its stored ID, including on cancellation or error.
  const beginPreview = () => {
    const reqSeq = ++migrationState.previewSeq;
    const reqEpoch = lastSessionEpoch;
    // One id per document, shared by the picker, local path and op requests.
    migrationState.selectionId ??= crypto.randomUUID();
    const selection = { sessionEpoch: reqEpoch, selectionId: migrationState.selectionId, selectionSeq: reqSeq,
      defaultItemTitle: t('migrate.untitledItem'), replacesPreviewId: migrationState.preview?.previewId ?? null };
    migrationState.preview = null;
    migrationState.localPath = '';
    if (migrationState.lastReport) migrationState.lastReport.canShredSourceFile = false;
    renderMigrationCenter(det);
    const request = async (path, params = {}) => {
      if (migrationState.pendingClear) await migrationState.pendingClear;
      if (reqSeq !== migrationState.previewSeq || lastSessionEpoch !== reqEpoch || !state?.isUnlocked) return;
      return api(path, { ...params, ...selection });
    };
    return { reqSeq, reqEpoch, request };
  };

  const pickNativeMigrationFile = async () => {
    if (migrationState.busy || migrationState.shredding) return;
    const { reqSeq, reqEpoch, request } = beginPreview();
    try {
      const res = await request('/api/migration/pick-and-preview-file', {
        providerId: migrationState.selectedProvider
      });
      if (reqSeq !== migrationState.previewSeq || lastSessionEpoch !== reqEpoch || !state?.isUnlocked) return;
      if (res?.cancelled) {
        renderMigrationCenter(det);
        return;
      }
      migrationState.lastReport = null;
      migrationState.localPath = res?.localPath || '';
      migrationState.preview = res;
      renderMigrationCenter(det);
    } catch (e) {
      if (reqSeq === migrationState.previewSeq && lastSessionEpoch === reqEpoch) {
        showToast(e.message);
        renderMigrationCenter(det);
      }
    }
  };

  $('btnMigChooseFile')?.addEventListener('click', (e) => {
    e.stopPropagation();
    pickNativeMigrationFile();
  });
  $('migDropZone')?.addEventListener('click', () => pickNativeMigrationFile());
  $('migDropZone')?.addEventListener('dragover', (e) => {
    e.preventDefault();
    $('migDropZone').style.background = 'var(--tint)';
  });
  $('migDropZone')?.addEventListener('dragleave', () => {
    $('migDropZone').style.background = 'var(--wash)';
  });
  $('migDropZone')?.addEventListener('drop', (e) => {
    e.preventDefault();
    $('migDropZone').style.background = 'var(--wash)';
    // Never read dropped migration files into WebView JS memory (`F177`); open the native OS
    // file picker so Rust reads the file directly off disk.
    pickNativeMigrationFile();
  });

  $('migLocalPath')?.addEventListener('input', e => { migrationState.localPath = e.target.value; });
  $('btnMigReadLocalPath')?.addEventListener('click', async () => {
    if (migrationState.busy || migrationState.shredding) return;
    const lp = ($('migLocalPath')?.value || '').trim();
    if (!lp) return;
    const { reqSeq, reqEpoch, request } = beginPreview();
    try {
      const preview = await request('/api/migration/preview-file', {
        providerId: migrationState.selectedProvider,
        localPath: lp
      });
      if (reqSeq !== migrationState.previewSeq || lastSessionEpoch !== reqEpoch || !state?.isUnlocked) return;
      migrationState.localPath = lp;
      migrationState.lastReport = null;
      migrationState.preview = preview;
      renderMigrationCenter(det);
    } catch (e) {
      if (reqSeq === migrationState.previewSeq && lastSessionEpoch === reqEpoch) {
        showToast(e.message);
        renderMigrationCenter(det);
      }
    }
  });

  $('btnMigRunOpCli')?.addEventListener('click', async () => {
    if (migrationState.busy || migrationState.shredding) return;
    migrationState.busy = true;
    migrationState.lastReport = null;
    const { reqSeq, reqEpoch, request } = beginPreview();
    try {
      const preview = await request('/api/migration/preview-op-cli');
      if (reqSeq !== migrationState.previewSeq || lastSessionEpoch !== reqEpoch || !state?.isUnlocked) return;
      migrationState.preview = preview;
    } catch (e) {
      if (reqSeq === migrationState.previewSeq && lastSessionEpoch === reqEpoch) showToast(e.message);
    } finally {
      if (reqSeq === migrationState.previewSeq) {
        migrationState.busy = false;
        renderMigrationCenter(det);
      }
    }
  });

  $('migDedupSelect')?.addEventListener('change', (e) => {
    migrationState.dedupPolicy = e.target.value;
  });
  $('migVaultModeSelect')?.addEventListener('change', (e) => {
    migrationState.vaultMode = e.target.value;
    if (migrationState.vaultMode === 'single' && !migrationState.targetVaultId) {
      migrationState.targetVaultId = defaultVaultId();
    }
    renderMigrationCenter(det);
  });
  $('migTargetVaultSelect')?.addEventListener('change', (e) => {
    migrationState.targetVaultId = e.target.value;
    renderMigrationCenter(det);
  });
  $('btnMigShredSource')?.addEventListener('click', () => {
    const targetReport = migrationState.lastReport;
    const shredSeq = migrationState.previewSeq;
    const shredToken = targetReport?.shredToken || '';
    if (migrationState.shredding || !targetReport?.canShredSourceFile || !shredToken) return;
    const shredEpoch = lastSessionEpoch;
    showModal(
      t('migrate.shredConfirmTitle'),
      `<div style="font-size:13.5px;line-height:1.55;color:var(--sub);margin-bottom:14px;">${esc(t('migrate.shredConfirmBody'))}</div>
       <div style="display:flex;gap:10px;justify-content:flex-end;">
         <button class="btn secondary" id="btnCancelMigShred">${esc(t('app.cancel'))}</button>
         <button class="btn danger" id="btnConfirmMigShred">${esc(t('migrate.shredConfirmAction'))}</button>
       </div>`
    );
    $('btnCancelMigShred')?.addEventListener('click', closeModal);
    $('btnConfirmMigShred')?.addEventListener('click', async () => {
      closeModal();
      if (
        migrationState.shredding ||
        migrationState.busy ||
        lastSessionEpoch !== shredEpoch ||
        !state?.isUnlocked ||
        migrationState.lastReport !== targetReport ||
        migrationState.previewSeq !== shredSeq ||
        !targetReport?.canShredSourceFile ||
        !shredToken
      ) {
        return;
      }
      migrationState.shredding = true;
      renderMigrationCenter(det);
      try {
        const res = await api('/api/migration/shred-source', {
          sessionEpoch: shredEpoch,
          confirmed: true,
          shredToken
        });
        if (
          lastSessionEpoch !== shredEpoch ||
          !state?.isUnlocked ||
          migrationState.lastReport !== targetReport ||
          migrationState.previewSeq !== shredSeq
        ) {
          return;
        }
        if (res?.shredded) {
          targetReport.shreddedSourceFile = true;
          targetReport.canShredSourceFile = false;
          migrationState.localPath = '';
          showToast(t('migrate.shredSuccess'));
        }
      } catch (e) {
        if (
          lastSessionEpoch === shredEpoch &&
          migrationState.lastReport === targetReport &&
          migrationState.previewSeq === shredSeq
        ) {
          targetReport.canShredSourceFile = false;
          showToast(e.message || t('migrate.shredFailed'));
        }
      } finally {
        migrationState.shredding = false;
        if (lastSessionEpoch === shredEpoch) renderMigrationCenter(det);
      }
    });
  });
  $('btnMigClear')?.addEventListener('click', () => {
    if (migrationState.busy || migrationState.shredding) return;
    retireMigrationSelection();
    renderMigrationCenter(det);
  });
  $('btnMigExportCxf')?.addEventListener('click', () => {
    const exportEpoch = lastSessionEpoch;
    showModal(
      t('migrate.exportCxfWarnTitle'),
      `<div style="font-size:13.5px;line-height:1.55;color:var(--sub);margin-bottom:12px;">${esc(t('migrate.exportCxfWarnBody'))}</div>
       <input id="cxfExportTargetPath" class="input mono" style="margin-bottom:14px;" placeholder="${esc(t('migrate.exportCxfTargetPlaceholder'))}" />
       <div style="display:flex;gap:10px;justify-content:flex-end;">
         <button class="btn secondary" id="btnCancelCxfExport">${esc(t('app.cancel'))}</button>
         <button class="btn danger" id="btnConfirmCxfExport">${esc(t('migrate.exportCxfConfirm'))}</button>
       </div>`
    );
    $('btnCancelCxfExport')?.addEventListener('click', closeModal);
    $('btnConfirmCxfExport')?.addEventListener('click', async () => {
      const targetPath = ($('cxfExportTargetPath')?.value || '').trim() || null;
      closeModal();
      if (lastSessionEpoch !== exportEpoch || !state?.isUnlocked) return;
      try {
        // Native Rust writes directly to the chosen file path; plaintext private keys never enter WebView JS.
        const res = await api('/api/migration/export-cxf', {
          sessionEpoch: exportEpoch,
          confirmed: true,
          targetPath
        });
        if (lastSessionEpoch !== exportEpoch || !state?.isUnlocked) return;
        if (res?.exported) {
          showToast(`✓ ${res.filename || 'keyfold-export.cxf'}`);
        }
      } catch (e) {
        if (lastSessionEpoch === exportEpoch) showToast(e.message);
      }
    });
  });
  $('btnMigCommit')?.addEventListener('click', async () => {
    if (migrationState.busy || migrationState.shredding || !migrationState.preview) return;
    const commitSeq = ++migrationState.previewSeq;
    const reqEpoch = lastSessionEpoch;
    migrationState.busy = true;
    localImportSeq = commitSeq;
    syncImportOverlay();
    renderMigrationCenter(det);
    try {
      const prev = migrationState.preview;
      const report = await api('/api/migration/commit', {
        previewId: prev.previewId || null,
        sessionEpoch: prev.sessionEpoch ?? state?.sessionEpoch ?? null,
        dedupPolicy: migrationState.dedupPolicy,
        vaultMode: migrationState.vaultMode,
        targetVaultId: migrationState.vaultMode === 'single' ? (migrationState.targetVaultId || defaultVaultId()) : null
      });
      if (lastSessionEpoch !== reqEpoch || !state?.isUnlocked) return;
      // A commit that stopped early still reports what it stored. The reason it stopped
      // leads the error lines, and the preview is gone either way: it cannot be retried.
      migrationState.lastReport = {
        ...report,
        shreddedSourceFile: false,
        errors: (report.aborted ? [report.aborted, ...(report.errors || [])] : report.errors || []).map(
          localizeMergeError
        ),
        warnings: Array.isArray(prev.summary?.warnings) ? prev.summary.warnings : []
      };
      migrationState.preview = null;
      showToast(migrationCommitMessage(report));
      await refreshAll();
    } catch (e) {
      if (lastSessionEpoch === reqEpoch) showToast(e.message);
    } finally {
      // A late response must not release a newer commit or another window's hold.
      if (localImportSeq === commitSeq) {
        localImportSeq = null;
        syncImportOverlay();
      }
      if (commitSeq === migrationState.previewSeq) {
        migrationState.busy = false;
        renderMigrationCenter(det);
      }
    }
  });
}

// While an import is being committed the vault takes no other write, so the whole window is
// covered instead of letting each button fail on its own. Locking stays possible (the button
// on the cover, or the configured lock shortcut) and ends the import.
function importOverlayShown() {
  const el = $('importOverlay');
  return !!el && !el.classList.contains('hidden');
}

function syncImportOverlay() {
  setImportOverlay(!!state?.isUnlocked && (localImportSeq !== null || !!state.isImportInProgress));
}

function setImportOverlay(on) {
  const el = $('importOverlay');
  if (!el) return;
  const takeFocus = on && !importOverlayShown();
  if (takeFocus) stopRecordingShortcut();
  el.classList.toggle('hidden', !on);
  $('workspace').inert = on;
  $('modalBackdrop').inert = on;
  if (takeFocus) el.focus();
}

async function doLock() {
  await api('/api/identities/lock', {});
  clearLockedWorkspace();
  showToast(t('auth.lockedToast'));
  await refreshAll();
}

function clearLockedWorkspace() {
  lockGeneration++;
  closeSettings();
  lastSettingsPage = 'syncCenter';
  closeModal();
  $('modalBody').replaceChildren();
  clearSensitiveUiState();
  $('workspace').classList.toggle('hidden', true);
  state = null;
  lastSessionEpoch = null;
}

// MARK: - Desktop settings
let appearance = 'system';
let preferenceWrite = Promise.resolve();

function applyAppearance() {
  const dark = appearance === 'dark' || (appearance === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches);
  document.body.classList.toggle('dark', dark);
  document.body.style.colorScheme = dark ? 'dark' : 'light';
}

function savePreferences() {
  const prefs = { language: window.KeyfoldI18n.getPreference(), appearance };
  // A fast series of changes must reach disk in the same order.
  preferenceWrite = preferenceWrite.then(() => api('/api/preferences', prefs)).catch(() => {
    showToast(t('settings.failed'));
  });
}

const settingsGroups = [
  ['settings.preferences', [
    ['general', 'settings.general', 'settings.generalHint', 'sliders'],
    ['shortcuts', 'shortcut.title', 'desktop.keysHint', 'keyboard'],
    ['autofill', 'autofill.fillPassword', 'desktop.winFillHint', 'key']
  ]],
  ['settings.syncSecurity', [
    ['syncCenter', 'win.navSyncCenter', 'desktop.syncHint', 'sync'],
    ['identitySecurity', 'win.navSecurity', 'desktop.securityHint', 'shieldCheck']
  ]],
  ['desktop.integrations', [
    ['chromeBridge', 'win.navChromeBridge', 'desktop.browserHint', 'puzzle'],
    ['cliAgent', 'cli.navTitle', 'desktop.cliHint', 'terminal'],
    ['migration', 'migrate.navTitle', 'desktop.migrationHint', 'importTray']
  ]]
];
let lastSettingsPage = 'syncCenter';

function isSettingsPage(page = nav, unlocked = state?.isUnlocked) {
  return settingsGroups.some(([, pages], index) =>
    (index === 0 || unlocked) && pages.some(([key]) => key === page));
}

function openSettings() {
  if (isSettingsPage()) return;
  selectSettingsPage(state?.isUnlocked ? lastSettingsPage : 'general');
}

function selectSettingsPage(page) {
  if (!state || !isSettingsPage(page) || importOverlayShown() || !$('modalBackdrop').classList.contains('hidden')) return;
  if (page === nav) return;
  stopRecordingShortcut();
  resetDetailRevealState();
  nav = page;
  if (state.isUnlocked) lastSettingsPage = page;
  $('detailColumn').scrollTop = 0;
  render();
  if (page === 'chromeBridge') refreshAll();
}

function closeSettings() {
  stopRecordingShortcut();
  if (isSettingsPage(nav, true)) nav = 'all';
}

function renderSettingsList(mid) {
  const focused = document.activeElement?.dataset?.settingsPage;
  const groups = state.isUnlocked ? settingsGroups : settingsGroups.slice(0, 1);
  const row = ([key, title, hint, icon]) => `
    <button type="button" class="settings-category" data-settings-page="${key}" ${key === nav ? 'aria-current="page"' : ''}>
      <span class="settings-icon">${ico(icon)}</span>
      <span><strong>${esc(t(title))}</strong><small>${esc(t(hint))}</small></span>
      ${key === nav ? ico('chevronRight') : ''}
    </button>`;
  mid.innerHTML = `<nav class="settings-list" aria-label="${esc(t('settings.title'))}">
    ${state.isUnlocked ? '' : `<button class="btn link" id="backToUnlock">${ico('chevronLeft')}${esc(t('app.back'))}</button>`}
    <h1>${esc(t('settings.title'))}</h1>
    ${groups.map(([title, pages]) => `<section><h2>${esc(t(title))}</h2>${pages.map(row).join('')}</section>`).join('')}
  </nav>`;
  $('backToUnlock')?.addEventListener('click', () => { closeSettings(); render(); });
  const selected = mid.querySelector('[aria-current="page"]');
  if (focused) selected?.focus({ preventScroll: true });
  selected?.scrollIntoView({ block: 'nearest' });
}

function settingsTitle(title, subtitle, action = '') {
  return `<header><div class="row-between"><h1 class="detail-title">${esc(t(title))}</h1>${action}</div>
    <p class="detail-sub">${esc(subtitle)}</p></header>`;
}

function settingsGroup(title, content) {
  return `<section class="settings-group"><h2>${esc(t(title))}</h2><div class="card tight">${content}</div></section>`;
}

function settingLabel(icon, title, hint = '', attention = false) {
  return `<span class="settings-icon">${ico(icon)}</span>
    <span class="setting-label"><strong>${esc(t(title))}</strong>${hint ? `<small${attention ? ' style="color:var(--pending)"' : ''}>${esc(hint)}</small>` : ''}</span>`;
}

function settingLink(icon, title, attrs, value = '', hint = '', attention = false) {
  return `<button type="button" class="setting-row" ${attrs}>${settingLabel(icon, title, hint, attention)}
    <span class="setting-value">${esc(value)}${ico('chevronRight')}</span></button>`;
}

function keycaps(keys) {
  return `<span class="settings-keys">${keys.map(key => `<kbd>${esc(key)}</kbd>`).join('')}</span>`;
}

function fixedSettingsKey() {
  return `<div class="setting-row">${settingLabel('gear', 'shortcut.settings')}${keycaps(['Ctrl', ','])}</div>`;
}

function renderGeneral(det) {
  const theme = (value, label) => `<label>
    <input type="radio" name="appearance" value="${value}" ${appearance === value ? 'checked' : ''}>
    <span><span class="theme-preview ${value}"><i></i><i></i></span>${esc(t(label))}</span>
  </label>`;
  det.innerHTML = `<div class="detail-wrap">
    ${settingsTitle('settings.general', t('desktop.generalIntro'))}
    ${settingsGroup('settings.appearance', `<div class="appearance-options">
      ${theme('system', 'lang.system')}${theme('light', 'settings.light')}${theme('dark', 'settings.dark')}
    </div>`)}
    ${settingsGroup('lang.label', `<label class="setting-row">${settingLabel('globe', 'desktop.language')}
      <select class="kf-lang-select" id="settingsLanguage"></select></label>`)}
    ${settingsGroup('shortcut.title', fixedSettingsKey() +
      settingLink('keyboard', 'shortcut.title', 'data-settings-page="shortcuts"', t('desktop.manageKeys')))}
    <div id="updateSettings"></div>
  </div>`;
  renderUpdates();
  window.KeyfoldI18n.applyDom(det);
  $('settingsLanguage').onchange = e => window.KeyfoldI18n.setLocale(e.target.value);
  det.querySelectorAll('input[name="appearance"]').forEach(option => {
    option.onchange = () => {
      appearance = option.value;
      applyAppearance();
      savePreferences();
    };
  });
}

// MARK: - Software update
const DOWNLOAD_PAGE = 'https://1password-byebye.github.io/keyfold/';
let updates = null;
let updatePoll;

async function refreshUpdates(path = '/api/update', body = null) {
  clearTimeout(updatePoll);
  try {
    updates = await api(path, body);
  } catch (e) {
    if (body !== null) showToast(e.message);
  }
  renderUpdates();
  if (['checking', 'downloading'].includes(updates?.job)) updatePoll = setTimeout(refreshUpdates, 500);
}

function updateSummary() {
  const { offer, job, ready, error, received, checkedAt, supported } = updates;
  const button = (action, label, primary) =>
    `<button type="button" class="btn sm ${primary ? 'primary' : 'secondary'}" data-update="${action}">${esc(t(label))}</button>`;
  if (!supported) return { hint: t('update.devBuild') };
  if (job === 'checking') return { hint: t('update.checking') };
  if (job === 'downloading') {
    return {
      title: t('update.downloading', { version: offer.version }),
      hint: `${Math.floor(received / offer.size * 100)}%`,
      progress: `<progress max="${offer.size}" value="${received}"></progress>`
    };
  }
  if (offer) {
    return {
      title: t(ready ? 'update.ready' : 'update.available', { version: offer.version }),
      hint: error ? t(error) : ready ? t('update.restartHint') :
        `${t('update.current', { version: updates.version })} · ${(offer.size / 1e6).toFixed(1)} MB`,
      action: ready ? button('restart', 'update.restart', true) : button('download', 'update.download', true)
    };
  }
  const checked = checkedAt && new Date(checkedAt * 1000).toLocaleString(window.KeyfoldI18n.getLocale(), { dateStyle: 'medium', timeStyle: 'short' });
  return {
    hint: error ? t(error) : checked ? `${t('update.latest')} · ${t('update.lastChecked', { date: checked })}` : '',
    action: button('check', 'update.check')
  };
}

function renderUpdates() {
  const side = $('sideUpdate');
  side.classList.toggle('hidden', !updates?.offer);
  if (updates?.offer) $('sideUpdateText').textContent = t('update.available', { version: updates.offer.version });
  const box = $('updateSettings');
  if (!box || !updates) return;
  const { title, hint, progress = '', action = '' } = updateSummary();
  const { offer, error, supported } = updates;
  const usesHub = (state?.profiles || []).some(profile => profile.synologyHub);
  const link = (label, href) => `<a class="setting-row" href="${esc(href)}" target="_blank" rel="noopener noreferrer">
    ${settingLabel('globe', label)}<span class="setting-value">${ico('chevronRight')}</span></a>`;
  box.innerHTML = settingsGroup('update.title', `
    <div class="setting-row">
      <span class="settings-icon">${ico('restore')}</span>
      <span class="setting-label" role="status"><strong>${esc(title || `Keyfold ${updates.version}`)}</strong>
        ${hint ? `<small${error ? ' style="color:var(--pending)"' : ''}>${esc(hint)}</small>` : ''}${progress}</span>
      ${action}
    </div>
    ${offer && usesHub ? `<p class="setting-note">${esc(t('update.hubFirst'))}</p>` : ''}
    ${offer ? link('update.notes', offer.notesUrl) : ''}
    ${error ? link('update.downloadPage', DOWNLOAD_PAGE) : ''}
    ${supported ? `<label class="setting-row">${settingLabel('timer', 'update.auto', t('update.autoHint'))}
      <input id="updateAuto" class="setting-switch" type="checkbox" role="switch" ${updates.auto ? 'checked' : ''}></label>` : ''}`);
  box.querySelector('[data-update]')?.addEventListener('click', event => {
    const { update } = event.currentTarget.dataset;
    if (update === 'restart') restartForUpdate();
    else refreshUpdates('/api/update/' + update, {});
  });
  $('updateAuto')?.addEventListener('change', event => refreshUpdates('/api/update/auto', event.target.checked));
}

async function restartForUpdate() {
  const button = document.querySelector('[data-update="restart"]');
  if (button) button.disabled = true;
  try {
    await api('/api/update/restart', {});
  } catch (e) {
    showToast(e.message);
    refreshUpdates();
    return;
  }
  // The new version opens its own window. This one has lost its desktop process.
  clearLockedWorkspace();
  document.body.innerHTML = `<section class="auth-screen"><p class="brand-meta">${esc(t('update.restarting'))}</p></section>`;
  setTimeout(() => window.close(), 1500);
}

// Asked once, after an unlock, so that it never interrupts setting up Keyfold.
function askAboutUpdates() {
  if (!updates?.supported || updates.auto !== null || !state?.isUnlocked || importOverlayShown() ||
      !$('modalBackdrop').classList.contains('hidden')) return;
  showModal(t('update.askTitle'), `
    <p class="detail-sub">${esc(t('update.askText'))}</p>
    <div class="row-gap" style="justify-content:flex-end;margin-top:18px">
      <button id="updateAskOff" class="btn secondary">${esc(t('update.askOff'))}</button>
      <button id="updateAskOn" class="btn primary">${esc(t('update.askOn'))}</button>
    </div>`);
  // Closing the question is an answer too, unless the vault locked in the meantime.
  const generation = lockGeneration;
  let on = false;
  modalCleanup = () => { if (generation === lockGeneration) refreshUpdates('/api/update/auto', on); };
  $('updateAskOff').onclick = closeModal;
  $('updateAskOn').onclick = () => { on = true; closeModal(); };
}

function renderAutofill(det) {
  det.innerHTML = `<div class="detail-wrap">
    ${settingsTitle('autofill.fillPassword', t('desktop.winFillHint'))}
    ${settingsGroup('win.navChromeBridge', `
      <div class="setting-row">${settingLabel('puzzle', 'desktop.openExtension', 'Chrome / Edge')}${keycaps(['Ctrl', 'Shift', '9'])}</div>
      <p class="setting-note">${esc(t('shortcut.browserHint', { keys: 'Ctrl+Shift+9' }))}</p>
      ${state.isUnlocked ? settingLink('globe', 'desktop.manageBrowser', 'data-settings-page="chromeBridge"') : ''}`)}
  </div>`;
}


// MARK: - Desktop keyboard shortcuts
const shortcutLabels = {
  show: ['shortcut.show', 'laptop'], quick: ['shortcut.quick', 'search'], globalLock: ['shortcut.lock', 'lockShield'],
  settings: ['shortcut.settings', 'gear'],
  lock: ['app.lockNow', 'lock'], find: ['app.search', 'search'], newItem: ['shortcut.new', 'plus'],
  sync: ['win.navSyncCenter', 'sync'], newIdentity: ['auth.createNew', 'personBadgePlus'], migration: ['migrate.navTitle', 'importTray']
};
let shortcuts = { rows: [], revision: -1 };
let recordingShortcut = null;
let shortcutTimeout;

function shortcutCode(event) {
  // Translate physical keys so Shift, an IME or a non-Latin layout doesn't change the binding.
  if (event.metaKey || event.isComposing || event.getModifierState?.('AltGraph')) return null;
  const punctuation = { Space: ' ', Backslash: '\\', Minus: '-', Equal: '=', BracketLeft: '[', BracketRight: ']',
    Semicolon: ';', Quote: "'", Comma: ',', Period: '.', Slash: '/' };
  const key = /^(Key[A-Z]|Digit[0-9])$/.test(event.code) ? event.code.at(-1) : punctuation[event.code];
  if (!key) return null;
  return key.charCodeAt(0) | (event.ctrlKey ? 0x100 : 0) | (event.shiftKey ? 0x200 : 0) | (event.altKey ? 0x400 : 0);
}

function shortcutKeys(code) {
  if (!code) return [];
  const key = String.fromCharCode(code & 255);
  return [code & 0x100 && 'Ctrl', code & 0x400 && 'Alt', code & 0x200 && 'Shift',
    key === ' ' ? t('shortcut.space') : key].filter(Boolean);
}

function shortcutTitle(action) {
  const title = t(shortcutLabels[action][0]);
  const keys = shortcutKeys(shortcuts.rows.find(row => row.action === action)?.code).join('+');
  return keys ? `${title} (${keys})` : title;
}

function updateShortcutHints() {
  document.querySelectorAll('[data-open-settings]').forEach(button => {
    button.title = t('settings.title') + ' (Ctrl+,)';
    button.setAttribute('aria-label', t('settings.title'));
  });
  for (const [id, action] of Object.entries({ btnTbLock: 'lock', btnTbSync: 'sync', btnTbNew: 'newItem', midSearch: 'find' })) {
    if ($(id)) $(id).title = shortcutTitle(action);
  }
}

function shortcutRow({ action, code, unavailable }) {
  const [label, icon] = shortcutLabels[action];
  const keys = shortcutKeys(code).map(key => `<kbd>${esc(key)}</kbd>`).join('');
  const clear = esc(t('shortcut.clear'));
  return `<div class="card-row shortcut-row">
    <div class="row-gap">${Icons.tile(icon, 30)}<div>${esc(t(label))}
      ${unavailable ? `<span class="shortcut-warning">${esc(t('shortcut.occupied'))}</span>` : ''}
    </div></div>
    <div class="shortcut-field">
      <button type="button" data-record="${action}" aria-label="${esc(shortcutTitle(action))}">${keys || esc(t('shortcut.unset'))}</button>
      ${keys ? `<button type="button" data-clear="${action}" title="${clear}" aria-label="${clear} ${esc(t(label))}">${ico('xmark')}</button>` : ''}
    </div>
  </div>`;
}

function shortcutFocus(recording = false) {
  api('/api/shortcuts/focus', recording).catch(() => {});
}

function stopRecordingShortcut() {
  if (!recordingShortcut) return;
  clearTimeout(shortcutTimeout);
  const { button, html } = recordingShortcut;
  recordingShortcut = null;
  button.innerHTML = html;
  button.parentElement.classList.remove('listening');
  shortcutFocus(false);
}

function renderShortcutSettings() {
  stopRecordingShortcut();
  const panel = $('detailColumn');
  const localRows = shortcuts.rows.filter(row => !row.global).map(row =>
    shortcutRow(row) + (row.action === 'lock' ? fixedSettingsKey() : '')).join('');
  const reset = `<button id="shortcutReset" type="button" class="btn sm secondary">${ico('restore')}${esc(t('shortcut.reset'))}</button>`;
  panel.innerHTML = `<div class="detail-wrap" id="settingsShortcuts">
    ${settingsTitle('shortcut.title', t(state?.isUnlocked ? 'shortcut.hint' : 'shortcut.unlock'), reset)}
    <div id="shortcutError" role="alert" class="err-text">${shortcuts.rows.length ? '' : esc(t('shortcut.failed'))}</div>
    ${settingsGroup('shortcut.global', shortcuts.rows.filter(row => row.global).map(shortcutRow).join(''))}
    ${settingsGroup('shortcut.local', localRows)}
    ${settingLink('puzzle', 'desktop.browserKeys', 'data-settings-page="autofill"', t('autofill.fillPassword'))}
  </div>`;
  if (!state?.isUnlocked || !shortcuts.rows.length) {
    panel.querySelectorAll('#shortcutReset,[data-record],[data-clear]').forEach(button => { button.disabled = true; });
    return;
  }
  $('shortcutReset').onclick = () => saveShortcut('reset', 0);
  panel.querySelectorAll('[data-clear]').forEach(button => {
    button.onclick = () => saveShortcut(button.dataset.clear, 0);
  });
  panel.querySelectorAll('[data-record]').forEach(button => {
    button.onblur = stopRecordingShortcut;
    button.onclick = () => {
      if (recordingShortcut?.button === button) { stopRecordingShortcut(); return; }
      stopRecordingShortcut();
      $('shortcutError').textContent = '';
      recordingShortcut = { button, action: button.dataset.record, html: button.innerHTML };
      button.parentElement.classList.add('listening');
      button.textContent = t('shortcut.record');
      button.focus();
      shortcutFocus(true);
      shortcutTimeout = setTimeout(stopRecordingShortcut, 25000);
    };
  });
}

async function saveShortcut(action, code) {
  stopRecordingShortcut();
  const error = $('shortcutError');
  if (nav !== 'shortcuts' || !state?.isUnlocked || importOverlayShown()) return;
  try {
    if (code === null) throw new Error(t('shortcut.invalid'));
    const result = await api('/api/shortcuts', { action, code, sessionEpoch: state.sessionEpoch });
    applyShortcuts(result);
  } catch (e) {
    error.textContent = e.message || t('shortcut.failed');
  }
}

async function focusSearch() {
  if (!state?.isUnlocked || importOverlayShown() || !$('modalBackdrop').classList.contains('hidden')) return;
  closeSettings();
  nav = 'all';
  searchText = '';
  await refreshAll();
  if (state?.isUnlocked && !importOverlayShown()) $('midSearch')?.focus();
}

function applyShortcuts(next) {
  if (next.revision <= shortcuts.revision) return;
  const initial = shortcuts.revision === -1;
  shortcuts = next;
  updateShortcutHints();
  if (initial || next.event === 'changed') {
    if (nav === 'shortcuts') renderShortcutSettings();
    if (nav === 'identitySecurity' && state?.isUnlocked) renderDetailColumn();
  } else if (next.event === 'lock' || (next.event === 'settingsLocked' && state?.isUnlocked)) {
    // The native thread already locked the session. Remove any visible data before the next fetch.
    clearLockedWorkspace();
    if (next.event === 'settingsLocked') refreshAll().then(openSettings);
    else refreshAll();
  } else if (next.event === 'settings' || next.event === 'settingsLocked') {
    openSettings();
  } else if (next.event === 'unlock' || next.event === 'unlockPassword') {
    showBrowserUnlock(next.event === 'unlock');
  } else if (next.event === 'quick') {
    focusSearch();
  } else if (next.event === 'capture' && recordingShortcut && document.hasFocus()) {
    saveShortcut(recordingShortcut.action, next.captured);
  }
}

async function watchShortcuts() {
  for (;;) {
    try {
      applyShortcuts(await api('/api/shortcuts?after=' + shortcuts.revision));
    } catch {
      await new Promise(resolve => setTimeout(resolve, 1500));
    }
  }
}

// MARK: - Global event wiring
Icons.hydrate(document);
$('btnWelcomeCreate').addEventListener('click', openCreateIdentityModal);
$('btnWelcomePair').addEventListener('click', openReceivePairing);
$('btnWelcomeRecover').addEventListener('click', openRecoveryModal);
$('btnUnlockCreate').addEventListener('click', openCreateIdentityModal);
$('btnUnlockPair').addEventListener('click', openReceivePairing);
$('btnUnlockRecover').addEventListener('click', openRecoveryModal);
$('btnToggleUnlockPw').addEventListener('click', () => {
  const inp = $('unlockPassword');
  inp.type = inp.type === 'password' ? 'text' : 'password';
});
async function switchDesktopIdentity(profileId) {
  await api('/api/identities/switch', { profileId });
  $('unlockPassword').value = '';
  $('unlockPassword').type = 'password';
  $('unlockErr').textContent = '';
  await refreshAll();
  if (state?.selectedProfileId === profileId) await requestDeviceUnlock();
}
$('unlockIdentitySelect').addEventListener('change', e => switchDesktopIdentity(e.target.value));
$('btnUnlockSubmit').addEventListener('click', async () => {
  $('unlockErr').textContent = '';
  const pw = $('unlockPassword').value;
  if (!pw && deviceUnlockAvailable()) return requestDeviceUnlock(false);
  if (!pw) { $('unlockErr').textContent = '请输入主密码'; return; }
  automaticUnlockSession = state.sessionEpoch;
  $('btnUnlockSubmit').disabled = true;
  $('btnUnlockSubmit').textContent = t('auth.unlocking');
  try {
    await api('/api/identities/unlock', { identityId: $('unlockIdentitySelect').value, masterPassword: pw });
    $('unlockPassword').value = '';
    await refreshAll();
    askAboutUpdates();
  } catch (e) {
    $('unlockErr').textContent = e.message;
  } finally {
    $('btnUnlockSubmit').disabled = false;
    $('btnUnlockSubmit').textContent = t('auth.unlockBtn');
  }
});
$('unlockPassword').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('btnUnlockSubmit').click(); });
$('btnUnlockSyncHub')?.addEventListener('click', async () => {
  const id = $('unlockIdentitySelect')?.value || state?.selectedProfileId;
  try {
    const r = await api('/api/sync/synology/sync-locked', { identityId: id });
    showToast(t('sync.lockedSyncDone', { up: r.uploaded, down: r.downloaded }));
    await refreshAll();
  } catch (e) { showToast(e.message); await refreshAll(); }
});

const resumeDeviceUnlock = () =>
  requestDeviceUnlock(!browserUnlockSession || browserUnlockSession !== state?.sessionEpoch);
window.addEventListener('focus', () => {
  shortcutFocus();
  updateConnection();
  refreshUpdates();
  resumeDeviceUnlock();
});
document.addEventListener('visibilitychange', () => { if (!document.hidden) resumeDeviceUnlock(); });

// The desktop process owns the idle timer. Report real use at most every 10 seconds.
let reportedAt = 0;
for (const type of ['pointerdown', 'keydown', 'wheel']) {
  window.addEventListener(type, event => {
    if (!event.isTrusted || !state?.isUnlocked || Date.now() - reportedAt < 10000) return;
    reportedAt = Date.now();
    api('/api/activity', {}).catch(() => {});
  }, { capture: true, passive: true });
}
window.addEventListener('blur', stopRecordingShortcut);
$('btnTbNew').addEventListener('click', () => openItemEditorModal(null));
$('btnTbSync').addEventListener('click', () => { selectSettingsPage('syncCenter'); refreshAll(); });
document.querySelectorAll('[data-open-settings]').forEach(button => button.addEventListener('click', openSettings));
$('workspace').addEventListener('click', event => {
  const target = event.target.closest('[data-settings-page]');
  if (target) selectSettingsPage(target.dataset.settingsPage);
});
$('btnTbLock').addEventListener('click', doLock);
$('btnImportOverlayLock')?.addEventListener('click', doLock);

$('sideIdentitySwitch').addEventListener('change', async (e) => {
  const profileId = e.target.value;
  e.target.value = state.selectedProfileId;
  if (profileId === 'create') { openCreateIdentityModal(); return; }
  if (profileId === 'receive') { openReceivePairing(); return; }
  await switchDesktopIdentity(profileId);
});
$('btnSideCreateVault')?.addEventListener('click', () => openVaultEditorModal(null));
$('sideSyncCard').addEventListener('click', async () => {
  const local = state?.honestSyncState?.kind === 'localOnly';
  if (state?.conflicts?.length) nav = 'conflicts';
  else selectSettingsPage(local && state.backup?.remind ? 'identitySecurity' : 'syncCenter');
  await refreshAll();
});
document.querySelectorAll('.side-item[data-nav]').forEach((el) => {
  el.addEventListener('click', async () => {
    nav = el.dataset.nav;
    await refreshAll();
  });
});

$('btnModalClose').addEventListener('click', closeModal);
$('modalBackdrop').addEventListener('click', (e) => { if (e.target === $('modalBackdrop')) closeModal(); });

window.addEventListener('keydown', (e) => {
  if (!state) return;
  if (recordingShortcut) {
    if (e.key === 'Tab') { stopRecordingShortcut(); return; }
    e.preventDefault();
    e.stopPropagation();
    if (e.repeat || ['Control', 'Alt', 'Meta', 'Shift'].includes(e.key)) return;
    if (e.key === 'Escape') { stopRecordingShortcut(); return; }
    saveShortcut(recordingShortcut.action, ['Delete', 'Backspace'].includes(e.key) ? 0 : shortcutCode(e));
    return;
  }
  const code = shortcutCode(e);
  if (code && code === shortcuts.settingsKey) {
    e.preventDefault();
    e.stopPropagation();
    if (!e.repeat) openSettings();
    return;
  }
  if (!state.isUnlocked) {
    if (e.key === 'Escape' && isSettingsPage()) { closeSettings(); render(); }
    return;
  }
  const action = shortcuts.rows.find(row => row.code && row.code === code && !row.global)?.action;
  const blocked = importOverlayShown();
  if (blocked || action) { e.preventDefault(); e.stopPropagation(); }
  if (e.repeat) return;
  if (action === 'lock') { doLock(); return; }
  if (blocked) return;
  if (e.key === 'Escape') { closeModal(); return; }
  if (!$('modalBackdrop').classList.contains('hidden')) return;
  switch (action) {
    case 'find': focusSearch(); break;
    case 'newItem': openItemEditorModal(null); break;
    case 'sync': selectSettingsPage('syncCenter'); refreshAll(); break;
    case 'newIdentity': openCreateIdentityModal(); break;
    case 'migration': selectSettingsPage('migration'); break;
  }
}, true);

(async () => {
  const prefs = await api('/api/preferences').catch(() => null);
  await window.KeyfoldI18n.init(prefs?.language);
  appearance = prefs?.appearance || 'system';
  applyAppearance();
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', applyAppearance);
  updateShortcutHints();
  window.KeyfoldI18n.onChange(() => {
    savePreferences();
    render();
    renderUpdates();
    updateShortcutHints();
  });
  if (document.hasFocus()) shortcutFocus();
  watchShortcuts();
  refreshUpdates();
  await refreshAll();
  if (location.hash === '#settings') {
    history.replaceState(null, '', '/');
    openSettings();
  } else if (location.hash === '#search') {
    history.replaceState(null, '', '/');
    await focusSearch();
  } else if (location.hash === '#password') {
    history.replaceState(null, '', '/');
    await showBrowserUnlock(false);
  }
  await requestDeviceUnlock();
})();
