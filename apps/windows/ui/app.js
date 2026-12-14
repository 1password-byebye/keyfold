/* Keyfold for Windows — Indigo 21 Desktop App Controller (macOS 3-Column Parity + Windows Chrome Bridge) */
'use strict';

const CSRF = document.querySelector('meta[name="kf-csrf"]')?.getAttribute('content') || '';
const $ = (id) => document.getElementById(id);
const t = (key, params) => (window.KeyfoldI18n ? window.KeyfoldI18n.t(key, params) : key);

// Each injected copy gets its own gradient id: a url(#id) that points into a hidden (display:none) screen does not paint.
const foldSvg = (gid) => `<svg width="118" height="112" viewBox="0 0 300 286" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
  <ellipse class="fold-shadow" cx="150" cy="243" rx="81" ry="13"/>
  <path class="fold-l3 fold-rim" d="M133 123Q150 113 167 123L257 175Q278 187 257 200L167 252Q150 262 133 252L43 200Q22 187 43 175Z" stroke-width="2"/>
  <path class="fold-l2 fold-rim" d="M133 76Q150 66 167 76L257 128Q278 140 257 153L167 205Q150 215 133 205L43 153Q22 140 43 128Z" stroke-opacity="0.55" stroke-width="1.6"/>
  <path class="fold-rim" d="M133 29Q150 19 167 29L257 81Q278 93 257 106L167 158Q150 168 133 158L43 106Q22 93 43 81Z" fill="url(#${gid})" stroke-opacity="0.45" stroke-width="1.6"/>
  <path class="fold-key" d="M134 96C112 88 114 72 131 65C146 58 168 61 178 71C186 79 182 90 166 96L178 117Q180 122 173 122L127 122Q120 122 122 117Z"/>
  <defs><linearGradient id="${gid}" x1="80" y1="20" x2="220" y2="165" gradientUnits="userSpaceOnUse"><stop class="fold-stop-a"/><stop class="fold-stop-b" offset="0.55"/><stop class="fold-stop-c" offset="1"/></linearGradient></defs>
</svg>`;

const COMPACT_MARK = `<svg width="24" height="24" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
  <polygon class="fold-l3" points="12,11 21,16 12,21 3,16"/>
  <polygon class="fold-l2" points="12,7 21,12 12,17 3,12"/>
  <polygon class="fold-top" points="12,3 21,8 12,13 3,8"/>
</svg>`;

/* KDS icon helper: sprite symbols are inlined in index.html (<!-- <kds-icons> -->). */
function ic(name, cls = '') {
  return `<svg class="icon${cls ? ` ${cls}` : ''}" aria-hidden="true"><use href="#i-${name}"/></svg>`;
}
// Locale strings may start with a status glyph (✓ ✗ ⚠ 🔐 🔗 🛡️); templates that already show an icon strip it.
const LEAD_GLYPH = /^(?:\u2713|\u2717|\u26A0\uFE0F?|\u{1F510}|\u{1F517}|\u{1F6E1}\uFE0F?)\s*/u;
const stripGlyph = (str) => String(str ?? '').replace(LEAD_GLYPH, '');
const CARET = '<svg class="icon sm caret" aria-hidden="true"><use href="#i-chevron-down"/></svg>';
const GLYPH_ICON = { user: 'user', work: 'briefcase', house: 'home', shield: 'shield', star: 'star' };
const glyphIcon = (g, cls = '') => ic(GLYPH_ICON[g] || 'user', cls);
const KIND_ICON = { login: 'globe', apiCredential: 'key', server: 'terminal', database: 'database', secureNote: 'note' };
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
let revealPassword = false;
let revealSshKey = false;
let revealedExtraIds = new Set();
let collapsedSectionIds = new Set();
let totpTimer = null;
let liveTotp = null;
let toastTimer = null;
let migrationState = {
  providersData: null,
  selectedProvider: 'onepassword',
  tab: 'file', // 'file' | 'cli'
  preview: null,
  dedupPolicy: 'skip',
  localPath: '',
  shredAfterImport: false,
  busy: false,
  lastReport: null
};

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// Leading status glyphs in toast copy are rendered as KDS icons instead of text.
const TOAST_GLYPHS = [['✓', 'check', 'ic-ok'], ['✗', 'alert', 'ic-danger'], ['⚠', 'alert', 'ic-pending'], ['🔒', 'lock', '']];
function showToast(msg) {
  const el = $('toast');
  let text = String(msg ?? '');
  let icon = '';
  for (const [g, name, tone] of TOAST_GLYPHS) {
    if (text.startsWith(g)) {
      text = text.slice(g.length).replace(/^\uFE0F?\s*/, '');
      icon = ic(name, `sm ${tone}`);
      break;
    }
  }
  el.innerHTML = `${icon}<span>${esc(text)}</span>`;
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
  if (!data.ok) throw new Error(data.error || `HTTP ${resp.status}`);
  return data.data;
}

async function copySensitive(secret, label, accountId = null) {
  try {
    await api('/api/clipboard/copy', { secret, ttlSeconds: 45, accountId });
  } catch {}
  try {
    await navigator.clipboard.writeText(secret);
  } catch {}
  showToast(t('app.copiedEphemeral', { label, seconds: 45 }));
}

function renderLogo(domain, title, size, kind = 'login') {
  // size maps onto the logo tokens: logoSm 24 · logoMd 32 · logoLg 48 (radius = size × 0.28 in CSS)
  const sz = size >= 44 ? 'sz-lg' : size >= 28 ? 'sz-md' : 'sz-sm';
  if (kind !== 'login') {
    const label = { apiCredential: 'AK', server: '>_', database: 'DB', secureNote: 'ENV' }[kind] || 'KF';
    return `<div class="logo-badge mono ${sz} ${label.length >= 3 ? 'long' : ''} ${esc(kind)}" aria-hidden="true">${esc(label)}</div>`;
  }
  const d = (domain || '').toLowerCase();
  const known = [
    ['github.com', 'GH', 'b-github'],
    ['google.com', 'G', 'b-google'],
    ['apple.com', '', 'b-apple'],
    ['microsoft', 'MS', 'b-microsoft'],
    ['figma.com', 'F', 'b-figma'],
    ['notion.so', 'N', 'b-notion'],
    ['cloudflare.com', 'CF', 'b-cloudflare'],
    ['dropbox.com', 'DB', 'b-dropbox']
  ];
  for (const [k, txt, cls] of known) {
    if (d.includes(k)) {
      return `<div class="logo-badge brand-white ${sz} ${cls}" aria-hidden="true">${txt}</div>`;
    }
  }
  const ch = (title || 'K').trim().charAt(0).toUpperCase() || 'K';
  return `<div class="logo-badge ${sz}" aria-hidden="true">${esc(ch)}</div>`;
}

function honestStatusText(s) {
  if (!s) return t('sync.state.localOnly');
  switch (s.kind) {
    case 'queued': return t('sync.state.pending', { count: s.count });
    case 'p2pVerified': return `${t('sync.state.p2pVerified')} (${s.peerName})`;
    case 'hubUnverified': return t('sync.state.hubUnverified');
    case 'hubOffline': return t('sync.state.hubOffline');
    case 'concurrentConflict': return `${t('sync.state.conflict')} (${s.branchCount})`;
    case 'historyGapPaused': return `${t('sync.state.gap')} (${s.missingParentShortHex})`;
    default: return t('sync.state.localOnly');
  }
}

function honestStatusHtml(s) {
  const tone = {
    queued: ['sync', 'ic-brand'],
    p2pVerified: ['shield-check', 'ic-ok'],
    hubUnverified: ['nas', 'ic-pending'],
    hubOffline: ['nas', 'ic-pending'],
    concurrentConflict: ['alert', 'ic-danger'],
    historyGapPaused: ['alert', 'ic-pending']
  }[s?.kind] || ['laptop', ''];
  return `${ic(tone[0], `sm ${tone[1]}`)}<span>${esc(honestStatusText(s))}</span>${ic('chevron-right', 'sm row-chev')}`;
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
  if (kind === 'server' && m.host) {
    const user = acc.username || 'root';
    const pArg = m.port && m.port !== '22' ? ` -p ${m.port}` : '';
    const jArg = m.jumpHost ? ` -J ${m.jumpHost}` : '';
    const cmd = `ssh${jArg} ${user}@${m.host}${pArg}`;
    return { label: t('dev.quickCopySsh'), hint: cmd, value: cmd };
  }
  if (kind === 'database' && m.host) {
    const eng = (m.dbEngine || 'PostgreSQL').toLowerCase();
    const db = m.databaseName || '';
    if (eng.includes('redis')) {
      const p = m.port || '6379';
      return { label: t('dev.quickCopyDb'), hint: `redis://${acc.password ? ':••••@' : ''}${m.host}:${p}/${db || '0'}`, value: `redis://${acc.password ? `:${acc.password}@` : ''}${m.host}:${p}/${db || '0'}` };
    }
    if (eng.includes('mongo')) {
      const p = m.port || '27017';
      return { label: t('dev.quickCopyDb'), hint: `mongodb://${acc.username}:••••@${m.host}:${p}/${db}`, value: `mongodb://${acc.username}:${acc.password}@${m.host}:${p}/${db}` };
    }
    if (eng.includes('mysql')) {
      const p = m.port || '3306';
      return { label: t('dev.quickCopyDb'), hint: `mysql://${acc.username}:••••@${m.host}:${p}/${db}`, value: `mysql://${acc.username}:${acc.password}@${m.host}:${p}/${db}` };
    }
    const p = m.port || '5432';
    const ssl = m.sslMode ? `?sslmode=${m.sslMode}` : '';
    return { label: t('dev.quickCopyDb'), hint: `postgresql://${acc.username}:••••@${m.host}:${p}/${db}${ssl}`, value: `postgresql://${acc.username}:${acc.password}@${m.host}:${p}/${db}${ssl}` };
  }
  if (kind === 'secureNote' && acc.notes) {
    return { label: t('dev.quickCopyNote'), hint: `${(m.noteFormat || 'TEXT').toUpperCase()} · ${acc.notes.length}`, value: acc.notes };
  }
  return null;
}

async function refreshAll() {
  state = await api('/api/state');
  if (state.isUnlocked) {
    const kindFilter = nav.startsWith('kind:') ? nav.slice(5) : null;
    groupsCache = await api('/api/items/groups', { query: searchText, sortAlphabetical: sortAlpha, kindFilter });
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
  $('welcomeArt').innerHTML = foldSvg('kfTopWelcome');
  $('unlockArt').innerHTML = foldSvg('kfTopUnlock');
  $('tbMark').innerHTML = COMPACT_MARK;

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
    const selProfile = state.profiles.find((pr) => pr.id === state.selectedProfileId) || state.profiles[0];
    document.querySelector('#unlockScreen .capsule .lead use')?.setAttribute('href', `#i-${GLYPH_ICON[selProfile?.glyph] || 'user'}`);
    if (state.lastPairedNotice) {
      $('unlockPairedNotice').innerHTML = `${ic('check')}<div class="callout-body">${esc(state.lastPairedNotice)}</div>`;
      $('unlockPairedNotice').classList.remove('hidden');
    } else {
      $('unlockPairedNotice').classList.add('hidden');
    }
    return;
  }

  // Unlocked 3-Column Desktop Workspace
  $('welcomeScreen').classList.add('hidden');
  $('unlockScreen').classList.add('hidden');
  $('workspace').classList.remove('hidden');

  const p = state.activeProfile;
  const cb = state.chromeBridge || {};
  $('sideAvatar').innerHTML = glyphIcon(p?.glyph);
  $('sideIdName').textContent = p?.displayName || '个人';
  $('sideSpaceId').textContent = p ? `${p.vaultIDBase64 ? `sp_${(p.id || '').slice(0, 6)}…` : ''}` : '';
  if (p) {
    // Show genuine short space ID
    $('sideSpaceId').textContent = `第 ${p.keyGeneration} 代密钥`;
  }
  $('sideIdentitySwitch').innerHTML = state.profiles
    .map((pr) => `<option value="${esc(pr.id)}" ${pr.id === state.selectedProfileId ? 'selected' : ''}>${esc(pr.displayName)}${pr.id === state.selectedProfileId ? '（当前）' : ''}</option>`)
    .join('');

  // Chrome Bridge Live Badge
  const chromeOnline = cb.activeConnections > 0;
  $('tbChromeBadge').textContent = chromeOnline
    ? stripGlyph(t('win.chromePipeConnected', { count: cb.activeConnections, sas: cb.lastSasCode || '---' }))
    : t('win.navChromeBridge');
  $('tbChromeBadge').className = `tb-pill ${chromeOnline ? 'ok' : ''}`;
  $('dotChrome').className = `side-dot ${chromeOnline ? 'online' : ''}`;

  // Sidebar live counts
  const items = state.items || [];
  const loginDomains = new Set(items.filter((i) => i.itemKind === 'login').map((i) => i.domain));
  const multiDomains = [...loginDomains].filter((d) => items.filter((i) => i.itemKind === 'login' && i.domain === d).length > 1);
  $('cntAll').textContent = loginDomains.size + items.filter((i) => i.itemKind !== 'login').length;
  $('cntFav').textContent = items.filter((i) => i.isFavorite).length;
  $('cntMulti').textContent = multiDomains.length;
  $('cntLogin').textContent = loginDomains.size;
  $('cntApi').textContent = items.filter((i) => i.itemKind === 'apiCredential').length;
  $('cntServer').textContent = items.filter((i) => i.itemKind === 'server').length;
  $('cntDb').textContent = items.filter((i) => i.itemKind === 'database').length;
  $('cntNote').textContent = items.filter((i) => i.itemKind === 'secureNote').length;

  const confCount = (state.conflicts || []).length;
  $('cntConflicts').textContent = confCount;
  $('cntConflicts').classList.toggle('hidden', confCount === 0);

  $('sideHonestStatus').innerHTML = honestStatusHtml(state.honestSyncState);
  $('sideLanPort').textContent = state.lanListeningPort ? `LAN KFS1 监听 :${state.lanListeningPort}` : 'LAN 监听未启动';
  $('sideLanPort').classList.toggle('on', Boolean(state.lanListeningPort));

  document.querySelectorAll('.side-item').forEach((el) => el.classList.toggle('active', el.dataset.nav === nav));

  renderMiddleColumn();
  renderDetailColumn();
}

function renderMiddleColumn() {
  const mid = $('middleColumn');
  if (nav === 'conflicts') {
    const conflicts = state.conflicts || [];
    mid.innerHTML = `
      <div class="mid-search-bar mid-head">
        <span class="mid-head-title">并发分支冲突<span class="tnum">${conflicts.length}</span></span>
        <button id="btnMidDemoConflict" class="btn secondary sm">模拟双分支冲突</button>
      </div>
      <div class="mid-list">
        ${conflicts.length === 0
          ? `<div class="empty-state">${ic('shield-check')}<strong>没有冲突需要合并</strong><span>离线并发编辑会在此保留双方加密分支</span></div>`
          : conflicts.map((c) => `
            <div class="conflict-card">
              <div class="row-title">${esc(c.itemTitle)}</div>
              <div class="row-meta tnum">${c.branches.length} 个并行分支 · 待双父合并</div>
            </div>`).join('')}
      </div>`;
    $('btnMidDemoConflict')?.addEventListener('click', async () => {
      try {
        await api('/api/conflicts/demo', {});
        showToast('已构造真实双分支加密冲突');
        await refreshAll();
      } catch (e) { showToast(e.message); }
    });
    return;
  }

  if (nav === 'syncCenter' || nav === 'chromeBridge' || nav === 'identitySecurity' || nav === 'migration') {
    const p = state.activeProfile;
    const cb = state.chromeBridge || {};
    mid.innerHTML = `
      <div class="mid-context">
        <div class="mid-context-title">${esc(nav === 'syncCenter' ? t('win.navSyncCenter') : nav === 'chromeBridge' ? t('win.navChromeBridge') : nav === 'migration' ? t('migrate.title') : t('win.navSecurity'))}</div>
        <div class="card">
          <div class="kv">
            <div class="row-label">当前隔离身份</div>
            <div class="row-value">${esc(p?.displayName || '—')}</div>
          </div>
          <div class="kv">
            <div class="row-label">Windows 本机设备名</div>
            <div class="row-value mono">${esc(state.deviceName)}</div>
          </div>
          <div class="kv">
            <div class="row-label">零明文保险库路径</div>
            <div class="row-value hint">${esc(state.vaultDir)}</div>
          </div>
          <div class="kv">
            <div class="row-label">加密凭据总数</div>
            <div class="row-value tnum">${(state.items || []).length} 条独立 .kfobj 密文</div>
          </div>
        </div>
        <div class="callout ok">
          ${ic('shield-check')}
          <div class="callout-body">
            <strong>Windows DPAPI + 零明文落盘</strong>
            256-bit Secret Key 经当前用户 Windows DPAPI (<code>KFDP1</code>) 保护；切换身份或锁定立即清零内存 <code>VaultRootKey</code>。
          </div>
        </div>
        ${nav === 'chromeBridge' ? `
        <div class="callout neutral">
          ${ic('lock')}
          <div class="callout-body">
            <strong>零 localhost 端口暴露</strong>
            Chrome 扩展通过 Native Messaging stdio + <code>${esc(cb.ipcTransport || 'named_pipe')}</code> <code>KFNM1</code> (ECDH P-256 + AES-256-GCM) 与桌面端通讯。
          </div>
        </div>` : ''}
      </div>`;
    return;
  }

  const groups = filteredGroups();
  if (!selectedGroupKey || !groups.some((g) => g.domain === selectedGroupKey)) {
    selectedGroupKey = groups[0]?.domain || null;
    selectedAccountId = groups[0]?.accounts?.[0]?.id || null;
  }

  mid.innerHTML = `
    <div class="mid-search-bar">
      <label class="search-field">
        ${ic('search')}
        <input id="midSearch" class="input" placeholder="搜索网站、AK、服务器 IP、数据库…" value="${esc(searchText)}" />
      </label>
      <label class="select-wrap fixed">
        <select id="midSort" class="input sort-select" aria-label="排序">
          <option value="recent" ${!sortAlpha ? 'selected' : ''}>最近</option>
          <option value="alpha" ${sortAlpha ? 'selected' : ''}>名称</option>
        </select>
        ${CARET}
      </label>
    </div>
    <div class="mid-list">
      ${groups.length === 0
        ? `<div class="empty-state">
             ${ic('key')}
             <strong>${searchText ? '未找到匹配凭据' : '当前分类暂无凭据'}</strong>
             <button id="btnMidAdd" class="btn primary sm">${ic('plus', 'sm')}添加新凭据</button>
           </div>`
        : groups.map((g) => `
          <button class="plat-row ${g.domain === selectedGroupKey ? 'active' : ''}" data-gkey="${esc(g.domain)}">
            ${renderLogo(g.accounts[0]?.domain || g.domain, g.title, 32, g.itemKind)}
            <div class="plat-info">
              <div class="plat-title-row">
                <span class="plat-title">${esc(g.title)}</span>
                ${g.isFavorite ? `<span class="plat-fav" title="收藏">${ic('star', 'sm')}</span>` : ''}
              </div>
              <div class="plat-sub">${esc(g.subtitle)}</div>
            </div>
            ${g.isMultiAccount
              ? `<span class="pill">${g.accounts.length} 账号</span>`
              : (g.itemKind !== 'login' ? `<span class="pill neutral">${esc(kindMeta(g.itemKind).short)}</span>` : '')}
          </button>`).join('')}
    </div>`;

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
  clearInterval(totpTimer);
  const det = $('detailColumn');

  if (nav === 'conflicts') { renderConflictWorkbench(det); return; }
  if (nav === 'syncCenter') { renderSyncCenter(det); return; }
  if (nav === 'chromeBridge') { renderChromeBridgePanel(det); return; }
  if (nav === 'migration') { renderMigrationCenter(det); return; }
  if (nav === 'identitySecurity') { renderIdentitySecurity(det); return; }

  const groups = filteredGroups();
  const group = groups.find((g) => g.domain === selectedGroupKey) || groups[0];
  if (!group) {
    det.innerHTML = `<div class="empty-state">${foldSvg('kfTopEmpty')}<strong>选择或新增一条加密凭据</strong><span>支持网站登录、API AK/SK、服务器 SSH 私钥、数据库与安全笔记</span></div>`;
    return;
  }

  const acc = group.accounts.find((a) => a.id === selectedAccountId) || group.accounts[0];
  selectedAccountId = acc.id;
  const kind = acc.itemKind || 'login';
  const km = kindMeta(kind);
  const snippet = computeQuickCopy(acc);
  const m = acc.devMeta || {};

  const showUser = kind === 'login' || Boolean(acc.username);
  const showPw = kind === 'login' || Boolean(acc.password);

  const metaRows = [];
  const addMeta = (label, val, mono = false) => {
    const clean = String(val || '').trim();
    if (clean) metaRows.push({ label, val: clean, mono });
  };
  if (kind === 'apiCredential') {
    addMeta('云厂商 / 服务商', m.provider);
    addMeta('Region / Endpoint', m.endpoint, true);
    addMeta('环境变量前缀', (m.envPrefix || '').toUpperCase(), true);
    addMeta('权限范围 (Scope)', m.scope);
    addMeta('有效期 / 轮换提醒', m.expiresAt, true);
    addMeta('关联控制台域名', acc.domain, true);
  } else if (kind === 'server') {
    addMeta('主机地址 (Host / IP)', m.host, true);
    addMeta('端口 (Port)', m.port || '22', true);
    addMeta('跳板机 (JumpHost)', m.jumpHost, true);
    addMeta('SSH 公钥', m.sshPublicKey, true);
  } else if (kind === 'database') {
    addMeta('数据库引擎', m.dbEngine);
    addMeta('主机地址', m.host, true);
    addMeta('端口', m.port, true);
    addMeta('数据库名', m.databaseName, true);
    addMeta('SSL 模式', m.sslMode, true);
  } else if (kind === 'secureNote') {
    addMeta('内容格式', (m.noteFormat || 'TEXT').toUpperCase(), true);
    addMeta('关联标识', acc.domain, true);
  }
  const hasSshPem = kind === 'server' && Boolean(m.sshPrivateKey && m.sshPrivateKey.trim());

  // Primary OTP extraction
  let primaryOtp = null;
  for (const sec of (acc.sections || [])) {
    for (const f of (sec.fields || [])) {
      if (f.type === 'otp' && f.value?.trim()) { primaryOtp = f; break; }
    }
    if (primaryOtp) break;
  }

  const copyBtn = (attrs, label = '复制') => `<button class="btn secondary sm" ${attrs}>${ic('copy', 'sm')}${label}</button>`;
  const revealBtn = (attrs, shown) => `<button class="btn secondary sm" ${attrs}>${ic(shown ? 'eye-off' : 'eye', 'sm')}${shown ? '隐藏' : '显示'}</button>`;

  det.innerHTML = `
    <div class="detail-wrap">
      <header class="detail-head">
        <div class="detail-head-left">
          ${renderLogo(acc.domain, acc.title, 48, kind)}
          <div class="detail-head-text">
            <div class="row-gap tight">
              <h1 class="detail-title">${esc(acc.title)}</h1>
              <button id="btnDetFav" class="ghost-icon fav ${group.isFavorite ? 'on' : ''}" title="收藏" aria-pressed="${group.isFavorite ? 'true' : 'false'}">${ic('star')}</button>
            </div>
            <div class="detail-sub">${kind === 'login'
              ? `${ic('globe', 'sm')}<span>${esc(acc.domain)}</span>`
              : `${ic('shield', 'sm')}<span>${esc(km.title)} · 已与浏览器网页自动填充隔离</span>`}</div>
          </div>
        </div>
        <div class="detail-actions">
          ${kind === 'login' ? `<button id="btnDetAddSame" class="btn secondary sm">${ic('plus', 'sm')}同平台账号</button>` : ''}
          <button id="btnDetEdit" class="btn secondary sm">${ic('edit', 'sm')}编辑</button>
        </div>
      </header>

      ${kind === 'login' && group.accounts.length > 1 ? `
        <section class="detail-section">
          <div class="section-head">
            <span class="section-label">同平台账号<span class="tnum">（${group.accounts.length}）</span></span>
            ${acc.id !== group.accounts[0].id ? '<button id="btnSetDefaultAcc" class="btn link sm">设为默认账号</button>' : '<span class="pill ok">当前默认填充账号</span>'}
          </div>
          <div class="account-pills">
            ${group.accounts.map((a, idx) => `
              <button class="acc-pill ${a.id === acc.id ? 'active' : ''}" data-acc-id="${esc(a.id)}">${esc(a.username)}${idx === 0 ? ' · 默认' : ''}</button>`).join('')}
          </div>
        </section>` : ''}

      ${showUser || showPw ? `
        <div class="card tight">
          ${showUser ? `
            <div class="card-row">
              <div class="row-text">
                <div class="row-label">${esc(km.userLabel)}</div>
                <div class="row-value ${kind !== 'login' ? 'mono' : ''}">${esc(acc.username)}</div>
              </div>
              <div class="row-actions">${copyBtn('id="btnCopyUser"')}</div>
            </div>` : ''}
          ${showPw ? `
            <div class="card-row">
              <div class="row-text">
                <div class="row-label">${esc(km.pwLabel)}</div>
                <div class="row-value secret">${revealPassword ? esc(acc.password) : '••••••••••••••••'}</div>
              </div>
              <div class="row-actions">
                ${revealBtn('id="btnRevealPw"', revealPassword)}
                ${copyBtn('id="btnCopyPw"', '安全复制')}
              </div>
            </div>` : ''}
        </div>` : ''}

      ${snippet ? `
        <button id="btnQuickCopy" class="quick-copy-banner" type="button">
          <span class="qc-icon">${ic(KIND_ICON[kind] || 'copy')}</span>
          <div class="qc-text">
            <div class="qc-title">${esc(snippet.label)}</div>
            <div class="qc-hint">${esc(snippet.hint)}</div>
          </div>
          <span class="pill">${ic('copy', 'sm')}一键安全复制</span>
        </button>` : ''}

      ${metaRows.length > 0 || hasSshPem ? `
        <div class="card tight">
          ${metaRows.map((r, idx) => `
            <div class="card-row">
              <div class="row-text">
                <div class="row-label">${esc(r.label)}</div>
                <div class="row-value ${r.mono ? 'mono' : ''}">${esc(r.val)}</div>
              </div>
              <div class="row-actions">${copyBtn(`data-copy-meta="${idx}"`)}</div>
            </div>`).join('')}
          ${hasSshPem ? `
            <div class="card-row stacked">
              <div class="row-between">
                <div class="row-text">
                  <div class="row-label">SSH 私钥 (PEM)</div>
                  <div class="row-value hint ${revealSshKey ? 'danger' : ''}">${revealSshKey ? '已展开明文，切勿截图' : '••••••••••••••（已加密隐藏）'}</div>
                </div>
                <div class="row-actions">
                  ${revealBtn('id="btnRevealSsh"', revealSshKey)}
                  ${copyBtn('id="btnCopySsh"', '复制私钥')}
                </div>
              </div>
              ${revealSshKey ? `<div class="code-box scroll">${esc(m.sshPrivateKey)}</div>` : ''}
            </div>` : ''}
        </div>` : ''}

      ${primaryOtp ? `
        <div id="otpHeroCard" class="otp-card" title="点击复制">
          <div>
            <div class="row-label">${esc(primaryOtp.label || '动态验证码 (RFC 6238)')}</div>
            <div id="otpDigits" class="otp-digits">------</div>
          </div>
          <div class="otp-side">
            <span class="otp-copy-hint">${ic('copy', 'sm')}点击复制</span>
            <div class="otp-ring">
              <svg viewBox="0 0 32 32" aria-hidden="true"><circle class="track" cx="16" cy="16" r="14.5"/><circle id="otpRingProg" class="prog" cx="16" cy="16" r="14.5"/></svg>
              <span id="otpRem">30s</span>
            </div>
          </div>
        </div>` : ''}

      ${(acc.sections || []).map((sec) => {
        const fields = (sec.fields || []).filter((f) => !primaryOtp || f.id !== primaryOtp.id);
        if (!fields.length) return '';
        const collapsed = collapsedSectionIds.has(sec.id);
        return `
          <section class="detail-section">
            ${sec.name ? `
              <button class="section-toggle" data-toggle-sec="${esc(sec.id)}" aria-expanded="${collapsed ? 'false' : 'true'}">
                <span>${esc(sec.name)}</span>${ic(collapsed ? 'chevron-right' : 'chevron-down', 'sm')}
              </button>` : ''}
            ${collapsed ? '' : `
              <div class="card tight">
                ${fields.map((f) => {
                  const isSecret = f.type === 'password' || f.type === 'question';
                  const shown = revealedExtraIds.has(f.id);
                  const val = f.type === 'address' ? [f.region, f.value, f.postal].filter(Boolean).join(' ') : f.value;
                  return `
                    <div class="card-row">
                      <div class="row-text">
                        <div class="row-label">${esc(f.label || f.type)}</div>
                        <div class="row-value ${f.type === 'password' ? 'secret' : ''}">${isSecret && !shown ? '••••••••••' : esc(val)}</div>
                      </div>
                      <div class="row-actions">
                        ${isSecret ? revealBtn(`data-reveal-field="${esc(f.id)}"`, shown) : ''}
                        ${copyBtn(`data-copy-field="${esc(f.id)}"`)}
                      </div>
                    </div>`;
                }).join('')}
              </div>`}
          </section>`;
      }).join('')}

      ${acc.notes ? `
        <div class="card stack">
          <div class="card-head">
            <span class="section-label">${kind === 'secureNote' ? '加密内容' : '备注'}</span>
            ${kind === 'secureNote' ? `<button id="btnCopyNote" class="btn secondary sm">${ic('copy', 'sm')}复制正文</button>` : ''}
          </div>
          <div class="${kind === 'secureNote' ? 'code-box' : 'note-text'}">${esc(acc.notes)}</div>
        </div>` : ''}

      <div class="integrity-strip">
        <span class="integrity-ok">${ic('shield-check', 'sm')}版本与加密认证通过</span>
        <span class="integrity-meta">HKDF-SHA-256 + AES-256-GCM · ${esc((acc.objectIDHex || '').slice(0, 10))} · 第 ${acc.keyGeneration} 代</span>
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
  $('btnDetAddSame')?.addEventListener('click', () => openItemEditorModal(null, { title: acc.title, domain: acc.domain, lockDomain: true }));
  $('btnSetDefaultAcc')?.addEventListener('click', async () => {
    await api('/api/items/default-account', { accountId: acc.id, domain: acc.domain });
    showToast(`已将 ${acc.username} 设为默认账号`);
    await refreshAll();
  });
  det.querySelectorAll('[data-acc-id]').forEach((b) => {
    b.addEventListener('click', () => {
      selectedAccountId = b.getAttribute('data-acc-id');
      revealPassword = false;
      renderDetailColumn();
    });
  });
  $('btnCopyUser')?.addEventListener('click', () => copySensitive(acc.username, km.userLabel, acc.id));
  $('btnCopyPw')?.addEventListener('click', () => copySensitive(acc.password, km.pwLabel, acc.id));
  $('btnRevealPw')?.addEventListener('click', () => { revealPassword = !revealPassword; renderDetailColumn(); });
  $('btnQuickCopy')?.addEventListener('click', () => copySensitive(snippet.value, snippet.label, acc.id));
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
      const fid = b.getAttribute('data-reveal-field');
      if (revealedExtraIds.has(fid)) revealedExtraIds.delete(fid);
      else revealedExtraIds.add(fid);
      renderDetailColumn();
    });
  });
  det.querySelectorAll('[data-copy-field]').forEach((b) => {
    b.addEventListener('click', () => {
      const fid = b.getAttribute('data-copy-field');
      for (const s of (acc.sections || [])) {
        const f = (s.fields || []).find((x) => x.id === fid);
        if (f) {
          const val = f.type === 'address' ? [f.region, f.value, f.postal].filter(Boolean).join(' ') : f.value;
          copySensitive(val, f.label || f.type, acc.id);
          return;
        }
      }
    });
  });

  if (primaryOtp) {
    const tickOtp = async () => {
      try {
        liveTotp = await api('/api/items/totp', { secret: primaryOtp.value });
        const dEl = $('otpDigits');
        const rEl = $('otpRem');
        if (dEl) {
          dEl.textContent = liveTotp.formatted;
          dEl.classList.toggle('urgent', liveTotp.remainingSeconds <= 5);
        }
        if (rEl) rEl.textContent = `${liveTotp.remainingSeconds}s`;
        const ring = $('otpRingProg');
        if (ring) {
          const period = Number(liveTotp.period) || 30;
          const frac = Math.max(0, Math.min(1, liveTotp.remainingSeconds / period));
          ring.style.strokeDashoffset = String(91.1 * (1 - frac));
          ring.classList.toggle('urgent', liveTotp.remainingSeconds <= 5);
        }
      } catch {}
    };
    tickOtp();
    totpTimer = setInterval(tickOtp, 1000);
    $('otpHeroCard')?.addEventListener('click', () => {
      if (liveTotp?.digits) copySensitive(liveTotp.digits, '动态验证码', acc.id);
    });
  }
}

// MARK: - Conflict Merge Workbench (2-Parent Merge)
function renderConflictWorkbench(det) {
  const conflicts = state.conflicts || [];
  det.innerHTML = `
    <div class="detail-wrap">
      <header class="pane-head">
        <h1 class="detail-title">${esc(t('sync.conflictsTitle'))}</h1>
        <p class="detail-sub">${esc(t('sync.conflictsSub'))}</p>
      </header>
      ${conflicts.length === 0
        ? `<div class="callout ok">${ic('shield-check')}<div class="callout-body"><strong>${esc(stripGlyph(t('sync.conflictsClean')))}</strong></div></div>`
        : conflicts.map((c) => `
          <div class="card stack">
            <div class="card-head">
              <span class="card-title">${ic('merge')}<span>${esc(c.itemTitle)} · ${esc(c.domain || t('kind.apiCredentialShort'))}</span></span>
              <span class="pill danger">${c.branches.length}</span>
            </div>
            <div class="grid-2">
              ${c.branches.map((b, idx) => `
                <div class="branch-card">
                  <div class="card-head">
                    <span class="branch-name">${idx === 0 ? 'A' : 'B'} · ${esc(b.authorDeviceName)}</span>
                    <span class="branch-hex">${esc((b.objectIDHex || '').slice(0, 8))}</span>
                  </div>
                  <div>
                    <div class="row-label">${esc(t('kind.userLabel.login'))}</div>
                    <div class="row-value mono">${esc(b.username)}</div>
                  </div>
                  <div>
                    <div class="row-label">${esc(t('kind.pwLabel.login'))}</div>
                    <div class="row-value mono">${esc(b.password)}</div>
                  </div>
                  <div>
                    <div class="row-label">${esc(t('dev.notes'))}</div>
                    <div class="note-text">${esc(b.notes || t('app.empty'))}</div>
                  </div>
                  <button class="btn secondary sm block" data-merge-id="${esc(c.id)}" data-merge-idx="${idx}">${ic('check', 'sm')}${esc(t('sync.conflictsAdopt'))}</button>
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
          title: b.title,
          domain: b.domain,
          username: b.username,
          password: b.password,
          notes: b.notes,
          sections: b.sections || [],
          itemKind: b.itemKind,
          devMeta: b.devMeta
        });
        showToast('✓ 已写入双父合并版本，冲突已收敛至 SingleHead');
        await refreshAll();
      } catch (e) { showToast(e.message); }
    });
  });
}

// MARK: - Dual-Channel Sync Center (LAN KFS1 + Synology Syncd)
function renderSyncCenter(det) {
  const p = state.activeProfile;
  const hub = p?.synologyHub;
  det.innerHTML = `
    <div class="detail-wrap">
      <header class="pane-head">
        <h1 class="detail-title">${esc(t('sync.title'))}</h1>
        <p class="detail-sub">${esc(t('sync.subtitle'))}</p>
      </header>
      <div class="grid-2 collapse">
        <div class="card stack">
          <div class="card-head">
            <span class="card-title">${ic('laptop')}<span>${esc(t('sync.lanTitle'))}</span></span>
            <span class="pill ok">${esc(t('sync.lanListening', { port: state.lanListeningPort || '—' }))}</span>
          </div>
          <p class="card-desc">${esc(t('sync.lanDesc'))}</p>
          <div class="row-gap">
            <input id="lanHost" class="input mono" placeholder="192.168.1.10" value="127.0.0.1" />
            <input id="lanPort" class="input mono w-port" placeholder="${esc(t('dev.port'))}" />
          </div>
          <div class="row-gap">
            <button id="btnLanSyncNow" class="btn primary grow">${ic('sync')}${esc(t('sync.lanSyncNow'))}</button>
            <button id="btnOpenPairFromSync" class="btn secondary">${esc(t('sync.xwingPair'))}</button>
          </div>
        </div>

        <div class="card stack">
          <div class="card-head">
            <span class="card-title">${ic('nas')}<span>${esc(t('sync.hubTitle'))}</span></span>
            ${hub?.isApprovedByDSM ? `<span class="pill pending">${esc(t('sync.hubBound'))}</span>` : `<span class="pill neutral">${esc(t('sync.hubUnbound'))}</span>`}
          </div>
          ${hub?.isApprovedByDSM ? `
            <div class="callout pending">
              ${ic('alert')}
              <div class="callout-body">
                <strong>${esc(hub.isSimulatedOffline ? t('sync.state.hubOffline') : t('sync.state.hubUnverified'))}</strong>
                <span class="mono-line">${esc(hub.endpointURL)}</span>
              </div>
            </div>
            <div class="row-gap">
              <button id="btnHubSyncNow" class="btn primary grow">${ic('sync')}${esc(t('sync.hubSyncNow'))}</button>
              <button id="btnHubUnbind" class="btn secondary">${esc(t('sync.hubUnbindBtn'))}</button>
            </div>` : `
            <p class="card-desc">${esc(t('sync.hubZeroKnowledge'))}</p>
            <input id="hubUrl" class="input mono" placeholder="https://nas.home.arpa:8443" />
            <input id="hubToken" class="input mono" placeholder="Bearer Token" />
            <button id="btnHubBind" class="btn primary block">${ic('link')}${esc(t('sync.hubBind'))}</button>`}
        </div>
      </div>

      ${(state.syncActivityLog || []).length > 0 ? `
        <section class="detail-section">
          <div class="section-label">${esc(t('sync.auditLog'))}</div>
          <div class="code-box">${state.syncActivityLog.map(esc).join('\n')}</div>
        </section>` : ''}
    </div>`;

  $('btnLanSyncNow')?.addEventListener('click', async () => {
    const host = $('lanHost').value.trim();
    const port = Number($('lanPort').value.trim());
    if (!host || !port) { showToast('请填写有效 IP 和端口'); return; }
    try {
      const sum = await api('/api/sync/lan/sync', { host, port });
      showToast(`✓ 直连核验完成：上传 ${sum.uploadedCount}，下载 ${sum.downloadedCount}`);
      await refreshAll();
    } catch (e) { showToast(`同步失败：${e.message}`); }
  });
  $('btnOpenPairFromSync')?.addEventListener('click', openPairingModal);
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
      showToast(`✓ 同步中心完成：上传 ${sum.uploadedCount} / 下载 ${sum.downloadedCount}`);
      await refreshAll();
    } catch (e) { showToast(e.message); await refreshAll(); }
  });
  $('btnHubUnbind')?.addEventListener('click', async () => {
    await api('/api/sync/synology/unbind', {});
    showToast('已断开同步中心绑定（本地密钥与数据不受影响）');
    await refreshAll();
  });
}

// MARK: - Dedicated Windows Chrome / Edge / Brave Native Messaging & Named Pipe Bridge Panel
function renderChromeBridgePanel(det) {
  const cb = state.chromeBridge || {};
  const isWin = cb.platform === 'windows';
  det.innerHTML = `
    <div class="detail-wrap">
      <header class="pane-head">
        <h1 class="detail-title">${esc(t('win.chromeTitle'))}</h1>
        <p class="detail-sub">${esc(t('win.chromeSub'))}</p>
      </header>

      <div class="card stack">
        <div class="switch-row">
          <div class="row-text">
            <div class="row-title">${esc(t('win.chromeShareTitle'))}</div>
            <div class="row-meta">${esc(t('win.chromeShareSub'))}</div>
          </div>
          <button id="btnToggleChromeShare" class="toggle-btn ${cb.shareSessionWithBrowser ? 'on' : ''}" type="button" role="switch" aria-checked="${cb.shareSessionWithBrowser ? 'true' : 'false'}" aria-label="${esc(t('win.chromeShareTitle'))}"></button>
        </div>
        <div class="grid-2">
          <div class="callout ${cb.activeConnections > 0 ? 'ok' : 'neutral'}">
            ${ic(cb.activeConnections > 0 ? 'link' : 'clock')}
            <div class="callout-body">
              <strong>${esc(t('win.chromePipeLive'))}</strong>
              ${cb.activeConnections > 0 ? esc(stripGlyph(t('win.chromePipeConnected', { count: cb.activeConnections, sas: cb.lastSasCode || '---' }))) : esc(t('win.chromePipeWaiting'))}
            </div>
          </div>
          <div class="callout neutral">
            ${ic('network')}
            <div class="callout-body">
              <strong>IPC (${esc(cb.ipcTransport)})</strong>
              <span class="mono-line">${esc(cb.ipcEndpoint)}</span>
            </div>
          </div>
        </div>
      </div>

      <div class="card stack">
        <div class="card-title">${esc(t('win.chromeRegTitle'))}</div>
        <div class="row-gap">
          <input id="chromeExtId" class="input mono" placeholder="abcdefghijklmnopabcdefghijklmnop" />
          <button id="btnChromeReg" class="btn primary">${esc(t('win.chromeRegBtn'))}</button>
          <button id="btnChromeUnreg" class="btn danger">${esc(t('win.chromeUnregBtn'))}</button>
        </div>
        <div class="list-rows">
          ${(cb.browsers || []).map((b) => `
            <div class="list-row">
              <div class="row-text">
                <div class="row-title">${esc(b.browser)}</div>
                <div class="row-meta mono">${esc(b.targetPath)}</div>
              </div>
              <span class="pill ${b.installed ? 'ok' : 'neutral'}">${b.installed ? `${ic('check', 'sm')}${esc(stripGlyph(t('win.chromeInstalled')))}` : esc(t('win.chromeNotInstalled'))}</span>
            </div>`).join('')}
        </div>
      </div>

      <div class="card stack">
        <div class="card-head">
          <span class="card-title">${ic('terminal')}<span>${esc(t('chrome.installTitle'))}</span></span>
          <button id="btnCopyPs1" class="btn secondary sm">${ic('copy', 'sm')}${esc(t('app.copy'))}</button>
        </div>
        <div id="ps1Cmd" class="code-box">${isWin ? `.\\scripts\\install-chrome-native-host.ps1 <YOUR_32_CHAR_EXTENSION_ID>` : `./scripts/install-chrome-native-host.sh <YOUR_32_CHAR_EXTENSION_ID>`}</div>
        <div class="card-foot">
          Native Host: <code>${esc(cb.nativeHostBinary)}</code><br/>
          Manifest: <code>${esc(cb.manifestPath)}</code>
        </div>
      </div>
    </div>`;

  $('btnToggleChromeShare')?.addEventListener('click', async () => {
    try {
      await api('/api/chrome/share-session', { enabled: !cb.shareSessionWithBrowser });
      showToast(!cb.shareSessionWithBrowser ? '✓ 已开启 Chrome 桌面会话加密共享' : '已关闭 Chrome 桌面会话共享');
      await refreshAll();
    } catch (e) { showToast(e.message); }
  });
  $('btnChromeReg')?.addEventListener('click', async () => {
    const extId = $('chromeExtId').value.trim();
    try {
      await api('/api/chrome/register', { extensionId: extId });
      showToast('✓ 已写入 Chrome/Edge/Brave Native Messaging 注册表与 Manifest');
      await refreshAll();
    } catch (e) { showToast(e.message); }
  });
  $('btnChromeUnreg')?.addEventListener('click', async () => {
    await api('/api/chrome/unregister', {});
    showToast('已移除 Chrome Native Messaging 注册');
    await refreshAll();
  });
  $('btnCopyPs1')?.addEventListener('click', () => copySensitive($('ps1Cmd').textContent, '安装命令'));
}

// MARK: - Identity & Security Settings
function renderIdentitySecurity(det) {
  const p = state.activeProfile;
  det.innerHTML = `
    <div class="detail-wrap">
      <header class="pane-head">
        <h1 class="detail-title">${esc(t('win.securityTitle'))}</h1>
      </header>
      <div class="card tight">
        <div class="card-row clickable" id="secChangePw">
          <span class="row-icon">${ic('key')}</span>
          <div class="row-text"><div class="row-title">${esc(t('auth.changePassword'))}</div><div class="row-meta">${esc(t('auth.changePasswordSub'))}</div></div>
          ${ic('chevron-right', 'sm row-chev')}
        </div>
        <div class="card-row clickable" id="secViewKit">
          <span class="row-icon">${ic('note')}</span>
          <div class="row-text"><div class="row-title">${esc(t('auth.emergencyKit'))}</div><div class="row-meta">${esc(t('auth.emergencyKitSub'))}</div></div>
          ${ic('chevron-right', 'sm row-chev')}
        </div>
        <div class="card-row clickable" id="secOpenPair">
          <span class="row-icon">${ic('network')}</span>
          <div class="row-text"><div class="row-title">${esc(t('sync.pairModalTitle'))}</div></div>
          ${ic('chevron-right', 'sm row-chev')}
        </div>
        <div class="card-row clickable" id="secNewId">
          <span class="row-icon">${ic('user')}</span>
          <div class="row-text"><div class="row-title">${esc(t('auth.createNew'))}</div></div>
          ${ic('chevron-right', 'sm row-chev')}
        </div>
      </div>

      <section class="detail-section">
        <div class="section-label">${esc(t('win.trustedDevices', { count: (p?.trustedPeers?.length || 0) + 1 }))}</div>
        <div class="card tight">
          <div class="card-row">
            <span class="row-icon">${ic('laptop')}</span>
            <div class="row-text"><div class="row-title">${esc(state.deviceName)} ${esc(t('win.thisDevice'))}</div></div>
            <span class="pill ok">${esc(t('win.currentSession'))}</span>
          </div>
          ${(p?.trustedPeers || []).map((peer) => `
            <div class="card-row">
              <span class="row-icon">${ic('phone')}</span>
              <div class="row-text"><div class="row-title">${esc(peer.name)}</div></div>
              <span class="integrity-meta">${esc(peer.mldsa65Fingerprint)}</span>
            </div>`).join('')}
        </div>
      </section>

      <div><button id="secLockNow" class="btn danger">${ic('lock')}${esc(t('app.lockNow'))}</button></div>
    </div>`;

  $('secChangePw')?.addEventListener('click', openChangePasswordModal);
  $('secViewKit')?.addEventListener('click', openEmergencyKitModal);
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
  throw nativeErr || new Error('剪贴板中未找到有效的 TOTP 密钥或二维码图片');
}

function openCreateIdentityModal() {
  showModal('创建新的本地隔离身份', `
    <label class="field-label">身份名称</label>
    <input id="ciName" class="input" placeholder="例如：个人、工作、运维" value="${state?.profiles?.length ? '' : '个人'}" />
    <label class="field-label">图标</label>
    <div class="chip-bar" id="ciGlyphs">
      ${Object.keys(GLYPH_ICON).map((k, i) => `<button type="button" class="chip ${i === 0 ? 'active' : ''}" data-g="${k}">${glyphIcon(k, 'sm')}${k}</button>`).join('')}
    </div>
    <label class="field-label">设定主密码</label>
    <input id="ciPw" type="password" class="input" placeholder="建议 14 位以上或易记词组" />
    <label class="field-label">确认主密码</label>
    <input id="ciPw2" type="password" class="input" placeholder="再次输入主密码" />
    <p id="ciErr" class="err-text"></p>
    <div class="modal-actions"><button id="btnCiSubmit" class="btn primary">生成 DPAPI 密钥并创建身份</button></div>
  `);
  let glyph = 'user';
  document.querySelectorAll('#ciGlyphs .chip').forEach((b) => b.addEventListener('click', () => {
    glyph = b.dataset.g;
    document.querySelectorAll('#ciGlyphs .chip').forEach((x) => x.classList.toggle('active', x === b));
  }));
  $('btnCiSubmit').addEventListener('click', async () => {
    const displayName = $('ciName').value.trim();
    const pw = $('ciPw').value;
    const pw2 = $('ciPw2').value;
    if (!displayName || !pw) { $('ciErr').textContent = '请填写身份名称与主密码'; return; }
    if (pw !== pw2) { $('ciErr').textContent = '两次输入的主密码不一致'; return; }
    $('btnCiSubmit').disabled = true;
    $('btnCiSubmit').textContent = '正在执行 Argon2id 64 MiB 密钥派生…';
    try {
      const receipt = await api('/api/identities/create', { displayName, glyph, masterPassword: pw });
      showModal('请纸质抄录 14 组离线应急卡', `
        <p class="lead">此 256-bit Secret Key 已受 Windows DPAPI 保护；请立即离线抄写，切勿上传云相册：</p>
        <div class="kit-grid">${receipt.emergencyKitGroups.map((g, i) => `<div class="kit-cell"><span>#${String(i + 1).padStart(2, '0')}</span><strong>${esc(g)}</strong></div>`).join('')}</div>
        <div class="code-box">${esc(receipt.emergencyKitString)}</div>
        <div class="modal-actions"><button id="btnKitSaved" class="btn primary">我已离线抄录，进入保险库</button></div>
      `);
      $('btnKitSaved').addEventListener('click', async () => {
        closeModal();
        showToast('✓ 身份已创建，所有凭据均以零明文 AES-256-GCM 落盘');
        await refreshAll();
      });
    } catch (e) {
      $('ciErr').textContent = e.message;
      $('btnCiSubmit').disabled = false;
      $('btnCiSubmit').textContent = '生成 DPAPI 密钥并创建身份';
    }
  });
}

function defaultDbPort(engine) {
  const lower = String(engine || '').trim().toLowerCase();
  if (lower.includes('mysql') || lower.includes('maria')) return '3306';
  if (lower.includes('redis')) return '6379';
  if (lower.includes('mongo')) return '27017';
  return '5432';
}

function splitHostPort(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return { host: '', port: '' };
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx > 0) {
      const h = trimmed.slice(1, closeIdx);
      const after = trimmed.slice(closeIdx + 1);
      if (after.startsWith(':')) {
        const p = after.slice(1);
        if (/^\d{1,5}$/.test(p)) return { host: h, port: p };
      }
      return { host: h, port: '' };
    }
  }
  const colons = trimmed.split(':').length - 1;
  if (colons === 1) {
    const idx = trimmed.lastIndexOf(':');
    const h = trimmed.slice(0, idx).trim();
    const p = trimmed.slice(idx + 1).trim();
    if (/^\d{1,5}$/.test(p)) return { host: h, port: p };
  }
  return { host: trimmed, port: '' };
}

function formatServerAddress(meta = {}) {
  const h = String(meta.host || '').trim();
  if (!h) return '';
  const p = String(meta.port || '').trim();
  if (!p || p === '22') return h;
  return h.includes(':') && !h.startsWith('[') ? `[${h}]:${p}` : `${h}:${p}`;
}

function applyServerAddress(baseMeta, raw, currentUsername) {
  let resolvedUser = String(currentUsername || '').trim();
  let s = String(raw || '').trim();
  if (s.toLowerCase().startsWith('ssh://')) s = s.slice(6);
  const slashIdx = s.indexOf('/');
  if (slashIdx >= 0) s = s.slice(0, slashIdx);
  const atIdx = s.lastIndexOf('@');
  if (atIdx >= 0) {
    const u = s.slice(0, atIdx).trim();
    if (!resolvedUser && u) resolvedUser = u;
    s = s.slice(atIdx + 1);
  }
  const { host, port } = splitHostPort(s);
  return {
    meta: { ...baseMeta, host, port: host ? (port || '22') : '' },
    username: resolvedUser
  };
}

function formatDatabaseAddress(meta = {}) {
  const h = String(meta.host || '').trim();
  if (!h) return '';
  const p = String(meta.port || '').trim();
  const db = String(meta.databaseName || '').trim();
  const hostPart = p ? (h.includes(':') && !h.startsWith('[') ? `[${h}]:${p}` : `${h}:${p}`) : h;
  return db ? `${hostPart}/${db}` : hostPart;
}

function safePercentDecode(s) {
  try { return decodeURIComponent(s); } catch { return s; }
}

function applyDatabaseAddress(baseMeta, raw, selectedEngine, currentUsername, currentPassword) {
  const meta = { ...baseMeta };
  let engine = String(selectedEngine || '').trim() || String(meta.dbEngine || '').trim();
  let resolvedUser = String(currentUsername || '').trim();
  let resolvedPass = String(currentPassword || '');
  let s = String(raw || '').trim();

  const schemeIdx = s.indexOf('://');
  if (schemeIdx >= 0) {
    const scheme = s.slice(0, schemeIdx).toLowerCase();
    if (scheme.startsWith('postgres')) engine = 'PostgreSQL';
    else if (scheme.startsWith('mysql') || scheme.startsWith('maria')) engine = 'MySQL';
    else if (scheme.startsWith('redis')) {
      engine = 'Redis';
      if (scheme === 'rediss' && !meta.sslMode) meta.sslMode = 'require';
    } else if (scheme.startsWith('mongo')) engine = 'MongoDB';
    s = s.slice(schemeIdx + 3);
  }

  const qIdx = s.indexOf('?');
  if (qIdx >= 0) {
    const query = s.slice(qIdx + 1);
    s = s.slice(0, qIdx);
    for (const pair of query.split('&')) {
      const eq = pair.indexOf('=');
      if (eq <= 0) continue;
      const k = pair.slice(0, eq).toLowerCase();
      const v = safePercentDecode(pair.slice(eq + 1));
      if (k === 'sslmode' && v) meta.sslMode = v;
      else if ((k === 'ssl' || k === 'tls') && (v.toLowerCase() === 'true' || v === '1') && !meta.sslMode) {
        meta.sslMode = 'require';
      }
    }
  }

  let dbName = '';
  const slashIdx = s.indexOf('/');
  if (slashIdx >= 0) {
    dbName = s.slice(slashIdx + 1).trim().replace(/^\/+|\/+$/g, '');
    s = s.slice(0, slashIdx);
  }

  const atIdx = s.lastIndexOf('@');
  if (atIdx >= 0) {
    const userInfo = s.slice(0, atIdx);
    s = s.slice(atIdx + 1);
    const colonIdx = userInfo.indexOf(':');
    if (colonIdx >= 0) {
      const u = safePercentDecode(userInfo.slice(0, colonIdx));
      const pw = safePercentDecode(userInfo.slice(colonIdx + 1));
      if (!resolvedUser && u) resolvedUser = u;
      if (!resolvedPass && pw) resolvedPass = pw;
    } else {
      const u = safePercentDecode(userInfo);
      if (!resolvedUser && u) resolvedUser = u;
    }
  }

  const { host, port } = splitHostPort(s);
  if (!engine) {
    if (port === '3306') engine = 'MySQL';
    else if (port === '6379') engine = 'Redis';
    else if (port === '27017') engine = 'MongoDB';
    else if (port === '5432') engine = 'PostgreSQL';
  }
  meta.dbEngine = engine;
  meta.host = host;
  meta.port = !host ? '' : (port || (engine ? defaultDbPort(engine) : ''));
  meta.databaseName = dbName;
  return { meta, username: resolvedUser, password: resolvedPass };
}

function openItemEditorModal(existing, prefill = {}) {
  const isEdit = Boolean(existing);
  let kind = existing?.itemKind || prefill.itemKind || (nav.startsWith('kind:') ? nav.slice(5) : 'login');
  const m = existing?.devMeta || {};
  let customSections = structuredClone(existing?.sections?.length ? existing.sections : [{ id: crypto.randomUUID(), name: '', fields: [] }]);

  const renderForm = () => {
    const km = kindMeta(kind);
    const srvAddrInit = kind === 'server' ? formatServerAddress(m) : '';
    const dbAddrInit = kind === 'database' ? formatDatabaseAddress(m) : '';
    const hasCustomFields = customSections.some((sec) => sec.fields && sec.fields.length > 0);
    showModal(isEdit ? `${t('app.edit')} · ${km.short}` : `${t('app.add')} · ${km.short}`, `
      ${!isEdit && !prefill.lockDomain ? `
        <div class="chip-bar" id="edKindBar">
          ${KIND_KEYS.map((k) => `<button type="button" class="chip ${k === kind ? 'active' : ''}" data-ek="${k}">${esc(kindMeta(k).short)}</button>`).join('')}
        </div>` : ''}

      <label class="field-label">名称</label>
      <input id="edTitle" class="input" placeholder="${esc(km.titleHint)}" value="${esc(existing?.title || prefill.title || '')}" ${prefill.lockDomain ? 'disabled' : ''} />

      ${kind === 'login' ? `
        <label class="field-label">${esc(t('kind.domainExactNotice'))}</label>
        <input id="edDomain" class="input mono" placeholder="如 github.com" value="${esc(existing?.domain || prefill.domain || '')}" ${prefill.lockDomain ? 'disabled' : ''} />` : ''}

      ${kind === 'server' ? `
        <label class="field-label">${esc(t('dev.serverAddress'))}</label>
        <input id="edSrvAddr" class="input mono" placeholder="${esc(t('dev.serverAddressHint'))}" value="${esc(srvAddrInit)}" />` : ''}

      ${kind === 'database' ? `
        <label class="field-label">${esc(t('dev.dbAddress'))}</label>
        <input id="edDbAddr" class="input mono" placeholder="${esc(t('dev.dbAddressHint'))}" value="${esc(dbAddrInit)}" />` : ''}

      ${kind !== 'secureNote' ? `
        <label class="field-label">${esc(km.userLabel)}</label>
        <input id="edUser" class="input ${kind !== 'login' ? 'mono' : ''}" placeholder="${kind === 'apiCredential' ? esc(t('dev.apiKeyOptionalHint')) : ''}" value="${esc(existing?.username || '')}" />

        <label class="field-label">${esc(km.pwLabel)}</label>
        <div class="row-gap">
          <input id="edPw" class="input mono" value="${esc(existing?.password || '')}" />
          <button id="btnEdGen" type="button" class="btn secondary">${ic('dice')}${esc(t('app.generate'))}</button>
          <button id="btnEdPhrase" type="button" class="btn secondary">${esc(t('gen.passphrase'))}</button>
        </div>` : ''}

      ${kind === 'login' ? `
        <div class="form-panel">
          <div class="row-between row-gap wrap">
            <span class="form-panel-title">${ic('clock', 'sm')}${esc(t('otp.sectionTitle'))}</span>
            <div class="row-gap">
              <button id="btnOtpFromClipboard" type="button" class="btn secondary sm">${ic('clipboard', 'sm')}${esc(t('otp.readClipboard'))}</button>
              <button id="btnOtpFromFile" type="button" class="btn secondary sm">${ic('image', 'sm')}${esc(t('otp.importImageFile'))}</button>
              <input id="otpFileInput" type="file" accept="image/*" class="hidden" />
            </div>
          </div>
          <div id="otpImportHint" class="field-help">${esc(t('otp.hintWin'))}</div>
        </div>` : ''}

      ${kind !== 'secureNote' || hasCustomFields ? `
        <div class="form-panel">
          <div class="row-between">
            <span class="form-panel-title">${esc(t('field.customSectionHeader'))}</span>
            <div class="row-gap">
              <label class="select-wrap">
                <select id="edNewFieldType" class="input" aria-label="${esc(t('field.addField'))}">
                  ${getFieldTypes().map((ft) => `<option value="${ft.id}">${esc(ft.title)}</option>`).join('')}
                </select>
                ${CARET}
              </label>
              <button id="btnAddCustomField" type="button" class="btn secondary sm">${ic('plus', 'sm')}${esc(t('field.addField').replace(/^\+\s*/, ''))}</button>
            </div>
          </div>
          <div id="customFieldsWrap" class="cf-list"></div>
        </div>` : ''}

      <label class="field-label">${kind === 'secureNote' ? esc(t('dev.noteBody')) : esc(t('dev.notes'))}</label>
      <textarea id="edNotes" class="input ${kind === 'secureNote' ? 'mono' : ''}" rows="${kind === 'secureNote' ? 6 : 2}">${esc(existing?.notes || '')}</textarea>
      <p id="edErr" class="err-text"></p>
      <div class="modal-actions"><button id="btnEdSave" class="btn primary">${ic('lock')}${esc(t('win.saveEncrypted'))}</button></div>
    `);

    const applyOtpImportResult = (res, targetIdx = null) => {
      const fields = customSections[0].fields;
      const idx = targetIdx !== null ? targetIdx : fields.findIndex((f) => f.type === 'otp');
      if (idx >= 0 && fields[idx]) {
        fields[idx].value = res.secret;
        if (!fields[idx].label) fields[idx].label = '动态验证码';
      } else {
        fields.push({ id: crypto.randomUUID(), type: 'otp', label: '动态验证码', value: res.secret, region: '', postal: '' });
      }
      if ($('edTitle') && !$('edTitle').value.trim() && res.issuer) {
        $('edTitle').value = res.issuer;
      }
      if ($('edUser') && !$('edUser').value.trim() && res.account) {
        $('edUser').value = res.account;
      }
      const srcLabel = res.source === 'clipboard_image'
        ? t('otp.srcClipboardImage')
        : res.source === 'image'
          ? t('otp.srcImageFile')
          : t('otp.srcClipboardText');
      const okMsg = t('otp.importedSuccess', { source: srcLabel, code: res.liveFormatted, seconds: res.remainingSeconds });
      if ($('otpImportHint')) {
        $('otpImportHint').innerHTML = `<span class="ok">${ic('check', 'sm')} ${esc(stripGlyph(okMsg))}</span>`;
      }
      renderCustomFields();
      showToast(okMsg);
    };

    const renderCustomFields = () => {
      const wrap = $('customFieldsWrap');
      if (!wrap) return;
      const fields = customSections[0].fields;
      if (!fields.length) {
        wrap.innerHTML = '<span class="cf-empty">暂无扩展字段，可在上方一键读取剪贴板 TOTP，或在右上角添加其他字段。</span>';
        return;
      }
      wrap.innerHTML = fields.map((f, idx) => `
        <div class="cf-row">
          <input class="input cf-label" data-cf-lbl="${idx}" placeholder="字段名" value="${esc(f.label)}" />
          <input class="input mono" data-cf-val="${idx}" placeholder="${f.type === 'otp' ? 'Base32 密钥或 otpauth:// 链接' : '字段内容'}" value="${esc(f.value)}" />
          ${f.type === 'otp' ? `<button type="button" class="btn secondary sm" data-cf-otp-clip="${idx}" title="读取剪贴板文字或二维码截图" aria-label="读取剪贴板文字或二维码截图">${ic('clipboard', 'sm')}</button>` : ''}
          <button type="button" class="ghost-icon" data-cf-del="${idx}" aria-label="删除">${ic('x', 'sm')}</button>
        </div>`).join('');
      wrap.querySelectorAll('[data-cf-lbl]').forEach((i) => i.addEventListener('input', (e) => { fields[Number(i.dataset.cfLbl)].label = e.target.value; }));
      wrap.querySelectorAll('[data-cf-val]').forEach((i) => i.addEventListener('input', (e) => { fields[Number(i.dataset.cfVal)].value = e.target.value; }));
      wrap.querySelectorAll('[data-cf-otp-clip]').forEach((b) => b.addEventListener('click', async () => {
        try {
          const res = await readOtpFromSystemOrBrowserClipboard();
          applyOtpImportResult(res, Number(b.dataset.cfOtpClip));
        } catch (e) { showToast(e.message); }
      }));
      wrap.querySelectorAll('[data-cf-del]').forEach((b) => b.addEventListener('click', () => { fields.splice(Number(b.dataset.cfDel), 1); renderCustomFields(); }));
    };
    renderCustomFields();

    $('btnOtpFromClipboard')?.addEventListener('click', async () => {
      try {
        const res = await readOtpFromSystemOrBrowserClipboard();
        applyOtpImportResult(res);
      } catch (e) {
        if ($('otpImportHint')) $('otpImportHint').innerHTML = `<span class="danger">${esc(e.message)}</span>`;
        showToast(e.message);
      }
    });
    $('btnOtpFromFile')?.addEventListener('click', () => $('otpFileInput')?.click());
    $('otpFileInput')?.addEventListener('change', async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      try {
        const res = await decodeOtpFromImageBlob(file, 'image');
        applyOtpImportResult(res);
      } catch (err) {
        if ($('otpImportHint')) $('otpImportHint').innerHTML = `<span class="danger">${esc(err.message)}</span>`;
        showToast(err.message);
      } finally {
        e.target.value = '';
      }
    });

    const onModalPaste = async (e) => {
      const items = Array.from(e.clipboardData?.items || []);
      const imgItem = items.find((it) => it.type.startsWith('image/'));
      if (!imgItem) return;
      const blob = imgItem.getAsFile();
      if (!blob) return;
      e.preventDefault();
      try {
        const res = await decodeOtpFromImageBlob(blob, 'clipboard_image');
        applyOtpImportResult(res);
      } catch (err) {
        showToast(err.message);
      }
    };
    document.addEventListener('paste', onModalPaste);
    modalCleanup = () => document.removeEventListener('paste', onModalPaste);

    document.querySelectorAll('#edKindBar .chip').forEach((b) => b.addEventListener('click', () => { kind = b.dataset.ek; renderForm(); }));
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
      let resolvedUser = $('edUser')?.value?.trim() ?? (existing?.username || '');
      let resolvedPass = $('edPw')?.value ?? '';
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
        const parsed = applyServerAddress(devMeta, $('edSrvAddr')?.value || '', resolvedUser);
        devMeta = parsed.meta;
        resolvedUser = parsed.username;
      } else if (kind === 'database') {
        const parsed = applyDatabaseAddress(devMeta, $('edDbAddr')?.value || '', '', resolvedUser, resolvedPass);
        devMeta = parsed.meta;
        resolvedUser = parsed.username;
        resolvedPass = parsed.password;
      } else if (kind === 'secureNote') {
        devMeta.noteFormat = devMeta.noteFormat || 'text';
      }
      try {
        const saved = await api('/api/items/save', {
          existingId: existing?.id || null,
          itemKind: kind,
          title: $('edTitle').value.trim(),
          domain: kind === 'login' ? ($('edDomain')?.value?.trim() || '') : (existing?.domain || ''),
          username: resolvedUser,
          password: resolvedPass,
          notes: $('edNotes').value.trim(),
          devMeta,
          sections: customSections
        });
        closeModal();
        selectedGroupKey = saved.itemKind === 'login' ? saved.domain : `item:${saved.id}`;
        selectedAccountId = saved.id;
        showToast('✓ 已通过共享 Rust 核心 AES-256-GCM 加密落盘');
        await refreshAll();
      } catch (e) {
        $('edErr').textContent = e.message;
      }
    });
  };
  renderForm();
}

function openPairingModal() {
  let fetched = null;
  showModal('面对面 X-Wing 抗量子配对 (ML-KEM-768 + X25519)', `
    <div class="seg" role="tablist">
      <button id="tabPairRecv" class="active" role="tab">本机接收（新设备）</button>
      <button id="tabPairSend" role="tab">向新设备发送当前身份</button>
    </div>
    <div id="pairRecvPane" class="pair-pane">
      <p>开启 3 分钟一次性 X-Wing 接收窗口后，请在 Mac / iPhone / Android 输入本机 IP 与端口，当面核对 6 组指纹。</p>
      <div id="pairRecvStatus"></div>
      <button id="btnStartPairRecv" class="btn primary lg">${ic('network')}开启 3 分钟 X-Wing 接收窗口</button>
    </div>
    <div id="pairSendPane" class="pair-pane hidden">
      <p>输入新设备局域网 IP 和端口，核对 6 组指纹完全一致后发送 DPAPI Secret Key 与 KFW1 根密钥信封（绝不传主密码）。</p>
      <div class="row-gap">
        <input id="psHost" class="input mono" placeholder="192.168.1.20" value="127.0.0.1" />
        <input id="psPort" class="input mono w-port" placeholder="端口" />
      </div>
      <button id="btnFetchOffer" class="btn secondary lg">1. 获取新设备公钥与 6 组指纹</button>
      <div id="pairSendVerify" class="hidden">
        <div class="callout ok">${ic('shield-check')}<div class="callout-body"><strong>请当面核对 6 组指纹完全一致：</strong><span id="psFp" class="fingerprint"></span></div></div>
        <button id="btnConfirmPairSend" class="btn primary lg">2. 指纹一致 · X-Wing 加密发送</button>
      </div>
      <p id="psErr" class="err-text"></p>
    </div>
  `);

  $('tabPairRecv').addEventListener('click', () => {
    $('tabPairRecv').classList.add('active'); $('tabPairSend').classList.remove('active');
    $('pairRecvPane').classList.remove('hidden'); $('pairSendPane').classList.add('hidden');
  });
  $('tabPairSend').addEventListener('click', () => {
    $('tabPairSend').classList.add('active'); $('tabPairRecv').classList.remove('active');
    $('pairSendPane').classList.remove('hidden'); $('pairRecvPane').classList.add('hidden');
  });
  $('btnStartPairRecv').addEventListener('click', async () => {
    try {
      const r = await api('/api/sync/pairing/start', {});
      $('pairRecvStatus').innerHTML = `
        <div class="callout ok">
          ${ic('shield-check')}
          <div class="callout-body">
            <strong>监听端口 :${esc(r.port)}（3 分钟单次有效）</strong>
            <span class="fingerprint">${esc(r.fingerprint)}</span>
          </div>
        </div>`;
      showToast(`X-Wing 接收窗口已开启 (:${r.port})`);
    } catch (e) { showToast(e.message); }
  });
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
    try {
      const r = await api('/api/sync/pairing/send', { host: $('psHost').value.trim(), port: Number($('psPort').value.trim()), offer: fetched });
      closeModal();
      showToast(`✓ 已通过 X-Wing 抗量子通道发送给 ${r.peerName}`);
      await refreshAll();
    } catch (e) { $('psErr').textContent = e.message; }
  });
}

function openRecoveryModal() {
  showModal('使用 14 组离线应急卡恢复身份', `
    <label class="field-label">恢复后的身份名称</label>
    <input id="rcName" class="input" value="恢复的个人库" />
    <label class="field-label">14 组离线应急卡（KF1-…）</label>
    <textarea id="rcKit" class="input mono" rows="2" placeholder="KF1-XXXX-XXXX-..."></textarea>
    <label class="field-label">主密码</label>
    <input id="rcPw" type="password" class="input" />
    <label class="field-label">群晖 / 自建同步中心地址（可选，若为空则填下方 KFW1 Base64）</label>
    <input id="rcHubUrl" class="input mono" placeholder="https://nas.home.arpa:8443" />
    <div class="grid-2 form-grid">
      <div><label class="field-label">匿名空间 ID</label><input id="rcSpace" class="input mono" placeholder="sp_..." /></div>
      <div><label class="field-label">设备 Token</label><input id="rcTok" class="input mono" placeholder="keyfold-dev-token" /></div>
    </div>
    <label class="field-label">或粘贴本地 root-key.kfwrap (Base64)</label>
    <textarea id="rcWrap" class="input mono" rows="2"></textarea>
    <p id="rcErr" class="err-text"></p>
    <div class="modal-actions"><button id="btnRcSubmit" class="btn primary">离线校验应急卡并恢复</button></div>
  `);
  $('btnRcSubmit').addEventListener('click', async () => {
    $('rcErr').textContent = '';
    try {
      await api('/api/identities/recover', {
        displayName: $('rcName').value.trim(),
        glyph: 'shield',
        emergencyKit: $('rcKit').value.trim(),
        masterPassword: $('rcPw').value,
        endpointUrl: $('rcHubUrl').value.trim() || null,
        spaceId: $('rcSpace').value.trim() || null,
        authToken: $('rcTok').value.trim() || null,
        wrappedRootBase64: $('rcWrap').value.trim() || null
      });
      closeModal();
      showToast('✓ 应急卡校验通过，保险库已恢复并解锁');
      await refreshAll();
    } catch (e) { $('rcErr').textContent = e.message; }
  });
}

function openChangePasswordModal() {
  showModal('修改主密码（仅重包 KFW1 根密钥）', `
    <label class="field-label">当前主密码</label>
    <input id="cpOld" type="password" class="input" />
    <label class="field-label">新主密码</label>
    <input id="cpNew" type="password" class="input" />
    <label class="field-label">确认新主密码</label>
    <input id="cpNew2" type="password" class="input" />
    <p id="cpErr" class="err-text"></p>
    <div class="modal-actions"><button id="btnCpSave" class="btn primary">验证并更新主密码</button></div>
  `);
  $('btnCpSave').addEventListener('click', async () => {
    if ($('cpNew').value !== $('cpNew2').value) { $('cpErr').textContent = '两次新密码不一致'; return; }
    try {
      await api('/api/identities/change-password', { currentPassword: $('cpOld').value, newPassword: $('cpNew').value });
      closeModal();
      showToast('✓ 主密码已更新，根密钥已重新封装');
    } catch (e) { $('cpErr').textContent = e.message; }
  });
}

async function openEmergencyKitModal() {
  try {
    const r = await api('/api/identities/emergency-kit');
    showModal('离线应急卡（KF1）', `
      <div class="kit-grid">${r.groups.map((g, i) => `<div class="kit-cell"><span>#${String(i + 1).padStart(2, '0')}</span><strong>${esc(g)}</strong></div>`).join('')}</div>
      <div class="code-box">${esc(r.emergencyKitString)}</div>
      <div class="callout pending">${ic('alert')}<div class="callout-body">请纸质抄录并与主密码分开保管，切勿截图存入云相册。</div></div>
    `);
  } catch (e) { showToast(e.message); }
}

function arrayBufferToBase64(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function providerDescKey(id) {
  return {
    onepassword: 'migrate.provider.onepasswordDesc',
    apple_passwords: 'migrate.provider.appleDesc',
    chrome_edge: 'migrate.provider.chromeDesc',
    bitwarden: 'migrate.provider.bitwardenDesc',
    keepass: 'migrate.provider.keepassDesc'
  }[id] || 'migrate.comingSoonNotice';
}

function providerTitleKey(id, fallback) {
  const k = {
    onepassword: 'migrate.provider.onepassword',
    apple_passwords: 'migrate.provider.apple',
    chrome_edge: 'migrate.provider.chrome',
    bitwarden: 'migrate.provider.bitwarden',
    keepass: 'migrate.provider.keepass'
  }[id];
  return k ? t(k) : fallback;
}

async function renderMigrationCenter(det) {
  if (!migrationState.providersData) {
    try {
      migrationState.providersData = await api('/api/migration/providers');
    } catch {
      migrationState.providersData = { providers: [], opCli: { installed: false } };
    }
  }
  const providers = migrationState.providersData.providers || [];
  const opCli = migrationState.providersData.opCli || { installed: false };
  const selected = migrationState.selectedProvider || 'onepassword';
  const isAvailable = (providers.find((p) => p.id === selected)?.status || 'available') === 'available';
  const prev = migrationState.preview;

  det.innerHTML = `
    <div class="detail-wrap">
      <header class="pane-head">
        <h1 class="detail-title">${esc(t('migrate.title'))}</h1>
        <p class="detail-sub">${esc(t('migrate.subtitle'))}</p>
      </header>

      <section class="detail-section">
        <div class="section-label">${esc(t('migrate.sourcesTitle'))}</div>
        <div class="provider-grid">
          ${providers.map((p) => {
            const active = p.id === selected;
            const ready = p.status === 'available';
            return `
              <button class="provider-card ${active ? 'active' : ''} ${ready ? '' : 'soon'}" data-mig-provider="${esc(p.id)}" aria-pressed="${active ? 'true' : 'false'}">
                <div class="card-head">
                  <span class="row-title">${esc(providerTitleKey(p.id, p.displayName))}</span>
                  <span class="pill ${ready ? 'ok' : 'neutral'}">${esc(ready ? t('migrate.statusAvailable') : t('migrate.statusComingSoon'))}</span>
                </div>
                <div class="card-desc">${esc(t(providerDescKey(p.id)))}</div>
              </button>`;
          }).join('')}
        </div>
      </section>

      ${!isAvailable ? `
        <div class="callout neutral">
          ${ic('clock')}
          <div class="callout-body">
            <strong>${esc(t('migrate.statusComingSoon'))}</strong>
            ${esc(t('migrate.comingSoonNotice'))}
          </div>
        </div>
      ` : `
        <div class="card stack">
          <div class="seg">
            <button id="btnMigTabFile" class="${migrationState.tab === 'file' ? 'active' : ''}">${esc(t('migrate.tabFile'))}</button>
            <button id="btnMigTabCli" class="${migrationState.tab === 'cli' ? 'active' : ''}">${esc(t('migrate.tabCli'))}</button>
          </div>

          ${migrationState.tab === 'file' ? `
            <div class="callout neutral">
              ${ic('info')}
              <div class="callout-body">
                <strong>${esc(t('migrate.guideTitle'))}</strong>
                ${esc(t('migrate.guideStep1'))}<br/>
                ${esc(t('migrate.guideStep2'))}<br/>
                ${esc(t('migrate.guideStep3'))}
              </div>
            </div>

            <div id="migDropZone" class="drop-zone">
              ${ic('import')}
              <div class="row-title">${esc(t('migrate.dropTitle'))}</div>
              <div class="card-desc">${esc(t('migrate.dropSub'))}</div>
              <input id="migFileInput" type="file" accept=".1pux,.csv,.json" class="hidden" />
              <button id="btnMigChooseFile" class="btn primary sm">${esc(t('migrate.chooseFile'))}</button>
            </div>

            <div class="row-gap">
              <input id="migLocalPath" class="input mono" placeholder="可选：粘贴本地 .1pux/.csv 绝对路径以支持导入后安全粉碎…" value="${esc(migrationState.localPath)}" />
              <button id="btnMigReadLocalPath" class="btn secondary">从路径读取</button>
            </div>
          ` : `
            <div class="stack">
              <div class="card-title">${ic('terminal')}<span>${esc(t('migrate.cliTitle'))}</span></div>
              <p class="card-desc">${esc(t('migrate.cliDesc'))}</p>
              <div class="callout ${opCli.installed ? 'ok' : 'neutral'}">
                ${ic(opCli.installed ? 'check' : 'info')}
                <div class="callout-body">
                  ${opCli.installed
                    ? esc(stripGlyph(t('migrate.cliDetected', { path: `${opCli.binaryPath} (v${opCli.version || ''})` })))
                    : esc(t('migrate.cliNotFound'))}
                </div>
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

      ${prev ? `
        <div class="card stack preview-card">
          <div class="card-head">
            <div class="row-text">
              <div class="card-title">${esc(t('migrate.previewTitle'))}</div>
              <div class="row-meta">${esc(t('migrate.previewFormat', { format: prev.detectedFormat, count: prev.summary.totalItems }))}</div>
            </div>
            <button id="btnMigClear" class="btn secondary sm">${esc(t('migrate.clearPreview'))}</button>
          </div>

          <div class="pill-row">
            <span class="pill">${ic('globe', 'sm')}${esc(t('kind.loginShort'))}: ${prev.summary.loginCount}</span>
            <span class="pill">${ic('key', 'sm')}${esc(t('kind.apiCredentialShort'))}: ${prev.summary.apiCredentialCount}</span>
            <span class="pill">${ic('terminal', 'sm')}${esc(t('kind.serverShort'))}: ${prev.summary.serverCount}</span>
            <span class="pill">${ic('database', 'sm')}${esc(t('kind.databaseShort'))}: ${prev.summary.databaseCount}</span>
            <span class="pill">${ic('note', 'sm')}${esc(t('kind.secureNoteShort'))}: ${prev.summary.secureNoteCount}</span>
            <span class="pill ok">${ic('clock', 'sm')}${esc(t('migrate.previewTotp', { count: prev.summary.totpCount }))}</span>
            ${prev.summary.skippedCount > 0 ? `<span class="pill neutral">${esc(t('migrate.previewSkipped', { count: prev.summary.skippedCount }))}</span>` : ''}
          </div>

          <div class="preview-list">
            ${(prev.items || []).slice(0, 60).map((it) => `
              <div class="preview-row">
                <div class="row-text">
                  <span class="row-title">${esc(it.title)}</span>
                  <span class="meta">${esc(it.domain || it.devMeta?.host || it.username || '')}</span>
                </div>
                <div class="row-actions">
                  ${it.totpSecret ? '<span class="pill ok">TOTP</span>' : ''}
                  ${it.isDuplicate ? '<span class="pill pending">DUP</span>' : ''}
                  <span class="pill neutral">${esc(kindMeta(it.itemKind).short)}</span>
                </div>
              </div>
            `).join('')}
          </div>

          <div class="inline-field">
            <label for="migDedupSelect">${esc(t('migrate.dedupLabel'))}:</label>
            <label class="select-wrap">
              <select id="migDedupSelect" class="input">
                <option value="skip" ${migrationState.dedupPolicy === 'skip' ? 'selected' : ''}>${esc(t('migrate.dedupSkip'))}</option>
                <option value="overwrite" ${migrationState.dedupPolicy === 'overwrite' ? 'selected' : ''}>${esc(t('migrate.dedupOverwrite'))}</option>
                <option value="keep_both" ${migrationState.dedupPolicy === 'keep_both' ? 'selected' : ''}>${esc(t('migrate.dedupKeepBoth'))}</option>
              </select>
              ${CARET}
            </label>
          </div>

          ${migrationState.localPath ? `
            <label class="check-row">
              <input id="migShredCheck" type="checkbox" ${migrationState.shredAfterImport ? 'checked' : ''} />
              <span>${esc(t('migrate.shredToggle'))}</span>
            </label>
          ` : ''}

          <div>
            <button id="btnMigCommit" class="btn primary" ${migrationState.busy || (prev.items || []).length === 0 ? 'disabled' : ''}>
              ${esc(migrationState.busy ? t('migrate.committing') : t('migrate.commitBtn', { count: (prev.items || []).length }))}
            </button>
          </div>
        </div>
      ` : ''}

      ${migrationState.lastReport ? `
        <div class="callout ok">
          ${ic('check')}
          <div class="callout-body">
            <strong>${esc(stripGlyph(t('migrate.commitSuccess', {
              imported: migrationState.lastReport.importedCount,
              updated: migrationState.lastReport.updatedCount,
              skipped: migrationState.lastReport.skippedCount
            })))}</strong>
            ${migrationState.lastReport.shreddedSourceFile ? esc(stripGlyph(t('migrate.shredSuccess'))) : ''}
          </div>
        </div>
      ` : ''}
    </div>
  `;

  det.querySelectorAll('[data-mig-provider]').forEach((btn) => {
    btn.addEventListener('click', () => {
      migrationState.selectedProvider = btn.getAttribute('data-mig-provider');
      migrationState.preview = null;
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

  const handleFileUpload = async (file) => {
    if (!file) return;
    try {
      const buf = await file.arrayBuffer();
      const b64 = arrayBufferToBase64(buf);
      migrationState.lastReport = null;
      migrationState.localPath = '';
      migrationState.preview = await api('/api/migration/preview-file', {
        providerId: migrationState.selectedProvider,
        filename: file.name,
        contentBase64: b64
      });
      renderMigrationCenter(det);
    } catch (e) {
      showToast(e.message);
    }
  };

  $('btnMigChooseFile')?.addEventListener('click', (e) => {
    e.stopPropagation();
    $('migFileInput')?.click();
  });
  $('migDropZone')?.addEventListener('click', () => $('migFileInput')?.click());
  $('migDropZone')?.addEventListener('dragover', (e) => {
    e.preventDefault();
    $('migDropZone').classList.add('over');
  });
  $('migDropZone')?.addEventListener('dragleave', () => {
    $('migDropZone').classList.remove('over');
  });
  $('migDropZone')?.addEventListener('drop', (e) => {
    e.preventDefault();
    $('migDropZone').classList.remove('over');
    const file = e.dataTransfer?.files?.[0];
    if (file) handleFileUpload(file);
  });
  $('migFileInput')?.addEventListener('change', (e) => {
    const file = e.target.files?.[0];
    if (file) handleFileUpload(file);
    e.target.value = '';
  });

  $('btnMigReadLocalPath')?.addEventListener('click', async () => {
    const lp = ($('migLocalPath')?.value || '').trim();
    if (!lp) return;
    try {
      migrationState.localPath = lp;
      migrationState.lastReport = null;
      migrationState.preview = await api('/api/migration/preview-file', {
        providerId: migrationState.selectedProvider,
        localPath: lp
      });
      renderMigrationCenter(det);
    } catch (e) {
      showToast(e.message);
    }
  });

  $('btnMigRunOpCli')?.addEventListener('click', async () => {
    migrationState.busy = true;
    migrationState.lastReport = null;
    renderMigrationCenter(det);
    try {
      migrationState.preview = await api('/api/migration/preview-op-cli', {});
    } catch (e) {
      showToast(e.message);
    } finally {
      migrationState.busy = false;
      renderMigrationCenter(det);
    }
  });

  $('migDedupSelect')?.addEventListener('change', (e) => {
    migrationState.dedupPolicy = e.target.value;
  });
  $('migShredCheck')?.addEventListener('change', (e) => {
    migrationState.shredAfterImport = e.target.checked;
  });
  $('btnMigClear')?.addEventListener('click', () => {
    migrationState.preview = null;
    renderMigrationCenter(det);
  });
  $('btnMigCommit')?.addEventListener('click', async () => {
    if (!migrationState.preview) return;
    migrationState.busy = true;
    renderMigrationCenter(det);
    try {
      const report = await api('/api/migration/commit', {
        items: migrationState.preview.items,
        dedupPolicy: migrationState.dedupPolicy,
        shredLocalPath: migrationState.shredAfterImport ? migrationState.localPath : null
      });
      migrationState.lastReport = report;
      migrationState.preview = null;
      if (report.shreddedSourceFile) {
        migrationState.localPath = '';
        migrationState.shredAfterImport = false;
      }
      showToast(t('migrate.commitSuccess', {
        imported: report.importedCount,
        updated: report.updatedCount,
        skipped: report.skippedCount
      }));
      await refreshAll();
    } catch (e) {
      showToast(e.message);
    } finally {
      migrationState.busy = false;
      renderMigrationCenter(det);
    }
  });
}

async function doLock() {
  await api('/api/identities/lock', {});
  closeModal();
  revealPassword = false;
  revealSshKey = false;
  showToast(`🔒 ${t('auth.lockedToast')}`);
  await refreshAll();
}

// MARK: - Global Event Wiring & Keyboard Shortcuts (Ctrl+N, Ctrl+L, Ctrl+Shift+S, Ctrl+F)
$('btnWelcomeCreate').addEventListener('click', openCreateIdentityModal);
$('btnWelcomePair').addEventListener('click', openPairingModal);
$('btnWelcomeRecover').addEventListener('click', openRecoveryModal);
$('btnUnlockCreate').addEventListener('click', openCreateIdentityModal);
$('btnUnlockPair').addEventListener('click', openPairingModal);
$('btnUnlockRecover').addEventListener('click', openRecoveryModal);
$('btnToggleUnlockPw').addEventListener('click', () => {
  const inp = $('unlockPassword');
  inp.type = inp.type === 'password' ? 'text' : 'password';
});
$('unlockIdentitySelect').addEventListener('change', async (e) => {
  await api('/api/identities/switch', { profileId: e.target.value });
  $('unlockPassword').value = '';
  await refreshAll();
});
$('btnUnlockSubmit').addEventListener('click', async () => {
  $('unlockErr').textContent = '';
  const pw = $('unlockPassword').value;
  if (!pw) { $('unlockErr').textContent = '请输入主密码'; return; }
  $('btnUnlockSubmit').disabled = true;
  $('btnUnlockSubmit').textContent = '正在执行 Argon2id 解包根密钥…';
  try {
    await api('/api/identities/unlock', { identityId: $('unlockIdentitySelect').value, masterPassword: pw });
    $('unlockPassword').value = '';
    await refreshAll();
  } catch (e) {
    $('unlockErr').textContent = e.message;
  } finally {
    $('btnUnlockSubmit').disabled = false;
    $('btnUnlockSubmit').textContent = '离线解锁保险库';
  }
});
$('unlockPassword').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('btnUnlockSubmit').click(); });

$('btnTbNew').addEventListener('click', () => openItemEditorModal(null));
$('btnTbSync').addEventListener('click', async () => { nav = 'syncCenter'; await refreshAll(); });
$('btnTbTheme').addEventListener('click', () => { document.body.classList.toggle('dark'); });
$('btnTbLock').addEventListener('click', doLock);

$('sideIdentitySwitch').addEventListener('change', async (e) => {
  await api('/api/identities/switch', { profileId: e.target.value });
  await refreshAll();
});
$('btnSideCreateId').addEventListener('click', openCreateIdentityModal);
$('btnSidePair').addEventListener('click', openPairingModal);
$('sideSyncCard').addEventListener('click', async () => {
  nav = (state?.conflicts?.length > 0) ? 'conflicts' : 'syncCenter';
  await refreshAll();
});
document.querySelectorAll('.side-item').forEach((el) => {
  el.addEventListener('click', async () => {
    nav = el.dataset.nav;
    await refreshAll();
  });
});

$('btnModalClose').addEventListener('click', closeModal);
$('modalBackdrop').addEventListener('click', (e) => { if (e.target === $('modalBackdrop')) closeModal(); });

window.addEventListener('keydown', (e) => {
  if (!state?.isUnlocked) return;
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'n') { e.preventDefault(); openItemEditorModal(null); }
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'l') { e.preventDefault(); doLock(); }
  if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 's') { e.preventDefault(); nav = 'syncCenter'; refreshAll(); }
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'f') { e.preventDefault(); $('midSearch')?.focus(); }
  if (e.key === 'Escape') closeModal();
});

(async () => {
  await window.KeyfoldI18n.init();
  window.KeyfoldI18n.onChange(() => render());
  await refreshAll();
})();
