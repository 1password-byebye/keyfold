'use strict';

// Device names and addresses come from the network. They only ever reach the page through
// `textContent` or an input's `value`, never as markup.

const $ = (id) => document.getElementById(id);
const LANGUAGE_NAMES = { 'zh-Hans': '简体中文', 'zh-Hant': '繁體中文', en: 'English', ja: '日本語', ru: 'Русский' };
const DAY = 86400;
const REFRESH_MS = 15000;
const SITE = 'https://1password-byebye.github.io/keyfold/';
const RELEASE_NOTES = 'https://github.com/1password-byebye/keyfold/releases/tag/v';

let lang = pickLanguage();
let csrf = '';
let tab = 'overview';
let overview = null;
let devices = [];
let logEntries = [];
let settingsDirty = false;
let nasBackups = [];
let nasDirty = false;
let refreshTimer = 0;
let updateState = 'current'; // or 'checking', 'latest', 'found', 'failed'
let newVersion = '';

// MARK: Text

function pickLanguage() {
  let saved = null;
  try { saved = localStorage.getItem('kf-language'); } catch { /* storage may be blocked */ }
  if (saved && LOCALES[saved]) return saved;
  for (const tag of navigator.languages || [navigator.language || 'en']) {
    const low = tag.toLowerCase();
    if (/^zh\b.*(hant|tw|hk|mo)/.test(low)) return 'zh-Hant';
    if (low.startsWith('zh')) return 'zh-Hans';
    const base = low.split('-')[0];
    if (LOCALES[base]) return base;
  }
  return 'en';
}

function t(key, vars = {}) {
  const text = LOCALES[lang][key] ?? LOCALES.en[key] ?? key;
  return text.replace(/\{(\w+)\}/g, (all, name) => (name in vars ? String(vars[name]) : all));
}

function translatePage() {
  document.documentElement.lang = lang;
  document.title = t('app.title');
  for (const node of document.querySelectorAll('[data-t]')) node.textContent = t(node.dataset.t);
  for (const node of document.querySelectorAll('[data-t-placeholder]')) node.placeholder = t(node.dataset.tPlaceholder);
  for (const node of document.querySelectorAll('[data-t-label]')) node.setAttribute('aria-label', t(node.dataset.tLabel));
  for (const node of document.querySelectorAll('.status, .error')) node.textContent = '';
}

function errorText(code) {
  const key = 'error.' + code;
  return LOCALES.en[key] ? t(key) : t('error.unknown', { code });
}

const number = (n) => new Intl.NumberFormat(lang).format(n);

function bytes(n) {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return new Intl.NumberFormat(lang, { maximumFractionDigits: i ? 1 : 0 }).format(n) + ' ' + units[i];
}

const dateTime = (unix) => new Intl.DateTimeFormat(lang, { dateStyle: 'medium', timeStyle: 'short' }).format(unix * 1000);

function ago(unix) {
  if (!unix) return t('time.never');
  // Use the NAS clock on both sides. The browser's clock may differ.
  const seconds = Math.max(0, overview.now_unix - unix);
  if (seconds < 60) return t('time.now');
  const [value, unit] = seconds < 3600 ? [seconds / 60, 'minute'] : seconds < DAY ? [seconds / 3600, 'hour'] : [seconds / DAY, 'day'];
  return new Intl.RelativeTimeFormat(lang, { numeric: 'auto' }).format(-Math.floor(value), unit);
}

// MARK: DOM

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === 'class') node.className = value;
    else if (key === 'onclick') node.addEventListener('click', value);
    else node[key] = value;
  }
  node.append(...children.filter((c) => c !== null && c !== undefined && c !== ''));
  return node;
}

function icon(name) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('class', 'ico');
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  use.setAttribute('href', '#i-' + name);
  svg.append(use);
  return svg;
}

const button = (label, style, onclick) => el('button', { type: 'button', class: 'btn small ' + style, onclick }, label);
const empty = (key) => el('p', { class: 'hint' }, t(key));

// Chinese and Japanese sentences follow each other without a space.
const sentences = (parts) => parts.join(/^(zh|ja)/.test(lang) ? '' : ' ');

function setStatus(id, text, kind = '') {
  $(id).textContent = text;
  $(id).className = 'status ' + kind;
}

async function whileBusy(node, work) {
  node.disabled = true;
  try { return await work(); } finally { node.disabled = false; }
}

// MARK: Requests

class ApiError extends Error {
  constructor(code) { super(code); this.code = code; }
}

async function api(path, body) {
  const options = { credentials: 'same-origin', headers: {} };
  if (body) {
    options.method = 'POST';
    options.headers = { 'Content-Type': 'application/json', 'X-Keyfold-CSRF': csrf };
    options.body = JSON.stringify(body);
  }
  let res;
  try { res = await fetch('/admin/api/' + path, options); } catch { throw new ApiError('offline'); }
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && data.error === 'admin_session_required') {
    if (csrf) showLogin(t('login.expired'));
    throw new ApiError(data.error);
  }
  if (!res.ok) throw new ApiError(data.error || 'http_' + res.status);
  return data;
}

/** Runs a device action, then reloads. Problems are shown instead of being swallowed. */
async function act(node, path, body = {}) {
  await whileBusy(node, async () => {
    try { await api(path, body); } catch (err) { await tell(errorText(err.code)); }
    await refresh();
  });
}

// MARK: Dialogs

function ask({ title, body = '', note = '', input = null, confirm, danger = false, cancel = true }) {
  const dialog = $('askDialog');
  $('askTitle').textContent = title;
  $('askBody').textContent = body;
  $('askNote').textContent = note;
  $('askNote').hidden = !note;
  $('askInput').hidden = input === null;
  $('askInput').required = input !== null;
  $('askInput').value = input ?? '';
  $('askInput').setAttribute('aria-label', title);
  $('askCancel').hidden = !cancel;
  $('askConfirm').textContent = confirm;
  $('askConfirm').className = 'btn ' + (danger ? 'danger' : 'primary');
  return new Promise((resolve) => {
    let answer = null;
    $('askForm').onsubmit = () => { answer = input === null ? true : $('askInput').value.trim(); };
    dialog.onclose = () => resolve(answer);
    dialog.showModal();
  });
}

const tell = (title) => ask({ title, confirm: t('app.ok'), cancel: false });

async function copyText(field) {
  if (window.isSecureContext && navigator.clipboard) {
    try { await navigator.clipboard.writeText(field.value); return true; } catch { /* fall through */ }
  }
  // Browsers only offer the clipboard API over HTTPS. DSM opens this page over HTTP, where
  // copying a selection still works.
  field.focus();
  field.select();
  try { return document.execCommand('copy'); } catch { return false; }
}

/** Shows values that cannot be displayed again. */
function showSecrets(title, body, fields) {
  $('secretTitle').textContent = title;
  $('secretBody').textContent = body;
  setStatus('copyStatus', '');
  $('secretFields').replaceChildren(...fields.map(([label, value]) => {
    const field = el('input', { class: 'mono', readOnly: true, value, onclick: () => field.select() });
    field.setAttribute('aria-label', label);
    const copy = el('button', { type: 'button', class: 'btn secondary', onclick: async () => {
      const copied = await copyText(field);
      setStatus('copyStatus', copied ? t('secret.copied', { label }) : t('secret.copyManually'), copied ? 'ok' : 'error');
    } }, icon('copy'), t('secret.copy'));
    return el('div', { class: 'secret' }, el('small', {}, label), el('div', {}, field, copy));
  }));
  $('secretDialog').showModal();
}

function showToken(name, token) {
  const fields = [[t('secret.token'), token]];
  if (overview?.public_url) fields.unshift([t('secret.address'), overview.public_url]);
  showSecrets(t('secret.tokenTitle', { name }), t('secret.tokenBody'), fields);
}

// MARK: Session

function showLogin(message = '') {
  csrf = '';
  overview = null;
  clearTimeout(refreshTimer);
  for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
  $('secretFields').replaceChildren();
  $('dashboard').hidden = true;
  $('logout').hidden = true;
  $('loginView').hidden = false;
  $('loginError').textContent = message;
  $('loginPassword').focus();
}

async function showDashboard() {
  $('loginView').hidden = true;
  $('dashboard').hidden = false;
  $('logout').hidden = false;
  settingsDirty = false;
  nasDirty = false;
  openTab(location.hash.slice(1));
  await refresh();
  $('guide').open = overview !== null && overview.active_devices === 0;
  if (overview?.build && updateState === 'current' && updateChoice() === 'on') checkForUpdate();
}

function openTab(name) {
  tab = document.querySelector(`[data-panel="${CSS.escape(name)}"]`) ? name : 'overview';
  for (const node of document.querySelectorAll('[data-tab]')) node.setAttribute('aria-selected', String(node.dataset.tab === tab));
  for (const node of document.querySelectorAll('[data-panel]')) node.hidden = node.dataset.panel !== tab;
  history.replaceState(null, '', '#' + tab);
  if (tab === 'log' && csrf) loadLog();
}

async function refresh() {
  clearTimeout(refreshTimer);
  if (!csrf) return;
  try {
    const [nextOverview, nextDevices, nextBackups] = await Promise.all([api('overview'), api('devices'), api('backups')]);
    overview = nextOverview;
    devices = nextDevices.devices;
    nasBackups = nextBackups.files;
    render();
    if (tab === 'log') await loadLog();
  } catch (err) {
    if (csrf && overview) renderAttention([['danger', errorText(err.code)]]);
  }
  if (csrf) refreshTimer = setTimeout(refreshWhenVisible, REFRESH_MS);
}

function refreshWhenVisible() {
  if (document.hidden || document.querySelector('dialog[open]')) refreshTimer = setTimeout(refreshWhenVisible, REFRESH_MS);
  else refresh();
}

// MARK: Rendering

function render() {
  if (!overview) return;
  renderOverview();
  renderDevices();
  renderData();
  renderSettings();
  renderUpdate();
}

function attentionItems() {
  const items = [];
  const scrub = overview.last_scrub;
  if (scrub && !scrub.healthy) items.push(['danger', t('attention.check'), 'data']);
  if (overview.pending_devices) items.push(['warn', t('attention.pending', { count: overview.pending_devices }), 'devices']);
  if (overview.disk_total_bytes && overview.disk_free_bytes < Math.max(2 ** 30, overview.disk_total_bytes * 0.05)) {
    items.push(['danger', t('attention.disk', { free: bytes(overview.disk_free_bytes) }), 'data']);
  }
  if (overview.spaces.some((s) => s.bytes >= overview.max_space_bytes * 0.8)) items.push(['warn', t('attention.quota'), 'settings']);
  const nas = overview.nas_backup;
  if (nas?.error) items.push(['danger', t('attention.nasBackup', { reason: errorText(nas.error) }), 'data']);
  if (overview.alerts?.failed) items.push(['warn', t('attention.alert'), 'settings']);
  if (updateState === 'found') items.push(['warn', t('update.found', { version: newVersion }), 'settings']);
  if (overview.spaces.length && !nas?.every_days) {
    const last = overview.last_backup_unix;
    if (!last) items.push(['warn', t('attention.noBackup'), 'data']);
    else if (overview.now_unix - last > 30 * DAY) items.push(['warn', t('attention.oldBackup', { when: ago(last) }), 'data']);
  }
  return items.length ? items : [['ok', t('attention.none')]];
}

function renderAttention(items) {
  $('attention').replaceChildren(...items.map(([kind, text, target]) => el('div', { class: 'notice ' + kind },
    icon(kind === 'ok' ? 'check' : 'warning'), el('p', {}, text),
    target && target !== tab ? button(t('attention.open'), 'secondary', () => openTab(target)) : null)));
  if (overview.build && updateChoice() === null) {
    $('attention').append(el('div', { class: 'notice ask' }, icon('download'), el('p', {}, t('update.ask')),
      button(t('update.askOff'), 'secondary', () => chooseUpdates('off')), button(t('update.askOn'), 'primary', () => chooseUpdates('on'))));
  }
}

function renderCheck(report) {
  const box = $('checkResult');
  box.className = 'notice ' + (report ? (report.healthy ? 'ok' : 'danger') : '');
  if (!report) { box.textContent = t('check.never'); return; }
  const when = dateTime(report.checked_at_unix);
  const text = report.healthy
    ? t('check.ok', { when, spaces: number(report.spaces_checked), records: number(report.objects_checked) })
    : t('check.bad', { when, list: report.corrupted.join(', ') });
  box.replaceChildren(icon(report.healthy ? 'check' : 'warning'), el('p', {}, text));
}

function syncPort() { return overview.sync_addr.split(':').pop(); }

function renderOverview() {
  renderAttention(attentionItems());
  $('statDevices').textContent = number(overview.active_devices);
  const lastSeen = Math.max(0, ...devices.map((d) => d.last_seen_unix));
  $('statLastSync').textContent = t('stat.lastSync', { when: ago(lastSeen) });
  $('statSpaces').textContent = number(overview.spaces.length);
  $('statRecords').textContent = number(overview.total_objects);
  $('statBytes').textContent = t('stat.used', { size: bytes(overview.total_bytes) });
  $('statDisk').textContent = overview.disk_total_bytes ? bytes(overview.disk_free_bytes) : '—';
  $('statDiskTotal').textContent = overview.disk_total_bytes ? t('stat.diskTotal', { size: bytes(overview.disk_total_bytes) }) : t('stat.diskUnknown');
  if (!$('runCheck').disabled) renderCheck(overview.last_scrub);
  $('guideProxy').textContent = t('guide.proxy', { port: syncPort() });
  $('about').textContent = t('about', { version: overview.version, since: dateTime(overview.started_at_unix), address: overview.sync_addr || '—' });
}

function scopeText(scope) { return scope === '*' ? t('scope.all') : t('scope.one', { id: shortId(scope) }); }
function shortId(id) { return id.length > 14 ? id.slice(0, 9) + '…' + id.slice(-4) : id; }

function deviceRow(d) {
  const actions = [];
  if (d.status === 'pending') {
    actions.push(button(t('pending.approve'), 'primary', (e) => act(e.currentTarget, `devices/${d.id}/approve`)));
    actions.push(button(t('pending.reject'), 'danger', (e) => act(e.currentTarget, `devices/${d.id}/reject`)));
  } else if (d.status === 'active') {
    actions.push(button(t('devices.rename'), 'secondary', (e) => renameDevice(e.currentTarget, d)));
    actions.push(button(t('devices.newToken'), 'secondary', (e) => replaceToken(e.currentTarget, d)));
    actions.push(button(t('devices.revoke'), 'danger', (e) => revokeDevice(e.currentTarget, d)));
  } else {
    actions.push(button(t('devices.forget'), 'secondary', (e) => act(e.currentTarget, `devices/${d.id}/forget`)));
  }
  const detail = d.status === 'pending'
    ? t('pending.detail', { code: d.code, ip: d.source_ip, when: ago(d.created_at_unix) })
    : t('devices.detail', { seen: ago(d.last_seen_unix), uploads: number(d.uploaded_objects), added: dateTime(d.created_at_unix) });
  return el('div', { class: 'row' },
    el('div', { class: 'row-main' }, el('strong', {}, d.name), el('small', {}, scopeText(d.space_scope)), el('small', {}, detail)),
    el('div', { class: 'row-actions' }, ...actions));
}

function renderDevices() {
  const by = (status) => devices.filter((d) => d.status === status);
  const pending = by('pending');
  const revoked = by('revoked');
  $('pendingBadge').hidden = !pending.length;
  $('pendingBadge').textContent = pending.length;
  $('pendingCard').hidden = !pending.length;
  $('pendingList').replaceChildren(...pending.map(deviceRow));
  const active = by('active').sort((a, b) => b.last_seen_unix - a.last_seen_unix);
  $('deviceList').replaceChildren(...(active.length ? active.map(deviceRow) : [empty('devices.empty')]));
  $('revokedBox').hidden = !revoked.length;
  $('revokedTitle').textContent = t('devices.revoked', { count: revoked.length });
  $('revokedList').replaceChildren(...revoked.map(deviceRow));

  const select = $('issueScope');
  const chosen = select.value || '*';
  const options = [['*', t('scope.all')], ...overview.spaces.map((s) => [s.space_id, shortId(s.space_id)]), ['custom', t('issue.other')]];
  select.replaceChildren(...options.map(([value, label]) => el('option', { value }, label)));
  select.value = options.some(([value]) => value === chosen) ? chosen : '*';
  updateCustomScope();
}

function updateCustomScope() {
  const custom = $('issueScope').value === 'custom';
  $('issueCustomField').hidden = !custom;
  $('issueCustom').required = custom;
}

function renderData() {
  $('spaceList').replaceChildren(...(overview.spaces.length ? overview.spaces.map((s) => {
    const usage = el('meter', { min: 0, max: overview.max_space_bytes, high: overview.max_space_bytes * 0.8, value: s.bytes });
    usage.setAttribute('aria-label', t('spaces.usage'));
    return el('div', { class: 'row' },
      el('div', { class: 'row-main' }, el('code', {}, s.space_id),
        el('small', {}, t('spaces.detail', { records: number(s.object_count), when: ago(s.last_write_unix) })),
        s.has_root_wrap ? null : el('small', { class: 'error' }, t('spaces.noKey'))),
      el('div', { class: 'row-main' }, usage, el('small', {}, t('spaces.used', { used: bytes(s.bytes), limit: bytes(overview.max_space_bytes) }))));
  }) : [empty('spaces.empty')]));
  const last = overview.last_backup_unix;
  $('backupLast').textContent = last ? t('backup.last', { when: dateTime(last) }) : t('backup.never');
  $('backup').disabled = !overview.spaces.length;
  renderNasBackup();
}

function renderNasBackup() {
  const nas = overview.nas_backup;
  $('nasCard').hidden = !nas;
  if (!nas) return;
  $('nasHint').textContent = t('nas.hint', { folder: nas.folder });
  $('nasFields').disabled = !nas.editable;
  if (!nasDirty) {
    $('nasEvery').value = String(nas.every_days);
    $('nasKeep').value = nas.keep;
  }
  if (!$('nasRun').disabled) {
    const when = nas.last_run_unix ? dateTime(nas.last_run_unix) : '';
    const text = !when ? t('nas.never') : nas.error ? t('nas.failed', { when, reason: errorText(nas.error) }) : t('nas.ok', { when });
    const lastOk = nas.error && nas.last_ok_unix ? ' ' + t('nas.lastOk', { when: dateTime(nas.last_ok_unix) }) : '';
    $('nasResult').className = 'notice ' + (!when ? '' : nas.error ? 'danger' : 'ok');
    $('nasResult').replaceChildren(...(when ? [icon(nas.error ? 'warning' : 'check')] : []), el('p', {}, text + lastOk));
  }
  $('nasList').replaceChildren(...nasBackups.map((file) => el('div', { class: 'row' },
    el('div', { class: 'row-main' }, el('strong', {}, dateTime(file.created_unix)), el('small', {}, `${bytes(file.bytes)} · ${file.name}`)),
    el('div', { class: 'row-actions' }, button(t('nas.restore'), 'secondary', (e) => restoreNasBackup(e.currentTarget, file))))));
}

function renderSettings() {
  $('settingsFields').disabled = !overview.settings_editable;
  $('settingsLocked').hidden = overview.settings_editable;
  $('alertCard').hidden = !overview.alerts;
  for (const node of document.querySelectorAll('[data-address]')) node.hidden = !overview.address_editable;
  $('setPort').required = overview.address_editable;
  $('addressFixed').hidden = overview.address_editable;
  $('passwordFields').disabled = !overview.password_editable;
  $('passwordLocked').hidden = overview.password_editable;
  if (settingsDirty) return;
  $('setAddress').value = overview.public_url;
  $('setPort').value = syncPort();
  $('setListen').value = /^(127\.|\[::1\])/.test(overview.sync_addr) ? 'loopback' : 'lan';
  $('setQuota').value = Math.round(overview.max_space_bytes / 2 ** 20);
}

// MARK: Devices

async function renameDevice(node, d) {
  const name = await ask({ title: t('devices.renameTitle'), input: d.name, confirm: t('app.save') });
  if (name && name !== d.name) await act(node, `devices/${d.id}/rename`, { name });
}

async function replaceToken(node, d) {
  const yes = await ask({ title: t('devices.newTokenTitle', { name: d.name }), body: t('devices.newTokenBody'), confirm: t('devices.newToken') });
  if (!yes) return;
  await whileBusy(node, async () => {
    try { showToken(d.name, (await api(`devices/${d.id}/token`, {})).token); } catch (err) { await tell(errorText(err.code)); }
  });
  refresh();
}

async function revokeDevice(node, d) {
  const yes = await ask({
    title: t('devices.revokeTitle', { name: d.name }), body: t('devices.revokeBody'), note: t('devices.revokeNote'),
    confirm: t('devices.revoke'), danger: true,
  });
  if (yes) await act(node, `devices/${d.id}/revoke`);
}

async function issueDevice(event) {
  event.preventDefault();
  const name = $('issueName').value.trim();
  const scope = $('issueScope').value === 'custom' ? $('issueCustom').value.trim() : $('issueScope').value;
  await whileBusy(event.submitter, async () => {
    try {
      const { token } = await api('devices/issue', { name, space_scope: scope });
      event.target.reset();
      showToken(name, token);
    } catch (err) { await tell(errorText(err.code)); }
  });
  refresh();
}

// MARK: Data

async function runCheck() {
  const box = $('checkResult');
  await whileBusy($('runCheck'), async () => {
    box.className = 'notice';
    box.textContent = t('check.running');
    try { renderCheck(await api('verify', {})); } catch (err) { box.className = 'notice danger'; box.textContent = errorText(err.code); }
  });
  refresh();
}

async function downloadBackup() {
  await whileBusy($('backup'), async () => {
    setStatus('backupStatus', t('backup.preparing'));
    try {
      const { id, bytes: size } = await api('backup', {});
      el('a', { href: '/admin/api/backup.tar?id=' + encodeURIComponent(id), download: '' }).click();
      setStatus('backupStatus', t('backup.started', { size: bytes(size) }), 'ok');
      setTimeout(refresh, 3000);
    } catch (err) { setStatus('backupStatus', errorText(err.code), 'error'); }
  });
}

async function runNasBackup() {
  await whileBusy($('nasRun'), async () => {
    $('nasResult').className = 'notice';
    $('nasResult').textContent = t('nas.running');
    // A failure is stored by the service, so the refresh below shows it.
    try { await api('backups', {}); } catch (err) { if (err.code === 'transfer_busy') await tell(errorText(err.code)); }
  });
  refresh();
}

async function saveNasPlan(event) {
  event.preventDefault();
  await whileBusy(event.submitter, async () => {
    try {
      await api('backup-plan', { every_days: $('nasEvery').value, keep: $('nasKeep').value });
      nasDirty = false;
      setStatus('nasStatus', t('nas.saved'), 'ok');
      await refresh();
    } catch (err) { setStatus('nasStatus', errorText(err.code), 'error'); }
  });
}

const confirmRestore = (name) => ask({
  title: t('restore.confirmTitle', { name }), body: t('restore.confirmBody'), note: t('restore.confirmNote'), confirm: t('restore.confirm'),
});

function showRestored(id, result) {
  const parts = [];
  if (result.restored.length || !result.repaired.length) parts.push(t('restore.done', { count: result.restored.length }));
  for (const kind of ['repaired', 'skipped', 'incomplete']) {
    if (result[kind].length) parts.push(t('restore.' + kind, { count: result[kind].length }));
  }
  setStatus(id, sentences(parts), result.incomplete.length ? 'error' : 'ok');
}

async function restoreNasBackup(node, file) {
  if (!await confirmRestore(dateTime(file.created_unix))) return;
  await whileBusy(node, async () => {
    setStatus('nasStatus', t('nas.restoring'));
    try {
      showRestored('nasStatus', await api(`backups/${file.name}/restore`, {}));
    } catch (err) { setStatus('nasStatus', errorText(err.code), 'error'); }
  });
  refresh();
}

async function restoreBackup() {
  const file = $('restoreFile').files[0];
  $('restoreFile').value = '';
  if (!file) return;
  if (!await confirmRestore(file.name)) return;
  await whileBusy($('restore'), async () => {
    const bar = $('restoreProgress');
    bar.hidden = false;
    bar.value = 0;
    setStatus('restoreStatus', t('restore.uploading'));
    try {
      const result = await upload(file, (percent) => {
        bar.value = percent;
        if (percent === 100) setStatus('restoreStatus', t('restore.checking'));
      });
      showRestored('restoreStatus', result);
    } catch (err) { setStatus('restoreStatus', errorText(err.code), 'error'); }
    bar.hidden = true;
  });
  refresh();
}

/** `fetch` cannot report upload progress. */
function upload(file, onProgress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/admin/api/restore');
    xhr.setRequestHeader('Content-Type', 'application/x-tar');
    xhr.setRequestHeader('X-Keyfold-CSRF', csrf);
    xhr.responseType = 'json';
    xhr.upload.onprogress = (e) => { if (e.lengthComputable) onProgress(Math.round((e.loaded / e.total) * 100)); };
    xhr.onload = () => (xhr.status === 200 ? resolve(xhr.response) : reject(new ApiError(xhr.response?.error || 'http_' + xhr.status)));
    xhr.onerror = () => reject(new ApiError('offline'));
    xhr.send(file);
  });
}

// MARK: Updates

/** 'on', 'off', or null until somebody answers in this browser. */
function updateChoice(answer) {
  try {
    if (answer) localStorage.setItem('kf-updates', answer);
    return localStorage.getItem('kf-updates');
  } catch { return 'off'; /* storage may be blocked */ }
}

function chooseUpdates(answer) {
  updateChoice(answer);
  render();
  if (answer === 'on') checkForUpdate();
}

const updateChannel = () => (overview.version.includes('-') ? 'preview' : 'stable');

/**
 * The browser asks, so the service itself never goes online. A worker from a `data:` address has no
 * origin, which keeps the address of this console out of the request.
 */
function fetchRelease(channel) {
  const code = `fetch('${SITE}update/${channel}.json').then((r) => r.text()).then(postMessage, () => postMessage(''))`;
  return new Promise((resolve) => {
    const worker = new Worker('data:text/javascript,' + encodeURIComponent(code));
    worker.onmessage = (e) => { worker.terminate(); resolve(e.data); };
    worker.onerror = () => resolve('');
  });
}

async function checkForUpdate() {
  const { build } = overview;
  updateState = 'checking';
  renderUpdate();
  try {
    // Only shows a version. Package Center or Docker does the update, so the signatures are not checked.
    const release = JSON.parse(JSON.parse(await fetchRelease(updateChannel())).payload);
    if (!Number.isInteger(release.build) || !/^\d+\.\d+\.\d+(-[a-z]+\.\d+)?$/.test(release.version)) throw new Error();
    newVersion = release.version;
    updateState = release.build > build ? 'found' : 'latest';
  } catch { updateState = 'failed'; }
  render();
}

function renderUpdate() {
  $('updateCard').hidden = !overview.build;
  $('updateCheck').disabled = updateState === 'checking';
  $('updateAutomatic').checked = updateChoice() === 'on';
  const found = updateState === 'found';
  $('updateResult').className = 'notice ' + ({ found: 'warn', latest: 'ok', failed: 'danger' }[updateState] ?? '');
  $('updateResult').replaceChildren(
    el('p', {}, t('update.' + updateState, { version: found ? newVersion : overview.version })),
    found ? el('a', { class: 'btn small secondary', href: RELEASE_NOTES + newVersion, target: '_blank', rel: 'noreferrer' }, t('update.notes')) : '');
  $('updateHow').hidden = !overview.package && !found;
  $('updateHowText').textContent = overview.package ? t('update.package') : t('update.container', { version: newVersion });
  $('updateHowCode').value = overview.package
    ? `${SITE}synology/${updateChannel()}/${overview.package}.json` : 'docker compose pull && docker compose up -d';
}

// MARK: Log

const LOG_RULES = [
  [/^\/admin\/api\/login$/, 'login'], [/^\/admin\/api\/devices\/issue$/, 'issue'], [/\/reject-all$/, 'reject'],
  [/^\/admin\/api\/devices\/.+\/(approve|reject|revoke|rename|token|forget)$/, null], [/^\/admin\/api\/verify$/, 'check'],
  [/^\/admin\/api\/backup$/, 'backup'], [/^\/admin\/api\/backup\.tar$/, 'download'], [/^\/admin\/api\/restore$/, 'restore'],
  [/^\/admin\/api\/backups$/, 'nasBackup'], [/^\/admin\/api\/backup-plan$/, 'nasPlan'], [/^\/admin\/api\/alert$/, 'alert'],
  [/^\/admin\/api\/settings$/, 'settings'], [/^\/admin\/api\/password$/, 'password'], [/^\/v0\/enroll$/, 'enroll'],
  [/\/root-wrap$/, 'key'], [/\/(summary|objects)$/, 'poll'], [/\/objects\/[^/]+$/, 'record'], [/^\/v0\/spaces\//, 'sync'],
];

function logTitle(entry) {
  for (const [pattern, name] of LOG_RULES) {
    const match = pattern.exec(entry.action);
    if (!match) continue;
    const key = name ?? match[1];
    if (key === 'record' || key === 'key') return t(`event.${key}${entry.method === 'PUT' ? 'Put' : 'Get'}`);
    return t('event.' + key);
  }
  return `${entry.method} ${entry.action}`;
}

const isFailure = (e) => e.status >= 400;
const isRoutine = (e) => e.method === 'GET' && e.action.startsWith('/v0/') && !isFailure(e);

async function loadLog() {
  try { logEntries = (await api('audit')).entries; } catch { return; }
  renderLog();
}

function actorName(entry) {
  if (entry.actor === 'admin') return t('actor.admin');
  if (entry.actor === 'schedule') return t('actor.schedule');
  if (entry.actor === 'anonymous') return t('actor.unknown');
  return entry.actor;
}

function renderLog() {
  const filter = $('logFilter').value;
  const query = $('logSearch').value.trim().toLowerCase();
  const shown = logEntries.filter((e) => {
    if (filter === 'failed' && !isFailure(e)) return false;
    if (filter === 'important' && isRoutine(e)) return false;
    return !query || [logTitle(e), actorName(e), e.client_ip, e.action, e.detail].some((v) => v.toLowerCase().includes(query));
  }).slice(0, 300);
  $('logList').replaceChildren(...(shown.length ? shown.map((e) => el('div', { class: 'row' + (isFailure(e) ? ' failed' : '') },
    el('time', {}, dateTime(e.ts_unix)),
    el('div', { class: 'row-main' },
      el('strong', {}, isFailure(e) ? t('log.failedEvent', { event: logTitle(e), status: e.status }) : logTitle(e)),
      el('small', {}, [actorName(e), e.client_ip, e.detail].filter((v) => v && v !== '-').join(' · '))))) : [empty('log.empty')]));
}

// MARK: Settings

async function saveSettings(event) {
  event.preventDefault();
  await whileBusy(event.submitter, async () => {
    try {
      const saved = await api('settings', {
        public_url: $('setAddress').value.trim(), sync_port: $('setPort').value.trim(),
        listen: $('setListen').value, quota_mib: $('setQuota').value.trim(),
      });
      settingsDirty = false;
      const port = $('setPort').value.trim();
      const manual = saved.firewall_updated === false;
      const parts = [t('settings.saved')];
      if (manual) parts.push(t('settings.firewall', { port }));
      setStatus('settingsStatus', sentences(parts), manual ? 'warn' : 'ok');
      await refresh();
    } catch (err) { setStatus('settingsStatus', errorText(err.code), 'error'); }
  });
}

async function testAlert() {
  await whileBusy($('alertTest'), async () => {
    setStatus('alertStatus', t('alert.sending'));
    try {
      await api('alert-test', {});
      setStatus('alertStatus', t('alert.sent'), 'ok');
    } catch (err) { setStatus('alertStatus', errorText(err.code), 'error'); }
  });
}

async function savePassword(event) {
  event.preventDefault();
  const next = $('passNew').value;
  if (next !== $('passRepeat').value) return setStatus('passwordStatus', t('password.mismatch'), 'error');
  await whileBusy(event.submitter, async () => {
    try {
      const { generated } = await api('password', { current: $('passCurrent').value, new: next });
      event.target.reset();
      setStatus('passwordStatus', t('password.saved'), 'ok');
      if (generated) showSecrets(t('secret.passwordTitle'), t('secret.passwordBody'), [[t('secret.password'), generated]]);
    } catch (err) { setStatus('passwordStatus', errorText(err.code), 'error'); }
  });
}

async function login(event) {
  event.preventDefault();
  $('loginError').textContent = '';
  await whileBusy(event.submitter ?? $('loginForm').querySelector('button'), async () => {
    try {
      csrf = (await api('login', { secret: $('loginPassword').value.trim() })).csrf_token;
      $('loginPassword').value = '';
      await showDashboard();
    } catch (err) { $('loginError').textContent = errorText(err.code); }
  });
}

// MARK: Start

function start() {
  for (const [id, name] of Object.entries(LANGUAGE_NAMES)) $('language').append(el('option', { value: id }, name));
  $('language').value = lang;
  translatePage();
  $('language').onchange = () => {
    lang = $('language').value;
    try { localStorage.setItem('kf-language', lang); } catch { /* this visit only */ }
    translatePage();
    render();
    if (tab === 'log') renderLog();
  };

  const { admin, network } = document.documentElement.dataset;
  if (admin !== 'on') { $('syncOnly').hidden = false; return; }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
  $('networkNotice').hidden = network !== 'public';
  $('httpNotice').hidden = location.protocol === 'https:' || local;

  $('loginForm').onsubmit = login;
  $('logout').onclick = async () => { try { await api('logout', {}); } catch { /* already gone */ } showLogin(); };
  for (const node of document.querySelectorAll('[data-tab]')) node.onclick = () => openTab(node.dataset.tab);
  $('issueForm').onsubmit = issueDevice;
  $('issueScope').onchange = updateCustomScope;
  $('rejectAll').onclick = async (e) => {
    const node = e.currentTarget;
    if (await ask({ title: t('pending.rejectAllTitle'), confirm: t('pending.rejectAll'), danger: true })) await act(node, 'devices/reject-all');
  };
  $('runCheck').onclick = runCheck;
  $('backup').onclick = downloadBackup;
  $('restore').onclick = () => $('restoreFile').click();
  $('restoreFile').onchange = restoreBackup;
  $('nasRun').onclick = runNasBackup;
  $('nasForm').oninput = () => { nasDirty = true; setStatus('nasStatus', ''); };
  $('nasForm').onsubmit = saveNasPlan;
  $('logFilter').onchange = renderLog;
  $('logSearch').oninput = renderLog;
  $('settingsForm').oninput = () => { settingsDirty = true; setStatus('settingsStatus', ''); };
  $('settingsForm').onsubmit = saveSettings;
  $('alertTest').onclick = testAlert;
  $('passwordForm').onsubmit = savePassword;
  $('updateCheck').onclick = checkForUpdate;
  $('updateAutomatic').onchange = () => chooseUpdates($('updateAutomatic').checked ? 'on' : 'off');
  $('updateHowCode').onclick = () => $('updateHowCode').select();
  $('updateCopy').onclick = async () => {
    const copied = await copyText($('updateHowCode'));
    setStatus('updateCopyStatus', t(copied ? 'update.copied' : 'secret.copyManually'), copied ? 'ok' : 'error');
  };
  $('askCancel').onclick = () => $('askDialog').close();
  $('secretClose').onclick = () => $('secretDialog').close();
  $('secretDialog').onclose = () => $('secretFields').replaceChildren();

  fetch('/admin/api/session', { credentials: 'same-origin' })
    .then((res) => (res.ok ? res.json() : null))
    .then((data) => { if (data) { csrf = data.csrf_token; showDashboard(); } else showLogin(); })
    .catch(() => showLogin(t('error.offline')));
}

start();
