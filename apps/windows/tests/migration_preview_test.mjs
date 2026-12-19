import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { setImmediate as flush } from 'node:timers/promises';
import vm from 'node:vm';

const source = readFileSync(new URL('../ui/app.js', import.meta.url), 'utf8');

for (const [control, endpoint] of [
  ['btnMigChooseFile', 'pick-and-preview-file'],
  ['btnMigReadLocalPath', 'preview-file'],
  ['btnMigRunOpCli', 'preview-op-cli'],
]) {
  test(`replacing a preview via ${endpoint} revokes the old selection before I/O`, async () => {
    const nodes = new Map();
    const element = id => {
      if (!nodes.has(id)) nodes.set(id, {
        addEventListener(type, handler) { this[type] = handler; },
        querySelectorAll() { return []; },
        classList: { add() {}, remove() {} },
      });
      return nodes.get(id);
    };
    const gate = Promise.withResolvers();
    const requests = [];
    const context = vm.createContext({
      window: { KeyfoldIcons: { IDENTITY_GLYPH: {}, VAULT_GLYPH: {}, icon() {}, emblem() {}, hydrate() {} },
        KeyfoldI18n: { init: () => new Promise(() => {}), t: key => key }, addEventListener() {} },
      document: { querySelector() {}, querySelectorAll: () => [], getElementById: element, addEventListener() {} },
      crypto: { randomUUID: () => 'window-a' },
      setTimeout() {}, clearTimeout() {}, setInterval() {},
      request(path, body) { requests.push({ path, body }); return gate.promise; },
    });
    const run = code => vm.runInContext(code, context);
    run(source);
    await run(`api = request;
      nav = 'migration';
      lastSessionEpoch = 7;
      state = { sessionEpoch: 7, isUnlocked: true };
      migrationState.providersData = { providers: [] };
      migrationState.preview = { previewId: 'old', summary: {}, items: [] };
      migrationState.localPath = 'old.cxf';
      renderMigrationCenter($('migration'));`);
    element('migLocalPath').value = 'new.cxf';
    element(control).click({ stopPropagation() {} });
    assert.equal(requests[0].path, '/api/migration/' + endpoint);
    assert.equal(requests[0].body.replacesPreviewId, 'old');
    assert.equal(requests[0].body.sessionEpoch, 7);
    assert.equal(requests[0].body.selectionId, 'window-a');
    assert.equal(requests[0].body.selectionSeq, run('migrationState.previewSeq'));
    assert.ok(requests[0].body.selectionSeq > 0);
    assert.equal(run('migrationState.selectionId'), 'window-a');
    assert.equal(run('migrationState.preview'), null);
    run("nav = 'all'");
    element('migration').innerHTML = 'Login detail';
    if (control === 'btnMigChooseFile') gate.resolve({ cancelled: true });
    else gate.reject(Error('source unavailable'));
    await flush();
    assert.equal(element('migration').innerHTML, 'Login detail');
    assert.equal(run('migrationState.preview'), null);
    assert.equal(run('migrationState.localPath'), '');
    assert.equal(run('migrationState.busy'), false);
    await element('btnMigCommit').click();
    assert.equal(requests.length, 1);
  });
}

test('a pending clear completes before the next selection and late callbacks preserve navigation', async () => {
  const nodes = new Map();
  function element(id) {
    if (!nodes.has(id)) nodes.set(id, {
      addEventListener(type, handler) { this[type] = handler; },
      querySelectorAll() { return []; },
      classList: { add() {}, remove() {} },
    });
    return nodes.get(id);
  }
  const clear = Promise.withResolvers();
  const file = Promise.withResolvers();
  const shred = Promise.withResolvers();
  const calls = [];
  const context = vm.createContext({
    window: { KeyfoldIcons: { IDENTITY_GLYPH: {}, VAULT_GLYPH: {}, icon() {}, emblem() {}, hydrate() {} },
      KeyfoldI18n: { init: () => new Promise(() => {}), t: key => key }, addEventListener() {} },
    document: { querySelector() {}, querySelectorAll: () => [], getElementById: element, addEventListener() {} },
    crypto: { randomUUID: () => 'a' },
    setTimeout() {}, clearTimeout() {}, setInterval() {},
    request(path, body) {
      calls.push(path);
      return path.endsWith('clear-preview') ? clear.promise : path.endsWith('shred-source') ? shred.promise : file.promise;
    },
  });
  const run = code => vm.runInContext(code, context);
  run(source);
  await run(`api = request;
    nav = 'migration';
    showModal = closeModal = showToast = () => {};
    lastSessionEpoch = 5;
    state = { sessionEpoch: 5, isUnlocked: true };
    migrationState.providersData = { providers: [] };
    migrationState.selectionId = 'a';
    migrationState.preview = {previewId: 'old', summary:{}, items:[]};
    renderMigrationCenter($('migration'));`);
  element('btnMigClear').click();
  element('btnMigChooseFile').click({ stopPropagation() {} });
  await flush();
  assert.deepEqual(calls, ['/api/migration/clear-preview']);
  clear.resolve({ cleared: true });
  await flush();
  assert.equal(calls[1], '/api/migration/pick-and-preview-file');
  run("nav = 'all'");
  element('migration').innerHTML = 'Account A';
  file.resolve({ previewId:'new', summary:{}, items:[] });
  await flush();
  assert.equal(run('migrationState.preview.previewId'), 'new');
  assert.equal(element('migration').innerHTML, 'Account A');
  await run(`nav = 'migration'; migrationState.preview = null;
    migrationState.lastReport = { importedCount:1, canShredSourceFile:true, shredToken:'report' };
    renderMigrationCenter($('migration'));`);
  element('btnMigShredSource').click();
  const pending = element('btnConfirmMigShred').click();
  run("nav = 'all'");
  element('migration').innerHTML = 'Account B';
  shred.resolve({ shredded:true });
  await pending;
  assert.equal(run('migrationState.lastReport.shreddedSourceFile'), true);
  assert.equal(element('migration').innerHTML, 'Account B');
});

test('adopting the second conflict sends its revision along with its fields', async () => {
  const start = source.indexOf('function renderConflictWorkbench(det)');
  const end = source.indexOf('// MARK: - Dual-Channel Sync Center', start);
  assert.ok(start >= 0 && end > start);
  const button = {
    getAttribute: key => key === 'data-merge-idx' ? '1' : 'item',
    addEventListener(event, fn) { this[event] = fn; },
  };
  let submitted;
  const branches = ['revA', 'revB'].map(revisionIDBase64 => ({ revisionIDBase64, title: 'Identical' }));
  vm.runInNewContext(source.slice(start, end) + '\nrenderConflictWorkbench(det);', {
    state: { conflicts: [{ id: 'item', branches }] },
    det: { querySelectorAll: () => [button] },
    t: key => key, esc: value => value ?? '', itemDomains: () => [], showToast() {}, refreshAll() {},
    api: async (_, body) => { submitted = body; },
  });
  await button.click();
  assert.equal(submitted.selectedRevision, 'revB');
});

test('a second window follows the current import across reload, completion and lock', async () => {
  const nodes = new Map();
  const element = id => {
    if (!nodes.has(id)) {
      const classes = new Set(['hidden']);
      nodes.set(id, {
        addEventListener(type, handler) { this[type] = handler; },
        classList: {
          contains: name => classes.has(name),
          toggle: (name, on) => on ? classes.add(name) : classes.delete(name),
        },
        querySelectorAll() { return []; }, replaceChildren() {}, focus() { this.focused = true; },
      });
    }
    return nodes.get(id);
  };
  let epoch = 5, generation = 0, active = false, unlocked = true, refreshes = 0;
  const commit = Promise.withResolvers();
  const context = vm.createContext({
    window: { KeyfoldIcons: { IDENTITY_GLYPH: {}, VAULT_GLYPH: {}, icon() {}, emblem() {}, hydrate() {} },
      KeyfoldI18n: { init: () => new Promise(() => {}), t: key => key }, addEventListener() {} },
    document: { querySelector() {}, querySelectorAll: () => [], getElementById: element, addEventListener() {} },
    setTimeout() {}, clearTimeout() {}, setInterval() {},
    async request(path) {
      const status = { sessionEpoch: epoch, importGeneration: generation, isImportInProgress: active };
      if (path === '/api/state') {
        refreshes++;
        return { ...status, isUnlocked: unlocked, chromeBridge: {} };
      }
      if (path === '/api/chrome/connections') return { ...status, locked: !unlocked };
      if (path === '/api/items/groups') return [];
      if (path === '/api/migration/commit') return commit.promise;
      if (path === '/api/identities/lock') {
        epoch++; unlocked = active = false;
        return {};
      }
      throw Error(path);
    },
  });
  const run = code => vm.runInContext(code, context);
  run(source);
  const check = on => {
    assert.equal(run('importOverlayShown()'), on);
    assert.equal(element('workspace').inert, on);
    assert.equal(element('modalBackdrop').inert, on);
  };
  await run("api = request; render = closeModal = showToast = () => {}; nav = 'all'; refreshAll()");
  check(false);
  active = true;
  generation++;
  await run('updateConnection()');
  check(true);
  assert.ok(element('importOverlay').focused);
  await run('refreshAll()');
  check(true);
  active = false;
  await run('updateConnection()');
  check(false);
  const before = refreshes;
  generation++; // started and finished between polls
  await run('updateConnection()');
  assert.equal(refreshes, before + 1);
  check(false);

  // A durable save followed by an inventory failure is neither a failed
  // item nor an ordinary success. Keep the warning visible after re-render.
  await run("nav = 'migration'; migrationState.providersData = {providers:[]}; migrationState.lastReport = {importedCount:1,updatedCount:0,skippedCount:0,failedCount:0,refreshFailed:true}; renderMigrationCenter($('migration'))");
  assert.match(element('migration').innerHTML, /callout warn/);
  assert.match(element('migration').innerHTML, /migrate\.commitRefreshFailed/);
  assert.doesNotMatch(element('migration').innerHTML, /btnMigShredSource|migrate\.commitSuccess/);
  run('migrationState.lastReport = null');

  // A pending local commit and a shared hold end independently.
  await run("nav = 'migration'; migrationState.providersData = {providers:[]}; migrationState.preview = {previewId:'p',items:[],summary:{}}; renderMigrationCenter($('migration'))");
  const local = element('btnMigCommit').click();
  check(true);
  await run('updateConnection()');
  check(true);
  generation++;
  active = true;
  await run('updateConnection()');
  commit.reject(Error('busy'));
  await local;
  check(true);
  await element('btnImportOverlayLock').click();
  check(false);
  assert.equal(run('state.isUnlocked'), false);
});
