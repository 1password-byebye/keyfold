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
    assert.equal(requests[0].body.defaultItemTitle, 'migrate.untitledItem');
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

function migrationWindow(request) {
  const nodes = new Map();
  function element(id) {
    if (!nodes.has(id)) nodes.set(id, {
      addEventListener(type, handler) { this[type] = handler; },
      set innerHTML(html) {
        this.html = html;
        this.badges = Array.from(html.matchAll(/<span [^>]*data-mig-duplicate="(\d+)"[^>]*>/g),
          ([tag, index]) => ({ dataset: { migDuplicate: index }, hidden: tag.includes('hidden') }));
        const path = html.match(/id="migLocalPath"[^>]+value="([^"]*)"/);
        if (path) element('migLocalPath').value = path[1];
      },
      get innerHTML() { return this.html; },
      querySelectorAll(selector) { return selector === '[data-mig-duplicate]' ? this.badges : []; },
      classList: { add() {}, remove() {} },
    });
    return nodes.get(id);
  }
  const context = vm.createContext({
    window: { KeyfoldIcons: { IDENTITY_GLYPH: {}, VAULT_GLYPH: {}, icon() {}, emblem() {}, hydrate() {} },
      KeyfoldI18n: { init: () => new Promise(() => {}), t: key => key }, addEventListener() {} },
    document: { querySelector() {}, querySelectorAll: () => [], getElementById: element, addEventListener() {} },
    structuredClone, crypto: { randomUUID: () => 'a' },
    setTimeout() {}, clearTimeout() {}, setInterval() {},
    request,
  });
  const run = code => vm.runInContext(code, context);
  run(source);
  return { element, run };
}

test('connection warnings translate the complete title without changing other messages', () => {
  const { run } = migrationWindow(() => assert.fail('translation is local'));
  run('window.KeyfoldI18n.t = (key, args) => args ? [key, args.field, args.title].filter(Boolean).join(" ") : key');
  assert.equal(run('migrationWarningMessage("multiple_connections:DB:Ops")'), 'migrate.reviewConnections DB:Ops');
  assert.equal(run('migrationWarningMessage("url_embedded_userinfo:DB:Ops")'), 'migrate.protectedURL DB:Ops');
  assert.equal(run('migrationWarningMessage("retained_values:conflicting_api_username:DB:Ops")'), 'migrate.reviewValues migrate.reviewField.conflicting_api_username DB:Ops');
  assert.equal(run('migrationWarningMessage("retained_values:conflicting_wifi_secret:")'), 'migrate.reviewValues migrate.reviewField.conflicting_wifi_secret migrate.untitledItem');
  assert.equal(run('migrationWarningMessage("retained_values:conflicting_api_provider:DB:Ops")'), 'migrate.reviewValues migrate.reviewField.conflicting_api_provider DB:Ops');
  assert.equal(run('migrationWarningMessage("review_input:jump_host:DB:Ops")'), 'migrate.reviewInput.jump_host DB:Ops');
  assert.equal(run('migrationWarningMessage("review_input:invalid_url_scope:")'), 'migrate.reviewInput.invalid_url_scope migrate.untitledItem');
  assert.equal(run('migrationWarningMessage("review_input:password_history_not_migrated:DB:Ops")'), 'migrate.reviewInput.password_history_not_migrated DB:Ops');
  assert.equal(run('migrationWarningMessage("review_input:unreadable_item:")'), 'migrate.reviewInput.unreadable_item migrate.untitledItem');
  for (const reason of ['unreadable_credential', 'unsupported_type', 'totp_without_secret', 'rejected_passkey']) {
    assert.equal(run('migrationWarningMessage("review_input:' + reason + ':DB:Ops")'), 'migrate.reviewInput.' + reason + ' DB:Ops');
  }
  assert.equal(run('migrationWarningMessage("review_input:account_credentials:Work")'), 'migrate.reviewInput.account_credentials Work');
  assert.equal(run('migrationWarningMessage("empty_password_conflict:DB:Ops")'), 'migrate.emptyPasswordConflict DB:Ops');
  assert.equal(run('migrationWarningMessage("credential_not_imported")'), 'migrate.credentialSkipped');
  assert.equal(run('migrationWarningMessage("other:DB:Ops")'), 'other:DB:Ops');
});

test('both the warning summary and the expandable remainder use translated messages', () => {
  const { run } = migrationWindow(() => assert.fail('no backend call needed'));
  run('window.KeyfoldI18n.t = (key, args) => args ? key + " " + args.title : key');
  const summary = run('migrationWarningsHtml(Array(8).fill("review_input:truncated_csv_row:3"))');
  assert.doesNotMatch(summary, /details/);
  const full = run('migrationWarningsHtml([...Array(8).fill("review_input:truncated_csv_row:3"), "review_input:invalid_totp:Dev:<Ops>"])');
  assert.ok(full.startsWith(summary + '<details>'));
  assert.match(full, /migrate.showMoreWarnings/);
  assert.match(full, /migrate.reviewInput.invalid_totp Dev:&lt;Ops&gt;/);
});

test('the duplicate badge follows the selected vault despite late replies', async () => {
  const home = Promise.withResolvers();
  const work = Promise.withResolvers();
  const { run, element } = migrationWindow((path, body) => {
    assert.equal(path, '/api/migration/duplicate-flags');
    assert.deepEqual(Object.keys(body).sort(), ['previewId', 'sessionEpoch', 'targetVaultId']);
    assert.equal(body.previewId, 'selection');
    assert.equal(body.sessionEpoch, 5);
    return body.targetVaultId === 'home' ? home.promise : work.promise;
  });
  await run(`api = request;
    nav = 'migration';
    lastSessionEpoch = 5;
    state = { sessionEpoch: 5, isUnlocked: true, defaultVaultId: 'home', vaults: [
      {id: 'home', name: 'Home'}, {id: 'work', name: 'Work'}] };
    migrationState.providersData = { providers: [] };
    migrationState.preview = {previewId: 'selection', sessionEpoch: 5, summary:{},
      items:[{title: 'Example', itemKind: 'login', isDuplicate: true}]};
    renderMigrationCenter($('migration'));`);
  const badge = () => !element('migration').badges[0].hidden;
  assert.ok(badge());
  element('migVaultModeSelect').change({target:{value:'single'}});
  assert.ok(!badge());
  element('migTargetVaultSelect').change({target:{value:'work'}});
  work.resolve([false]);
  await flush();
  home.resolve([true]);
  await flush();
  assert.ok(!badge());
  element('migVaultModeSelect').change({target:{value:'preserve'}});
  assert.ok(badge());
});

test('a vault refresh invalidates both single and source-vault duplicate flags', async () => {
  const requests = [];
  const { run, element } = migrationWindow(async (_path, body) => {
    requests.push(body.targetVaultId);
    return [requests.length === 2];
  });
  await run(`api = request;
    nav = 'migration';
    lastSessionEpoch = 5;
    state = { sessionEpoch: 5, isUnlocked: true, defaultVaultId: 'home', contentGeneration: 1 };
    migrationState.providersData = { providers: [] };
    migrationState.vaultMode = 'single';
    migrationState.preview = {previewId: 'selection', sessionEpoch: 5, contentGeneration: 1, summary:{},
      items:[{title: 'Example', itemKind: 'login', isDuplicate: true}]};
    renderMigrationCenter($('migration'));`);
  await flush();
  await run("state.contentGeneration++; renderMigrationCenter($('migration'))");
  await flush();
  assert.deepEqual(requests, ['home', 'home']);
  assert.equal(element('migration').badges[0].hidden, false);
  element('migVaultModeSelect').change({target:{value:'preserve'}});
  await flush();
  assert.deepEqual(requests, ['home', 'home', null]);
  assert.equal(element('migration').badges[0].hidden, true);
});

test('a pending duplicate reply only updates the badges and leaves the draft path intact', async () => {
  const reply = Promise.withResolvers();
  const { run, element } = migrationWindow(() => reply.promise);
  await run(`api = request;
    nav = 'migration';
    lastSessionEpoch = 5;
    state = { sessionEpoch: 5, isUnlocked: true, defaultVaultId: 'home' };
    migrationState.providersData = { providers: [] };
    migrationState.vaultMode = 'single';
    migrationState.localPath = 'first.cxf';
    migrationState.preview = {previewId: 'selection', sessionEpoch: 5, summary:{},
      items:[{title: 'Example', itemKind: 'login'}]};
    renderMigrationCenter($('migration'));`);
  const path = element('migLocalPath');
  path.value = 'next.cxf';
  path.input?.({target: path});
  const badges = element('migration').badges;
  reply.resolve([true]);
  await flush();
  assert.equal(path.value, 'next.cxf');
  assert.equal(element('migration').badges, badges);
  assert.equal(badges[0].hidden, false);
});

test('a pending clear completes before the next selection and late callbacks preserve navigation', async () => {
  const clear = Promise.withResolvers();
  const file = Promise.withResolvers();
  const shred = Promise.withResolvers();
  const calls = [];
  const { run, element } = migrationWindow((path, body) => {
    calls.push(path);
    return path.endsWith('clear-preview') ? clear.promise : path.endsWith('shred-source') ? shred.promise : file.promise;
  });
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
  await run("nav = 'migration'; migrationState.providersData = {providers:[]}; migrationState.lastReport = {importedCount:1,skippedCount:0,failedCount:0,refreshFailed:true}; renderMigrationCenter($('migration'))");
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

function openImportedItem(item) {
  let saved;
  const { element, run } = migrationWindow(async (path, body) => {
    if (path === '/api/items/save') saved = body;
    return { id: 'item' };
  });
  const wrap = element('customFieldsWrap');
  const controls = new Map();
  wrap.querySelectorAll = selector => {
    const attr = selector.slice(1, -1);
    const key = attr.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
    const buttons = Array.from(wrap.innerHTML.matchAll(new RegExp(attr + '="([0-9]+)"', 'g')), ([, index]) => ({
      dataset: { [key]: index }, focus() {}, addEventListener(type, handler) { this[type] = handler; }
    }));
    controls.set(attr, buttons);
    return buttons;
  };
  run(`state = { isUnlocked: true, sessionEpoch: 1, vaults: [] };
    showModal = closeModal = showToast = () => {};
    refreshAll = async () => {};
    api = request;
    readOtpFromSystemOrBrowserClipboard = async () => ({ secret: 'replacement', source: 'clipboard' });
    document.addEventListener = (type, handler) => { document[type] = handler; };
    document.removeEventListener = (type) => { delete document[type]; };
    decodeOtpFromImageBlob = image => image.result;
    openItemEditorModal(${JSON.stringify(item)});`);
  return {
    wrap, controls, element,
    pasteImage(target, result) {
      return run('document.paste')({
        target, preventDefault() {},
        clipboardData: { items: [{ type: 'image/png', getAsFile: () => ({ result }) }] }
      });
    },
    close() { run('modalCleanup()'); },
    async save() { await element('btnEdSave').click(); return saved; }
  };
}

test('editing an imported secondary login leaves the other sections and field roles intact', async () => {
  const { wrap, controls, save } = openImportedItem({
    id: 'item', itemKind: 'login', vaultId: 'vault', title: 'Example', username: 'primary',
    sections: [
      { id: 's0', name: '', fields: [] },
      { id: 's1', name: 'Codes', fields: [{ id: 'one', type: 'otp', value: 'first', label: 'Code' }] },
      { id: 's2', name: 'Additional Login 2', fields: [
        { id: 'user', type: 'password', label: 'Name', value: 'secondary' },
        { id: 'pass', type: 'password', label: 'Password', value: 'old' },
      ] },
      { id: 's3', name: 'More', fields: [{ id: 'two', type: 'otp', value: 'second', label: 'Code' }] }
    ]
  });
  assert.match(wrap.innerHTML, /Additional Login 2/);
  const [, user, password] = controls.get('data-cf-val');
  assert.ok(user.readOnly && password.readOnly);
  assert.doesNotMatch(user.value, /secondary/);
  controls.get('data-cf-reveal')[0].click();
  assert.equal(user.value, 'secondary');
  controls.get('data-cf-reveal')[1].click();
  password.input({ target: { value: ' new ' } });
  controls.get('data-cf-lbl')[2].input({ target: { value: 'Changed' } });
  await controls.get('data-cf-otp-clip')[1].click();
  controls.get('data-cf-del')[1].click();
  const saved = await save();
  assert.deepEqual(Array.from(saved.sections, s => s.id), ['s0', 's1', 's2', 's3']);
  assert.equal(saved.sections[1].fields[0].value, 'first');
  assert.equal(saved.sections[2].name, 'Additional Login 2');
  assert.deepEqual(structuredClone(saved.sections[2].fields), [
    { id: 'pass', type: 'password', label: 'Changed', value: ' new ' }
  ]);
  assert.equal(saved.sections[3].fields[0].value, 'replacement');
});

test('editing grouped multiline values preserves address boundaries and conceals protected text', async () => {
  const { wrap, controls, save } = openImportedItem({
    id: 'db', itemKind: 'database', vaultId: 'vault', title: 'Prod', username: 'dba', password: 'a\r\nb',
    sections: [
      { id: 's0', name: '', fields: [] },
      { id: 's1', name: 'First', fields: [{ id: 'host1', type: 'text', label: 'Host', value: 'one\ntwo' }] },
      { id: 's2', name: 'Second', fields: [
        { id: 'host2', type: 'password', label: 'Host', value: 'three\r\nfour' },
        { id: 'other', type: 'password', label: 'Other', value: 'left\r\nmiddle\nright\r' },
      ] }
    ]
  });
  assert.match(wrap.innerHTML, /<textarea [^>]*data-cf-val="0"/);
  assert.match(wrap.innerHTML, /<textarea [^>]*data-cf-val="1"/);
  assert.doesNotMatch(wrap.innerHTML, /three|four|middle/);
  const [plain, protectedField, mixed] = controls.get('data-cf-val');
  const [toggle, revealMixed] = controls.get('data-cf-reveal');
  plain.input({ target: { value: 'one1\ntwo' } });
  assert.ok(protectedField.readOnly);
  assert.doesNotMatch(protectedField.value, /three/);
  toggle.click();
  assert.equal(protectedField.readOnly, false);
  assert.equal(protectedField.value, 'three\r\nfour');
  // Select all, delete, undo, then edit one character. The intermediate
  // empty state cannot supply the original line endings.
  protectedField.input({ target: { value: '' } });
  protectedField.input({ target: { value: 'three\nfour' } });
  protectedField.input({ target: { value: 'three2\nfour' } });
  revealMixed.click();
  mixed.input({ target: { value: 'replacement' } });
  mixed.input({ target: { value: 'left\nmiddle\nright\n' } });
  toggle.click();
  assert.ok(protectedField.readOnly);
  assert.doesNotMatch(protectedField.value, /three/);
  const saved = await save();
  assert.equal(saved.password, 'a\r\nb');
  assert.equal(saved.sections[1].fields[0].value, 'one1\ntwo');
  assert.equal(saved.sections[2].fields[0].value, 'three2\r\nfour');
  assert.equal(saved.sections[2].fields[1].value, 'left\r\nmiddle\nright\r');
});

test('initially single-line fields accept pasted lines in plain and protected groups', async () => {
  const { wrap, controls, save } = openImportedItem({
    id: 'db', itemKind: 'database', title: 'Database', vaultId: 'vault',
    sections: [
      { id: 's1', name: 'First', fields: [{ id: 'host1', type: 'text', value: 'old.example' }] },
      { id: 's2', name: 'Second', fields: [{ id: 'host2', type: 'password', value: 'old' }] }
    ]
  });
  const values = controls.get('data-cf-val');
  assert.equal(wrap.innerHTML.match(/<textarea [^>]*data-cf-val=/g)?.length, 2);
  const [toggle] = controls.get('data-cf-reveal');
  toggle.click();
  for (const field of values) field.input({ target: { value: 'one.example\ntwo.example' } });
  toggle.click();
  assert.ok(values[1].readOnly);
  assert.doesNotMatch(values[1].value, /example/);
  const saved = await save();
  for (const group of saved.sections) assert.equal(group.fields[0].value, 'one.example\ntwo.example');
});

test('a pasted QR image follows the selected OTP field for the lifetime of the editor', async () => {
  for (const action of ['apply', 'remove', 'close', 'edit', 'global']) {
    const { controls, pasteImage, close, save } = openImportedItem({
      id: 'item', itemKind: 'login', vaultId: 'vault', title: 'Codes', username: 'primary',
      sections: [
        { id: 's0', name: '', fields: [{ id: 'a', type: 'otp', value: 'first' }] },
        { id: 's1', name: 'More', fields: [{ id: 'b', type: 'otp', value: 'second' }] }
      ]
    });
    const target = controls.get('data-cf-val')[1];
    const decoded = Promise.withResolvers();
    const done = pasteImage(action === 'global' ? {} : target, decoded.promise);
    if (action === 'remove') controls.get('data-cf-del')[1].click();
    if (action === 'edit') target.input({ target: { value: 'typed' } });
    if (action === 'close') close();
    decoded.resolve({ secret: 'decoded', source: 'clipboard_image' });
    await done;
    const result = await save();
    assert.equal(result.sections[0].fields[0].value, action === 'global' ? 'decoded' : 'first', action);
    const expected = { apply: 'decoded', remove: undefined, edit: 'typed', close: 'second', global: 'second' };
    assert.equal(result.sections[1].fields[0]?.value, expected[action], action);
  }
});

test('line edits preserve untouched separators and undo restores the original password', async () => {
  const original = 'first\r\nsecond\nthird';
  for (const [text, expected] of [
    ['second\nthird', 'second\nthird'],
    ['new\nfirst\nsecond\nthird', 'new\nfirst\r\nsecond\nthird'],
    ['first\nsecond\nthird', original]
  ]) {
    const { controls, save } = openImportedItem({
      id: 'a', itemKind: 'login', title: 'Site', sections: [
        { id: 's', name: 'Additional Login 2', fields: [{ id: 'p', type: 'password', value: original }] }
      ]
    });
    controls.get('data-cf-reveal')[0].click();
    controls.get('data-cf-val')[0].input({ target: { value: text } });
    assert.equal((await save()).sections[0].fields[0].value, expected);
  }
});

test('the actual selection distinguishes equal lines and sequential edits preserve the primary password', async () => {
  const { controls, element, save } = openImportedItem({
    id: 'a', itemKind: 'login', title: 'Site', password: 'one\r\ntwo',
    sections: [{ id: 's', name: 'Additional Login 2', fields: [
      { id: 'a', type: 'password', value: 'same\r\nsame\nend' },
      { id: 'b', type: 'password', value: 'same\r\nsame\nend' }
    ] }]
  });
  function replace(input, start, end, text, cursor) {
    input.selectionStart = start;
    input.selectionEnd = end;
    input.beforeinput?.({ target: input });
    input.value = text;
    input.selectionStart = input.selectionEnd = cursor;
    input.input?.({ target: input });
  }
  for (const toggle of controls.get('data-cf-reveal')) toggle.click();
  const [first, second] = controls.get('data-cf-val');
  replace(first, 0, 5, 'same\nend', 0);
  replace(second, 5, 10, 'same\nend', 5);
  const main = element('edPw');
  replace(main, 0, 1, 'One\ntwo', 1);
  replace(main, 6, 7, 'One\ntwO', 7);
  const saved = await save();
  assert.equal(saved.sections[0].fields[0].value, 'same\nend');
  assert.equal(saved.sections[0].fields[1].value, 'same\r\nend');
  assert.equal(saved.password, 'One\r\ntwO');
});
