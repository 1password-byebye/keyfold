import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { setImmediate as flush } from 'node:timers/promises';
import vm from 'node:vm';

const source = readFileSync(new URL('../ui/app.js', import.meta.url), 'utf8');

// Run the detail UI with an in-memory clock, transport and clipboard. Each synthetic
// field produces a distinct display value so that wrong-account copies are observable.
function detail(options = {}) {
  const nodes = new Map();
  function element(id) {
    if (!nodes.has(id)) nodes.set(id, {
      addEventListener(name, listener) { this[name] = listener; },
      classList: { toggle() {}, add() {}, remove() {} },
      getAttribute() {
        if (id === 'copyHost') return '1';
        if (id === 'copyDbName') return '3';
        return id === 'otherAccount' ? 'b' : 'secondary';
      },
      querySelectorAll(selector) {
        if (selector === '[data-acc-id]') return [element('otherAccount')];
        if (selector === '[data-copy-meta]' && options.database) return [element('copyHost'), element('copyDbName')];
        if (selector === '[data-copy-field]') return [element('secondary')];
        if (selector === '[data-reveal-field]') return [element('reveal')];
        return [];
      },
      setAttribute() {}, style: {}, replaceChildren() {},
    });
    return nodes.get(id);
  }
  const account = id => ({
    id, title: id, username: id, itemKind: 'login',
    sections: [{ id: 'section', fields: ['primary', 'secondary'].map(key => ({
      type: 'otp', id: key, value: id + '-' + key,
    })) }],
  });
  const ui = {
    now: 65000, elapsed: 0, native: [], fallback: [], accounts: [account('a'), account('b')],
    entry(key) {
      if (options.bad && key.endsWith('secondary')) return null;
      const period = options.period || 30;
      const counter = Math.floor(ui.now / (period * 1000));
      const digits = key + '-' + counter;
      return { digits, formatted: digits, period, expiresAtMs: (counter + 1) * period * 1000 };
    },
    async send(path, body) {
      if (path === '/api/items/totp/batch') {
        if (options.offline) throw Error('offline');
        return { results: body.secrets.map(ui.entry) };
      }
      if (path === '/api/items/totp') return ui.entry(body.secret);
      if (path === '/api/clipboard/copy') { ui.native.push(body.secret); return { copied: !options.preview }; }
      throw Error(path);
    },
    click(key) { return element(key).click(); },
    run(code) { return vm.runInContext(code, context); },
  };
  const context = vm.createContext({
    window: { KeyfoldIcons: { IDENTITY_GLYPH: {}, VAULT_GLYPH: {}, icon() {}, emblem() {}, hydrate() {} },
      KeyfoldI18n: { init: () => new Promise(() => {}), t: key => key }, addEventListener() {} },
    document: { querySelector() {}, querySelectorAll: () => [], getElementById: element, addEventListener() {} },
    navigator: { clipboard: { writeText: async value => ui.fallback.push(value) } },
    Date: class extends Date { static now() { return ui.now; } },
    performance: { timeOrigin: options.timeOrigin, now: () => ui.elapsed },
    setInterval() {}, setTimeout(fn) { ui.tick = fn; return 1; }, clearTimeout() {}, ui,
  });
  if (options.database) ui.accounts = [{ id: 'db', title: 'DB', itemKind: 'database', ...options.database }];
  if (options.server) ui.accounts = [{ id: 'srv', title: 'Server', itemKind: 'server', ...options.server }];
  ui.run(source);
  ui.run(`api = (path, body) => ui.send(path, body);
    state = { isUnlocked: true, sessionEpoch: 1 };
    groupsCache = [{ domain: "test.example", accounts: ui.accounts }];
    renderDetailColumn();`);
  return ui;
}

test('a new identity can copy its own emergency kit before acknowledging it', async () => {
  for (const previous of ['welcome', 'locked', 'unlocked', 'switched', 'relocked']) {
    const ui = detail();
    const requests = [];
    ui.send = async (path, body) => {
      switch (path) {
        case '/api/identities/create':
          return { sessionEpoch: 2, emergencyKitString: 'new-kit', emergencyKitGroups: ['new', 'kit'] };
        case '/api/identities/emergency-kit':
          return { profileName: 'New', emergencyKitString: 'new-kit' };
        case '/api/state':
          return { sessionEpoch: previous === 'switched' ? 3 : 2, isUnlocked: previous !== 'relocked',
            profiles: [{id: 'new'}], lastCopySequence: 20 };
        case '/api/items/groups': return [];
        case '/api/clipboard/copy': requests.push(body); return {copied: true};
        default: throw Error(path);
      }
    };
    ui.run(`state = {isUnlocked: ${previous === 'unlocked'}, profiles: ${previous === 'welcome' ? '[]' : '[{}]'}, sessionEpoch: 1};
      lastSessionEpoch = 1;
      render = () => {};
      openCreateIdentityModal();
      $('ciName').value = 'New';
      $('ciPw').value = $('ciPw2').value = 'synthetic-test-value';`);
    await ui.click('btnCiSubmit');
    if (previous === 'switched' || previous === 'relocked') {
      assert.doesNotMatch(ui.run("$('modalBody').innerHTML"), /new-kit/);
      assert.equal(requests.length, 0);
      continue;
    }
    await ui.click('btnKitCopySec');
    await flush();
    assert.equal(requests.length, 1, previous);
    assert.equal(requests[0].sessionEpoch, 2);
    assert.equal(requests[0].secret, 'new-kit');
    assert.ok(requests[0].copySequence > 20);
    ui.run('state.sessionEpoch = 3');
    await ui.click('btnKitCopySec');
    await flush();
    assert.equal(requests.length, 1);
    assert.deepEqual(ui.fallback, []);
  }
});

test('server detail passes the item ID to the native clipboard and displays only the hint', async () => {
  const ui = detail({ server: {
    devMeta: { host: 'srv.example' },
    resolvedEndpoint: { host: 'srv.example', port: '', sshDisplayPort: '', sshHint: 'ssh ops@srv.example -p ••••' },
  } });
  assert.match(ui.run("document.getElementById('detailColumn').innerHTML"), /ssh ops@srv.example -p ••••/);
  assert.doesNotMatch(ui.run("document.getElementById('detailColumn').innerHTML"), /端口 \(Port\)/);
  const requests = [];
  ui.send = async (path, body) => { requests.push({path, body}); return {copied: true}; };
  await ui.click('btnQuickCopy');
  assert.equal(requests[0].path, '/api/clipboard/copy');
  assert.equal(requests[0].body.accountId, 'srv');
  assert.equal(requests[0].body.sshCommand, true);
  assert.equal(requests[0].body.secret, '');
  assert.deepEqual(ui.fallback, []);
});

test('SSH copy reports clipboard failures only for the current unlocked request', async () => {
  for (const action of ['current', 'newer', 'locked', 'changed', 'superseded']) {
    const ui = detail({ server: {
      devMeta: { host: 'srv.example' },
      resolvedEndpoint: { host: 'srv.example', sshHint: 'ssh ops@srv.example' },
    } });
    const gate = Promise.withResolvers();
    ui.send = () => gate.promise;
    const first = ui.click('btnQuickCopy');
    if (action === 'newer') ui.run('beginSensitiveCopy()');
    if (action === 'locked') ui.run('state.isUnlocked = false');
    if (action === 'changed') ui.run('state.sessionEpoch++');
    if (action === 'superseded') gate.resolve({ superseded: true });
    else gate.reject(Error('clipboard unavailable'));
    await first;
    assert.equal(ui.run("document.getElementById('toast').textContent || ''"),
      action === 'current' ? 'app.copyFailed' : '', action);
    assert.deepEqual(ui.fallback, []);
  }
});

test('database detail offers field copies without a generated connection string', async () => {
  const ui = detail({ database: {
    devMeta: { host: 'rediss://cache.example', dbEngine: 'Redis', port: '6380', databaseName: '2' },
    resolvedEndpoint: { host: 'cache.example', dbEngine: 'Redis', port: '6380', databaseName: '2',
      dbScheme: 'rediss', dbAuthority: 'cache.example:6380' },
  } });
  assert.doesNotMatch(ui.run("document.getElementById('detailColumn').innerHTML"), /btnQuickCopy|quick-copy-banner/);
  await ui.click('copyHost');
  await flush();
  assert.deepEqual(ui.native, ['cache.example']);
});

test('copying a database name preserves space characters returned by core', async () => {
  const ui = detail({ database: {
    devMeta: { host: 'db.example', dbEngine: 'PostgreSQL', port: '6432', databaseName: '%20Orders%20' },
    resolvedEndpoint: { host: 'db.example', dbEngine: 'PostgreSQL', port: '6432', databaseName: ' Orders ',
      dbScheme: 'postgresql', dbAuthority: 'db.example:6432', dbUriPath: '%20Orders%20' },
  } });
  await ui.click('copyDbName');
  await flush();
  assert.deepEqual(ui.native, [' Orders ']);
});

test('archive and recently deleted search use the displayed database name', () => {
  const ui = detail({ database: {
    devMeta: { host: 'db.example', databaseName: 'Sales%2520Europe' },
    resolvedEndpoint: { host: 'db.example', databaseName: 'Sales%20Europe' },
  } });
  assert.match(ui.run('lifecycleSubtitle(ui.accounts[0])'), /Sales%20Europe/);
  assert.equal(ui.run("searchText = 'Sales%20Europe'; filterLifecycleItems(ui.accounts).length"), 1);
});

test('before period start and at expiry both copy paths fetch the current period', async () => {
  const ui = detail();
  await flush();
  for (const now of [60000, 59999, 90000]) {
    ui.now = now;
    await ui.click('otpHeroCard');
    await ui.click('secondary');
    await flush();
    assert.deepEqual(ui.native.slice(-2), ['a-primary-', 'a-secondary-'].map(prefix => prefix + Math.floor(now / 30000)));
  }
  assert.deepEqual(ui.fallback, []);
});

test('delayed native fallback respects expiry, session, and intervening copies', async () => {
  for (const action of ['expiry', 'changed', 'lock', 'again', 'valid']) {
    const ui = detail();
    await flush();
    const gate = Promise.withResolvers();
    const send = ui.send;
    ui.send = (path, body) => path === '/api/clipboard/copy' ? gate.promise : send(path, body);
    const first = ui.click('secondary');
    await flush();
    if (action === 'expiry') ui.now = 90000;
    if (action === 'changed') ui.run('state.sessionEpoch += 1');
    if (action === 'lock') ui.run('state.isUnlocked = false');
    if (action === 'again') { ui.send = send; await ui.click('otpHeroCard'); }
    gate.reject(Error('native unavailable'));
    await first;
    await flush();
    assert.deepEqual(ui.fallback, action === 'valid' ? ['a-secondary-2'] : [], action);
  }
});

test('clearing the session cancels a delayed browser fallback for other copies', async () => {
  const ui = detail();
  await flush();
  const gate = Promise.withResolvers();
  ui.send = () => gate.promise;
  const first = ui.run("copySensitive('example', 'label')");
  ui.run('clearSensitiveUiState()');
  gate.reject(Error('native unavailable'));
  await first;
  assert.deepEqual(ui.fallback, []);
});

test('new account never uses the previous account’s primary code during loading', async () => {
  const ui = detail();
  await flush();
  const send = ui.send;
  ui.send = (path, body) => path === '/api/items/totp/batch' ? new Promise(() => {}) : send(path, body);
  ui.click('otherAccount');
  await ui.click('otpHeroCard');
  await flush();
  assert.deepEqual(ui.native, ['b-primary-2']);
});

test('a late code lookup cannot supersede a more recent copy', async () => {
  const ui = detail();
  await flush();
  ui.now = 90000;
  const send = ui.send;
  const gate = Promise.withResolvers();
  ui.send = (path, body) => path === '/api/items/totp' && body.secret === 'a-secondary' ? gate.promise : send(path, body);
  const first = ui.click('secondary');
  await ui.click('otpHeroCard');
  gate.resolve(ui.entry('a-secondary'));
  await first;
  await flush();
  assert.deepEqual(ui.native, ['a-primary-3']);
});

test('non-Windows preview uses browser copy for a 60-second code', async () => {
  const ui = detail({ preview: true, period: 60 });
  await flush();
  await ui.click('otpHeroCard');
  await ui.click('secondary');
  await flush();
  assert.deepEqual(ui.fallback, ['a-primary-1', 'a-secondary-1']);
});

test('a hidden invalid field cannot be copied after a delayed native failure', async () => {
  const ui = detail({ bad: true });
  await flush();
  ui.click('reveal');
  await flush();
  const gate = Promise.withResolvers();
  const send = ui.send;
  ui.send = (path, body) => {
    if (path !== '/api/clipboard/copy') return send(path, body);
    ui.native.push(body.secret);
    return gate.promise;
  };
  const first = ui.click('secondary');
  await flush();
  assert.deepEqual(ui.native, ['a-secondary']);
  ui.click('reveal');
  gate.reject(Error('native unavailable'));
  await first;
  await flush();
  assert.deepEqual(ui.fallback, []);
});

test('transient batch failure followed by a wall-clock rollback retries after one second', async () => {
  const options = { offline: true };
  const ui = detail(options);
  await flush();
  options.offline = false;
  ui.now = 5000;
  ui.elapsed = 1001;
  ui.tick();
  await flush();
  assert.deepEqual(ui.run('document.getElementById("otpDigits").textContent'), 'a-primary-0');
});

test('native clipboard gets the period for both OTPs and expiry cannot trigger browser fallback', async () => {
  const ui = detail({ period: 60 });
  await flush();
  const requests = [];
  const send = ui.send;
  ui.send = (path, body) => {
    if (path !== '/api/clipboard/copy') return send(path, body);
    requests.push(body);
    return { copied: false, expired: true };
  };
  await ui.click('otpHeroCard');
  await ui.click('secondary');
  await ui.run("copySensitive('ordinary', 'label')");
  assert.equal(requests.length, 3);
  for (const body of requests.slice(0, 2)) {
    assert.equal(body.otpWindow?.start, 60000);
    assert.equal(body.otpWindow?.end, 120000);
  }
  assert.equal(requests[2].otpWindow, undefined);
  assert.deepEqual(ui.fallback, []);
});

test('all copies carry click order and session and a superseded response cannot fall back', async () => {
  const ui = detail();
  await flush();
  const requests = [];
  ui.send = (path, body) => {
    assert.equal(path, '/api/clipboard/copy');
    requests.push(body);
    return { copied: false, superseded: true };
  };
  await ui.click('otpHeroCard');
  await ui.click('secondary');
  await ui.run("copySensitive('ordinary', 'label')");
  assert.deepEqual(requests.map(r => r.sessionEpoch), [1, 1, 1]);
  assert.deepEqual(requests.map(r => r.copySequence), [1, 2, 3]);
  assert.deepEqual(ui.fallback, []);
});

test('a second window orders its click after the first even with the same initial state', async () => {
  const first = detail({ timeOrigin: 1700000000000 });
  const second = detail({ timeOrigin: 1700000000020 });
  await flush();
  const bodies = [];
  first.send = second.send = (path, body) => { bodies.push(body); return { copied: true }; };
  first.elapsed = 100;
  await first.run("copySensitive('one', 'first')");
  second.elapsed = 110;
  await second.run("copySensitive('two', 'second')");
  first.elapsed = 160;
  await first.run("copySensitive('three', 'first')");
  assert.equal(bodies.length, 3);
  assert.ok(bodies[0].copySequence < bodies[1].copySequence && bodies[1].copySequence < bodies[2].copySequence);
  assert.ok(bodies.every(({ copySequence }) => Number.isSafeInteger(copySequence)));
});

test('switching accounts hides a revealed protected field sharing the same field ID (F1130)', async () => {
  const sharedProtectedId = '6b657966-6f6c-4470-8075-7365726e6165';
  const nodes = new Map();
  function element(id) {
    if (!nodes.has(id)) nodes.set(id, {
      innerHTML: '',
      addEventListener(name, listener) { this[name] = listener; },
      classList: { toggle() {}, add() {}, remove() {} },
      getAttribute(attr) {
        if (attr === 'data-acc-id') return 'b';
        if (attr === 'data-reveal-field') return sharedProtectedId;
        return null;
      },
      querySelectorAll(selector) {
        if (selector === '[data-acc-id]') return [element('otherAccount')];
        if (selector === '[data-reveal-field]') return [element('revealShared')];
        return [];
      },
      setAttribute() {}, style: {}, replaceChildren() {},
    });
    return nodes.get(id);
  }
  const accounts = [
    {
      id: 'a', title: 'SharedSite', username: '', itemKind: 'login',
      sections: [{ id: 'sec-a', name: '', fields: [{ id: sharedProtectedId, type: 'password', label: 'Username (Protected)', value: 'secret-alice' }] }],
    },
    {
      id: 'b', title: 'SharedSite', username: '', itemKind: 'login',
      sections: [{ id: 'sec-b', name: '', fields: [{ id: sharedProtectedId, type: 'password', label: 'Username (Protected)', value: 'secret-bob' }] }],
    },
  ];
  const context = vm.createContext({
    window: { KeyfoldIcons: { IDENTITY_GLYPH: {}, VAULT_GLYPH: {}, icon() {}, emblem() {}, hydrate() {} },
      KeyfoldI18n: { init: () => new Promise(() => {}), t: key => key }, addEventListener() {} },
    document: { querySelector() {}, querySelectorAll: () => [], getElementById: element, addEventListener() {} },
    navigator: { clipboard: { writeText: async () => {} } },
    setInterval() {}, setTimeout() { return 1; }, clearTimeout() {}, accounts,
  });
  vm.runInContext(source, context);
  vm.runInContext(`state = { isUnlocked: true, sessionEpoch: 1 };
    groupsCache = [{ domain: "shared.example", accounts }];
    renderDetailColumn();`, context);

  // Initially account A's protected username is masked.
  assert.ok(!element('detailColumn').innerHTML.includes('secret-alice'));
  // Click reveal on account A -> shows account A's value.
  element('revealShared').click();
  assert.ok(element('detailColumn').innerHTML.includes('secret-alice'));
  // Switch to account B -> MUST NOT reveal account B's protected username even though field ID matches.
  element('otherAccount').click();
  assert.ok(!element('detailColumn').innerHTML.includes('secret-bob'), 'account B secret must stay masked after switching from A');
});

test('editing a secure note in Windows editor preserves its imported password (F1138)', async () => {
  const nodes = new Map();
  const makeEl = (id, initialVal = '') => {
    const el = {
      id,
      value: initialVal,
      innerHTML: '',
      textContent: '',
      listeners: {},
      classList: { toggle() {}, add() {}, remove() {} },
      addEventListener(name, fn) { this.listeners[name] = fn; },
      querySelectorAll() { return []; },
      setAttribute() {}, style: {}, replaceChildren() {},
    };
    nodes.set(id, el);
    return el;
  };
  let savedPayload = null;
  const context = vm.createContext({
    crypto: { randomUUID: () => 'uuid-1' },
    structuredClone,
    window: { KeyfoldIcons: { IDENTITY_GLYPH: {}, VAULT_GLYPH: {}, icon() {}, emblem() {}, hydrate() {} },
      KeyfoldI18n: { init: () => new Promise(() => {}), t: key => key }, addEventListener() {} },
    document: {
      querySelector() {},
      querySelectorAll: () => [],
      getElementById(id) {
        // `edPw` and `edUser` are NOT rendered for `secureNote` (matching `app.js:3150`).
        if (id === 'edPw' || id === 'edUser') return null;
        return nodes.get(id) || makeEl(id);
      },
      addEventListener() {},
      removeEventListener() {},
    },
    navigator: { clipboard: { writeText: async () => {} } },
    setInterval() {}, setTimeout() { return 1; }, clearTimeout() {},
    onSaveCapture(payload) { savedPayload = payload; },
  });
  vm.runInContext(source, context);
  vm.runInContext(`
    state = { isUnlocked: true, sessionEpoch: 1, vaults: [{ id: 'v1', name: 'Personal', isDefault: true }], items: [] };
    showModal = () => {};
    closeModal = () => {};
    showToast = () => {};
    refreshAll = async () => {};
    api = async (path, body) => {
      if (path === '/api/items/save') { onSaveCapture(body); return { ...body, id: body.existingId || 'n1' }; }
      return {};
    };
    openItemEditorModal({
      id: 'n1', vaultId: 'v1', itemKind: 'secureNote',
      title: 'VaultSecret', username: 'note-user', password: 'imported-note-password',
      notes: 'VaultSecret', devMeta: { noteFormat: 'text' },
      sections: [{ id: 's1', name: '', fields: [] }],
    });
  `, context);
  // User edits ONLY the title and saves.
  const getOrMake = (id) => nodes.get(id) || makeEl(id);
  getOrMake('edTitle').value = 'RenamedSecret';
  getOrMake('edNotes').value = 'VaultSecret';
  await getOrMake('btnEdSave').listeners.click();
  assert.ok(savedPayload, 'save payload must be submitted');
  assert.equal(savedPayload.title, 'RenamedSecret');
  assert.equal(savedPayload.password, 'imported-note-password', 'editing a secure note must preserve imported password (F1138)');
  assert.equal(savedPayload.username, 'note-user');
});

test('quick-importing OTP preserves empty visible username when protected primary username exists (F1141)', async () => {
  const sentinelId = '6b657966-6f6c-4470-8075-7365726e6165';
  const runEditorWithItem = async (existing) => {
    const nodes = new Map();
    const makeEl = (id, initialVal = '') => {
      const el = {
        id, value: initialVal, innerHTML: '', textContent: '', listeners: {},
        classList: { toggle() {}, add() {}, remove() {} },
        addEventListener(name, fn) { this.listeners[name] = fn; },
        querySelectorAll() { return []; },
        setAttribute() {}, style: {}, replaceChildren() {},
      };
      nodes.set(id, el);
      return el;
    };
    const context = vm.createContext({
      crypto: { randomUUID: () => 'uuid-otp' },
      structuredClone,
      window: { KeyfoldIcons: { IDENTITY_GLYPH: {}, VAULT_GLYPH: {}, icon() {}, emblem() {}, hydrate() {} },
        KeyfoldI18n: { init: () => new Promise(() => {}), t: key => key }, addEventListener() {} },
      document: {
        querySelector() {},
        querySelectorAll: () => [],
        getElementById(id) { return nodes.get(id) || makeEl(id); },
        addEventListener() {},
        removeEventListener() {},
      },
      navigator: { clipboard: { writeText: async () => {} } },
      setInterval() {}, setTimeout() { return 1; }, clearTimeout() {},
      existing, sentinelId,
    });
    vm.runInContext(source, context);
    vm.runInContext(`
      state = {
        isUnlocked: true, sessionEpoch: 1,
        primaryProtectedUsernameFieldId: sentinelId,
        vaults: [{ id: 'v1', name: 'Personal', isDefault: true }], items: []
      };
      showModal = () => {};
      showToast = () => {};
      readOtpFromSystemOrBrowserClipboard = async () => ({
        secret: 'JBSWY3DPEHPK3PXP', issuer: 'Portal', account: 'otp-alias@example.com',
        digits: '123456', formatted: '123 456', remainingSeconds: 20, source: 'clipboard'
      });
      openItemEditorModal(existing);
    `, context);
    const getOrMake = (id) => nodes.get(id) || makeEl(id);
    getOrMake('edTitle').value = existing.title;
    getOrMake('edUser').value = existing.username;
    await getOrMake('btnOtpFromClipboard').listeners.click();
    return getOrMake('edUser').value;
  };

  // Protected primary username login -> visible username MUST stay empty (`F1141`).
  const protectedUserAfterOtp = await runEditorWithItem({
    id: 'l1', vaultId: 'v1', itemKind: 'login', title: 'Portal', domains: ['portal.example'],
    username: '', password: 'pw', notes: '',
    sections: [{ id: 's1', name: '', fields: [{ id: sentinelId, type: 'password', label: 'Username (Protected)', value: 'alice-hidden' }] }],
  });
  assert.equal(protectedUserAfterOtp, '', 'OTP quick-import must NOT fill visible username over protected primary username (F1141)');

  // Genuinely unnamed login -> OTP account label still populates visible username.
  const unnamedUserAfterOtp = await runEditorWithItem({
    id: 'l2', vaultId: 'v1', itemKind: 'login', title: 'Portal', domains: ['portal.example'],
    username: '', password: 'pw', notes: '',
    sections: [{ id: 's2', name: '', fields: [] }],
  });
  assert.equal(unnamedUserAfterOtp, 'otp-alias@example.com');
});

test('Quick copy uses the resolved SSH endpoint and omits databases', () => {
  const stubEl = () => ({ addEventListener() {}, removeEventListener() {}, querySelectorAll: () => [], querySelector: () => null, classList: { toggle() {}, add() {}, remove() {} }, setAttribute() {}, style: {} });
  const context = vm.createContext({
    console, URL, Map, Set, Date, Promise, structuredClone,
    crypto: { randomUUID: () => 'uuid-1' },
    document: { querySelector: () => null, getElementById: stubEl, querySelectorAll: () => [], addEventListener() {}, removeEventListener() {}, body: { classList: { toggle() {} } } },
    window: {
      KeyfoldIcons: { IDENTITY_GLYPH: {}, VAULT_GLYPH: {}, icon: () => '', emblem: () => '', hydrate() {} },
      KeyfoldI18n: { init: () => new Promise(() => {}), t: (k) => k },
      addEventListener() {}, removeEventListener() {}, location: { protocol: 'http:' }, chrome: null,
    },
    localStorage: { getItem: () => null, setItem() {} },
    navigator: { clipboard: { writeText: async () => {} } },
    setInterval() {}, setTimeout() { return 1; }, clearTimeout() {},
  });
  vm.runInContext(source, context);
  const { dbSnap, srvSnap, v6Snap } = vm.runInContext(`
    const dbSnap = computeQuickCopy({
      itemKind: 'database', username: 'dba', password: 'secret',
      devMeta: { dbEngine: 'PostgreSQL', host: 'db.example:6432', port: '', databaseName: 'orders', sslMode: '' },
      resolvedEndpoint: { host: 'db.example', uriHost: 'db.example', port: '6432' },
    });
    const srvSnap = computeQuickCopy({
      itemKind: 'server', username: 'ops', password: '',
      devMeta: { host: 'srv.example:2222', port: '', jumpHost: '' },
      resolvedEndpoint: { host: 'srv.example', uriHost: 'srv.example', port: '2222', sshHint: 'ssh ops@srv.example -p 2222' },
    });
    const v6Snap = computeQuickCopy({
      itemKind: 'database', username: 'dba', password: 'pw',
      devMeta: { dbEngine: 'PostgreSQL', host: '[2001:db8::1]:6432', port: '', databaseName: 'orders', sslMode: '' },
      resolvedEndpoint: { host: '2001:db8::1', uriHost: '[2001:db8::1]', port: '6432' },
    });
    ({ dbSnap, srvSnap, v6Snap });
  `, context);
  assert.equal(dbSnap, null);
  assert.equal(srvSnap.hint, 'ssh ops@srv.example -p 2222');
  assert.equal(srvSnap.value, undefined);
  assert.equal(v6Snap, null);
});

test('secondary OTP buttons and copyOtp failure toasts follow active non-Chinese locale (F1257)', async () => {
  const enLocale = JSON.parse(readFileSync(new URL('../../../locales/en.json', import.meta.url), 'utf8'));
  const toasts = [];
  const stubEl = () => ({ addEventListener() {}, removeEventListener() {}, querySelectorAll: () => [], querySelector: () => null, classList: { toggle() {}, add() {}, remove() {} }, setAttribute() {}, style: {} });
  const detEl = {
    innerHTML: '',
    querySelectorAll() { return []; },
    querySelector() { return null; },
  };
  const heroCard = { listeners: {}, addEventListener(ev, fn) { this.listeners[ev] = fn; } };
  const context = vm.createContext({
    console, URL, Map, Set, Date, Promise, structuredClone,
    crypto: { randomUUID: () => 'uuid-1' },
    document: {
      querySelector: () => null,
      getElementById: (id) => (id === 'detailColumn' ? detEl : id === 'otpHeroCard' ? heroCard : stubEl()),
      querySelectorAll: () => [],
      addEventListener() {}, removeEventListener() {},
      body: { classList: { toggle() {} } },
    },
    window: {
      KeyfoldIcons: { IDENTITY_GLYPH: {}, VAULT_GLYPH: {}, icon: () => '', emblem: () => '', hydrate() {} },
      KeyfoldI18n: { init: () => new Promise(() => {}), t: (k) => enLocale[k] ?? k },
      addEventListener() {}, removeEventListener() {}, location: { protocol: 'http:' }, chrome: null,
    },
    localStorage: { getItem: () => 'en', setItem() {} },
    navigator: { clipboard: { writeText: async () => {} } },
    setInterval() {}, setTimeout() { return 1; }, clearTimeout() {},
    performance: { timeOrigin: 0, now: () => 0 },
    toasts, detEl, heroCard, flush,
  });
  vm.runInContext(source, context);
  const { html, toastReveal, toastRetry } = await vm.runInContext(`(async () => {
    showToast = (msg) => toasts.push(msg);
    api = async () => { throw new Error('invalid otp'); };
    const acc = {
      id: 'acc1', vaultId: 'v1', itemKind: 'login', title: 'Portal', domains: ['portal.example'],
      username: 'alice', password: 'pw', notes: '', objectIDHex: 'abcdef1234',
      sections: [{
        id: 'sec1', name: '',
        fields: [
          { id: 'otp1', type: 'otp', label: 'Primary OTP', value: 'JBSWY3DPEHPK3PXP' },
          { id: 'otp2', type: 'otp', label: 'Backup OTP', value: 'NOT-VALID' },
        ],
      }],
    };
    state = { isUnlocked: true, sessionEpoch: 1, vaults: [{ id: 'v1', name: 'Personal', isDefault: true }], items: [acc] };
    groupsCache = [{ domain: 'portal.example', accounts: [acc] }];
    selectedGroupKey = 'portal.example';
    selectedAccountId = 'acc1';
    const origQueryAll = detEl.querySelectorAll;
    let copyBtn2 = null;
    detEl.querySelectorAll = (sel) => {
      if (sel === '[data-copy-field]') {
        copyBtn2 = { getAttribute: () => 'otp2', listeners: {}, addEventListener(ev, fn) { this.listeners[ev] = fn; } };
        return [copyBtn2];
      }
      return origQueryAll.call(detEl, sel);
    };
    renderDetailColumn();
    await flush();
    await copyBtn2.listeners.click();
    const toastReveal = toasts.at(-1) || '';
    await heroCard.listeners.click();
    const toastRetry = toasts.at(-1) || '';
    return { html: detEl.innerHTML, toastReveal, toastRetry };
  })()`, context);

  assert.ok(
    html.includes('data-otp-reveal="otp2" style="display:none">Show</button>')
      && html.includes('data-copy-field="otp2">Copy</button>'),
    `English secondary OTP buttons must use localized Show/Copy labels (F1257):\n${html}`
  );
  assert.ok(toastReveal && !/[\u4e00-\u9fff]/.test(toastReveal), `English reveal-first toast must be localized (F1257), got: ${toastReveal}`);
  assert.ok(toastRetry && !/[\u4e00-\u9fff]/.test(toastRetry), `English retry toast must be localized (F1257), got: ${toastRetry}`);
});

test('server editor shows core-resolved endpoint and preserves explicit port 22 on note-only edit (F1261)', async () => {
  const nodes = new Map();
  let savedPayload = null;
  let capturedModalHtml = '';
  const makeEl = (id) => {
    const el = {
      id, value: '', checked: false, innerHTML: '', textContent: '', dataset: {},
      style: {}, listeners: {},
      classList: { toggle() {}, add() {}, remove() {} },
      setAttribute() {},
      addEventListener(ev, fn) { this.listeners[ev] = fn; },
      removeEventListener() {},
      querySelector() { return null; },
      querySelectorAll() { return []; },
    };
    nodes.set(id, el);
    return el;
  };
  const context = vm.createContext({
    console, URL, Map, Set, Date, Promise, structuredClone,
    crypto: { randomUUID: () => 'uuid-edit' },
    document: {
      querySelector: () => null,
      getElementById: (id) => nodes.get(id) || makeEl(id),
      querySelectorAll: () => [],
      addEventListener() {}, removeEventListener() {},
      body: { classList: { toggle() {} } },
    },
    window: {
      KeyfoldIcons: { IDENTITY_GLYPH: {}, VAULT_GLYPH: {}, icon: () => '', emblem: () => '', hydrate() {} },
      KeyfoldI18n: { init: () => new Promise(() => {}), t: (k) => k },
      addEventListener() {}, removeEventListener() {}, location: { protocol: 'http:' }, chrome: null,
    },
    localStorage: { getItem: () => null, setItem() {} },
    navigator: { clipboard: { writeText: async () => {} } },
    setInterval() {}, setTimeout() { return 1; }, clearTimeout() {},
  });
  vm.runInContext(source, context);
  context.captureModal = (html) => { capturedModalHtml = html; };
  context.captureSave = (payload) => { savedPayload = payload; };
  await vm.runInContext(`(async () => {
    state = { isUnlocked: true, sessionEpoch: 1, vaults: [{ id: 'v1', name: 'Personal', isDefault: true }], items: [] };
    showModal = (_title, html) => {
      captureModal(html);
      const m = html.match(/id="edSrvAddr"[^>]*value="([^"]*)"/);
      if (m) document.getElementById('edSrvAddr').value = m[1];
    };
    closeModal = () => {};
    showToast = () => {};
    refreshState = async () => {};
    api = async (path, body) => {
      if (path === '/api/items/save') captureSave(body);
      return { id: 'srv1' };
    };
    openItemEditorModal({
      id: 'srv1', vaultId: 'v1', itemKind: 'server', title: 'Imported Srv', domains: [],
      username: 'ops', password: 'pw', notes: 'old note',
      devMeta: { host: 'srv.example:2222', port: '22', sshPrivateKey: '', sshPublicKey: '', jumpHost: '' },
      resolvedEndpoint: { host: 'srv.example', uriHost: 'srv.example', port: '22' },
      sections: [{ id: 's1', name: '', fields: [] }],
    });
    document.getElementById('edTitle').value = 'Imported Srv';
    document.getElementById('edUser').value = 'ops';
    document.getElementById('edPw').value = 'pw';
    document.getElementById('edNotes').value = 'updated note only';
    document.getElementById('edVault').value = 'v1';
    await document.getElementById('btnEdSave').listeners.click();
  })()`, context);

  assert.equal(
    nodes.get('edSrvAddr').value,
    'srv.example',
    `editor must display core-resolved server address without inline port 2222 when explicit port is 22 (F1261):\n${capturedModalHtml}`
  );
  assert.ok(savedPayload, 'save request must be sent');
  assert.equal(savedPayload.devMeta.port, '22', 'note-only edit must preserve explicit port 22 instead of overwriting with 2222 (F1261)');
  assert.equal(savedPayload.devMeta.host, 'srv.example:2222', 'unmodified address must keep original imported host metadata (F1261)');
});

test('computeQuickCopy uses core-resolved jumpHost without newlines (F1271)', () => {
  const stubEl = () => ({ addEventListener() {}, removeEventListener() {}, querySelectorAll: () => [], querySelector: () => null, classList: { toggle() {}, add() {}, remove() {} }, setAttribute() {}, style: {} });
  const context = vm.createContext({
    console, URL, Map, Set, Date, Promise, structuredClone,
    crypto: { randomUUID: () => 'uuid-jh' },
    document: { querySelector: () => null, getElementById: stubEl, querySelectorAll: () => [], addEventListener() {}, removeEventListener() {}, body: { classList: { toggle() {} } } },
    window: {
      KeyfoldIcons: { IDENTITY_GLYPH: {}, VAULT_GLYPH: {}, icon: () => '', emblem: () => '', hydrate() {} },
      KeyfoldI18n: { init: () => new Promise(() => {}), t: (k) => k },
      addEventListener() {}, removeEventListener() {}, location: { protocol: 'http:' }, chrome: null,
    },
    localStorage: { getItem: () => null, setItem() {} },
    navigator: { clipboard: { writeText: async () => {} } },
    setInterval() {}, setTimeout() { return 1; }, clearTimeout() {},
  });
  vm.runInContext(source, context);
  const snap = vm.runInContext(`computeQuickCopy({
    itemKind: 'server', username: 'ops', password: '',
    devMeta: { host: 'srv.example', port: '22', jumpHost: 'jump1.example\\njump2.example' },
    resolvedEndpoint: { host: 'srv.example', uriHost: 'srv.example', port: '22', jumpHost: 'jump1.example', sshHint: 'ssh -J jump1.example ops@srv.example' },
  })`, context);
  assert.equal(snap.hint, 'ssh -J jump1.example ops@srv.example');

  // The editor keeps the resolved address even though databases have no quick copy.
  const dbSnap = vm.runInContext(`computeQuickCopy({
    itemKind: 'database', username: 'dba', password: 'pw',
    devMeta: { host: 'mysql://db.example/orders', port: '', dbEngine: '', databaseName: '' },
    resolvedEndpoint: { host: 'db.example', uriHost: 'db.example', port: '', dbEngine: 'MySQL', databaseName: 'orders', defaultDbPort: '3306' },
  })`, context);
  assert.equal(dbSnap, null);
  const dbAddr = vm.runInContext(`formatDatabaseAddress(
    { host: 'mysql://db.example/orders', port: '', dbEngine: '', databaseName: '' },
    { host: 'db.example', uriHost: 'db.example', port: '', dbEngine: 'MySQL', databaseName: 'orders', defaultDbPort: '3306' }
  )`, context);
  assert.equal(dbAddr, 'db.example/orders');
  const srv = vm.runInContext(`computeQuickCopy({
    itemKind: 'database', username: 'dba', password: 'pw',
    devMeta: { host: 'mongodb+srv://cluster.example' },
    resolvedEndpoint: { host: 'cluster.example', dbEngine: 'MongoDB', databaseName: 'Orders', dbScheme: 'mongodb+srv', dbAuthority: 'cluster.example' }
  })`, context);
  assert.equal(srv, null);
  assert.equal(context.computeQuickCopy({ itemKind: 'database', devMeta: { host: 'saaa' } }), null);
  const edited = vm.runInContext(`databaseEditorMeta(
    { host: 'db.example', port: '27017' }, 'mongodb+srv://cluster.example/Orders'
  )`, context);
  assert.equal(edited.dbEditorAddress, 'mongodb+srv://cluster.example/Orders');
  assert.equal(edited.dbEngine, undefined);
  const relative = vm.runInContext("databaseEditorMeta({}, '//u:pw@db.example:6432/Sales%20Europe?a=b#x')", context);
  assert.equal(relative.dbEditorAddress, '//u:pw@db.example:6432/Sales%20Europe?a=b#x');
  for (const raw of ['data:abc@db.example', 'alice:pw@//db.example/Orders']) {
    const input = vm.runInContext("databaseEditorMeta({}, '" + raw + "')", context);
    assert.equal(input.dbEditorAddress, raw);
  }
  const supplemented = vm.runInContext("databaseEditorMeta({host: '', port: '6432', databaseName: 'Orders', dbEngine: 'PostgreSQL'}, 'db.example')", context);
  assert.equal(supplemented.dbEditorAddress, 'db.example');
  assert.equal(supplemented.port, '6432');
  assert.equal(supplemented.databaseName, 'Orders');
});

test('CXF export target path placeholder follows active non-Chinese locale (F1274)', async () => {
  const enLocale = JSON.parse(readFileSync(new URL('../../../locales/en.json', import.meta.url), 'utf8'));
  const nodes = new Map();
  let capturedHtml = '';
  const makeEl = (id) => {
    const el = {
      id, value: '', innerHTML: '', textContent: '', dataset: {}, style: {}, listeners: {},
      classList: { toggle() {}, add() {}, remove() {} },
      setAttribute() {},
      addEventListener(ev, fn) { this.listeners[ev] = fn; },
      removeEventListener() {},
      querySelector() { return null; },
      querySelectorAll() { return []; },
    };
    nodes.set(id, el);
    return el;
  };
  const context = vm.createContext({
    console, URL, Map, Set, Date, Promise, structuredClone,
    crypto: { randomUUID: () => 'uuid-cxf' },
    document: {
      querySelector: () => null,
      getElementById: (id) => nodes.get(id) || makeEl(id),
      querySelectorAll: () => [],
      addEventListener() {}, removeEventListener() {},
      body: { classList: { toggle() {} } },
    },
    window: {
      KeyfoldIcons: { IDENTITY_GLYPH: {}, VAULT_GLYPH: {}, icon: () => '', emblem: () => '', hydrate() {} },
      KeyfoldI18n: { init: () => new Promise(() => {}), t: (k) => enLocale[k] ?? k },
      addEventListener() {}, removeEventListener() {}, location: { protocol: 'http:' }, chrome: null,
    },
    localStorage: { getItem: () => 'en', setItem() {} },
    navigator: { clipboard: { writeText: async () => {} } },
    setInterval() {}, setTimeout() { return 1; }, clearTimeout() {},
  });
  vm.runInContext(source, context);
  context.captureHtml = (html) => { capturedHtml = html; };
  await vm.runInContext(`(async () => {
    nav = 'migration';
    state = { isUnlocked: true, sessionEpoch: 1, vaults: [{ id: 'v1', name: 'Personal', isDefault: true }], items: [] };
    migrationState.providersData = { providers: [{ id: 'cxf', status: 'available', displayName: 'CXF' }], opCli: { installed: false } };
    showModal = (_title, html) => captureHtml(html);
    await renderMigrationCenter(document.getElementById('detailColumn'));
    document.getElementById('btnMigExportCxf').listeners.click();
  })()`, context);
  const match = capturedHtml.match(/id="cxfExportTargetPath"[^>]*placeholder="([^"]*)"/);
  assert.ok(match, `CXF export modal must render target path input:\n${capturedHtml}`);
  assert.ok(
    match[1] && !/[\u4e00-\u9fff]/.test(match[1]) && match[1] !== 'migrate.exportCxfTargetPlaceholder',
    `English CXF export placeholder must be localized without Chinese text (F1274), got: ${match[1]}`
  );
});
