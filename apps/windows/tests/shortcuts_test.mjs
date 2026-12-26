import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const source = readFileSync(new URL('../ui/app.js', import.meta.url), 'utf8');

function desktop() {
  const listeners = {};
  const calls = [];
  const nodes = new Map();
  function element(id) {
    if (!nodes.has(id)) nodes.set(id, {
      addEventListener(name, handler) { this[name] = handler; }, replaceChildren() {},
      classList: { contains() { return true; }, add() {}, remove() {}, toggle() {} },
      focus() { calls.push('focus:' + id); }
    });
    return nodes.get(id);
  }
  const context = vm.createContext({
    calls,
    window: {
      KeyfoldIcons: { IDENTITY_GLYPH: {}, VAULT_GLYPH: {}, icon() {}, hydrate() {} },
      KeyfoldI18n: { init: () => new Promise(() => {}), t: key => key },
      addEventListener(name, callback) { (listeners[name] ||= []).push(callback); },
    },
    document: { querySelector() {}, querySelectorAll: () => [], getElementById: element, addEventListener() {} },
    setTimeout() {}, clearTimeout() {}, setInterval() {}
  });
  const run = code => vm.runInContext(code, context);
  run(source);
  run("state = { isUnlocked: true, sessionEpoch: 6 }; shortcuts = {revision: 1, settingsKey: 0x12c, rows: [" +
      "{ action: 'lock', code: 0x54b }, { action: 'newItem', code: 0x14e }, { action: 'find', code: 0x146 }," +
      "{ action: 'globalLock', code: 0x34c, global: true }, { action: 'sync', code: 0 }] };" +
      "doLock = () => calls.push('lock'); openItemEditorModal = () => calls.push('new');" +
      "refreshAll = () => calls.push('refresh'); closeModal = () => calls.push('close');");
  const fire = (name, event = {}) => listeners[name].forEach(callback => callback(event));
  const press = (key, flags = {}) => {
    let prevented = false;
    fire('keydown', {key, code: 'Key' + key.toUpperCase(), ctrlKey: true, ...flags,
      preventDefault() { prevented = true; }, stopPropagation() {}});
    return prevented;
  };
  return { run, press, fire, calls, element };
}

test('Ctrl+comma and the native event navigate the workspace and remember the last unlocked category', () => {
  const { calls, press, run } = desktop();
  run("render = () => calls.push(nav)");
  assert.equal(press(',', { code: 'Comma', shiftKey: true }), false);
  assert.equal(press(',', { code: 'Comma', ctrlKey: false }), false);
  press(',', { code: 'Comma', repeat: true });
  assert.equal(press(',', { code: 'Comma' }), true);
  press(',', { code: 'Comma' });
  run("selectSettingsPage('shortcuts'); nav = 'all'");
  run("applyShortcuts({ ...shortcuts, revision: 2, event: 'settings' })");
  press('n');
  press('k', { altKey: true });
  assert.deepEqual(calls, ['syncCenter', 'shortcuts', 'shortcuts', 'new', 'lock']);
});

test('the locked workspace allows only local preferences and Escape returns to unlock', () => {
  const { calls, press, run } = desktop();
  run("state.isUnlocked = false; render = () => calls.push(nav)");
  press(',', { code: 'Comma' });
  for (const page of ['syncCenter', 'identitySecurity', 'chromeBridge', 'cliAgent', 'migration']) {
    run(`selectSettingsPage('${page}')`);
    assert.equal(run('nav'), 'general');
  }
  run("selectSettingsPage('shortcuts'); selectSettingsPage('autofill')");
  press('Escape', { ctrlKey: false });
  run("applyShortcuts({ ...shortcuts, revision: 2, event: 'settingsLocked' })");
  assert.deepEqual(calls, ['general', 'shortcuts', 'autofill', 'all', 'general']);
});

test('settings occupy the middle and detail columns, with one pinned entry outside the vault list', () => {
  const html = readFileSync(new URL('../ui/index.html', import.meta.url), 'utf8');
  const { run, element } = desktop();
  assert.doesNotMatch(html, /settingsDialog|btnTbSettings|data-nav="(?:syncCenter|chromeBridge|cliAgent|migration|identitySecurity)"/);
  assert.match(html, /<\/nav>\s*<footer[^>]*>\s*<button[^>]+data-open-settings/);
  const middle = element('middleColumn');
  middle.querySelector = () => null;
  run("nav = 'syncCenter'; renderMiddleColumn()");
  assert.equal(middle.innerHTML.match(/data-settings-page=/g).length, 8);
  assert.match(middle.innerHTML, /data-settings-page="syncCenter" aria-current="page"/);
  run("state.isUnlocked = false; nav = 'general'; renderMiddleColumn()");
  assert.equal(middle.innerHTML.match(/data-settings-page=/g).length, 3);
  assert.doesNotMatch(middle.innerHTML, /syncCenter|identitySecurity|chromeBridge|cliAgent|migration/);
});

test('general preferences persist in order after leaving the page without a spurious failure', async () => {
  const { run, calls } = desktop();
  run(`window.KeyfoldI18n.getPreference = () => 'ja';
    api = async (path, prefs) => calls.push(path, prefs.language, prefs.appearance);
    showToast = message => calls.push(message);
    nav = 'general'; appearance = 'light'; savePreferences();
    appearance = 'dark'; savePreferences(); nav = 'all';`);
  await run('preferenceWrite');
  assert.deepEqual(calls, ['/api/preferences', 'ja', 'light', '/api/preferences', 'ja', 'dark']);
  run("api = async () => { throw Error() }; savePreferences()");
  await run('preferenceWrite');
  assert.equal(calls.at(-1), 'settings.failed');
});

test('locking forgets the last settings page and blocks navigation until the next snapshot', async () => {
  const { run, calls } = desktop();
  run(`render = () => calls.push(nav);
    lastSettingsPage = 'identitySecurity';
    clearSensitiveUiState = () => calls.push('cleared');
    clearLockedWorkspace();`);
  assert.equal(run('lastSettingsPage'), 'syncCenter');
  run("selectSettingsPage('identitySecurity')");
  assert.deepEqual(calls, ['close', 'cleared']);
});

test('settings never replace an editor, interrupt import or bypass shortcut recording', () => {
  const { calls, press, run, element } = desktop();
  run("render = () => calls.push('settings')");
  element('modalBackdrop').classList.contains = () => false;
  press(',', { code: 'Comma' });
  run("applyShortcuts({ ...shortcuts, revision: 2, event: 'settings' })");
  element('modalBackdrop').classList.contains = () => true;
  run("importOverlayShown = () => true");
  press(',', { code: 'Comma' });
  run("importOverlayShown = () => false; recordingShortcut = {action:'lock'};" +
      "saveShortcut = (action, code) => calls.push(action, code)");
  press(',', { code: 'Comma' });
  assert.deepEqual(calls, ['lock', 0x12c]);
});

test('only the configured exact modifiers dispatch, never cleared, native or repeated keys', () => {
  const { calls, press, run, element } = desktop();
  run('updateShortcutHints()');
  assert.match(element('btnTbLock').title, /Ctrl\+Alt\+K/);
  assert.doesNotMatch(element('btnTbSync').title, /Ctrl/);
  assert.equal(press('l'), false);
  assert.equal(press('l', { shiftKey: true }), false);
  assert.equal(press('k', { altKey: true, shiftKey: true }), false);
  assert.equal(press('s', { shiftKey: true }), false);
  press('n', { repeat: true });
  press('n', { isComposing: true });
  press('n');
  assert.equal(press('k', { altKey: true }), true);
  run('state.isUnlocked = false');
  press('n');
  assert.deepEqual(calls, ['new', 'lock']);
});

test('recording captures a configured key without executing it and Escape cancels', () => {
  const { run, press, calls } = desktop();
  run("recordingShortcut = {action:'find'}; saveShortcut = (a, code) => calls.push(a, code);" +
      "stopRecordingShortcut = () => calls.push('cancel')");
  press('k', { altKey: true });
  press(' ', { code: 'Space', shiftKey: true });
  press('Escape', {ctrlKey: false});
  press('Backspace', {ctrlKey: false});
  assert.deepEqual(calls, ['find', 0x54b, 'find', 0x320, 'cancel', 'find', 0]);
});

test('only locking is available during import, and native lock clears the old workspace', () => {
  const { run, press, calls } = desktop();
  run("importOverlayShown = () => true; clearSensitiveUiState = () => calls.push('clear')");
  assert.equal(press('n'), true);
  press('f');
  press('k', { altKey: true });
  run("applyShortcuts({ rows: [], revision: 3, event: 'lock' })");
  run("applyShortcuts({ rows: [], revision: 2, event: 'quick' })");
  assert.equal(run('state'), null);
  assert.equal(run('shortcuts.revision'), 3);
  assert.deepEqual(calls, ['lock', 'close', 'clear', 'refresh']);
});

function lockedDesktop() {
  const shell = desktop();
  shell.run(`state = { isUnlocked: false, selectedProfileId: 'p', sessionEpoch: 9,
    quickUnlock: { supported: true, enabled: true, remaining: 90 } };
    document.hasFocus = () => true;
    api = async (path, body) => { calls.push(path, body.identityId, body.sessionEpoch) };`);
  shell.element('unlockIdentitySelect').value = 'p';
  shell.element('unlockScreen').classList.contains = () => false;
  return shell;
}

test('the desktop lock screen has a single submit action and still shows expiry', () => {
  const html = readFileSync(new URL('../ui/index.html', import.meta.url), 'utf8');
  assert.doesNotMatch(html, /id="btnHello"/);
  const { run, element, calls } = lockedDesktop();
  const expired = [];
  element('quickExpired').classList.toggle = (_, hidden) => expired.push(!hidden);
  run('renderDeviceUnlock(undefined); renderDeviceUnlock(state.quickUnlock)');
  run('state.quickUnlock.remaining = 0; renderDeviceUnlock(state.quickUnlock)');
  run('state.quickUnlock.enabled = false; renderDeviceUnlock(state.quickUnlock)');
  assert.deepEqual(expired, [false, false, true, false]);
  assert.deepEqual(calls, []);
  assert.equal(run("deviceUnlockSettings({supported:false})"), '');
  const settings = run("deviceUnlockSettings({supported:true,enabled:true,editable:false,periods:[8,720],hours:8})");
  assert.match(settings, /id="helloHours" disabled/);
  assert.match(settings, /value="8" selected/);
  assert.match(settings, /quick.passwordFirst/);
  assert.doesNotMatch(settings, /id="helloEnabled"[^>]+disabled/);
});

test('Hello prompts once per lock session, cancellation focuses the password, empty submit retries', async () => {
  const { run, element, calls } = lockedDesktop();
  run("api = async path => { calls.push(path); throw Error('Cancelled') }");
  await run('Promise.all([requestDeviceUnlock(), requestDeviceUnlock()])');
  await run('requestDeviceUnlock()');
  assert.deepEqual(calls, ['/api/identities/device-unlock', 'focus:unlockPassword']);
  assert.equal(element('btnUnlockSubmit').disabled, false);
  await element('btnUnlockSubmit').click();
  assert.equal(calls.filter(path => path === '/api/identities/device-unlock').length, 2);
  element('unlockPassword').value = 'synthetic input';
  await element('btnUnlockSubmit').click();
  assert.equal(calls.at(-1), '/api/identities/unlock');
});

test('foreground guard leaves typing, settings, expired credentials and hidden pages alone', async () => {
  const { run, element, calls } = lockedDesktop();
  for (const condition of [
    'state.quickUnlock.enabled = false', 'state.quickUnlock.supported = false',
    'state.quickUnlock.remaining = 0', 'state.isUnlocked = true',
    'document.hidden = true', 'document.hasFocus = () => false', "nav = 'general'",
    "$('unlockPassword').value = 'typing'", "$('unlockIdentitySelect').value = 'other'",
    "$('modalBackdrop').classList.contains = () => false",
  ]) {
    const page = lockedDesktop();
    await page.run(condition + '; requestDeviceUnlock()');
    assert.deepEqual(page.calls, [], condition);
  }
  await run('requestDeviceUnlock()');
  assert.deepEqual(calls, ['/api/identities/device-unlock', 'p', 9, 'refresh']);
  element('unlockIdentitySelect').value = 'q';
  await run("state.selectedProfileId = 'q'; state.sessionEpoch = 10; requestDeviceUnlock()");
  assert.deepEqual(calls.slice(4), ['/api/identities/device-unlock', 'q', 10, 'refresh']);
});

test('a browser request starts Hello once the window has focus, even after an earlier cancel', async () => {
  const { run, fire, calls } = lockedDesktop();
  run('shortcutFocus = updateConnection = () => {}; automaticUnlockSession = 9; document.hasFocus = () => false');
  await run('showBrowserUnlock(true)');
  assert.deepEqual(calls, ['refresh']);
  run('document.hasFocus = () => true');
  fire('focus');
  await new Promise(setImmediate);
  assert.deepEqual(calls.slice(1), ['/api/identities/device-unlock', 'p', 9, 'refresh']);
  fire('focus');
  assert.equal(calls.length, 5);
});

test('a browser request for the master password focuses the field and never starts Hello', async () => {
  const { run, fire, calls } = lockedDesktop();
  run('shortcutFocus = updateConnection = () => {}');
  run("applyShortcuts({ ...shortcuts, revision: 2, event: 'unlockPassword' })");
  await new Promise(setImmediate);
  fire('focus');
  assert.deepEqual(calls, ['refresh', 'focus:unlockPassword']);
});

test('only real input in an unlocked window restarts the idle period, at most every 10 seconds', () => {
  const { run, fire, calls } = desktop();
  run("api = async path => { calls.push(path) }; now = 50000; Date = class extends Date { static now() { return now } }");
  fire('wheel', { isTrusted: false });
  fire('pointerdown', { isTrusted: true });
  fire('wheel', { isTrusted: true });
  assert.deepEqual(calls, ['/api/activity']);
  run('now = 60000');
  fire('wheel', { isTrusted: true });
  run('now = 90000; state.isUnlocked = false');
  fire('pointerdown', { isTrusted: true });
  assert.deepEqual(calls, ['/api/activity', '/api/activity']);
});

test('the idle setting offers the choices the desktop supports and saves the selected one', async () => {
  const { run, element, calls } = desktop();
  run("Object.assign(state, { autoLockChoices: [1, 5, 15, 30], autoLockMinutes: 15 });" +
      "api = async (path, body) => { calls.push(path, body.minutes, body.sessionEpoch) }");
  const html = run('autoLockSettings()');
  assert.equal(html.match(/<option/g).length, 4);
  assert.match(html, /value="15" selected/);
  element('autoLockMinutes').value = '30';
  await run('saveAutoLock()');
  assert.deepEqual(calls, ['/api/auto-lock', 30, 6, 'refresh']);
});
