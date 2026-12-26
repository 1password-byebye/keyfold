// Invoked only by macBrowserChromiumRoundTrip, using a disposable home and vault.
import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { setTimeout as sleep } from 'node:timers/promises';

const { chromium } = createRequire(import.meta.url)('playwright');
const home = process.argv[2];
assert.match(home, /^\/tmp\/kfb-[A-F0-9a-f]{8}$/);
const bundle = process.env.KEYFOLD_TEST_MAC_APP;
const executable = path.join(bundle, 'Contents/MacOS/KeyfoldMac');
// Exercise the actual packaged code on a private port. No traffic reaches a running desktop.
const extension = path.join(home, 'Keyfold');
fs.cpSync(path.join(bundle, 'Contents/Resources/Browser/Keyfold'), extension, { recursive: true });
const placeholder = createServer((_req, res) => { res.writeHead(404); res.end(); });
await new Promise((resolve) => placeholder.listen(0, '127.0.0.1', resolve));
const port = placeholder.address().port;
for (const name of ['manifest.json', 'src/shared/desktop_link.js']) {
  const file = path.join(extension, name);
  const text = fs.readFileSync(file, 'utf8');
  assert.match(text, /127\.0\.0\.1:4285[12]/);
  fs.writeFileSync(file, text.replaceAll(/127\.0\.0\.1:4285[12]/g, '127.0.0.1:' + port));
}
const { key, version_name: versionName } = JSON.parse(fs.readFileSync(path.join(extension, 'manifest.json')));
const hostName = versionName?.endsWith('-debug') ? 'app.keyfold.debug.native_host' : 'app.keyfold.native_host';
const id = createHash('sha256').update(Buffer.from(key, 'base64')).digest('hex').slice(0, 32)
  .replace(/./g, (n) => String.fromCharCode(97 + parseInt(n, 16)));
const origin = 'chrome-extension://' + id + '/';
const profile = path.join(home, 'Library/Application Support/Google/Chrome');
const hosts = path.join(profile, 'NativeMessagingHosts');
fs.mkdirSync(hosts, { recursive: true });
fs.symlinkSync(profile, path.join(path.dirname(profile), 'ChromeForTesting'), 'dir');
const manifest = path.join(hosts, hostName + '.json');
const server = createServer((req, res) => {
  res.setHeader('Content-Type', 'text/html');
  res.end('<form><input autocomplete=username><input type=password autocomplete=current-password></form>');
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
let ctx;
try {
  ctx = await chromium.launchPersistentContext(profile, {
    env: { ...process.env, HOME: home, CFFIXED_USER_HOME: home }, channel: 'chromium', headless: true,
    locale: 'zh-CN', args: ['--disable-extensions-except=' + extension, '--load-extension=' + extension]
  });
  const welcomeURL = origin + 'popup/popup.html#connect';
  const welcome = ctx.pages().find((p) => p.url() === welcomeURL) ||
    await ctx.waitForEvent('page', { timeout: 9000 });
  welcome.setDefaultTimeout(9000);
  await welcome.waitForURL(welcomeURL);
  await welcome.waitForSelector('#getDesktop:visible');
  assert.equal(await welcome.locator('input:visible').count(), 0);
  await new Promise((resolve) => placeholder.close(resolve));
  fs.writeFileSync(path.join(home, 'discover'), port + '\n' + origin.slice(0, -1));
  await welcome.waitForSelector('#pairInput:visible').catch(async (err) => {
    console.error('Automatic discovery', await welcome.innerText('body'));
    throw err;
  });
  assert(!fs.existsSync(manifest));
  const bound = execFileSync('/usr/sbin/lsof', ['-nP', '-iTCP:' + port, '-sTCP:LISTEN', '-Fn'], { encoding: 'utf8' });
  assert.deepEqual(bound.split('\n').filter((line) => line.startsWith('n')), ['n127.0.0.1:' + port]);
  const page = await ctx.newPage();
  await page.goto('http://127.0.0.1:' + server.address().port);
  assert.equal(await page.evaluate((port) => new Promise((resolve) => {
    const ws = new WebSocket('ws://127.0.0.1:' + port + '/', 'keyfold.kfnm1.v1');
    ws.onopen = () => { ws.close(); resolve(true); };
    ws.onerror = () => resolve(false);
  }), port), false, 'Websites must be rejected before handshake');
  await welcome.bringToFront();
  if (process.env.KEYFOLD_TEST_SCREENSHOTS) {
    await welcome.screenshot({ path: path.join(process.env.KEYFOLD_TEST_SCREENSHOTS, 'setup-mac.png') });
  }
  const code = fs.readFileSync(path.join(home, 'approval'), 'utf8');
  assert(!((await welcome.innerText('body')).includes(code)));
  await welcome.fill('#pairInput', code === '000000' ? '000001' : '000000');
  await welcome.click('#submitCode');
  await welcome.waitForSelector('#pairError:visible');
  assert.equal(await welcome.inputValue('#pairInput'), '');
  await welcome.fill('#pairInput', code);
  await welcome.press('#pairInput', 'Enter');
  await welcome.waitForSelector('#welcomeDone:visible');
  if (process.env.KEYFOLD_TEST_SCREENSHOTS) {
    await welcome.screenshot({ path: path.join(process.env.KEYFOLD_TEST_SCREENSHOTS, 'done-mac.png') });
  }
  await welcome.close();
  const popup = await ctx.newPage();
  popup.setDefaultTimeout(9000);
  popup.on('pageerror', (e) => console.error('Popup', e.message));
  await popup.goto(origin + 'popup/popup.html');
  const snap = (name) => process.env.KEYFOLD_TEST_SCREENSHOTS && popup.screenshot({
    path: path.join(process.env.KEYFOLD_TEST_SCREENSHOTS, name + '.png'), clip: { x: 0, y: 0, width: 392, height: 496 }
  });
  await popup.waitForSelector('#unlockedView:visible');
  assert.equal(await popup.innerText('.brand-title'), versionName ? 'Keyfold Debug' : 'Keyfold');
  await popup.click('[data-tab=Security]');
  await popup.click('#btnReconnectNative');
  await sleep(1100);
  await popup.waitForSelector('#unlockedView:visible');
  await popup.evaluate(async () => {
    const { LocalEncryptedVault } = await import('../src/shared/local_vault.js');
    const old = new LocalEncryptedVault({
      get: async (k) => (await chrome.storage.local.get(k))[k],
      set: async (k, value) => chrome.storage.local.set({ [k]: value })
    });
    await old.createIdentity({ displayName: 'Legacy', masterPassword: 'old-test-only' });
    await old.saveItem({ itemKind: 'login', title: 'Legacy', domain: 'legacy.test', username: 'migrated',
      password: 'fixture', totpSecret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ' });
    old.lock();
  });
  await popup.reload();
  await popup.click('#showMigration');
  await snap('import-mac');
  await popup.fill('#legacyPassword', 'incorrect');
  await popup.click('#btnMigrate');
  await popup.waitForFunction(() => /无法解锁|unlock/i.test(document.querySelector('#migrationResult').textContent));
  assert.equal(await popup.inputValue('#legacyPassword'), '');
  for (const expected of ['1 条，重复 0 条', '0 条，重复 1 条']) {
    await popup.fill('#legacyPassword', 'old-test-only');
    await popup.click('#btnMigrate');
    await popup.waitForFunction((value) => document.querySelector('#migrationResult').textContent.includes(value), expected);
  }
  // A pre-existing Native Messaging registration can also reuse the same grant.
  fs.writeFileSync(manifest, JSON.stringify({ type: 'stdio', path: executable, description: 'Keyfold',
    name: hostName, allowed_origins: [origin] }));
  await popup.click('#btnReconnectNative');
  await sleep(1300);
  await popup.waitForSelector('#unlockedView:visible');
  await page.bringToFront();
  await page.goto('http://127.0.0.1:' + server.address().port);
  await page.locator('input').first().click();
  const cdp = await ctx.newCDPSession(page);
  let filled = false;
  for (let i = 0; i < 45; i++) {
    const { nodes } = await cdp.send('Accessibility.getFullAXTree');
    const button = nodes.find((n) => n.role?.value === 'button' && n.name?.value?.includes('alice@keyfold.test')
      && !n.name.value.includes('127.0.0.1'));
    if (button) {
      const { model } = await cdp.send('DOM.getBoxModel', { backendNodeId: button.backendDOMNodeId });
      const b = model.border;
      await page.mouse.click((b[0] + b[4]) / 2, (b[1] + b[5]) / 2);
      filled = true;
      break;
    }
    await sleep(100);
  }
  assert(filled);
  await page.waitForFunction(() => document.querySelector('input[type=password]').value === 'local-test-only');
  await popup.bringToFront();
  fs.writeFileSync(path.join(home, 'forget'), '');
  await popup.waitForSelector('#lockedView:visible');
  assert.equal(await popup.locator('#unlockedView').isVisible(), false);
  await snap('revoked-mac');
  fs.unlinkSync(path.join(home, 'approval'));
  await popup.click('#btnConnect');
  await popup.waitForSelector('#pairInput:visible');
  for (let i = 0; i < 30 && !fs.existsSync(path.join(home, 'approval')); i++) await sleep(50);
  const current = fs.readFileSync(path.join(home, 'approval'), 'utf8');
  for (let i = 0; i < 3; i++) {
    await popup.fill('#pairInput', current === '000000' ? '000001' : '000000');
    await popup.click('#submitCode');
    if (i < 2) await popup.waitForSelector('#pairError:visible');
  }
  await popup.waitForFunction(() => /30/.test(document.querySelector('#lockedSub').textContent));
  assert.equal(await popup.locator('input:visible').count(), 0);
  assert.equal(await popup.locator('#unlockedView').isVisible(), false);
  console.log('PASS Mac automatic discovery, reject website, wrong and correct one-time codes, app relay, encrypted reconnect, legacy import, autofill and revocation');
} finally {
  placeholder.close();
  await ctx?.close();
  server.close();
}
