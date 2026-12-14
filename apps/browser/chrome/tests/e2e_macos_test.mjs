// Invoked only by macBrowserChromiumRoundTrip, using a disposable home and vault.
import { createRequire } from 'node:module';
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
const extension = path.join(bundle, 'Contents/Resources/Browser/Keyfold');
const key = JSON.parse(fs.readFileSync(path.join(extension, 'manifest.json'))).key;
const id = createHash('sha256').update(Buffer.from(key, 'base64')).digest('hex').slice(0, 32)
  .replace(/./g, (n) => String.fromCharCode(97 + parseInt(n, 16)));
const origin = 'chrome-extension://' + id + '/';
const profile = path.join(home, 'Library/Application Support/Google/Chrome');
const hosts = path.join(profile, 'NativeMessagingHosts');
fs.mkdirSync(hosts, { recursive: true });
fs.symlinkSync(profile, path.join(path.dirname(profile), 'ChromeForTesting'), 'dir');
const manifest = path.join(hosts, 'app.keyfold.native_host.json');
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
  const page = ctx.pages()[0];
  const popup = await ctx.newPage();
  popup.setDefaultTimeout(9000);
  popup.on('pageerror', (e) => console.error('Popup', e.message));
  await popup.goto(origin + 'popup/popup.html');
  await popup.waitForSelector('#getDesktop:visible');
  const snap = (name) => process.env.KEYFOLD_TEST_SCREENSHOTS && popup.screenshot({
    path: path.join(process.env.KEYFOLD_TEST_SCREENSHOTS, name + '.png'), clip: { x: 0, y: 0, width: 392, height: 496 }
  });
  await snap('setup-mac');
  assert.equal(await popup.locator('input:visible').count(), 0);
  fs.writeFileSync(manifest, JSON.stringify({ type: 'stdio', path: executable, description: 'Keyfold',
    name: 'app.keyfold.native_host', allowed_origins: [origin] }));
  await popup.click('#btnConnect');
  await popup.waitForSelector('#pairCode:visible');
  fs.writeFileSync(path.join(home, 'approval'), await popup.innerText('#pairCode'));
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
  console.log('PASS Mac app relay, approval, encrypted reconnect, legacy import, autofill and revocation');
} finally {
  await ctx?.close();
  server.close();
}
