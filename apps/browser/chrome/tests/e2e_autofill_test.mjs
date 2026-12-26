// macOS preview of the Windows desktop, its bundled extension and Native Messaging host.
// The desktop and Chrome for Testing both use a disposable home. Never use the real profile.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHmac, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

assert.equal(process.platform, 'darwin', 'Requires the macOS desktop preview and sandbox-exec');
const { chromium } = createRequire(import.meta.url)('playwright');
const root = path.resolve(import.meta.dirname, '../../../..');
const binary = path.join(root, 'apps/windows/target/release/keyfold-windows');
fs.accessSync(binary, fs.constants.X_OK);
function account(username, withCode = true) {
  const key = withCode ? randomBytes(20) : null;
  const totpSecret = key ? Array.from(key, (byte) => byte.toString(2).padStart(8, '0')).join('')
    .match(/.{5}/g).map((bits) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[parseInt(bits, 2)]).join('') : '';
  return { username, key, password: randomBytes(24).toString('base64url'), totpSecret };
}
const personal = account('alex@keyfold.test');
const work = account('mira@keyfold.test');
const guest = account('support@keyfold.test', false);
const accounts = [personal, work, guest];

// Independent of both Keyfold TOTP implementations. Accept only the current time step.
function currentCode(key) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const hash = createHmac('sha1', key).update(counter).digest();
  return String((hash.readUInt32BE(hash[19] & 15) & 0x7fffffff) % 1000000).padStart(6, '0');
}

const fields = {
  username: '<label>用户名<input name="username" autocomplete="username"></label>',
  password: '<label>密码<input name="password" type="password" autocomplete="current-password"></label>',
  otp: '<label>动态验证码<input name="challenge" autocomplete="one-time-code" inputmode="numeric" maxlength="6"></label>',
  masked: '<label>认证码<input name="totp" type="password" inputmode="numeric" maxlength="6"></label>'
};
const cases = [
  ['together', work, [['username', 'password', 'otp']]],
  ['challenge', personal, [['username', 'password'], ['masked']]],
  ['identifier', work, [['username'], ['password', 'otp']]],
  ['separate', work, [['username'], ['password'], ['otp']]],
  ['no-totp', guest, [['username', 'password']]]
];

const style = `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>Keyfold · 本地登录验证</title>
<style>
  body{margin:0;background:#f2f5fa;color:#233752;font:15px system-ui}
  main{margin:18vh auto;width:360px;padding:32px 37px;border-radius:22px;background:white;border:1px solid #dfe4ee}
  h1{font-size:23px;margin:12px 0 22px}small{color:#4d6385;letter-spacing:1px;font-weight:600}
  label{display:block;font-size:14px;font-weight:550;margin-bottom:18px}
  input,button{box-sizing:border-box;display:block;font:16px system-ui;color:inherit;border:1px solid #cad1e0;border-radius:10px;width:100%;margin-top:7px;padding:11px}
  button{background:#3e5176;color:white;font-weight:600;cursor:pointer;border:0}
  p{color:#087566}aside{margin:100vh auto;width:360px}
</style><main><small>KEYFOLD　/　本地测试</small>`;

function form(steps, i) {
  const step = steps[i];
  return style + `<h1>第 ${i + 1} / ${steps.length} 步</h1>
    ${i ? '<p>✓ 上一步已通过服务端校验</p>' : ''}
    <form id="login" method="post">${step.map((name) => fields[name]).join('')}
      <button type="submit">${i + 1 === steps.length ? '登录' : '下一步'}</button>
    </form></main>
    <aside>
      <input form="login" name="captcha" maxlength="6" inputmode="numeric">
      <input form="login" name="coupon" maxlength="6">
      <input form="login" name="sms_code" autocomplete="one-time-code">
      <input form="login" name="otp" hidden>
      <input form="login" name="otp" readonly>
      <input form="login" name="otp" disabled>
      <form>${fields.username}${fields.password}${fields.otp}</form>
    </aside>
    <script>
      for (const event of ['input', 'change']) document.addEventListener(event, e => {
        e.target.dataset[event] = Number(e.target.dataset[event] || 0) + 1;
      });
    </script></html>`;
}

// Each test runs a fresh, ordered sign-in. The server advances only on a valid POST.
let session;
const server = createServer(async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Permissions-Policy', 'clipboard-write=()');
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  if (!session) return res.writeHead(404).end();
  const { steps, i, token } = session;
  if (req.url !== '/login/' + (i + 1)) return res.writeHead(404).end();
  if (req.method === 'GET' && !i) res.setHeader('Set-Cookie', 'session=' + token + '; HttpOnly; SameSite=Strict');
  else if (req.headers.cookie !== 'session=' + token) return res.writeHead(403).end();
  if (req.method === 'GET') {
    return res.end(i === steps.length
      ? style + '<h1>登录成功</h1>' + steps.flat().map((field) => '<p>✓ ' + ({ username: '用户名', password: '密码' }[field] || '当前动态验证码') + '正确</p>').join('') + '</main>'
      : form(steps, i));
  }
  if (req.method !== 'POST' || !steps[i]) return res.writeHead(405).end();
  let body = '';
  for await (const chunk of req) body += chunk;
  const data = new URLSearchParams(body);
  const { key, username, password } = session.account;
  const code = key && currentCode(key);
  const expected = { username, password, challenge: code, totp: code };
  const names = steps[i].map((field) => ({ otp: 'challenge', masked: 'totp' })[field] || field);
  const valid = names.every((name) => data.get(name) === expected[name]) &&
    [...data].every(([name, value]) => names.includes(name) || !value);
  session.results.push({ fields: steps[i], accepted: valid });
  if (!valid) return res.writeHead(401).end(form(steps, i));
  session.i++;
  res.writeHead(303, { Location: '/login/' + (session.i + 1) }).end();
});

async function until(read, message) {
  for (let i = 0; i < 80; i++) {
    const value = await read();
    if (value) return value;
    await sleep(75);
  }
  assert.fail(message);
}

async function openPicker(page) {
  const field = page.locator('#login input').first();
  await field.click();
  const box = await field.boundingBox();
  await page.mouse.click(box.x + box.width - 18, box.y + box.height / 2);
}

async function clickButton(page, cdp, button) {
  const { model } = await cdp.send('DOM.getBoxModel', { backendNodeId: button.backendDOMNodeId });
  const b = model.border;
  await page.mouse.click((b[0] + b[4]) / 2, (b[1] + b[5]) / 2);
}

async function pickAccount(page, cdp, flow) {
  if (flow === 'separate' || flow === 'together') {
    await page.locator('#login input').first().click();
    const expected = session.i ? session.account : personal;
    const strip = await until(async () => {
      const { nodes } = await cdp.send('Accessibility.getFullAXTree');
      return nodes.find((node) => node.role?.value === 'button' && node.name?.value?.includes('127.0.0.1'));
    }, 'Missing the top account switcher');
    assert(strip.name.value.includes(expected.username), 'Wrong account suggested for this step');
    const { model } = await cdp.send('DOM.getBoxModel', { backendNodeId: strip.backendDOMNodeId });
    const top = model.border[1];
    assert(top >= 0 && top <= 40);
    assert(await page.locator('input').evaluateAll((els) => els.every((el) => !el.value)));
    if (out) {
      await page.screenshot({ path: path.join(out, 'top-' + (session.i + 1) + '.png') });
      if (session.i === 2) {
        await page.screenshot({ path: path.join(out, 'account-bar.png'), clip: { x: 220, y: 0, width: 500, height: 110 } });
      }
    }
    if (session.i) {
      const { nodes } = await cdp.send('Accessibility.getFullAXTree');
      const fill = nodes.find((n) => n.role?.value === 'button' && n.name?.value?.includes(expected.username)
        && n.backendDOMNodeId !== strip.backendDOMNodeId);
      assert(fill, 'Missing explicit fill action for the same account');
      return clickButton(page, cdp, fill);
    }
    await clickButton(page, cdp, strip);
  } else {
    await openPicker(page);
  }
  // Inspect the accessibility tree without changing the extension's closed shadow root.
  const rows = await until(async () => {
    const { nodes } = await cdp.send('Accessibility.getFullAXTree');
    const buttons = nodes.filter((node) => node.role?.value === 'button');
    // The bar stays up until the list replaces it. Only its switch names the site.
    if (buttons.some((node) => node.name?.value?.includes('127.0.0.1'))) return false;
    const accountRows = buttons.filter((node) => node.name?.value?.includes('@keyfold.test'));
    return accountRows.length && accountRows;
  }, 'No matching account in the inline picker');
  const otpOnly = ['otp', 'masked'].includes(session.steps[session.i][0]);
  assert.equal(rows.length, otpOnly ? 2 : 3);
  assert(rows[0].name.value.includes(personal.username), 'Desktop default should be first');
  assert.equal(rows.some((r) => r.name.value.includes(guest.username)), !otpOnly);
  const row = rows.find((r) => r.name.value.includes(session.account.username));
  assert(row, 'Missing chosen account');
  assert.equal(/验证码|Code/.test(row.name.value), Boolean(session.account.key));
  if (out && flow === 'together') await page.screenshot({ path: path.join(out, 'accounts.png') });
  if (out && flow === 'challenge' && otpOnly) await page.screenshot({ path: path.join(out, 'otp-accounts.png') });
  assert(await page.locator('input').evaluateAll((els) => els.every((el) => !el.value)));
  const { model } = await cdp.send('DOM.getBoxModel', { backendNodeId: row.backendDOMNodeId });
  assert(Math.abs((model.border[0] + model.border[4]) / 2 - page.viewportSize().width / 2) < 2);
  if (flow === 'identifier') {
    for (let i = 0; i <= rows.indexOf(row); i++) await page.keyboard.press('ArrowDown');
    await page.keyboard.press('Enter');
  } else {
    await sleep(280); // The list is still growing out of the bar.
    await clickButton(page, cdp, row);
  }
}

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'keyfold-login-'));
const vault = path.join(home, 'vault');
const profile = path.join(home, 'Library/Application Support/Google/Chrome');
const env = { ...process.env, HOME: home, KEYFOLD_VAULT_DIR: vault };
const masterPassword = randomBytes(24).toString('hex');
const out = process.env.KEYFOLD_TEST_SCREENSHOTS;
let desktop, admin, ctx;
try {
  if (out) fs.mkdirSync(out, { recursive: true });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const site = 'http://127.0.0.1:' + server.address().port;
  // Prevent the install button from launching Finder or a regular browser.
  desktop = spawn('/usr/bin/sandbox-exec', [
    '-p', `(version 1)(allow default)(deny process-exec (require-not (literal "${binary}")))`, binary, '--headless'
  ], { env });
  let bootstrap;
  desktop.stderr.on('data', (data) => {
    bootstrap ||= data.toString().match(/http:\/\/127\.0\.0\.1:\d+\/\?bootstrap=\S+/)?.[0];
  });
  admin = await chromium.launch({ env });
  const app = await admin.newPage({ locale: 'zh-CN' });
  app.setDefaultTimeout(9000);
  await app.goto(await until(() => bootstrap, 'Desktop preview did not start'));
  await app.waitForSelector('#welcomeScreen:not(.hidden)');
  await app.evaluate(async ({ records, masterPassword }) => {
    await api('/api/identities/create', { displayName: '临时测试', glyph: 'user', masterPassword });
    const domain = '127.0.0.1';
    for (const record of records) {
      const saved = await api('/api/items/save', { itemKind: 'login', title: 'Keyfold 本地登录', domain, ...record });
      if (record === records[0]) await api('/api/items/default-account', { accountId: saved.id, domain });
    }
    await refreshAll();
  }, { records: accounts.map(({ username, password, totpSecret }) => ({ username, password, totpSecret })), masterPassword });
  await app.click('#sideSettings');
  await app.click('[data-settings-page=chromeBridge]');
  await app.click('[data-browser=chrome]');
  await app.click('#btnInstallExtension');
  await app.waitForSelector('#copyExtensionPath');
  fs.symlinkSync(profile, path.join(path.dirname(profile), 'ChromeForTesting'), 'dir');
  const ext = path.join(vault, 'browser/Keyfold');
  ctx = await chromium.launchPersistentContext(profile, {
    env, channel: 'chromium', headless: true, locale: 'zh-CN', viewport: { width: 940, height: 740 },
    args: ['--disable-extensions-except=' + ext, '--load-extension=' + ext]
  });
  const worker = ctx.serviceWorkers()[0] || await ctx.waitForEvent('serviceworker');
  const popupUrl = new URL('../popup/popup.html', worker.url()).href;
  // Chrome can report the title but not the icon, so record the icon that the worker sets.
  await worker.evaluate(() => {
    const { setIcon } = chrome.action;
    chrome.action.setIcon = (details) => { globalThis.toolbarIcon = details.path[16]; return setIcon.call(chrome.action, details); };
  });
  const toolbarShows = (icon, title) => until(async () => {
    const shown = await worker.evaluate(async () => [globalThis.toolbarIcon, await chrome.action.getTitle({})]);
    return shown[0] === '/icons/' + icon && title.test(shown[1]);
  }, 'The toolbar should show ' + icon);
  const welcome = await until(() => ctx.pages().find((p) => p.url() === popupUrl + '#connect'),
    'Installation must open a connection page');
  welcome.setDefaultTimeout(9500);
  await welcome.waitForSelector('#pairInput:visible');
  await app.waitForSelector('#denyBrowser');
  assert.equal(await app.locator('#allowBrowser').count(), 0, 'Cannot approve a code request with a click');
  await app.click('#denyBrowser');
  await welcome.waitForSelector('#btnConnect:visible');
  assert.equal(await welcome.locator('#welcomeDone').isVisible(), false);
  await welcome.close();
  async function toolbar() {
    const popup = await ctx.newPage();
    popup.setDefaultTimeout(9500);
    popup.on('pageerror', (e) => console.error('Popup error:', e.message));
    await popup.goto(popupUrl);
    return popup;
  }
  let popup = await toolbar();
  await popup.click('#btnConnect');
  await popup.waitForSelector('#pairInput:visible');
  if (out) await popup.screenshot({ path: path.join(out, 'pair.png'), clip:{x:0,y:0,width:392,height:496} });
  await popup.close(); // Switching to the desktop closes an action popup.
  await app.waitForSelector('#desktopCode:visible');
  const code = await app.innerText('#desktopCode');
  assert.match(code, /^[0-9]{6}$/);
  popup = await toolbar();
  await popup.fill('#pairInput', code === '000000' ? '000001' : '000000');
  await popup.click('#submitCode');
  await popup.waitForSelector('#pairError:visible');
  assert.equal(await popup.locator('#unlockedView').isVisible(), false);
  await popup.fill('#pairInput', code);
  await popup.click('#submitCode');
  await popup.waitForSelector('#unlockedView:visible');
  await toolbarShows('icon16.png', /^Keyfold$/);
  await app.waitForSelector('#extensionConnection.ok');
  await app.waitForSelector('#desktopCode', { state: 'hidden' });
  await app.evaluate(() => api('/api/chrome/forget', {}));
  await popup.waitForSelector('#lockedView:visible');
  assert.match(await popup.innerText('#lockedTitle'), /重新授权|Approval needed/);
  await popup.click('#btnConnect');
  await app.waitForSelector('#desktopCode:visible');
  await popup.fill('#pairInput', await app.innerText('#desktopCode'));
  await popup.click('#submitCode');
  await popup.waitForSelector('#unlockedView:visible');
  await popup.click('[data-tab=Security]');
  const shortcut = await popup.evaluate(async () =>
    (await chrome.commands.getAll()).find(command => command.name === '_execute_action')?.shortcut);
  assert.ok(shortcut, 'Keyfold has a shortcut in a fresh browser profile');
  assert.equal(await popup.innerText('#browserShortcut'), shortcut);
  const [settings] = await Promise.all([ctx.waitForEvent('page', { timeout: 5000 }), popup.click('#btnBrowserShortcut')]);
  await settings.waitForURL('chrome://extensions/shortcuts', { timeout: 5000 });
  await settings.close();
  await popup.click('#btnReconnectNative');
  await sleep(1400);
  assert.equal(await popup.locator('#unlockedView').isVisible(), true);
  assert.equal(await app.locator('#allowBrowser').isVisible(), false);
  await popup.close();
  console.log('PASS no access before approval, rejection, approval, automatic reconnect');
  console.log('Connected to the bundled desktop host. Test server', site);
  const page = ctx.pages()[0] || await ctx.newPage();
  page.setDefaultTimeout(6000);
  const cdp = await ctx.newCDPSession(page);
  const snap = (name) => out && page.screenshot({ path: path.join(out, name + '.png') });
  const start = async (steps, account = work, origin = site) => {
    session = { steps, account, i: 0, token: randomBytes(16).toString('hex'), results: [] };
    await page.goto(origin + '/login/1');
  };

  for (const [name, chosen, steps] of cases) {
    await start(steps, chosen);
    for (const [i, step] of steps.entries()) {
      await page.waitForURL(site + '/login/' + (i + 1));
      await sleep(250);
      assert.equal(session.i, i);
      assert(await page.locator('input').evaluateAll((els) => els.every((el) => !el.value)));
      if (step.some((f) => f === 'otp' || f === 'masked') && Date.now() % 30000 > 27000) await sleep(3100);
      await pickAccount(page, cdp, name);
      await page.waitForFunction(() => [...document.querySelectorAll('#login input')].every((el) => el.value));
      assert(await page.locator('#login input').evaluateAll((els) => els.every((el) =>
        el.dataset.input === '1' && el.dataset.change === '1')));
      assert(await page.locator('aside input').evaluateAll((els) => els.every((el) => !el.value)));
      assert.equal(session.results.length, i, 'Extension must not submit automatically');
      await snap(name + '-' + (i + 1));
      await page.click('button[type=submit]');
      assert.deepEqual(session.results[i], { fields: step, accepted: true });
      console.log('PASS', name, chosen.username, i + 1, step.join(' + '));
    }
    await page.waitForSelector('h1:text("登录成功")');
    if (chosen !== guest) await snap(name + '-ok');
  }

  // A login the vault has not seen. Sign-in redirects, so the offer must appear on the page that follows.
  const axButton = async (match) => (await cdp.send('Accessibility.getFullAXTree')).nodes
    .find((node) => node.role?.value === 'button' && match(node.name?.value || ''));
  const signInByHand = async (who) => {
    await start([['username', 'password']], who);
    await page.fill('#login [name=username]', who.username);
    await page.fill('#login [name=password]', who.password);
    await page.click('button[type=submit]');
    await page.waitForSelector('h1:text("登录成功")');
  };
  const answerSaveCard = async (label) => {
    const button = await until(() => axButton((name) => label.test(name)), 'Missing the save card after the redirect');
    await sleep(280);
    await clickButton(page, cdp, button);
    await until(async () => !await axButton((name) => label.test(name)), 'Save card stayed open');
  };
  const signInWithSaved = async (who) => {
    await start([['username', 'password']], who);
    await sleep(250);
    await openPicker(page);
    const row = await until(() => axButton((name) => name.includes(who.username)), 'Saved login is not offered');
    await sleep(280);
    await clickButton(page, cdp, row);
    await page.waitForFunction(() => [...document.querySelectorAll('#login input')].every((el) => el.value));
    await page.click('button[type=submit]');
    assert.deepEqual(session.results[0], { fields: ['username', 'password'], accepted: true });
    await page.waitForSelector('h1:text("登录成功")');
    await sleep(900);
    assert(!await axButton((name) => /^(保存|更新|Save|Update)$/.test(name)), 'A saved login must not be offered again');
  };
  const fresh = account('nora@keyfold.test', false);
  await signInByHand(fresh);
  if (out) {
    await until(() => axButton((name) => /^(保存|Save)$/.test(name)), 'Missing the save card after the redirect');
    await sleep(400);
    await snap('save-card');
  }
  await answerSaveCard(/^(保存|Save)$/);
  await signInWithSaved(fresh);
  console.log('PASS new login offered after the redirect, saved, and filled back');

  const changed = { ...fresh, password: randomBytes(24).toString('base64url') };
  await signInByHand(changed);
  await answerSaveCard(/^(更新|Update)$/);
  await signInWithSaved(changed);
  console.log('PASS changed password offered as an update and filled back');

  // Declining is remembered for this login, so the next page does not ask again.
  const declined = account('omar@keyfold.test', false);
  await signInByHand(declined);
  await answerSaveCard(/^(暂不|Not Now)$/);
  await signInByHand(declined);
  await sleep(1200);
  assert(!await axButton((name) => /^(保存|Save)$/.test(name)), 'A declined login was offered again');
  console.log('PASS declined login is not offered twice');

  // A fresh tab must not inherit the previous tab's choice.
  await start([['otp']]);
  const other = await ctx.newPage();
  await other.goto(site + '/login/1');
  await sleep(250);
  await other.locator('#login input').click();
  const otherCdp = await ctx.newCDPSession(other);
  await until(async () => {
    const { nodes } = await otherCdp.send('Accessibility.getFullAXTree');
    return nodes.find((n) => n.role?.value === 'button' && n.name?.value?.includes(personal.username));
  }, 'Fresh tab should suggest the default account');
  await other.keyboard.press('Escape');
  const { nodes } = await otherCdp.send('Accessibility.getFullAXTree');
  assert(!nodes.some((n) => n.name?.value?.includes('@keyfold.test')));
  assert.equal(await other.locator('#login input').inputValue(), '');
  await other.close();
  await page.bringToFront();
  console.log('PASS per-tab account isolation and Escape dismissal');

  // Wait for a real rollover. The old code must fail, then a new click must succeed.
  await start([['otp']]);
  await sleep(250);
  if (Date.now() % 30000 > 27500) await sleep(2600);
  await pickAccount(page, cdp);
  await page.waitForFunction(() => document.querySelector('#login input').value.length === 6);
  const oldCode = await page.locator('#login input').inputValue();
  assert(oldCode === currentCode(work.key));
  while (oldCode === currentCode(work.key)) await sleep(30100 - Date.now() % 30000);
  assert(oldCode === await page.locator('#login input').inputValue());
  await page.click('button[type=submit]');
  assert.deepEqual(session.results, [{ fields: ['otp'], accepted: false }]);
  await sleep(250);
  await pickAccount(page, cdp);
  await page.waitForFunction(() => document.querySelector('#login input').value.length === 6);
  await page.click('button[type=submit]');
  assert.deepEqual(session.results[1], { fields: ['otp'], accepted: true });
  console.log('PASS expired code rejected, new click delivered current code');

  async function checkUnavailable(origin, reason) {
    await start([['otp']], work, origin);
    await sleep(250);
    await openPicker(page);
    await until(async () => {
      const { nodes } = await cdp.send('Accessibility.getFullAXTree');
      assert(!nodes.some((node) => node.name?.value?.includes('@keyfold.test')));
      return nodes.some((node) => reason.test(node.name?.value));
    }, 'Expected an empty or locked account picker');
    assert(await page.locator('input').evaluateAll((els) => els.every((el) => !el.value)));
  }
  await checkUnavailable(site.replace('127.0.0.1', 'localhost'), /暂无已保存登录账号|No saved login accounts/);
  await start([['username', 'password']]);
  await page.locator('#login input').first().click();
  const showsAccounts = async () => (await cdp.send('Accessibility.getFullAXTree')).nodes
    .some((node) => node.name?.value?.includes('@keyfold.test'));
  await until(showsAccounts, 'Expected an open account picker');
  await app.evaluate(() => api('/api/identities/lock', {}));
  await until(async () => !await showsAccounts(), 'Lock did not clear the open picker');
  await toolbarShows('locked16.png', /已锁定/);
  await checkUnavailable(site, /解锁后即可使用/);
  console.log('PASS different hostname, open picker on lock, and locked vault do not offer an account');

  // Unlock from the page. The browser only asks, and the password is typed in the desktop app.
  const unlockDesktop = async () => {
    await app.waitForFunction(() => document.activeElement?.id === 'unlockPassword');
    await app.fill('#unlockPassword', masterPassword);
    await app.press('#unlockPassword', 'Enter');
    await app.waitForFunction(() => state?.isUnlocked);
  };
  await app.evaluate(() => document.activeElement?.blur());
  const unlockButton = await until(async () => (await cdp.send('Accessibility.getFullAXTree')).nodes
    .find((node) => node.role?.value === 'button' && /^解锁 Keyfold$/.test(node.name?.value)), 'Missing the unlock button');
  if (out) await page.screenshot({ path: path.join(out, 'locked-picker.png') });
  await clickButton(page, cdp, unlockButton);
  await unlockDesktop();
  await until(showsAccounts, 'The open picker should list the accounts after the unlock');
  await toolbarShows('icon16.png', /^Keyfold$/);
  console.log('PASS unlock from the page through the desktop, then the same picker shows the accounts');

  // Opening the popup on a locked vault asks at once. It never offers a password field.
  await app.evaluate(() => api('/api/identities/lock', {}).then(refreshAll));
  await toolbarShows('locked16.png', /已锁定/);
  await app.evaluate(() => document.activeElement?.blur());
  const locked = await toolbar();
  await locked.waitForSelector('#lockedView:visible');
  await until(async () => /桌面端输入主密码/.test(await locked.innerText('#lockedTitle')), 'The popup should point to the desktop');
  assert.equal(await locked.locator('input:visible').count(), 0);
  if (out) await locked.screenshot({ path: path.join(out, 'locked.png'), clip: { x: 0, y: 0, width: 392, height: 496 } });
  await unlockDesktop();
  await locked.waitForSelector('#unlockedView:visible');
  console.log('PASS the popup asks for an unlock and opens by itself afterwards');

  // One idle period for both sides. Use in the browser alone keeps the desktop open.
  await app.evaluate(() => api('/api/auto-lock', { minutes: 1, sessionEpoch: state.sessionEpoch }));
  await sleep(40000);
  await locked.click('[data-tab=Security]');
  assert.match(await locked.innerText('#autoLockValue'), /^1 /);
  const used = Date.now();
  await sleep(35000);
  assert.equal(await app.evaluate(async () => (await api('/api/state')).isUnlocked), true, 'Use in the browser must restart the timer');
  await locked.waitForSelector('#lockedView:visible', { timeout: 40000 });
  assert(Date.now() - used > 58000, 'Polling must neither extend nor shorten the idle period');
  await app.waitForSelector('#unlockScreen:not(.hidden)');
  await toolbarShows('locked16.png', /已锁定/);
  assert.equal(await locked.locator('input:visible').count(), 0);
  console.log('PASS use in the browser restarts the idle timer, then both sides lock together');
  desktop.kill();
  await until(async () => /打开电脑上的|Open Keyfold/.test(await locked.innerText('#lockedTitle')),
    'Closing desktop did not switch to the offline screen');
  await toolbarShows('locked16.png', /没有运行/);
  assert.equal(await locked.locator('input:visible').count(), 0);
  if (out) await locked.screenshot({ path: path.join(out, 'offline.png'), clip: { x: 0, y: 0, width: 392, height: 496 } });
} finally {
  await ctx?.close();
  await admin?.close();
  desktop?.kill();
  server.closeAllConnections();
  server.close();
  await sleep(300);
  fs.rmSync(home, { recursive: true, force: true });
  console.log('Removed temporary service, browser profile and vault.');
}
