/**
 * Real Cross-Language E2E Interoperability & Security Test Suite for Keyfold Chrome Extension:
 *   Chrome Web Crypto JS (`kfnm1.js`, `security.js`, `local_vault.js`)
 *     <== Native Messaging 4-byte LE stdio + ECDH P-256 + HKDF-SHA-256 + AES-256-GCM ==>
 *   Compiled Rust `core/target/release/examples/legacy_vault` (`keyfold-crypto` + `keyfold-sync`)
 */

import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { Kfnm1TunnelClient } from '../src/shared/kfnm1.js';
import { LocalEncryptedVault } from '../src/shared/local_vault.js';
import {
  computeWebCryptoTotp,
  domainMatchRank,
  formatDatabaseAddress,
  formatServerAddress,
  generateWebCryptoPassword,
  parseDatabaseAddress,
  parseOtpInput,
  parseServerAddress,
  suggestPlatformName,
  validateOriginAndDomain
} from '../src/shared/security.js';
import { decodeQrFromGray } from '../src/shared/qr_decoder.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../../../..');
// Explicit test-only legacy fixture. The installed host is now a relay.
execFileSync('cargo', ['build', '--locked', '--release', '--manifest-path', path.join(repoRoot, 'core/Cargo.toml'),
  '-p', 'keyfold-native-host', '--example', 'legacy_vault']);
const nativeHostBin = path.join(repoRoot, 'core/target/release/examples/legacy_vault');

function walkFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkFiles(full));
    else out.push(full);
  }
  return out;
}

async function testOriginSecurityAndPrimitives() {
  // 1. Exact HTTPS allowed
  const ok = validateOriginAndDomain('https://github.com/login', 'https://github.com/login');
  assert.equal(ok.ok, true);
  assert.equal(ok.domain, 'github.com');

  // 2. HTTP cleartext remote BLOCKED
  const httpBlocked = validateOriginAndDomain('http://github.com/login');
  assert.equal(httpBlocked.ok, false);
  assert.equal(httpBlocked.reason, 'insecure_scheme');

  // 3. HTTP localhost allowed for local development
  const localOk = validateOriginAndDomain('http://localhost:3000/signin');
  assert.equal(localOk.ok, true);
  assert.equal(localOk.domain, 'localhost');

  // 4. Cross-origin iframe BLOCKED
  const iframeBlocked = validateOriginAndDomain('https://github.com/login', 'https://evil-tracker.net/iframe');
  assert.equal(iframeBlocked.ok, false);
  assert.equal(iframeBlocked.reason, 'cross_origin_iframe');

  // 5. Punycode homograph BLOCKED
  const punyBlocked = validateOriginAndDomain('https://xn--githb-9ua.com/login');
  assert.equal(punyBlocked.ok, false);
  assert.equal(punyBlocked.reason, 'homograph_punycode');

  // 6. RFC 6238 SHA-1 TOTP official test vector (t=59 -> 287082)
  const totp = await computeWebCryptoTotp('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 59, 30);
  assert.equal(totp.digits, '287082');

  // 7. Unbiased CSPRNG generator
  const pw = generateWebCryptoPassword({ mode: 'random', length: 24, includeSymbols: true });
  assert.equal(pw.length, 24);
  const phrase = generateWebCryptoPassword({ mode: 'passphrase', wordCount: 4 });
  assert.equal(phrase.split('-').length, 5);

  // 8. Consolidated Server & Database address formatting / parsing (preserving hidden fields)
  assert.equal(formatServerAddress({ host: '10.24.0.15', port: '22' }), '10.24.0.15');
  assert.equal(formatServerAddress({ host: '10.24.0.15', port: '2222' }), '10.24.0.15:2222');
  const parsedSrv = parseServerAddress({ jumpHost: 'bastion.corp' }, 'ssh://deploy@10.24.0.15:2200', '');
  assert.equal(parsedSrv.meta.host, '10.24.0.15');
  assert.equal(parsedSrv.meta.port, '2200');
  assert.equal(parsedSrv.meta.jumpHost, 'bastion.corp');
  assert.equal(parsedSrv.username, 'deploy');

  assert.equal(
    formatDatabaseAddress({ host: 'pg-prod.internal', port: '5432', databaseName: 'orders' }),
    'pg-prod.internal:5432/orders'
  );
  const parsedDb = parseDatabaseAddress(
    {},
    'postgresql://admin:P%40ss@pg-prod.internal:5432/orders_prod?sslmode=require',
    'MySQL',
    '',
    ''
  );
  assert.equal(parsedDb.meta.dbEngine, 'PostgreSQL');
  assert.equal(parsedDb.meta.host, 'pg-prod.internal');
  assert.equal(parsedDb.meta.port, '5432');
  assert.equal(parsedDb.meta.databaseName, 'orders_prod');
  assert.equal(parsedDb.meta.sslMode, 'require');
  assert.equal(parsedDb.username, 'admin');
  assert.equal(parsedDb.password, 'P@ss');

  // 9. Multi-domain / subdomain matching, multi-tenant isolation & offline platform recognition
  assert.equal(domainMatchRank('apple.com', 'account.apple.com'), 2);
  assert.equal(domainMatchRank('idmsa.apple.com', 'developer.apple.com'), 1);
  assert.equal(domainMatchRank('github.com', 'github.com.evil.net'), null);
  assert.equal(domainMatchRank('a.github.io', 'b.github.io'), null);
  assert.equal(domainMatchRank('gitlab.corp.internal', 'jira.corp.internal'), null);
  assert.equal(domainMatchRank('127.0.0.1', 'localhost'), null);
  assert.equal(suggestPlatformName('https://idmsa.apple.com/auth', 'zh-Hans'), 'Apple');
  assert.equal(suggestPlatformName('ram.console.aliyun.com', 'zh-Hans'), '阿里云');
  assert.equal(suggestPlatformName('ram.console.aliyun.com', 'en'), 'Alibaba Cloud');
  assert.equal(suggestPlatformName('login.my-app.co.uk', 'en'), 'My App');

  console.log('✓ [1/3] Origin isolation, homograph defense, TOTP RFC 6238, CSPRNG & merged address parser passed');
}

async function testLocalEncryptedVaultZeroPlaintext() {
  const mem = new Map();
  const storage = {
    async get(k) { return mem.get(k); },
    async set(k, v) { mem.set(k, structuredClone(v)); }
  };

  const vault = new LocalEncryptedVault(storage);
  await vault.createIdentity({ displayName: '本地测试', masterPassword: 'local-master-pw-2026' });
  const saved = await vault.saveItem({
    title: 'GitHub',
    domain: 'github.com',
    username: 'local_alice@example.com',
    password: 'LocalOnlySecret!8899',
    totpSecret: 'JBSWY3DPEHPK3PXP'
  });
  assert.equal(saved.saved, true);

  // Usernames and passwords are optional. Username-less accounts on one site are separate
  // records: a second one must be added, never written over the first.
  {
    const optMem = new Map();
    const optVault = new LocalEncryptedVault({
      async get(k) { return optMem.get(k); },
      async set(k, v) { optMem.set(k, structuredClone(v)); }
    });
    await optVault.createIdentity({ displayName: '可选字段', masterPassword: 'optional-master-pw-2026' });
    const codeOnly = await optVault.saveItem({ domain: 'github.com', totpSecret: 'JBSWY3DPEHPK3PXP' });
    const second = await optVault.saveItem({ title: 'GitHub', domain: 'github.com' });
    assert.ok(codeOnly.item.title, 'A login without a name takes one from its domain');
    assert.notEqual(codeOnly.item.id, second.item.id, 'Username-less account overwrote its sibling!');
    const named = await optVault.saveItem({ title: 'GitHub', domain: 'github.com', username: 'dev' });
    const renamed = await optVault.saveItem({ title: 'GitHub', domain: 'github.com', username: 'dev', password: 'pw' });
    assert.equal(named.item.id, renamed.item.id, 'Same username on a site still updates in place');
    assert.equal(optVault.listItems('').items.length, 3);
    await assert.rejects(() => optVault.saveItem({ username: 'dev', password: 'pw' }), /empty_title/);
    await optVault.saveItem({ itemKind: 'apiCredential', title: 'Token later' });
    await assert.rejects(() => optVault.saveItem({ itemKind: 'server', title: 'Bastion', username: 'root' }), /empty_host/);
  }

  // Save developer AK/SK + SSH Private Key in LocalEncryptedVault
  const akSaved = await vault.saveItem({
    itemKind: 'apiCredential',
    title: '阿里云生产 OSS',
    domain: 'aliyun.com',
    username: 'LTAI5tChromeLocalAK',
    password: 'ChromeLocalSecretSK!99',
    devMeta: { provider: 'Aliyun OSS', endpoint: 'cn-hangzhou', envPrefix: 'OSS' }
  });
  const sshPem = '-----BEGIN OPENSSH PRIVATE KEY-----\nCHROME_LOCAL_SSH_PEM_SECRET\n-----END OPENSSH PRIVATE KEY-----';
  const srvSaved = await vault.saveItem({
    itemKind: 'server',
    title: '生产节点-01',
    username: 'deploy',
    devMeta: { host: '10.24.0.15', port: '2222', sshPrivateKey: sshPem }
  });
  assert.equal(akSaved.item.itemKind, 'apiCredential');
  assert.equal(srvSaved.item.devMeta.sshPrivateKey, undefined, 'SSH private key MUST be redacted from list metadata');

  // Strict web-autofill isolation: aliyun.com query MUST NOT return apiCredential!
  assert.equal(vault.queryDomain('aliyun.com').accounts.length, 0);
  await assert.rejects(() => vault.getCredentials(akSaved.item.id, 'aliyun.com'), /domain_mismatch_blocked/);

  // Inspect raw persisted storage: ZERO plaintext allowed!
  const dumped = JSON.stringify(Object.fromEntries(mem.entries()));
  assert.equal(dumped.includes('LocalOnlySecret!8899'), false, 'Password leaked in chrome.storage!');
  assert.equal(dumped.includes('local_alice@example.com'), false, 'Username leaked in chrome.storage!');
  assert.equal(dumped.includes('JBSWY3DPEHPK3PXP'), false, 'TOTP leaked in chrome.storage!');
  assert.equal(dumped.includes('ChromeLocalSecretSK!99'), false, 'SK leaked in chrome.storage!');
  assert.equal(dumped.includes('CHROME_LOCAL_SSH_PEM_SECRET'), false, 'SSH PEM leaked in chrome.storage!');

  // Lock -> wrong password rejected -> right password restores ALL 3 items
  vault.lock();
  await assert.rejects(() => vault.unlock({ masterPassword: 'wrong' }), /auth_failed/);
  const ul = await vault.unlock({ masterPassword: 'local-master-pw-2026' });
  assert.equal(ul.itemCount, 3);
  assert.equal(vault.listItems('', 'apiCredential').items.length, 1);
  assert.equal(vault.listItems('', 'server').items.length, 1);
  assert.equal(vault.listItems('10.24.0.15').items.length, 1);
  assert.equal((await vault.getCredentials(srvSaved.item.id)).devMeta.sshPrivateKey, sshPem);

  const creds = await vault.getCredentials(saved.item.id, 'github.com');
  assert.equal(creds.password, 'LocalOnlySecret!8899');
  assert.equal(creds.totpCode.length, 6);
  await assert.rejects(() => vault.getCredentials(saved.item.id, 'evil.com'), /domain_mismatch_blocked/);
  console.log('✓ [2/3] Standalone zero-plaintext Web Crypto vault (incl. AK/SK & SSH isolation) passed');
}

async function testLiveJsToRustNativeHostKfnm1Interop() {
  assert.ok(fs.existsSync(nativeHostBin), `Missing compiled binary: ${nativeHostBin}`);
  const tmpVaultDir = fs.mkdtempSync(path.join(os.tmpdir(), 'keyfold-chrome-e2e-'));

  const child = spawn(nativeHostBin, [], {
    env: { ...process.env, KEYFOLD_VAULT_DIR: tmpVaultDir },
    stdio: ['pipe', 'pipe', 'pipe']
  });

  // Chrome Native Messaging 4-byte little-endian framing adapter
  let recvBuf = Buffer.alloc(0);
  const sendFrame = (obj) => {
    const jsonBytes = Buffer.from(JSON.stringify(obj), 'utf8');
    const header = Buffer.alloc(4);
    header.writeUInt32LE(jsonBytes.length, 0);
    child.stdin.write(Buffer.concat([header, jsonBytes]));
  };

  const client = new Kfnm1TunnelClient(sendFrame);
  child.stdout.on('data', (chunk) => {
    recvBuf = Buffer.concat([recvBuf, chunk]);
    while (recvBuf.length >= 4) {
      const len = recvBuf.readUInt32LE(0);
      if (recvBuf.length < 4 + len) break;
      const body = recvBuf.subarray(4, 4 + len).toString('utf8');
      recvBuf = recvBuf.subarray(4 + len);
      client.onHostFrame(JSON.parse(body));
    }
  });

  try {
    // 1. Live ECDH P-256 + HKDF-SHA-256 + AES-256-GCM Handshake (JS Web Crypto <-> Rust p256)
    const hs = await client.handshake();
    assert.equal(hs.protocol, 'KFNM1');
    assert.match(hs.sasCode, /^\d{3} \d{3}$/);

    // 2. Create identity via encrypted KFNM1 tunnel -> real Rust Argon2id 64 MiB + KFW1
    const created = await client.call('create_identity', {
      displayName: '个人',
      glyph: 'user',
      masterPassword: 'chrome-rust-bridge-master'
    });
    assert.ok(created.emergencyKit.startsWith('KF1-'));

    // 3. Save login with TOTP -> real Rust KFR1 sealed .kfobj
    const saved = await client.call('save_item', {
      title: 'GitHub',
      domain: 'github.com',
      username: 'bridge_user@example.com',
      password: 'BridgeSecretPassword!77',
      totpSecret: 'JBSWY3DPEHPK3PXP'
    });
    assert.equal(saved.saved, true);

    // 4. Verify ZERO plaintext across ALL files written by Rust host!
    for (const f of walkFiles(tmpVaultDir)) {
      const raw = fs.readFileSync(f).toString('latin1');
      assert.equal(raw.includes('BridgeSecretPassword!77'), false, `Password leaked in ${f}`);
      assert.equal(raw.includes('bridge_user@example.com'), false, `Username leaked in ${f}`);
      assert.equal(raw.includes('JBSWY3DPEHPK3PXP'), false, `TOTP leaked in ${f}`);
    }

    // 5. query_domain returns metadata ONLY (no password!)
    const q = await client.call('query_domain', { domain: 'github.com' });
    assert.equal(q.accounts.length, 1);
    assert.equal(q.accounts[0].password, undefined);

    // 6. get_credentials enforces exact domain match & returns live Rust RFC 6238 TOTP matching JS TOTP!
    await assert.rejects(
      () => client.call('get_credentials', { itemId: saved.item.id, expectedDomain: 'phishing.com' }),
      /domain_mismatch_blocked/
    );
    const creds = await client.call('get_credentials', {
      itemId: saved.item.id,
      expectedDomain: 'github.com'
    });
    assert.equal(creds.password, 'BridgeSecretPassword!77');
    const jsTotp = await computeWebCryptoTotp('JBSWY3DPEHPK3PXP');
    assert.equal(creds.totpCode, jsTotp.digits, 'Rust TOTP and Web Crypto TOTP must match identically!');

    // 7. Update capture detection & password update -> lock -> unlock roundtrip
    const cap = await client.call('check_capture', {
      domain: 'github.com',
      username: 'bridge_user@example.com',
      password: 'RotatedNewPassword!88'
    });
    assert.equal(cap.action, 'update');
    await client.call('save_item', {
      existingId: cap.existingId,
      title: 'GitHub',
      domain: 'github.com',
      username: 'bridge_user@example.com',
      password: 'RotatedNewPassword!88'
    });

    await client.call('lock');
    await assert.rejects(() => client.call('query_domain', { domain: 'github.com' }), /vault_locked/);
    await client.call('unlock', { masterPassword: 'chrome-rust-bridge-master' });
    const afterUnlock = await client.call('get_credentials', {
      itemId: saved.item.id,
      expectedDomain: 'github.com'
    });
    assert.equal(afterUnlock.password, 'RotatedNewPassword!88');

    // 8. Developer credentials over KFNM1 encrypted tunnel (AK/SK + SSH + DB + Note) & autofill isolation
    const akRes = await client.call('save_item', {
      itemKind: 'apiCredential',
      title: '阿里云生产 OSS',
      domain: 'aliyun.com',
      username: 'LTAI5tBridgeAK001',
      password: 'BridgeSuperSecretSK!99',
      devMeta: { provider: 'Aliyun OSS', endpoint: 'cn-hangzhou', envPrefix: 'OSS' }
    });
    const sshPemBridge = '-----BEGIN OPENSSH PRIVATE KEY-----\nBRIDGE_SSH_PEM_SECRET_XYZ\n-----END OPENSSH PRIVATE KEY-----';
    const srvRes = await client.call('save_item', {
      itemKind: 'server',
      title: '生产核心节点',
      username: 'deploy',
      devMeta: { host: '10.24.0.99', port: '2222', sshPrivateKey: sshPemBridge }
    });
    const dbRes = await client.call('save_item', {
      itemKind: 'database',
      title: '订单主库 PG',
      username: 'orders_rw',
      password: 'BridgePgSecret!44',
      devMeta: { dbEngine: 'PostgreSQL', host: 'pg.internal', port: '5432', databaseName: 'orders', sslMode: 'require' }
    });
    const noteRes = await client.call('save_item', {
      itemKind: 'secureNote',
      title: '生产 .env',
      notes: 'WEBHOOK_SECRET=whsec_bridge_secret_777',
      devMeta: { noteFormat: 'env' }
    });
    assert.equal(akRes.saved, true);
    assert.equal(srvRes.item.devMeta.sshPrivateKey, undefined, 'Rust host MUST redact sshPrivateKey from metadata');
    assert.equal(dbRes.item.itemKind, 'database');
    assert.equal(noteRes.item.itemKind, 'secureNote');

    // Verify ZERO plaintext across ALL Rust .kfobj files for dev secrets!
    for (const f of walkFiles(tmpVaultDir)) {
      const raw = fs.readFileSync(f).toString('latin1');
      assert.equal(raw.includes('BridgeSuperSecretSK!99'), false, `SK leaked in ${f}`);
      assert.equal(raw.includes('BRIDGE_SSH_PEM_SECRET_XYZ'), false, `SSH PEM leaked in ${f}`);
      assert.equal(raw.includes('BridgePgSecret!44'), false, `DB password leaked in ${f}`);
      assert.equal(raw.includes('whsec_bridge_secret_777'), false, `Note body leaked in ${f}`);
    }

    // Strict autofill isolation on Rust host: aliyun.com MUST NOT return apiCredential!
    const aliyunQ = await client.call('query_domain', { domain: 'aliyun.com' });
    assert.equal(aliyunQ.accounts.length, 0);
    await assert.rejects(
      () => client.call('get_credentials', { itemId: akRes.item.id, expectedDomain: 'aliyun.com' }),
      /domain_mismatch_blocked/
    );

    // Category filter & full unlock roundtrip via Rust KFR1
    assert.equal((await client.call('list_items', { itemKind: 'apiCredential' })).items.length, 1);
    assert.equal((await client.call('list_items', { itemKind: 'server' })).items.length, 1);
    await client.call('lock');
    await client.call('unlock', { masterPassword: 'chrome-rust-bridge-master' });
    const unlockedSrv = await client.call('get_credentials', { itemId: srvRes.item.id });
    assert.equal(unlockedSrv.devMeta.sshPrivateKey, sshPemBridge);

    // 9. Rust CSPRNG password generation via encrypted tunnel
    const gen = await client.call('generate_password', { mode: 'passphrase', wordCount: 4 });
    assert.equal(gen.password.split('-').length, 5);

    console.log(`✓ [3/3] Live Chrome Web Crypto JS <-> Rust Native Host KFNM1 interop + 5-kind isolation passed (SAS ${hs.sasCode})`);
  } finally {
    child.stdin.end();
    child.kill();
    fs.rmSync(tmpVaultDir, { recursive: true, force: true });
  }
}

async function testOtpParsingAndQrDecoderPrimitives() {
  const uri = 'otpauth://totp/GitHub:alice%40example.com?secret=gezd-gnbv-gy3t-qojq-gezd-gnbv-gy3t-qojq&issuer=GitHub&algorithm=SHA1&digits=6&period=30';
  const parsed = parseOtpInput(uri);
  assert.equal(parsed.secret, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  assert.equal(parsed.issuer, 'GitHub');
  assert.equal(parsed.account, 'alice@example.com');
  assert.equal(parsed.period, 30);
  const code = await computeWebCryptoTotp(uri, 59);
  assert.equal(code.digits, '287082');

  const embedded = parseOtpInput('Copy 2FA: otpauth://totp/Cloudflare:ops@dev.io?secret=JBSWY3DPEHPK3PXP&issuer=Cloudflare (keep safe)');
  assert.equal(embedded.secret, 'JBSWY3DPEHPK3PXP');
  assert.equal(embedded.issuer, 'Cloudflare');
  assert.equal(embedded.account, 'ops@dev.io');

  assert.equal(parseOtpInput('  jbsw y3dp ehpk 3pxp ').secret, 'JBSWY3DPEHPK3PXP');
  assert.equal(parseOtpInput('otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP&counter=1'), null);
  assert.equal(decodeQrFromGray(new Uint8Array(400), 20, 20), null);
  console.log('✓ [4/4] Chrome OTP URI parser (otpauth / embedded / raw Base32 / HOTP guard) & offline QR decoder ready');
}

async function testChromeFiveLocaleParity() {
  const chromeRoot = path.resolve(__dirname, '..');
  const manifest = JSON.parse(fs.readFileSync(path.join(chromeRoot, 'manifest.json'), 'utf8'));
  assert.equal(manifest.default_locale, 'zh_CN');
  assert.equal(manifest.name, '__MSG_extName__');
  assert.equal(manifest.description, '__MSG_extDescription__');

  const dirs = ['zh_CN', 'zh_TW', 'en', 'ja', 'ru'];
  let baseKeys = null;
  for (const dir of dirs) {
    const raw = JSON.parse(fs.readFileSync(path.join(chromeRoot, '_locales', dir, 'messages.json'), 'utf8'));
    const keys = Object.keys(raw).sort();
    assert.ok(keys.length >= 300, `${dir} must contain full Keyfold localization catalog`);
    assert.ok(raw.extName?.message, `${dir} missing extName`);
    assert.ok(raw.otp_readClipboard?.message, `${dir} missing otp_readClipboard`);
    assert.ok(raw.chrome_content_saveBtn?.message, `${dir} missing chrome_content_saveBtn`);
    if (!baseKeys) baseKeys = keys;
    else assert.deepEqual(keys, baseKeys, `Key mismatch in Chrome _locales/${dir}/messages.json`);
  }
  console.log(`✓ [5/5] Chrome MV3 5-locale _locales parity passed (${dirs.join(', ')} · ${baseKeys.length} keys each)`);
}

await testOriginSecurityAndPrimitives();
await testLocalEncryptedVaultZeroPlaintext();
await testLiveJsToRustNativeHostKfnm1Interop();
await testOtpParsingAndQrDecoderPrimitives();
await testChromeFiveLocaleParity();
console.log('ALL_CHROME_EXTENSION_SECURITY_TESTS_PASSED');
