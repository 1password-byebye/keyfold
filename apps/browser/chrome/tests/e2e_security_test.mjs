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
import { callConnectedDesktop, desktopEndpoints } from '../src/shared/desktop_link.js';
import { LocalEncryptedVault } from '../src/shared/local_vault.js';
import {
  accountsForFill,
  computeWebCryptoTotp,
  domainMatchRank,
  formatDatabaseAddress,
  formatServerAddress,
  generateWebCryptoPassword,
  databaseEditorMeta,
  parseOtpInput,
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
  const fqdn = 'https://login.example.com.';
  const plain = 'https://login.example.com';
  const check = validateOriginAndDomain(fqdn + '/login', fqdn + '/page', fqdn, 'passkey');
  assert.equal(check.ok, true);
  assert.equal(check.origin, fqdn);
  assert.equal(check.domain, 'login.example.com.');
  assert.equal(validateOriginAndDomain(fqdn, fqdn, fqdn).ok, false);
  assert.equal(validateOriginAndDomain(fqdn, plain, fqdn, 'passkey').ok, false);
  assert.equal(validateOriginAndDomain(fqdn, fqdn, plain, 'passkey').ok, false);
  assert.equal(validateOriginAndDomain(fqdn + '.', fqdn + '.', fqdn + '.', 'passkey').ok, false);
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

  // 4. Cross-origin iframe & CSP-sandboxed opaque origin BLOCKED (`F272`)
  const iframeBlocked = validateOriginAndDomain('https://github.com/login', 'https://evil-tracker.net/iframe');
  assert.equal(iframeBlocked.ok, false);
  assert.equal(iframeBlocked.reason, 'cross_origin_iframe');
  const opaqueBlocked = validateOriginAndDomain('https://github.com/login', 'https://github.com/login', 'null');
  assert.equal(opaqueBlocked.ok, false);
  assert.equal(opaqueBlocked.reason, 'opaque_or_mismatched_origin');
  const mismatchedOriginBlocked = validateOriginAndDomain('https://github.com/login', 'https://github.com/login', 'https://evil.com');
  assert.equal(mismatchedOriginBlocked.ok, false);
  assert.equal(mismatchedOriginBlocked.reason, 'opaque_or_mismatched_origin');
  const missingSenderOriginBlocked = validateOriginAndDomain('https://github.com/login', 'https://github.com/login', '');
  assert.equal(missingSenderOriginBlocked.ok, false);
  const matchingOriginOk = validateOriginAndDomain('https://github.com/login', 'https://github.com/login', 'https://github.com');
  assert.equal(matchingOriginOk.ok, true);
  assert.equal(matchingOriginOk.origin, 'https://github.com');

  // 5. Punycode homograph BLOCKED
  const punyBlocked = validateOriginAndDomain('https://xn--githb-9ua.com/login');
  assert.equal(punyBlocked.ok, false);
  assert.equal(punyBlocked.reason, 'homograph_punycode');

  // Password matching excludes IDNs. WebAuthn sends the exact browser host to the RP validator.
  const localOrigin = 'https://intranet';
  assert.equal(validateOriginAndDomain(localOrigin).ok, false);
  assert.equal(validateOriginAndDomain(localOrigin, localOrigin, localOrigin, 'passkey').domain, 'intranet');
  const asciiOrigin = 'https://xn--bcher-kva.de';
  for (const url of [asciiOrigin, 'https://bücher.de']) {
    const pk = validateOriginAndDomain(url, asciiOrigin, asciiOrigin, 'passkey');
    assert.equal(pk.ok, true);
    assert.equal(pk.domain, 'xn--bcher-kva.de');
    assert.equal(pk.origin, asciiOrigin);
    assert.equal(validateOriginAndDomain(url).reason, 'homograph_punycode');
    assert.equal(validateOriginAndDomain(url, 'https://bucher.de', asciiOrigin, 'passkey').ok, false);
    assert.equal(validateOriginAndDomain(url, url, 'https://bucher.de', 'passkey').ok, false);
  }
  assert.equal(validateOriginAndDomain('http://bücher.de', undefined, undefined, 'passkey').ok, false);

  // 6. RFC 6238 SHA-1 TOTP official test vector (t=59 -> 287082)
  const totp = await computeWebCryptoTotp('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 59, 30);
  assert.equal(totp.digits, '287082');

  // 7. Unbiased CSPRNG generator
  const pw = generateWebCryptoPassword({ mode: 'random', length: 24, includeSymbols: true });
  assert.equal(pw.length, 24);
  const phrase = generateWebCryptoPassword({ mode: 'passphrase', wordCount: 4 });
  // The JS generator may also select '-' as the final symbol.
  assert.match(phrase, /^(?:[a-z]+-){4}\d{4}[!@#$%^&*_=+?-]$/);

  // 8. Consolidated Server & Database address formatting / parsing (preserving hidden fields)
  assert.equal(formatServerAddress({ host: '10.24.0.15', port: '22' }), '10.24.0.15');
  assert.equal(formatServerAddress({ host: '10.24.0.15', port: '2222' }), '10.24.0.15:2222');
  assert.equal(
    formatDatabaseAddress({ host: 'pg-prod.internal', port: '5432', databaseName: 'orders' }),
    'pg-prod.internal:5432/orders'
  );
  const parsedDb = databaseEditorMeta(
    { dbEngine: 'MySQL' },
    'postgresql://admin:P%40ss@pg-prod.internal:5432/orders_prod?sslmode=require'
  );
  assert.equal(parsedDb.dbEngine, 'MySQL', 'pass the stored engine and new scheme to the desktop core');
  assert.equal(parsedDb.dbEditorAddress, 'postgresql://admin:P%40ss@pg-prod.internal:5432/orders_prod?sslmode=require');
  for (const raw of ['data:abc@db.example', 'alice:pw@//db.example/Orders']) {
    assert.equal(databaseEditorMeta({}, raw).dbEditorAddress, raw);
  }
  const saves = [];
  const link = { authorized: true, tunnel: { connected: true, call: (op, params) => saves.push([op, params]) } };
  const edit = { itemKind: 'database', existingId: 'db', devMeta: parsedDb };
  await assert.rejects(callConnectedDesktop(link, 'save_item', edit), /editor\.addressUpgrade/);
  await assert.rejects(callConnectedDesktop(link, 'save_item', {
    itemKind: 'database', devMeta: { dbEditorAddress: '' },
  }), /editor\.addressUpgrade/);
  await assert.rejects(callConnectedDesktop(link, 'save_item', {
    itemKind: 'server', devMeta: { serverEditorAddress: 'app.example' },
  }), /editor\.addressUpgrade/);
  assert.equal(saves.length, 0);
  const unchanged = { itemKind: 'database', existingId: 'db', devMeta: { host: 'db.example' } };
  await callConnectedDesktop(link, 'save_item', unchanged);
  await callConnectedDesktop({ ...link, supportsEndpointAddressEdit: true }, 'save_item', edit);
  assert.deepEqual(saves, [['save_item', unchanged], ['save_item', edit]]);
  assert.equal(databaseEditorMeta({}, '//db.example:6432').dbEditorAddress, '//db.example:6432');
  assert.equal(databaseEditorMeta({}, '//u:pw@db.example/Sales%20Europe?x=y#log').dbEditorAddress,
    '//u:pw@db.example/Sales%20Europe?x=y#log');
  assert.equal(databaseEditorMeta({}, '/invalid').dbEditorAddress, '/invalid');
  const supplemented = databaseEditorMeta({host: '', port: '6432', databaseName: 'Orders', dbEngine: 'PostgreSQL'}, 'db.example');
  assert.equal(supplemented.dbEditorAddress, 'db.example');
  assert.equal(supplemented.port, '6432');
  assert.equal(supplemented.databaseName, 'Orders');
  for (const scheme of ['mongodb+srv', 'rediss']) {
    const updated = databaseEditorMeta({ host: 'db.example', port: '27017' },
      `${scheme}://new.example/Orders`);
    assert.equal(updated.dbEngine, undefined);
    assert.equal(updated.dbEditorAddress, `${scheme}://new.example/Orders`);
  }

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
    assert.equal(q.accounts[0].hasPassword, true);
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
  assert.deepEqual(manifest.commands._execute_action.suggested_key,
    { default: 'Ctrl+Shift+9', mac: 'Command+Shift+9' });
  assert.equal(manifest.action.default_popup, 'popup/popup.html');

  const dirs = ['zh_CN', 'zh_TW', 'en', 'ja', 'ru'];
  let baseKeys = null;
  for (const dir of dirs) {
    const raw = JSON.parse(fs.readFileSync(path.join(chromeRoot, '_locales', dir, 'messages.json'), 'utf8'));
    const keys = Object.keys(raw).sort();
    assert.ok(keys.length >= 300, `${dir} must contain full Keyfold localization catalog`);
    assert.ok(raw.extName?.message, `${dir} missing extName`);
    assert.ok(raw.otp_readClipboard?.message, `${dir} missing otp_readClipboard`);
    assert.ok(raw.chrome_content_saveBtn?.message, `${dir} missing chrome_content_saveBtn`);
    assert.ok(raw.passkey_excludedSub?.message, `${dir} missing passkey_excludedSub`);
    assert.ok(raw.passkey_reportExcludedBtn?.message, `${dir} missing passkey_reportExcludedBtn`);
    if (!baseKeys) baseKeys = keys;
    else assert.deepEqual(keys, baseKeys, `Key mismatch in Chrome _locales/${dir}/messages.json`);
  }
  console.log(`✓ [5/5] Chrome MV3 5-locale _locales parity passed (${dirs.join(', ')} · ${baseKeys.length} keys each)`);
}

async function testWebAuthnPlainDataGateAndPolicy() {
  const vm = await import('node:vm');
  const chromeRoot = path.resolve(__dirname, '..');
  const pageSrc = fs.readFileSync(path.join(chromeRoot, 'src/webauthn_page.js'), 'utf8');
  const contentSrc = fs.readFileSync(path.join(chromeRoot, 'src/webauthn_content.js'), 'utf8');

  // 1. Test `webauthn_page.js`: the plain-data gate, which plain requests Keyfold handles or
  //    delegates, and the call-time snapshot used when delegating after an `await`.
  //
  // `getterCalls` counts every accessor these tests plant inside options. The fake native
  // functions record the count on entry, before reading anything themselves, so `gettersBefore`
  // is exactly the number of getters the wrapper invoked. It must never move.
  let getterCalls = 0;
  const nativeCalls = [];
  const posted = [];
  const fakeNative = (kind) =>
    async function (opts) {
      nativeCalls.push({ kind, opts, gettersBefore: getterCalls });
      // Like the real implementation, native then reads the dictionary itself.
      try {
        if (opts !== null && typeof opts === 'object') void opts.publicKey;
      } catch {}
      return { native: true };
    };
  const pageWindow = {
    origin: 'https://example.com',
    location: { origin: 'https://example.com' },
    navigator: { credentials: { create: fakeNative('create'), get: fakeNative('get') } },
    addEventListener() {},
    postMessage(msg, targetOrigin, ports) {
      posted.push({ msg, targetOrigin, ports: ports || [] });
    },
    crypto: globalThis.crypto,
    PublicKeyCredential: function PublicKeyCredential() {},
    DOMException: globalThis.DOMException,
    AbortSignal: globalThis.AbortSignal,
    AbortController: globalThis.AbortController,
    EventTarget: globalThis.EventTarget,
    Uint8Array,
    DataView: globalThis.DataView,
    ArrayBuffer,
    Object,
    // The page script runs in its own vm realm; sharing `Object` and `Array` makes the options
    // built by this file "same realm" for it, as a page's own objects are in a browser.
    Array,
    Proxy,
    Reflect,
    Promise,
    Set,
    Map,
    MessageChannel: globalThis.MessageChannel,
    setTimeout,
    clearTimeout,
    btoa: globalThis.btoa,
    atob: globalThis.atob
  };
  // A sandbox may expose an HTTPS location while the document itself has an opaque origin.
  const opaqueCredentials = { create: fakeNative('create'), get: fakeNative('get') };
  const opaquePage = { ...pageWindow, origin: 'null', navigator: { credentials: { ...opaqueCredentials } } };
  opaquePage.window = opaquePage.self = opaquePage.globalThis = opaquePage;
  vm.runInNewContext(pageSrc, opaquePage);
  assert.equal(opaquePage.navigator.credentials.create, opaqueCredentials.create);
  assert.equal(opaquePage.navigator.credentials.get, opaqueCredentials.get);
  assert.equal(posted.length, 0);

  pageWindow.window = pageWindow;
  pageWindow.self = pageWindow;
  pageWindow.globalThis = pageWindow;
  vm.runInNewContext(pageSrc, pageWindow);
  const credentials = pageWindow.navigator.credentials;

  const u8 = (...bytes) => new Uint8Array(bytes);
  const b64u = (...bytes) => Buffer.from(bytes).toString('base64url');
  const bytesOf = (src) =>
    Array.from(ArrayBuffer.isView(src) ? new Uint8Array(src.buffer, src.byteOffset, src.byteLength) : new Uint8Array(src));
  // Objects created inside the vm realm have foreign prototypes; normalise before deepEqual.
  const plain = (value) => JSON.parse(JSON.stringify(value));
  const createPk = (extra) => ({
    rp: { id: 'example.com', name: 'Example' },
    user: { id: u8(1, 2, 3, 4), name: 'alice', displayName: 'Alice' },
    challenge: u8(9, 8, 7, 6),
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
    ...extra
  });
  const getPk = (extra) => ({ rpId: 'example.com', challenge: u8(1, 2, 3, 4), ...extra });
  const countedGetter = (value) => ({
    enumerable: true,
    configurable: true,
    get() {
      getterCalls += 1;
      return value;
    }
  });

  /**
   * Synchronous delegation: native receives the caller's own object, the content bridge is not
   * contacted, and the wrapper has invoked no getter by the time native is entered.
   */
  async function expectNative(kind, options, why) {
    const nativeBefore = nativeCalls.length;
    const postedBefore = posted.length;
    const gettersAtCall = getterCalls;
    const pending = credentials[kind](options);
    // Checked before awaiting: the decision is synchronous, and a request wrongly kept by
    // Keyfold would otherwise leave `pending` waiting for a bridge reply.
    assert.equal(posted.length, postedBefore, `${why}: MUST NOT contact the content bridge`);
    assert.equal(nativeCalls.length, nativeBefore + 1, `${why}: native ${kind} MUST be called synchronously, exactly once`);
    const call = nativeCalls[nativeCalls.length - 1];
    assert.equal(call.kind, kind, `${why}: wrong native function`);
    assert.ok(call.opts === options, `${why}: native MUST receive the identical original object`);
    assert.equal(call.gettersBefore, gettersAtCall, `${why}: wrapper MUST NOT invoke any getter of the options`);
    assert.equal((await pending).native, true, `${why}: MUST resolve with native's result`);
    return call;
  }

  /** Keyfold takes the request: one bridge message carrying a private port, native untouched. */
  function expectHandled(kind, options, why) {
    const nativeBefore = nativeCalls.length;
    const postedBefore = posted.length;
    const gettersAtCall = getterCalls;
    const pending = credentials[kind](options);
    assert.equal(posted.length, postedBefore + 1, `${why}: MUST reach the content bridge`);
    assert.equal(nativeCalls.length, nativeBefore, `${why}: MUST NOT call native before Keyfold answers`);
    assert.equal(getterCalls, gettersAtCall, `${why}: wrapper MUST NOT invoke any getter of the options`);
    const sent = posted[posted.length - 1];
    assert.equal(sent.msg.channel, 'keyfold-webauthn-v1');
    assert.equal(sent.msg.direction, 'to-content');
    assert.equal(sent.msg.action, kind);
    assert.match(sent.msg.reqId, /^kf-wa-\d+-[a-z0-9]+$/);
    assert.equal(sent.targetOrigin, 'https://example.com', 'Bridge request MUST be posted to the page origin only');
    assert.equal(sent.ports.length, 1, 'Bridge request MUST transfer exactly one private reply port');
    return {
      pending,
      sent,
      payload: plain(sent.msg.payload),
      reply: (response) => sent.ports[0].postMessage({ reqId: sent.msg.reqId, response })
    };
  }

  /** Keyfold declines after the await ("no match" / "use system key"): returns what native got. */
  async function declineToNative(handled) {
    const nativeBefore = nativeCalls.length;
    handled.reply({ fallback: true });
    const res = await handled.pending;
    assert.equal(res.native, true);
    assert.equal(nativeCalls.length, nativeBefore + 1);
    return nativeCalls[nativeCalls.length - 1].opts;
  }

  /** Handled, then the user cancels in Keyfold: no native call at all. */
  async function expectHandledThenCancel(kind, options, why) {
    const handled = expectHandled(kind, options, why);
    const nativeBefore = nativeCalls.length;
    handled.reply({ cancelled: true });
    await assert.rejects(handled.pending, { name: 'NotAllowedError' }, `${why}: cancel MUST reject with NotAllowedError`);
    assert.equal(nativeCalls.length, nativeBefore, `${why}: cancel MUST NOT fall back to native`);
    return handled.payload;
  }

  // ---- 1a. Plain requests Keyfold handles: exact bridge payload and returned credential ----

  const hCreate = expectHandled('create', { publicKey: createPk() }, 'plain create');
  assert.deepEqual(hCreate.payload, {
    rpId: 'example.com',
    rpName: 'Example',
    challenge: b64u(9, 8, 7, 6),
    userName: 'alice',
    userDisplayName: 'Alice',
    userHandle: b64u(1, 2, 3, 4),
    excludeCredentialIds: []
  });
  hCreate.reply({
    ok: true,
    result: {
      credentialId: b64u(5, 5, 5),
      clientDataJSON: b64u(1, 1),
      attestationObject: b64u(2, 2),
      authenticatorData: b64u(3, 3),
      publicKeySpki: b64u(4, 4)
    }
  });
  const created = await hCreate.pending;
  assert.equal(created.id, b64u(5, 5, 5));
  assert.equal(created.type, 'public-key');
  assert.equal(created.authenticatorAttachment, 'platform');
  assert.deepEqual(bytesOf(created.rawId), [5, 5, 5]);
  assert.deepEqual(bytesOf(created.response.clientDataJSON), [1, 1]);
  assert.deepEqual(bytesOf(created.response.attestationObject), [2, 2]);
  assert.deepEqual(bytesOf(created.response.getAuthenticatorData()), [3, 3]);
  assert.deepEqual(bytesOf(created.response.getPublicKey()), [4, 4]);
  assert.equal(created.response.getPublicKeyAlgorithm(), -7);
  assert.deepEqual(plain(created.getClientExtensionResults()), {});
  assert.equal(Object.getPrototypeOf(created), pageWindow.PublicKeyCredential.prototype);
  assert.equal(nativeCalls.length, 0, 'A request Keyfold completes MUST NOT call native');

  const hGet = expectHandled(
    'get',
    {
      publicKey: getPk({
        allowCredentials: [
          { type: 'public-key', id: u8(1, 2, 3), transports: ['usb', 'nfc'] },
          { type: 'public-key', id: u8(7, 8).buffer }
        ]
      })
    },
    'plain get'
  );
  assert.deepEqual(hGet.payload, {
    rpId: 'example.com',
    challenge: b64u(1, 2, 3, 4),
    allowedCredentialIds: [b64u(1, 2, 3), b64u(7, 8)]
  });
  hGet.reply({
    ok: true,
    result: {
      credentialId: b64u(1, 2, 3),
      clientDataJSON: b64u(6),
      authenticatorData: b64u(7),
      signature: b64u(8),
      userHandle: b64u(9)
    }
  });
  const asserted = await hGet.pending;
  assert.equal(asserted.id, b64u(1, 2, 3));
  assert.deepEqual(bytesOf(asserted.response.signature), [8]);
  assert.deepEqual(bytesOf(asserted.response.userHandle), [9]);
  assert.equal(nativeCalls.length, 0);

  // Shapes that stay with Keyfold: optional members absent, null-prototype and frozen
  // dictionaries, every BufferSource flavour, and extensions an authenticator may ignore.
  const frozenNullProtoPk = Object.freeze(Object.assign(Object.create(null), createPk({ rp: Object.freeze({ name: 'No RP ID' }) })));
  const payloadNoRpId = await expectHandledThenCancel(
    'create',
    Object.freeze(Object.assign(Object.create(null), { publicKey: frozenNullProtoPk })),
    'frozen null-prototype create without rp.id'
  );
  assert.equal(payloadNoRpId.rpId, '', 'Omitted rp.id MUST be sent as an empty rpId');
  assert.equal(payloadNoRpId.rpName, 'No RP ID');

  const bigUserId = new Uint8Array(64).fill(7);
  const payloadBuffers = await expectHandledThenCancel(
    'create',
    {
      publicKey: createPk({
        challenge: new DataView(u8(0, 0, 4, 5, 6, 0).buffer, 2, 3),
        user: { id: bigUserId.buffer, name: 'max', displayName: 'Max' },
        excludeCredentials: [{ type: 'public-key', id: u8(0, 1, 2, 3).subarray(1, 3) }]
      })
    },
    'DataView / ArrayBuffer / subarray BufferSources'
  );
  assert.equal(payloadBuffers.challenge, b64u(4, 5, 6), 'DataView offset and length MUST be honoured');
  assert.equal(payloadBuffers.userHandle, Buffer.from(bigUserId).toString('base64url'), '64-byte user.id is the allowed maximum');
  assert.deepEqual(payloadBuffers.excludeCredentialIds, [b64u(1, 2)], 'Typed-array view bounds MUST be honoured');

  for (const [why, extra] of [
    ['empty pubKeyCredParams (authenticator default)', { pubKeyCredParams: [] }],
    ['ES256 listed after RS256', { pubKeyCredParams: [{ type: 'public-key', alg: -257 }, { type: 'public-key', alg: -7 }] }],
    ['authenticatorSelection: null', { authenticatorSelection: null }],
    ['platform attachment', { authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'required', userVerification: 'required' } }],
    ['extensions: null', { extensions: null }],
    [
      'optional extensions',
      {
        extensions: {
          credProps: true,
          hmacCreateSecret: true,
          credentialProtectionPolicy: 'userVerificationOptional',
          enforceCredentialProtectionPolicy: false,
          minPinLength: false,
          largeBlob: { support: 'preferred' },
          prf: { eval: { first: u8(1), second: u8(2) } },
          payment: { isPayment: false },
          appidExclude: 'https://example.com',
          someFutureExtension: { anything: [1, 'two', null] }
        }
      }
    ],
    ['hints / attestation / string timeout', { hints: ['security-key'], attestationFormats: ['packed'], attestation: 'direct', timeout: '60000' }]
  ]) {
    await expectHandledThenCancel('create', { publicKey: createPk(extra) }, `create with ${why}`);
  }
  await expectHandledThenCancel('create', { mediation: 'optional', publicKey: createPk() }, "create mediation 'optional'");
  await expectHandledThenCancel('get', { mediation: 'required', publicKey: getPk() }, "get mediation 'required'");

  const payloadDiscoverable = await expectHandledThenCancel('get', { publicKey: { challenge: u8(3, 1, 4, 1) } }, 'get without rpId / allowCredentials');
  assert.deepEqual(payloadDiscoverable, { rpId: '', challenge: b64u(3, 1, 4, 1), allowedCredentialIds: [] });
  const payloadEmptyAllow = await expectHandledThenCancel('get', { publicKey: getPk({ allowCredentials: [] }) }, 'get with empty allowCredentials');
  assert.deepEqual(payloadEmptyAllow.allowedCredentialIds, [], 'Empty allowCredentials is a discoverable-credential request');
  const oneAllowed = [{ type: 'public-key', id: u8(1) }]; // base64url id: 'AQ'
  for (const [why, pk] of [
    ['prf.eval', getPk({ extensions: { prf: { eval: { first: u8(5) } } } })],
    ['prf.evalByCredential covered by allowCredentials', getPk({ allowCredentials: oneAllowed, extensions: { prf: { evalByCredential: { AQ: { first: u8(5), second: u8(6) } } } } })],
    ['largeBlob.read', getPk({ extensions: { largeBlob: { read: true } } })],
    ['largeBlob.write with exactly one allowCredential', getPk({ allowCredentials: oneAllowed, extensions: { largeBlob: { write: u8(1, 2) } } })],
    ['appid and hints', getPk({ extensions: { appid: 'https://example.com' }, hints: ['client-device'], userVerification: 'required', timeout: 30000 })]
  ]) {
    await expectHandledThenCancel('get', { publicKey: pk }, `get with ${why}`);
  }

  // `F496`: a cross-realm `ArrayBuffer` (e.g. from a same-origin iframe) is still a BufferSource.
  const crossRealmBuffer = (bytes) => vm.runInNewContext(`(() => { const b = new ArrayBuffer(${bytes.length}); new Uint8Array(b).set([${bytes}]); return b; })()`);
  const payloadCrossRealm = await expectHandledThenCancel(
    'create',
    {
      publicKey: createPk({
        user: { id: crossRealmBuffer([9, 8, 7]), name: 'xrealm', displayName: 'XRealm' },
        challenge: crossRealmBuffer([1, 2, 3, 4]),
        excludeCredentials: [{ type: 'public-key', id: crossRealmBuffer([5, 6]) }]
      })
    },
    'cross-realm ArrayBuffer (`F496`)'
  );
  assert.equal(payloadCrossRealm.challenge, b64u(1, 2, 3, 4));
  assert.equal(payloadCrossRealm.userHandle, b64u(9, 8, 7));
  assert.deepEqual(payloadCrossRealm.excludeCredentialIds, [b64u(5, 6)]);

  // Bridge outcomes: excluded credential, abort (mid-flight and before the call).
  const hExcluded = expectHandled('create', { publicKey: createPk() }, 'excluded create');
  hExcluded.reply({ excluded: true });
  await assert.rejects(hExcluded.pending, { name: 'InvalidStateError' });

  const abortCtrl = new AbortController();
  const hAbort = expectHandled('get', { signal: abortCtrl.signal, publicKey: getPk() }, 'get with AbortSignal');
  const postedBeforeAbort = posted.length;
  abortCtrl.abort(new Error('user-navigated-away'));
  await assert.rejects(hAbort.pending, /user-navigated-away/, 'Abort MUST reject with the signal reason');
  assert.equal(posted.length, postedBeforeAbort + 1, 'Abort MUST send a cancel to the content bridge');
  assert.deepEqual(plain(posted[posted.length - 1].msg), {
    channel: 'keyfold-webauthn-v1',
    direction: 'to-content',
    reqId: hAbort.sent.msg.reqId,
    action: 'cancel'
  });
  assert.equal(posted[posted.length - 1].ports.length, 0);
  const postedBeforePreAborted = posted.length;
  const preAborted = credentials.create({ signal: AbortSignal.abort(new Error('aborted-before-call')), publicKey: createPk() });
  assert.equal(posted.length, postedBeforePreAborted, 'An already-aborted request MUST NOT contact the bridge');
  await assert.rejects(preAborted, /aborted-before-call/);
  assert.equal(nativeCalls.length, 0, 'Nothing so far may have reached native');

  // ---- 1b. Delegation after an await passes the call-time snapshot, not the caller's object ----

  // `F355`: buffers and members mutated while Keyfold is asking the user MUST NOT reach native.
  const mutChallenge = u8(10, 20, 30, 40);
  const mutCredId = u8(1, 2, 3, 4);
  const mutOpts = {
    publicKey: {
      rpId: 'example.com',
      challenge: mutChallenge,
      allowCredentials: [{ type: 'public-key', id: mutCredId, transports: ['usb'] }]
    }
  };
  const hMut = expectHandled('get', mutOpts, 'get mutated during the await');
  mutChallenge[0] = 0xff;
  mutCredId[0] = 0xee;
  mutOpts.mediation = 'silent';
  mutOpts.publicKey.rpId = 'mutated-evil.example';
  mutOpts.publicKey.challenge = u8(99, 99, 99, 99);
  mutOpts.publicKey.allowCredentials[0].transports.push('nfc');
  mutOpts.publicKey.allowCredentials.push({ type: 'public-key', id: u8(6, 6, 6) });
  const mutNative = await declineToNative(hMut);
  assert.ok(mutNative !== mutOpts, 'Delegation after an await MUST NOT pass the mutable original object');
  assert.equal(mutNative.mediation, undefined, 'Post-call added mediation MUST stay absent');
  assert.equal(mutNative.publicKey.rpId, 'example.com', 'Fallback rpId MUST match call-time snapshot (`F355`)');
  assert.deepEqual(bytesOf(mutNative.publicKey.challenge), [10, 20, 30, 40], 'Fallback challenge bytes MUST match call-time snapshot (`F355`)');
  assert.equal(mutNative.publicKey.allowCredentials.length, 1, 'Post-call added descriptor MUST stay absent');
  assert.deepEqual(bytesOf(mutNative.publicKey.allowCredentials[0].id), [1, 2, 3, 4], 'Fallback descriptor id bytes MUST match call-time snapshot (`F355`)');
  assert.deepEqual(Array.from(mutNative.publicKey.allowCredentials[0].transports), ['usb']);
  assert.equal(mutNative.publicKey.allowCredentials[0].type, 'public-key');

  // `F371`: members omitted at call time stay omitted, and nested elements stay frozen.
  const omittedGetOpts = { publicKey: { challenge: u8(3, 1, 4, 1) } };
  const hOmittedGet = expectHandled('get', omittedGetOpts, 'get with omitted members');
  omittedGetOpts.publicKey.rpId = 'added-later.example';
  omittedGetOpts.publicKey.allowCredentials = [{ type: 'public-key', id: u8(9, 9, 9) }];
  const omittedGetNative = await declineToNative(hOmittedGet);
  assert.equal(omittedGetNative.publicKey.rpId, undefined, 'Post-call added rpId MUST stay hidden (`F371`)');
  assert.equal('rpId' in omittedGetNative.publicKey, false, 'Post-call added rpId MUST NOT appear in `in` check (`F371`)');
  assert.equal(omittedGetNative.publicKey.allowCredentials, undefined, 'Post-call added allowCredentials MUST stay hidden (`F371`)');
  assert.equal('allowCredentials' in omittedGetNative.publicKey, false);

  const mutParamElem = { type: 'public-key', alg: -7 };
  const omittedCreateOpts = {
    publicKey: {
      challenge: u8(5, 9, 2, 6),
      rp: { name: 'Omitted RP ID' },
      user: { id: u8(1, 2, 3), name: 'u', displayName: 'U' },
      pubKeyCredParams: [mutParamElem]
    }
  };
  const hOmittedCreate = expectHandled('create', omittedCreateOpts, 'create with omitted members');
  omittedCreateOpts.publicKey.rp.id = 'injected-later.example';
  omittedCreateOpts.publicKey.excludeCredentials = [{ type: 'public-key', id: u8(8, 8) }];
  mutParamElem.alg = -257;
  const omittedCreateNative = await declineToNative(hOmittedCreate);
  assert.equal(omittedCreateNative.publicKey.rp.id, undefined, 'Post-call added rp.id MUST stay hidden (`F371`)');
  assert.equal('id' in omittedCreateNative.publicKey.rp, false);
  assert.equal(omittedCreateNative.publicKey.excludeCredentials, undefined, 'Post-call added excludeCredentials MUST stay hidden (`F371`)');
  assert.equal(omittedCreateNative.publicKey.pubKeyCredParams.length, 1);
  assert.equal(omittedCreateNative.publicKey.pubKeyCredParams[0].alg, -7, 'pubKeyCredParams element MUST stay frozen at call time (`F371`)');
  assert.equal(omittedCreateNative.publicKey.pubKeyCredParams[0].type, 'public-key');
  assert.deepEqual(bytesOf(omittedCreateNative.publicKey.user.id), [1, 2, 3]);

  // `F387`: `userVerification`, `timeout`, `authenticatorSelection`, `extensions` (including a
  // BufferSource inside `prf.eval`) and `signal` are all pinned to their call-time values.
  const origCtrl = new AbortController();
  const fakeCtrl = new AbortController();
  const prfFirst = u8(55, 66, 77);
  const pinnedGetOpts = {
    signal: origCtrl.signal,
    publicKey: {
      rpId: 'example.com',
      challenge: u8(12, 13, 14),
      timeout: 30000,
      userVerification: 'required',
      hints: ['security-key'],
      extensions: { prf: { eval: { first: prfFirst } } }
    }
  };
  const hPinnedGet = expectHandled('get', pinnedGetOpts, 'get pinned at call time');
  pinnedGetOpts.signal = fakeCtrl.signal;
  pinnedGetOpts.publicKey.userVerification = 'discouraged';
  pinnedGetOpts.publicKey.timeout = 1;
  pinnedGetOpts.publicKey.hints[0] = 'client-device';
  prfFirst[0] = 0x99;
  pinnedGetOpts.publicKey.extensions.appid = 'https://evil-injected.example';
  const pinnedGetNative = await declineToNative(hPinnedGet);
  assert.equal(pinnedGetNative.signal, origCtrl.signal, 'Native fallback MUST keep original call-time AbortSignal (`F387`)');
  assert.equal(pinnedGetNative.publicKey.userVerification, 'required', 'userVerification MUST stay frozen at call time (`F387`)');
  assert.equal(pinnedGetNative.publicKey.timeout, 30000);
  assert.deepEqual(Array.from(pinnedGetNative.publicKey.hints), ['security-key']);
  assert.deepEqual(bytesOf(pinnedGetNative.publicKey.extensions.prf.eval.first), [55, 66, 77]);
  assert.equal(pinnedGetNative.publicKey.extensions.appid, undefined, 'Post-call injected extension MUST stay absent (`F387`)');

  const pinnedCreateOpts = {
    signal: origCtrl.signal,
    publicKey: createPk({
      attestation: 'direct',
      authenticatorSelection: { userVerification: 'required', residentKey: 'required' },
      extensions: { credProps: true }
    })
  };
  const hPinnedCreate = expectHandled('create', pinnedCreateOpts, 'create pinned at call time');
  pinnedCreateOpts.signal = fakeCtrl.signal;
  pinnedCreateOpts.publicKey.attestation = 'none';
  pinnedCreateOpts.publicKey.authenticatorSelection.userVerification = 'discouraged';
  pinnedCreateOpts.publicKey.authenticatorSelection.authenticatorAttachment = 'cross-platform';
  pinnedCreateOpts.publicKey.extensions.credProps = false;
  const pinnedCreateNative = await declineToNative(hPinnedCreate);
  assert.equal(pinnedCreateNative.signal, origCtrl.signal);
  assert.equal(pinnedCreateNative.publicKey.attestation, 'direct');
  assert.equal(pinnedCreateNative.publicKey.authenticatorSelection.userVerification, 'required');
  assert.equal(pinnedCreateNative.publicKey.authenticatorSelection.authenticatorAttachment, undefined);
  assert.equal(pinnedCreateNative.publicKey.extensions.credProps, true);
  assert.equal(pinnedCreateNative.publicKey.rp.id, 'example.com');
  assert.equal(pinnedCreateNative.publicKey.user.displayName, 'Alice');

  // `prf.evalByCredential` keeps its own keys (including an own `__proto__` entry) and bytes.
  const recordBytes = u8(81, 82, 83);
  const recordOpts = {
    publicKey: getPk({
      allowCredentials: [{ type: 'public-key', id: u8(1) }],
      extensions: { prf: { evalByCredential: { AQ: { first: recordBytes, second: u8(91, 92) } } } }
    })
  };
  const hRecord = expectHandled('get', recordOpts, 'get with prf.evalByCredential');
  recordBytes[0] = 0;
  recordOpts.publicKey.extensions.prf.evalByCredential.Ag = { first: u8(1) };
  const recordNative = (await declineToNative(hRecord)).publicKey.extensions.prf.evalByCredential;
  assert.deepEqual(Object.keys(recordNative), ['AQ'], 'Post-call added record entry MUST stay absent');
  assert.deepEqual(bytesOf(recordNative.AQ.first), [81, 82, 83]);
  assert.deepEqual(bytesOf(recordNative.AQ.second), [91, 92]);

  // A reply that does not match the request id is a bridge error: cancel, then native snapshot.
  const badReplyOpts = { publicKey: getPk() };
  const hBadReply = expectHandled('get', badReplyOpts, 'get answered with a foreign reqId');
  const postedBeforeBadReply = posted.length;
  hBadReply.sent.ports[0].postMessage({ reqId: 'kf-wa-forged', response: { ok: true, result: { credentialId: 'AAAA' } } });
  assert.equal((await hBadReply.pending).native, true, 'A mismatched reply MUST NOT be accepted as a credential');
  assert.equal(posted[posted.length - 1].msg.action, 'cancel');
  assert.equal(posted.length, postedBeforeBadReply + 1);
  assert.ok(nativeCalls[nativeCalls.length - 1].opts !== badReplyOpts);
  assert.deepEqual(bytesOf(nativeCalls[nativeCalls.length - 1].opts.publicKey.challenge), [1, 2, 3, 4]);

  // ---- 1c. Plain requests Keyfold delegates: native gets the caller's own object, synchronously ----

  const sabView = new Uint8Array(new SharedArrayBuffer(8));
  const sharedExtObj = { support: 'preferred', isPayment: true };
  const delegatedCreates = [
    ['options undefined', undefined],
    ['options is a string', 'not-an-object'],
    ['publicKey missing', {}],
    ['publicKey: null', { publicKey: null }],
    ['publicKey is a string', { publicKey: 'public-key' }],
    ["mediation: 'conditional' (`F240`)", { mediation: 'conditional', publicKey: createPk() }],
    ["mediation: 'silent'", { mediation: 'silent', publicKey: createPk() }],
    ["mediation: 'invalid' (`F466`)", { mediation: 'invalid', publicKey: createPk() }],
    ['sibling password (`F571`)', { password: 42, publicKey: createPk() }],
    ['sibling federated (`F571`)', { federated: { providers: ['https://idp.example'] }, publicKey: createPk() }],
    ['sibling digital (`F606`)', { digital: 1, publicKey: createPk() }],
    ['signal: false (`F530`)', { signal: false, publicKey: createPk() }],
    ['signal: null', { signal: null, publicKey: createPk() }],
    ['signal is a plain object', { signal: { aborted: false }, publicKey: createPk() }],
    ['string challenge (`F292`)', { publicKey: createPk({ challenge: 'not-a-buffer-source' }) }],
    ['empty challenge', { publicKey: createPk({ challenge: u8() }) }],
    ['missing challenge', { publicKey: createPk({ challenge: undefined }) }],
    ['missing pubKeyCredParams (`F307`)', { publicKey: createPk({ pubKeyCredParams: undefined }) }],
    ['pubKeyCredParams: null', { publicKey: createPk({ pubKeyCredParams: null }) }],
    ['no ES256 in pubKeyCredParams', { publicKey: createPk({ pubKeyCredParams: [{ type: 'public-key', alg: -257 }] }) }],
    ['alg -7 with a non-public-key type (`F241`)', { publicKey: createPk({ pubKeyCredParams: [{ type: 'public-key', alg: -257 }, { type: 'other', alg: -7 }] }) }],
    ['string alg next to ES256 (`F388`)', { publicKey: createPk({ pubKeyCredParams: [{ type: 'public-key', alg: '-257' }, { type: 'public-key', alg: -7 }] }) }],
    ['pubKeyCredParams element without type next to ES256', { publicKey: createPk({ pubKeyCredParams: [{ alg: -257 }, { type: 'public-key', alg: -7 }] }) }],
    ['missing rp', { publicKey: createPk({ rp: undefined }) }],
    ['missing rp.name (`F307`)', { publicKey: createPk({ rp: { id: 'example.com' } }) }],
    ['blank rp.id', { publicKey: createPk({ rp: { id: '  ', name: 'Example' } }) }],
    ['non-string rp.id', { publicKey: createPk({ rp: { id: 7, name: 'Example' } }) }],
    ['missing user', { publicKey: createPk({ user: undefined }) }],
    ['missing user.displayName (`F307`)', { publicKey: createPk({ user: { id: u8(1, 2, 3, 4), name: 'alice' } }) }],
    ['non-string user.name', { publicKey: createPk({ user: { id: u8(1), name: 5, displayName: 'A' } }) }],
    ['string user.id', { publicKey: createPk({ user: { id: 'AQID', name: 'a', displayName: 'A' } }) }],
    ['empty user.id', { publicKey: createPk({ user: { id: u8(), name: 'a', displayName: 'A' } }) }],
    ['65-byte user.id', { publicKey: createPk({ user: { id: new Uint8Array(65), name: 'a', displayName: 'A' } }) }],
    ["authenticatorAttachment: 'cross-platform'", { publicKey: createPk({ authenticatorSelection: { authenticatorAttachment: 'cross-platform' } }) }],
    ["authenticatorAttachment only the browser can coerce", { publicKey: createPk({ authenticatorSelection: { authenticatorAttachment: ['cross-platform'] } }) }],
    ['string authenticatorSelection (`R27`)', { publicKey: createPk({ authenticatorSelection: 'cross-platform' }) }],
    ['descriptor without type in excludeCredentials (`F319`)', { publicKey: createPk({ excludeCredentials: [{ type: 'public-key', id: u8(1, 2, 3) }, { id: u8(4, 5, 6) }] }) }],
    ['excludeCredentials: null', { publicKey: createPk({ excludeCredentials: null }) }],
    ['non-string descriptor transport', { publicKey: createPk({ excludeCredentials: [{ type: 'public-key', id: u8(1), transports: ['usb', 7] }] }) }],
    ['hints: {} (`F495`)', { publicKey: createPk({ hints: {} }) }],
    ['attestationFormats: null (`F495`)', { publicKey: createPk({ attestationFormats: null }) }],
    ['string extensions', { publicKey: createPk({ extensions: 'invalid-ext' }) }],
    ['appid extension (`F603`)', { publicKey: createPk({ extensions: { appid: 'https://example.com' } }) }],
    ["frozen largeBlob.support: 'required' (`F222`)", Object.freeze({ publicKey: Object.freeze(createPk({ extensions: Object.freeze({ largeBlob: Object.freeze({ support: 'required' }) }) })) })],
    ['largeBlob.support only the browser can coerce', { publicKey: createPk({ extensions: { largeBlob: { support: ['required'] } } }) }],
    ['largeBlob.read on create', { publicKey: createPk({ extensions: { largeBlob: { read: false } } }) }],
    ['largeBlob.write on create', { publicKey: createPk({ extensions: { largeBlob: { write: u8(1) } } }) }],
    ['prf.evalByCredential on create (`F558`)', { publicKey: createPk({ extensions: { prf: { evalByCredential: { AQ: { first: u8(9) } } } } }) }],
    ['enforceCredentialProtectionPolicy: true (`F402`)', { publicKey: createPk({ extensions: { credentialProtectionPolicy: 'userVerificationRequired', enforceCredentialProtectionPolicy: true } }) }],
    ['enforceCredentialProtectionPolicy: 1 (`F416`)', { publicKey: createPk({ extensions: { credentialProtectionPolicy: 'userVerificationRequired', enforceCredentialProtectionPolicy: 1 } }) }],
    ['minPinLength: true', { publicKey: createPk({ extensions: { minPinLength: true } }) }],
    ['minPinLength: 1 (`F416`)', { publicKey: createPk({ extensions: { minPinLength: 1 } }) }],
    ['payment.isPayment (`F436`)', { publicKey: createPk({ extensions: { payment: { isPayment: true } } }) }],
    ['one object shared by largeBlob and payment (`F451`)', { publicKey: createPk({ extensions: { largeBlob: sharedExtObj, payment: sharedExtObj } }) }],
    ['payment.browserBoundPubKeyCredParams: [{}] (`F541`)', { publicKey: createPk({ extensions: { payment: { isPayment: false, browserBoundPubKeyCredParams: [{}] } } }) }],
    ['string credBlob (`F527`)', { publicKey: createPk({ extensions: { credBlob: 'not-bytes' } }) }],
    ['supplementalPubKeys: {} (`F570`)', { publicKey: createPk({ extensions: { supplementalPubKeys: {} } }) }],
    ['txAuthGeneric without content', { publicKey: createPk({ extensions: { txAuthGeneric: { contentType: 'text/plain' } } }) }]
  ];
  for (const [why, options] of delegatedCreates) {
    await expectNative('create', options, `create with ${why}`);
  }

  const allowAQ = [{ type: 'public-key', id: u8(1) }];
  const delegatedGets = [
    ['options undefined', undefined],
    ['publicKey missing', {}],
    ["mediation: 'silent' (`F240`)", { mediation: 'silent', publicKey: getPk() }],
    ["mediation: 'conditional'", { mediation: 'conditional', publicKey: getPk() }],
    ["mediation: 'invalid' (`F466`)", { mediation: 'invalid', publicKey: getPk() }],
    ['sibling digital (`F587`)', { digital: 1, publicKey: getPk() }],
    ['sibling federated', { federated: { providers: [] }, publicKey: getPk() }],
    ['sibling identity', { identity: { providers: [] }, publicKey: getPk() }],
    ['sibling otp', { otp: { transport: ['sms'] }, publicKey: getPk() }],
    ['sibling password', { password: true, publicKey: getPk() }],
    ['signal: false (`F530`)', { signal: false, publicKey: getPk() }],
    ['missing challenge (`F292`)', { publicKey: { rpId: 'example.com' } }],
    ['string challenge', { publicKey: getPk({ challenge: 'AQID' }) }],
    ['empty challenge', { publicKey: getPk({ challenge: u8() }) }],
    ['blank rpId', { publicKey: getPk({ rpId: '' }) }],
    ['non-string rpId', { publicKey: getPk({ rpId: null }) }],
    ['allowCredentials: null (`F319`)', { publicKey: getPk({ allowCredentials: null }) }],
    ['descriptor of another type in allowCredentials (`F319`)', { publicKey: getPk({ allowCredentials: [{ type: 'public-key', id: u8(1, 2, 3) }, { type: 'other', id: u8(4, 5, 6) }] }) }],
    ['unexpected descriptor type first (`F388`)', { publicKey: getPk({ allowCredentials: [{ type: 'unexpected-type', id: u8(1, 1) }, { type: 'public-key', id: u8(2, 2) }] }) }],
    ['descriptor with an empty id', { publicKey: getPk({ allowCredentials: [{ type: 'public-key', id: u8() }] }) }],
    ['descriptor with a string id', { publicKey: getPk({ allowCredentials: [{ type: 'public-key', id: 'AQID' }] }) }],
    ['hints: null (`F495`)', { publicKey: getPk({ hints: null }) }],
    ['string extensions (`R27`)', { publicKey: getPk({ extensions: 'invalid-ext' }) }],
    ['appidExclude extension (`F603`)', { publicKey: getPk({ extensions: { appidExclude: 'https://example.com' } }) }],
    ['prf.eval without first (`R27`)', { publicKey: getPk({ extensions: { prf: { eval: {} } } }) }],
    ['prf.evalByCredential: null (`F528`)', { publicKey: getPk({ extensions: { prf: { evalByCredential: null } } }) }],
    ['empty prf.evalByCredential without allowCredentials (`F558`)', { publicKey: getPk({ extensions: { prf: { evalByCredential: {} } } }) }],
    ['prf.evalByCredential without allowCredentials (`F558`)', { publicKey: getPk({ extensions: { prf: { evalByCredential: { AQ: { first: u8(9) } } } } }) }],
    ['prf.evalByCredential key outside allowCredentials (`F558`)', { publicKey: getPk({ allowCredentials: allowAQ, extensions: { prf: { evalByCredential: { Ag: { first: u8(9) } } } } }) }],
    ['prf.evalByCredential entry undefined (`F542`)', { publicKey: getPk({ allowCredentials: allowAQ, extensions: { prf: { evalByCredential: { AQ: undefined } } } }) }],
    ['prf.evalByCredential own __proto__ entry (`F560`)', { publicKey: getPk({ allowCredentials: allowAQ, extensions: { prf: { evalByCredential: { ['__proto__']: undefined } } } }) }],
    ['string largeBlob.write (`F527`)', { publicKey: getPk({ allowCredentials: allowAQ, extensions: { largeBlob: { write: 'invalid' } } }) }],
    ['largeBlob.support on get', { publicKey: getPk({ extensions: { largeBlob: { support: 'preferred' } } }) }],
    ['largeBlob read + write (`F545`)', { publicKey: getPk({ allowCredentials: [{ type: 'public-key', id: u8(9, 9) }], extensions: { largeBlob: { read: true, write: u8(1) } } }) }],
    ['largeBlob.write without a single allowCredential (`F545`)', { publicKey: getPk({ extensions: { largeBlob: { write: u8(1) } } }) }],
    ['remoteDesktopClientOverride: {} (`F570`)', { publicKey: getPk({ extensions: { remoteDesktopClientOverride: {} } }) }],
    ['remoteDesktopClientOverride: null (`F570`)', { publicKey: getPk({ extensions: { remoteDesktopClientOverride: null } }) }]
  ];
  for (const [why, options] of delegatedGets) {
    await expectNative('get', options, `get with ${why}`);
  }

  // ---- 1d. The gate: anything that is not plain data goes to native untouched ----

  // Accessor at the top level. Native's own read of `publicKey` is the only getter call.
  const topAccessorOpts = {};
  Object.defineProperty(topAccessorOpts, 'publicKey', countedGetter(createPk()));
  let gettersAtStart = getterCalls;
  await expectNative('create', topAccessorOpts, 'accessor `publicKey` at top level');
  assert.equal(getterCalls, gettersAtStart + 1, 'The single getter call MUST be the one made by native itself');

  const signalAccessorOpts = { publicKey: createPk() };
  Object.defineProperty(signalAccessorOpts, 'signal', countedGetter(new AbortController().signal));
  const mediationAccessorOpts = { publicKey: getPk() };
  Object.defineProperty(mediationAccessorOpts, 'mediation', countedGetter('conditional'));
  // Accessors nested anywhere below.
  const nestedChallengePk = getPk();
  Object.defineProperty(nestedChallengePk, 'challenge', countedGetter(u8(1, 2, 3, 4)));
  const nestedDescriptor = { type: 'public-key' };
  Object.defineProperty(nestedDescriptor, 'id', countedGetter(u8(1, 2)));
  const accessorElementList = [];
  Object.defineProperty(accessorElementList, 0, countedGetter({ type: 'public-key', alg: -7 }));
  // `F438`: a throwing diagnostic getter on `extensions` is never run by the wrapper.
  const extsWithBoom = {
    credProps: true,
    get unrelatedDiagnosticBoom() {
      getterCalls += 1;
      throw new Error('unrelated diagnostic getter must not be read');
    }
  };
  gettersAtStart = getterCalls;
  await expectNative('create', signalAccessorOpts, 'accessor `signal` at top level');
  await expectNative('get', mediationAccessorOpts, 'accessor `mediation` at top level');
  await expectNative('get', { publicKey: nestedChallengePk }, 'nested accessor `publicKey.challenge`');
  await expectNative('get', { publicKey: getPk({ allowCredentials: [nestedDescriptor] }) }, 'nested accessor `allowCredentials[0].id`');
  await expectNative('create', { publicKey: createPk({ pubKeyCredParams: accessorElementList }) }, 'accessor as an array element');
  await expectNative('get', { publicKey: getPk({ extensions: extsWithBoom }) }, 'nested throwing accessor on `extensions` (`F438`)');
  assert.equal(getterCalls, gettersAtStart, 'No nested or sibling getter may run: native only reads `publicKey` here');

  // Class instances, exotic objects and function-valued members.
  let iterCount = 0;
  function* oneShotParams() {
    iterCount += 1;
    yield { type: 'public-key', alg: -7 };
  }
  class OptionsWithPrivateGetter {
    #sig = new AbortController().signal;
    constructor(pk) {
      this.publicKey = pk;
      Object.freeze(this);
    }
    get signal() {
      getterCalls += 1;
      return this.#sig;
    }
  }
  class PrfValues {
    constructor(first) {
      this.first = first;
    }
  }
  let toStringCalls = 0;
  const statefulMediation = {
    toString() {
      toStringCalls += 1;
      return 'optional';
    }
  };
  const fnPublicKey = function () {};
  Object.assign(fnPublicKey, getPk());
  const inheritedRecord = Object.create({ AQ: { first: u8(1) } });
  await expectNative('create', new OptionsWithPrivateGetter(createPk()), 'class instance as options');
  await expectNative('get', { publicKey: getPk({ allowCredentials: allowAQ, extensions: { prf: { evalByCredential: { AQ: new PrfValues(u8(5)) } } } }) }, 'nested class instance');
  await expectNative('create', { publicKey: createPk({ authenticatorSelection: { authenticatorAttachment: new String('cross-platform') } }) }, 'boxed String attachment (`F437`)');
  await expectNative('create', { publicKey: createPk({ extensions: { largeBlob: { support: new String('required') } } }) }, 'boxed String largeBlob.support (`F437`)');
  await expectNative('create', { mediation: new String('optional'), publicKey: createPk() }, 'boxed String mediation (`F452`)');
  await expectNative('get', { mediation: statefulMediation, publicKey: getPk() }, 'function-valued member (`F452`)');
  assert.equal(toStringCalls, 0, 'The wrapper MUST NOT coerce caller objects');
  await expectNative('get', { publicKey: fnPublicKey }, 'function-shaped publicKey (`F546`)');
  await expectNative('get', { publicKey: getPk({ timeout: new Date(30000) }) }, 'Date member');
  await expectNative('get', { publicKey: getPk({ extensions: new Map([['credProps', true]]) }) }, 'Map member');
  await expectNative('get', { publicKey: getPk({ allowCredentials: allowAQ, extensions: { prf: { evalByCredential: inheritedRecord } } }) }, 'object with a custom prototype (`F417`)');
  await expectNative('create', Object.defineProperty({ publicKey: createPk() }, 'hidden', { value: 1, enumerable: false }), 'non-enumerable own property');

  // Symbol keys, and symbol / bigint values.
  let symbolValueRead = false;
  const symbolRecord = { AQ: { first: u8(9) } };
  Object.defineProperty(symbolRecord, Symbol('badPrfKey'), {
    enumerable: true,
    configurable: true,
    get() {
      symbolValueRead = true;
      return { first: u8(8) };
    }
  });
  await expectNative('create', { [Symbol('tag')]: 1, publicKey: createPk() }, 'symbol key at top level');
  await expectNative('get', { publicKey: getPk({ challenge: { [Symbol.toStringTag]: 'ArrayBuffer', byteLength: 8 } }) }, 'spoofed Symbol.toStringTag ArrayBuffer (`F496`)');
  await expectNative('get', { publicKey: getPk({ allowCredentials: allowAQ, extensions: { prf: { evalByCredential: symbolRecord } } }) }, 'symbol-keyed accessor in a record (`F619`)');
  assert.equal(symbolValueRead, false, 'A symbol-keyed getter MUST NOT be read (`F619`)');
  await expectNative('create', { publicKey: createPk({ hints: [Symbol('usb')] }) }, 'symbol value in hints (`F531`)');
  await expectNative('get', { publicKey: getPk({ timeout: 60000n }) }, 'BigInt timeout (`F544`)');

  // Custom iterables instead of arrays are never iterated, and arrays must be ordinary and dense.
  let iteratorRequests = 0;
  const customIterable = {
    [Symbol.iterator]() {
      iteratorRequests += 1;
      return [{ type: 'public-key', id: u8(7, 8, 9) }][Symbol.iterator]();
    }
  };
  class ParamList extends Array {}
  const arrayWithNamedMember = [];
  arrayWithNamedMember.authenticatorAttachment = 'cross-platform';
  const sparseHints = ['usb', , 'nfc'];
  const hintsWithExtraMember = ['usb'];
  hintsWithExtraMember.extra = 1;
  await expectNative('create', { publicKey: createPk({ pubKeyCredParams: oneShotParams() }) }, 'generator instead of an array');
  assert.equal(iterCount, 0, 'A one-shot generator MUST reach native unconsumed');
  await expectNative('get', { publicKey: getPk({ allowCredentials: customIterable }) }, 'custom iterable instead of an array');
  assert.equal(iteratorRequests, 0, 'The wrapper MUST NOT run the iterator protocol on caller objects');
  await expectNative('create', { publicKey: createPk({ hints: new Set(['usb']) }) }, 'Set instead of an array');
  await expectNative('create', { publicKey: createPk({ pubKeyCredParams: ParamList.from([{ type: 'public-key', alg: -7 }]) }) }, 'Array subclass');
  await expectNative('create', { publicKey: createPk({ authenticatorSelection: arrayWithNamedMember }) }, 'array carrying a named member (`F450`)');
  await expectNative('get', { publicKey: getPk({ hints: sparseHints }) }, 'sparse array');
  await expectNative('get', { publicKey: getPk({ hints: hintsWithExtraMember }) }, 'array with an extra own property');
  // Array elements follow the same rule as object members: a non-enumerable index is not plain.
  const paramsWithHiddenIndex = [{ type: 'public-key', alg: -7 }];
  Object.defineProperty(paramsWithHiddenIndex, '0', { enumerable: false });
  await expectNative('create', { publicKey: createPk({ pubKeyCredParams: paramsWithHiddenIndex }) }, 'array with a non-enumerable index');

  for (const [name, make] of [
    ['ArrayBuffer', () => new ArrayBuffer(8)],
    ['typed array', () => new Uint16Array(4)],
    ['DataView', () => new DataView(new ArrayBuffer(8))]
  ]) {
    const challenge = Object.defineProperty(make(), 'extra', countedGetter(1));
    await expectNative('get', { publicKey: getPk({ challenge }) }, name + ' with its own getter');
    const id = Object.defineProperty(make(), Symbol('extra'), { value: true });
    await expectNative('create', { publicKey: createPk({ user: { id, name: 'a', displayName: 'A' } }) }, name + ' with a symbol');
  }
  await expectHandledThenCancel('get', { publicKey: getPk({
    challenge: vm.runInNewContext('new Uint16Array([1, 2])')
  }) }, 'unadorned cross-realm typed array');

  // BufferSources WebAuthn does not accept: shared or resizable backing stores (`R27`, `F529`,
  // `F543`). They are neither copied nor converted.
  class SpoofedSabUint8Array extends Uint8Array {
    get buffer() {
      getterCalls += 1;
      return new ArrayBuffer(8);
    }
  }
  const resizableBuf = new ArrayBuffer(16, { maxByteLength: 32 });
  for (const [why, challenge] of [
    ['SharedArrayBuffer challenge (`R27`)', new SharedArrayBuffer(8)],
    ['SharedArrayBuffer-backed challenge (`R27`)', sabView],
    ['SharedArrayBuffer-backed DataView challenge', new DataView(new SharedArrayBuffer(8))],
    ['SharedArrayBuffer-backed subclass with a spoofed `buffer` getter (`F543`)', new SpoofedSabUint8Array(new SharedArrayBuffer(8))],
    ['resizable ArrayBuffer challenge (`F529`)', resizableBuf],
    ['resizable-backed challenge (`F529`)', new Uint8Array(resizableBuf)]
  ]) {
    const call = await expectNative('get', { publicKey: getPk({ challenge }) }, why);
    assert.ok(call.opts.publicKey.challenge === challenge, `${why}: buffer MUST NOT be copied or converted`);
  }
  await expectNative('create', { publicKey: createPk({ extensions: { credBlob: sabView } }) }, 'SharedArrayBuffer-backed credBlob (`F527`)');

  // `signal` must be a real AbortSignal, and only at the top level.
  await expectNative('create', { signal: new EventTarget(), publicKey: createPk() }, 'plain EventTarget as signal (`F530`)');
  await expectNative('get', { publicKey: getPk({ signal: new AbortController().signal }) }, 'AbortSignal below the top level');

  // Bounded walk: too deep (including cyclic), too many nodes, too many bytes.
  const nest = (levels) => {
    const root = {};
    let deepest = root;
    for (let i = 0; i < levels; i += 1) {
      deepest.next = {};
      deepest = deepest.next;
    }
    return root;
  };
  const selfRefExt = { support: 'required' };
  selfRefExt.largeBlob = selfRefExt;
  await expectHandledThenCancel('get', { publicKey: getPk({ extensions: { someExtension: nest(6) } }) }, 'moderately nested plain graph');
  await expectNative('get', { publicKey: getPk({ extensions: { someExtension: nest(40) } }) }, 'over-deep graph');
  await expectNative('create', { publicKey: createPk({ extensions: selfRefExt }) }, 'self-referential graph (`F494`)');
  await expectNative('get', { publicKey: getPk({ hints: new Array(20001).fill('usb') }) }, 'array with too many elements');
  await expectNative(
    'get',
    { publicKey: getPk({ extensions: { someExtension: Array.from({ length: 3000 }, () => ['a', 'b', 'c']) } }) },
    'graph with too many nodes'
  );
  await expectNative('get', { publicKey: getPk({ challenge: new Uint8Array(5 * 1024 * 1024) }) }, 'oversized buffer');
  // Text and member names are forwarded too, so they share the same allowance.
  await expectNative(
    'create',
    { publicKey: createPk({ user: { id: new Uint8Array(8), name: 'a', displayName: 'A'.repeat(5 * 1024 * 1024) } }) },
    'oversized string'
  );
  await expectNative(
    'get',
    { publicKey: getPk({ extensions: { ['k'.repeat(5 * 1024 * 1024)]: true } }) },
    'oversized member name'
  );
  // The allowance is in bytes: two million CJK characters are six megabytes once forwarded.
  await expectNative(
    'create',
    { publicKey: createPk({ user: { id: new Uint8Array(8), name: 'a', displayName: '\u6c49'.repeat(2 * 1024 * 1024) } }) },
    'string that is oversized only once encoded'
  );

  // A Proxy whose reflective traps throw is simply not plain.
  const throwingProxy = new Proxy({ publicKey: getPk() }, {
    ownKeys() {
      throw new RangeError('trap-boom');
    }
  });
  await expectNative('get', throwingProxy, 'Proxy with a throwing trap');

  // Accepted boundary: a transparent Proxy cannot be told apart from the plain object it wraps
  // and is copied through the same reflective pass. Even then no `[[Get]]` reaches the caller.
  let proxyGets = 0;
  const transparentProxy = new Proxy({ publicKey: getPk() }, {
    get(target, prop, receiver) {
      proxyGets += 1;
      return Reflect.get(target, prop, receiver);
    }
  });
  await expectHandledThenCancel('get', transparentProxy, 'transparent Proxy around plain options');
  assert.equal(proxyGets, 0, 'The wrapper MUST NOT perform an ordinary property read on caller objects');

  // 2. Test `webauthn_content.js`: Permissions-Policy (`F217`), private MessagePort replies (`F236`),
  //    and capture-phase `stopImmediatePropagation()` preventing webpage port hijacking (`F320`).
  let bgCalls = [];
  let pagePostMessages = [];
  let contentMessageHandler = null;
  let contentMessageCapture = false;
  let allowedFeatures = new Map([
    ['publickey-credentials-get', false],
    ['publickey-credentials-create', true]
  ]);
  const contentWindow = {
    origin: 'https://example.com',
    isSecureContext: true,
    location: { origin: 'https://example.com' },
    document: {
      permissionsPolicy: {
        features: () => ['publickey-credentials-get'],
        allowsFeature: (name) => allowedFeatures.get(name) ?? false
      }
    },
    chrome: {
      runtime: {
        lastError: null,
        sendMessage(payload, cb) {
          bgCalls.push(payload);
          cb({ ok: true, data: { fallback: true } });
        }
      }
    },
    addEventListener(type, fn, capture) {
      if (type === 'message') {
        contentMessageHandler = fn;
        contentMessageCapture = !!capture;
      }
    },
    postMessage(msg) {
      pagePostMessages.push(msg);
    },
    Set,
    Promise
  };
  contentWindow.window = contentWindow;
  const contentCtx = vm.createContext(contentWindow);
  vm.runInContext(contentSrc, contentCtx);
  const vmWin = vm.runInContext('window', contentCtx);
  assert.ok(contentMessageHandler, 'webauthn_content.js must register message listener');
  assert.equal(contentMessageCapture, true, 'webauthn_content.js MUST register capture-phase message listener (`F320`)');

  // Denied `publickey-credentials-get` MUST stopImmediatePropagation & reply via private MessagePort!
  const portReplies1 = [];
  let stopped1 = false;
  const mockPort1 = { postMessage: (r) => portReplies1.push(r), close: () => {} };
  await contentMessageHandler({
    source: vmWin,
    ports: [mockPort1],
    stopImmediatePropagation: () => { stopped1 = true; },
    data: { channel: 'keyfold-webauthn-v1', direction: 'to-content', reqId: 'r-get', action: 'get', payload: { rpId: 'example.com' } }
  });
  assert.equal(stopped1, true, 'Keyfold bridge message MUST stopImmediatePropagation to isolate MessagePort (`F320`)');
  assert.equal(bgCalls.length, 0, 'Permissions-Policy denied `get` must NOT contact background (`F217`)');
  assert.equal(pagePostMessages.length, 0, 'Replies MUST NEVER use window.postMessage (`F236`)');
  assert.equal(portReplies1[0].reqId, 'r-get');
  assert.equal(portReplies1[0].response.fallback, true);

  // Unrelated website window.postMessage MUST NOT be stopped!
  let stoppedOther = false;
  await contentMessageHandler({
    source: vmWin,
    ports: [],
    stopImmediatePropagation: () => { stoppedOther = true; },
    data: { type: 'unrelated-page-message' }
  });
  assert.equal(stoppedOther, false, 'Unrelated webpage messages must NOT be stopped');

  // Unrecognized feature (`publickey-credentials-create` absent from `features()`) must NOT false-block!
  const portReplies2 = [];
  const mockPort2 = { postMessage: (r) => portReplies2.push(r), close: () => {} };
  await contentMessageHandler({
    source: vmWin,
    ports: [mockPort2],
    stopImmediatePropagation: () => {},
    data: { channel: 'keyfold-webauthn-v1', direction: 'to-content', reqId: 'r-create', action: 'create', payload: { rpId: 'example.com' } }
  });
  assert.equal(bgCalls.length, 1, 'Unrecognized policy feature token must not false-block create (`F217`)');
  assert.equal(pagePostMessages.length, 0, 'Replies MUST NEVER use window.postMessage (`F236`)');
  assert.equal(portReplies2[0].reqId, 'r-create');
  assert.equal(portReplies2[0].response.fallback, true);

  // `F272`: CSP-sandboxed document (`window.origin === 'null'`) MUST fail closed without hitting background!
  vmWin.origin = 'null';
  const portReplies3 = [];
  const mockPort3 = { postMessage: (r) => portReplies3.push(r), close: () => {} };
  await contentMessageHandler({
    source: vmWin,
    ports: [mockPort3],
    stopImmediatePropagation: () => {},
    data: { channel: 'keyfold-webauthn-v1', direction: 'to-content', reqId: 'r-opaque', action: 'create', payload: { rpId: 'example.com' } }
  });
  assert.equal(bgCalls.length, 1, 'Opaque sandboxed origin MUST NOT contact background (`F272`)');
  assert.equal(portReplies3[0].reqId, 'r-opaque');
  assert.equal(portReplies3[0].response.fallback, true);
  console.log('✓ [6/6] Chrome WebAuthn plain-data gate, handle/delegate decisions, call-time snapshot, isolated MessagePort & Permissions-Policy passed');
}

async function testPopupOtpEditor() {
  const vm = await import('node:vm');
  const source = fs.readFileSync(path.join(__dirname, '../popup/popup.js'), 'utf8');
  const html = fs.readFileSync(path.join(__dirname, '../popup/popup.html'), 'utf8');
  assert.match(html, /<textarea id="edTotp"/, 'Preserve line breaks in pasted OTP input');
  const start = source.indexOf("$('btnEdSave').addEventListener");
  const end = source.indexOf("$('siteSearch').addEventListener", start);
  assert.ok(start >= 0 && end > start);
  const elements = {};
  const $ = id => elements[id] ??= {
    value: '', style: {}, addEventListener(event, handler) { this[event] = handler; }
  };
  const uri = 'otpauth://totp/Bank:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60';
  const valid = { valid: true, issuer: 'Bank', account: 'alice', digits: '12345678', remaining: 47 };
  const previews = [], saves = [];
  let resolvePreview, saveGate, closed = 0, refreshed = 0;
  const context = vm.createContext({
    $, editorKind: 'login', editorOtpRevision: 0, editorSave: null, editingBaseDevMeta: {}, editingItemId: null,
    editingBaseUsername: '', editingBasePassword: '', editingHasProtectedPrimaryUsername: false,
    editorDomainInputs: ['bank.example'], closeSheet() { closed++; }, showToast() {}, refreshState() { refreshed++; },
    t: (key, args) => args ? key + ' ' + args.code + ' ' + args.seconds : key,
    decodeQrFromImageBlob: async () => uri,
    sendBg: async msg => {
      if (msg.type === 'POPUP_SAVE_ITEM') {
        saves.push(msg);
        if (saveGate) return saveGate.promise;
        return {};
      }
      assert.equal(msg.type, 'POPUP_PREVIEW_OTP');
      previews.push(msg.raw);
      if (msg.raw === 'delayed') return new Promise(resolve => { resolvePreview = resolve; });
      return msg.raw === uri ? valid : { valid: false };
    }
  });
  vm.runInContext(source.slice(start, end), context);
  await $('edTotpFileInput').change({ target: { files: [{}] } });
  assert.equal($('edTotp').value, uri);
  assert.equal($('edTitle').value, 'Bank');
  assert.equal($('edUsername').value, 'alice');
  assert.equal($('edTotpPreview').textContent, 'otp.importedSuccess 1234 5678 47');
  await $('btnEdSave').click();
  assert.equal(saves[0].totpSecret, uri);
  $('edTotp').value = 'delayed';
  const pending = $('edTotp').input();
  const multiple = 'JBSWY3DPEHPK3PXP\nJBSWY3DPEHPK3PXP';
  $('edTotp').value = multiple;
  await $('edTotp').input();
  assert.equal(previews.at(-1), multiple);
  resolvePreview(valid);
  await pending;
  assert.equal($('edTotpPreview').textContent, 'otp.invalidFormat');
  await $('btnEdSave').click();
  assert.equal($('edErr').textContent, 'otp.invalidFormat');
  assert.equal(saves.length, 1);
  $('edTotp').value = uri;
  await $('edTotp').input();
  assert.equal($('edTotpPreview').textContent, 'otp.liveValid 1234 5678 47');
  await $('btnEdSave').click();
  assert.equal(saves[1].totpSecret, uri);
  saveGate = Promise.withResolvers();
  const firstSave = $('btnEdSave').click();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(saves.length, 3);
  const repeated = $('btnEdSave').click();
  await new Promise(resolve => setImmediate(resolve));
  context.editorOtpRevision++; // a separate preview cannot supersede a submitted write
  saveGate.resolve({});
  await Promise.all([firstSave, repeated]);
  assert.equal(saves.length, 3);
  assert.equal(closed, 3);
  assert.equal(refreshed, 3);
  assert.equal($('editorSheet').inert, false);

  saveGate = Promise.withResolvers();
  const failed = $('btnEdSave').click();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal($('editorSheet').inert, true);
  saveGate.reject(Error('busy'));
  await failed;
  assert.ok($('edErr').textContent.includes('busy'));
  assert.equal($('editorSheet').inert, false);
  assert.equal($('btnEdSave').disabled, false);
  saveGate = null;
  await $('btnEdSave').click();
  assert.equal(closed, 4);
  assert.equal(refreshed, 4);
}

async function testPopupSecureNotePasswordAndProtectedUsername() {
  const vm = await import('node:vm');
  const source = fs.readFileSync(path.join(__dirname, '../popup/popup.js'), 'utf8');
  const start = source.indexOf("$('btnEdSave').addEventListener");
  const end = source.indexOf("$('siteSearch').addEventListener", start);
  assert.ok(start >= 0 && end > start);

  // Editing notes must not grant the active site to an imported login.
  {
    const open = source.indexOf('function openEditor(');
    const close = source.indexOf('function closeSheet()', open);
    assert.ok(open >= 0 && close > open);
    const elements = {};
    const $ = id => elements[id] ??= {
      value: '', style: {}, classList: { add() {}, remove() {}, toggle() {} },
      addEventListener(event, handler) { this[event] = handler; }
    };
    const saves = [];
    const context = vm.createContext({
      $, editorKind: 'login', vaultKindFilter: 'all', editorSave: null, editorOtpRevision: 0,
      appState: { activeSite: { ok: true, domain: 'unrelated.example' } },
      t: key => key, totpTimer: null, clearInterval() {}, applyEditorKind() {},
      closeSheet() {}, showToast() {}, refreshState() {},
      sendBg: async msg => { if (msg.type === 'POPUP_SAVE_ITEM') saves.push(msg); return {}; }
    });
    vm.runInContext(source.slice(open, close) + source.slice(start, end), context);
    for (const [prefill, expected] of [
      [{ id: 'imported', domains: [], domain: '' }, []],
      [{ id: 'existing', domains: ['first.example', 'second.example'] }, ['first.example', 'second.example']],
      [{ id: 'existing', domain: 'existing.example' }, ['existing.example']],
      [{}, ['unrelated.example']]
    ]) {
      context.openEditor({ itemKind: 'login', title: 'Account', ...prefill });
      $('edNotes').value = 'edited';
      await $('btnEdSave').click();
      const saved = saves.pop();
      assert.equal(saved.notes, 'edited');
      assert.deepEqual(Array.from(saved.domains), expected);
      assert.equal(saved.domain, expected[0] || '');
    }
  }

  // 1. Editing a Secure Note in popup MUST preserve its imported base password (`F1142`).
  {
    const elements = {};
    const $ = id => elements[id] ??= {
      value: '', style: {}, textContent: '',
      addEventListener(event, handler) { this[event] = handler; }
    };
    const saves = [];
    const context = vm.createContext({
      $, editorKind: 'secureNote', editorOtpRevision: 0, editorSave: null,
      editingBaseDevMeta: { noteFormat: 'text' }, editingItemId: 'note-1',
      editingBaseDomain: '', editingBaseUsername: 'note-user', editingBasePassword: 'imported-note-password',
      editingHasProtectedPrimaryUsername: false,
      editorDomainInputs: [''], closeSheet() {}, showToast() {}, refreshState() {},
      t: key => key, decodeQrFromImageBlob: async () => '',
      sendBg: async msg => { if (msg.type === 'POPUP_SAVE_ITEM') saves.push(msg); return {}; }
    });
    vm.runInContext(source.slice(start, end), context);
    $('edTitle').value = 'RenamedNote';
    $('edNotes').value = 'VaultSecret';
    await $('btnEdSave').click();
    assert.equal(saves.length, 1);
    assert.equal(saves[0].password, 'imported-note-password', 'popup secure-note edit must preserve imported password (F1142)');
    assert.equal(saves[0].username, 'note-user');
  }

  // 2. Quick-importing OTP onto a login with a protected primary username MUST NOT fill visible username (`F1143`).
  {
    const elements = {};
    const $ = id => elements[id] ??= {
      value: '', style: {}, textContent: '',
      addEventListener(event, handler) { this[event] = handler; }
    };
    const uri = 'otpauth://totp/Portal:otp-alias@example.com?secret=JBSWY3DPEHPK3PXP';
    const context = vm.createContext({
      $, editorKind: 'login', editorOtpRevision: 0, editorSave: null,
      editingBaseDevMeta: {}, editingItemId: 'login-1',
      editingBaseDomain: 'portal.example', editingBaseUsername: '', editingBasePassword: 'pw',
      editingHasProtectedPrimaryUsername: true,
      editorDomainInputs: ['portal.example'], closeSheet() {}, showToast() {}, refreshState() {},
      t: key => key, decodeQrFromImageBlob: async () => uri,
      sendBg: async msg => {
        if (msg.type === 'POPUP_PREVIEW_OTP') {
          return { valid: true, issuer: 'Portal', account: 'otp-alias@example.com', digits: '123456', remaining: 25 };
        }
        return {};
      }
    });
    vm.runInContext(source.slice(start, end), context);
    $('edTitle').value = 'Portal';
    $('edUsername').value = '';
    await $('edTotpFileInput').change({ target: { files: [{}] } });
    assert.equal($('edTotp').value, uri);
    assert.equal($('edUsername').value, '', 'popup OTP import must NOT overwrite protected primary username (F1143)');
  }
}

async function testBusyPasskeyPrompt() {
  const vm = await import('node:vm');
  const script = fs.readFileSync(path.join(__dirname, '../popup/passkey.js'), 'utf8');
  for (const locale of ['en', 'zh_CN', 'zh_TW', 'ja', 'ru']) {
    const messages = JSON.parse(fs.readFileSync(path.join(__dirname, '../_locales', locale, 'messages.json'), 'utf8'));
    const content = fs.readFileSync(path.join(__dirname, '../src/content.js'), 'utf8');
    const start = content.indexOf('function failureText(');
    const end = content.indexOf('\n  }', start);
    assert.ok(start >= 0 && end > start);
    const failure = vm.runInNewContext('(' + content.slice(start, end + 4) + ')', {
      tr: key => messages[key]?.message,
    });
    assert.equal(failure('migrate.busy', 'generic'), messages.migrate_busy.message);
    assert.equal(failure('other', 'generic'), 'generic');
    const popup = fs.readFileSync(path.join(__dirname, '../popup/popup.js'), 'utf8');
    const beginSend = popup.indexOf('function sendBg(');
    const endSend = popup.indexOf('\n}', beginSend);
    assert.ok(beginSend >= 0 && endSend > beginSend);
    for (const code of ['editor.invalidDatabaseAddress', 'editor.invalidServerAddress', 'editor.addressUpgrade']) {
      const send = vm.runInNewContext('(' + popup.slice(beginSend, endSend + 2) + ')', {
        t: key => messages[key.replaceAll('.', '_')]?.message,
        chrome: { runtime: { sendMessage: (_, reply) => reply({ ok: false, error: code }) } },
      });
      await assert.rejects(send({ type: 'POPUP_SAVE_ITEM' }), error =>
        error.message === messages[code.replaceAll('.', '_')].message);
    }
    const nodes = {};
    const get = id => nodes[id] ??= {
      style: {}, addEventListener(name, fn) { this[name] = fn; },
    };
    let closed = false, attempts = 0;
    const active = { active: true, action: 'create', origin: 'https://site.example', rpId: 'site.example' };
    vm.runInNewContext(script, {
      URLSearchParams, location: { search: '?promptId=test' }, document: { getElementById: get },
      window: { close() { closed = true; } }, setInterval() {}, clearInterval() {},
      chrome: {
        i18n: { getMessage: key => messages[key]?.message },
        runtime: { sendMessage(msg, reply) {
          if (msg.type !== 'PASSKEY_PROMPT_DECIDE') return reply({ ok: true, data: active });
          assert.equal(msg.decision, 'approve_create');
          reply(++attempts === 1 ? { ok: false, error: 'migrate.busy' } : { ok: true, data: { settled: true } });
        } },
      },
    });
    await new Promise(resolve => setImmediate(resolve));
    get('btnPrimary').click({ isTrusted: true });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(get('pkErr').textContent, messages.migrate_busy.message, locale);
    assert.equal(closed, false);
    assert.equal(get('btnPrimary').disabled, false);
    get('btnPrimary').click({ isTrusted: true });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(closed, true);
  }
}

async function testBackgroundPasskeyCreateForwardsVerifiedOrigin() {
  const bg = fs.readFileSync(path.join(__dirname, '../src/background.js'), 'utf8');
  const start = bg.indexOf("callForUser('passkey_create',");
  assert.ok(start >= 0, 'passkey_create call must exist in background.js');
  const snippet = bg.slice(start, start + 400);
  assert.ok(
    snippet.includes('origin: entry.origin'),
    'passkey_create MUST forward verified entry.origin (subdomain + port) to desktop backend'
  );
  assert.ok(
    snippet.includes('originHost: entry.originHost'),
    'passkey_create MUST keep forwarding originHost alongside origin'
  );
  // Verify validateOriginAndDomain preserves subdomain and non-default port in origin.
  const subPort = validateOriginAndDomain(
    'https://login.example.com:8443/signup',
    'https://login.example.com:8443/signup',
    'https://login.example.com:8443',
    'passkey'
  );
  assert.equal(subPort.ok, true);
  assert.equal(subPort.origin, 'https://login.example.com:8443');
  assert.equal(subPort.domain, 'login.example.com');
}

// The desktop owns the idle timer. Background reads must never look like the user's own actions,
// and the toolbar must look locked until the desktop has confirmed otherwise.
async function testLockedStateAndActivityReporting() {
  const read = (file) => fs.readFileSync(path.join(__dirname, '..', file), 'utf8');
  const manifest = JSON.parse(read('manifest.json'));
  assert.ok(!manifest.permissions.includes('alarms'));
  for (const icon of Object.values(manifest.action.default_icon)) {
    assert.match(icon, /^icons\/locked\d+\.png$/);
    assert.ok(fs.existsSync(path.join(__dirname, '..', icon)));
  }
  const bg = read('src/background.js');
  for (const [, icon] of bg.matchAll(/'(\/icons\/[^']+)'/g)) {
    assert.ok(fs.existsSync(path.join(__dirname, '..', icon)), icon);
  }
  for (const op of ['query_domain', 'check_capture', 'passkey_query', 'status']) {
    if (op !== 'status') assert.ok(!bg.includes(`callForUser('${op}'`), `${op} runs without the user`);
    assert.ok(bg.includes(`callBackend('${op}'`));
  }
  const poll = bg.slice(bg.indexOf('function watchDesktop()'), bg.indexOf('let unlocking'));
  assert.ok(poll.includes("callBackend('status')") && !poll.includes('active'));
  const unlock = bg.slice(bg.indexOf("case 'CONTENT_UNLOCK'"), bg.indexOf("case 'CONTENT_REQUEST_FILL'"));
  assert.ok(unlock.includes('user_gesture_required') && unlock.includes('tab_context_required'));
  // The desktop is the only place that accepts the master password.
  const popup = read('popup/popup.html');
  const locked = popup.slice(popup.indexOf('id="lockedView"'), popup.indexOf('id="welcomeDone"'));
  assert.deepEqual(locked.match(/<input[^>]*id="[^"]+"/g)?.map((tag) => tag.match(/id="([^"]+)"/)[1]), ['pairInput']);
  assert.ok(!locked.includes('type="password"'));
}

async function testPopupResolvedEndpointQuickCopyAndServerEditor() {
  const vm = await import('node:vm');
  const popupSrc = fs.readFileSync(path.join(__dirname, '../popup/popup.js'), 'utf8');
  const fnStart = popupSrc.indexOf('function buildQuickCopySnippet(creds)');
  const fnEnd = popupSrc.indexOf('\nfunction esc(s)', fnStart);
  assert.ok(fnStart >= 0 && fnEnd > fnStart, 'buildQuickCopySnippet must exist in popup.js');
  const ctx = vm.createContext({ t: (k) => k });
  vm.runInContext(popupSrc.slice(fnStart, fnEnd), ctx);

  const dbSnippet = ctx.buildQuickCopySnippet({
    itemKind: 'database',
    username: 'dba',
    password: 'secret',
    devMeta: { dbEngine: 'PostgreSQL', host: 'db.example:6432', port: '', databaseName: 'orders', sslMode: '' },
    resolvedEndpoint: { host: 'db.example', uriHost: 'db.example', port: '6432' }
  });
  assert.equal(dbSnippet, null);
  assert.equal(ctx.buildQuickCopySnippet({ itemKind: 'database', devMeta: { host: 'saaa' } }), null);

  const srvSnippet = ctx.buildQuickCopySnippet({
    itemKind: 'server',
    username: 'ops',
    password: '',
    devMeta: { host: 'srv.example:2222', port: '22', jumpHost: 'jump1.example\njump2.example' },
    resolvedEndpoint: { host: 'srv.example', uriHost: 'srv.example', port: '22', jumpHost: 'jump1.example',
      sshHint: 'ssh -J jump1.example ops@srv.example -p ••••' }
  });
  assert.equal(srvSnippet.hint, 'ssh -J jump1.example ops@srv.example -p ••••');
  assert.equal(srvSnippet.value, undefined);
  assert.equal(srvSnippet.sshCommand, true);

  // A pending desktop read must not overwrite a later click on the same item.
  const copied = [];
  let reply;
  const creds = { id: 'server' };
  const clipboard = vm.createContext({
    navigator: { clipboard: { writeText: async (value) => copied.push(value) } },
    sendBg: (request) => {
      assert.equal(request.itemId, creds.id);
      assert.equal(request.sshOnly, true);
      return new Promise(resolve => { reply = resolve; });
    },
    showToast() {}, t: key => key, detailItem: creds, appState: { locked: false }
  });
  vm.runInContext(popupSrc.slice(popupSrc.indexOf('let copySequence ='), popupSrc.indexOf('const welcome =')), clipboard);
  const pending = clipboard.copyQuickSnippet(creds, srvSnippet);
  await clipboard.copySecret('later host', 'Host');
  reply({ sshCommand: 'stale' });
  await pending;
  assert.deepEqual(copied, ['later host']);
  const latest = clipboard.copyQuickSnippet(creds, srvSnippet);
  reply({ sshCommand: 'ssh ops@srv.example -p 2222' });
  await latest;
  assert.deepEqual(copied, ['later host', 'ssh ops@srv.example -p 2222']);

  assert.equal(
    formatServerAddress(
      { host: 'srv.example:2222', port: '22' },
      { host: 'srv.example', uriHost: 'srv.example', port: '22' }
    ),
    'srv.example',
    'Chrome formatServerAddress must use core resolvedEndpoint so port 22 is not overwritten with 2222 (F1261)'
  );

  // Database editing still uses the resolved endpoint, even though the popup has no DSN shortcut.
  const srvEndpoint = {
    host: 'cluster.example', dbEngine: 'MongoDB', databaseName: 'Orders', dbScheme: 'mongodb+srv',
    dbAuthority: 'cluster.example', dbHostPrefix: 'mongodb+srv://', defaultDbPort: ''
  };
  const srvDb = ctx.buildQuickCopySnippet({
    itemKind: 'database', username: 'dba', password: 'secret',
    devMeta: { host: 'mongodb+srv://cluster.example' }, resolvedEndpoint: srvEndpoint
  });
  assert.equal(srvDb, null);
  assert.equal(formatDatabaseAddress({}, srvEndpoint), 'mongodb+srv://cluster.example/Orders');
  const rowsStart = popupSrc.indexOf('const buildMetaRows = () =>');
  const rowsEnd = popupSrc.indexOf('const renderDetailBody =', rowsStart);
  assert.ok(rowsStart >= 0 && rowsEnd > rowsStart);
  const rows = vm.runInNewContext(popupSrc.slice(rowsStart, rowsEnd) + '\nbuildMetaRows()', {
    kind: 'database', t: key => key, m: { host: 'mongodb+srv://cluster.example', port: '27018' },
    creds: { resolvedEndpoint: { ...srvEndpoint, port: '', databaseName: ' Orders ' } }
  });
  assert.equal(rows.find(row => row.label === 'dev.host')?.val, 'cluster.example');
  assert.equal(rows.find(row => row.label === 'dev.dbName')?.val, ' Orders ');
  assert.equal(rows.some(row => row.label === 'dev.port'), false);
  const invalidPort = { host: 'db.example', port: '', dbDisplayPort: '70000', dbEngine: 'MySQL' };
  const visible = vm.runInNewContext(popupSrc.slice(rowsStart, rowsEnd) + '\nbuildMetaRows()', {
    kind: 'database', t: key => key, m: {}, creds: { resolvedEndpoint: invalidPort }
  });
  assert.equal(visible.find(row => row.label === 'dev.port')?.val, '70000');
  assert.ok(!formatDatabaseAddress({}, invalidPort).includes('70000'));
  const dsnSnippet = ctx.buildQuickCopySnippet({
    itemKind: 'database',
    username: 'dba',
    password: 'secret',
    devMeta: { dbEngine: '', host: 'mysql://db.example/orders', port: '', databaseName: '', sslMode: '' },
    resolvedEndpoint: { host: 'db.example', uriHost: 'db.example', port: '', dbEngine: 'MySQL', databaseName: 'orders', defaultDbPort: '3306' }
  });
  assert.equal(dsnSnippet, null);
  assert.equal(
    formatDatabaseAddress(
      { host: 'mysql://db.example/orders', port: '', dbEngine: '', databaseName: '' },
      { host: 'db.example', uriHost: 'db.example', port: '', dbEngine: 'MySQL', databaseName: 'orders', defaultDbPort: '3306' }
    ),
    'db.example/orders',
    'Chrome formatDatabaseAddress must include core-resolved DSN databaseName (F1291)'
  );
}

await testPopupResolvedEndpointQuickCopyAndServerEditor();
await testBackgroundPasskeyCreateForwardsVerifiedOrigin();
await testLockedStateAndActivityReporting();
await testBusyPasskeyPrompt();
await testPopupOtpEditor();
await testPopupSecureNotePasswordAndProtectedUsername();
await testOriginSecurityAndPrimitives();
await testLocalEncryptedVaultZeroPlaintext();
await testLiveJsToRustNativeHostKfnm1Interop();
await testOtpParsingAndQrDecoderPrimitives();
await testChromeFiveLocaleParity();
await testWebAuthnPlainDataGateAndPolicy();
{
  const accounts = [
    { id: 'key', hasPassword: false, hasPasskey: true },
    { id: 'password', hasPassword: true, hasPasskey: false },
    { id: 'code', hasPassword: false, hasTotp: true },
    { id: 'mixed', hasPassword: true, hasPasskey: true, hasTotp: true }
  ];
  assert.deepEqual(accountsForFill(accounts, false).map(a => a.id), ['password', 'mixed']);
  assert.deepEqual(accountsForFill(accounts, true).map(a => a.id), ['code', 'mixed']);
  assert.equal(accountsForFill([{ id: 'legacy' }], false).length, 1);
}

{
  const release = JSON.parse(fs.readFileSync(new URL('../manifest.json', import.meta.url)));
  assert.equal(release.version_name, undefined, 'version_name marks a debug build');
  assert.deepEqual(desktopEndpoints(release), { host: 'app.keyfold.native_host', local: 'ws://127.0.0.1:42851/' });
  assert.deepEqual(desktopEndpoints({ ...release, version_name: release.version + '-debug' }),
    { host: 'app.keyfold.debug.native_host', local: 'ws://127.0.0.1:42852/' });
}

console.log('ALL_CHROME_EXTENSION_SECURITY_TESTS_PASSED');
