/**
 * Real Cross-Language E2E Interoperability & Security Test Suite for Keyfold Chrome Extension:
 *   Chrome Web Crypto JS (`kfnm1.js`, `security.js`, `local_vault.js`)
 *     <== Native Messaging 4-byte LE stdio + ECDH P-256 + HKDF-SHA-256 + AES-256-GCM ==>
 *   Compiled Rust `core/target/release/keyfold-native-host` (`keyfold-crypto` + `keyfold-sync`)
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { Kfnm1TunnelClient } from '../src/shared/kfnm1.js';
import { LocalEncryptedVault } from '../src/shared/local_vault.js';
import {
  computeWebCryptoTotp,
  generateWebCryptoPassword,
  validateOriginAndDomain
} from '../src/shared/security.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../../../..');
const nativeHostBin = path.join(repoRoot, 'core/target/release/keyfold-native-host');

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
  console.log('✓ [1/3] Origin isolation, homograph defense, TOTP RFC 6238 & CSPRNG passed');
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

  // Inspect raw persisted storage: ZERO plaintext allowed!
  const dumped = JSON.stringify(Object.fromEntries(mem.entries()));
  assert.equal(dumped.includes('LocalOnlySecret!8899'), false, 'Password leaked in chrome.storage!');
  assert.equal(dumped.includes('local_alice@example.com'), false, 'Username leaked in chrome.storage!');
  assert.equal(dumped.includes('JBSWY3DPEHPK3PXP'), false, 'TOTP leaked in chrome.storage!');

  // Lock -> wrong password rejected -> right password restores
  vault.lock();
  await assert.rejects(() => vault.unlock({ masterPassword: 'wrong' }), /auth_failed/);
  const ul = await vault.unlock({ masterPassword: 'local-master-pw-2026' });
  assert.equal(ul.itemCount, 1);

  const creds = await vault.getCredentials(saved.item.id, 'github.com');
  assert.equal(creds.password, 'LocalOnlySecret!8899');
  assert.equal(creds.totpCode.length, 6);
  await assert.rejects(() => vault.getCredentials(saved.item.id, 'evil.com'), /domain_mismatch_blocked/);
  console.log('✓ [2/3] Standalone zero-plaintext Web Crypto vault passed');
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

    // 8. Rust CSPRNG password generation via encrypted tunnel
    const gen = await client.call('generate_password', { mode: 'passphrase', wordCount: 4 });
    assert.equal(gen.password.split('-').length, 5);

    console.log(`✓ [3/3] Live Chrome Web Crypto JS <-> Rust Native Host KFNM1 interop passed (SAS ${hs.sasCode})`);
  } finally {
    child.stdin.end();
    child.kill();
    fs.rmSync(tmpVaultDir, { recursive: true, force: true });
  }
}

await testOriginSecurityAndPrimitives();
await testLocalEncryptedVaultZeroPlaintext();
await testLiveJsToRustNativeHostKfnm1Interop();
console.log('ALL_CHROME_EXTENSION_SECURITY_TESTS_PASSED');
