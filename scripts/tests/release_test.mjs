import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { manifestPayload, releaseNumbers, sparkleKey } from '../release.mjs';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const read = file => fs.readFileSync(path.join(ROOT, file), 'utf8');

test('each release has a higher number than the ones before it', () => {
  const builds = [
    'v0.1.0-alpha.1', 'v0.1.0-beta.3', 'v0.1.0-beta.10', 'v0.1.0-rc.1', 'v0.1.0', 'v0.1.1-alpha.1',
    'v0.1.1', 'v0.2.0-beta.1', 'v0.2.0', 'v1.0.0-rc.199', 'v1.0.0', 'v209.99.99',
  ].map(tag => releaseNumbers(tag).buildNumber);
  assert.deepEqual(builds, [...new Set(builds)].sort((a, b) => a - b));
  assert.ok(builds.at(-1) <= 2_100_000_000, 'Android refuses higher version codes');
  // v0.1.0-beta.1 and beta.2 used the workflow run number: at most 10049 on Android and 0099 on DSM.
  assert.ok(releaseNumbers('v0.1.0-beta.3').buildNumber > 10_049);
  assert.equal(releaseNumbers('v0.1.0-beta.3').spkVersion, '0.1.0-0203');
});

test('refuses tags that installed copies cannot compare', () => {
  for (const tag of [
    '', 'main', '0.1.0', 'v0.1', 'v01.0.0', 'v1.2.3.4', 'v1.2.3-beta', 'v1.2.3-beta.0', 'v1.2.3-beta.200',
    'v1.2.3-preview.1', 'v1.100.0', 'v210.0.0',
  ]) assert.throws(() => releaseNumbers(tag), /Release tag/, tag);
});

test('the Mac app trusts the same signing key as the other clients', () => {
  const { ed25519 } = JSON.parse(read('core/update/public-keys.json'));
  const plist = read('apps/apple/KeyfoldMac/App/Info.plist').replace(/\s+/g, '');
  assert.ok(plist.includes(`<key>SUPublicEDKey</key><string>${ed25519}</string>`));
});

test('the manifest describes the installers of a release', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kf-release-'));
  t.after(() => fs.rmSync(dir, { recursive: true }));
  const files = {
    'windows-x64': 'Keyfold-Windows-x64.exe',
    'macos-arm64': 'Keyfold-1.2.3-beta.4-macOS-arm64.dmg',
    android: 'Keyfold-1.2.3-beta.4-Android.apk',
    'synology-x86_64': 'keyfold-sync-1.2.3-0204-x86_64.spk',
    'synology-armv8': 'keyfold-sync-1.2.3-0204-armv8.spk',
  };
  for (const name of Object.values(files)) fs.writeFileSync(path.join(dir, name), `content of ${name}`);
  const seed = '11'.repeat(32);
  const payload = manifestPayload({ tag: 'v1.2.3-beta.4', repo: 'example/keyfold', dir, seed });

  assert.equal(payload.version, '1.2.3-beta.4');
  assert.equal(payload.build, 10_203_204);
  assert.deepEqual(Object.keys(payload.assets), Object.keys(files));
  for (const [target, name] of Object.entries(files)) {
    const content = fs.readFileSync(path.join(dir, name));
    const asset = payload.assets[target];
    assert.equal(asset.url, `https://github.com/example/keyfold/releases/download/v1.2.3-beta.4/${name}`);
    assert.equal(asset.sha256, crypto.createHash('sha256').update(content).digest('hex'));
    assert.equal(asset.size, content.length);
  }

  // Sparkle checks one signature over the text before the comment, and one over the download.
  const mac = payload.assets['macos-arm64'];
  const [feed, signatures] = mac.appcast.split('<!-- sparkle-signatures:');
  const verified = (data, signature) =>
    crypto.verify(null, data, crypto.createPublicKey(sparkleKey(seed)), Buffer.from(signature, 'base64'));
  assert.ok(verified(Buffer.from(feed), /edSignature: (\S+)/.exec(signatures)[1]));
  assert.equal(Number(/length: (\d+)/.exec(signatures)[1]), Buffer.byteLength(feed));
  const [, url, length, signature] = /<enclosure url="(.+?)" length="(\d+)".+?edSignature="(.+?)"/.exec(feed);
  assert.equal(url, mac.url);
  assert.equal(Number(length), mac.size);
  assert.ok(verified(fs.readFileSync(path.join(dir, files['macos-arm64'])), signature));
  assert.match(feed, /<sparkle:version>10203204</);
});
