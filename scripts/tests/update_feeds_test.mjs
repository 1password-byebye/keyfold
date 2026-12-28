import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { updateFeeds } from '../update-feeds.mjs';

const read = file => fs.readFileSync(new URL(`../../${file}`, import.meta.url), 'utf8');

/** A release as GitHub lists it, together with the text of its manifest. */
function release(tag, { version = tag.slice(1), asset = 'update.json' } = {}) {
  const spk = arch => ({
    url: `https://example.com/${tag}/${arch}.spk`, sha256: `sha256 ${arch}`, md5: `md5 ${arch}`, size: 5, spkVersion: `spk ${version}`,
  });
  const payload = {
    version,
    assets: { 'macos-arm64': { appcast: `<${version}>` }, 'synology-x86_64': spk('x86_64'), 'synology-armv8': spk('armv8') },
  };
  const manifest = JSON.stringify({ payload: JSON.stringify(payload), p256: 'signature' });
  return { tag_name: tag, assets: [{ name: asset }], manifest };
}

const feeds = releases => updateFeeds(releases, 'https://example.github.io/keyfold/', async (_asset, { manifest }) => manifest);
const versions = files => ['preview', 'stable'].map(channel => files[`update/${channel}.xml`]);

test('each channel gets its newest version, whatever was published last', async () => {
  const old = ['v0.1.1', 'v0.2.0-beta.2', 'v0.2.0-beta.10', 'v0.1.0', 'v0.1.0-beta.1'].map(tag => release(tag));
  const files = await feeds(old);
  assert.deepEqual(versions(files), ['<0.2.0-beta.10>', '<0.1.1>']);
  // The signature covers the text, so it has to stay as it is.
  assert.equal(files['update/preview.json'], old[2].manifest);

  assert.deepEqual(versions(await feeds([...old, release('v0.2.0')])), ['<0.2.0>', '<0.2.0>']);
});

test('a channel without a release gets no files', async () => {
  const withoutManifest = release('v0.1.0', { asset: 'SHA256SUMS.txt' });
  assert.deepEqual(await feeds([withoutManifest]), {});
  assert.deepEqual(Object.keys(await feeds([withoutManifest, release('v0.1.0-beta.3')])), [
    'update/preview.json', 'update/preview.xml', 'synology/preview/x86_64.json', 'synology/preview/armv8.json',
  ]);
});

test('a manifest that cannot be used is an error', async () => {
  await assert.rejects(feeds([release('v0.2.0', { version: '0.1.0' })]), /v0\.2\.0 is for version 0\.1\.0/);
  await assert.rejects(feeds([{ ...release('v0.2.0'), manifest: '<!DOCTYPE html>' }]), SyntaxError);
  await assert.rejects(updateFeeds([release('v0.2.0')], '', async () => { throw new Error('GitHub returned 502'); }), /502/);
});

test('Package Center gets the package and its checksums', async () => {
  const files = await feeds([release('v0.1.0')]);
  const { packages: [entry] } = JSON.parse(files['synology/stable/armv8.json']);
  assert.equal(entry.package, 'keyfold-sync');
  assert.equal(entry.dname, 'Keyfold Sync');
  assert.equal(entry.version, 'spk 0.1.0');
  assert.equal(entry.link, 'https://example.com/v0.1.0/armv8.spk');
  assert.deepEqual([entry.md5, entry.sha256, entry.size], ['md5 armv8', 'sha256 armv8', 5]);
  // Skipping the wizard would leave the console password unset.
  assert.deepEqual([entry.qinst, entry.qupgrade, entry.qstart], [false, false, false]);
});

test('the console and the Mac app ask for files that are published', async () => {
  const files = await feeds([release('v0.1.0')]);
  const console_ = read('server/syncd/web/console.js');
  assert.ok(console_.includes('${SITE}update/${channel}.json'));
  assert.ok(console_.includes('${SITE}synology/${updateChannel()}/${overview.package}.json'));
  for (const name of ['update/stable.json', 'update/stable.xml', 'synology/stable/x86_64.json']) assert.ok(name in files, name);
});
