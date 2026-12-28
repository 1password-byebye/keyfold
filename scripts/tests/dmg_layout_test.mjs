import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { WINDOW, aliasRecord, dsStore } from '../dmg-layout.mjs';

test('Finder finds every record of the window layout', () => {
  const app = ['Keyfold.app', 'Iloc', 'blob', Buffer.from('position')];
  const folder = ['Applications', 'Iloc', 'blob', Buffer.from('another position')];
  const style = ['.', 'vstl', 'type', Buffer.from('icnv')];
  const bounds = ['.', 'bwsp', 'blob', Buffer.from('size')];
  const store = dsStore([app, style, folder, bounds]).subarray(4);

  assert.equal(store.toString('latin1', 0, 4), 'Bud1');
  assert.equal(store.readUInt32BE(4), store.readUInt32BE(12), 'Finder refuses a file whose two copies differ');
  const list = store.subarray(store.readUInt32BE(4));
  const blocks = Array.from({ length: list.readUInt32BE(0) }, (_, i) => {
    const address = list.readUInt32BE(8 + 4 * i);
    return { start: address - (address & 31), size: 2 ** (address & 31) };
  });

  // After room for 256 blocks: the number of trees, the name of the only one and its block.
  assert.equal(list.toString('latin1', 1036, 1041), '\x04DSDB');
  const tree = store.subarray(blocks[list.readUInt32BE(1041)].start);
  const page = store.subarray(blocks[tree.readUInt32BE(0)].start);
  const records = [];
  let at = 8;
  const take = size => page.subarray(at, at += size);
  for (let count = page.readUInt32BE(4); count > 0; count--) {
    const name = Buffer.from(take(2 * take(4).readUInt32BE())).swap16().toString('utf16le');
    const [code, type] = [take(4).toString(), take(4).toString()];
    records.push([name, code, type, Buffer.from(take(type === 'blob' ? take(4).readUInt32BE() : 4))]);
  }
  assert.deepEqual(records, [bounds, style, folder, app], 'sorted by name, then by code');
  assert.equal(tree.readUInt32BE(8), records.length);

  // Header, blocks and free space fill the two gigabytes that Finder manages, without overlapping.
  const areas = [{ start: 0, size: 32 }, ...blocks];
  at = 1045;
  for (let power = 0; power < 32; power++) {
    const starts = Array.from({ length: list.readUInt32BE(at) }, (_, i) => list.readUInt32BE(at + 4 + 4 * i));
    areas.push(...starts.map(start => ({ start, size: 2 ** power })));
    at += 4 + 4 * starts.length;
  }
  const end = areas.sort((a, b) => a.start - b.start).reduce((expected, { start, size }) => {
    assert.equal(start, expected);
    return start + size;
  }, 0);
  assert.equal(end, 2 ** 31);
});

test('the alias leads to the picture on the volume', () => {
  const created = new Date('2026-01-02T03:04:05Z');
  const alias = aliasRecord({ volume: 'Keyfold', created, folderId: 17, fileId: 18, fileCreated: created });
  assert.equal(alias.readUInt16BE(4), alias.length);
  for (const part of ['/Volumes/Keyfold', '/.background/background.tiff']) assert.ok(alias.includes(part), part);
});

test('the pictures are as large as the window', () => {
  for (const [name, scale] of [['background.png', 1], ['background@2x.png', 2]]) {
    const png = fs.readFileSync(new URL(`../../deploy/macos/${name}`, import.meta.url));
    const size = { width: png.readUInt32BE(16), height: png.readUInt32BE(20) };
    assert.deepEqual(size, { width: WINDOW.width * scale, height: WINDOW.height * scale }, name);
  }
});
