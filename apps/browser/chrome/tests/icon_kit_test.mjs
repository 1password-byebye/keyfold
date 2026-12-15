// Icon kit shared by the popup and the content script. No build or browser needed:
//   node apps/browser/chrome/tests/icon_kit_test.mjs
// Checks that both copies are identical and that monogram tones match the iOS app
// (KeyfoldMonogramTone.stable in apps/apple/Sources/KeyfoldUI/PlatformLogos.swift).
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const chrome = path.resolve(import.meta.dirname, '..');
function kitOf(file) {
  const source = fs.readFileSync(path.join(chrome, file), 'utf8');
  const match = source.match(/^[ \t]*\/\/ Keyfold icon kit\.[\s\S]*?^[ \t]*\/\/ End icon kit$/m);
  assert(match, `${file}: icon kit markers missing`);
  return match[0].split('\n').map((line) => line.trim()).join('\n');
}
const kit = kitOf('popup/popup.js');
assert.equal(kitOf('src/content.js'), kit, 'popup.js and content.js carry different icon kits');

const { KF_TONES, KF_GLYPHS, kfToneIndex, kfInitial, kfEmblem, kfIcon } = new Function(
  `${kit}\nreturn { KF_TONES, KF_GLYPHS, kfToneIndex, kfInitial, kfEmblem, kfIcon };`)();

const tone = (seed) => KF_TONES[kfToneIndex(seed)];
for (const [seed, expected] of Object.entries({
  Stripe: 'violet', 哔哩哔哩: 'amber', Linear: 'rose', 12306: 'teal',
  招商银行: 'violet', 知乎: 'rose', 淘宝: 'rose', Vercel: 'rose'
})) {
  assert.equal(tone(seed), expected, seed);
}
assert.equal(tone('STRIPE'), tone('stripe'), 'hash is case-insensitive');
assert.equal(tone('𝔸'), KF_TONES[((7 * 31 + 0x1d538) >>> 0) % 6], 'hash walks code points, not UTF-16 units');

assert.equal(kfInitial('  stripe'), 'S');
assert.equal(kfInitial('招商银行'), '招');
assert.equal(kfInitial('(12306)'), '1');
assert.equal(kfInitial('·—·'), null);

const emblem = (item) => kfEmblem(item);
assert.match(emblem({ title: 'GitHub', domain: 'github.com' }), /data-mark="github"/);
assert.match(emblem({ title: 'Mail', domain: 'mail.google.com' }), /data-mark="google"/);
assert.match(emblem({ title: 'Gmail', domain: 'gmail.com' }), /data-mark="google"/);
assert.match(emblem({ title: 'Notion', domain: 'www.notion.so' }), /data-mark="notion"/);
assert.match(emblem({ title: 'Outlook', domain: 'login.live.com' }), /data-mark="microsoft"/);
assert.match(emblem({ title: 'Stripe', domain: 'dashboard.stripe.com' }), /data-tone="violet"[^>]*>S</);
assert.match(emblem({ title: '招商银行', domain: 'cmbchina.com' }), /data-tone="violet"[^>]*>招</);
assert.match(emblem({ title: '', domain: 'vercel.com' }), /data-tone="[a-z]+"[^>]*>V</, 'falls back to the domain');
assert.equal(emblem({ title: '', domain: 'vercel.com' }), emblem({ title: 'vercel.com', domain: 'x.test' }));
assert.equal(emblem({ title: 'Home NAS', domain: 'nas.home.arpa' }), kfEmblem({ itemKind: 'login', domain: 'x.arpa' }));
assert(emblem({ domain: 'diskstation.synology.me' }).includes(KF_GLYPHS.rack));
assert(emblem({ title: 'Okta', domain: 'sso.example.com' }).includes(KF_GLYPHS.briefcase));
assert(emblem({ title: '—', domain: '' }).includes(KF_GLYPHS.globe));
for (const [itemKind, glyph] of [['apiCredential', 'keyH'], ['server', 'terminal'], ['database', 'cylinder'], ['secureNote', 'doc']]) {
  const html = emblem({ title: 'GitHub', domain: 'github.com', itemKind });
  assert(html.includes(KF_GLYPHS[glyph]) && html.includes('kf-emblem symbol'), itemKind);
}
for (const name of Object.keys(KF_GLYPHS)) {
  assert.match(kfIcon(name), /^<svg class="kf-glyph"[^>]*stroke-width="1\.8"[^>]*aria-hidden="true">.+<\/svg>$/, name);
}
console.log('icon kit: OK');
