/**
 * Keyfold Chrome Extension Popup Controller (Indigo 21).
 */

import {
  formatDatabaseAddress,
  formatServerAddress,
  normalizeDomainsLossy,
  databaseEditorMeta,
  suggestPlatformName
} from '../src/shared/security.js';
import { decodeQrFromImageBlob } from '../src/shared/qr_decoder.js';
import { getActiveLocale, initI18n, onLocaleChange, t } from '../src/shared/i18n.js';

const $ = (id) => document.getElementById(id);

// Keyfold icon kit. Keep identical in popup/popup.js and src/content.js; tests/icon_kit_test.mjs
// compares them. Content scripts cannot import modules, and the Windows desktop embeds a fixed
// list of extension files, so each context carries its own copy.

// Outline glyphs: 24×24, stroke 1.8, round caps and joins, one color (currentColor).
// Same drawings as Windows icons.js and Android KeyfoldIcons.kt.
const KF_GLYPHS = {
  key: '<circle cx="8.25" cy="15.75" r="4.6"/><path d="M11.5 12.5 19.5 4.5M16.75 7.25l2.75 2.75M13.75 10.25l2.25 2.25"/>',
  keyH: '<circle cx="7.5" cy="12" r="4.1"/><path d="M11.6 12h8.9v3M17.25 12v2.25"/>',
  terminal: '<rect x="3" y="4.5" width="18" height="15" rx="2.75"/><path d="M7.5 9.5 10.25 12 7.5 14.5M12.75 14.5h3.75"/>',
  cylinder: '<ellipse cx="12" cy="6.25" rx="7" ry="2.75"/><path d="M5 6.25v11.5c0 1.52 3.13 2.75 7 2.75s7-1.23 7-2.75V6.25M5 12c0 1.52 3.13 2.75 7 2.75s7-1.23 7-2.75"/>',
  doc: '<path d="M13.75 3H7.5A2.5 2.5 0 0 0 5 5.5v13A2.5 2.5 0 0 0 7.5 21h9a2.5 2.5 0 0 0 2.5-2.5V8.25zM13.75 3v3.75a1.5 1.5 0 0 0 1.5 1.5H19"/><path d="M8.75 12.75h6.5M8.75 16.25h4"/>',
  rack: '<rect x="3.5" y="4" width="17" height="7" rx="2.25"/><rect x="3.5" y="13" width="17" height="7" rx="2.25"/><circle cx="7.25" cy="7.5" r="1.15" fill="currentColor" stroke="none"/><circle cx="7.25" cy="16.5" r="1.15" fill="currentColor" stroke="none"/><path d="M11 7.5h5.75M11 16.5h5.75"/>',
  briefcase: '<rect x="3" y="7.25" width="18" height="13" rx="2.75"/><path d="M8.75 7.25v-1.5A1.75 1.75 0 0 1 10.5 4h3a1.75 1.75 0 0 1 1.75 1.75v1.5M3 13h18"/>',
  globe: '<circle cx="12" cy="12" r="8.75"/><ellipse cx="12" cy="12" rx="3.6" ry="8.75"/><path d="M3.25 12h17.5"/>',
  dice: '<rect x="3.75" y="3.75" width="16.5" height="16.5" rx="3.75"/><circle cx="8.4" cy="8.4" r="1.25" fill="currentColor" stroke="none"/><circle cx="15.6" cy="8.4" r="1.25" fill="currentColor" stroke="none"/><circle cx="12" cy="12" r="1.25" fill="currentColor" stroke="none"/><circle cx="8.4" cy="15.6" r="1.25" fill="currentColor" stroke="none"/><circle cx="15.6" cy="15.6" r="1.25" fill="currentColor" stroke="none"/>',
  shieldCheck: '<path d="M12 3 19.25 5.9v5.35c0 4.5-3 8.1-7.25 9.75-4.25-1.65-7.25-5.25-7.25-9.75V5.9z"/><path d="M8.75 12.1 11 14.35l4.25-4.5"/>',
  lockShield: '<path d="M12 3 19.25 5.9v5.35c0 4.5-3 8.1-7.25 9.75-4.25-1.65-7.25-5.25-7.25-9.75V5.9z"/><circle cx="12" cy="10.6" r="1.65" fill="currentColor" stroke="none"/><path d="M12 11.5v3.25"/>',
  lock: '<rect x="4.75" y="10.5" width="14.5" height="10.25" rx="2.75"/><path d="M8.25 10.5V7.75a3.75 3.75 0 0 1 7.5 0v2.75"/>',
  copy: '<rect x="8.75" y="8.75" width="12.25" height="12.25" rx="2.75"/><path d="M15.25 8.75v-3A2.75 2.75 0 0 0 12.5 3H5.75A2.75 2.75 0 0 0 3 5.75v6.75a2.75 2.75 0 0 0 2.75 2.75h3"/>',
  timer: '<circle cx="12" cy="13.25" r="7.5"/><path d="M10 2.75h4M12 2.75v3M12 13.25V9.5"/>',
  clipboard: '<path d="M8.75 4.75h-1.5A2.25 2.25 0 0 0 5 7v11.75A2.25 2.25 0 0 0 7.25 21h9.5A2.25 2.25 0 0 0 19 18.75V7a2.25 2.25 0 0 0-2.25-2.25h-1.5"/><rect x="8.75" y="3" width="6.5" height="3.5" rx="1.25"/><path d="M8.75 11.75h6.5M8.75 15.5h4"/>',
  qr: '<path d="M3.5 8V6.25A2.75 2.75 0 0 1 6.25 3.5H8M16 3.5h1.75a2.75 2.75 0 0 1 2.75 2.75V8M20.5 16v1.75a2.75 2.75 0 0 1-2.75 2.75H16M8 20.5H6.25a2.75 2.75 0 0 1-2.75-2.75V16"/><rect x="7.25" y="7.25" width="3.75" height="3.75" rx="1" fill="currentColor" stroke="none"/><rect x="13" y="7.25" width="3.75" height="3.75" rx="1" fill="currentColor" stroke="none"/><rect x="7.25" y="13" width="3.75" height="3.75" rx="1" fill="currentColor" stroke="none"/><rect x="13" y="13" width="1.75" height="1.75" rx="0.5" fill="currentColor" stroke="none"/><rect x="15" y="15" width="1.75" height="1.75" rx="0.5" fill="currentColor" stroke="none"/>',
  photo: '<rect x="3" y="4.5" width="18" height="15" rx="2.75"/><circle cx="8.75" cy="9.5" r="1.75"/><path d="M20.75 15.5l-4.4-4.15a1.25 1.25 0 0 0-1.7 0L6.75 19.25"/>',
  translate: '<path d="M3.5 5.5h9M8 3.5v2M10.75 5.5c-.7 3.7-3 6.55-6.25 8.25M5.75 8.75c1.1 1.75 2.65 3.15 4.6 4.15M12.25 20.5l3.75-9 3.75 9M13.5 17.5h5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  x: '<path d="M6.5 6.5l11 11M17.5 6.5l-11 11"/>',
  chevronLeft: '<path d="M15 5.75 8.75 12 15 18.25"/>',
  chevronDown: '<path d="M5.75 9 12 15.25 18.25 9"/>'
};

function kfIcon(name, size = 18) {
  return `<svg class="kf-glyph" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor"`
    + ` stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${KF_GLYPHS[name]}</svg>`;
}

// Single-color platform marks. Path data: Simple Icons (simpleicons.org, CC0-1.0), 24×24.
// Trademarks belong to their owners. Never load remote favicons.
const KF_BRANDS = [
  ['github', ['github.com'], 'M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12'],
  ['google', ['google.com', 'gmail.com'], 'M12.48 10.92v3.28h7.84c-.24 1.84-.853 3.187-1.787 4.133-1.147 1.147-2.933 2.4-6.053 2.4-4.827 0-8.6-3.893-8.6-8.72s3.773-8.72 8.6-8.72c2.6 0 4.507 1.027 5.907 2.347l2.307-2.307C18.747 1.44 16.133 0 12.48 0 5.867 0 .307 5.387.307 12s5.56 12 12.173 12c3.573 0 6.267-1.173 8.373-3.36 2.16-2.16 2.84-5.213 2.84-7.667 0-.76-.053-1.467-.173-2.053H12.48z'],
  ['apple', ['apple.com', 'icloud.com'], 'M12.152 6.896c-.948 0-2.415-1.078-3.96-1.04-2.04.027-3.91 1.183-4.961 3.014-2.117 3.675-.546 9.103 1.519 12.09 1.013 1.454 2.208 3.09 3.792 3.039 1.52-.065 2.09-.987 3.935-.987 1.831 0 2.35.987 3.96.948 1.637-.026 2.676-1.48 3.676-2.948 1.156-1.688 1.636-3.325 1.662-3.415-.039-.013-3.182-1.221-3.22-4.857-.026-3.04 2.48-4.494 2.597-4.559-1.429-2.09-3.623-2.324-4.39-2.376-2-.156-3.675 1.09-4.61 1.09zM15.53 3.83c.843-1.012 1.4-2.427 1.245-3.83-1.207.052-2.662.805-3.532 1.818-.78.896-1.454 2.338-1.273 3.714 1.338.104 2.715-.688 3.559-1.701'],
  ['figma', ['figma.com'], 'M15.852 8.981h-4.588V0h4.588c2.476 0 4.49 2.014 4.49 4.49s-2.014 4.491-4.49 4.491zM12.735 7.51h3.117c1.665 0 3.019-1.355 3.019-3.019s-1.355-3.019-3.019-3.019h-3.117V7.51zm0 1.471H8.148c-2.476 0-4.49-2.014-4.49-4.49S5.672 0 8.148 0h4.588v8.981zm-4.587-7.51c-1.665 0-3.019 1.355-3.019 3.019s1.354 3.02 3.019 3.02h3.117V1.471H8.148zm4.587 15.019H8.148c-2.476 0-4.49-2.014-4.49-4.49s2.014-4.49 4.49-4.49h4.588v8.98zM8.148 8.981c-1.665 0-3.019 1.355-3.019 3.019s1.355 3.019 3.019 3.019h3.117V8.981H8.148zM8.172 24c-2.489 0-4.515-2.014-4.515-4.49s2.014-4.49 4.49-4.49h4.588v4.441c0 2.503-2.047 4.539-4.563 4.539zm-.024-7.51a3.023 3.023 0 0 0-3.019 3.019c0 1.665 1.365 3.019 3.044 3.019 1.705 0 3.093-1.376 3.093-3.068v-2.97H8.148zm7.704 0h-.098c-2.476 0-4.49-2.014-4.49-4.49s2.014-4.49 4.49-4.49h.098c2.476 0 4.49 2.014 4.49 4.49s-2.014 4.49-4.49 4.49zm-.097-7.509c-1.665 0-3.019 1.355-3.019 3.019s1.355 3.019 3.019 3.019h.098c1.665 0 3.019-1.355 3.019-3.019s-1.355-3.019-3.019-3.019h-.098z'],
  ['dropbox', ['dropbox.com'], 'M6 1.807L0 5.629l6 3.822 6.001-3.822L6 1.807zM18 1.807l-6 3.822 6 3.822 6-3.822-6-3.822zM0 13.274l6 3.822 6.001-3.822L6 9.452l-6 3.822zM18 9.452l-6 3.822 6 3.822 6-3.822-6-3.822zM6 18.371l6.001 3.822 6-3.822-6-3.822L6 18.371z'],
  ['notion', ['notion.so', 'notion.com'], 'M4.459 4.208c.746.606 1.026.56 2.428.466l13.215-.793c.28 0 .047-.28-.046-.326L17.86 1.968c-.42-.326-.981-.7-2.055-.607L3.01 2.295c-.466.046-.56.28-.374.466zm.793 3.08v13.904c0 .747.373 1.027 1.214.98l14.523-.84c.841-.046.935-.56.935-1.167V6.354c0-.606-.233-.933-.748-.887l-15.177.887c-.56.047-.747.327-.747.933zm14.337.745c.093.42 0 .84-.42.888l-.7.14v10.264c-.608.327-1.168.514-1.635.514-.748 0-.935-.234-1.495-.933l-4.577-7.186v6.952L12.21 19s0 .84-1.168.84l-3.222.186c-.093-.186 0-.653.327-.746l.84-.233V9.854L7.822 9.76c-.094-.42.14-1.026.793-1.073l3.456-.233 4.764 7.279v-6.44l-1.215-.139c-.093-.514.28-.887.747-.933zM1.936 1.035l13.31-.98c1.634-.14 2.055-.047 3.082.7l4.249 2.986c.7.513.934.653.934 1.213v16.378c0 1.026-.373 1.634-1.68 1.726l-15.458.934c-.98.047-1.448-.093-1.962-.747l-3.129-4.06c-.56-.747-.793-1.306-.793-1.96V2.667c0-.839.374-1.54 1.447-1.632z'],
  ['cloudflare', ['cloudflare.com'], 'M16.5088 16.8447c.1475-.5068.0908-.9707-.1553-1.3154-.2246-.3164-.6045-.499-1.0615-.5205l-8.6592-.1123a.1559.1559 0 0 1-.1333-.0713c-.0283-.042-.0351-.0986-.021-.1553.0278-.084.1123-.1484.2036-.1562l8.7359-.1123c1.0351-.0489 2.1601-.8868 2.5537-1.9136l.499-1.3013c.0215-.0561.0293-.1128.0147-.168-.5625-2.5463-2.835-4.4453-5.5499-4.4453-2.5039 0-4.6284 1.6177-5.3876 3.8614-.4927-.3658-1.1187-.5625-1.794-.499-1.2026.119-2.1665 1.083-2.2861 2.2856-.0283.31-.0069.6128.0635.894C1.5683 13.171 0 14.7754 0 16.752c0 .1748.0142.3515.0352.5273.0141.083.0844.1475.1689.1475h15.9814c.0909 0 .1758-.0645.2032-.1553l.12-.4268zm2.7568-5.5634c-.0771 0-.1611 0-.2383.0112-.0566 0-.1054.0415-.127.0976l-.3378 1.1744c-.1475.5068-.0918.9707.1543 1.3164.2256.3164.6055.498 1.0625.5195l1.8437.1133c.0557 0 .1055.0263.1329.0703.0283.043.0351.1074.0214.1562-.0283.084-.1132.1485-.204.1553l-1.921.1123c-1.041.0488-2.1582.8867-2.5527 1.914l-.1406.3585c-.0283.0713.0215.1416.0986.1416h6.5977c.0771 0 .1474-.0489.169-.126.1122-.4082.1757-.837.1757-1.2803 0-2.6025-2.125-4.727-4.7344-4.727']
];

// Monogram tones, in the order every platform uses.
const KF_TONES = ['cobalt', 'teal', 'violet', 'amber', 'rose', 'slate'];

// Same stable hash as KeyfoldMonogramTone.stable on iOS: h = h * 31 + code point (mod 2^32), from 7.
function kfToneIndex(seed) {
  let h = 7;
  for (const ch of String(seed).toLowerCase()) h = (Math.imul(h, 31) + ch.codePointAt(0)) >>> 0;
  return h % KF_TONES.length;
}

// First letter or digit, uppercased; CJK stays as-is.
function kfInitial(text) {
  for (const { segment } of new Intl.Segmenter().segment(String(text).trim())) {
    if (/^[\p{Alphabetic}\p{N}]/u.test(segment)) return segment.toUpperCase();
  }
  return null;
}

// Item emblem, as PlatformLogoView on iOS. Decorative: the row text carries the name.
function kfEmblem({ title = '', domain = '', itemKind = 'login' } = {}) {
  const host = String(domain || '').toLowerCase();
  const tile = (variant, attr, body) => `<span class="kf-emblem ${variant}"${attr} aria-hidden="true">${body}</span>`;
  const symbol = (name) => tile('symbol', '', kfIcon(name));
  const kind = { apiCredential: 'keyH', server: 'terminal', database: 'cylinder', secureNote: 'doc' }[itemKind];
  if (kind) return symbol(kind);
  const brand = KF_BRANDS.find(([, hosts]) => hosts.some((h) => host.includes(h)));
  if (brand) {
    return tile('mark', ` data-mark="${brand[0]}"`,
      `<svg class="kf-mark" viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" d="${brand[2]}"/></svg>`);
  }
  if (['microsoft', 'live.com', 'office.com'].some((h) => host.includes(h))) {
    return tile('mark', ' data-mark="microsoft"', '<span class="kf-ms"><span></span><span></span><span></span><span></span></span>');
  }
  if (host.includes('nas.') || host.endsWith('.arpa') || host.includes('synology')) return symbol('rack');
  if (host.includes('corp.') || host.includes('sso.')) return symbol('briefcase');
  const seed = String(title || '') || host;
  const initial = kfInitial(seed);
  return initial ? tile('mono', ` data-tone="${KF_TONES[kfToneIndex(seed)]}"`, initial) : symbol('globe');
}

// Needs --tint, --brand, --tray, --sub, --ink, --line and --logo-tile from the host page.
const KF_KIT_CSS = `
  .kf-emblem {
    --kf-s: 34px;
    box-sizing: border-box; flex: none; display: inline-grid; place-items: center;
    width: var(--kf-s); height: var(--kf-s); border-radius: calc(var(--kf-s) * .295);
    background: var(--tint); color: var(--brand); user-select: none; letter-spacing: 0;
    font: 600 calc(var(--kf-s) * .44)/1 ui-rounded, "SF Pro Rounded", -apple-system, BlinkMacSystemFont,
      "PingFang SC", "Segoe UI", "Microsoft YaHei UI", sans-serif;
  }
  /* Glyphs draw on ~18 of 24 units, so this box gives a visible glyph of about 0.42 × size. */
  .kf-emblem .kf-glyph { width: calc(var(--kf-s) * .56); height: calc(var(--kf-s) * .56); }
  .kf-emblem.mark { background: var(--logo-tile); border: .75px solid var(--line); color: var(--ink); }
  .kf-emblem .kf-mark { width: calc(var(--kf-s) * .54); height: calc(var(--kf-s) * .54); fill: currentColor; stroke: none; }
  .kf-emblem[data-mark="google"] { color: #4285f4; }
  .kf-emblem[data-mark="figma"] { color: #f24e1e; }
  .kf-emblem[data-mark="dropbox"] { color: #0061ff; }
  .kf-emblem[data-mark="cloudflare"] { color: #f38020; }
  .kf-ms {
    display: grid; grid-template-columns: 1fr 1fr; opacity: .86;
    width: calc(var(--kf-s) * .46); height: calc(var(--kf-s) * .46); gap: max(1.5px, calc(var(--kf-s) * .035));
  }
  .kf-ms > span { background: var(--ink); }
  .kf-emblem[data-tone="teal"] { background: #dcf3ef; color: #0b6e63; }
  .kf-emblem[data-tone="violet"] { background: #eee9fd; color: #5a3fc0; }
  .kf-emblem[data-tone="amber"] { background: #fcefd9; color: #8a5300; }
  .kf-emblem[data-tone="rose"] { background: #fde7eb; color: #b0213d; }
  .kf-emblem[data-tone="slate"] { background: var(--tray); color: var(--sub); }
  @media (prefers-color-scheme: dark) {
    .kf-emblem[data-mark="dropbox"] { color: #3d86ff; }
    .kf-emblem[data-tone="teal"] { background: #0d2b28; color: #5ed3c3; }
    .kf-emblem[data-tone="violet"] { background: #221a42; color: #b7a4ff; }
    .kf-emblem[data-tone="amber"] { background: #33240c; color: #ffc266; }
    .kf-emblem[data-tone="rose"] { background: #3a1620; color: #ff8fa2; }
  }
`;
// End icon kit

document.head.append(Object.assign(document.createElement('style'), { textContent: KF_KIT_CSS }));
for (const el of document.querySelectorAll('[data-kf-icon]')) el.outerHTML = kfIcon(el.dataset.kfIcon);

const VAULT_COLOR_HEX = {
  // Same values as VaultColor.hex on iOS / Android, so a vault keeps its color on every device.
  indigo: '#3157EB',
  emerald: '#10B981',
  amber: '#F59E0B',
  rose: '#F43F5E',
  violet: '#8B5CF6',
  teal: '#14B8A6',
  slate: '#64748B'
};

let appState = null;
let currentTab = 'Site';
let vaultFilterId = 'all';
let vaultKindFilter = 'all';
let editorKind = 'login';
let editorOtpRevision = 0;
let editorSave = null;
let genMode = 'random';
let editingItemId = null;
let editingBaseDevMeta = {};
let editingInitialServerAddress = '';
let editingInitialDatabaseAddress = '';
let editingBaseDomain = '';
let editingBaseUsername = '';
let editingBasePassword = '';
let editingHasProtectedPrimaryUsername = false;
let detailItem = null;
let totpTimer = null;

function vaultColorHex(color) {
  return VAULT_COLOR_HEX[color] || VAULT_COLOR_HEX.indigo;
}

function renderVaultTag(name, color) {
  if (!name) return '';
  return `<span class="vault-tag"><span class="vault-dot" style="background:${vaultColorHex(color)}"></span>${esc(name)}</span>`;
}

function kindMeta(kind) {
  const k = ['login', 'apiCredential', 'server', 'database', 'secureNote'].includes(kind) ? kind : 'login';
  return {
    title: t(`kind.${k}`),
    short: t(`kind.${k}Short`),
    titleLabel: t(`kind.${k}`),
    titlePlaceholder: t(`kind.titleHint.${k}`),
    domainLabel: k === 'login' ? t('kind.domainExactNotice') : t('kind.isolationNotice'),
    userLabel: t(`kind.userLabel.${k}`),
    passwordLabel: t(`kind.pwLabel.${k}`)
  };
}

function buildQuickCopySnippet(creds) {
  const kind = creds.itemKind || 'login';
  const m = creds.devMeta || {};
  if (kind === 'apiCredential') {
    const p = (m.envPrefix || 'API').trim().toUpperCase() || 'API';
    if (creds.username) {
      const lines = [
        `export ${p}_ACCESS_KEY_ID='${creds.username}'`,
        `export ${p}_SECRET_ACCESS_KEY='${creds.password || ''}'`
      ];
      if (m.endpoint) lines.push(`export ${p}_REGION='${m.endpoint.trim()}'`);
      return {
        label: t('dev.quickCopyExport'),
        hint: `export ${p}_ACCESS_KEY_ID / SECRET_ACCESS_KEY`,
        value: lines.join('\n')
      };
    }
    if (creds.password) {
      return {
        label: t('dev.quickCopyExport'),
        hint: `export ${p}_API_KEY='••••••'`,
        value: `export ${p}_API_KEY='${creds.password}'`
      };
    }
    return null;
  }
  if (kind === 'server' && creds.resolvedEndpoint?.sshHint) {
    return { label: t('dev.quickCopySsh'), hint: creds.resolvedEndpoint.sshHint, sshCommand: true };
  }
  if (kind === 'secureNote' && creds.notes) {
    return {
      label: t('dev.quickCopyNote'),
      hint: `${(m.noteFormat || 'TEXT').toUpperCase()} · ${creds.notes.length}`,
      value: creds.notes
    };
  }
  return null;
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function sendBg(msg) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(msg, (resp) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
      } else if (!resp || !resp.ok) {
        const code = resp?.error || 'request_failed';
        const localized = ['migrate.busy', 'editor.invalidDatabaseAddress', 'editor.invalidServerAddress', 'editor.addressUpgrade'];
        reject(new Error(localized.includes(code) ? t(code) : code));
      } else {
        resolve(resp.data);
      }
    });
  });
}

let toastHandle = null;
function showToast(text) {
  const el = $('toast');
  el.textContent = text;
  el.classList.remove('hidden');
  clearTimeout(toastHandle);
  toastHandle = setTimeout(() => el.classList.add('hidden'), 2400);
}

// Reserve the clipboard at click time, before a desktop read can suspend.
let copySequence = 0;
async function copySecret(source, label) {
  const sequence = ++copySequence;
  const text = typeof source === 'function' ? await source() : source;
  if (sequence !== copySequence || !text) return;
  await navigator.clipboard.writeText(text);
  if (sequence === copySequence) showToast(`✓ ${t('app.copied', { label })}`);
}

async function copyQuickSnippet(creds, snippet) {
  if (!snippet.sshCommand) return copySecret(snippet.value, snippet.label);
  await copySecret(async () => {
    const result = await sendBg({ type: 'POPUP_GET_CREDENTIALS', itemId: creds.id, sshOnly: true });
    return detailItem === creds && !appState?.locked ? result.sshCommand : null;
  }, snippet.label);
}

const welcome = location.hash === '#connect';
document.documentElement.classList.toggle('welcome', welcome);
let refreshing = false;
let legacyVault;
let legacyIdentities = [];

async function refreshState(options = {}) {
  if (refreshing && options.poll) return;
  refreshing = true;
  try {
    let next = await sendBg({ type: options.poll ? 'POPUP_POLL' : 'POPUP_STATUS', ...options });
    if (options.poll && next.state === appState?.state && next.sasCode === appState?.sasCode
        && next.attempt === appState?.attempt && next.activeIdentityId === appState?.activeIdentityId
        && (next.unlock || null) === (appState?.unlock || null) && next.canUnlock === appState?.canUnlock
        && next.autoLockMinutes === appState?.autoLockMinutes) return;
    if (options.poll && !next.locked) next = await sendBg({ type: 'POPUP_STATUS' });
    if (appState?.activeIdentityId !== next.activeIdentityId) {
      closeSheet();
      vaultFilterId = 'all';
    }
    appState = next;
    if (vaultFilterId !== 'all' && !(appState.vaults || []).some((v) => v.id === vaultFilterId)) {
      vaultFilterId = 'all';
    }
    if (!welcome && !next.locked && !legacyVault) {
      const { LocalEncryptedVault } = await import('../src/shared/local_vault.js');
      legacyVault = new LocalEncryptedVault({ get: async (key) => (await chrome.storage.local.get(key))[key] });
      legacyIdentities = (await legacyVault.status()).identities;
      $('legacyIdentity').replaceChildren(...legacyIdentities.map((id) => new Option(id.displayName, id.id)));
    }
  } catch {
    appState = { locked: true, state: 'offline' };
  } finally {
    refreshing = false;
  }
  render();
}

// The desktop verifies the user. Nothing here ever asks for the master password.
let desktopCannotUnlock = false; // an older desktop app, or one that no longer trusts this browser
async function requestUnlock(password = false) {
  try {
    appState = await sendBg({ type: 'POPUP_UNLOCK', password });
    desktopCannotUnlock = appState.locked && !appState.unlock;
  } catch {
    appState = { locked: true, state: 'offline' };
  }
  if (appState.locked) render();
  else await refreshState();
}

function render() {
  if (!appState) return;
  $('brandIcon').src = `../icons/${appState.locked ? 'locked' : 'icon'}128.png`;
  const channel = $('channelPill');
  channel.textContent = t(!appState.locked ? 'chrome.channelDesktop' :
    ['locked', 'pending', 'code', 'pair'].includes(appState.state) ? 'bridge.found' : 'bridge.notConnected');
  channel.classList.toggle('connected', !appState.locked);
  channel.classList.toggle('found', ['code', 'pending', 'locked', 'pair'].includes(appState.state));
  $('btnAddTop').title = t('app.add');
  $('btnLockTop').title = t('app.lock');
  $('btnQuickVaultCancel').title = t('app.cancel');
  $('btnQuickVaultCancel').setAttribute('aria-label', t('app.cancel'));
  $('topLangSelect').parentElement.title = t('lang.label');

  $('welcomeDone').classList.toggle('hidden', !welcome || appState.locked);
  if (appState.state !== 'code') $('pairInput').value = '';
  if (welcome && !appState.locked) {
    $('lockedView').classList.add('hidden');
    return;
  }
  if (appState.locked) {
    closeSheet();
    vaultFilterId = 'all';
    $('vaultFilterBar').replaceChildren();
    $('vaultFilterBar').classList.add('hidden');
    $('quickCreateVaultForm').classList.add('hidden');
    $('siteAccountsList').replaceChildren();
    $('vaultItemsList').replaceChildren();
    $('siteStatusCard').replaceChildren();
    $('genPreview').textContent = '';
    $('siteSearch').value = '';
    $('btnAddTop').classList.add('hidden');
    $('btnLockTop').classList.add('hidden');
    $('unlockedView').classList.add('hidden');
    $('bottomNav').classList.add('hidden');
    $('lockedView').classList.remove('hidden');

    for (const el of $('editorForm').querySelectorAll('input, textarea')) el.value = '';
    $('legacyPassword').value = '';
    $('vaultSearch').value = '';
    $('migrationResult').textContent = '';
    $('migrationHint').textContent = '';
    $('bridgeDetails').replaceChildren();
    $('sheetTitle').textContent = '';
    $('edErr').textContent = '';
    $('toast').classList.add('hidden');
    const state = appState.state;
    const code = state === 'pending' && appState.sasCode;
    const canUnlock = Boolean(appState.canUnlock) && !desktopCannotUnlock;
    const copy = !canUnlock ? 'bridge.' + state : { prompting: 'bridge.unlockPrompting', window: 'bridge.unlockWindow' }[appState.unlock];
    $('lockedTitle').textContent = t(copy || 'bridge.unlockTitle');
    $('lockedSub').textContent = t(copy ? copy + 'Hint' : 'bridge.unlockHint');
    $('unlockActions').classList.toggle('hidden', !canUnlock);
    $('btnUnlock').classList.toggle('hidden', Boolean(appState.unlock));
    $('btnUnlockPassword').classList.toggle('hidden', appState.unlock === 'window');
    $('connectCard').classList.toggle('hidden', canUnlock);
    $('pairCode').classList.toggle('hidden', !code);
    $('pairCode').textContent = code || '';
    const manual = ['denied', 'revoked', 'pair'].includes(state);
    const entering = state === 'code';
    $('pairForm').classList.toggle('hidden', !entering);
    if (entering) {
      $('pairInput').value = '';
      $('pairError').classList.toggle('hidden', !appState.incorrect);
      $('submitCode').disabled = true;
      $('pairInput').focus();
    }
    $('connectHelp').classList.toggle('hidden', manual || entering || state === 'cooldown');
    $('connectHelp').textContent = t(code ? 'bridge.compare' : 'bridge.auto');
    $('btnConnect').classList.toggle('hidden', Boolean(code) || entering || state === 'cooldown');
    $('getDesktop').classList.toggle('hidden', state !== 'missing');
    $('btnConnect').textContent = t(manual
      ? 'bridge.request' : 'chrome.reconnectNative');
    return;
  }

  $('migrationCard').classList.toggle('hidden', !legacyIdentities.length);
  $('showMigration').classList.toggle('hidden', !legacyIdentities.length);
  $('migrationHint').textContent = t('bridge.migrateHint', { name: appState.identityName });
  // Unlocked view
  $('lockedView').classList.add('hidden');
  $('btnAddTop').classList.remove('hidden');
  $('btnLockTop').classList.remove('hidden');
  $('unlockedView').classList.remove('hidden');
  $('bottomNav').classList.remove('hidden');

  renderSiteTab();
  renderVaultFilterBar();
  renderSecurityTab();
  if (currentTab === 'Vault') loadVaultItems();
  if (currentTab === 'Gen') runGenerator();
}

function renderVaultFilterBar() {
  const bar = $('vaultFilterBar');
  if (!bar) return;
  const vaults = appState?.vaults || [];
  if (!vaults.length) {
    bar.classList.add('hidden');
    bar.replaceChildren();
    return;
  }
  bar.classList.remove('hidden');
  bar.innerHTML = [
    `<button type="button" class="chip vault-chip ${vaultFilterId === 'all' ? 'active' : ''}" data-vid="all">${esc(t('vault.allVaults'))}</button>`,
    ...vaults.map((v) => `
      <button type="button" class="chip vault-chip ${vaultFilterId === v.id ? 'active' : ''}" data-vid="${esc(v.id)}">
        <span class="vault-dot" style="background:${vaultFilterId === v.id ? '#fff' : vaultColorHex(v.color)}"></span>
        <span>${esc(v.name)}</span>
      </button>`),
    `<button type="button" class="chip vault-chip" id="btnChipCreateVault" title="${esc(t('vault.create'))}" aria-label="${esc(t('vault.create'))}">${kfIcon('plus')}</button>`
  ].join('');

  bar.querySelectorAll('[data-vid]').forEach((btn) => {
    btn.addEventListener('click', () => {
      vaultFilterId = btn.dataset.vid || 'all';
      renderVaultFilterBar();
      loadVaultItems();
    });
  });
  $('btnChipCreateVault')?.addEventListener('click', () => {
    const form = $('quickCreateVaultForm');
    form.classList.toggle('hidden');
    if (!form.classList.contains('hidden')) {
      $('quickVaultErr').textContent = '';
      $('quickVaultName').value = '';
      $('quickVaultName').focus();
    }
  });
}

function renderSiteTab() {
  const site = appState.activeSite || { ok: false, message: '无活动标签页' };
  const statusEl = $('siteStatusCard');
  const listEl = $('siteAccountsList');
  const newBtn = $('btnNewForSite');

  const search = $('siteSearch');
  const accounts = appState.siteAccounts || [];
  const searchable = site.ok && accounts.length > 4;
  newBtn.classList.toggle('hidden', !site.ok);
  search.classList.toggle('hidden', !searchable);
  if (!searchable) search.value = '';
  if (!site.ok) {
    const blocked = ['insecure_scheme', 'homograph_non_ascii', 'homograph_punycode', 'cross_origin_iframe'].includes(site.reason);
    statusEl.className = `callout ${blocked ? 'danger' : 'neutral'}`;
    statusEl.innerHTML = `<strong>${esc(t(blocked ? 'chrome.blocked' : 'chrome.unavailable'))}</strong><br/>${esc(site.message)}`;
    listEl.replaceChildren();
    return;
  }

  const commonTitle = accounts[0]?.title;
  const shared = commonTitle && accounts.every((acc) => acc.title === commonTitle);
  statusEl.className = 'site-heading';
  statusEl.innerHTML = `
    <div class="site-name">
      <h1>${esc(shared ? commonTitle : site.domain)}</h1>
      <div class="domain">
        ${kfIcon('shieldCheck')}
        <bdi>${esc(shared && commonTitle !== site.domain ? site.domain : t('chrome.tabSite'))}</bdi>
      </div>
    </div>
    <span class="account-count">${esc(t('chrome.accountCount', { count: accounts.length }))}</span>`;

  const query = search.value.trim().toLowerCase();
  const visible = accounts.filter((acc) => [acc.username, acc.title].some((v) => v?.toLowerCase().includes(query)));
  if (!visible.length) {
    const key = accounts.length ? 'chrome.noMatches' : site.otpOnly ? 'chrome.content.noTotp' : 'chrome.content.noAccounts';
    listEl.innerHTML = `<p class="empty-site">${esc(t(key))}</p>`;
    return;
  }
  const multiVault = (appState.vaults || []).length > 1;
  listEl.innerHTML = visible.map((acc) => {
    const name = acc.username || acc.title || site.domain;
    const info = [
      !shared && acc.title && acc.title !== name ? esc(acc.title) : '',
      multiVault && acc.vaultName ? renderVaultTag(acc.vaultName, acc.vaultColor) : '',
      acc.isDefault && accounts.length > 1 ? esc(t('chrome.defaultAccount')) : '',
      acc.hasTotp ? `<span class="totp-tag">${kfIcon('timer')}${esc(t('otp.code'))}</span>` : ''
    ].filter(Boolean);
    return `<div class="site-row">
      <button class="account" data-open-id="${esc(acc.id)}" title="${esc(t('chrome.sheetDetail'))} · ${esc(name)}">
        ${kfEmblem({ title: acc.title, domain: acc.domain || site.domain })}
        <span class="account-info">
          <bdi>${esc(name)}</bdi>
          ${info.length ? `<span class="account-meta">${info.join('<i></i>')}</span>` : ''}
        </span>
      </button>
      ${acc.hasPassword === false ? '' : `<button class="icon-btn" data-copy-pw-id="${esc(acc.id)}" title="${esc(t('chrome.copyPassword'))}" aria-label="${esc(t('chrome.copyPassword'))} · ${esc(name)}">
        ${kfIcon('copy')}
      </button>`}
      <button class="fill-btn" data-fill-id="${esc(acc.id)}" aria-label="${esc(t('chrome.fillNow'))} · ${esc(name)}">${esc(t('chrome.fillNow'))}</button>
    </div>`;
  }).join('');

  listEl.querySelectorAll('[data-open-id]').forEach((el) => {
    el.addEventListener('click', () => openDetail(el.getAttribute('data-open-id')));
  });
  listEl.querySelectorAll('[data-fill-id]').forEach((btn) => {
    btn.addEventListener('click', async (event) => {
      if (!event.isTrusted) return;
      try {
        const res = await sendBg({
          type: 'POPUP_FILL_ACTIVE_TAB', itemId: btn.getAttribute('data-fill-id'),
          tabId: appState.activeTabId, origin: site.origin
        });
        showToast(t(`chrome.content.${res.result}`));
      } catch (e) {
        showToast(`填充失败：${e.message}`);
      }
    });
  });
  listEl.querySelectorAll('[data-copy-pw-id]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        await copySecret(async () => {
          const creds = await sendBg({
            type: 'POPUP_GET_CREDENTIALS',
            itemId: btn.getAttribute('data-copy-pw-id'),
            expectedDomain: site.domain
          });
          return appState?.locked ? null : creds.password;
        }, '密码');
      } catch (e) {
        showToast(`读取失败：${e.message}`);
      }
    });
  });
}

async function loadVaultItems() {
  const query = $('vaultSearch').value || '';
  try {
    const res = await sendBg({
      type: 'POPUP_LIST_ITEMS',
      query,
      itemKind: vaultKindFilter === 'all' ? '' : vaultKindFilter,
      vaultId: vaultFilterId === 'all' ? '' : vaultFilterId
    });
    const items = res.items || [];
    if (appState?.locked) return;
    const listEl = $('vaultItemsList');
    if (items.length === 0) {
      listEl.innerHTML = '<div class="card"><p class="muted-sm" style="margin:0">这个分类里没有匹配的记录。</p></div>';
      return;
    }
    const showVaultTag = vaultFilterId === 'all' && (appState?.vaults || []).length > 1;
    listEl.innerHTML = items
      .map((it) => {
        const kind = it.itemKind || 'login';
        const km = kindMeta(kind);
        const doms = Array.isArray(it.domains) && it.domains.length ? it.domains : (it.domain ? [it.domain] : []);
        const domLabel = doms.length > 1 ? `${doms[0]} +${doms.length - 1}` : (doms[0] || '');
        const sub = kind === 'login'
          ? [it.username, domLabel].filter(Boolean).join(' · ')
          : (it.subtitle || it.username || km.title);
        const badge = kind !== 'login'
          ? `<span class="pill dev">${esc(km.short)}</span>`
          : (it.hasTotp ? `<span class="pill ok">${esc(t('otp.code'))}</span>` : '<span class="pill">查看 ›</span>');
        const vTag = showVaultTag && it.vaultName ? renderVaultTag(it.vaultName, it.vaultColor) : '';
        return `
        <div class="item-card">
          <button class="item-top" data-open-id="${esc(it.id)}">
            <div class="item-main">
              ${kfEmblem({ title: it.title, domain: it.domain, itemKind: kind })}
              <div>
                <div class="item-title">${esc(it.title)}</div>
                <div class="item-sub">${esc(sub)}</div>
              </div>
            </div>
            <div style="display:flex;flex-direction:column;align-items:flex-end;gap:4px;flex:none">
              ${badge}
              ${vTag}
            </div>
          </button>
        </div>`;
      })
      .join('');
    listEl.querySelectorAll('[data-open-id]').forEach((el) => {
      el.addEventListener('click', () => openDetail(el.getAttribute('data-open-id')));
    });
  } catch (e) {
    showToast(`加载失败：${e.message}`);
  }
}

async function openDetail(itemId) {
  clearInterval(totpTimer);
  try {
    const creds = await sendBg({ type: 'POPUP_GET_CREDENTIALS', itemId });
    if (appState?.locked || editorSave) return;
    const kind = creds.itemKind || 'login';
    const km = kindMeta(kind);
    const m = creds.devMeta || {};
    detailItem = creds;
    editingItemId = creds.id;
    $('sheetTitle').textContent = creds.title || creds.domain || km.title;
    $('btnEditMode').classList.remove('hidden');
    $('editorForm').classList.add('hidden');
    $('detailContent').classList.remove('hidden');
    $('editorSheet').classList.remove('hidden');
    $('editorSheet').scrollTop = 0;

    let revealed = false;
    let revealedSshKey = false;
    const snippet = buildQuickCopySnippet(creds);

    const buildMetaRows = () => {
      const rows = [];
      const add = (label, val, mono = false, preserveSpaces = false) => {
        const clean = preserveSpaces ? String(val || '') : String(val || '').trim();
        if (clean) rows.push({ label, val: clean, mono });
      };
      if (kind === 'apiCredential') {
        add(t('dev.provider'), m.provider);
        add(t('dev.endpoint'), m.endpoint, true);
        add(t('dev.envPrefix'), (m.envPrefix || '').toUpperCase(), true);
        add(t('dev.scope'), m.scope);
        add(t('dev.expiresAt'), m.expiresAt, true);
        add(t('field.url'), creds.domain, true);
      } else if (kind === 'server') {
        add(t('dev.host'), m.host, true);
        add(t('dev.port'), creds.resolvedEndpoint?.sshDisplayPort, true);
        add(t('dev.jumpHost'), m.jumpHost, true);
        add(t('dev.sshPublicKey'), m.sshPublicKey, true);
      } else if (kind === 'database') {
        const ep = creds.resolvedEndpoint ?? m;
        add(t('dev.dbEngine'), ep.dbEngine);
        add(t('dev.host'), ep.host, true);
        add(t('dev.port'), ep.dbDisplayPort ?? ep.port, true);
        add(t('dev.dbName'), ep.databaseName, true, true);
        add(t('dev.sslMode'), m.sslMode, true);
      } else if (kind === 'secureNote') {
        add(t('dev.noteFormat'), (m.noteFormat || 'text').toUpperCase(), true);
        add(t('field.url'), creds.domain, true);
      }
      return rows;
    };

    const renderDetailBody = () => {
      // Usernames and passwords are optional for every kind: only show the rows that have a value.
      const showUser = Boolean(creds.username);
      const showPw = Boolean(creds.password);
      const metaRows = buildMetaRows();
      const hasSshPem = kind === 'server' && Boolean(m.sshPrivateKey && m.sshPrivateKey.trim());

      $('detailContent').innerHTML = `
        ${creds.vaultName && (appState?.vaults || []).length > 1 ? `<div style="margin-bottom:8px;display:flex;align-items:center;gap:6px"><span class="muted-sm" style="margin:0">${esc(t('vault.belongsTo'))}:</span>${renderVaultTag(creds.vaultName, creds.vaultColor)}</div>` : ''}
        ${kind !== 'login' ? `<div class="iso-note">${kfIcon('lockShield')}<strong>${esc(km.title)}</strong> · ${esc(t('kind.isolationNotice'))}</div>` : ''}
        ${
          snippet
            ? `<button id="dtQuickCopy" class="quick-copy-card" type="button">
                <div>
                  <div class="quick-copy-title">${esc(snippet.label)}</div>
                  <div class="quick-copy-hint">${esc(snippet.hint)}</div>
                </div>
                <span class="pill">${esc(t('app.copy'))}</span>
              </button>`
            : ''
        }
        ${
          showUser || showPw || kind === 'login'
            ? `<div class="card">
                ${
                  kind === 'login'
                    ? (() => {
                        const dList = Array.isArray(creds.domains) && creds.domains.length ? creds.domains : (creds.domain ? [creds.domain] : []);
                        if (!dList.length) return '';
                        return `<div class="field-label">${esc(t('editor.domains'))}</div>
                       <div style="font-family:ui-monospace,monospace;font-size:12.5px;margin-bottom:10px;word-break:break-all">${esc(dList.join(' · '))}</div>`;
                      })()
                    : ''
                }
                ${
                  showUser
                    ? `<div class="field-label">${esc(km.userLabel)}</div>
                       <div class="row-between" style="margin-bottom:${showPw ? '10px' : '0'}">
                         <span style="word-break:break-all;${kind !== 'login' ? 'font-family:ui-monospace,monospace;font-size:12.5px' : ''}">${esc(creds.username)}</span>
                         <button id="dtCopyUser" class="btn secondary" style="width:62px;flex:none;padding:6px">${esc(t('app.copy'))}</button>
                       </div>`
                    : ''
                }
                ${
                  showPw
                    ? `<div class="field-label">${esc(km.passwordLabel)}</div>
                       <div class="row-between">
                         <span style="font-family:ui-monospace,monospace;word-break:break-all">${revealed ? esc(creds.password) : '••••••••••••••••'}</span>
                         <div class="row-gap">
                           <button id="dtTogglePw" class="btn secondary" style="width:52px;padding:6px">${esc(revealed ? t('app.hide') : t('app.show'))}</button>
                           <button id="dtCopyPw" class="btn primary" style="width:56px;padding:6px">${esc(t('app.copy'))}</button>
                         </div>
                       </div>`
                    : ''
                }
              </div>`
            : ''
        }
        ${
          metaRows.length > 0 || hasSshPem
            ? `<div class="card">
                <div class="spec-list">
                  ${metaRows
                    .map(
                      (r, idx) => `
                    <div class="spec-row" style="align-items:center">
                      <div style="min-width:0;flex:1">
                        <div class="field-label" style="margin-bottom:2px">${esc(r.label)}</div>
                        <div style="word-break:break-all;${r.mono ? 'font-family:ui-monospace,monospace;font-size:12px' : ''}">${esc(r.val)}</div>
                      </div>
                      <button class="btn secondary" data-copy-meta-idx="${idx}" style="width:54px;flex:none;padding:5px">${esc(t('app.copy'))}</button>
                    </div>`
                    )
                    .join('')}
                  ${
                    hasSshPem
                      ? `<div class="spec-row" style="flex-direction:column;align-items:stretch;gap:6px">
                          <div class="row-between">
                            <span class="field-label" style="margin:0">${esc(t('dev.sshPrivateKey'))}</span>
                            <div class="row-gap">
                              <button id="dtToggleSsh" class="btn secondary" style="width:52px;padding:5px">${esc(revealedSshKey ? t('app.hide') : t('app.show'))}</button>
                              <button id="dtCopySsh" class="btn primary" style="width:74px;padding:5px">${esc(t('app.copy'))}</button>
                            </div>
                          </div>
                          ${
                            revealedSshKey
                              ? `<div class="code-box" style="white-space:pre-wrap;max-height:130px;overflow-y:auto">${esc(m.sshPrivateKey)}</div>`
                              : `<div style="font-family:ui-monospace,monospace;color:var(--sub)">${esc(t('dev.sshPemHidden'))}</div>`
                          }
                        </div>`
                      : ''
                  }
                </div>
              </div>`
            : ''
        }
        ${
          creds.hasTotp
            ? `<div class="card otp-hero">
                <div class="row-between">
                  <div>
                    <div class="field-label">${esc(t('otp.labelDefault'))}</div>
                    <div id="dtTotpDigits" class="otp-digits">${esc(creds.totpCode || '------')}</div>
                  </div>
                  <div class="row-gap">
                    <span id="dtTotpRem" class="pill otp-rem${(creds.totpRemaining || 30) <= 5 ? ' expiring' : ''}">${creds.totpRemaining || 30}s</span>
                    <button id="dtCopyTotp" class="btn secondary" style="width:64px;padding:6px">${esc(t('app.copy'))}</button>
                  </div>
                </div>
              </div>`
            : ''
        }
        ${
          creds.notes
            ? `<div class="card">
                <div class="row-between" style="margin-bottom:6px">
                  <div class="field-label" style="margin:0">${esc(kind === 'secureNote' ? t('dev.noteBody') : t('dev.notes'))}</div>
                  ${kind === 'secureNote' ? `<button id="dtCopyNote" class="btn secondary" style="width:68px;padding:5px">${esc(t('app.copy'))}</button>` : ''}
                </div>
                <div style="white-space:pre-wrap;word-break:break-all;${kind === 'secureNote' ? 'font-family:ui-monospace,monospace;font-size:12px' : ''}">${esc(creds.notes)}</div>
              </div>`
            : ''
        }
      `;

      if (snippet) $('dtQuickCopy')?.addEventListener('click', async () => {
        try { await copyQuickSnippet(creds, snippet); }
        catch (e) { showToast(e.message); }
      });
      $('dtCopyUser')?.addEventListener('click', () => copySecret(creds.username, km.userLabel));
      $('dtCopyPw')?.addEventListener('click', () => copySecret(creds.password, km.passwordLabel));
      $('dtTogglePw')?.addEventListener('click', () => {
        revealed = !revealed;
        renderDetailBody();
      });
      $('dtToggleSsh')?.addEventListener('click', () => {
        revealedSshKey = !revealedSshKey;
        renderDetailBody();
      });
      $('dtCopySsh')?.addEventListener('click', () => copySecret(m.sshPrivateKey, 'SSH 私钥'));
      $('dtCopyNote')?.addEventListener('click', () => copySecret(creds.notes, '加密正文'));
      $('dtCopyTotp')?.addEventListener('click', () => copySecret(creds.totpCode || '', '动态验证码'));
      $('detailContent').querySelectorAll('[data-copy-meta-idx]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const row = metaRows[Number(btn.getAttribute('data-copy-meta-idx'))];
          if (row) copySecret(row.val, row.label);
        });
      });
    };

    renderDetailBody();
    if (creds.hasTotp) {
      totpTimer = setInterval(async () => {
        try {
          const fresh = await sendBg({ type: 'POPUP_GET_CREDENTIALS', itemId, otpOnly: true });
          creds.totpCode = fresh.totpCode;
          creds.totpRemaining = fresh.totpRemaining;
          const dEl = $('dtTotpDigits');
          const rEl = $('dtTotpRem');
          if (dEl) dEl.textContent = fresh.totpCode || '------';
          if (rEl) {
            rEl.textContent = `${fresh.totpRemaining || 30}s`;
            rEl.classList.toggle('expiring', (fresh.totpRemaining || 30) <= 5);
          }
        } catch {
          clearInterval(totpTimer);
        }
      }, 1000);
    }
  } catch (e) {
    showToast(`打开详情失败：${e.message}`);
  }
}

let editorDomainInputs = [''];
let editorTitleManuallyEdited = false;
let editorLastAutoTitle = '';

function syncPopupAutoPlatformName() {
  if (editorKind !== 'login') return;
  const titleEl = $('edTitle');
  const hintEl = $('edAutoHint');
  if (!titleEl) return;
  const cur = titleEl.value;
  if (editorTitleManuallyEdited && cur.trim() && cur !== editorLastAutoTitle) return;
  const norm = normalizeDomainsLossy(editorDomainInputs);
  let suggested = '';
  if (norm.length) {
    const existingHit = (appState?.siteAccounts || []).find((a) => a.title && norm.includes(a.domain));
    suggested = existingHit?.title || suggestPlatformName(norm, getActiveLocale()) || '';
  }
  editorLastAutoTitle = suggested;
  titleEl.value = suggested;
  editorTitleManuallyEdited = false;
  if (hintEl) hintEl.textContent = suggested ? t('editor.autoNameHint') : '';
}

function renderPopupDomainRows() {
  const wrap = $('edDomainsWrap');
  if (!wrap) return;
  wrap.innerHTML = editorDomainInputs
    .map(
      (d, idx) => `
      <div class="row-gap" style="align-items:center">
        <input class="input" style="font-family:ui-monospace,monospace;font-size:12.5px" data-pop-dom="${idx}" placeholder="${esc(t('editor.domainPlaceholder'))}" value="${esc(d)}" />
        ${editorDomainInputs.length > 1 ? `<button type="button" class="btn secondary" style="width:32px;flex:none;padding:6px 0" data-pop-dom-del="${idx}" aria-label="${esc(t('editor.removeDomain'))}">×</button>` : ''}
      </div>`
    )
    .join('');
  wrap.querySelectorAll('[data-pop-dom]').forEach((inp) => {
    inp.addEventListener('input', (e) => {
      editorDomainInputs[Number(inp.dataset.popDom)] = e.target.value;
      syncPopupAutoPlatformName();
    });
  });
  wrap.querySelectorAll('[data-pop-dom-del]').forEach((btn) => {
    btn.addEventListener('click', () => {
      editorDomainInputs.splice(Number(btn.dataset.popDomDel), 1);
      if (!editorDomainInputs.length) editorDomainInputs = [''];
      renderPopupDomainRows();
      syncPopupAutoPlatformName();
    });
  });
}

function applyEditorKind(kind) {
  ++editorOtpRevision;
  editorKind = ['login', 'apiCredential', 'server', 'database', 'secureNote'].includes(kind) ? kind : 'login';
  const km = kindMeta(editorKind);
  document.querySelectorAll('#edKindChips .chip').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.edKind === editorKind);
  });

  $('sheetTitle').textContent = editingItemId ? `${t('chrome.sheetEdit')} · ${km.short}` : `${t('chrome.sheetNew')} · ${km.short}`;
  const titleLblText = $('edTitleLabelText');
  if (titleLblText) titleLblText.textContent = editorKind === 'login' ? t('editor.platformName') : km.titleLabel;
  $('edTitle').placeholder = km.titlePlaceholder;
  $('edDomainLabel').textContent = t('editor.domains');
  $('edUserLabel').textContent = km.userLabel;
  $('edPasswordLabel').textContent = km.passwordLabel;

  $('edDomainGroup').classList.toggle('hidden', editorKind !== 'login');
  $('edUserGroup').classList.toggle('hidden', editorKind === 'secureNote');
  $('edPasswordGroup').classList.toggle('hidden', editorKind === 'secureNote');
  $('edTotpGroup').classList.toggle('hidden', editorKind !== 'login');
  $('edUsername').placeholder = editorKind === 'apiCredential' ? t('dev.apiKeyOptionalHint') : '';

  $('edMetaServer').classList.toggle('hidden', editorKind !== 'server');
  $('edMetaDatabase').classList.toggle('hidden', editorKind !== 'database');

  $('edNotesLabel').textContent = editorKind === 'secureNote' ? t('dev.noteBody') : t('dev.notes');
  $('edNotes').rows = editorKind === 'secureNote' ? 6 : 2;
  $('edNotes').classList.toggle('textarea-mono', editorKind === 'secureNote');
  if (editorKind === 'login') {
    renderPopupDomainRows();
  }
}

function openEditor(prefill = {}) {
  setEditorSave(null);
  clearInterval(totpTimer);
  editingItemId = prefill.id || null;
  const initialKind = prefill.itemKind || (vaultKindFilter !== 'all' && !prefill.domain ? vaultKindFilter : 'login');
  const m = prefill.devMeta || {};
  editingBaseDevMeta = { ...m };
  const preDomains = Array.isArray(prefill.domains) && prefill.domains.length
    ? prefill.domains
    : (prefill.domain ? [prefill.domain] : []);
  if (!editingItemId && initialKind === 'login' && !preDomains.length && appState?.activeSite?.ok) {
    preDomains.push(appState.activeSite.domain);
  }
  editingBaseDomain = preDomains[0] || '';
  editingBaseUsername = prefill.username || '';
  editingBasePassword = prefill.password || '';
  editingHasProtectedPrimaryUsername = Boolean(prefill.hasProtectedPrimaryUsername);
  editorDomainInputs = preDomains.length ? [...preDomains] : [''];

  $('btnEditMode').classList.add('hidden');
  $('detailContent').classList.add('hidden');
  $('editorForm').classList.remove('hidden');
  $('editorSheet').classList.remove('hidden');
  $('editorSheet').scrollTop = 0;
  $('edKindSection').classList.toggle('hidden', Boolean(editingItemId || prefill.lockKind));

  const vaults = appState?.vaults || [];
  const edVaultGroup = $('edVaultGroup');
  const edVault = $('edVault');
  if (vaults.length > 0 && edVault && edVaultGroup) {
    edVaultGroup.classList.remove('hidden');
    const chosenVaultId = prefill.vaultId
      || (vaultFilterId !== 'all' ? vaultFilterId : '')
      || appState?.defaultVaultId
      || vaults[0].id;
    edVault.innerHTML = vaults
      .map((v) => `<option value="${esc(v.id)}" ${v.id === chosenVaultId ? 'selected' : ''}>${esc(v.name)}${v.isDefault ? ` (${t('vault.defaultBadge')})` : ''}</option>`)
      .join('');
  } else if (edVaultGroup) {
    edVaultGroup.classList.add('hidden');
  }

  const initialTitle = prefill.title || '';
  $('edTitle').value = initialTitle;
  editorTitleManuallyEdited = Boolean(initialTitle.trim());
  editorLastAutoTitle = '';
  if ($('edAutoHint')) $('edAutoHint').textContent = '';
  $('edUsername').value = prefill.username || '';
  $('edPassword').value = prefill.password || '';
  $('edTotp').value = '';
  $('edTotpPreview').textContent = t('otp.hintChrome');
  $('edTotpPreview').style.color = '';
  $('edNotes').value = prefill.notes || '';

  editingInitialServerAddress = initialKind === 'server'
    ? formatServerAddress(m, prefill.resolvedEndpoint || null)
    : '';
  editingInitialDatabaseAddress = initialKind === 'database'
    ? formatDatabaseAddress(m, prefill.resolvedEndpoint || null)
    : '';
  $('edSrvAddr').value = editingInitialServerAddress;
  $('edDbAddr').value = editingInitialDatabaseAddress;
  $('edErr').textContent = '';

  applyEditorKind(initialKind);
  if (initialKind === 'login' && !initialTitle.trim() && preDomains.length) {
    syncPopupAutoPlatformName();
  }
}

function closeSheet() {
  ++copySequence;
  setEditorSave(null);
  ++editorOtpRevision;
  clearInterval(totpTimer);
  $('editorSheet').classList.add('hidden');
  detailItem = null;
  editingBaseUsername = '';
  editingBasePassword = '';
  editingInitialServerAddress = '';
  editingInitialDatabaseAddress = '';
  editingHasProtectedPrimaryUsername = false;
  $('detailContent').replaceChildren();
  $('edPassword').value = '';
  $('edTotp').value = '';
  $('edTotpPreview').textContent = '';
  $('edNotes').value = '';
}

async function runGenerator() {
  try {
    const res = await sendBg({
      type: 'POPUP_GENERATE_PASSWORD',
      mode: genMode,
      length: Number($('genLenRange').value),
      includeSymbols: $('genSymbols').checked,
      wordCount: Number($('genWordsRange').value)
    });
    if (appState?.locked) return;
    $('genPreview').textContent = res.password;
    $('genLenVal').textContent = t('gen.length', { count: $('genLenRange').value });
    $('genWordsVal').textContent = t('gen.words', { count: $('genWordsRange').value });
  } catch (e) {
    $('genPreview').textContent = `生成失败: ${e.message}`;
  }
}

function renderSecurityTab() {
  // The browser owns extension shortcuts. It can leave a suggested key unassigned.
  $('browserShortcut').textContent = t('shortcut.unset');
  chrome.commands?.getAll(commands => {
    if (!chrome.runtime.lastError) {
      $('browserShortcut').textContent = commands.find(item => item.name === '_execute_action')?.shortcut || t('shortcut.unset');
    }
  });
  const rows = [
    [t('chrome.connectionMode'), t('chrome.channelDesktop')],
    [t('chrome.deviceName'), appState.desktopDeviceName]
  ];
  $('bridgeDetails').innerHTML = rows.filter(([, value]) => value)
    .map(([key, value]) => `<div class="spec-row"><span>${esc(key)}</span><strong>${esc(value)}</strong></div>`).join('');
  // Set on the desktop, which locks both sides when neither has been used.
  $('autoLockValue').textContent = t('chrome.autoLockMin', { count: appState.autoLockMinutes });
  $('autoLockValue').parentElement.classList.toggle('hidden', !appState.autoLockMinutes);
  $('autoLockHelp').classList.toggle('hidden', !appState.autoLockMinutes);
}

function switchTab(name) {
  currentTab = name;
  $('unlockedView').scrollTop = 0;
  $('toast').classList.add('hidden');
  document.querySelectorAll('.nav-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.tab === name);
    if (b.dataset.tab === name) b.setAttribute('aria-current', 'page');
    else b.removeAttribute('aria-current');
  });
  ['Site', 'Vault', 'Gen', 'Security'].forEach((t) => $('tab' + t).classList.toggle('hidden', t !== name));
  closeSheet();
  if (name === 'Vault') loadVaultItems();
  if (name === 'Gen') runGenerator();
}

// --- Wire Events ---

document.querySelectorAll('.nav-btn').forEach((btn) => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

$('finishWelcome').onclick = () => window.close();

$('pairInput').oninput = ({ target }) => {
  target.value = target.value.replace(/\D/g, '').slice(0, 6);
  $('pairError').classList.add('hidden');
  $('submitCode').disabled = target.value.length !== 6;
};
$('pairForm').onsubmit = (event) => {
  event.preventDefault();
  const code = $('pairInput').value;
  if (appState.state !== 'code' || !/^[0-9]{6}$/.test(code)) return;
  $('submitCode').disabled = true;
  $('pairInput').value = '';
  refreshState({ request: true, code, attempt: appState.attempt });
};

$('btnConnect').onclick = () => refreshState({
  request: true, retry: true, reset: appState.state === 'revoked'
});

$('showMigration').onclick = () => {
  switchTab('Security');
  $('migrationCard').open = true;
  $('migrationCard').scrollIntoView();
};
$('btnMigrate').onclick = async () => {
  const migrationTarget = appState?.activeIdentityId;
  if (!migrationTarget || appState.locked) return;
  const identityId = $('legacyIdentity').value;
  const masterPassword = $('legacyPassword').value;
  $('legacyPassword').value = '';
  $('btnMigrate').disabled = true;
  $('migrationResult').textContent = t('bridge.copying');
  try {
    const result = await legacyVault.copyToDesktop({ identityId, masterPassword }, (item) =>
      sendBg({ type: 'POPUP_MIGRATE', migrationTarget, item }));
    $('migrationResult').textContent = t('bridge.copied', result);
    await refreshState();
  } catch {
    $('migrationResult').textContent = t('auth.errWrongPw');
  } finally {
    $('btnMigrate').disabled = false;
  }
};

const doLock = async () => {
  await sendBg({ type: 'POPUP_LOCK' });
  closeSheet();
  $('toast').classList.add('hidden');
  await refreshState();
};
$('btnLockTop').addEventListener('click', doLock);
$('btnLockNow').addEventListener('click', doLock);

$('btnAddTop').addEventListener('click', () => openEditor());
$('btnNewForSite').addEventListener('click', () => {
  const siteDomain = appState?.activeSite?.domain || '';
  openEditor({
    itemKind: 'login',
    lockKind: true,
    domain: siteDomain,
    domains: siteDomain ? [siteDomain] : [],
    title: ''
  });
});
$('btnAddDomainRow')?.addEventListener('click', () => {
  editorDomainInputs.push('');
  renderPopupDomainRows();
  const inputs = $('edDomainsWrap')?.querySelectorAll('[data-pop-dom]');
  inputs?.[inputs.length - 1]?.focus();
});
$('edTitle')?.addEventListener('input', (e) => {
  if (e.target.value !== editorLastAutoTitle) {
    editorTitleManuallyEdited = Boolean(e.target.value.trim());
    if ($('edAutoHint')) $('edAutoHint').textContent = '';
  }
});
$('btnCloseSheet').addEventListener('click', closeSheet);
$('btnEditMode').addEventListener('click', () => {
  if (detailItem) openEditor(detailItem);
});

document.querySelectorAll('#kindFilterBar .chip').forEach((btn) => {
  btn.addEventListener('click', () => {
    vaultKindFilter = btn.dataset.kind || 'all';
    document.querySelectorAll('#kindFilterBar .chip').forEach((b) => {
      b.classList.toggle('active', b === btn);
    });
    loadVaultItems();
  });
});

document.querySelectorAll('#edKindChips .chip').forEach((btn) => {
  btn.addEventListener('click', () => {
    const nextKind = btn.dataset.edKind || 'login';
    if (nextKind !== 'login' && !editingItemId) {
      editorDomainInputs = [''];
    }
    applyEditorKind(nextKind);
  });
});

$('btnEdGen').addEventListener('click', async () => {
  const res = await sendBg({ type: 'POPUP_GENERATE_PASSWORD', mode: 'random', length: 22, includeSymbols: true });
  $('edPassword').value = res.password;
});

$('btnEdSave').addEventListener('click', async () => {
  if (editorSave) return;
  $('edErr').textContent = '';
  let resolvedUser = editorKind === 'secureNote' ? editingBaseUsername : $('edUsername').value.trim();
  let resolvedPass = editorKind === 'secureNote' ? editingBasePassword : $('edPassword').value;
  let devMeta = { ...editingBaseDevMeta };
  if (editorKind === 'login') {
    devMeta = {};
  } else if (editorKind === 'server') {
    const rawSrv = $('edSrvAddr').value;
    if (!editingItemId || rawSrv.trim() !== editingInitialServerAddress.trim()) {
      devMeta.serverEditorAddress = rawSrv;
    }
  } else if (editorKind === 'database') {
    const rawDb = $('edDbAddr').value;
    if (!editingItemId || rawDb.trim() !== editingInitialDatabaseAddress.trim()) {
      devMeta = databaseEditorMeta(devMeta, rawDb);
    }
  } else if (editorKind === 'secureNote') {
    devMeta.noteFormat = devMeta.noteFormat || 'text';
  }

  // Freeze the draft during validation and submission. Only the owner of
  // this save can close the sheet or release the controls when it completes.
  const ticket = {};
  setEditorSave(ticket);
  const revision = ++editorOtpRevision;
  try {
    const rawTotp = editorKind === 'login' ? $('edTotp').value.trim() : '';
    const cleanDomains = editorKind === 'login'
      ? editorDomainInputs.map((d) => d.trim()).filter(Boolean)
      : (editingBaseDomain ? [editingBaseDomain] : []);
    const request = {
      type: 'POPUP_SAVE_ITEM',
      existingId: editingItemId || undefined,
      vaultId: $('edVault')?.value || undefined,
      itemKind: editorKind,
      title: $('edTitle').value.trim(),
      domain: cleanDomains[0] || '',
      domains: cleanDomains,
      username: resolvedUser,
      password: resolvedPass,
      totpSecret: rawTotp,
      notes: $('edNotes').value.trim(),
      devMeta
    };
    if (rawTotp) {
      const preview = await sendBg({ type: 'POPUP_PREVIEW_OTP', raw: rawTotp });
      if (editorSave !== ticket || revision !== editorOtpRevision) return;
      if (!preview.valid) {
        $('edErr').textContent = t('otp.invalidFormat');
        return;
      }
    }
    await sendBg(request);
    if (editorSave !== ticket) return;

    closeSheet();
    showToast(t('app.savedEncrypted'));
    await refreshState();
  } catch (e) {
    if (editorSave === ticket) $('edErr').textContent = e.message || t('chrome.content.saveFailed');
  } finally {
    if (editorSave === ticket) setEditorSave(null);
  }
});

function setEditorSave(ticket) {
  editorSave = ticket;
  $('editorSheet').inert = !!ticket;
  $('btnEdSave').disabled = !!ticket;
}

// MARK: - OTP Import (Clipboard Text/Image + Active Tab QR + File + Ctrl+V Paste)
// The desktop parses and computes a single code with the same core used at save time.
// Keep the entire input in the editor, including non-default parameters and line breaks.
async function applyParsedOtpToEditor(rawText, sourceLabel, revision) {
  if (editorSave || revision !== editorOtpRevision || editorKind !== 'login') return false;
  const preview = $('edTotpPreview');
  preview.textContent = '';
  if (!rawText.trim()) return false;
  let otp;
  try {
    otp = await sendBg({ type: 'POPUP_PREVIEW_OTP', raw: rawText });
  } catch (err) {
    if (revision !== editorOtpRevision) return false;
    preview.textContent = err.message;
    preview.style.color = 'var(--danger)';
    return false;
  }
  if (revision !== editorOtpRevision) return false;
  if (!otp.valid) {
    preview.textContent = t('otp.invalidFormat');
    preview.style.color = 'var(--danger)';
    if (sourceLabel) showToast(preview.textContent);
    return false;
  }
  if (sourceLabel) {
    $('edTotp').value = rawText;
    if (!$('edTitle').value.trim() && otp.issuer) $('edTitle').value = otp.issuer;
    if (!$('edUsername').value.trim() && !editingHasProtectedPrimaryUsername && otp.account) {
      $('edUsername').value = otp.account;
    }
  }
  const split = otp.digits.length / 2;
  const code = otp.digits.slice(0, split) + ' ' + otp.digits.slice(split);
  preview.textContent = t(sourceLabel ? 'otp.importedSuccess' : 'otp.liveValid',
    { source: sourceLabel, code, seconds: otp.remaining });
  preview.style.color = 'var(--ok)';
  if (sourceLabel) showToast(preview.textContent);
  return true;
}

$('edTotp')?.addEventListener('input', () =>
  !editorSave && applyParsedOtpToEditor($('edTotp').value, '', ++editorOtpRevision));

$('btnEdTotpClipboard')?.addEventListener('click', async () => {
  if (editorSave) return;
  const revision = ++editorOtpRevision;
  try {
    if (navigator.clipboard?.read) {
      const items = await navigator.clipboard.read();
      for (const item of items) {
        const imgType = item.types.find((tp) => tp.startsWith('image/'));
        if (imgType) {
          const blob = await item.getType(imgType);
          const qrText = await decodeQrFromImageBlob(blob);
          if (qrText) {
            await applyParsedOtpToEditor(qrText, t('otp.srcClipboardImage'), revision);
            return;
          }
        }
        if (item.types.includes('text/plain')) {
          const blob = await item.getType('text/plain');
          const txt = (await blob.text()).trim();
          if (txt) {
            await applyParsedOtpToEditor(txt, t('otp.srcClipboardText'), revision);
            return;
          }
        }
      }
    }
    if (navigator.clipboard?.readText) {
      const txt = (await navigator.clipboard.readText()).trim();
      if (txt) {
        await applyParsedOtpToEditor(txt, t('otp.srcClipboardText'), revision);
        return;
      }
    }
    showToast(t('otp.errClipboardInvalid'));
  } catch (e) {
    showToast(e.message || t('otp.errClipboardEmpty'));
  }
});

$('btnEdTotpTabQr')?.addEventListener('click', async () => {
  if (editorSave) return;
  const revision = ++editorOtpRevision;
  try {
    const dataUrl = await new Promise((resolve, reject) => {
      chrome.tabs.captureVisibleTab(null, { format: 'png' }, (url) => {
        if (chrome.runtime.lastError || !url) reject(new Error(chrome.runtime.lastError?.message || t('otp.errNoQrInTab')));
        else resolve(url);
      });
    });
    const resp = await fetch(dataUrl);
    const blob = await resp.blob();
    const qrText = await decodeQrFromImageBlob(blob);
    if (revision !== editorOtpRevision) return;
    if (!qrText) {
      $('edTotpPreview').textContent = t('otp.errNoQrInTab');
      $('edTotpPreview').style.color = 'var(--danger)';
      showToast(t('otp.errNoQrInTab'));
      return;
    }
    await applyParsedOtpToEditor(qrText, t('otp.srcActiveTab'), revision);
  } catch (e) {
    showToast(e.message);
  }
});

$('btnEdTotpFile')?.addEventListener('click', () => $('edTotpFileInput')?.click());
$('edTotpFileInput')?.addEventListener('change', async (e) => {
  const file = e.target.files?.[0];
  if (!file || editorSave) return;
  const revision = ++editorOtpRevision;
  try {
    const qrText = await decodeQrFromImageBlob(file);
    if (revision !== editorOtpRevision) return;
    if (!qrText) {
      showToast(t('otp.errNoQrInImage'));
      return;
    }
    await applyParsedOtpToEditor(qrText, t('otp.srcImageFile'), revision);
  } catch (err) {
    showToast(err.message);
  } finally {
    e.target.value = '';
  }
});

$('editorSheet')?.addEventListener('paste', async (e) => {
  if (editorSave || $('editorForm').classList.contains('hidden')) return;
  const items = Array.from(e.clipboardData?.items || []);
  const imgItem = items.find((it) => it.type.startsWith('image/'));
  if (!imgItem) return;
  const blob = imgItem.getAsFile();
  if (!blob) return;
  e.preventDefault();
  const revision = ++editorOtpRevision;
  try {
    const qrText = await decodeQrFromImageBlob(blob);
    if (revision !== editorOtpRevision) return;
    if (!qrText) {
      showToast(t('otp.errNoQrInImage'));
      return;
    }
    await applyParsedOtpToEditor(qrText, t('otp.srcClipboardImage'), revision);
  } catch (err) {
    showToast(err.message);
  }
});

$('siteSearch').addEventListener('input', renderSiteTab);
$('vaultSearch').addEventListener('input', loadVaultItems);

$('btnQuickVaultCancel')?.addEventListener('click', () => {
  $('quickCreateVaultForm').classList.add('hidden');
  $('quickVaultErr').textContent = '';
});
$('btnQuickVaultCreate')?.addEventListener('click', async () => {
  const name = $('quickVaultName').value.trim();
  if (!name) {
    $('quickVaultErr').textContent = t('vault.errEmptyName');
    return;
  }
  $('quickVaultErr').textContent = '';
  try {
    const res = await sendBg({ type: 'POPUP_CREATE_VAULT', name, icon: 'lock', color: 'indigo' });
    $('quickCreateVaultForm').classList.add('hidden');
    $('quickVaultName').value = '';
    if (res?.vault?.id) vaultFilterId = res.vault.id;
    showToast(t('vault.createdToast', { name }));
    await refreshState();
  } catch (e) {
    $('quickVaultErr').textContent = e.message;
  }
});
$('quickVaultName')?.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') $('btnQuickVaultCreate').click();
});

$('genModeRandom').addEventListener('click', () => {
  genMode = 'random';
  $('genModeRandom').classList.add('active');
  $('genModePhrase').classList.remove('active');
  $('genRandomOpts').classList.remove('hidden');
  $('genPhraseOpts').classList.add('hidden');
  runGenerator();
});
$('genModePhrase').addEventListener('click', () => {
  genMode = 'passphrase';
  $('genModePhrase').classList.add('active');
  $('genModeRandom').classList.remove('active');
  $('genPhraseOpts').classList.remove('hidden');
  $('genRandomOpts').classList.add('hidden');
  runGenerator();
});
$('genLenRange').addEventListener('input', () => {
  $('genLenVal').textContent = $('genLenRange').value;
  runGenerator();
});
$('genSymbols').addEventListener('change', runGenerator);
$('genWordsRange').addEventListener('input', () => {
  $('genWordsVal').textContent = $('genWordsRange').value;
  runGenerator();
});
$('btnRegenerate').addEventListener('click', runGenerator);
$('btnCopyGen').addEventListener('click', () => copySecret($('genPreview').textContent, '生成的密码'));

$('btnUnlock').onclick = () => requestUnlock();
$('btnUnlockPassword').onclick = () => requestUnlock(true);
$('btnReconnectNative').onclick = () => refreshState({ retry: true });
$('btnBrowserShortcut').onclick = async () => {
  const url = navigator.userAgent.includes('Edg/') ? 'edge://extensions/shortcuts' : 'chrome://extensions/shortcuts';
  try { await chrome.tabs.create({ url }); }
  catch { showToast(url); }
};

// Any use of the popup restarts the desktop's idle timer. Report it at most every 10 seconds.
let reportedAt = 0;
for (const type of ['pointerdown', 'keydown', 'wheel']) {
  addEventListener(type, (event) => {
    if (!event.isTrusted || !appState || appState.locked || Date.now() - reportedAt < 10000) return;
    reportedAt = Date.now();
    sendBg({ type: 'POPUP_ACTIVITY' }).catch(() => {});
  }, { capture: true, passive: true });
}

(async () => {
  const { name, version_name: version } = chrome.runtime.getManifest();
  if (version?.endsWith('-debug')) document.querySelector('.brand-title').textContent = name;
  await initI18n();
  onLocaleChange(() => {
    if (appState) render();
  });
  // Opening the popup is the user's request. A locked vault goes straight to verification.
  await refreshState({ request: true, userGesture: true });
  if (!welcome && appState.canUnlock && !appState.unlock) await requestUnlock();
  const timer = setInterval(() => {
    if (welcome && !appState?.locked) { clearInterval(timer); return; }
    refreshState({ poll: true, request: !['denied', 'revoked'].includes(appState?.state) });
  }, 1000);
})();
