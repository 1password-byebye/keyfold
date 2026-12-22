/* Keyfold for Windows — icon system (parity with iOS / macOS KeyfoldUI `PlatformLogoView`, `KeyfoldIconTile`).
 *
 * - One color per icon (currentColor). Outline by default; filled only for state (favorite,
 *   verified) or when drawn on a solid fill (identity avatar, vault badge).
 * - Row-leading icons sit in a tint tile with radius = 0.295 × size; item emblems use the same ratio.
 * - Item emblems: single-color brand mark on the logo tile, Microsoft squares, outline glyph for
 *   developer kinds, otherwise a monogram whose tone comes from a hash shared by every platform.
 */
'use strict';

(function (root) {
  // Outline glyphs: 24×24 viewBox, stroked with currentColor (width 1.8, round caps and joins).
  // Keylines: circle Ø17–18, square 16.5, landscape 18 × 13–15, portrait 14 × 18; live area 3–21.
  // Same drawings as the Chrome kit (popup.js / content.js) and Android KeyfoldIcons.kt.
  const OUTLINE = {
    gear: '<path d="M9.84 5.34L10.31 2.65A9.5 9.5 0 0 1 13.69 2.65L14.16 5.34A7 7 0 0 1 16.68 6.8L19.25 5.86A9.5 9.5 0 0 1 20.94 8.79L18.85 10.55A7 7 0 0 1 18.85 13.45L20.94 15.21A9.5 9.5 0 0 1 19.25 18.14L16.68 17.2A7 7 0 0 1 14.16 18.66L13.69 21.35A9.5 9.5 0 0 1 10.31 21.35L9.84 18.66A7 7 0 0 1 7.32 17.2L4.75 18.14A9.5 9.5 0 0 1 3.06 15.21L5.15 13.45A7 7 0 0 1 5.15 10.55L3.06 8.79A9.5 9.5 0 0 1 4.75 5.86L7.32 6.8A7 7 0 0 1 9.84 5.34z"/><circle cx="12" cy="12" r="3"/>',
    sliders: '<path d="M3.75 6.5h3.5M11.75 6.5h8.5M3.75 12h9.5M17.75 12h2.5M3.75 17.5h5.5M13.75 17.5h6.5"/><circle cx="9.5" cy="6.5" r="2.25"/><circle cx="15.5" cy="12" r="2.25"/><circle cx="11.5" cy="17.5" r="2.25"/>',
    keyboard: '<rect x="2.5" y="5" width="19" height="14" rx="2.75"/><path d="M6.5 9h.01M10.17 9h.01M13.83 9h.01M17.5 9h.01M6.5 12.25h.01M10.17 12.25h.01M13.83 12.25h.01M17.5 12.25h.01M8.5 15.5h7"/>',
    search: '<circle cx="10.75" cy="10.75" r="6.75"/><path d="M15.65 15.65 20.5 20.5"/>',
    key: '<circle cx="8.25" cy="15.75" r="4.6"/><path d="M11.5 12.5 19.5 4.5M16.75 7.25l2.75 2.75M13.75 10.25l2.25 2.25"/>',
    keyH: '<circle cx="7.5" cy="12" r="4.1"/><path d="M11.6 12h8.9v3M17.25 12v2.25"/>',
    terminal: '<rect x="3" y="4.5" width="18" height="15" rx="2.75"/><path d="M7.5 9.5 10.25 12 7.5 14.5M12.75 14.5h3.75"/>',
    cylinder: '<ellipse cx="12" cy="6.25" rx="7" ry="2.75"/><path d="M5 6.25v11.5c0 1.52 3.13 2.75 7 2.75s7-1.23 7-2.75V6.25M5 12c0 1.52 3.13 2.75 7 2.75s7-1.23 7-2.75"/>',
    docText: '<path d="M13.75 3H7.5A2.5 2.5 0 0 0 5 5.5v13A2.5 2.5 0 0 0 7.5 21h9a2.5 2.5 0 0 0 2.5-2.5V8.25zM13.75 3v3.75a1.5 1.5 0 0 0 1.5 1.5H19"/><path d="M8.75 12.75h6.5M8.75 16.25h4"/>',
    docArrowDown: '<path d="M13.75 3H7.5A2.5 2.5 0 0 0 5 5.5v13A2.5 2.5 0 0 0 7.5 21h9a2.5 2.5 0 0 0 2.5-2.5V8.25zM13.75 3v3.75a1.5 1.5 0 0 0 1.5 1.5H19"/><path d="M12 11.25v6M9.5 14.75 12 17.25l2.5-2.5"/>',
    lockDoc: '<path d="M13.75 3H7.5A2.5 2.5 0 0 0 5 5.5v13A2.5 2.5 0 0 0 7.5 21h9a2.5 2.5 0 0 0 2.5-2.5V8.25zM13.75 3v3.75a1.5 1.5 0 0 0 1.5 1.5H19"/><rect x="9" y="14" width="6" height="4.75" rx="1.25" fill="currentColor" stroke="none"/><path d="M10.25 14v-1.25a1.75 1.75 0 0 1 3.5 0V14"/>',
    serverRack: '<rect x="3.5" y="4" width="17" height="7" rx="2.25"/><rect x="3.5" y="13" width="17" height="7" rx="2.25"/><circle cx="7.25" cy="7.5" r="1.15" fill="currentColor" stroke="none"/><circle cx="7.25" cy="16.5" r="1.15" fill="currentColor" stroke="none"/><path d="M11 7.5h5.75M11 16.5h5.75"/>',
    briefcase: '<rect x="3" y="7.25" width="18" height="13" rx="2.75"/><path d="M8.75 7.25v-1.5A1.75 1.75 0 0 1 10.5 4h3a1.75 1.75 0 0 1 1.75 1.75v1.5M3 13h18"/>',
    globe: '<circle cx="12" cy="12" r="8.75"/><ellipse cx="12" cy="12" rx="3.6" ry="8.75"/><path d="M3.25 12h17.5"/>',
    star: '<path d="M12 3.75L14.51 9.39L20.65 10.04L16.07 14.17L17.35 20.21L12 17.13L6.65 20.21L7.93 14.17L3.35 10.04L9.49 9.39z"/>',
    person2: '<circle cx="9" cy="7.75" r="3.5"/><path d="M2.75 19.75c0-3.45 2.8-5.75 6.25-5.75s6.25 2.3 6.25 5.75"/><path d="M15.25 4.45a3.5 3.5 0 0 1 0 6.6M17.6 14.35c2.15.75 3.65 2.75 3.65 5.4"/>',
    branch: '<path d="M12 20.5V15c0-3.25-5.5-4.5-5.5-10.5M12 15c0-3.25 5.5-4.5 5.5-10.5M3.75 7.25 6.5 4.5l2.75 2.75M14.75 7.25l2.75-2.75 2.75 2.75"/>',
    sync: '<path d="M4 12A8 8 0 0 1 18.3 7.07M18.52 3.98L18.3 7.07L15.25 6.54"/><path d="M20 12A8 8 0 0 1 5.7 16.93M5.48 20.02L5.7 16.93L8.75 17.46"/>',
    puzzle: '<path d="M5.5 6.75h3.1a2.15 2.15 0 1 1 3.8 0h3.1a2 2 0 0 1 2 2v3.1a2.15 2.15 0 1 1 0 3.8v3.1a2 2 0 0 1-2 2h-3.1a2.15 2.15 0 1 0-3.8 0H5.5a2 2 0 0 1-2-2v-3.1a2.15 2.15 0 1 0 0-3.8v-3.1a2 2 0 0 1 2-2z"/>',
    importTray: '<path d="M12 3.75v10.5M7.75 10 12 14.25 16.25 10M3.75 14.75v3A2.75 2.75 0 0 0 6.5 20.5h11a2.75 2.75 0 0 0 2.75-2.75v-3"/>',
    shieldCheck: '<path d="M12 3 19.25 5.9v5.35c0 4.5-3 8.1-7.25 9.75-4.25-1.65-7.25-5.25-7.25-9.75V5.9z"/><path d="M8.75 12.1 11 14.35l4.25-4.5"/>',
    lockShield: '<path d="M12 3 19.25 5.9v5.35c0 4.5-3 8.1-7.25 9.75-4.25-1.65-7.25-5.25-7.25-9.75V5.9z"/><circle cx="12" cy="10.6" r="1.65" fill="currentColor" stroke="none"/><path d="M12 11.5v3.25"/>',
    lock: '<rect x="4.75" y="10.5" width="14.5" height="10.25" rx="2.75"/><path d="M8.25 10.5V7.75a3.75 3.75 0 0 1 7.5 0v2.75"/>',
    lockRotation: '<path d="M18.76 7.27A8.25 8.25 0 1 1 11.28 3.78M8.89 1.98L11.28 3.78L9.23 5.98"/><rect x="9" y="11.25" width="6" height="5" rx="1.25" fill="currentColor" stroke="none"/><path d="M10.25 11.25V10a1.75 1.75 0 0 1 3.5 0v1.25"/>',
    squareStack: '<path d="M12.9 3.7a2 2 0 0 0-1.8 0L4.2 7.15a.95.95 0 0 0 0 1.7l6.9 3.45a2 2 0 0 0 1.8 0l6.9-3.45a.95.95 0 0 0 0-1.7zM3.75 12.25l7.35 3.7a2 2 0 0 0 1.8 0l7.35-3.7M3.75 16.25l7.35 3.7a2 2 0 0 0 1.8 0l7.35-3.7"/>',
    creditcard: '<rect x="3" y="5.5" width="18" height="13" rx="2.75"/><path d="M3 10h18M7 14.5h3.5"/>',
    dotRadiowaves: '<circle cx="12" cy="12" r="1.75" fill="currentColor" stroke="none"/><path d="M8.75 8.75a4.6 4.6 0 0 0 0 6.5M15.25 8.75a4.6 4.6 0 0 1 0 6.5M5.75 5.75a8.85 8.85 0 0 0 0 12.5M18.25 5.75a8.85 8.85 0 0 1 0 12.5"/>',
    personBadgePlus: '<circle cx="10" cy="7.75" r="3.75"/><path d="M3.5 20c.35-3.7 3.05-6.25 6.5-6.25 1.4 0 2.65.4 3.7 1.1M18.25 14v6.5M15 17.25h6.5"/>',
    laptop: '<rect x="4.5" y="5" width="15" height="10.5" rx="2"/><path d="M2.5 19h19"/>',
    phone: '<rect x="6.5" y="2.75" width="11" height="18.5" rx="2.75"/><path d="M10.75 18h2.5"/>',
    pencil: '<path d="M4.5 19.5l.85-3.85L15.6 5.4a2.05 2.05 0 0 1 2.9 0l.1.1a2.05 2.05 0 0 1 0 2.9L8.35 18.65zM13.75 7.25l3 3"/>',
    trash: '<path d="M4 6.5h16M9.25 6.5V5a1.5 1.5 0 0 1 1.5-1.5h2.5a1.5 1.5 0 0 1 1.5 1.5v1.5M6 6.5l.85 12.1a2 2 0 0 0 2 1.9h6.3a2 2 0 0 0 2-1.9L18 6.5M10 10.5v6M14 10.5v6"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    xmark: '<path d="M6.5 6.5l11 11M17.5 6.5l-11 11"/>',
    eye: '<path d="M2.75 12C4.75 8 8.1 5.75 12 5.75S19.25 8 21.25 12C19.25 16 15.9 18.25 12 18.25S4.75 16 2.75 12z"/><circle cx="12" cy="12" r="3"/>',
    halfCircle: '<circle cx="12" cy="12" r="8.5"/><path d="M12 3.5a8.5 8.5 0 0 0 0 17z" fill="currentColor" stroke="none"/>',
    chevronLeft: '<path d="M15 5.75 8.75 12 15 18.25"/>',
    chevronRight: '<path d="M9 5.75 15.25 12 9 18.25"/>',
    chevronDown: '<path d="M5.75 9 12 15.25 18.25 9"/>',
    check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
    copy: '<rect x="8.75" y="8.75" width="12.25" height="12.25" rx="2.75"/><path d="M15.25 8.75v-3A2.75 2.75 0 0 0 12.5 3H5.75A2.75 2.75 0 0 0 3 5.75v6.75a2.75 2.75 0 0 0 2.75 2.75h3"/>',
    clipboard: '<path d="M8.75 4.75h-1.5A2.25 2.25 0 0 0 5 7v11.75A2.25 2.25 0 0 0 7.25 21h9.5A2.25 2.25 0 0 0 19 18.75V7a2.25 2.25 0 0 0-2.25-2.25h-1.5"/><rect x="8.75" y="3" width="6.5" height="3.5" rx="1.25"/><path d="M8.75 11.75h6.5M8.75 15.5h4"/>',
    photo: '<rect x="3" y="4.5" width="18" height="15" rx="2.75"/><circle cx="8.75" cy="9.5" r="1.75"/><path d="M20.75 15.5l-4.4-4.15a1.25 1.25 0 0 0-1.7 0L6.75 19.25"/>',
    timer: '<circle cx="12" cy="13.25" r="7.5"/><path d="M10 2.75h4M12 2.75v3M12 13.25V9.5"/>',
    dice: '<rect x="3.75" y="3.75" width="16.5" height="16.5" rx="3.75"/><circle cx="8.4" cy="8.4" r="1.25" fill="currentColor" stroke="none"/><circle cx="15.6" cy="8.4" r="1.25" fill="currentColor" stroke="none"/><circle cx="12" cy="12" r="1.25" fill="currentColor" stroke="none"/><circle cx="8.4" cy="15.6" r="1.25" fill="currentColor" stroke="none"/><circle cx="15.6" cy="15.6" r="1.25" fill="currentColor" stroke="none"/>',
    archive: '<rect x="3" y="4" width="18" height="5" rx="1.5"/><path d="M4.75 9v8.5A2.5 2.5 0 0 0 7.25 20h9.5a2.5 2.5 0 0 0 2.5-2.5V9M10 12.75h4"/>',
    restore: '<path d="M4.27 14.07A8 8 0 1 0 9.93 4.27M12.6 5.63L9.93 4.27L11.56 1.76"/>',
    recentlyDeleted: '<path d="M6.25 3.5h11.5M6.25 20.5h11.5M7.75 3.5v2.4c0 2.3 1.6 4.2 4.25 6.1 2.65-1.9 4.25-3.8 4.25-6.1V3.5M7.75 20.5v-2.4c0-2.3 1.6-4.2 4.25-6.1 2.65 1.9 4.25 3.8 4.25 6.1v2.4"/><path d="M9.5 18.75c.45-1.2 1.3-2.05 2.5-2.85 1.2.8 2.05 1.65 2.5 2.85z" fill="currentColor" stroke="none"/>'
  };

  // Filled glyphs: state or solid-fill contexts. Holes use the even-odd rule, never masks.
  const FILLED = {
    starFill: '<path d="M12 3.75L14.51 9.39L20.65 10.04L16.07 14.17L17.35 20.21L12 17.13L6.65 20.21L7.93 14.17L3.35 10.04L9.49 9.39z" fill="currentColor"/>',
    personFill: '<circle cx="12" cy="7.75" r="4.25" fill="currentColor" stroke="none"/><path d="M4 19.75c0-3.9 3.6-6.75 8-6.75s8 2.85 8 6.75c0 .7-.55 1.25-1.25 1.25H5.25C4.55 21 4 20.45 4 19.75z" fill="currentColor" stroke="none"/>',
    briefcaseFill: '<path d="M8.75 7v-1.25A1.75 1.75 0 0 1 10.5 4h3a1.75 1.75 0 0 1 1.75 1.75V7"/><path d="M5.75 7h12.5A2.75 2.75 0 0 1 21 9.75V12H3V9.75A2.75 2.75 0 0 1 5.75 7zM3 13.75h18v3.5A2.75 2.75 0 0 1 18.25 20H5.75A2.75 2.75 0 0 1 3 17.25z" fill="currentColor" stroke="none"/>',
    houseFill: '<path d="M12 4.25 19.5 10.4V19.75H14.5V15.25H9.5V19.75H4.5V10.4z" fill="currentColor"/>',
    shieldCheckFill: '<path d="M12 2.6 19.85 5.75v5.5c0 4.85-3.25 8.7-7.85 10.45-4.6-1.75-7.85-5.6-7.85-10.45v-5.5zM9.5 11.53 11.02 13.04 14.53 9.3A1 1 0 0 1 15.99 10.68L11.75 15.2a1 1 0 0 1-1.45.02L8.08 12.95A1 1 0 0 1 9.5 11.53z" fill="currentColor" stroke="none" fill-rule="evenodd"/>',
    lockFill: '<rect x="4.75" y="10.5" width="14.5" height="10.25" rx="2.75" fill="currentColor" stroke="none"/><path d="M8.25 10.5V7.75a3.75 3.75 0 0 1 7.5 0v2.75"/>',
    creditcardFill: '<path d="M5.75 5h12.5A2.75 2.75 0 0 1 21 7.75V9H3V7.75A2.75 2.75 0 0 1 5.75 5zM3 11h18v5.25A2.75 2.75 0 0 1 18.25 19H5.75A2.75 2.75 0 0 1 3 16.25zM6.75 14.75a.75.75 0 0 0 0 1.5h3.5a.75.75 0 0 0 0-1.5z" fill="currentColor" stroke="none" fill-rule="evenodd"/>',
    folderFill: '<path d="M3 7.25A2.25 2.25 0 0 1 5.25 5h3.5c.6 0 1.15.25 1.55.65L11.75 7.1h7A2.25 2.25 0 0 1 21 9.35v8.4A2.25 2.25 0 0 1 18.75 20H5.25A2.25 2.25 0 0 1 3 17.75z" fill="currentColor" stroke="none"/>',
    serverRackFill: '<path d="M5.75 4h12.5a2.25 2.25 0 0 1 2.25 2.25v2.5a2.25 2.25 0 0 1 -2.25 2.25h-12.5a2.25 2.25 0 0 1 -2.25 -2.25v-2.5a2.25 2.25 0 0 1 2.25 -2.25zM6.1 7.5a1.15 1.15 0 1 0 2.3 0a1.15 1.15 0 1 0 -2.3 0zM5.75 13h12.5a2.25 2.25 0 0 1 2.25 2.25v2.5a2.25 2.25 0 0 1 -2.25 2.25h-12.5a2.25 2.25 0 0 1 -2.25 -2.25v-2.5a2.25 2.25 0 0 1 2.25 -2.25zM6.1 16.5a1.15 1.15 0 1 0 2.3 0a1.15 1.15 0 1 0 -2.3 0z" fill="currentColor" stroke="none" fill-rule="evenodd"/>'
  };

  // Identity glyphs (wire values from IdentityGlyph) are always filled: white on the navy avatar.
  const IDENTITY_GLYPH = { user: 'personFill', work: 'briefcaseFill', house: 'houseFill', shield: 'shieldCheckFill', star: 'starFill' };
  // Vault icons (wire values from VaultIcon) mirror the filled SF Symbols on Apple platforms.
  const VAULT_GLYPH = {
    lock: 'lockFill', user: 'personFill', work: 'briefcaseFill', house: 'houseFill', server: 'serverRackFill',
    creditCard: 'creditcardFill', shield: 'shieldCheckFill', star: 'starFill', folder: 'folderFill'
  };
  const KIND_GLYPH = { login: 'globe', apiCredential: 'keyH', server: 'terminal', database: 'cylinder', secureNote: 'docText' };

  // Single-color platform marks. Path data: Simple Icons (https://simpleicons.org), CC0-1.0,
  // 24×24 viewBox, nonzero fill. Trademarks belong to their respective owners.
  const BRAND_PATHS = {
    github: 'M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12',
    google: 'M12.48 10.92v3.28h7.84c-.24 1.84-.853 3.187-1.787 4.133-1.147 1.147-2.933 2.4-6.053 2.4-4.827 0-8.6-3.893-8.6-8.72s3.773-8.72 8.6-8.72c2.6 0 4.507 1.027 5.907 2.347l2.307-2.307C18.747 1.44 16.133 0 12.48 0 5.867 0 .307 5.387.307 12s5.56 12 12.173 12c3.573 0 6.267-1.173 8.373-3.36 2.16-2.16 2.84-5.213 2.84-7.667 0-.76-.053-1.467-.173-2.053H12.48z',
    apple: 'M12.152 6.896c-.948 0-2.415-1.078-3.96-1.04-2.04.027-3.91 1.183-4.961 3.014-2.117 3.675-.546 9.103 1.519 12.09 1.013 1.454 2.208 3.09 3.792 3.039 1.52-.065 2.09-.987 3.935-.987 1.831 0 2.35.987 3.96.948 1.637-.026 2.676-1.48 3.676-2.948 1.156-1.688 1.636-3.325 1.662-3.415-.039-.013-3.182-1.221-3.22-4.857-.026-3.04 2.48-4.494 2.597-4.559-1.429-2.09-3.623-2.324-4.39-2.376-2-.156-3.675 1.09-4.61 1.09zM15.53 3.83c.843-1.012 1.4-2.427 1.245-3.83-1.207.052-2.662.805-3.532 1.818-.78.896-1.454 2.338-1.273 3.714 1.338.104 2.715-.688 3.559-1.701',
    figma: 'M15.852 8.981h-4.588V0h4.588c2.476 0 4.49 2.014 4.49 4.49s-2.014 4.491-4.49 4.491zM12.735 7.51h3.117c1.665 0 3.019-1.355 3.019-3.019s-1.355-3.019-3.019-3.019h-3.117V7.51zm0 1.471H8.148c-2.476 0-4.49-2.014-4.49-4.49S5.672 0 8.148 0h4.588v8.981zm-4.587-7.51c-1.665 0-3.019 1.355-3.019 3.019s1.354 3.02 3.019 3.02h3.117V1.471H8.148zm4.587 15.019H8.148c-2.476 0-4.49-2.014-4.49-4.49s2.014-4.49 4.49-4.49h4.588v8.98zM8.148 8.981c-1.665 0-3.019 1.355-3.019 3.019s1.355 3.019 3.019 3.019h3.117V8.981H8.148zM8.172 24c-2.489 0-4.515-2.014-4.515-4.49s2.014-4.49 4.49-4.49h4.588v4.441c0 2.503-2.047 4.539-4.563 4.539zm-.024-7.51a3.023 3.023 0 0 0-3.019 3.019c0 1.665 1.365 3.019 3.044 3.019 1.705 0 3.093-1.376 3.093-3.068v-2.97H8.148zm7.704 0h-.098c-2.476 0-4.49-2.014-4.49-4.49s2.014-4.49 4.49-4.49h.098c2.476 0 4.49 2.014 4.49 4.49s-2.014 4.49-4.49 4.49zm-.097-7.509c-1.665 0-3.019 1.355-3.019 3.019s1.355 3.019 3.019 3.019h.098c1.665 0 3.019-1.355 3.019-3.019s-1.355-3.019-3.019-3.019h-.098z',
    dropbox: 'M6 1.807L0 5.629l6 3.822 6.001-3.822L6 1.807zM18 1.807l-6 3.822 6 3.822 6-3.822-6-3.822zM0 13.274l6 3.822 6.001-3.822L6 9.452l-6 3.822zM18 9.452l-6 3.822 6 3.822 6-3.822-6-3.822zM6 18.371l6.001 3.822 6-3.822-6-3.822L6 18.371z',
    notion: 'M4.459 4.208c.746.606 1.026.56 2.428.466l13.215-.793c.28 0 .047-.28-.046-.326L17.86 1.968c-.42-.326-.981-.7-2.055-.607L3.01 2.295c-.466.046-.56.28-.374.466zm.793 3.08v13.904c0 .747.373 1.027 1.214.98l14.523-.84c.841-.046.935-.56.935-1.167V6.354c0-.606-.233-.933-.748-.887l-15.177.887c-.56.047-.747.327-.747.933zm14.337.745c.093.42 0 .84-.42.888l-.7.14v10.264c-.608.327-1.168.514-1.635.514-.748 0-.935-.234-1.495-.933l-4.577-7.186v6.952L12.21 19s0 .84-1.168.84l-3.222.186c-.093-.186 0-.653.327-.746l.84-.233V9.854L7.822 9.76c-.094-.42.14-1.026.793-1.073l3.456-.233 4.764 7.279v-6.44l-1.215-.139c-.093-.514.28-.887.747-.933zM1.936 1.035l13.31-.98c1.634-.14 2.055-.047 3.082.7l4.249 2.986c.7.513.934.653.934 1.213v16.378c0 1.026-.373 1.634-1.68 1.726l-15.458.934c-.98.047-1.448-.093-1.962-.747l-3.129-4.06c-.56-.747-.793-1.306-.793-1.96V2.667c0-.839.374-1.54 1.447-1.632z',
    cloudflare: 'M16.5088 16.8447c.1475-.5068.0908-.9707-.1553-1.3154-.2246-.3164-.6045-.499-1.0615-.5205l-8.6592-.1123a.1559.1559 0 0 1-.1333-.0713c-.0283-.042-.0351-.0986-.021-.1553.0278-.084.1123-.1484.2036-.1562l8.7359-.1123c1.0351-.0489 2.1601-.8868 2.5537-1.9136l.499-1.3013c.0215-.0561.0293-.1128.0147-.168-.5625-2.5463-2.835-4.4453-5.5499-4.4453-2.5039 0-4.6284 1.6177-5.3876 3.8614-.4927-.3658-1.1187-.5625-1.794-.499-1.2026.119-2.1665 1.083-2.2861 2.2856-.0283.31-.0069.6128.0635.894C1.5683 13.171 0 14.7754 0 16.752c0 .1748.0142.3515.0352.5273.0141.083.0844.1475.1689.1475h15.9814c.0909 0 .1758-.0645.2032-.1553l.12-.4268zm2.7568-5.5634c-.0771 0-.1611 0-.2383.0112-.0566 0-.1054.0415-.127.0976l-.3378 1.1744c-.1475.5068-.0918.9707.1543 1.3164.2256.3164.6055.498 1.0625.5195l1.8437.1133c.0557 0 .1055.0263.1329.0703.0283.043.0351.1074.0214.1562-.0283.084-.1132.1485-.204.1553l-1.921.1123c-1.041.0488-2.1582.8867-2.5527 1.914l-.1406.3585c-.0283.0713.0215.1416.0986.1416h6.5977c.0771 0 .1474-.0489.169-.126.1122-.4082.1757-.837.1757-1.2803 0-2.6025-2.125-4.727-4.7344-4.727'
  };
  // Brand hue where it reads on both tiles; near-black marks follow the ink color instead.
  const BRAND_COLOR = {
    github: 'var(--ink)', google: '#4285F4', apple: 'var(--ink)', figma: '#F24E1E',
    dropbox: 'var(--brand-dropbox)', notion: 'var(--ink)', cloudflare: '#F38020'
  };

  // Order matters: it is the tone index of the cross-platform hash.
  const MONOGRAM_TONES = ['cobalt', 'teal', 'violet', 'amber', 'rose', 'slate'];

  // Outline glyph boxes are drawn with ~2.5 px padding, so they render at 1.4× the SF Symbols
  // point-size ratio from the spec to look the same size as on iOS.
  const SYMBOL_BOX = 1.4;

  function esc(s) {
    return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  const px = (n) => `${Math.round(n * 10) / 10}px`;

  /** Inline SVG for a named glyph. `size` in px (omit to size with CSS / 1em). */
  function icon(name, opts = {}) {
    const body = OUTLINE[name] || FILLED[name];
    if (!body) return '';
    const cls = `kf-ico${opts.cls ? ` ${opts.cls}` : ''}`;
    // Inline style so an explicit size wins over contextual `.kf-ico` sizing rules.
    const css = [
      opts.size ? `width:${px(opts.size)};height:${px(opts.size)}` : '',
      opts.color ? `color:${opts.color}` : ''
    ].filter(Boolean).join(';');
    const style = css ? ` style="${css}"` : '';
    return `<svg class="${cls}"${style} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${body}</svg>`;
  }

  /** Row-leading icon tile: tint squircle, brand glyph ≈ 0.45 × size. */
  function tile(name, size = 34, opts = {}) {
    const tone = opts.tone || 'brand';
    return `<span class="kf-tile tone-${tone}" style="width:${px(size)};height:${px(size)};border-radius:${px(size * 0.295)}" aria-hidden="true">${icon(name, { size: size * 0.45 * SYMBOL_BOX })}</span>`;
  }

  function matchesHost(host, targets) {
    return targets.some((t) => host === t || host.endsWith(`.${t}`));
  }

  function brandMarkFor(domain) {
    const d = String(domain || '').trim().toLowerCase();
    if (!d) return null;
    if (matchesHost(d, ['github.com'])) return 'github';
    if (matchesHost(d, ['google.com', 'gmail.com'])) return 'google';
    if (matchesHost(d, ['apple.com', 'icloud.com', 'me.com'])) return 'apple';
    if (matchesHost(d, ['figma.com'])) return 'figma';
    if (matchesHost(d, ['dropbox.com'])) return 'dropbox';
    if (matchesHost(d, ['notion.so', 'notion.com'])) return 'notion';
    if (matchesHost(d, ['cloudflare.com'])) return 'cloudflare';
    return null;
  }

  /** First letter or digit (by code point), uppercased; CJK has no case and stays as-is. */
  function initialOf(text) {
    for (const ch of String(text || '').trim()) {
      if (/[\p{L}\p{N}]/u.test(ch)) return ch.toUpperCase();
    }
    return null;
  }

  /** Stable tone shared with iOS / Android / Chrome: h = 7; h = h * 31 + codePoint (mod 2^32). */
  function monogramTone(seed) {
    let h = 7;
    for (const ch of String(seed || '').toLowerCase()) {
      h = (Math.imul(h, 31) + ch.codePointAt(0)) >>> 0;
    }
    return MONOGRAM_TONES[h % MONOGRAM_TONES.length];
  }

  /** Item emblem for list rows and detail headers (PlatformLogoView). Returns an HTML string. */
  function emblem({ domain = '', domains = null, title = '', size = 38, kind = 'login' } = {}) {
    const list = (Array.isArray(domains) && domains.length ? domains : (domain ? [domain] : []))
      .map((x) => String(x || '').trim().toLowerCase())
      .filter(Boolean);
    const d = list[0] || '';
    const shape = `width:${px(size)};height:${px(size)};border-radius:${px(size * 0.295)}`;
    const large = size >= 60 ? ' kf-emblem-lg' : '';
    const wrap = (variant, inner) => `<span class="kf-emblem ${variant}${large}" style="${shape}" aria-hidden="true">${inner}</span>`;
    const symbol = (name) => wrap('kf-emblem-symbol', icon(name, { size: size * 0.42 * SYMBOL_BOX }));

    if (kind && kind !== 'login' && KIND_GLYPH[kind]) return symbol(KIND_GLYPH[kind]);

    for (const host of list) {
      const mark = brandMarkFor(host);
      if (mark) {
        const g = px(size * 0.54);
        return wrap('kf-emblem-brand', `<svg width="${g}" height="${g}" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path fill="${BRAND_COLOR[mark]}" d="${BRAND_PATHS[mark]}"/></svg>`);
      }
      if (matchesHost(host, ['microsoft.com', 'live.com', 'office.com', 'outlook.com', 'microsoftonline.com'])) {
        const gap = px(Math.max(1.5, size * 0.035));
        const box = px(size * 0.46);
        return wrap('kf-emblem-brand', `<span class="kf-ms" style="width:${box};height:${box};gap:${gap}"><i></i><i></i><i></i><i></i></span>`);
      }
    }
    if (list.some((host) => host.startsWith('nas.') || host.endsWith('.arpa') || matchesHost(host, ['synology.com', 'synology.me', 'quickconnect.to']))) {
      return symbol('serverRack');
    }
    if (list.some((host) => host.startsWith('corp.') || host.startsWith('sso.') || host.endsWith('.internal'))) {
      return symbol('briefcase');
    }

    const seed = title ? String(title) : d;
    const letter = initialOf(seed);
    if (!letter) return symbol('globe');
    return wrap(`kf-emblem-mono tone-${monogramTone(seed)}`, `<span style="font-size:${px(size * 0.44)}">${esc(letter)}</span>`);
  }

  /** Replace `<i data-icon="name">` placeholders in static markup with inline SVG. */
  function hydrate(rootEl) {
    if (!rootEl || typeof rootEl.querySelectorAll !== 'function') return;
    rootEl.querySelectorAll('[data-icon]').forEach((el) => {
      const html = icon(el.getAttribute('data-icon'), { cls: el.className || '' });
      if (!html) return;
      const tpl = el.ownerDocument.createElement('template');
      tpl.innerHTML = html;
      el.replaceWith(tpl.content.firstChild);
    });
  }

  const api = {
    icon,
    tile,
    emblem,
    hydrate,
    brandMarkFor,
    initialOf,
    monogramTone,
    MONOGRAM_TONES,
    IDENTITY_GLYPH,
    VAULT_GLYPH,
    KIND_GLYPH,
    names: () => [...Object.keys(OUTLINE), ...Object.keys(FILLED)]
  };

  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.KeyfoldIcons = api;
})(typeof window !== 'undefined' ? window : globalThis);
