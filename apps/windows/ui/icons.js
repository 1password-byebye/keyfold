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
  const DOC = 'M13.5 3H7.5A2.5 2.5 0 0 0 5 5.5v13A2.5 2.5 0 0 0 7.5 21h9a2.5 2.5 0 0 0 2.5-2.5V8.5zM13.5 3v3.5a2 2 0 0 0 2 2H19';
  const SHIELD = 'M12 3 4.8 5.7v5.6c0 4.5 3 8.4 7.2 9.7 4.2-1.3 7.2-5.2 7.2-9.7V5.7z';
  const STAR = 'M12 3.3 14.3 9.44 20.85 9.73 15.71 13.81 17.47 20.12 12 16.51 6.53 20.12 8.29 13.81 3.15 9.73 9.7 9.44z';
  const p = (d) => `<path d="${d}"/>`;
  const dot = (cx, cy, r) => `<circle cx="${cx}" cy="${cy}" r="${r}" fill="currentColor" stroke="none"/>`;

  const OUTLINE = {
    gear: '<circle cx="12" cy="12" r="3.2"/>' + p('M21.9 10.4 21.9 13.6 19.4 13.8 18.5 15.9 20.1 17.9 17.9 20.1 15.9 18.5 13.8 19.4 13.6 21.9 10.4 21.9 10.2 19.4 8.1 18.5 6.1 20.1 3.9 17.9 5.5 15.9 4.6 13.8 2.1 13.6 2.1 10.4 4.6 10.2 5.5 8.1 3.9 6.1 6.1 3.9 8.1 5.5 10.2 4.6 10.4 2.1 13.6 2.1 13.8 4.6 15.9 5.5 17.9 3.9 20.1 6.1 18.5 8.1 19.4 10.2z'),
    sliders: p('M3 5h3m4 0h11M3 12h11m4 0h3M3 19h5m4 0h9') + '<circle cx="8" cy="5" r="2"/><circle cx="16" cy="12" r="2"/><circle cx="10" cy="19" r="2"/>',
    keyboard: '<rect x="2" y="5" width="20" height="14" rx="3"/>' + p('M6 9h.1M10 9h.1M14 9h.1M18 9h.1M6 12h.1M10 12h.1M14 12h.1M18 12h.1M8 15h8'),
    search: '<circle cx="10.5" cy="10.5" r="6.8"/>' + p('m16 16 5 5'),
    key: '<circle cx="8" cy="8" r="4.6"/>' + dot(8, 8, 1.2) + p('M11.3 11.3 20.3 20.3M15.4 15.4l2.2-2.2M18 18l2.1-2.1'),
    keyH: '<circle cx="7" cy="12" r="4.2"/>' + dot(7, 12, 1.1) + p('M11.2 12h10.3M18.6 12v3.3M15.4 12v2.5'),
    terminal: '<rect x="3" y="4.5" width="18" height="15" rx="3"/>' + p('m7.5 9.5 3 2.5-3 2.5M12.5 15h4'),
    cylinder: '<ellipse cx="12" cy="6" rx="7" ry="2.8"/>' + p('M5 6v12c0 1.55 3.13 2.8 7 2.8s7-1.25 7-2.8V6M5 12c0 1.55 3.13 2.8 7 2.8s7-1.25 7-2.8'),
    docText: p(DOC) + p('M8.75 12.5h6.5M8.75 16h6.5M8.75 9h2.5'),
    docArrowDown: p(DOC) + p('M12 11v6.3M9.4 14.7l2.6 2.6 2.6-2.6'),
    lockDoc: p(DOC) + '<rect x="9" y="13" width="6" height="4.6" rx="1"/>' + p('M10.3 13v-1.2a1.7 1.7 0 0 1 3.4 0V13'),
    serverRack: '<rect x="3.5" y="4" width="17" height="7" rx="2"/><rect x="3.5" y="13" width="17" height="7" rx="2"/>' + p('M7 7.5h.01M7 16.5h.01M11 7.5h6M11 16.5h6'),
    briefcase: '<rect x="3" y="7" width="18" height="13" rx="2.5"/>' + p('M8.5 7V5.5A1.5 1.5 0 0 1 10 4h4a1.5 1.5 0 0 1 1.5 1.5V7M3 12.5h18M12 11v3'),
    globe: '<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="3.8" ry="9"/>' + p('M3 12h18M4.4 7.5h15.2M4.4 16.5h15.2'),
    star: p(STAR),
    person2: '<circle cx="9" cy="8.5" r="3.3"/><circle cx="16.8" cy="9" r="2.6"/>' + p('M3 19.5c.4-3.2 2.9-5.3 6-5.3s5.6 2.1 6 5.3M16.5 14.3c2.5.1 4.3 2 4.6 4.7'),
    branch: p('M8 21V4M4.5 7.5 8 4l3.5 3.5M8 15.5c0-4.7 3.5-8.5 8.5-8.5M13.6 4l3 3-3 3'),
    sync: p('M4.66 10.44A7.5 7.5 0 0 1 19.34 10.44M20.75 7.79l-1.41 2.65-2.36-1.85M19.34 13.56A7.5 7.5 0 0 1 4.66 13.56M3.25 16.21l1.41-2.65 2.36 1.85'),
    puzzle: p('M6 7h2.5v-.5a2.25 2.25 0 0 1 4.5 0V7H15a2 2 0 0 1 2 2v2.25h.5a2.25 2.25 0 0 1 0 4.5H17V18a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V9a2 2 0 0 1 2-2z'),
    importTray: p('M12 3.5v10.5M7.5 9.5 12 14l4.5-4.5M4 13.5v4.5a2.5 2.5 0 0 0 2.5 2.5h11a2.5 2.5 0 0 0 2.5-2.5v-4.5'),
    shieldCheck: p(SHIELD) + p('m8.8 12.1 2.2 2.2 4.3-4.4'),
    lockShield: p(SHIELD) + '<rect x="9.2" y="11.2" width="5.6" height="4.4" rx="1"/>' + p('M10.4 11.2V9.9a1.6 1.6 0 0 1 3.2 0v1.3'),
    lock: '<rect x="5" y="10.5" width="14" height="10" rx="2.5"/>' + p('M8.5 10.5V7.5a3.5 3.5 0 0 1 7 0v3'),
    lockRotation: p('M19.52 9.26A8 8 0 1 1 16 5.07M14.97 2.25 16 5.07l-2.95.52') + '<rect x="9" y="11.3" width="6" height="4.7" rx="1.1"/>' + p('M10.3 11.3V10a1.7 1.7 0 0 1 3.4 0v1.3'),
    squareStack: '<rect x="4" y="9" width="16" height="11.5" rx="2.5"/>' + p('M6.5 6h11M9 3h6'),
    creditcard: '<rect x="3" y="5.5" width="18" height="13" rx="2.5"/>' + p('M3 10h18M7 14.5h3'),
    dotRadiowaves: dot(12, 12, 1.7) + p('M8.6 8.6a4.8 4.8 0 0 0 0 6.8M15.4 8.6a4.8 4.8 0 0 1 0 6.8M5.6 5.6a9 9 0 0 0 0 12.8M18.4 5.6a9 9 0 0 1 0 12.8'),
    personBadgePlus: '<circle cx="10" cy="8" r="3.6"/>' + p('M3.5 20c.3-3.6 3-6 6.5-6 1.3 0 2.5.3 3.5.9M18 14.5v6M15 17.5h6'),
    laptop: '<rect x="5" y="5" width="14" height="10" rx="1.6"/>' + p('M2.5 18.5h19'),
    phone: '<rect x="6.5" y="2.5" width="11" height="19" rx="2.8"/>' + p('M10.5 18.5h3'),
    pencil: p('M4.5 19.5l.8-3.9L15.6 5.3a2 2 0 0 1 2.9 0l.2.2a2 2 0 0 1 0 2.9L8.4 18.7zM14 7l3 3'),
    trash: p('M4 6.5h16M9.5 6.5V4.8c0-.7.5-1.3 1.2-1.3h2.6c.7 0 1.2.6 1.2 1.3v1.7M6 6.5l.9 12.6c.1 1.2 1 1.9 2.1 1.9h6c1.1 0 2-.7 2.1-1.9L18 6.5M10 10.5v6M14 10.5v6'),
    plus: p('M12 5v14M5 12h14'),
    xmark: p('M6.5 6.5l11 11M17.5 6.5l-11 11'),
    eye: p('M2.5 12C4.6 8 8 5.5 12 5.5s7.4 2.5 9.5 6.5c-2.1 4-5.5 6.5-9.5 6.5S4.6 16 2.5 12z') + '<circle cx="12" cy="12" r="3"/>',
    halfCircle: '<circle cx="12" cy="12" r="8.5"/><path d="M12 3.5a8.5 8.5 0 0 0 0 17z" fill="currentColor"/>',
    chevronLeft: p('m14.5 5.5-6.5 6.5 6.5 6.5'),
    chevronRight: p('m9 5.5 6.5 6.5L9 18.5'),
    chevronDown: p('m5.5 9 6.5 6.5L18.5 9'),
    check: p('m5 12.5 4.5 4.5L19 7.5'),
    copy: '<rect x="8.5" y="8" width="11.5" height="13" rx="2.5"/>' + p('M15.5 8V5.5A2.5 2.5 0 0 0 13 3H6.5A2.5 2.5 0 0 0 4 5.5v8.5a2.5 2.5 0 0 0 2.5 2.5h2'),
    clipboard: p('M9 4.5H7.5A2.5 2.5 0 0 0 5 7v12a2.5 2.5 0 0 0 2.5 2.5h9A2.5 2.5 0 0 0 19 19V7a2.5 2.5 0 0 0-2.5-2.5H15') + '<rect x="9" y="3" width="6" height="3.2" rx="1.2"/>' + p('M9 11.5h6M9 15.5h4'),
    photo: '<rect x="3" y="4.5" width="18" height="15" rx="2.5"/><circle cx="8.5" cy="9.5" r="1.7"/>' + p('m3.5 17.5 5-4.5 3.5 3 3-2.5 5.5 4.5'),
    timer: '<circle cx="12" cy="13.5" r="7.5"/>' + p('M12 13.5V9.5M10 2.5h4M12 2.5V6M18.2 6.8l1.3-1.3'),
    dice: '<rect x="4" y="4" width="16" height="16" rx="3.5"/>' + dot(8.5, 8.5, 1.3) + dot(15.5, 8.5, 1.3) + dot(12, 12, 1.3) + dot(8.5, 15.5, 1.3) + dot(15.5, 15.5, 1.3),
    archive: '<rect x="3" y="4.5" width="18" height="4.2" rx="1.4"/>' + p('M4.5 8.7v9.3a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2V8.7M9.5 13h5'),
    restore: p('M4.5 9.5A7.5 7.5 0 1 1 6.7 17.8M4.5 4.8v4.7h4.7'),
    recentlyDeleted: '<circle cx="13.2" cy="13" r="7.2"/>' + p('M13.5 5.8V3.4M11.6 3.1l3.6.7M18.6 7.4l1.4-1.3M19.5 5.3l1.3 1.5M13.2 13l1.4-4M13.2 13l2.1 3M10.8 3.6A9.7 9.7 0 0 0 3.2 12.6M1.8 11.1l1.4 2.1 1.9-1.6') + '<circle cx="6.8" cy="18.2" r="3.4" fill="var(--bg)"/>' + p('M5.6 17l2.4 2.4M8 17l-2.4 2.4')
  };

  // Filled glyphs: state or solid-fill contexts. Holes use the even-odd rule, never masks.
  const fill = (d) => `<path d="${d}" fill="currentColor" stroke="none" fill-rule="evenodd"/>`;
  const FILLED = {
    starFill: `<path d="${STAR}" fill="currentColor"/>`,
    personFill: fill('M12 3.5a4.3 4.3 0 1 1 0 8.6 4.3 4.3 0 0 1 0-8.6zM4 20.2c0-4.2 3.6-7.2 8-7.2s8 3 8 7.2c0 .5-.4.8-.9.8H4.9c-.5 0-.9-.3-.9-.8z'),
    briefcaseFill: fill('M5.5 7.5h13A2.5 2.5 0 0 1 21 10v7.5a2.5 2.5 0 0 1-2.5 2.5h-13A2.5 2.5 0 0 1 3 17.5V10a2.5 2.5 0 0 1 2.5-2.5z') + p('M8.5 7.5V5.6c0-.9.7-1.6 1.6-1.6h3.8c.9 0 1.6.7 1.6 1.6v1.9'),
    houseFill: fill('M5.5 10.4 12 4.9l6.5 5.5V19a1.5 1.5 0 0 1-1.5 1.5h-3v-5h-4v5H7A1.5 1.5 0 0 1 5.5 19z') + p('M3.2 11.6 12 4.2l8.8 7.4'),
    shieldCheckFill: fill('M12 2.8 4.6 5.6v5.7c0 4.6 3.1 8.5 7.4 9.9 4.3-1.4 7.4-5.3 7.4-9.9V5.6zM9.31 11.39 11 13.08l3.89-3.89 1.42 1.42L11 15.91l-3.11-3.1z'),
    lockFill: fill('M7.5 10.5h9A2.5 2.5 0 0 1 19 13v5a2.5 2.5 0 0 1-2.5 2.5h-9A2.5 2.5 0 0 1 5 18v-5a2.5 2.5 0 0 1 2.5-2.5z') + p('M8.5 10.5V7.5a3.5 3.5 0 0 1 7 0v3'),
    creditcardFill: fill('M5.5 5h13A2.5 2.5 0 0 1 21 7.5v9a2.5 2.5 0 0 1-2.5 2.5h-13A2.5 2.5 0 0 1 3 16.5v-9A2.5 2.5 0 0 1 5.5 5zM3 9h18v2H3z'),
    folderFill: fill('M3 7a2 2 0 0 1 2-2h4.2l2 2.2H19a2 2 0 0 1 2 2V18a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z'),
    serverRackFill: fill('M5.5 4h13a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zM6.5 7.5a1 1 0 1 0 2 0 1 1 0 1 0-2 0zM5.5 13h13a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2zM6.5 16.5a1 1 0 1 0 2 0 1 1 0 1 0-2 0z')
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
