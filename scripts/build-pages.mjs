#!/usr/bin/env node
/**
 * Build the static Keyfold GitHub Pages site from `site/` + live GitHub Releases metadata.
 *
 * Zero npm dependencies (Node.js 20+ built-in fetch).
 * Keeps binary installers on GitHub Releases (unlimited public storage & bandwidth) while
 * publishing a lightweight static product, download, support and privacy site on GitHub Pages.
 *
 * The site is generated once per language from `site/locales/<code>.json`. The default
 * language (Simplified Chinese) is published at the root, the others under `/<code>/`:
 *
 *   index.html, privacy.html              zh-Hans (default)
 *   zh-Hant/, en/, ja/, ru/               index.html + privacy.html each
 *   style.css, site.js, keyfold.svg, icon.png, releases.json
 *
 * Usage:
 *   node scripts/build-pages.mjs --out dist/pages --repo 1password-byebye/keyfold --limit 3
 *   node scripts/build-pages.mjs --out dist/pages --fixtures /path/to/releases.json
 *
 * Options:
 *   --site-url <url>        Public URL of the site, used for canonical/hreflang links.
 *                           Defaults to https://<owner>.github.io/<repo>/ (env KEYFOLD_SITE_URL).
 *   --app-store-url <url>   App Store listing for the iPhone / iPad card (env KEYFOLD_APP_STORE_URL).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");
const SITE_SRC = path.join(ROOT_DIR, "site");

function parseArgs(argv) {
  const opts = {
    out: path.join(ROOT_DIR, "dist", "pages"),
    repo: process.env.GITHUB_REPOSITORY || "1password-byebye/keyfold",
    limit: 3,
    fixtures: null,
    siteUrl: process.env.KEYFOLD_SITE_URL || "",
    appStoreUrl: process.env.KEYFOLD_APP_STORE_URL || "",
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--out" && argv[i + 1]) {
      opts.out = path.resolve(argv[++i]);
    } else if (arg === "--repo" && argv[i + 1]) {
      opts.repo = argv[++i];
    } else if (arg === "--limit" && argv[i + 1]) {
      opts.limit = Math.max(1, Number.parseInt(argv[++i], 10) || 3);
    } else if (arg === "--fixtures" && argv[i + 1]) {
      opts.fixtures = path.resolve(argv[++i]);
    } else if (arg === "--site-url" && argv[i + 1]) {
      opts.siteUrl = argv[++i];
    } else if (arg === "--app-store-url" && argv[i + 1]) {
      opts.appStoreUrl = argv[++i];
    }
  }

  if (!/^https?:\/\/[^\s"'<>]+$/.test(opts.siteUrl)) {
    const [owner, name] = opts.repo.split("/");
    opts.siteUrl = `https://${owner.toLowerCase()}.github.io/${name}/`;
  }
  if (!opts.siteUrl.endsWith("/")) opts.siteUrl += "/";

  // Only ever link to a real App Store listing; anything else leaves the card without a link.
  if (!/^https:\/\/apps\.apple\.com\/[A-Za-z0-9._~\/?=&%-]+$/.test(opts.appStoreUrl)) {
    opts.appStoreUrl = "";
  }
  return opts;
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function safeHttpsUrl(url, fallback) {
  if (typeof url === "string" && /^https:\/\/github\.com\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]+$/.test(url)) {
    return url;
  }
  return fallback;
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return "";
  const units = ["B", "KB", "MB", "GB"];
  let value = bytes;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  return `${value.toFixed(value >= 100 || unitIndex === 0 ? 0 : 1)} ${units[unitIndex]}`;
}

function formatDate(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toISOString().slice(0, 10);
}

function parseSha256Sums(text) {
  const map = new Map();
  for (const rawLine of String(text || "").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const match = /^([a-fA-F0-9]{64})\s+\*?(.+)$/.exec(line);
    if (match) {
      map.set(path.basename(match[2].trim()), match[1].toLowerCase());
    }
  }
  return map;
}

async function fetchJson(url, headers) {
  const res = await fetch(url, { headers });
  if (!res.ok) {
    throw new Error(`GitHub API ${res.status} for ${url}: ${await res.text()}`);
  }
  return res.json();
}

async function fetchReleaseChecksums(asset, headers) {
  if (!asset) return new Map();
  try {
    // Prefer GitHub API asset endpoint when GITHUB_TOKEN is available, fallback to browser_download_url.
    const url = asset.url || asset.browser_download_url;
    const res = await fetch(url, {
      headers: {
        ...headers,
        Accept: "application/octet-stream",
      },
      redirect: "follow",
    });
    if (!res.ok) return new Map();
    return parseSha256Sums(await res.text());
  } catch {
    return new Map();
  }
}

function classifyAsset(name) {
  const lower = name.toLowerCase();
  if (lower.endsWith(".dmg")) return "macos";
  if (lower.endsWith(".exe")) return "windows";
  if (lower.endsWith(".apk")) return "android";
  if (lower.endsWith(".spk") && lower.includes("x86_64")) return "synology_x86_64";
  if (lower.endsWith(".spk") && (lower.includes("armv8") || lower.includes("arm64"))) return "synology_armv8";
  if (lower === "sha256sums.txt") return "checksums";
  return "other";
}

function normalizeRelease(raw, checksumsMap, repoUrl) {
  const assets = Array.isArray(raw.assets) ? raw.assets : [];
  const categorized = {
    macos: null,
    windows: null,
    android: null,
    synology_x86_64: null,
    synology_armv8: null,
    checksums: null,
    all: [],
  };

  for (const a of assets) {
    const kind = classifyAsset(a.name || "");
    const item = {
      name: String(a.name || ""),
      kind,
      size: Number(a.size || 0),
      sizeLabel: formatBytes(Number(a.size || 0)),
      url: safeHttpsUrl(a.browser_download_url, `${repoUrl}/releases`),
      sha256: checksumsMap.get(a.name) || a.sha256 || null,
    };
    if (kind !== "checksums") {
      categorized.all.push(item);
    }
    if (kind in categorized && categorized[kind] === null) {
      categorized[kind] = item;
    }
  }

  return {
    tag: String(raw.tag_name || ""),
    name: String(raw.name || raw.tag_name || ""),
    publishedAt: raw.published_at || raw.created_at || "",
    date: formatDate(raw.published_at || raw.created_at || ""),
    prerelease: Boolean(raw.prerelease),
    url: safeHttpsUrl(raw.html_url, `${repoUrl}/releases`),
    assets: categorized,
  };
}

async function loadReleases(opts) {
  const repoUrl = `https://github.com/${opts.repo}`;
  if (opts.fixtures) {
    const raw = JSON.parse(fs.readFileSync(opts.fixtures, "utf8"));
    const visible = raw.filter((r) => !r.draft);
    const normalized = visible.map((r) =>
      normalizeRelease(r, parseSha256Sums(r.sha256sumsText || ""), repoUrl)
    );
    const latest = normalized.find((r) => !r.prerelease) || normalized[0] || null;
    const recent = normalized.slice(0, opts.limit);
    return { latest, recent };
  }

  const headers = {
    "User-Agent": "keyfold-pages-builder",
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
  };
  if (process.env.GITHUB_TOKEN) {
    headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  }

  const rawReleases = await fetchJson(
    `https://api.github.com/repos/${opts.repo}/releases?per_page=20`,
    headers
  );

  const visible = (Array.isArray(rawReleases) ? rawReleases : []).filter((r) => !r.draft);
  const latestRaw = visible.find((r) => !r.prerelease) || visible[0] || null;
  const selectedRaw = visible.slice(0, opts.limit);
  if (latestRaw && !selectedRaw.some((r) => r.tag_name === latestRaw.tag_name)) {
    selectedRaw.push(latestRaw);
  }

  const byTag = new Map();
  for (const raw of selectedRaw) {
    const checksumAsset = (raw.assets || []).find(
      (a) => String(a.name || "").toLowerCase() === "sha256sums.txt"
    );
    const checksumsMap = await fetchReleaseChecksums(checksumAsset, headers);
    byTag.set(raw.tag_name, normalizeRelease(raw, checksumsMap, repoUrl));
  }

  const latest = latestRaw ? byTag.get(latestRaw.tag_name) || null : null;
  const recent = visible.slice(0, opts.limit).map((r) => byTag.get(r.tag_name)).filter(Boolean);
  return { latest, recent };
}

// ---------------------------------------------------------------------------
// Localization
// ---------------------------------------------------------------------------

/**
 * Site languages. The first entry is the default and is published at the site root;
 * every other language is published in its own sub-directory (`/en/`, `/ja/`, ...).
 * Copy lives in `site/locales/<code>.json`.
 */
const LANGS = [
  { code: "zh-Hans", dir: "", og: "zh_CN" },
  { code: "zh-Hant", dir: "zh-Hant", og: "zh_TW" },
  { code: "en", dir: "en", og: "en_US" },
  { code: "ja", dir: "ja", og: "ja_JP" },
  { code: "ru", dir: "ru", og: "ru_RU" },
];
const DEFAULT_LANG = LANGS[0];
const LANG_STORAGE_KEY = "kf-lang";

/** Flatten a locale tree to `path -> sorted placeholder list` so two locales can be compared. */
function flattenLocale(value, prefix = "", out = new Map()) {
  if (typeof value === "string") {
    const names = new Set([...value.matchAll(/\{([A-Za-z]+)\}/g)].map((m) => m[1]));
    out.set(prefix, [...names].sort().join(","));
  } else if (Array.isArray(value)) {
    value.forEach((item, index) => flattenLocale(item, `${prefix}[${index}]`, out));
  } else if (value && typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      flattenLocale(item, prefix ? `${prefix}.${key}` : key, out);
    }
  } else {
    throw new Error(`Unsupported locale value at "${prefix}"`);
  }
  return out;
}

/** Load every locale and fail the build when one drifts from the default language. */
function loadLocales() {
  const locales = new Map();
  for (const lang of LANGS) {
    const file = path.join(SITE_SRC, "locales", `${lang.code}.json`);
    locales.set(lang.code, JSON.parse(fs.readFileSync(file, "utf8")));
  }

  const reference = flattenLocale(locales.get(DEFAULT_LANG.code));
  const problems = [];
  for (const lang of LANGS.slice(1)) {
    const candidate = flattenLocale(locales.get(lang.code));
    for (const [key, placeholders] of reference) {
      if (!candidate.has(key)) {
        problems.push(`${lang.code}: missing "${key}"`);
      } else if (candidate.get(key) !== placeholders) {
        problems.push(`${lang.code}: placeholders differ at "${key}" (expected {${placeholders}})`);
      }
    }
    for (const key of candidate.keys()) {
      if (!reference.has(key)) problems.push(`${lang.code}: unexpected "${key}"`);
    }
  }
  if (problems.length > 0) {
    throw new Error(`site/locales are out of sync with ${DEFAULT_LANG.code}:\n  ${problems.join("\n  ")}`);
  }
  return locales;
}

/** Fill `{name}` placeholders in trusted locale copy with HTML-escaped values. */
function fmt(template, vars = {}) {
  return String(template).replace(/\{([A-Za-z]+)\}/g, (whole, key) =>
    Object.hasOwn(vars, key) ? escapeHtml(vars[key]) : whole
  );
}

// ---------------------------------------------------------------------------
// Shared page chrome
// ---------------------------------------------------------------------------

const ICONS = {
  layers: '<path d="M12 3l9 5-9 5-9-5 9-5z"/><path d="M3 12.5l9 5 9-5"/><path d="M3 17l9 5 9-5"/>',
  cloudOff: '<path d="M7.5 18.5h9.8a3.7 3.7 0 0 0 1.9-6.9"/><path d="M16.6 9.2A5.6 5.6 0 0 0 9 6.4"/><path d="M6.4 8.9a4.8 4.8 0 0 0 1.1 9.6"/><path d="M4 4l16 16"/>',
  autofill: '<rect x="3" y="6.5" width="18" height="11" rx="2.5"/><path d="M7 10v4"/><path d="M11.5 12h.01M14.5 12h.01M17.5 12h.01"/>',
  terminal: '<rect x="3" y="4.5" width="18" height="15" rx="2.5"/><path d="M7.5 9.5l3 2.5-3 2.5"/><path d="M13 14.5h3.5"/>',
  sync: '<path d="M4 11a8 8 0 0 1 14-4.5L20 8.5"/><path d="M20 4v4.5h-4.5"/><path d="M20 13a8 8 0 0 1-14 4.5L4 15.5"/><path d="M4 20v-4.5h4.5"/>',
  download: '<path d="M12 3.5v11"/><path d="M7.5 10.5l4.5 4.5 4.5-4.5"/><path d="M4.5 17v1.5a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2V17"/>',
  key: '<circle cx="8" cy="15.5" r="4"/><path d="M10.9 12.6L20 3.5"/><path d="M16.5 7l3 3"/><path d="M13.8 9.7l2 2"/>',
  fileLock: '<path d="M14 3H7.5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h9a2 2 0 0 0 2-2V7.5z"/><path d="M14 3v4.5h4.5"/><rect x="9.25" y="13.5" width="5.5" height="4" rx="1"/><path d="M10.5 13.5v-1a1.5 1.5 0 0 1 3 0v1"/>',
  atom: '<circle cx="12" cy="12" r="1.3"/><ellipse cx="12" cy="12" rx="9.2" ry="3.7"/><ellipse cx="12" cy="12" rx="9.2" ry="3.7" transform="rotate(60 12 12)"/><ellipse cx="12" cy="12" rx="9.2" ry="3.7" transform="rotate(120 12 12)"/>',
  server: '<rect x="3.5" y="4" width="17" height="7" rx="2"/><rect x="3.5" y="13" width="17" height="7" rx="2"/><path d="M7.5 7.5h.01M7.5 16.5h.01"/><path d="M11 7.5h5.5M11 16.5h5.5"/>',
  ban: '<circle cx="12" cy="12" r="8.5"/><path d="M6 6l12 12"/>',
  chip: '<rect x="6" y="6" width="12" height="12" rx="2"/><rect x="9.75" y="9.75" width="4.5" height="4.5" rx="0.8"/><path d="M9.5 3v3M14.5 3v3M9.5 18v3M14.5 18v3M3 9.5h3M3 14.5h3M18 9.5h3M18 14.5h3"/>',
  user: '<circle cx="12" cy="8" r="4"/><path d="M4.5 20.5a7.5 7.5 0 0 1 15 0"/>',
  phone: '<rect x="7" y="2.5" width="10" height="19" rx="2.5"/><path d="M11 18h2"/>',
  send: '<path d="M12 15V3.5"/><path d="M7.5 8l4.5-4.5L16.5 8"/><path d="M4.5 17v1.5a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2V17"/>',
  laptop: '<path d="M5.5 5h13a1.5 1.5 0 0 1 1.5 1.5V16H4V6.5A1.5 1.5 0 0 1 5.5 5z"/><path d="M2 19.5h20"/>',
  monitor: '<rect x="3" y="4" width="18" height="12.5" rx="2"/><path d="M8.5 20.5h7"/><path d="M12 16.5v4"/>',
  globe: '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17"/><path d="M12 3.5c2.4 2.4 3.6 5.2 3.6 8.5s-1.2 6.1-3.6 8.5c-2.4-2.4-3.6-5.2-3.6-8.5S9.6 5.9 12 3.5z"/>',
  chevron: '<path d="M6.5 9.5l5.5 5.5 5.5-5.5"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/>',
  alert: '<path d="M12 4.5l8.5 15h-17z"/><path d="M12 10.5v4"/><path d="M12 17.2h.01"/>',
  lifebuoy: '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="3.5"/><path d="M6 6l3.5 3.5M14.5 14.5L18 18M18 6l-3.5 3.5M9.5 14.5L6 18"/>',
  book: '<path d="M5 4.5h10.5a2.5 2.5 0 0 1 2.5 2.5v12.5H7.5A2.5 2.5 0 0 1 5 17z"/><path d="M5 17a2.5 2.5 0 0 1 2.5-2.5H18"/>',
};

function icon(name) {
  return `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false">${ICONS[name] || ""}</svg>`;
}

/** Relative URL from a page in `fromLang` to `page` ("index" | "privacy") in `toLang`. */
function pageHref(fromLang, toLang, page) {
  const up = fromLang.dir ? "../" : "";
  const down = toLang.dir ? `${toLang.dir}/` : "";
  const file = page === "privacy" ? "privacy.html" : "";
  return `${up}${down}${file}` || "./";
}

function pageUrl(siteUrl, lang, page) {
  return `${siteUrl}${lang.dir ? `${lang.dir}/` : ""}${page === "privacy" ? "privacy.html" : ""}`;
}

/**
 * Runs before first paint on default-language pages only:
 *  - keeps the pre-i18n `#en` / `#zh` anchors working (they were used in store listings),
 *  - sends returning visitors to the language they explicitly picked last time.
 */
function renderLanguageBootstrap(page) {
  const file = page === "privacy" ? "privacy.html" : "";
  const dirs = LANGS.filter((l) => l.dir).map((l) => l.dir);
  return `<script>(function(){try{var f=${JSON.stringify(file)},h=location.hash;if(!f&&location.protocol==="file:")f="index.html";if(h==="#en"){location.replace("en/"+f+(${JSON.stringify(page)}==="index"?"#support":""));return}if(h==="#zh"){h=${JSON.stringify(page)}==="index"?"#support":"";if(history.replaceState)history.replaceState(null,"",location.pathname+location.search+h)}var s=localStorage.getItem(${JSON.stringify(LANG_STORAGE_KEY)});if(s&&${JSON.stringify(dirs)}.indexOf(s)>=0)location.replace(s+"/"+f+location.search+h)}catch(e){}})();</script>`;
}

function renderHead(ctx, page, title, description) {
  const { lang, opts, base, assetVersion } = ctx;
  const alternates = LANGS.map(
    (l) => `<link rel="alternate" hreflang="${l.code}" href="${escapeHtml(pageUrl(opts.siteUrl, l, page))}">`
  ).join("\n  ");

  return `<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(title)}</title>
  <meta name="description" content="${escapeHtml(description)}">
  <link rel="canonical" href="${escapeHtml(pageUrl(opts.siteUrl, lang, page))}">
  ${alternates}
  <link rel="alternate" hreflang="x-default" href="${escapeHtml(pageUrl(opts.siteUrl, DEFAULT_LANG, page))}">
  <meta property="og:type" content="website">
  <meta property="og:site_name" content="Keyfold">
  <meta property="og:title" content="${escapeHtml(title)}">
  <meta property="og:description" content="${escapeHtml(description)}">
  <meta property="og:url" content="${escapeHtml(pageUrl(opts.siteUrl, lang, page))}">
  <meta property="og:image" content="${escapeHtml(`${opts.siteUrl}icon.png`)}">
  <meta property="og:locale" content="${lang.og}">
  <meta name="theme-color" content="#f4f7fc" media="(prefers-color-scheme: light)">
  <meta name="theme-color" content="#0b111c" media="(prefers-color-scheme: dark)">
  <link rel="icon" type="image/svg+xml" href="${base}keyfold.svg">
  <link rel="alternate icon" type="image/png" href="${base}icon.png">
  <link rel="apple-touch-icon" href="${base}icon.png">
  ${lang === DEFAULT_LANG ? renderLanguageBootstrap(page) : ""}
  <script>document.documentElement.className="js";</script>
  <link rel="stylesheet" href="${base}style.css?v=${assetVersion}">
</head>`;
}

function renderHeader(ctx, page) {
  const { lang, t, base, repoUrl } = ctx;
  // On the home page the section links are plain anchors; elsewhere they point back to it.
  const home = page === "index" ? "" : "./";
  const sections = ["about", "how", "security", "download", "support"];

  const languageItems = LANGS.map((l) => {
    const name = ctx.locales.get(l.code).meta.name;
    const current = l === lang ? ' aria-current="true"' : "";
    return `<li><a href="${escapeHtml(pageHref(lang, l, page))}" lang="${l.code}" hreflang="${l.code}" data-lang="${l.dir || l.code}"${current}>${escapeHtml(name)}</a></li>`;
  }).join("");

  return `<header class="site-header">
    <div class="shell header-inner">
      <a class="logo" href="./">
        <img src="${base}keyfold.svg" alt="" width="34" height="34">
        <span>Keyfold</span>
      </a>
      <nav class="site-nav" aria-label="${escapeHtml(t.nav.menu)}">
        ${sections.map((id) => `<a href="${home}#${id}">${escapeHtml(t.nav[id])}</a>`).join("\n        ")}
      </nav>
      <div class="header-tools">
        <details class="lang-menu">
          <summary aria-label="${escapeHtml(t.nav.language)}">${icon("globe")}<span>${escapeHtml(t.meta.name)}</span>${icon("chevron")}</summary>
          <ul>${languageItems}</ul>
        </details>
        <a class="header-link" href="${escapeHtml(repoUrl)}">GitHub <span aria-hidden="true">↗</span></a>
      </div>
    </div>
  </header>`;
}

function renderFooter(ctx, page) {
  const { lang, t, base, repoUrl, releasesUrl, assetVersion } = ctx;
  const root = lang.dir ? "../" : "";
  const today = new Date().toISOString().slice(0, 10);
  return `<footer class="site-footer">
    <div class="shell footer-inner">
      <div class="footer-brand">
        <a class="logo" href="./">
          <img src="${base}keyfold.svg" alt="" width="28" height="28">
          <span>Keyfold</span>
        </a>
        <p>${escapeHtml(t.footer.tagline)}</p>
        <p class="footer-note">${escapeHtml(t.footer.audit)}</p>
      </div>
      <nav class="footer-links" aria-label="Keyfold">
        <a href="${page === "index" ? "#download" : "./#download"}">${escapeHtml(t.nav.download)}</a>
        <a href="${page === "index" ? "#support" : "./#support"}">${escapeHtml(t.nav.support)}</a>
        <a href="privacy.html">${escapeHtml(t.nav.privacy)}</a>
        <a href="${escapeHtml(releasesUrl)}">Releases <span aria-hidden="true">↗</span></a>
        <a href="${escapeHtml(repoUrl)}">GitHub <span aria-hidden="true">↗</span></a>
        <a href="${root}releases.json">releases.json</a>
      </nav>
    </div>
    <div class="shell footer-meta">
      <span>${fmt(t.footer.updated, { date: today })}</span>
    </div>
  </footer>
  <script src="${base}site.js?v=${assetVersion}" defer></script>`;
}

function renderSectionHead(title, lead, action = "") {
  return `<div class="section-head">
        <div>
          <h2>${title}</h2>
          ${lead ? `<p class="section-lead">${lead}</p>` : ""}
        </div>
        ${action}
      </div>`;
}

/** Table that collapses into labelled cards on narrow screens (`data-label` drives the labels). */
function renderTable(cols, rows, className = "") {
  const head = cols.map((c) => `<th scope="col">${c}</th>`).join("");
  const body = rows
    .map((row) => {
      const cells = row
        .map((cell, i) =>
          i === 0
            ? `<th scope="row">${cell}</th>`
            : `<td data-label="${escapeHtml(cols[i])}">${cell}</td>`
        )
        .join("");
      return `<tr>${cells}</tr>`;
    })
    .join("\n            ");
  return `<div class="table-wrap">
        <table class="data-table ${className}">
          <thead><tr>${head}</tr></thead>
          <tbody>
            ${body}
          </tbody>
        </table>
      </div>`;
}

// ---------------------------------------------------------------------------
// Home page sections
// ---------------------------------------------------------------------------

function renderHero(ctx, latest) {
  const { t, base, releasesUrl } = ctx;
  const meta = latest
    ? `<span class="badge">${fmt(t.hero.latest, { tag: latest.tag })}</span>
          ${latest.prerelease ? `<span class="badge badge-warn">${escapeHtml(t.download.prereleaseBadge)}</span>` : ""}
          ${latest.date ? `<span>${fmt(t.hero.released, { date: latest.date })}</span>` : ""}
          <a href="${escapeHtml(latest.url)}">${escapeHtml(t.hero.changelog)} <span aria-hidden="true">↗</span></a>`
    : `<span class="badge">${escapeHtml(t.hero.pending)}</span>
          <a href="${escapeHtml(releasesUrl)}">GitHub Releases <span aria-hidden="true">↗</span></a>`;

  return `<section class="hero">
      <div class="shell hero-inner">
        <div class="hero-copy">
          <p class="eyebrow">${escapeHtml(t.hero.eyebrow)}</p>
          <h1>${escapeHtml(t.hero.title)}</h1>
          <p class="lead">${t.hero.lead}</p>
          <ul class="chips">
            ${t.hero.chips.map((chip) => `<li>${escapeHtml(chip)}</li>`).join("")}
          </ul>
          <div class="cta-row">
            <a class="btn btn-lg" href="#download">${icon("download")}${escapeHtml(t.hero.ctaDownload)}</a>
            <a class="btn btn-lg btn-ghost" href="#how">${escapeHtml(t.hero.ctaHow)}</a>
          </div>
          <div class="hero-meta">
          ${meta}
          </div>
          <p class="hero-platforms">${escapeHtml(t.hero.platforms)}</p>
        </div>
        <div class="hero-art" aria-hidden="true">
          <div class="halo">
            <img src="${base}keyfold.svg" alt="" width="208" height="208">
          </div>
        </div>
      </div>
    </section>`;
}

function renderAbout(ctx) {
  const { t } = ctx;
  const icons = ["layers", "cloudOff", "autofill", "terminal", "sync", "download"];
  const features = t.about.items
    .map(
      (item, i) => `<article class="feature">
          <span class="feature-icon">${icon(icons[i] || "layers")}</span>
          <h3>${item.title}</h3>
          <p>${item.body}</p>
        </article>`
    )
    .join("\n        ");

  return `<section id="about" class="section">
      <div class="shell">
      ${renderSectionHead(escapeHtml(t.about.title), t.about.lead)}
      <div class="feature-grid">
        ${features}
      </div>
      <h3 class="sub-title">${escapeHtml(t.about.platformsTitle)}</h3>
      <p class="sub-lead">${escapeHtml(t.about.platformsLead)}</p>
      ${renderTable(t.about.platformCols, t.about.platforms, "platform-table")}
      </div>
    </section>`;
}

function renderHow(ctx) {
  const { t } = ctx;
  const steps = t.how.steps
    .map(
      (step, i) => `<li class="step">
          <span class="step-num">${i + 1}</span>
          <h3>${step.title}</h3>
          <p>${step.body}</p>
          <code class="step-tag">${step.tag}</code>
        </li>`
    )
    .join("\n        ");

  const boundaryIcons = ["user", "phone", "send"];
  const boundaries = t.how.boundaries
    .map(
      (item, i) => `<div class="boundary boundary-${i + 1}">
          <span class="boundary-icon">${icon(boundaryIcons[i] || "phone")}</span>
          <div>
            <h4>${item.title}</h4>
            <p>${item.body}</p>
          </div>
        </div>`
    )
    .join("\n        ");

  return `<section id="how" class="section section-tint">
      <div class="shell">
      ${renderSectionHead(escapeHtml(t.how.title), t.how.lead)}
      <ol class="steps">
        ${steps}
      </ol>

      <h3 class="sub-title">${escapeHtml(t.how.boundaryTitle)}</h3>
      <div class="boundaries">
        ${boundaries}
      </div>

      <div class="panel-grid">
        <article class="panel">
          <h3>${escapeHtml(t.how.pairingTitle)}</h3>
          <p class="panel-lead">${t.how.pairingLead}</p>
          <ol class="numbered">
            ${t.how.pairingSteps.map((item) => `<li>${item}</li>`).join("\n            ")}
          </ol>
        </article>
        <article class="panel">
          <h3>${escapeHtml(t.how.syncTitle)}</h3>
          <p class="panel-lead">${t.how.syncLead}</p>
          <ul class="checked">
            ${t.how.syncItems.map((item) => `<li>${item}</li>`).join("\n            ")}
          </ul>
        </article>
      </div>
      </div>
    </section>`;
}

function renderSecurity(ctx) {
  const { t, repoUrl } = ctx;
  const icons = ["key", "fileLock", "atom", "server", "ban", "chip"];
  const principles = t.security.principles
    .map(
      (item, i) => `<article class="feature">
          <span class="feature-icon">${icon(icons[i] || "key")}</span>
          <h3>${item.title}</h3>
          <p>${item.body}</p>
        </article>`
    )
    .join("\n        ");

  const blob = `${repoUrl}/blob/main`;
  const docs = [
    [`${blob}/docs/cryptography.md`, t.security.docs.crypto],
    [`${blob}/docs/architecture.md`, t.security.docs.architecture],
    [`${blob}/protocol/README.md`, t.security.docs.protocol],
    [`${blob}/docs/cli-architecture.md`, t.security.docs.cli],
    [repoUrl, t.security.docs.source],
  ]
    .map(([href, label]) => `<a class="pill" href="${escapeHtml(href)}">${escapeHtml(label)} <span aria-hidden="true">↗</span></a>`)
    .join("\n          ");

  return `<section id="security" class="section">
      <div class="shell">
      ${renderSectionHead(escapeHtml(t.security.title), t.security.lead)}
      <div class="feature-grid">
        ${principles}
      </div>

      <h3 class="sub-title">${escapeHtml(t.security.threatTitle)}</h3>
      ${renderTable(t.security.threatCols, t.security.threats, "threat-table")}

      <h3 class="sub-title">${escapeHtml(t.security.algoTitle)}</h3>
      ${renderTable(t.security.algoCols, t.security.algos, "algo-table")}

      <div class="callout-grid">
        <div class="callout callout-warn">
          ${icon("alert")}
          <div>
            <h3>${escapeHtml(t.security.auditTitle)}</h3>
            <p>${t.security.auditBody}</p>
          </div>
        </div>
        <div class="callout">
          ${icon("key")}
          <div>
            <h3>${escapeHtml(t.security.recoveryTitle)}</h3>
            <p>${t.security.recoveryBody}</p>
          </div>
        </div>
      </div>

      <div class="doc-links">
        <span class="doc-links-title">${icon("book")}${escapeHtml(t.security.docsTitle)}</span>
        <div class="pill-row">
          ${docs}
        </div>
      </div>
      </div>
    </section>`;
}

function renderAssetMeta(asset, t) {
  if (!asset) return "";
  const sha = asset.sha256
    ? `<div class="sha">
            <span class="sha-label">SHA-256</span>
            <code class="sha-value">${escapeHtml(asset.sha256)}</code>
            <button type="button" class="copy-btn" data-copy="${escapeHtml(asset.sha256)}" data-copied="${escapeHtml(t.download.copied)}">${icon("copy")}<span>${escapeHtml(t.download.copy)}</span></button>
          </div>`
    : "";
  return `<div class="asset-meta">
          <span class="asset-name"><code>${escapeHtml(asset.name)}</code>${asset.sizeLabel ? ` · ${escapeHtml(asset.sizeLabel)}` : ""}</span>
          ${sha}
        </div>`;
}

function renderDownloadCard(ctx, { platform, iconName, name, copy, buttons, assets }) {
  const { t } = ctx;
  return `<article class="card download-card"${platform ? ` data-platform="${platform}"` : ""}>
        <header class="card-top">
          <span class="feature-icon">${icon(iconName)}</span>
          <div>
            <h3>${escapeHtml(name)}</h3>
            <span class="badge">${escapeHtml(copy.badge)}</span>
            <span class="badge badge-accent device-badge" hidden>${escapeHtml(t.download.yourDevice)}</span>
          </div>
        </header>
        <p class="card-desc">${copy.desc}</p>
        <ul class="card-list">
          ${copy.list.map((item) => `<li>${item}</li>`).join("\n          ")}
        </ul>
        <div class="btn-row">
          ${buttons}
        </div>
        ${assets.map((asset) => renderAssetMeta(asset, t)).join("\n        ")}
      </article>`;
}

function renderDownloads(ctx, latest, recent) {
  const { t, opts, releasesUrl } = ctx;
  const d = t.download;
  const assets = latest?.assets || {};
  const sized = (label, asset) => `${escapeHtml(label)}${asset.sizeLabel ? ` <span class="btn-size">${escapeHtml(asset.sizeLabel)}</span>` : ""}`;
  const primary = (asset, label) =>
    asset
      ? `<a class="btn" href="${escapeHtml(asset.url)}">${icon("download")}${sized(label, asset)}</a>`
      : `<span class="btn btn-disabled">${escapeHtml(d.pendingBtn)}</span>`;

  const synologyButtons = [
    assets.synology_x86_64 &&
      `<a class="btn btn-secondary" href="${escapeHtml(assets.synology_x86_64.url)}">${icon("download")}${sized(d.synology.btnX64, assets.synology_x86_64)}</a>`,
    assets.synology_armv8 &&
      `<a class="btn btn-secondary" href="${escapeHtml(assets.synology_armv8.url)}">${icon("download")}${sized(d.synology.btnArm, assets.synology_armv8)}</a>`,
  ].filter(Boolean);

  const cards = [
    renderDownloadCard(ctx, {
      platform: "macos",
      iconName: "laptop",
      name: "macOS",
      copy: d.mac,
      buttons: primary(assets.macos, d.mac.btn),
      assets: [assets.macos],
    }),
    renderDownloadCard(ctx, {
      platform: "windows",
      iconName: "monitor",
      name: "Windows",
      copy: d.win,
      buttons: primary(assets.windows, d.win.btn),
      assets: [assets.windows],
    }),
    renderDownloadCard(ctx, {
      platform: "ios",
      iconName: "phone",
      name: "iPhone / iPad",
      copy: d.ios,
      buttons: opts.appStoreUrl
        ? `<a class="btn" href="${escapeHtml(opts.appStoreUrl)}">${escapeHtml(d.ios.btn)} <span aria-hidden="true">↗</span></a>`
        : `<span class="btn btn-disabled">${escapeHtml(d.ios.note)}</span>`,
      assets: [],
    }),
    renderDownloadCard(ctx, {
      platform: "android",
      iconName: "phone",
      name: "Android",
      copy: d.android,
      buttons: primary(assets.android, d.android.btn),
      assets: [assets.android],
    }),
    renderDownloadCard(ctx, {
      platform: null,
      iconName: "server",
      name: d.synology.name,
      copy: d.synology,
      buttons:
        synologyButtons.length > 0
          ? synologyButtons.join("\n          ")
          : `<a class="btn btn-secondary" href="${escapeHtml(releasesUrl)}">${escapeHtml(d.synology.btnReleases)} <span aria-hidden="true">↗</span></a>`,
      assets: [assets.synology_x86_64, assets.synology_armv8],
    }),
  ].join("\n      ");

  const macFile = assets.macos?.name || "Keyfold-*-macOS-arm64.dmg";
  const winFile = assets.windows?.name || "Keyfold-*-Windows-x64.exe";
  const checksumsUrl = assets.checksums?.url || releasesUrl;

  return `<section id="download" class="section section-tint">
      <div class="shell">
      ${renderSectionHead(
        escapeHtml(d.title),
        d.lead,
        `<a class="section-action" href="${escapeHtml(releasesUrl)}">${escapeHtml(d.allReleases)} <span aria-hidden="true">↗</span></a>`
      )}
      <div class="download-grid">
      ${cards}
      </div>

      <div class="callout-grid">
        <div class="callout">
          ${icon("fileLock")}
          <div>
            <h3>${escapeHtml(d.verifyTitle)}</h3>
            <p>${fmt(d.verifyBody, { checksumsUrl })}</p>
            <pre class="code-block"><code><span class="code-comment"># macOS / Linux</span>
shasum -a 256 ${escapeHtml(macFile)}

<span class="code-comment"># Windows PowerShell</span>
Get-FileHash .\\${escapeHtml(winFile)}</code></pre>
          </div>
        </div>
        <div class="callout">
          ${icon("laptop")}
          <div>
            <h3>${escapeHtml(d.macNoteTitle)}</h3>
            <p>${d.macNoteBody}</p>
          </div>
        </div>
      </div>

      <div id="history" class="history">
        <div class="history-top">
          <div>
            <h3 class="sub-title">${fmt(d.historyTitle, { limit: opts.limit })}</h3>
            <p class="sub-lead">${escapeHtml(d.historyLead)}</p>
          </div>
          <a class="section-action" href="${escapeHtml(releasesUrl)}">${escapeHtml(d.historyAll)} <span aria-hidden="true">↗</span></a>
        </div>
        ${renderRecentReleases(ctx, recent, latest)}
      </div>
      </div>
    </section>`;
}

function renderRecentReleases(ctx, releases, latest) {
  const { t } = ctx;
  const d = t.download;
  if (!releases.length) {
    return `<div class="history-item"><p class="history-empty">${escapeHtml(d.historyEmpty)}</p></div>`;
  }

  const items = releases
    .map((rel) => {
      const isLatest = latest && rel.tag === latest.tag;
      const pills = rel.assets.all
        .map(
          (a) =>
            `<a class="pill" href="${escapeHtml(a.url)}">${escapeHtml(a.name)}${
              a.sizeLabel ? ` <span class="pill-size">${escapeHtml(a.sizeLabel)}</span>` : ""
            }</a>`
        )
        .join("");
      const checksumPill = rel.assets.checksums
        ? `<a class="pill" href="${escapeHtml(rel.assets.checksums.url)}">SHA256SUMS.txt</a>`
        : "";

      return `<div class="history-item">
          <div class="history-head">
            <div class="history-title">
              <strong>${escapeHtml(rel.tag)}</strong>
              ${isLatest ? `<span class="badge badge-accent">${escapeHtml(d.latestBadge)}</span>` : ""}
              ${rel.prerelease ? `<span class="badge badge-warn">${escapeHtml(d.prereleaseBadge)}</span>` : ""}
              ${rel.date ? `<span class="history-date">${escapeHtml(rel.date)}</span>` : ""}
            </div>
            <a href="${escapeHtml(rel.url)}">${escapeHtml(d.releaseNotes)} <span aria-hidden="true">↗</span></a>
          </div>
          <div class="pill-row">
            ${pills || `<span class="history-date">${escapeHtml(d.noAssets)}</span>`}
            ${checksumPill}
          </div>
        </div>`;
    })
    .join("\n        ");

  return `<div class="history-list">
        ${items}
      </div>`;
}

function renderSupport(ctx) {
  const { t, issuesUrl } = ctx;
  const vars = { issuesUrl, privacyUrl: "privacy.html" };
  const faq = t.support.faq
    .map(
      (item, i) => `<details class="faq"${i === 0 ? " open" : ""}>
          <summary>${item.q}${icon("chevron")}</summary>
          <p>${fmt(item.a, vars)}</p>
        </details>`
    )
    .join("\n        ");

  return `<section id="support" class="section">
      <div class="shell">
      ${renderSectionHead(
        escapeHtml(t.support.title),
        t.support.lead,
        `<a class="section-action" href="privacy.html">${escapeHtml(t.nav.privacy)} <span aria-hidden="true">→</span></a>`
      )}
      <div class="support-grid">
        <div class="faq-list">
        ${faq}
        </div>
        <aside class="callout contact">
          ${icon("lifebuoy")}
          <div>
            <h3>${escapeHtml(t.support.contactTitle)}</h3>
            <p>${fmt(t.support.contactBody, vars)}</p>
          </div>
        </aside>
      </div>
      </div>
    </section>`;
}

function renderIndexHtml(ctx, latest, recent) {
  const { lang, t } = ctx;
  return `<!doctype html>
<html lang="${lang.code}">
${renderHead(ctx, "index", t.meta.title, t.meta.description)}
<body>
  ${renderHeader(ctx, "index")}

  <main>
    ${renderHero(ctx, latest)}

    ${renderAbout(ctx)}

    ${renderHow(ctx)}

    ${renderSecurity(ctx)}

    ${renderDownloads(ctx, latest, recent)}

    ${renderSupport(ctx)}
  </main>

  ${renderFooter(ctx, "index")}
</body>
</html>
`;
}

function renderPrivacyHtml(ctx) {
  const { lang, t, issuesUrl } = ctx;
  const sections = t.privacy.sections
    .map(
      (section) => `<h2>${escapeHtml(section.h)}</h2>
      ${section.p.map((paragraph) => `<p>${fmt(paragraph, { issuesUrl })}</p>`).join("\n      ")}`
    )
    .join("\n      ");

  return `<!doctype html>
<html lang="${lang.code}">
${renderHead(ctx, "privacy", t.meta.privacyTitle, t.privacy.intro)}
<body>
  ${renderHeader(ctx, "privacy")}

  <main class="shell prose-page">
    <article>
      <p class="eyebrow">${escapeHtml(t.privacy.eyebrow)}</p>
      <h1>${escapeHtml(t.privacy.title)}</h1>
      <p class="lead">${escapeHtml(t.privacy.intro)}</p>
      ${sections}
    </article>
  </main>

  ${renderFooter(ctx, "privacy")}
</body>
</html>
`;
}

// ---------------------------------------------------------------------------
// Build
// ---------------------------------------------------------------------------

const STATIC_ASSETS = ["style.css", "site.js", "icon.png", "keyfold.svg"];

/** Short content hash so browsers pick up new CSS/JS right after a deploy. */
function hashAssets() {
  const hash = crypto.createHash("sha256");
  for (const filename of ["style.css", "site.js"]) {
    hash.update(fs.readFileSync(path.join(SITE_SRC, filename)));
  }
  return hash.digest("hex").slice(0, 10);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const locales = loadLocales();
  const { latest, recent } = await loadReleases(opts);

  fs.mkdirSync(opts.out, { recursive: true });

  for (const filename of STATIC_ASSETS) {
    fs.copyFileSync(path.join(SITE_SRC, filename), path.join(opts.out, filename));
  }

  fs.writeFileSync(path.join(opts.out, ".nojekyll"), "");
  fs.writeFileSync(
    path.join(opts.out, "releases.json"),
    JSON.stringify(
      {
        repository: opts.repo,
        generatedAt: new Date().toISOString(),
        latest,
        recent,
      },
      null,
      2
    ) + "\n"
  );

  const repoUrl = `https://github.com/${opts.repo}`;
  const assetVersion = hashAssets();
  for (const lang of LANGS) {
    const ctx = {
      lang,
      t: locales.get(lang.code),
      locales,
      opts,
      base: lang.dir ? "../" : "",
      repoUrl,
      releasesUrl: `${repoUrl}/releases`,
      issuesUrl: `${repoUrl}/issues/new`,
      assetVersion,
    };
    const dir = path.join(opts.out, lang.dir);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "index.html"), renderIndexHtml(ctx, latest, recent));
    fs.writeFileSync(path.join(dir, "privacy.html"), renderPrivacyHtml(ctx));
  }

  console.log(
    `✓ Built Keyfold Pages site in ${opts.out} (${LANGS.length} language(s), ${recent.length} release(s) indexed)`
  );
}

main().catch((err) => {
  console.error("ERROR building Keyfold Pages site:", err);
  process.exit(1);
});
