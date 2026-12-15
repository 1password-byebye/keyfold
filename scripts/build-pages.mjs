#!/usr/bin/env node
/**
 * Build the static Keyfold GitHub Pages site from `site/` + live GitHub Releases metadata.
 *
 * Zero npm dependencies (Node.js 20+ built-in fetch).
 * Keeps binary installers on GitHub Releases (unlimited public storage & bandwidth) while
 * publishing a lightweight static download + App Store support/privacy portal on GitHub Pages.
 *
 * Usage:
 *   node scripts/build-pages.mjs --out dist/pages --repo 1password-byebye/keyfold --limit 3
 *   node scripts/build-pages.mjs --out dist/pages --fixtures /path/to/releases.json
 */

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
    }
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

function renderAssetMeta(asset) {
  if (!asset) return "";
  const parts = [];
  parts.push(`<span><code>${escapeHtml(asset.name)}</code>${asset.sizeLabel ? ` · ${escapeHtml(asset.sizeLabel)}` : ""}</span>`);
  if (asset.sha256) {
    parts.push(`<span class="sha">SHA-256: ${escapeHtml(asset.sha256)}</span>`);
  }
  return `<div class="asset-meta">${parts.join("")}</div>`;
}

function renderDownloadCards(latest, repoUrl) {
  const releasesUrl = `${repoUrl}/releases`;
  const mac = latest?.assets.macos || null;
  const win = latest?.assets.windows || null;
  const android = latest?.assets.android || null;
  const spkX64 = latest?.assets.synology_x86_64 || null;
  const spkArm = latest?.assets.synology_armv8 || null;

  const macCard = `
    <section class="card">
      <div class="card-top">
        <div>
          <h3>macOS</h3>
          <span class="badge">Apple Silicon (arm64) · DMG 直发</span>
        </div>
      </div>
      <p class="card-desc">直接分发版本（不上架 Mac App Store），单个 DMG 已完整内置原生桌面端、浏览器扩展与 <code>kf</code> 命令行工具。</p>
      <ul class="card-list">
        <li>系统要求：macOS 15+（Apple Silicon）</li>
        <li>随包内嵌 Chrome / Edge / Brave 扩展与 <code>Keyfold.app/Contents/Resources/bin/kf</code></li>
        <li>打开后在应用内一键安装浏览器扩展与 <code>kf</code> 到 <code>PATH</code></li>
      </ul>
      <div class="btn-row">
        ${
          mac
            ? `<a class="btn" href="${escapeHtml(mac.url)}">下载 macOS DMG${mac.sizeLabel ? ` (${escapeHtml(mac.sizeLabel)})` : ""}</a>`
            : `<span class="btn btn-disabled">等待首个正式版本发布</span>`
        }
      </div>
      ${renderAssetMeta(mac)}
    </section>`;

  const winCard = `
    <section class="card">
      <div class="card-top">
        <div>
          <h3>Windows</h3>
          <span class="badge">Windows 10 / 11 (x64) · 单文件便携</span>
        </div>
      </div>
      <p class="card-desc">单个独立可执行文件，已内嵌浏览器扩展、Native Messaging 宿主与 <code>kf.exe</code> 命令行，无需管理员权限即可配置。</p>
      <ul class="card-list">
        <li>系统要求：Windows 10 / 11（64 位）</li>
        <li>随包内嵌 Chrome / Edge / Brave / Chromium 扩展与 <code>keyfold-native-host.exe</code></li>
        <li>应用内一键释放 <code>kf.exe</code> 并写入当前用户 <code>PATH</code></li>
      </ul>
      <div class="btn-row">
        ${
          win
            ? `<a class="btn" href="${escapeHtml(win.url)}">下载 Windows EXE${win.sizeLabel ? ` (${escapeHtml(win.sizeLabel)})` : ""}</a>`
            : `<span class="btn btn-disabled">等待首个正式版本发布</span>`
        }
      </div>
      ${renderAssetMeta(win)}
    </section>`;

  const androidCard = `
    <section class="card">
      <div class="card-top">
        <div>
          <h3>Android</h3>
          <span class="badge">arm64-v8a + x86_64 · 通用 APK</span>
        </div>
      </div>
      <p class="card-desc">Jetpack Compose 原生客户端，内含 Rust 原生 JNI 加密核心、Android Keystore 硬件封装与防截屏保护。</p>
      <ul class="card-list">
        <li>系统要求：Android 8.0+（API 26+）</li>
        <li>支持局域网 X-Wing 后量子当面配对、TOTP 扫码与群晖盲密文同步</li>
        <li>安装前建议核对下方 SHA-256 校验值</li>
      </ul>
      <div class="btn-row">
        ${
          android
            ? `<a class="btn" href="${escapeHtml(android.url)}">下载 Android APK${android.sizeLabel ? ` (${escapeHtml(android.sizeLabel)})` : ""}</a>`
            : `<span class="btn btn-disabled">等待首个正式版本发布</span>`
        }
      </div>
      ${renderAssetMeta(android)}
    </section>`;

  const synologyButtons = [];
  if (spkX64) {
    synologyButtons.push(
      `<a class="btn btn-secondary" href="${escapeHtml(spkX64.url)}">DSM x86_64 SPK${spkX64.sizeLabel ? ` (${escapeHtml(spkX64.sizeLabel)})` : ""}</a>`
    );
  }
  if (spkArm) {
    synologyButtons.push(
      `<a class="btn btn-secondary" href="${escapeHtml(spkArm.url)}">DSM ARMv8 SPK${spkArm.sizeLabel ? ` (${escapeHtml(spkArm.sizeLabel)})` : ""}</a>`
    );
  }
  const spkMeta = [renderAssetMeta(spkX64), renderAssetMeta(spkArm)].filter(Boolean).join("");

  const nasAndIosCard = `
    <section class="card">
      <div class="card-top">
        <div>
          <h3>群晖 NAS 同步中心 &amp; iOS</h3>
          <span class="badge">Synology DSM 7.x · iPhone / iPad</span>
        </div>
      </div>
      <p class="card-desc">自建 <code>keyfold-syncd</code> 零明文盲密文中继套件（DSM 7.x 套件中心手动安装）；iPhone / iPad 版本通过 Apple App Store 分发。</p>
      <ul class="card-list">
        <li>群晖 SPK 仅存储匿名不可变 <code>.kfobj</code> 密文，不接触主密码与根密钥</li>
        <li>支持 Intel/AMD（x86_64）与 ARM64（armv8）机型</li>
        <li>iOS / iPadOS 请前往 App Store 安装（系统要求 iOS 18+）</li>
      </ul>
      <div class="btn-row">
        ${
          synologyButtons.length > 0
            ? synologyButtons.join("")
            : `<a class="btn btn-secondary" href="${escapeHtml(releasesUrl)}">查看 Releases</a>`
        }
      </div>
      ${spkMeta}
    </section>`;

  return `<div class="grid">${macCard}${winCard}${androidCard}${nasAndIosCard}</div>`;
}

function renderRecentReleases(releases, latest, repoUrl) {
  const releasesUrl = `${repoUrl}/releases`;
  if (!releases.length) {
    return `
      <div class="history-item">
        <p style="margin:0">暂无已发布版本。推送 <code>v*</code> 标签后，GitHub Actions 将自动打包并更新此页面。
          <a href="${escapeHtml(releasesUrl)}">查看 GitHub Releases ↗</a>
        </p>
      </div>`;
  }

  const items = releases
    .map((rel) => {
      const isLatest = latest && rel.tag === latest.tag;
      const pills = rel.assets.all
        .map(
          (a) =>
            `<a class="pill" href="${escapeHtml(a.url)}">${escapeHtml(a.name)}${
              a.sizeLabel ? ` <span>(${escapeHtml(a.sizeLabel)})</span>` : ""
            }</a>`
        )
        .join("");

      const checksumPill = rel.assets.checksums
        ? `<a class="pill" href="${escapeHtml(rel.assets.checksums.url)}">SHA256SUMS.txt</a>`
        : "";

      return `
        <div class="history-item">
          <div class="history-head">
            <div class="history-title">
              <strong>${escapeHtml(rel.tag)}</strong>
              ${isLatest ? `<span class="badge">Latest · 最新</span>` : ""}
              ${rel.prerelease ? `<span class="badge badge-warn">Pre-release</span>` : ""}
              ${rel.date ? `<span class="section-sub">${escapeHtml(rel.date)}</span>` : ""}
            </div>
            <a href="${escapeHtml(rel.url)}">Release Notes ↗</a>
          </div>
          <div class="history-assets">
            ${pills || `<span class="section-sub">暂无附件</span>`}
            ${checksumPill}
          </div>
        </div>`;
    })
    .join("");

  return `<div class="history-list">${items}</div>`;
}

function renderIndexHtml(latest, recent, opts) {
  const repoUrl = `https://github.com/${opts.repo}`;
  const releasesUrl = `${repoUrl}/releases`;
  const issuesUrl = `${repoUrl}/issues/new`;
  const checksumsUrl = latest?.assets.checksums?.url || releasesUrl;

  const latestBadges = latest
    ? `
      <span class="badge">最新版本 ${escapeHtml(latest.tag)}</span>
      ${latest.prerelease ? `<span class="badge badge-warn">Pre-release</span>` : ""}
      ${latest.date ? `<span>发布日期：${escapeHtml(latest.date)}</span>` : ""}
      <a href="${escapeHtml(latest.url)}">更新日志 ↗</a>
      <a href="${escapeHtml(checksumsUrl)}">SHA256SUMS.txt ↗</a>`
    : `<span class="badge">准备发布中</span><a href="${escapeHtml(releasesUrl)}">GitHub Releases ↗</a>`;

  return `<!doctype html>
<html lang="zh-Hans">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Keyfold · Downloads, Support &amp; Privacy · 下载与技术支持</title>
  <meta name="description" content="Keyfold local-first, zero-cloud-account, end-to-end encrypted password manager downloads, SHA-256 checksums, support and privacy policy.">
  <link rel="icon" href="icon.png">
  <link rel="stylesheet" href="style.css">
</head>
<body>
  <header class="site-header">
    <div class="shell header-inner">
      <a class="logo" href="./">
        <img src="icon.png" alt="">
        <span>Keyfold</span>
      </a>
      <nav aria-label="Navigation">
        <a href="#downloads">下载 · Downloads</a>
        <a href="#history">历史版本</a>
        <a href="#zh" lang="zh-Hans">技术支持</a>
        <a href="#en" lang="en">Support (EN)</a>
        <a href="privacy.html">隐私政策 · Privacy</a>
        <a href="${escapeHtml(repoUrl)}">GitHub ↗</a>
      </nav>
    </div>
  </header>

  <main class="shell">
    <section class="hero">
      <p class="eyebrow">All your keys. One fold. · 本地优先 · 零云账号 · 端到端加密</p>
      <h1>Keyfold 下载与技术支持</h1>
      <p class="intro">由共享 Rust 密码学核心驱动的跨平台密码、动态验证码与开发者密钥管理器。PC 安装包已完整随附浏览器扩展与 <code>kf</code> 命令行工具；所有安装产物托管于 GitHub Releases 并附完整 SHA-256 校验。</p>
      <div class="hero-meta">
        ${latestBadges}
      </div>
    </section>

    <section id="downloads" class="section">
      <div class="section-head">
        <div>
          <h2>最新版本下载 · Latest Downloads</h2>
          <p class="section-sub">下载前可核对 SHA-256 摘要；桌面端内置浏览器扩展与 <code>kf</code> CLI，无需单独下载。</p>
        </div>
        <a href="${escapeHtml(releasesUrl)}">全部 GitHub Releases ↗</a>
      </div>

      ${renderDownloadCards(latest, repoUrl)}

      <div class="notice">
        <p><strong>macOS 首次打开提示：</strong>macOS 版本以 DMG 直接分发（不上架 Mac App Store），以便内置 <code>kf</code> CLI 在终端正常运行。若某个构建未附带 Apple 公证票据、系统提示“无法验证开发者”，请在访达中右键 <code>Keyfold.app</code> 选择“打开”，或在「系统设置 → 隐私与安全性」中点击“仍要打开”。</p>
      </div>
    </section>

    <section id="history" class="section">
      <div class="section-head">
        <div>
          <h2>最近 ${escapeHtml(opts.limit)} 个版本 · Recent Releases</h2>
          <p class="section-sub">本页展示最新及最近 ${escapeHtml(opts.limit)} 个发布版本，更多历史归档请前往 GitHub Releases 查看。</p>
        </div>
        <a href="${escapeHtml(releasesUrl)}">查看全部历史版本 ↗</a>
      </div>
      ${renderRecentReleases(recent, latest, repoUrl)}
    </section>

    <section id="support" class="section">
      <div class="section-head">
        <div>
          <h2>技术支持 · Support</h2>
          <p class="section-sub">覆盖 iPhone、iPad、Mac、Windows 与 Android 使用指引及隐私政策入口。</p>
        </div>
        <a href="privacy.html">阅读隐私政策 · Privacy Policy →</a>
      </div>

      <div class="support-grid">
        <article id="zh" class="support-col" lang="zh-Hans">
          <p class="eyebrow">KEYFOLD / iPhone · iPad · Mac · Windows · Android</p>
          <h2>Keyfold 技术支持</h2>
          <p>了解如何创建本地保险库、启用自动填充，以及排查设备连接问题。</p>
          <h3>怎样创建第一个保险库？</h3>
          <p>选择「创建第一个本地身份」，设置名称和主密码。离线抄下完整应急卡，输入高亮的第 3 组字符完成确认。请将应急卡、主密码和最新的加密备份分开保管。</p>
          <h3>系统或浏览器没有显示自动填充建议怎么办？</h3>
          <p>在 iOS/macOS 系统「设置 → 通用 → 自动填充与密码」中启用 Keyfold；在桌面端 Chrome / Edge / Brave 中，打开应用内「浏览器扩展」页面按指引加载随包附带的扩展并输入 6 位连接码。只有登录条目参与建议，API 密钥、服务器和数据库凭据、安全笔记不会进入建议列表。</p>
          <h3>怎样连接另一台设备？</h3>
          <p>让两台设备接入同一局域网并允许本地网络访问。从已解锁的设备发起配对，逐组核对两台设备显示的校验信息。若有不一致，请停止配对。使用自建同步中心时，请检查 HTTPS 地址、证书和设备授权。传输成功后，仍需与另一台可信设备核对版本。</p>
          <h3>忘记密码或丢失设备怎么办？</h3>
          <p>请保留仍能使用的设备和加密文件。仅凭应急卡无法恢复保险库，开发者也无法重置主密码。确认恢复材料齐全之前，请勿卸载应用或清空数据。Keyfold 尚未经过独立安全审计，请为重要凭据另留备份。</p>
          <aside>
            <strong>联系项目维护者</strong>
            <p>请在 <a href="${escapeHtml(issuesUrl)}">GitHub 公开反馈区</a>提供设备型号、系统和应用版本，以及使用虚构数据复现问题的步骤。切勿上传密码、密钥、应急卡、二维码、保险库文件、含个人信息的截图或私有服务器地址。</p>
            <p><a href="privacy.html#zh">阅读隐私政策</a></p>
          </aside>
        </article>

        <article id="en" class="support-col" lang="en">
          <p class="eyebrow">KEYFOLD / iPhone · iPad · Mac · Windows · Android</p>
          <h2>Keyfold support</h2>
          <p>Start a local vault, set up AutoFill or browser bridge, or troubleshoot a connection between your devices.</p>
          <h3>Create your first vault</h3>
          <p>Choose <strong>Create First Local Identity</strong>, name it and set a master password. Copy the entire emergency card offline, then type its highlighted third group to finish. Keep the card, your password and a current encrypted backup in separate safe places.</p>
          <h3>Use AutoFill &amp; browser extension</h3>
          <p>On Apple devices, open system Settings → General → AutoFill &amp; Passwords and enable Keyfold. On macOS or Windows desktop, open <strong>Browser Extension</strong> inside Keyfold to install the bundled extension and pair with the 6-digit code. Only login items appear in suggestions. API keys, server and database credentials, and notes stay out of the suggestion list.</p>
          <h3>Connect a second device</h3>
          <p>Allow local network access on both devices and check they are on the same network. Pair from an unlocked device and compare the verification values on both screens. Stop if they differ. For a self-hosted hub, check its HTTPS address, certificate and device authorization. A successful transfer alone does not confirm that another device has the latest revision.</p>
          <h3>Lost access?</h3>
          <p>Keep any working device and encrypted files intact. A card alone cannot restore a vault. Keyfold has no password reset service. Avoid uninstalling or clearing storage until you have verified your recovery materials. Keyfold has not undergone an independent security audit. Keep another copy of irreplaceable credentials.</p>
          <aside>
            <strong>Get help from the project</strong>
            <p><a href="${escapeHtml(issuesUrl)}">Open a public GitHub issue</a> with your device model, OS version, Keyfold version and steps using dummy data. Never post passwords, keys, emergency cards, QR codes, vault files, identifying screenshots or private server addresses.</p>
            <p><a href="privacy.html#en">Read the privacy policy</a></p>
          </aside>
        </article>
      </div>
    </section>
  </main>

  <footer class="site-footer">
    <div class="shell footer-inner">
      <div class="footer-links">
        <a href="./">Downloads &amp; Support · 下载与支持</a>
        <a href="privacy.html">Privacy · 隐私政策</a>
        <a href="releases.json">releases.json</a>
        <a href="${escapeHtml(releasesUrl)}">Releases ↗</a>
        <a href="${escapeHtml(repoUrl)}">GitHub ↗</a>
      </div>
      <span>Updated ${escapeHtml(new Date().toISOString().slice(0, 10))}</span>
    </div>
  </footer>
</body>
</html>
`;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const { latest, recent } = await loadReleases(opts);

  fs.mkdirSync(opts.out, { recursive: true });

  // Copy static site assets
  for (const filename of ["privacy.html", "style.css", "icon.png", "keyfold.svg"]) {
    const src = path.join(SITE_SRC, filename);
    if (fs.existsSync(src)) {
      fs.copyFileSync(src, path.join(opts.out, filename));
    }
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
  fs.writeFileSync(path.join(opts.out, "index.html"), renderIndexHtml(latest, recent, opts));

  console.log(`✓ Built Keyfold Pages site in ${opts.out} (${recent.length} release(s) indexed)`);
}

main().catch((err) => {
  console.error("ERROR building Keyfold Pages site:", err);
  process.exit(1);
});
