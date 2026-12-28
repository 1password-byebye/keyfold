/**
 * Release numbers and the signed update manifest (`update.json`).
 *
 *   node scripts/release.mjs numbers v1.2.0-beta.1
 *       Prints `key=value` lines for a workflow. Fails when the tag has another form.
 *   node scripts/release.mjs keygen --backup <file>
 *       Creates the update signing key once: the secret goes to <file>, the public half to
 *       core/update/public-keys.json.
 *   node scripts/release.mjs check-key
 *       Fails unless KEYFOLD_UPDATE_SIGNING_SEED belongs to core/update/public-keys.json.
 *   node scripts/release.mjs manifest --tag v1.2.0 --repo owner/name --dir <installers>
 *       Writes <installers>/update.json.
 *
 * The seed is only read from the environment and never printed. Clients check the P-256 and
 * ML-DSA-65 signatures through core/update. Sparkle on the Mac reads its own feed, which is part of
 * the manifest and has Ed25519 signatures.
 */

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PUBLIC_KEYS_FILE = path.join(ROOT_DIR, "core", "update", "public-keys.json");
const SEED_VARIABLE = "KEYFOLD_UPDATE_SIGNING_SEED";

const STAGE_OFFSET = { alpha: 0, beta: 200, rc: 400 };
const STABLE_STAGE = 999;

/**
 * Every number is derived from the tag alone, so building an old tag again, or releasing a fix for
 * an older version, never outranks a newer version. Installed copies compare these numbers: Android
 * the version code, macOS the bundle version, DSM the package version.
 */
export function releaseNumbers(tag) {
  const match = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-(alpha|beta|rc)\.([1-9]\d*))?$/.exec(tag);
  if (!match) {
    throw new Error(`Release tag "${tag}" must look like v1.2.3, v1.2.3-alpha.1, v1.2.3-beta.1 or v1.2.3-rc.1`);
  }
  const [major, minor, patch] = match.slice(1, 4).map(Number);
  const preview = match[4] ? Number(match[5]) : 0;
  // Android allows version codes up to 2,100,000,000.
  if (major > 209 || minor > 99 || patch > 99 || preview > 199) {
    throw new Error(`Release tag "${tag}" is out of range (at most v209.99.99, preview number up to 199)`);
  }
  const stage = match[4] ? STAGE_OFFSET[match[4]] + preview : STABLE_STAGE;
  const shortVersion = `${major}.${minor}.${patch}`;
  return {
    version: tag.slice(1),
    shortVersion,
    prerelease: Boolean(match[4]),
    buildNumber: major * 10_000_000 + minor * 100_000 + patch * 1000 + stage,
    spkVersion: `${shortVersion}-${String(stage).padStart(4, "0")}`,
  };
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

function readSeed() {
  const seed = (process.env[SEED_VARIABLE] || "").trim();
  if (!/^[0-9a-f]{64}$/.test(seed)) {
    throw new Error(`${SEED_VARIABLE} is missing or is not a 32-byte hexadecimal seed. See docs/release-workflow.md`);
  }
  return seed;
}

/** Same salt as `SigningKeys` in core/update. */
export function sparkleKey(seedHex) {
  const seed = crypto.hkdfSync("sha256", Buffer.from(seedHex, "hex"), "keyfold/update-signing/v1", "ed25519", 32);
  const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  return crypto.createPrivateKey({ key: Buffer.concat([pkcs8Prefix, Buffer.from(seed)]), format: "der", type: "pkcs8" });
}

function sparklePublicKey(privateKey) {
  return crypto.createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32).toString("base64");
}

function runReleaseTool(command, seed, input = "") {
  const manifest = path.join(ROOT_DIR, "core", "Cargo.toml");
  return execFileSync(
    "cargo",
    ["run", "--quiet", "--locked", "--manifest-path", manifest, "-p", "keyfold-update", "--bin", "keyfold-release", "--", command],
    { input, encoding: "utf8", env: { ...process.env, [SEED_VARIABLE]: seed }, stdio: ["pipe", "pipe", "inherit"], maxBuffer: 1 << 20 }
  ).trim();
}

function readPublicKeys() {
  return JSON.parse(fs.readFileSync(PUBLIC_KEYS_FILE, "utf8"));
}

function keygen(backupFile) {
  if (!backupFile) throw new Error("keygen needs --backup <file>");
  if (fs.existsSync(PUBLIC_KEYS_FILE) && readPublicKeys().p256) {
    throw new Error(
      `${path.relative(ROOT_DIR, PUBLIC_KEYS_FILE)} already has a key. Installed copies only accept updates signed with it, so it is not replaced.`
    );
  }
  if (fs.existsSync(backupFile)) throw new Error(`${backupFile} already exists`);
  // The tool embeds this file, so it has to exist before the first build.
  fs.writeFileSync(PUBLIC_KEYS_FILE, "{}\n");
  const seed = crypto.randomBytes(32).toString("hex");
  const keys = { ...JSON.parse(runReleaseTool("public-keys", seed)), ed25519: sparklePublicKey(sparkleKey(seed)) };
  fs.mkdirSync(path.dirname(backupFile), { recursive: true, mode: 0o700 });
  fs.writeFileSync(backupFile, `${SEED_VARIABLE}=${seed}\n`, { mode: 0o600, flag: "wx" });
  fs.writeFileSync(PUBLIC_KEYS_FILE, `${JSON.stringify(keys, null, 2)}\n`);
  console.log(`✓ Secret saved to ${backupFile}. Keep a second copy elsewhere.`);
  console.log(`✓ Public keys written to ${path.relative(ROOT_DIR, PUBLIC_KEYS_FILE)}. Commit this file.`);
  console.log(`Next: gh secret set -f "${backupFile}"`);
}

function checkKey() {
  if (sparklePublicKey(sparkleKey(readSeed())) !== readPublicKeys().ed25519) {
    throw new Error(`${SEED_VARIABLE} does not belong to core/update/public-keys.json, so installed copies would refuse this release`);
  }
  console.log("✓ The update signing key matches core/update/public-keys.json");
}

// ---------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------

/** The feed of the Mac app. Sparkle only looks for the newest version, so it lists just this one. */
function sparkleFeed({ version, buildNumber, url, content, notesUrl, now, key }) {
  const project = fs.readFileSync(path.join(ROOT_DIR, "apps", "apple", "project.yml"), "utf8");
  const [, minimumSystem] = /^ {4}macOS: "(\d+\.\d+)"$/m.exec(project);
  const signature = crypto.sign(null, content, key).toString("base64");
  const feed = `<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
  <channel>
    <title>Keyfold</title>
    <sparkle:bundleIdentifier>app.keyfold</sparkle:bundleIdentifier>
    <item>
      <title>${version}</title>
      <pubDate>${now.toUTCString()}</pubDate>
      <sparkle:version>${buildNumber}</sparkle:version>
      <sparkle:shortVersionString>${version}</sparkle:shortVersionString>
      <sparkle:minimumSystemVersion>${minimumSystem}</sparkle:minimumSystemVersion>
      <sparkle:fullReleaseNotesLink>${notesUrl}</sparkle:fullReleaseNotesLink>
      <enclosure url="${url}" length="${content.length}" type="application/octet-stream" sparkle:edSignature="${signature}"/>
    </item>
  </channel>
</rss>
`;
  const feedSignature = crypto.sign(null, Buffer.from(feed), key).toString("base64");
  return `${feed}<!-- sparkle-signatures:\nedSignature: ${feedSignature}\nlength: ${Buffer.byteLength(feed)}\n-->\n`;
}

/** The payload that gets signed. `core/update/src/manifest.rs` reads it. */
export function manifestPayload({ tag, repo, dir, seed, now = new Date() }) {
  const numbers = releaseNumbers(tag);
  const { version, buildNumber, spkVersion } = numbers;
  const notesUrl = `https://github.com/${repo}/releases/tag/${tag}`;
  const installers = {
    // The program replaces itself under the name it was saved as, so that name has no version.
    "windows-x64": "Keyfold-Windows-x64.exe",
    "macos-arm64": `Keyfold-${version}-macOS-arm64.dmg`,
    android: `Keyfold-${version}-Android.apk`,
    "synology-x86_64": `keyfold-sync-${spkVersion}-x86_64.spk`,
    "synology-armv8": `keyfold-sync-${spkVersion}-armv8.spk`,
  };
  const assets = {};
  for (const [target, name] of Object.entries(installers)) {
    const content = fs.readFileSync(path.join(dir, name));
    assets[target] = {
      url: `https://github.com/${repo}/releases/download/${tag}/${name}`,
      sha256: crypto.createHash("sha256").update(content).digest("hex"),
      size: content.length,
    };
    if (target === "macos-arm64") {
      const { url } = assets[target];
      assets[target].appcast = sparkleFeed({ version, buildNumber, url, content, notesUrl, now, key: sparkleKey(seed) });
    }
    if (target.startsWith("synology-")) {
      assets[target].md5 = crypto.createHash("md5").update(content).digest("hex");
      assets[target].spkVersion = spkVersion;
    }
  }
  return {
    format: 1,
    version,
    build: buildNumber,
    publishedAt: now.toISOString(),
    notesUrl,
    assets,
  };
}

function writeManifest({ tag, repo, dir }) {
  if (!tag || !dir || !/^[\w.-]+\/[\w.-]+$/.test(repo || "")) throw new Error("manifest needs --tag, --repo and --dir");
  checkKey();
  const seed = readSeed();
  const signed = runReleaseTool("sign", seed, JSON.stringify(manifestPayload({ tag, repo, dir, seed })));
  const file = path.join(dir, "update.json");
  fs.writeFileSync(file, `${signed}\n`);
  console.log(`✓ Wrote ${file}`);
}

// ---------------------------------------------------------------------------

function main([command, ...rest]) {
  const option = (name) => {
    const at = rest.indexOf(`--${name}`);
    return at >= 0 ? rest[at + 1] : undefined;
  };
  switch (command) {
    case "numbers": {
      const n = releaseNumbers(rest[0] || "");
      console.log(
        [
          `version=${n.version}`,
          `prerelease=${n.prerelease}`,
          `build_number=${n.buildNumber}`,
          `spk_version=${n.spkVersion}`,
        ].join("\n")
      );
      break;
    }
    case "keygen":
      keygen(option("backup") && path.resolve(option("backup")));
      break;
    case "check-key":
      checkKey();
      break;
    case "manifest":
      writeManifest({ tag: option("tag"), repo: option("repo"), dir: option("dir") });
      break;
    default:
      throw new Error("usage: node scripts/release.mjs numbers | keygen | check-key | manifest");
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main(process.argv.slice(2));
  } catch (err) {
    console.error(`release.mjs: ${err.message}`);
    process.exit(1);
  }
}
