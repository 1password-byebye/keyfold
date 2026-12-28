/**
 * The update information on the website, made from the `update.json` of the GitHub Releases.
 *
 *   update/<channel>.json             signed manifest, copied unchanged
 *   update/<channel>.xml              feed of the Mac app, copied out of the manifest
 *   synology/<channel>/<arch>.json    package source for DSM Package Center
 *
 * `preview` is the newest version of any kind, `stable` the newest stable version. Installed copies
 * have these addresses built in: core/update, SparkleUpdates.swift and server/syncd/web/console.js.
 */

import fs from "node:fs";
import { releaseNumbers } from "./release.mjs";

export const MANIFEST_NAME = "update.json";

const manifestAsset = (release) => (release.assets || []).find((asset) => asset.name === MANIFEST_NAME);

/** The names shown in Package Center are the ones the package itself uses. */
function packageInfo() {
  const template = fs.readFileSync(new URL("../deploy/synology/spk/INFO.tmpl", import.meta.url), "utf8");
  return Object.fromEntries([...template.matchAll(/^(\w+)="(.*)"$/gm)].map(([, key, value]) => [key, value]));
}

function packageSource(asset, siteUrl) {
  const info = packageInfo();
  return {
    packages: [
      {
        package: info.package,
        version: asset.spkVersion,
        dname: info.displayname,
        desc: info.description,
        maintainer: info.maintainer,
        maintainer_url: info.maintainer_url,
        distributor: info.distributor,
        distributor_url: info.distributor_url,
        thumbnail: [`${siteUrl}icon.png`],
        link: asset.url,
        md5: asset.md5,
        sha256: asset.sha256,
        size: asset.size,
        // The package has an installation and an upgrade wizard, so DSM must not skip them.
        qinst: false,
        qupgrade: false,
        qstart: false,
        start: true,
        thirdparty: true,
        beta: false,
      },
    ],
  };
}

/**
 * Returns `{ path: content }` for every file. Releases without a manifest are ignored, and a channel
 * without a release gets no files. Anything wrong with a chosen manifest is an error: publishing the
 * website without it would hide the update from everyone.
 *
 * @param releases GitHub API releases without drafts
 * @param readManifest `(asset, release) => Promise<string>`
 */
export async function updateFeeds(releases, siteUrl, readManifest) {
  const newestFirst = releases
    .filter(manifestAsset)
    .map((release) => ({ release, ...releaseNumbers(release.tag_name) }))
    .sort((a, b) => b.buildNumber - a.buildNumber);
  const channels = { preview: newestFirst[0], stable: newestFirst.find((entry) => !entry.prerelease) };

  const files = {};
  for (const [channel, entry] of Object.entries(channels)) {
    if (!entry) continue;
    const manifest = await readManifest(manifestAsset(entry.release), entry.release);
    const payload = JSON.parse(JSON.parse(manifest).payload);
    if (payload.version !== entry.version) {
      throw new Error(`${MANIFEST_NAME} of ${entry.release.tag_name} is for version ${payload.version}`);
    }
    files[`update/${channel}.json`] = manifest;
    files[`update/${channel}.xml`] = payload.assets["macos-arm64"].appcast;
    for (const arch of ["x86_64", "armv8"]) {
      const source = packageSource(payload.assets[`synology-${arch}`], siteUrl);
      files[`synology/${channel}/${arch}.json`] = `${JSON.stringify(source, null, 2)}\n`;
    }
  }
  return files;
}
