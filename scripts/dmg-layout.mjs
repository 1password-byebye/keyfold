/**
 * The Finder window of the Mac disk image: its size, where the icons sit and the picture behind them.
 *
 *   node scripts/dmg-layout.mjs <volume>
 *       Writes .DS_Store to a mounted, writable volume. The picture has to be on it already.
 *
 * Finder could write the same file through AppleScript, but only with a logged-in screen and the
 * permission to control it. scripts/generate-icons.mjs draws the picture from the same positions.
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * In points. The height includes the title bar, 32 points since macOS 26 and 28 before. The picture is
 * as large as the whole window, so it covers the content below either.
 */
export const WINDOW = { width: 640, height: 432 };
const ICON_SIZE = 128;
/** Centres of the icons, from the top left of the content. */
export const APP = { x: 168, y: 190 };
export const APPLICATIONS = { x: 472, y: 190 };

const VOLUME_NAME = "Keyfold";
const PICTURE = [".background", "background.tiff"];

const u16 = (...values) => Buffer.concat(values.map((value) => Buffer.from([(value >> 8) & 0xff, value & 0xff])));
const u32 = (...values) => {
  const bytes = Buffer.alloc(4 * values.length);
  values.forEach((value, i) => bytes.writeUInt32BE(value, 4 * i));
  return bytes;
};
const utf16 = (text) => Buffer.from(text, "utf16le").swap16();

// ---------------------------------------------------------------------------
// Alias: how Finder finds the picture
// ---------------------------------------------------------------------------

const MAC_EPOCH_OFFSET = 2_082_844_800; // Seconds from 1904 to 1970

/**
 * A classic alias record, version 2. macOS can make one too, but adds the path of the disk image on
 * the build machine, which would be published with it. The creation date and file numbers lead to the
 * picture on this volume, even while another version of Keyfold is mounted under the same name.
 *
 * Finder's newer bookmark (`pBBk`) is left out on purpose: macOS 26.2 and later prefer it, fail to
 * read it and then show no picture at all.
 */
export function aliasRecord({ volume, created, folderId, fileId, fileCreated }) {
  const [folder, file] = PICTURE;
  const seconds = (date) => Math.floor(date.getTime() / 1000) + MAC_EPOCH_OFFSET;
  const pascal = (text, size) => {
    const bytes = Buffer.alloc(size);
    bytes[0] = bytes.write(text, 1);
    return bytes;
  };
  const tag = (id, data) => Buffer.concat([u16(id, data.length), data, Buffer.alloc(data.length % 2)]);
  const counted = (text) => Buffer.concat([u16(text.length), utf16(text)]);
  const preciseDate = (date) => Buffer.concat([u16(0), u32(seconds(date)), u16(0)]);

  const body = Buffer.concat([
    u16(2, 0), // Version, and a file rather than a folder
    pascal(volume, 28),
    u32(seconds(created)),
    Buffer.from("H+"),
    u16(4), // Ejectable
    u32(folderId),
    pascal(file, 64),
    u32(fileId, seconds(fileCreated)),
    Buffer.alloc(8), // Type and creator
    u16(0xffff, 0xffff), // Not relative to another folder
    Buffer.alloc(16),
    tag(0, Buffer.from(folder)),
    tag(16, preciseDate(created)),
    tag(17, preciseDate(fileCreated)),
    tag(1, u32(folderId)),
    tag(2, Buffer.from(`${volume}:${folder}:\0${file}`)),
    tag(14, counted(file)),
    tag(15, counted(volume)),
    tag(18, Buffer.from(`/${folder}/${file}`)),
    tag(19, Buffer.from(`/Volumes/${volume}`)),
    u16(0xffff, 0),
  ]);
  return Buffer.concat([u32(0), u16(body.length + 6), body]);
}

// ---------------------------------------------------------------------------
// .DS_Store
// ---------------------------------------------------------------------------

const PAGE = 4096;

/**
 * A .DS_Store with a single page of records: `[file name, code, type, data]`. The file is a tree in a
 * buddy allocator, whose offsets don't count the first four bytes.
 *
 *   0     header
 *   32    block 1: where the tree starts
 *   2048  block 0: list of blocks and free space
 *   4096  block 2: the page
 */
export function dsStore(records) {
  const order = ([name, code]) => `${name.toLowerCase()}\0${code}`;
  const sorted = [...records].sort((a, b) => (order(a) < order(b) ? -1 : 1));
  const page = Buffer.concat([
    u32(0, sorted.length),
    ...sorted.flatMap(([name, code, type, data]) => [
      u32(name.length),
      utf16(name),
      Buffer.from(code + type),
      ...(type === "blob" ? [u32(data.length)] : []),
      data,
    ]),
  ]);
  if (page.length > PAGE) throw new Error("The records don't fit on one page of .DS_Store");

  // An address is the offset plus the block's size as a power of two.
  const blocks = [2048 | 11, 32 | 5, PAGE | 12];
  const free = Array.from({ length: 32 }, (_, power) => {
    const used = power < 6 || power === 11 || power === 12 || power === 31;
    return used ? u32(0) : u32(1, 2 ** power);
  });
  const list = Buffer.concat([
    u32(blocks.length, 0, ...blocks),
    Buffer.alloc(4 * (256 - blocks.length)),
    u32(1),
    Buffer.from("\x04DSDB"),
    u32(1),
    ...free,
  ]);

  const file = Buffer.alloc(4 + 2 * PAGE);
  u32(1).copy(file);
  const store = file.subarray(4);
  Buffer.concat([Buffer.from("Bud1"), u32(2048, 2048, 2048, blocks[2])]).copy(store);
  u32(2, 0, sorted.length, 1, PAGE).copy(store, 32);
  list.copy(store, 2048);
  page.copy(store, PAGE);
  return file;
}

// ---------------------------------------------------------------------------
// Keyfold's window
// ---------------------------------------------------------------------------

const position = ({ x, y }) => Buffer.concat([u32(x, y, 0xffffffff), u16(0xffff, 0)]);

function plist(entries) {
  const input = `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>${entries}</dict></plist>`;
  return execFileSync("plutil", ["-convert", "binary1", "-o", "-", "-"], { input });
}

function windowRecords(alias) {
  const off = ["ShowToolbar", "ShowSidebar", "ContainerShowSidebar", "ShowTabView", "ShowStatusBar", "ShowPathbar"];
  // The origin is the bottom left of the screen. This is about the middle of a MacBook's.
  const bounds = `{{400, 240}, {${WINDOW.width}, ${WINDOW.height}}}`;
  const iconView = {
    viewOptionsVersion: "<integer>1</integer>",
    arrangeBy: "<string>none</string>",
    iconSize: `<real>${ICON_SIZE}</real>`,
    textSize: "<real>13</real>",
    labelOnBottom: "<true/>",
    showItemInfo: "<false/>",
    showIconPreview: "<false/>",
    gridSpacing: "<real>100</real>",
    gridOffsetX: "<real>0</real>",
    gridOffsetY: "<real>0</real>",
    scrollPositionX: "<real>0</real>",
    scrollPositionY: "<real>0</real>",
    backgroundType: "<integer>2</integer>", // A picture
    backgroundImageAlias: `<data>${alias.toString("base64")}</data>`,
    // Finder ignores all of these settings when the color is missing.
    backgroundColorRed: "<real>1</real>",
    backgroundColorGreen: "<real>1</real>",
    backgroundColorBlue: "<real>1</real>",
  };
  return [
    [".", "vSrn", "long", u32(1)],
    [".", "vstl", "type", Buffer.from("icnv")],
    [
      ".",
      "bwsp",
      "blob",
      plist(`<key>WindowBounds</key><string>${bounds}</string>${off.map((key) => `<key>${key}</key><false/>`).join("")}`),
    ],
    [".", "icvp", "blob", plist(Object.entries(iconView).map(([key, value]) => `<key>${key}</key>${value}`).join(""))],
    ["Keyfold.app", "Iloc", "blob", position(APP)],
    ["Applications", "Iloc", "blob", position(APPLICATIONS)],
    // For people who show hidden files: below the window, where they don't cover the picture.
    [PICTURE[0], "Iloc", "blob", position({ x: APP.x, y: 600 })],
    [".VolumeIcon.icns", "Iloc", "blob", position({ x: APPLICATIONS.x, y: 600 })],
  ];
}

export function writeLayout(volume) {
  const stat = (...names) => fs.statSync(path.join(volume, ...names));
  const picture = stat(...PICTURE);
  const alias = aliasRecord({
    volume: VOLUME_NAME,
    created: stat().birthtime,
    folderId: stat(PICTURE[0]).ino,
    fileId: picture.ino,
    fileCreated: picture.birthtime,
  });
  fs.writeFileSync(path.join(volume, ".DS_Store"), dsStore(windowRecords(alias)));
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 3) {
    console.error("usage: node scripts/dmg-layout.mjs <volume>");
    process.exit(1);
  }
  writeLayout(process.argv[2]);
}
