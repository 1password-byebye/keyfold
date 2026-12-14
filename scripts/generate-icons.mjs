#!/usr/bin/env node
// Rebuild bundled assets from the brand SVGs. See brand/README.md.
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const sharp = createRequire(import.meta.url)('sharp')
const root = fileURLToPath(new URL('../', import.meta.url))
const read = name => readFile(resolve(root, name), 'utf8')
const check = process.argv.includes('--check')
async function write(name, bytes) {
  const file = resolve(root, name)
  if (check) {
    if (!(await readFile(file)).equals(Buffer.from(bytes))) throw new Error(`Stale asset: ${name}`)
    return
  }
  await mkdir(dirname(file), { recursive: true })
  await writeFile(file, bytes)
}

const standard = await read('brand/keyfold.svg')
const small = await read('brand/keyfold-small.svg')
const icon = size => size <= 24 ? small : standard
const tile = /  <use href="#tile".*\n/g
const transparent = svg => svg.replace(tile, '')
  .replace(/    <path id="tile"[\s\S]*?(?=    <linearGradient id="porcelain")/, '')
  .replace(/    <filter id="relief"[\s\S]*?<\/filter>\n/, '')
  .replace(/  <g transform=[\s\S]*?<\/g>\n/g, '')
const png = (svg, side) => sharp(Buffer.from(svg)).resize(side).png({ compressionLevel: 9 }).toBuffer()

// The combination of the icon and the outlined name works without local fonts.
const lettering = (await read('brand/keyfold-wordmark.svg')).match(/  <g [\s\S]*?<\/g>/)[0]
for (const [suffix, ink] of [['', '#0d1b38'], ['-dark', '#ffffff']]) {
  const text = lettering.replace('<g ', '<g transform="translate(312 45) scale(1.08)" ').replace('#0d1b38', ink)
  const logo = standard.replace('width="1024" height="1024"', 'width="980" height="256"')
    .replace('viewBox="0 0 256 256"', 'viewBox="0 0 980 256"')
    .replace('</svg>', text + '\n</svg>')
  await write('brand/keyfold-horizontal' + suffix + '.svg', logo)
}

// Apple applies the iOS mask itself. The macOS canvas includes transparent margins.
const appIcons = app => `apps/apple/Keyfold${app}/App/Assets.xcassets/AppIcon.appiconset`
const square = standard.replace(tile, '').replace('</defs>',
  '</defs>\n  <rect width="256" height="256" fill="url(#bg)"/>')
if (square.includes('href="#tile"') || !square.includes('<rect width="256"')) {
  throw new Error('Expected a full-bleed iOS background')
}
await write(`${appIcons('iOS')}/Keyfold-1024.png`,
  await sharp(Buffer.from(square)).removeAlpha().png({ compressionLevel: 9 }).toBuffer())
const mac = appIcons('Mac')
const catalog = JSON.parse(await read(`${mac}/Contents.json`))
for (const item of catalog.images) {
  const points = parseInt(item.size)
  const pixels = points * parseInt(item.scale)
  const art = icon(points).replace('viewBox="0 0 256 256"', 'viewBox="-32 -32 320 320"')
  await write(`${mac}/${item.filename}`, await png(art, pixels))
}

// Native views use the same artwork without launcher margins. The freestanding
// mark also supplies the alpha mask for white and Android themed variants.
const res = 'apps/android/app/src/main/res'
for (const [suffix, svg, side] of [['', standard, 512], ['_small', small, 96]]) {
  const mark = transparent(svg)
  await write(`brand/keyfold-mark${suffix.replace('_', '-')}.svg`, mark)
  for (const [type, source] of [['icon', svg], ['mark', mark]]) {
    const name = `keyfold_${type}${suffix}.png`
    const data = await png(source, side)
    await write(`apps/apple/Sources/KeyfoldUI/Resources/${name}`, data)
    await write(`${res}/drawable-nodpi/${name}`, data)
  }
}

const chrome = 'apps/browser/chrome'
for (const size of [16, 24, 32, 48, 128]) {
  await write(`${chrome}/icons/icon${size}.png`, await png(icon(size), size))
}

// Inline both sizes in the extension's shadow root. No remote resources,
// page-relative fragment IDs or web-accessible extension assets are needed.
function inlineIcon(svg, size) {
  const shape = id => svg.match(new RegExp(`<path id="${id}" d="([^"]+)"`))[1].trim().replace(/\s+/g, ' ')
  const stroke = svg.match(/<use href="#print" stroke="url\(#porcelain\)" stroke-width="([^"]+)"/)[1]
  return `<svg width="${size}" height="${size}" viewBox="0 0 256 256" aria-hidden="true">
    <path fill="#E5EEFF" d="${shape('tile')}"/>
    <path fill="none" stroke="#1B3459" stroke-width="${stroke}" stroke-linecap="round" d="${shape('print')}"/>
    <path fill="#1865FA" d="${shape('keyhole')}"/>
  </svg>`
}
const badge = `  // Brand SVGs from scripts/generate-icons.mjs
  const SMALL_ICON_SVG = \`${inlineIcon(small, 16)}\`;
  const BRAND_ICON_SVG = \`${inlineIcon(standard, 34)}\`;
  // End brand SVGs`
const content = `${chrome}/src/content.js`
const code = await read(content)
const oldBadge = /  \/\/ Brand SVGs from scripts\/generate-icons.mjs[\s\S]*?  \/\/ End brand SVGs/
if (!oldBadge.test(code)) throw new Error('Cannot locate the Keyfold autofill badge')
await write(content, code.replace(oldBadge, badge))

// Each ICO entry is a complete RGBA PNG at its native pixel size.
const sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
const directory = Buffer.alloc(6 + 16 * sizes.length)
directory.writeUInt16LE(1, 2) // ICONDIR.idType
directory.writeUInt16LE(sizes.length, 4)
const chunks = [directory]
let offset = directory.length
for (const [i, size] of sizes.entries()) {
  const entry = 6 + 16 * i
  const data = await png(icon(size), size)
  directory[entry] = directory[entry + 1] = size === 256 ? 0 : size
  directory.writeUInt16LE(1, entry + 4)
  directory.writeUInt16LE(32, entry + 6)
  directory.writeUInt32LE(data.length, entry + 8)
  directory.writeUInt32LE(offset, entry + 12)
  offset += data.length
  chunks.push(data)
}
await write('apps/windows/keyfold.ico', Buffer.concat(chunks))

const spk = 'deploy/synology/spk'
for (const size of [72, 256]) {
  const data = await png(standard, size)
  await write(`${spk}/PACKAGE_ICON${size === 72 ? '' : '_256'}.PNG`, data)
  await write(`${spk}/package/ui/images/icon_${size}.png`, data)
}
// The sync server also builds from a Docker context containing only server/syncd.
await write('server/syncd/src/keyfold.svg', standard.replace('width="1024" height="1024"', 'width="34" height="34"'))

// Local file URLs cannot reliably download neighboring SVGs in Chromium.
// Embed the originals so the whole preview can be shared as a single file.
const preview = 'brand/index.html'
const html = await read(preview)
const slot = /<!-- Generated SVGs -->[\s\S]*?<!-- End SVGs -->/
if (!slot.test(html)) throw new Error('Cannot locate the brand preview SVGs')
const embedded = ['<!-- Generated SVGs -->']
for (const suffix of ['', '-small', '-mark', '-horizontal', '-horizontal-dark']) {
  const name = `keyfold${suffix}.svg`
  embedded.push(`<script type="image/svg+xml" data-svg="${name}">${await read('brand/' + name)}</script>`)
}
embedded.push('<!-- End SVGs -->')
await write(preview, html.replace(slot, () => embedded.join('\n')))
