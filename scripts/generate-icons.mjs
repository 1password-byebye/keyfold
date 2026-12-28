#!/usr/bin/env node
// Rebuild bundled assets from the brand SVGs. See brand/README.md.
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { APP, APPLICATIONS, WINDOW } from './dmg-layout.mjs'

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

// iOS dark and tinted Home Screen icons: the bare glyph on a transparent ground, so the
// system supplies its own backdrop. Dark keeps the cobalt keyhole on ice-white ridges;
// tinted is grayscale, with the keyhole brightest so it takes the strongest tint.
const ridges = stops => `<linearGradient id="porcelain" x1=".3" x2=".7" y2="1">
      <stop stop-color="${stops[0]}"/>
      <stop offset=".45" stop-color="${stops[1]}"/>
      <stop offset="1" stop-color="${stops[2]}"/>
    </linearGradient>`
const bareGlyph = transparent(standard)
for (const [appearance, stops, keyhole] of [
  ['dark', ['#f2f6ff', '#dce8fc', '#a9c0e6'], '#3d7fff'],
  ['tinted', ['#d6d6d6', '#bdbdbd', '#9e9e9e'], '#ffffff'],
]) {
  const svg = bareGlyph
    .replace(/<linearGradient id="porcelain"[\s\S]*?<\/linearGradient>/, ridges(stops))
    .replace('<use href="#keyhole" fill="#1865fa"/>', `<use href="#keyhole" fill="${keyhole}"/>`)
  if (!svg.includes(stops[0]) || !svg.includes(`fill="${keyhole}"`)) {
    throw new Error(`Cannot recolor the ${appearance} iOS icon`)
  }
  await write(`${appIcons('iOS')}/Keyfold-1024-${appearance}.png`, await png(svg, 1024))
}
const mac = appIcons('Mac')
const catalog = JSON.parse(await read(`${mac}/Contents.json`))
for (const item of catalog.images) {
  const points = parseInt(item.size)
  const pixels = points * parseInt(item.scale)
  const art = icon(points).replace('viewBox="0 0 256 256"', 'viewBox="-32 -32 320 320"')
  await write(`${mac}/${item.filename}`, await png(art, pixels))
}

// macOS 26+ reads the Icon Composer document instead and supplies Liquid Glass,
// dark, tinted and clear appearances; actool also derives the macOS 15 fallback
// from it. Ridges and keyhole are separate layers so dark mode can recolor each.
const pathData = id => standard.match(new RegExp(`<path id="${id}" d="([^"]+)"`))[1].trim().replace(/\s+/g, ' ')
const ridgeWidth = standard.match(/<use href="#print" stroke="url\(#porcelain\)" stroke-width="([^"]+)"/)[1]
const porcelain = standard.match(/<linearGradient id="porcelain"[\s\S]*?<\/linearGradient>/)[0]
const layerSvg = body => `<svg xmlns="http://www.w3.org/2000/svg" width="1024" height="1024" viewBox="0 0 256 256">\n${body}\n</svg>\n`
const iconDoc = 'apps/apple/KeyfoldMac/App/AppIcon.icon'
await write(`${iconDoc}/Assets/ridges.svg`, layerSvg(`  <defs>\n    ${porcelain}\n  </defs>\n  <path d="${pathData('print')}" fill="none" stroke="url(#porcelain)" stroke-width="${ridgeWidth}" stroke-linecap="round"/>`))
await write(`${iconDoc}/Assets/keyhole.svg`, layerSvg(`  <path d="${pathData('keyhole')}" fill="#1865fa"/>`))
const srgb = hex => 'srgb:' + [1, 3, 5].map(i => (parseInt(hex.slice(i, i + 2), 16) / 255).toFixed(5)).join(',') + ',1.00000'
const darkFill = value => [{ appearance: 'dark', value }]
await write(`${iconDoc}/icon.json`, JSON.stringify({
  fill: { 'linear-gradient': [srgb('#ffffff'), srgb('#b6ccef')] },
  'fill-specializations': darkFill({ 'linear-gradient': [srgb('#1a2130'), srgb('#05080f')] }),
  groups: [{
    layers: [
      { name: 'keyhole', 'image-name': 'keyhole.svg', 'fill-specializations': darkFill({ solid: srgb('#3d7fff') }) },
      { name: 'ridges', 'image-name': 'ridges.svg', 'fill-specializations': darkFill({ 'automatic-gradient': srgb('#dce8fc') }) },
    ],
  }],
  'supported-platforms': { squares: ['macOS'] },
}, null, 2) + '\n')

// The window of the Mac disk image, for normal and Retina screens. The app icon sits where the
// keyhole of the enlarged fingerprint would be, and the ridges end before the Applications folder.
// Finder writes the icon names in black on any picture, in dark mode too, so it stays light. It has
// no text because it cannot follow the language of the system.
const { width, height } = WINDOW
const zoom = 2.45
const corner = [APP.x - 128 * zoom, APP.y - 122 * zoom]
const sweep = (id, stops, space = '') => `<linearGradient id="${id}" gradientUnits="userSpaceOnUse" x2="1" y2=".4" gradientTransform="${space}scale(${width} ${height})">
${stops.map(([offset, color, opacity = 1]) => `      <stop offset="${offset}" stop-color="${color}" stop-opacity="${opacity}"/>`).join('\n')}
    </linearGradient>`
// The ridges are opaque and take on the color of the backdrop. A fading mask leaves faint stripes.
const onRidges = `scale(${1 / zoom}) translate(${corner.map(offset => -offset).join(' ')}) `
const backdrop = scale => `<svg xmlns="http://www.w3.org/2000/svg" width="${width * scale}" height="${height * scale}" viewBox="0 0 ${width} ${height}">
  <defs>
    ${sweep('bg', [[0, '#b6ccef'], [.5, '#dce8fc'], [1, '#fafcff']])}
    ${sweep('ridge', [[.4, '#dfe9fb'], [.7, '#e8f0fd'], [1, '#fafcff']], onRidges)}
    ${sweep('light', [[.4, '#fff', .55], [.7, '#fff', 0]], onRidges)}
    ${sweep('shade', [[.4, '#5f86c6', .4], [.7, '#5f86c6', 0]], onRidges)}
    <linearGradient id="shaft" gradientUnits="userSpaceOnUse" x1="-49" x2="48" y2="0">
      <stop stop-color="#1865fa" stop-opacity="0"/>
      <stop offset=".6" stop-color="#1865fa"/>
    </linearGradient>
    <filter id="soft" x="-10%" y="-10%" width="120%" height="120%">
      <feGaussianBlur stdDeviation=".9"/>
    </filter>
    <path id="print" d="${pathData('print')}"/>
  </defs>
  <rect width="${width}" height="${height}" fill="url(#bg)"/>
  <g transform="translate(${corner.join(' ')}) scale(${zoom})" fill="none" stroke-width="${ridgeWidth}" stroke-linecap="round">
    <use href="#print" y="1" stroke="url(#shade)" filter="url(#soft)"/>
    <use href="#print" y="-.35" stroke="url(#light)"/>
    <use href="#print" stroke="url(#ridge)"/>
  </g>
  <g transform="translate(${(APP.x + APPLICATIONS.x) / 2} ${APP.y})" fill="none" stroke="#1865fa" stroke-width="6" stroke-linecap="round" stroke-linejoin="round">
    <path d="M-46 0H48" stroke="url(#shaft)"/>
    <path d="M32 -16L48 0L32 16"/>
  </g>
</svg>`
for (const [suffix, scale] of [['', 1], ['@2x', 2]]) {
  await write(`deploy/macos/background${suffix}.png`, await sharp(Buffer.from(backdrop(scale)))
    .removeAlpha().withIccProfile('srgb').png({ compressionLevel: 9 }).toBuffer())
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
// The toolbar slot is 16 points on every display, so its 32 px file also uses the small art.
// The locked state dims the ridges and replaces the keyhole with a padlock.
await write(`${chrome}/icons/ready32.png`, await png(small, 32))
const locked = await read('brand/keyfold-locked-small.svg')
for (const size of [16, 24, 32]) await write(`${chrome}/icons/locked${size}.png`, await png(locked, size))
await write(`${chrome}/icons/locked128.png`, await png(await read('brand/keyfold-locked.svg'), 128))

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
for (const suffix of ['', '-small', '-locked', '-locked-small', '-mark', '-horizontal', '-horizontal-dark']) {
  const name = `keyfold${suffix}.svg`
  embedded.push(`<script type="image/svg+xml" data-svg="${name}">${await read('brand/' + name)}</script>`)
}
embedded.push('<!-- End SVGs -->')
await write(preview, html.replace(slot, () => embedded.join('\n')))
