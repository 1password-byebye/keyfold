/**
 * Keyfold Chrome Extension — Zero-Dependency Offline ISO/IEC 18004 QR Code Decoder (Versions 1–14).
 *
 * Strategy:
 * 1. When running inside Chromium with OS ShapeDetection (`window.BarcodeDetector`), attempts
 *    native hardware-accelerated QR detection first.
 * 2. Always falls back to the pure-JS ISO/IEC 18004 QR decoder (GF(256) Reed-Solomon,
 *    perspective homography, adaptive thresholding, normal & dark-mode inverted polarity),
 *    ensuring 100% offline reliability on Windows Chrome/Edge/Brave too.
 */

const ALIGNMENT_CENTERS = [
  [],
  [6, 18],
  [6, 22],
  [6, 26],
  [6, 30],
  [6, 34],
  [6, 22, 38],
  [6, 24, 42],
  [6, 26, 46],
  [6, 28, 50],
  [6, 30, 54],
  [6, 32, 58],
  [6, 34, 62],
  [6, 26, 46, 66]
];

// [totalCw, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data] indexed by [version-1][ecBits: 0=M,1=L,2=H,3=Q]
const VERSION_BLOCKS = [
  [[26, 10, 1, 16, 0, 0], [26, 7, 1, 19, 0, 0], [26, 17, 1, 9, 0, 0], [26, 13, 1, 13, 0, 0]],
  [[44, 16, 1, 28, 0, 0], [44, 10, 1, 34, 0, 0], [44, 28, 1, 16, 0, 0], [44, 22, 1, 22, 0, 0]],
  [[70, 26, 1, 44, 0, 0], [70, 15, 1, 55, 0, 0], [70, 22, 2, 13, 0, 0], [70, 18, 2, 17, 0, 0]],
  [[100, 18, 2, 32, 0, 0], [100, 20, 1, 80, 0, 0], [100, 16, 4, 9, 0, 0], [100, 26, 2, 24, 0, 0]],
  [[134, 24, 2, 43, 0, 0], [134, 26, 1, 108, 0, 0], [134, 22, 2, 11, 2, 12], [134, 18, 2, 15, 2, 16]],
  [[172, 16, 4, 27, 0, 0], [172, 18, 2, 68, 0, 0], [172, 28, 4, 15, 0, 0], [172, 24, 4, 19, 0, 0]],
  [[196, 18, 4, 31, 0, 0], [196, 20, 2, 78, 0, 0], [196, 26, 4, 13, 1, 14], [196, 18, 2, 14, 4, 15]],
  [[242, 22, 2, 38, 2, 39], [242, 24, 2, 97, 0, 0], [242, 26, 4, 14, 2, 15], [242, 22, 4, 18, 2, 19]],
  [[292, 22, 3, 36, 2, 37], [292, 30, 2, 116, 0, 0], [292, 24, 4, 12, 4, 13], [292, 20, 4, 16, 4, 17]],
  [[346, 26, 4, 43, 1, 44], [346, 18, 2, 68, 2, 69], [346, 28, 6, 15, 2, 16], [346, 24, 6, 19, 2, 20]],
  [[404, 30, 1, 50, 4, 51], [404, 20, 4, 81, 0, 0], [404, 24, 3, 12, 8, 13], [404, 28, 4, 22, 4, 23]],
  [[466, 22, 6, 36, 2, 37], [466, 24, 2, 92, 2, 93], [466, 28, 7, 14, 4, 15], [466, 26, 4, 20, 6, 21]],
  [[532, 22, 8, 37, 1, 38], [532, 26, 4, 107, 0, 0], [532, 22, 12, 11, 4, 12], [532, 24, 8, 20, 4, 21]],
  [[581, 24, 4, 40, 5, 41], [581, 30, 3, 115, 1, 116], [581, 24, 11, 12, 5, 13], [581, 20, 11, 16, 5, 17]]
];

const FORMAT_BCH = [
  0x0000, 0x0537, 0x0a6e, 0x0f59, 0x11eb, 0x14dc, 0x1b85, 0x1eb2,
  0x23d6, 0x26e1, 0x29b8, 0x2c8f, 0x323d, 0x370a, 0x3853, 0x3d64,
  0x429b, 0x47ac, 0x48f5, 0x4dc2, 0x5370, 0x5647, 0x591e, 0x5c29,
  0x614d, 0x647a, 0x6b23, 0x6e14, 0x70a6, 0x7591, 0x7ac8, 0x7fff
];

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x >= 256) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a, b) {
  return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
}
function gfInv(a) {
  return a === 0 ? 0 : GF_EXP[255 - GF_LOG[a]];
}
function popcnt16(v) {
  let c = 0;
  let x = v & 0xffff;
  while (x) {
    x &= x - 1;
    c++;
  }
  return c;
}

export function rgbaToGray(rgba, width, height) {
  const n = width * height;
  const gray = new Uint8Array(n);
  for (let i = 0; i < n; i++) {
    const o = i * 4;
    const lum = (77 * rgba[o] + 150 * rgba[o + 1] + 29 * rgba[o + 2]) >>> 8;
    const a = rgba[o + 3];
    gray[i] = ((lum * a + 255 * (255 - a)) / 255) | 0;
  }
  return gray;
}

function binarizeOtsu(gray, w, h) {
  const n = w * h;
  const hist = new Uint32Array(256);
  for (let i = 0; i < n; i++) hist[gray[i]]++;
  let sumAll = 0;
  for (let i = 0; i < 256; i++) sumAll += i * hist[i];
  let sumB = 0;
  let wB = 0;
  let maxVar = -1;
  let thresh = 128;
  for (let t = 0; t < 256; t++) {
    wB += hist[t];
    if (wB === 0) continue;
    const wF = n - wB;
    if (wF === 0) break;
    sumB += t * hist[t];
    const diff = sumB / wB - (sumAll - sumB) / wF;
    const v = wB * wF * diff * diff;
    if (v > maxVar) {
      maxVar = v;
      thresh = t;
    }
  }
  const bits = new Uint8Array(n);
  for (let i = 0; i < n; i++) bits[i] = gray[i] <= thresh ? 1 : 0;
  return bits;
}

function binarizeAdaptive(gray, w, h) {
  const stride = w + 1;
  const integ = new Float64Array(stride * (h + 1));
  for (let y = 0; y < h; y++) {
    let rowSum = 0;
    for (let x = 0; x < w; x++) {
      rowSum += gray[y * w + x];
      integ[(y + 1) * stride + x + 1] = integ[y * stride + x + 1] + rowSum;
    }
  }
  const radius = Math.max(8, Math.min(48, (Math.min(w, h) / 16) | 0));
  const bits = new Uint8Array(w * h);
  for (let y = 0; y < h; y++) {
    const y0 = Math.max(0, y - radius);
    const y1 = Math.min(h, y + radius + 1);
    for (let x = 0; x < w; x++) {
      const x0 = Math.max(0, x - radius);
      const x1 = Math.min(w, x + radius + 1);
      const area = (x1 - x0) * (y1 - y0);
      const sum =
        integ[y1 * stride + x1] +
        integ[y0 * stride + x0] -
        integ[y0 * stride + x1] -
        integ[y1 * stride + x0];
      bits[y * w + x] = gray[y * w + x] + 7 < sum / area ? 1 : 0;
    }
  }
  return bits;
}

function px(bits, w, h, x, y) {
  if (x < 0 || y < 0 || x >= w || y >= h) return 0;
  return bits[y * w + x];
}

function checkRatio(c) {
  const total = c[0] + c[1] + c[2] + c[3] + c[4];
  if (total < 7) return null;
  const unit = total / 7;
  const tol = unit * 0.55;
  if (
    Math.abs(c[0] - unit) <= tol &&
    Math.abs(c[1] - unit) <= tol &&
    Math.abs(c[2] - 3 * unit) <= 3 * tol &&
    Math.abs(c[3] - unit) <= tol &&
    Math.abs(c[4] - unit) <= tol
  ) {
    return unit;
  }
  return null;
}

function crossCheck(bits, w, h, startX, startY, dx, dy, maxCenter, origTotal) {
  const c = [0, 0, 0, 0, 0];
  let x = startX;
  let y = startY;
  while (x >= 0 && y >= 0 && x < w && y < h && px(bits, w, h, x, y)) { c[2]++; x -= dx; y -= dy; }
  if (x < 0 || y < 0 || x >= w || y >= h) return null;
  while (x >= 0 && y >= 0 && x < w && y < h && !px(bits, w, h, x, y) && c[1] <= maxCenter) { c[1]++; x -= dx; y -= dy; }
  if (x < 0 || y < 0 || c[1] > maxCenter) return null;
  while (x >= 0 && y >= 0 && x < w && y < h && px(bits, w, h, x, y) && c[0] <= maxCenter) { c[0]++; x -= dx; y -= dy; }
  if (c[0] > maxCenter) return null;

  x = startX + dx;
  y = startY + dy;
  while (x >= 0 && y >= 0 && x < w && y < h && px(bits, w, h, x, y)) { c[2]++; x += dx; y += dy; }
  if (x < 0 || y < 0 || x >= w || y >= h) return null;
  while (x >= 0 && y >= 0 && x < w && y < h && !px(bits, w, h, x, y) && c[3] < maxCenter) { c[3]++; x += dx; y += dy; }
  if (x < 0 || y < 0 || x >= w || y >= h || c[3] >= maxCenter) return null;
  while (x >= 0 && y >= 0 && x < w && y < h && px(bits, w, h, x, y) && c[4] < maxCenter) { c[4]++; x += dx; y += dy; }
  if (c[4] >= maxCenter) return null;

  const total = c[0] + c[1] + c[2] + c[3] + c[4];
  if (5 * Math.abs(total - origTotal) >= 2 * origTotal) return null;
  if (!checkRatio(c)) return null;
  const endCoord = dx !== 0 ? x : y;
  return endCoord - c[4] - c[3] - c[2] / 2;
}

function findFinders(bits, w, h) {
  const step = h > 900 ? 2 : 1;
  const centers = [];
  const record = (rowY, endX, counts, unit) => {
    const orig = counts[0] + counts[1] + counts[2] + counts[3] + counts[4];
    const estCx = (endX - counts[4] - counts[3] - counts[2] / 2) | 0;
    if (estCx < 0 || estCx >= w) return;
    const cy = crossCheck(bits, w, h, estCx, rowY, 0, 1, counts[2], orig);
    if (cy === null || cy < 0 || cy >= h) return;
    const cx = crossCheck(bits, w, h, estCx, cy | 0, 1, 0, counts[2], orig);
    if (cx === null) return;
    for (const ex of centers) {
      const lim = Math.max(ex.mod, unit, 2) * 1.8;
      if (Math.abs(ex.x - cx) <= lim && Math.abs(ex.y - cy) <= lim && Math.abs(ex.mod - unit) <= Math.max(ex.mod, unit) * 0.45) {
        const n = ex.count + 1;
        ex.x = (ex.x * ex.count + cx) / n;
        ex.y = (ex.y * ex.count + cy) / n;
        ex.mod = (ex.mod * ex.count + unit) / n;
        ex.count = n;
        return;
      }
    }
    centers.push({ x: cx, y: cy, mod: unit, count: 1 });
  };

  for (let y = 0; y < h; y += step) {
    let counts = [0, 0, 0, 0, 0];
    let state = 0;
    for (let x = 0; x < w; x++) {
      if (bits[y * w + x]) {
        if ((state & 1) === 1) state++;
        counts[state]++;
      } else if ((state & 1) === 0) {
        if (state === 4) {
          const u = checkRatio(counts);
          if (u !== null) {
            record(y, x, counts, u);
            counts = [0, 0, 0, 0, 0];
            state = 0;
          } else {
            counts = [counts[2], counts[3], counts[4], 1, 0];
            state = 3;
          }
        } else {
          state++;
          counts[state]++;
        }
      } else {
        counts[state]++;
      }
    }
    if (state === 4) {
      const u = checkRatio(counts);
      if (u !== null) record(y, w, counts, u);
    }
  }
  centers.sort((a, b) => b.count - a.count);
  return centers.slice(0, 12);
}

function dist(a, b) {
  return Math.hypot(a.x - b.x, a.y - b.y);
}

function solveHomography(src, dst) {
  const a = Array.from({ length: 8 }, () => new Float64Array(9));
  for (let i = 0; i < 4; i++) {
    const [sx, sy] = src[i];
    const [dx, dy] = dst[i];
    a[2 * i].set([sx, sy, 1, 0, 0, 0, -dx * sx, -dx * sy, dx]);
    a[2 * i + 1].set([0, 0, 0, sx, sy, 1, -dy * sx, -dy * sy, dy]);
  }
  for (let col = 0; col < 8; col++) {
    let piv = col;
    let mx = Math.abs(a[col][col]);
    for (let r = col + 1; r < 8; r++) {
      const v = Math.abs(a[r][col]);
      if (v > mx) { mx = v; piv = r; }
    }
    if (mx < 1e-12) return null;
    if (piv !== col) [a[col], a[piv]] = [a[piv], a[col]];
    const pv = a[col][col];
    for (let c = col; c < 9; c++) a[col][c] /= pv;
    for (let r = 0; r < 8; r++) {
      if (r === col) continue;
      const f = a[r][col];
      for (let c = col; c < 9; c++) a[r][c] -= f * a[col][c];
    }
  }
  return [a[0][8], a[1][8], a[2][8], a[3][8], a[4][8], a[5][8], a[6][8], a[7][8], 1];
}

function affineHomography(tl, tr, bl, span) {
  const ux = (tr.x - tl.x) / span;
  const uy = (tr.y - tl.y) / span;
  const vx = (bl.x - tl.x) / span;
  const vy = (bl.y - tl.y) / span;
  return [ux, vx, tl.x - 3.5 * ux - 3.5 * vx, uy, vy, tl.y - 3.5 * uy - 3.5 * vy, 0, 0, 1];
}

function rsCorrectBlock(block, ecLen) {
  const n = block.length;
  const syn = new Uint8Array(ecLen);
  let hasErr = false;
  for (let i = 0; i < ecLen; i++) {
    let v = 0;
    const ai = GF_EXP[i % 255];
    for (let j = 0; j < n; j++) v = gfMul(v, ai) ^ block[j];
    syn[i] = v;
    if (v !== 0) hasErr = true;
  }
  if (!hasErr) return true;

  let c = new Uint8Array(ecLen + 1);
  let b = new Uint8Array(ecLen + 1);
  c[0] = 1;
  b[0] = 1;
  let L = 0;
  let m = 1;
  let prev = 1;
  for (let step = 0; step < ecLen; step++) {
    let d = syn[step];
    for (let i = 1; i <= L; i++) d ^= gfMul(c[i], syn[step - i]);
    if (d === 0) {
      m++;
    } else {
      const t = c.slice();
      const factor = gfMul(d, gfInv(prev));
      for (let i = 0; i <= ecLen - m; i++) c[i + m] ^= gfMul(factor, b[i]);
      if (2 * L <= step) {
        L = step + 1 - L;
        b = t;
        prev = d;
        m = 1;
      } else {
        m++;
      }
    }
  }
  if (L === 0 || L > (ecLen >>> 1)) return false;

  const errs = [];
  for (let pos = 0; pos < n; pos++) {
    const xInv = GF_EXP[(255 - (pos % 255)) % 255];
    let ev = 0;
    let xp = 1;
    for (let i = 0; i <= L; i++) {
      ev ^= gfMul(c[i], xp);
      xp = gfMul(xp, xInv);
    }
    if (ev === 0) errs.push(pos);
  }
  if (errs.length !== L) return false;

  const omega = new Uint8Array(ecLen);
  for (let i = 0; i < ecLen; i++) {
    let acc = 0;
    for (let j = 0; j <= Math.min(L, i); j++) acc ^= gfMul(c[j], syn[i - j]);
    omega[i] = acc;
  }

  for (const pos of errs) {
    const xk = GF_EXP[pos % 255];
    const xInv = GF_EXP[(255 - (pos % 255)) % 255];
    let num = 0;
    let xp = 1;
    for (let i = 0; i < ecLen; i++) { num ^= gfMul(omega[i], xp); xp = gfMul(xp, xInv); }
    let den = 0;
    let xpe = 1;
    const xInv2 = gfMul(xInv, xInv);
    for (let i = 1; i <= L; i += 2) { den ^= gfMul(c[i], xpe); xpe = gfMul(xpe, xInv2); }
    if (den === 0) return false;
    block[n - 1 - pos] ^= gfMul(gfMul(xk, num), gfInv(den));
  }

  for (let i = 0; i < ecLen; i++) {
    let v = 0;
    const ai = GF_EXP[i % 255];
    for (let j = 0; j < n; j++) v = gfMul(v, ai) ^ block[j];
    if (v !== 0) return false;
  }
  return true;
}

function decodeQrMatrix(grid, dim, version) {
  const get = (r, c) => grid[r * dim + c];
  const fmt1Coords = [
    [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
    [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8]
  ];
  let fmt1 = 0;
  for (const [r, c] of fmt1Coords) fmt1 = (fmt1 << 1) | get(r, c);
  let fmt2 = 0;
  for (let r = dim - 1; r >= dim - 7; r--) fmt2 = (fmt2 << 1) | get(r, 8);
  for (let c = dim - 8; c < dim; c++) fmt2 = (fmt2 << 1) | get(8, c);

  const u1 = fmt1 ^ 0x5412;
  const u2 = fmt2 ^ 0x5412;
  let bestD = 4;
  let fmtData = -1;
  for (let d = 0; d < 32; d++) {
    const d1 = popcnt16(u1 ^ FORMAT_BCH[d]);
    if (d1 < bestD) { bestD = d1; fmtData = d; }
    const d2 = popcnt16(u2 ^ FORMAT_BCH[d]);
    if (d2 < bestD) { bestD = d2; fmtData = d; }
  }
  if (fmtData < 0) return null;

  const ecBits = (fmtData >>> 3) & 3;
  const maskId = fmtData & 7;
  const spec = VERSION_BLOCKS[version - 1]?.[ecBits];
  if (!spec) return null;
  const [totalCw, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data] = spec;

  const reserved = new Uint8Array(dim * dim);
  const mark = (r0, c0, r1, c1) => {
    for (let r = r0; r < Math.min(r1, dim); r++) {
      for (let c = c0; c < Math.min(c1, dim); c++) reserved[r * dim + c] = 1;
    }
  };
  mark(0, 0, 9, 9);
  mark(0, dim - 8, 9, dim);
  mark(dim - 8, 0, dim, 9);
  mark(6, 0, 7, dim);
  mark(0, 6, dim, 7);
  for (const cy of ALIGNMENT_CENTERS[version - 1]) {
    for (const cx of ALIGNMENT_CENTERS[version - 1]) {
      if ((cy <= 8 && cx <= 8) || (cy <= 8 && cx >= dim - 8) || (cy >= dim - 8 && cx <= 8)) continue;
      mark(cy - 2, cx - 2, cy + 3, cx + 3);
    }
  }
  if (version >= 7) {
    mark(0, dim - 11, 6, dim - 8);
    mark(dim - 11, 0, dim - 8, 6);
  }

  const maskFn = (r, c) => {
    switch (maskId) {
      case 0: return ((r + c) & 1) === 0 ? 1 : 0;
      case 1: return (r & 1) === 0 ? 1 : 0;
      case 2: return c % 3 === 0 ? 1 : 0;
      case 3: return (r + c) % 3 === 0 ? 1 : 0;
      case 4: return (((r >>> 1) + ((c / 3) | 0)) & 1) === 0 ? 1 : 0;
      case 5: return ((r * c) % 2) + ((r * c) % 3) === 0 ? 1 : 0;
      case 6: return ((((r * c) % 2) + ((r * c) % 3)) & 1) === 0 ? 1 : 0;
      case 7: return ((((r + c) % 2) + ((r * c) % 3)) & 1) === 0 ? 1 : 0;
      default: return 0;
    }
  };

  const raw = new Uint8Array(totalCw);
  let outLen = 0;
  let cur = 0;
  let bitCount = 0;
  let upward = true;
  for (let col = dim - 1; col > 0; col -= 2) {
    if (col === 6) col--;
    for (let step = 0; step < dim; step++) {
      const r = upward ? dim - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = col - dc;
        const idx = r * dim + c;
        if (reserved[idx]) continue;
        cur = (cur << 1) | (grid[idx] ^ maskFn(r, c));
        bitCount++;
        if (bitCount === 8) {
          raw[outLen++] = cur;
          cur = 0;
          bitCount = 0;
          if (outLen === totalCw) break;
        }
      }
      if (outLen === totalCw) break;
    }
    if (outLen === totalCw) break;
    upward = !upward;
  }
  if (outLen < totalCw) return null;

  const blocks = [];
  for (let i = 0; i < g1Blocks; i++) blocks.push({ dataLen: g1Data, buf: [] });
  for (let i = 0; i < g2Blocks; i++) blocks.push({ dataLen: g2Data, buf: [] });
  const maxData = Math.max(g1Data, g2Data);
  let cursor = 0;
  for (let col = 0; col < maxData; col++) {
    for (const blk of blocks) {
      if (col < blk.dataLen) blk.buf.push(raw[cursor++]);
    }
  }
  for (let i = 0; i < ecPerBlock; i++) {
    for (const blk of blocks) blk.buf.push(raw[cursor++]);
  }

  const dataOut = [];
  for (const blk of blocks) {
    const arr = new Uint8Array(blk.buf);
    if (!rsCorrectBlock(arr, ecPerBlock)) return null;
    for (let i = 0; i < blk.dataLen; i++) dataOut.push(arr[i]);
  }

  // Decode bitstream
  let bp = 0;
  const totalBits = dataOut.length * 8;
  const readBits = (n) => {
    if (bp + n > totalBits) return null;
    let v = 0;
    for (let i = 0; i < n; i++) {
      v = (v << 1) | ((dataOut[bp >>> 3] >>> (7 - (bp & 7))) & 1);
      bp++;
    }
    return v;
  };

  const ALPHANUM = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';
  const bytes = [];
  while (totalBits - bp >= 4) {
    const mode = readBits(4);
    if (mode === 0) break;
    if (mode === 1) {
      let cnt = readBits(version <= 9 ? 10 : 12);
      if (cnt === null) return null;
      while (cnt >= 3) {
        const v = readBits(10);
        if (v === null || v >= 1000) return null;
        const s = String(v).padStart(3, '0');
        bytes.push(s.charCodeAt(0), s.charCodeAt(1), s.charCodeAt(2));
        cnt -= 3;
      }
      if (cnt === 2) {
        const v = readBits(7);
        if (v === null || v >= 100) return null;
        const s = String(v).padStart(2, '0');
        bytes.push(s.charCodeAt(0), s.charCodeAt(1));
      } else if (cnt === 1) {
        const v = readBits(4);
        if (v === null || v >= 10) return null;
        bytes.push(48 + v);
      }
    } else if (mode === 2) {
      let cnt = readBits(version <= 9 ? 9 : 11);
      if (cnt === null) return null;
      while (cnt >= 2) {
        const v = readBits(11);
        if (v === null || v >= 2025) return null;
        bytes.push(ALPHANUM.charCodeAt((v / 45) | 0), ALPHANUM.charCodeAt(v % 45));
        cnt -= 2;
      }
      if (cnt === 1) {
        const v = readBits(6);
        if (v === null || v >= 45) return null;
        bytes.push(ALPHANUM.charCodeAt(v));
      }
    } else if (mode === 4) {
      const cnt = readBits(version <= 9 ? 8 : 16);
      if (cnt === null) return null;
      for (let i = 0; i < cnt; i++) {
        const b = readBits(8);
        if (b === null) return null;
        bytes.push(b);
      }
    } else if (mode === 7) {
      const f = readBits(8);
      if (f === null) return null;
      if ((f & 0x80) !== 0) {
        if ((f & 0x40) === 0) readBits(8);
        else if ((f & 0x20) === 0) readBits(16);
        else return null;
      }
    } else {
      return null;
    }
  }
  if (!bytes.length) return null;
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(bytes));
  } catch {
    return null;
  }
}

function tryDecodeBinary(bits, w, h) {
  const centers = findFinders(bits, w, h);
  const n = Math.min(centers.length, 8);
  for (let i = 0; i < n; i++) {
    for (let j = i + 1; j < n; j++) {
      for (let k = j + 1; k < n; k++) {
        const a = centers[i];
        const b = centers[j];
        const c = centers[k];
        const dab = dist(a, b);
        const dbc = dist(b, c);
        const dac = dist(a, c);
        if (dab < 10 || dbc < 10 || dac < 10) continue;
        let tl; let p1; let p2;
        if (dbc >= dab && dbc >= dac) { tl = a; p1 = b; p2 = c; }
        else if (dac >= dab && dac >= dbc) { tl = b; p1 = a; p2 = c; }
        else { tl = c; p1 = a; p2 = b; }
        const s1 = dist(tl, p1);
        const s2 = dist(tl, p2);
        if (Math.abs(s1 - s2) > Math.max(s1, s2) * 0.35) continue;
        const cross = (p1.x - tl.x) * (p2.y - tl.y) - (p1.y - tl.y) * (p2.x - tl.x);
        const tr = cross > 0 ? p1 : p2;
        const bl = cross > 0 ? p2 : p1;
        const avgMod = (tl.mod + tr.mod + bl.mod) / 3;
        if (avgMod < 0.8) continue;
        const rawDim = Math.round(((dist(tl, tr) + dist(tl, bl)) / 2) / avgMod) + 7;
        const estVer = Math.round((rawDim - 17) / 4);
        for (const dv of [0, -1, 1]) {
          const ver = estVer + dv;
          if (ver < 1 || ver > 14) continue;
          const dim = 4 * ver + 17;
          const H = affineHomography(tl, tr, bl, dim - 7);
          const grid = new Uint8Array(dim * dim);
          for (let r = 0; r < dim; r++) {
            for (let col = 0; col < dim; col++) {
              const x = col + 0.5;
              const y = r + 0.5;
              const ix = Math.round(H[0] * x + H[1] * y + H[2]);
              const iy = Math.round(H[3] * x + H[4] * y + H[5]);
              grid[r * dim + col] = px(bits, w, h, ix, iy);
            }
          }
          const decoded = decodeQrMatrix(grid, dim, ver);
          if (decoded) return decoded;
        }
      }
    }
  }
  return null;
}

export function decodeQrFromGray(gray, width, height) {
  if (width < 21 || height < 21) return null;
  const adaptive = binarizeAdaptive(gray, width, height);
  let res = tryDecodeBinary(adaptive, width, height);
  if (res) return res;

  const otsu = binarizeOtsu(gray, width, height);
  res = tryDecodeBinary(otsu, width, height);
  if (res) return res;

  const invAdaptive = adaptive.map((b) => b ^ 1);
  res = tryDecodeBinary(invAdaptive, width, height);
  if (res) return res;

  const invOtsu = otsu.map((b) => b ^ 1);
  return tryDecodeBinary(invOtsu, width, height);
}

export function decodeQrFromRgba(rgba, width, height) {
  return decodeQrFromGray(rgbaToGray(rgba, width, height), width, height);
}

/**
 * Decodes a QR code from any browser Blob / ImageBitmap (clipboard image, file picker, or tab capture).
 */
export async function decodeQrFromImageBlob(blob) {
  const bmp = await createImageBitmap(blob);
  try {
    if (typeof globalThis.BarcodeDetector === 'function') {
      try {
        const det = new globalThis.BarcodeDetector({ formats: ['qr_code'] });
        const hits = await det.detect(bmp);
        for (const h of hits) {
          if (h.rawValue) return h.rawValue;
        }
      } catch {
        // Fall through to pure-JS decoder
      }
    }
    const maxDim = 1200;
    const scale = Math.min(1, maxDim / Math.max(bmp.width, bmp.height, 1));
    const w = Math.max(1, Math.round(bmp.width * scale));
    const h = Math.max(1, Math.round(bmp.height * scale));
    const canvas = typeof OffscreenCanvas !== 'undefined'
      ? new OffscreenCanvas(w, h)
      : Object.assign(document.createElement('canvas'), { width: w, height: h });
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, w, h);
    ctx.drawImage(bmp, 0, 0, w, h);
    const data = ctx.getImageData(0, 0, w, h).data;
    return decodeQrFromRgba(data, w, h);
  } finally {
    bmp.close?.();
  }
}
