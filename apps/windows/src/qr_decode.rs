//! Pure-Rust, zero-unsafe, zero-dependency ISO/IEC 18004 QR Code decoder (Versions 1–14).
//!
//! Designed for offline decoding of 2FA / TOTP QR codes from:
//! - Windows Clipboard bitmaps (`CF_DIB` / `CF_DIBV5` / BMP screenshots via Win+Shift+S)
//! - Grayscale / RGBA image buffers pasted or dropped into the Windows Desktop UI
//!
//! Supports:
//! - Normal (dark-on-light) and inverted (light-on-dark / dark-mode) QR codes
//! - Arbitrary rotation (0°/90°/180°/270°/tilted) and perspective skew (via alignment pattern)
//! - Versions 1–14 (21×21 up to 73×73, covering all `otpauth://` & `otpauth-migration://` URIs)
//! - Error correction levels L, M, Q, H with full GF(256) Reed-Solomon error correction
//! - Numeric, Alphanumeric, Byte (UTF-8), and ECI encoding modes

#![forbid(unsafe_code)]

const MAX_IMAGE_DIM: usize = 8192;
const MAX_IMAGE_PIXELS: usize = 33_554_432; // 32 MP cap

/// Alignment pattern center coordinates for QR Versions 1..=14 (ISO/IEC 18004 Annex E).
const ALIGNMENT_CENTERS: [&[usize]; 14] = [
    &[],               // v1
    &[6, 18],          // v2
    &[6, 22],          // v3
    &[6, 26],          // v4
    &[6, 30],          // v5
    &[6, 34],          // v6
    &[6, 22, 38],      // v7
    &[6, 24, 42],      // v8
    &[6, 26, 46],      // v9
    &[6, 28, 50],      // v10
    &[6, 30, 54],      // v11
    &[6, 32, 58],      // v12
    &[6, 34, 62],      // v13
    &[6, 26, 46, 66],  // v14
];

/// Block layout for a (version, ec_level) pair:
/// `(total_codewords, ec_per_block, g1_blocks, g1_data_cw, g2_blocks, g2_data_cw)`.
/// EC index order: 0 = M, 1 = L, 2 = H, 3 = Q (matching raw 2-bit QR format indicator!).
#[derive(Clone, Copy)]
struct BlockSpec {
    total_cw: usize,
    ec_per_block: usize,
    g1_blocks: usize,
    g1_data: usize,
    g2_blocks: usize,
    g2_data: usize,
}

const fn bs(
    total_cw: usize,
    ec_per_block: usize,
    g1_blocks: usize,
    g1_data: usize,
    g2_blocks: usize,
    g2_data: usize,
) -> BlockSpec {
    BlockSpec {
        total_cw,
        ec_per_block,
        g1_blocks,
        g1_data,
        g2_blocks,
        g2_data,
    }
}

/// ISO/IEC 18004 Table 9 for Versions 1..=14; inner index is raw format EC bits:
/// 0 => M (00), 1 => L (01), 2 => H (10), 3 => Q (11).
const VERSION_BLOCKS: [[BlockSpec; 4]; 14] = [
    // v1 (26)
    [bs(26, 10, 1, 16, 0, 0), bs(26, 7, 1, 19, 0, 0), bs(26, 17, 1, 9, 0, 0), bs(26, 13, 1, 13, 0, 0)],
    // v2 (44)
    [bs(44, 16, 1, 28, 0, 0), bs(44, 10, 1, 34, 0, 0), bs(44, 28, 1, 16, 0, 0), bs(44, 22, 1, 22, 0, 0)],
    // v3 (70)
    [bs(70, 26, 1, 44, 0, 0), bs(70, 15, 1, 55, 0, 0), bs(70, 22, 2, 13, 0, 0), bs(70, 18, 2, 17, 0, 0)],
    // v4 (100)
    [bs(100, 18, 2, 32, 0, 0), bs(100, 20, 1, 80, 0, 0), bs(100, 16, 4, 9, 0, 0), bs(100, 26, 2, 24, 0, 0)],
    // v5 (134)
    [bs(134, 24, 2, 43, 0, 0), bs(134, 26, 1, 108, 0, 0), bs(134, 22, 2, 11, 2, 12), bs(134, 18, 2, 15, 2, 16)],
    // v6 (172)
    [bs(172, 16, 4, 27, 0, 0), bs(172, 18, 2, 68, 0, 0), bs(172, 28, 4, 15, 0, 0), bs(172, 24, 4, 19, 0, 0)],
    // v7 (196)
    [bs(196, 18, 4, 31, 0, 0), bs(196, 20, 2, 78, 0, 0), bs(196, 26, 4, 13, 1, 14), bs(196, 18, 2, 14, 4, 15)],
    // v8 (242)
    [bs(242, 22, 2, 38, 2, 39), bs(242, 24, 2, 97, 0, 0), bs(242, 26, 4, 14, 2, 15), bs(242, 22, 4, 18, 2, 19)],
    // v9 (292)
    [bs(292, 22, 3, 36, 2, 37), bs(292, 30, 2, 116, 0, 0), bs(292, 24, 4, 12, 4, 13), bs(292, 20, 4, 16, 4, 17)],
    // v10 (346)
    [bs(346, 26, 4, 43, 1, 44), bs(346, 18, 2, 68, 2, 69), bs(346, 28, 6, 15, 2, 16), bs(346, 24, 6, 19, 2, 20)],
    // v11 (404)
    [bs(404, 30, 1, 50, 4, 51), bs(404, 20, 4, 81, 0, 0), bs(404, 24, 3, 12, 8, 13), bs(404, 28, 4, 22, 4, 23)],
    // v12 (466)
    [bs(466, 22, 6, 36, 2, 37), bs(466, 24, 2, 92, 2, 93), bs(466, 28, 7, 14, 4, 15), bs(466, 26, 4, 20, 6, 21)],
    // v13 (532)
    [bs(532, 22, 8, 37, 1, 38), bs(532, 26, 4, 107, 0, 0), bs(532, 22, 12, 11, 4, 12), bs(532, 24, 8, 20, 4, 21)],
    // v14 (581)
    [bs(581, 24, 4, 40, 5, 41), bs(581, 30, 3, 115, 1, 116), bs(581, 24, 11, 12, 5, 13), bs(581, 20, 11, 16, 5, 17)],
];

/// Valid 15-bit format strings (already unmasked; stored as `(unmasked_15bit, data_5bit)`).
const FORMAT_BCH_TABLE: [(u16, u8); 32] = [
    (0x0000, 0),  (0x0537, 1),  (0x0A6E, 2),  (0x0F59, 3),
    (0x11EB, 4),  (0x14DC, 5),  (0x1B85, 6),  (0x1EB2, 7),
    (0x23D6, 8),  (0x26E1, 9),  (0x29B8, 10), (0x2C8F, 11),
    (0x323D, 12), (0x370A, 13), (0x3853, 14), (0x3D64, 15),
    (0x429B, 16), (0x47AC, 17), (0x48F5, 18), (0x4DC2, 19),
    (0x5370, 20), (0x5647, 21), (0x591E, 22), (0x5C29, 23),
    (0x614D, 24), (0x647A, 25), (0x6B23, 26), (0x6E14, 27),
    (0x70A6, 28), (0x7591, 29), (0x7AC8, 30), (0x7FFF, 31),
];

/// Converts an RGBA buffer (`4 * width * height`) into 8-bit grayscale luminance.
pub fn rgba_to_gray(rgba: &[u8], width: usize, height: usize) -> Result<Vec<u8>, String> {
    if width == 0 || height == 0 || width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
        return Err("图像尺寸超出安全范围".to_string());
    }
    let pixels = width
        .checked_mul(height)
        .filter(|&p| p <= MAX_IMAGE_PIXELS)
        .ok_or_else(|| "图像像素数超出安全限制".to_string())?;
    let expected = pixels
        .checked_mul(4)
        .ok_or_else(|| "图像缓冲区溢出".to_string())?;
    if rgba.len() < expected {
        return Err("RGBA 图像字节数不完整".to_string());
    }
    let mut gray = Vec::with_capacity(pixels);
    let (chunks, _) = rgba.as_chunks::<4>();
    for px in chunks.iter().take(pixels) {
        let r = u32::from(px[0]);
        let g = u32::from(px[1]);
        let b = u32::from(px[2]);
        let a = u32::from(px[3]);
        // Alpha-composite against white background so transparent PNG QR codes decode cleanly.
        let lum = (77 * r + 150 * g + 29 * b) >> 8;
        let composited = ((lum * a) + 255 * (255 - a)) / 255;
        gray.push(composited as u8);
    }
    Ok(gray)
}

/// Parses a Windows `CF_DIB` / `CF_DIBV5` memory block (no `BITMAPFILEHEADER`) OR a standard
/// `.bmp` file (starting with `BM`) into `(width, height, gray)`.
pub fn decode_dib_or_bmp_to_gray(raw: &[u8]) -> Result<(usize, usize, Vec<u8>), String> {
    let (dib, pixel_offset_override) = if raw.get(..2) == Some(b"BM".as_slice()) {
        if raw.len() < 54 {
            return Err("BMP 文件头不完整".to_string());
        }
        let off = read_u32_le(raw, 10)? as usize;
        let dib_slice = raw.get(14..).ok_or("BMP 头截断")?;
        (dib_slice, off.checked_sub(14))
    } else {
        (raw, None)
    };

    if dib.len() < 40 {
        return Err("DIB 头长度不足".to_string());
    }
    let header_size = read_u32_le(dib, 0)? as usize;
    if header_size < 40 || header_size > dib.len() {
        return Err("DIB 头长度无效".to_string());
    }
    let width_i = read_i32_le(dib, 4)?;
    let height_i = read_i32_le(dib, 8)?;
    let bpp = read_u16_le(dib, 14)?;
    let compression = read_u32_le(dib, 16)?;
    let clr_used = read_u32_le(dib, 32)? as usize;

    if width_i <= 0 || height_i == 0 {
        return Err("DIB 宽高无效".to_string());
    }
    let top_down = height_i < 0;
    let width = width_i as usize;
    let height = height_i.unsigned_abs() as usize;
    if width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM || width.saturating_mul(height) > MAX_IMAGE_PIXELS {
        return Err("DIB 图像尺寸超出安全限制".to_string());
    }
    if compression != 0 && compression != 3 {
        return Err("暂不支持压缩型 DIB 位图".to_string());
    }

    let extra_masks = if compression == 3 && header_size == 40 {
        12usize
    } else {
        0usize
    };
    let palette_entries = if bpp <= 8 {
        if clr_used > 0 { clr_used } else { 1usize << bpp }
    } else {
        clr_used
    };
    let computed_offset = header_size
        .saturating_add(extra_masks)
        .saturating_add(palette_entries.saturating_mul(4));
    let pixel_offset = pixel_offset_override.unwrap_or(computed_offset);
    let pixels_data = dib.get(pixel_offset..).ok_or("DIB 像素偏移越界")?;

    let row_stride = (width.saturating_mul(usize::from(bpp)).saturating_add(31) / 32).saturating_mul(4);
    let mut gray = vec![255u8; width.saturating_mul(height)];

    for y in 0..height {
        let src_y = if top_down { y } else { height - 1 - y };
        let row_start = src_y.saturating_mul(row_stride);
        let row = pixels_data
            .get(row_start..row_start.saturating_add(row_stride))
            .ok_or("DIB 像素行数据不完整")?;
        for x in 0..width {
            let lum = match bpp {
                32 => {
                    let i = x.saturating_mul(4);
                    let b = u32::from(row.get(i).copied().unwrap_or(255));
                    let g = u32::from(row.get(i + 1).copied().unwrap_or(255));
                    let r = u32::from(row.get(i + 2).copied().unwrap_or(255));
                    ((77 * r + 150 * g + 29 * b) >> 8) as u8
                }
                24 => {
                    let i = x.saturating_mul(3);
                    let b = u32::from(row.get(i).copied().unwrap_or(255));
                    let g = u32::from(row.get(i + 1).copied().unwrap_or(255));
                    let r = u32::from(row.get(i + 2).copied().unwrap_or(255));
                    ((77 * r + 150 * g + 29 * b) >> 8) as u8
                }
                8 => {
                    let idx = usize::from(row.get(x).copied().unwrap_or(0));
                    let pal_off = header_size.saturating_add(idx.saturating_mul(4));
                    if let Some(entry) = dib.get(pal_off..pal_off + 3) {
                        let b = u32::from(entry.first().copied().unwrap_or(0));
                        let g = u32::from(entry.get(1).copied().unwrap_or(0));
                        let r = u32::from(entry.get(2).copied().unwrap_or(0));
                        ((77 * r + 150 * g + 29 * b) >> 8) as u8
                    } else {
                        idx as u8
                    }
                }
                _ => return Err(format!("不支持的 DIB 位深 ({bpp} bpp)")),
            };
            if let Some(dst) = gray.get_mut(y.saturating_mul(width).saturating_add(x)) {
                *dst = lum;
            }
        }
    }
    Ok((width, height, gray))
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, String> {
    let slice = buf.get(off..off + 2).ok_or("DIB 读取越界")?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| "DIB 长度错误")?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, String> {
    let slice = buf.get(off..off + 4).ok_or("DIB 读取越界")?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| "DIB 长度错误")?;
    Ok(u32::from_le_bytes(arr))
}

fn read_i32_le(buf: &[u8], off: usize) -> Result<i32, String> {
    let slice = buf.get(off..off + 4).ok_or("DIB 读取越界")?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| "DIB 长度错误")?;
    Ok(i32::from_le_bytes(arr))
}

/// Decodes the first valid QR code found in an 8-bit grayscale image.
pub fn decode_qr_from_gray(gray: &[u8], width: usize, height: usize) -> Result<String, String> {
    if width < 21 || height < 21 || width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
        return Err("图像尺寸过小或超出限制，未检测到二维码".to_string());
    }
    let expected = width
        .checked_mul(height)
        .filter(|&p| p <= MAX_IMAGE_PIXELS)
        .ok_or_else(|| "图像尺寸溢出".to_string())?;
    if gray.len() < expected {
        return Err("灰度图像缓冲区不完整".to_string());
    }

    // Try 1: Adaptive local thresholding (dark on light)
    let adaptive = binarize_adaptive(gray, width, height, false);
    if let Some(text) = try_decode_binary(&adaptive, width, height) {
        return Ok(text);
    }

    // Try 2: Otsu global thresholding (clean screenshots)
    let otsu = binarize_otsu(gray, width, height, false);
    if let Some(text) = try_decode_binary(&otsu, width, height) {
        return Ok(text);
    }

    // Try 3: Inverted (light modules on dark background — dark mode websites!)
    let adaptive_inv: Vec<bool> = adaptive.iter().map(|&b| !b).collect();
    if let Some(text) = try_decode_binary(&adaptive_inv, width, height) {
        return Ok(text);
    }
    let otsu_inv: Vec<bool> = otsu.iter().map(|&b| !b).collect();
    if let Some(text) = try_decode_binary(&otsu_inv, width, height) {
        return Ok(text);
    }

    Err("未能在图像中识别出有效的二维码".to_string())
}

fn binarize_otsu(gray: &[u8], width: usize, height: usize, invert: bool) -> Vec<bool> {
    let n = width.saturating_mul(height);
    let mut hist = [0u64; 256];
    for &v in gray.iter().take(n) {
        if let Some(slot) = hist.get_mut(usize::from(v)) {
            *slot += 1;
        }
    }
    let total = n as f64;
    let mut sum_all = 0.0f64;
    for (i, &c) in hist.iter().enumerate() {
        sum_all += (i as f64) * (c as f64);
    }
    let mut sum_b = 0.0f64;
    let mut w_b = 0.0f64;
    let mut max_var = -1.0f64;
    let mut thresh = 128u8;
    for (t, &c) in hist.iter().enumerate() {
        w_b += c as f64;
        if w_b <= 0.0 {
            continue;
        }
        let w_f = total - w_b;
        if w_f <= 0.0 {
            break;
        }
        sum_b += (t as f64) * (c as f64);
        let m_b = sum_b / w_b;
        let m_f = (sum_all - sum_b) / w_f;
        let diff = m_b - m_f;
        let var = w_b * w_f * diff * diff;
        if var > max_var {
            max_var = var;
            thresh = t as u8;
        }
    }
    gray.iter()
        .take(n)
        .map(|&v| if invert { v > thresh } else { v <= thresh })
        .collect()
}

fn binarize_adaptive(gray: &[u8], width: usize, height: usize, invert: bool) -> Vec<bool> {
    let stride = width + 1;
    let mut integral = vec![0u64; stride.saturating_mul(height + 1)];
    for y in 0..height {
        let mut row_sum = 0u64;
        for x in 0..width {
            let v = u64::from(gray.get(y * width + x).copied().unwrap_or(255));
            row_sum += v;
            let above = integral.get(y * stride + x + 1).copied().unwrap_or(0);
            if let Some(dst) = integral.get_mut((y + 1) * stride + x + 1) {
                *dst = above + row_sum;
            }
        }
    }

    let radius = (width.min(height) / 16).clamp(8, 48);
    let mut out = vec![false; width.saturating_mul(height)];
    for y in 0..height {
        let y0 = y.saturating_sub(radius);
        let y1 = (y + radius + 1).min(height);
        for x in 0..width {
            let x0 = x.saturating_sub(radius);
            let x1 = (x + radius + 1).min(width);
            let area = ((x1 - x0) * (y1 - y0)) as u64;
            let a = integral.get(y0 * stride + x0).copied().unwrap_or(0);
            let b = integral.get(y0 * stride + x1).copied().unwrap_or(0);
            let c = integral.get(y1 * stride + x0).copied().unwrap_or(0);
            let d = integral.get(y1 * stride + x1).copied().unwrap_or(0);
            let sum = d + a - b - c;
            let mean = sum / area.max(1);
            let pix = u64::from(gray.get(y * width + x).copied().unwrap_or(255));
            let is_dark = pix.saturating_add(7) < mean;
            if let Some(dst) = out.get_mut(y * width + x) {
                *dst = if invert { !is_dark } else { is_dark };
            }
        }
    }
    out
}

#[derive(Clone, Copy, Debug)]
struct FinderCenter {
    x: f64,
    y: f64,
    module_size: f64,
    count: usize,
}

fn px(bits: &[bool], w: usize, h: usize, x: isize, y: isize) -> bool {
    if x < 0 || y < 0 || (x as usize) >= w || (y as usize) >= h {
        return false;
    }
    bits.get((y as usize) * w + (x as usize))
        .copied()
        .unwrap_or(false)
}

fn check_ratio(counts: &[usize; 5]) -> Option<f64> {
    let total: usize = counts.iter().sum();
    if total < 7 {
        return None;
    }
    let unit = (total as f64) / 7.0;
    let tol = unit * 0.55;
    let ok = ((counts[0] as f64) - unit).abs() <= tol
        && ((counts[1] as f64) - unit).abs() <= tol
        && ((counts[2] as f64) - 3.0 * unit).abs() <= 3.0 * tol
        && ((counts[3] as f64) - unit).abs() <= tol
        && ((counts[4] as f64) - unit).abs() <= tol;
    if ok { Some(unit) } else { None }
}

fn cross_check_vertical(
    bits: &[bool],
    w: usize,
    h: usize,
    start_y: usize,
    center_x: usize,
    max_center_count: usize,
    orig_total: usize,
) -> Option<f64> {
    let mut counts = [0usize; 5];
    let mut y = start_y as isize;
    let cx = center_x as isize;
    while y >= 0 && px(bits, w, h, cx, y) {
        counts[2] += 1;
        y -= 1;
    }
    if y < 0 {
        return None;
    }
    while y >= 0 && !px(bits, w, h, cx, y) && counts[1] <= max_center_count {
        counts[1] += 1;
        y -= 1;
    }
    if y < 0 || counts[1] > max_center_count {
        return None;
    }
    while y >= 0 && px(bits, w, h, cx, y) && counts[0] <= max_center_count {
        counts[0] += 1;
        y -= 1;
    }
    if counts[0] > max_center_count {
        return None;
    }

    y = (start_y as isize) + 1;
    while (y as usize) < h && px(bits, w, h, cx, y) {
        counts[2] += 1;
        y += 1;
    }
    if (y as usize) >= h {
        return None;
    }
    while (y as usize) < h && !px(bits, w, h, cx, y) && counts[3] < max_center_count {
        counts[3] += 1;
        y += 1;
    }
    if (y as usize) >= h || counts[3] >= max_center_count {
        return None;
    }
    while (y as usize) < h && px(bits, w, h, cx, y) && counts[4] < max_center_count {
        counts[4] += 1;
        y += 1;
    }
    if counts[4] >= max_center_count {
        return None;
    }

    let total: usize = counts.iter().sum();
    if 5 * total.abs_diff(orig_total) >= 2 * orig_total {
        return None;
    }
    check_ratio(&counts)?;
    Some((y as f64) - (counts[4] + counts[3]) as f64 - (counts[2] as f64) / 2.0)
}

fn cross_check_horizontal(
    bits: &[bool],
    w: usize,
    h: usize,
    start_x: usize,
    center_y: usize,
    max_center_count: usize,
    orig_total: usize,
) -> Option<f64> {
    let mut counts = [0usize; 5];
    let mut x = start_x as isize;
    let cy = center_y as isize;
    while x >= 0 && px(bits, w, h, x, cy) {
        counts[2] += 1;
        x -= 1;
    }
    if x < 0 {
        return None;
    }
    while x >= 0 && !px(bits, w, h, x, cy) && counts[1] <= max_center_count {
        counts[1] += 1;
        x -= 1;
    }
    if x < 0 || counts[1] > max_center_count {
        return None;
    }
    while x >= 0 && px(bits, w, h, x, cy) && counts[0] <= max_center_count {
        counts[0] += 1;
        x -= 1;
    }
    if counts[0] > max_center_count {
        return None;
    }

    x = (start_x as isize) + 1;
    while (x as usize) < w && px(bits, w, h, x, cy) {
        counts[2] += 1;
        x += 1;
    }
    if (x as usize) >= w {
        return None;
    }
    while (x as usize) < w && !px(bits, w, h, x, cy) && counts[3] < max_center_count {
        counts[3] += 1;
        x += 1;
    }
    if (x as usize) >= w || counts[3] >= max_center_count {
        return None;
    }
    while (x as usize) < w && px(bits, w, h, x, cy) && counts[4] < max_center_count {
        counts[4] += 1;
        x += 1;
    }
    if counts[4] >= max_center_count {
        return None;
    }

    let total: usize = counts.iter().sum();
    if 5 * total.abs_diff(orig_total) >= orig_total * 2 {
        return None;
    }
    check_ratio(&counts)?;
    Some((x as f64) - (counts[4] + counts[3]) as f64 - (counts[2] as f64) / 2.0)
}

fn find_finder_patterns(bits: &[bool], w: usize, h: usize) -> Vec<FinderCenter> {
    let step = if h > 900 { 2 } else { 1 };
    let mut centers: Vec<FinderCenter> = Vec::new();

    let mut y = 0usize;
    while y < h {
        let mut counts = [0usize; 5];
        let mut state = 0usize;
        for x in 0..w {
            let black = px(bits, w, h, x as isize, y as isize);
            if black {
                if (state & 1) == 1 {
                    state += 1;
                }
                if let Some(slot) = counts.get_mut(state) {
                    *slot += 1;
                }
            } else if (state & 1) == 0 {
                if state == 4 {
                    if let Some(unit) = check_ratio(&counts) {
                        record_candidate(bits, w, h, y, x, &counts, unit, &mut centers);
                        counts = [0; 5];
                        state = 0;
                    } else {
                        counts[0] = counts[2];
                        counts[1] = counts[3];
                        counts[2] = counts[4];
                        counts[3] = 1;
                        counts[4] = 0;
                        state = 3;
                    }
                } else {
                    state += 1;
                    if let Some(slot) = counts.get_mut(state) {
                        *slot += 1;
                    }
                }
            } else if let Some(slot) = counts.get_mut(state) {
                *slot += 1;
            }
        }
        if state == 4
            && let Some(unit) = check_ratio(&counts)
        {
            record_candidate(bits, w, h, y, w, &counts, unit, &mut centers);
        }
        y += step;
    }

    centers.sort_by_key(|a| std::cmp::Reverse(a.count));
    centers.truncate(12);
    centers
}

#[allow(clippy::too_many_arguments)]
fn record_candidate(
    bits: &[bool],
    w: usize,
    h: usize,
    row_y: usize,
    end_x: usize,
    counts: &[usize; 5],
    unit: f64,
    centers: &mut Vec<FinderCenter>,
) {
    let orig_total: usize = counts.iter().sum();
    let est_cx = (end_x as f64) - (counts[4] + counts[3]) as f64 - (counts[2] as f64) / 2.0;
    if est_cx < 0.0 || (est_cx as usize) >= w {
        return;
    }
    let Some(cy) = cross_check_vertical(bits, w, h, row_y, est_cx as usize, counts[2], orig_total)
    else {
        return;
    };
    if cy < 0.0 || (cy as usize) >= h {
        return;
    }
    let Some(cx) =
        cross_check_horizontal(bits, w, h, est_cx as usize, cy as usize, counts[2], orig_total)
    else {
        return;
    };

    for existing in centers.iter_mut() {
        let max_delta = existing.module_size.max(unit).max(2.0) * 1.8;
        if (existing.x - cx).abs() <= max_delta
            && (existing.y - cy).abs() <= max_delta
            && (existing.module_size - unit).abs() <= existing.module_size.max(unit) * 0.45
        {
            let total = (existing.count + 1) as f64;
            existing.x = (existing.x * (existing.count as f64) + cx) / total;
            existing.y = (existing.y * (existing.count as f64) + cy) / total;
            existing.module_size =
                (existing.module_size * (existing.count as f64) + unit) / total;
            existing.count += 1;
            return;
        }
    }
    centers.push(FinderCenter {
        x: cx,
        y: cy,
        module_size: unit,
        count: 1,
    });
}

fn dist(a: (f64, f64), b: (f64, f64)) -> f64 {
    ((a.0 - b.0).powi(2) + (a.1 - b.1).powi(2)).sqrt()
}

fn try_decode_binary(bits: &[bool], w: usize, h: usize) -> Option<String> {
    let centers = find_finder_patterns(bits, w, h);
    if centers.len() < 3 {
        return None;
    }

    let n = centers.len().min(8);
    for i in 0..n {
        for j in (i + 1)..n {
            for k in (j + 1)..n {
                let (Some(a), Some(b), Some(c)) =
                    (centers.get(i), centers.get(j), centers.get(k))
                else {
                    continue;
                };
                if let Some(decoded) = try_decode_triad(bits, w, h, *a, *b, *c) {
                    return Some(decoded);
                }
            }
        }
    }
    None
}

fn order_triad(
    a: FinderCenter,
    b: FinderCenter,
    c: FinderCenter,
) -> Option<(FinderCenter, FinderCenter, FinderCenter)> {
    let dab = dist((a.x, a.y), (b.x, b.y));
    let dbc = dist((b.x, b.y), (c.x, c.y));
    let dac = dist((a.x, a.y), (c.x, c.y));
    if dab < 10.0 || dbc < 10.0 || dac < 10.0 {
        return None;
    }
    let (tl, p1, p2) = if dbc >= dab && dbc >= dac {
        (a, b, c)
    } else if dac >= dab && dac >= dbc {
        (b, a, c)
    } else {
        (c, a, b)
    };
    let s1 = dist((tl.x, tl.y), (p1.x, p1.y));
    let s2 = dist((tl.x, tl.y), (p2.x, p2.y));
    if (s1 - s2).abs() > s1.max(s2) * 0.35 {
        return None;
    }
    // Cross product in y-down image space: (TR - TL) x (BL - TL) > 0
    let cross = (p1.x - tl.x) * (p2.y - tl.y) - (p1.y - tl.y) * (p2.x - tl.x);
    if cross > 0.0 {
        Some((tl, p1, p2))
    } else {
        Some((tl, p2, p1))
    }
}

fn find_alignment_center(
    bits: &[bool],
    w: usize,
    h: usize,
    est_x: f64,
    est_y: f64,
    mod_size: f64,
) -> Option<(f64, f64)> {
    let radius = (mod_size * 4.5).ceil() as isize;
    let cx0 = est_x.round() as isize;
    let cy0 = est_y.round() as isize;
    let mut best: Option<(f64, f64, f64)> = None;

    for dy in -radius..=radius {
        let y = cy0 + dy;
        for dx in -radius..=radius {
            let x = cx0 + dx;
            if !px(bits, w, h, x, y) {
                continue;
            }
            // Check 1:1:1 black-white-black horizontally and vertically around (x, y)
            let (Some(hx), Some(hy)) = (
                check_align_axis(bits, w, h, x, y, 1, 0, mod_size),
                check_align_axis(bits, w, h, x, y, 0, 1, mod_size),
            ) else {
                continue;
            };
            let d = dist((hx, hy), (est_x, est_y));
            if best.is_none_or(|b| d < b.2) {
                best = Some((hx, hy, d));
            }
        }
    }
    best.map(|(x, y, _)| (x, y))
}

#[allow(clippy::too_many_arguments)]
fn check_align_axis(
    bits: &[bool],
    w: usize,
    h: usize,
    x0: isize,
    y0: isize,
    dx: isize,
    dy: isize,
    mod_size: f64,
) -> Option<f64> {
    let max_run = (mod_size * 2.5).ceil() as usize;
    let mut neg_b = 0usize;
    let mut pos_b = 0usize;
    let mut neg_w = 0usize;
    let mut pos_w = 0usize;

    let mut step = 1isize;
    while px(bits, w, h, x0 - dx * step, y0 - dy * step) && neg_b <= max_run {
        neg_b += 1;
        step += 1;
    }
    while !px(bits, w, h, x0 - dx * step, y0 - dy * step) && neg_w <= max_run {
        neg_w += 1;
        step += 1;
    }
    if neg_w == 0 || !px(bits, w, h, x0 - dx * step, y0 - dy * step) {
        return None;
    }

    step = 1;
    while px(bits, w, h, x0 + dx * step, y0 + dy * step) && pos_b <= max_run {
        pos_b += 1;
        step += 1;
    }
    while !px(bits, w, h, x0 + dx * step, y0 + dy * step) && pos_w <= max_run {
        pos_w += 1;
        step += 1;
    }
    if pos_w == 0 || !px(bits, w, h, x0 + dx * step, y0 + dy * step) {
        return None;
    }

    let center_run = (1 + neg_b + pos_b) as f64;
    let tol = mod_size * 0.65;
    if (center_run - mod_size).abs() > tol
        || ((neg_w as f64) - mod_size).abs() > tol
        || ((pos_w as f64) - mod_size).abs() > tol
    {
        return None;
    }
    let coord = if dx != 0 { x0 as f64 } else { y0 as f64 };
    Some(coord + ((pos_b as f64) - (neg_b as f64)) / 2.0)
}

#[derive(Clone, Copy)]
struct Homography([f64; 9]);

impl Homography {
    fn from_affine(tl: (f64, f64), tr: (f64, f64), bl: (f64, f64), span: f64) -> Self {
        let ux = (tr.0 - tl.0) / span;
        let uy = (tr.1 - tl.1) / span;
        let vx = (bl.0 - tl.0) / span;
        let vy = (bl.1 - tl.1) / span;
        let ox = tl.0 - 3.5 * ux - 3.5 * vx;
        let oy = tl.1 - 3.5 * uy - 3.5 * vy;
        Self([ux, vx, ox, uy, vy, oy, 0.0, 0.0, 1.0])
    }

    fn from_4_points(src: [(f64, f64); 4], dst: [(f64, f64); 4]) -> Option<Self> {
        let mut a = [[0.0f64; 9]; 8];
        for (i, (&(sx, sy), &(dx, dy))) in src.iter().zip(dst.iter()).enumerate() {
            if let Some(r0) = a.get_mut(2 * i) {
                *r0 = [sx, sy, 1.0, 0.0, 0.0, 0.0, -dx * sx, -dx * sy, dx];
            }
            if let Some(r1) = a.get_mut(2 * i + 1) {
                *r1 = [0.0, 0.0, 0.0, sx, sy, 1.0, -dy * sx, -dy * sy, dy];
            }
        }
        // Gaussian elimination with partial pivoting
        for col in 0..8 {
            let mut pivot = col;
            let mut max_val = a.get(col)?.get(col)?.abs();
            for (r, row) in a.iter().enumerate().skip(col + 1) {
                let v = row.get(col)?.abs();
                if v > max_val {
                    max_val = v;
                    pivot = r;
                }
            }
            if max_val < 1e-12 {
                return None;
            }
            a.swap(col, pivot);
            let piv_val = *a.get(col)?.get(col)?;
            for item in a.get_mut(col)?.iter_mut().skip(col) {
                *item /= piv_val;
            }
            let piv_row = *a.get(col)?;
            for (r, row) in a.iter_mut().enumerate() {
                if r == col {
                    continue;
                }
                let factor = *row.get(col)?;
                for (dst_cell, &piv_cell) in row.iter_mut().zip(piv_row.iter()).skip(col) {
                    *dst_cell -= factor * piv_cell;
                }
            }
        }
        Some(Self([
            a[0][8], a[1][8], a[2][8], a[3][8], a[4][8], a[5][8], a[6][8], a[7][8], 1.0,
        ]))
    }

    fn map(&self, x: f64, y: f64) -> (f64, f64) {
        let h = &self.0;
        let denom = h[6] * x + h[7] * y + h[8];
        if denom.abs() < 1e-12 {
            return (0.0, 0.0);
        }
        (
            (h[0] * x + h[1] * y + h[2]) / denom,
            (h[3] * x + h[4] * y + h[5]) / denom,
        )
    }
}

fn try_decode_triad(
    bits: &[bool],
    w: usize,
    h: usize,
    a: FinderCenter,
    b: FinderCenter,
    c: FinderCenter,
) -> Option<String> {
    let (tl, tr, bl) = order_triad(a, b, c)?;
    let avg_mod = (tl.module_size + tr.module_size + bl.module_size) / 3.0;
    if avg_mod < 0.8 {
        return None;
    }

    let side_avg = (dist((tl.x, tl.y), (tr.x, tr.y)) + dist((tl.x, tl.y), (bl.x, bl.y))) / 2.0;
    let raw_dim = (side_avg / avg_mod).round() as isize + 7;
    let est_ver = ((raw_dim - 17) as f64 / 4.0).round() as isize;

    for dv in [0isize, -1, 1] {
        let ver_i = est_ver + dv;
        if !(1..=14).contains(&ver_i) {
            continue;
        }
        let version = ver_i as usize;
        let dim = 4 * version + 17;
        let span = (dim - 7) as f64;

        // Try alignment-refined homography first for v >= 2
        if version >= 2 {
            let align_pos = (dim - 7) as f64 + 0.5;
            let ratio = (align_pos - 3.5) / span;
            let est_ax = tl.x + (tr.x - tl.x) * ratio + (bl.x - tl.x) * ratio;
            let est_ay = tl.y + (tr.y - tl.y) * ratio + (bl.y - tl.y) * ratio;
            if let Some(al) = find_alignment_center(bits, w, h, est_ax, est_ay, avg_mod)
                && let Some(hom) = Homography::from_4_points(
                    [
                        (3.5, 3.5),
                        ((dim as f64) - 3.5, 3.5),
                        (3.5, (dim as f64) - 3.5),
                        (align_pos, align_pos),
                    ],
                    [(tl.x, tl.y), (tr.x, tr.y), (bl.x, bl.y), al],
                )
                && let Some(text) = sample_and_decode_matrix(bits, w, h, dim, version, hom)
            {
                return Some(text);
            }
        }

        // Affine fallback (exact for axis-aligned screenshots & v1)
        let affine = Homography::from_affine((tl.x, tl.y), (tr.x, tr.y), (bl.x, bl.y), span);
        if let Some(text) = sample_and_decode_matrix(bits, w, h, dim, version, affine) {
            return Some(text);
        }
    }
    None
}

fn sample_and_decode_matrix(
    bits: &[bool],
    w: usize,
    h: usize,
    dim: usize,
    version: usize,
    hom: Homography,
) -> Option<String> {
    let mut grid = vec![false; dim * dim];
    for r in 0..dim {
        for c in 0..dim {
            let (ix, iy) = hom.map((c as f64) + 0.5, (r as f64) + 0.5);
            let x = ix.round() as isize;
            let y = iy.round() as isize;
            if let Some(dst) = grid.get_mut(r * dim + c) {
                *dst = px(bits, w, h, x, y);
            }
        }
    }
    decode_qr_matrix(&grid, dim, version)
}

/// Decodes a clean `dim × dim` boolean QR matrix (`true` = dark module).
pub fn decode_qr_matrix(grid: &[bool], dim: usize, version: usize) -> Option<String> {
    if !(1..=14).contains(&version) || dim != 4 * version + 17 || grid.len() != dim * dim {
        return None;
    }
    let get = |r: usize, c: usize| -> bool { grid.get(r * dim + c).copied().unwrap_or(false) };

    // Read Format Information Copy 1 (around Top-Left finder)
    let mut fmt1 = 0u16;
    const FMT1_COORDS: [(usize, usize); 15] = [
        (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
        (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
    ];
    for &(r, c) in &FMT1_COORDS {
        fmt1 = (fmt1 << 1) | u16::from(get(r, c));
    }

    // Read Format Information Copy 2 (Bottom-Left + Top-Right)
    let mut fmt2 = 0u16;
    for r in (dim - 7..dim).rev() {
        fmt2 = (fmt2 << 1) | u16::from(get(r, 8));
    }
    for c in (dim - 8)..dim {
        fmt2 = (fmt2 << 1) | u16::from(get(8, c));
    }

    let fmt_data = decode_format_info(fmt1, fmt2)?;
    let ec_bits = usize::from((fmt_data >> 3) & 0x03);
    let mask_id = fmt_data & 0x07;

    let reserved = build_function_mask(dim, version);
    let spec = *VERSION_BLOCKS.get(version - 1)?.get(ec_bits)?;
    let raw_cw = extract_codewords(grid, &reserved, dim, mask_id, spec.total_cw);
    if raw_cw.len() < spec.total_cw {
        return None;
    }

    let data_bytes = deinterleave_and_correct(&raw_cw, spec)?;
    decode_bitstream(&data_bytes, version)
}

fn decode_format_info(raw1: u16, raw2: u16) -> Option<u8> {
    let u1 = raw1 ^ 0x5412;
    let u2 = raw2 ^ 0x5412;
    let mut best_dist = 4u32;
    let mut best_data = None;
    for &(code, data) in &FORMAT_BCH_TABLE {
        let d1 = (u1 ^ code).count_ones();
        if d1 < best_dist {
            best_dist = d1;
            best_data = Some(data);
        }
        let d2 = (u2 ^ code).count_ones();
        if d2 < best_dist {
            best_dist = d2;
            best_data = Some(data);
        }
    }
    best_data
}

fn build_function_mask(dim: usize, version: usize) -> Vec<bool> {
    let mut mask = vec![false; dim * dim];
    let mut mark = |r0: usize, c0: usize, r1: usize, c1: usize| {
        for r in r0..r1.min(dim) {
            for c in c0..c1.min(dim) {
                if let Some(m) = mask.get_mut(r * dim + c) {
                    *m = true;
                }
            }
        }
    };

    // 3 Finder patterns + separators + Format Info strips
    mark(0, 0, 9, 9);
    mark(0, dim - 8, 9, dim);
    mark(dim - 8, 0, dim, 9);

    // Timing patterns
    mark(6, 0, 7, dim);
    mark(0, 6, dim, 7);

    // Alignment patterns (v >= 2)
    if let Some(&centers) = ALIGNMENT_CENTERS.get(version - 1) {
        for &cy in centers {
            for &cx in centers {
                let overlaps_finder = (cy <= 8 && cx <= 8)
                    || (cy <= 8 && cx >= dim - 8)
                    || (cy >= dim - 8 && cx <= 8);
                if !overlaps_finder {
                    mark(cy.saturating_sub(2), cx.saturating_sub(2), cy + 3, cx + 3);
                }
            }
        }
    }

    // Version Information zones (v >= 7)
    if version >= 7 {
        mark(0, dim - 11, 6, dim - 8);
        mark(dim - 11, 0, dim - 8, 6);
    }

    mask
}

fn mask_bit(mask_id: u8, r: usize, c: usize) -> bool {
    match mask_id {
        0 => (r + c).is_multiple_of(2),
        1 => r.is_multiple_of(2),
        2 => c.is_multiple_of(3),
        3 => (r + c).is_multiple_of(3),
        4 => ((r / 2) + (c / 3)).is_multiple_of(2),
        5 => ((r * c) % 2) + ((r * c) % 3) == 0,
        6 => (((r * c) % 2) + ((r * c) % 3)).is_multiple_of(2),
        7 => (((r + c) % 2) + ((r * c) % 3)).is_multiple_of(2),
        _ => false,
    }
}

fn extract_codewords(
    grid: &[bool],
    reserved: &[bool],
    dim: usize,
    mask_id: u8,
    total_cw: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(total_cw);
    let mut cur_byte = 0u8;
    let mut bits_in_byte = 0u8;
    let mut upward = true;
    let mut col = dim as isize - 1;

    while col > 0 {
        if col == 6 {
            col -= 1;
        }
        for step in 0..dim {
            let row = if upward { dim - 1 - step } else { step };
            for dc in 0..2 {
                let c = (col - dc) as usize;
                let idx = row * dim + c;
                if reserved.get(idx).copied().unwrap_or(true) {
                    continue;
                }
                let bit = grid.get(idx).copied().unwrap_or(false) ^ mask_bit(mask_id, row, c);
                cur_byte = (cur_byte << 1) | u8::from(bit);
                bits_in_byte += 1;
                if bits_in_byte == 8 {
                    out.push(cur_byte);
                    cur_byte = 0;
                    bits_in_byte = 0;
                    if out.len() == total_cw {
                        return out;
                    }
                }
            }
        }
        upward = !upward;
        col -= 2;
    }
    out
}

// MARK: - GF(256) Reed-Solomon Error Correction (primitive polynomial 0x11D)

struct Gf256 {
    exp: [u8; 512],
    log: [u8; 256],
}

impl Gf256 {
    fn new() -> Self {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x = 1u16;
        for i in 0..255usize {
            if let Some(e) = exp.get_mut(i) {
                *e = x as u8;
            }
            if let Some(l) = log.get_mut(x as usize) {
                *l = i as u8;
            }
            x <<= 1;
            if x >= 256 {
                x ^= 0x11D;
            }
        }
        for i in 255..512usize {
            let v = exp.get(i - 255).copied().unwrap_or(1);
            if let Some(e) = exp.get_mut(i) {
                *e = v;
            }
        }
        Self { exp, log }
    }

    fn mul(&self, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            return 0;
        }
        let la = usize::from(self.log.get(usize::from(a)).copied().unwrap_or(0));
        let lb = usize::from(self.log.get(usize::from(b)).copied().unwrap_or(0));
        self.exp.get(la + lb).copied().unwrap_or(0)
    }

    fn inv(&self, a: u8) -> Option<u8> {
        if a == 0 {
            return None;
        }
        let la = usize::from(self.log.get(usize::from(a)).copied().unwrap_or(0));
        self.exp.get(255 - la).copied()
    }

    fn pow_alpha(&self, p: usize) -> u8 {
        self.exp.get(p % 255).copied().unwrap_or(1)
    }
}

fn rs_correct_block(block: &mut [u8], ec_len: usize) -> bool {
    let gf = Gf256::new();
    let n = block.len();
    let mut syndromes = vec![0u8; ec_len];
    let mut has_error = false;
    for (i, syn) in syndromes.iter_mut().enumerate() {
        let mut val = 0u8;
        let alpha_i = gf.pow_alpha(i);
        for &byte in block.iter() {
            val = gf.mul(val, alpha_i) ^ byte;
        }
        *syn = val;
        if val != 0 {
            has_error = true;
        }
    }
    if !has_error {
        return true;
    }

    // Berlekamp-Massey for error locator polynomial Lambda(x)
    let mut c = vec![0u8; ec_len + 1];
    let mut b = vec![0u8; ec_len + 1];
    if let Some(first) = c.first_mut() {
        *first = 1;
    }
    if let Some(first) = b.first_mut() {
        *first = 1;
    }
    let mut l = 0usize;
    let mut m = 1usize;
    let mut prev_disc = 1u8;

    for step in 0..ec_len {
        let mut disc = syndromes.get(step).copied().unwrap_or(0);
        for i in 1..=l {
            let ci = c.get(i).copied().unwrap_or(0);
            let si = syndromes.get(step - i).copied().unwrap_or(0);
            disc ^= gf.mul(ci, si);
        }
        if disc == 0 {
            m += 1;
        } else {
            let t = c.clone();
            let Some(inv_prev) = gf.inv(prev_disc) else {
                return false;
            };
            let factor = gf.mul(disc, inv_prev);
            for i in 0..=(ec_len - m) {
                let bi = b.get(i).copied().unwrap_or(0);
                if let Some(dst) = c.get_mut(i + m) {
                    *dst ^= gf.mul(factor, bi);
                }
            }
            if 2 * l <= step {
                l = step + 1 - l;
                b = t;
                prev_disc = disc;
                m = 1;
            } else {
                m += 1;
            }
        }
    }

    if l == 0 || l > ec_len / 2 {
        return false;
    }

    // Chien search: find roots x_inv = alpha^{-pos} (where pos is power of x from end)
    let mut err_positions = Vec::with_capacity(l);
    for pos in 0..n {
        let x_inv = gf.pow_alpha((255 - (pos % 255)) % 255);
        let mut eval = 0u8;
        let mut x_pow = 1u8;
        for &coeff in c.iter().take(l + 1) {
            eval ^= gf.mul(coeff, x_pow);
            x_pow = gf.mul(x_pow, x_inv);
        }
        if eval == 0 {
            err_positions.push(pos);
        }
    }
    if err_positions.len() != l {
        return false;
    }

    // Error evaluator Omega(x) = S(x) * Lambda(x) mod x^{ec_len}
    let mut omega = vec![0u8; ec_len];
    for i in 0..ec_len {
        let mut acc = 0u8;
        for j in 0..=l.min(i) {
            let cj = c.get(j).copied().unwrap_or(0);
            let sij = syndromes.get(i - j).copied().unwrap_or(0);
            acc ^= gf.mul(cj, sij);
        }
        if let Some(dst) = omega.get_mut(i) {
            *dst = acc;
        }
    }

    // Forney algorithm: e_pos = x_k * Omega(x_k^{-1}) / Lambda'(x_k^{-1})
    for &pos in &err_positions {
        let x_k = gf.pow_alpha(pos);
        let x_inv = gf.pow_alpha((255 - (pos % 255)) % 255);

        let mut num = 0u8;
        let mut x_pow = 1u8;
        for &ov in omega.iter().take(ec_len) {
            num ^= gf.mul(ov, x_pow);
            x_pow = gf.mul(x_pow, x_inv);
        }
        let mut den = 0u8;
        let mut x_pow_even = 1u8;
        let x_inv_sq = gf.mul(x_inv, x_inv);
        let mut i = 1usize;
        while i <= l {
            let ci = c.get(i).copied().unwrap_or(0);
            den ^= gf.mul(ci, x_pow_even);
            x_pow_even = gf.mul(x_pow_even, x_inv_sq);
            i += 2;
        }
        let Some(inv_den) = gf.inv(den) else {
            return false;
        };
        let mag = gf.mul(gf.mul(x_k, num), inv_den);
        let idx = n - 1 - pos;
        if let Some(target) = block.get_mut(idx) {
            *target ^= mag;
        }
    }

    // Verify all syndromes are now zero
    for i in 0..ec_len {
        let mut val = 0u8;
        let alpha_i = gf.pow_alpha(i);
        for &byte in block.iter() {
            val = gf.mul(val, alpha_i) ^ byte;
        }
        if val != 0 {
            return false;
        }
    }
    true
}

fn deinterleave_and_correct(raw: &[u8], spec: BlockSpec) -> Option<Vec<u8>> {
    let total_blocks = spec.g1_blocks + spec.g2_blocks;
    let mut blocks: Vec<Vec<u8>> = Vec::with_capacity(total_blocks);
    for _ in 0..spec.g1_blocks {
        blocks.push(Vec::with_capacity(spec.g1_data + spec.ec_per_block));
    }
    for _ in 0..spec.g2_blocks {
        blocks.push(Vec::with_capacity(spec.g2_data + spec.ec_per_block));
    }

    let max_data = spec.g1_data.max(spec.g2_data);
    let mut cursor = 0usize;
    for col in 0..max_data {
        for (bi, blk) in blocks.iter_mut().enumerate() {
            let limit = if bi < spec.g1_blocks {
                spec.g1_data
            } else {
                spec.g2_data
            };
            if col < limit {
                blk.push(*raw.get(cursor)?);
                cursor += 1;
            }
        }
    }
    for _ in 0..spec.ec_per_block {
        for blk in &mut blocks {
            blk.push(*raw.get(cursor)?);
            cursor += 1;
        }
    }

    let mut data_out = Vec::new();
    for (bi, blk) in blocks.iter_mut().enumerate() {
        if !rs_correct_block(blk, spec.ec_per_block) {
            return None;
        }
        let data_len = if bi < spec.g1_blocks {
            spec.g1_data
        } else {
            spec.g2_data
        };
        data_out.extend_from_slice(blk.get(..data_len)?);
    }
    Some(data_out)
}

// MARK: - Bitstream Decoding (Numeric / Alphanumeric / Byte / ECI)

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_mul(8).saturating_sub(self.bit_pos)
    }

    fn read_bits(&mut self, n: usize) -> Option<usize> {
        if n > self.remaining() || n > 24 {
            return None;
        }
        let mut val = 0usize;
        for _ in 0..n {
            let byte = self.data.get(self.bit_pos / 8).copied()?;
            let shift = 7 - (self.bit_pos % 8);
            val = (val << 1) | usize::from((byte >> shift) & 1);
            self.bit_pos += 1;
        }
        Some(val)
    }
}

fn decode_bitstream(data: &[u8], version: usize) -> Option<String> {
    const ALPHANUM: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
    let mut br = BitReader::new(data);
    let mut out = Vec::new();

    while br.remaining() >= 4 {
        let mode = br.read_bits(4)?;
        match mode {
            0b0000 => break, // Terminator
            0b0001 => {
                // Numeric
                let count_bits = if version <= 9 { 10 } else { 12 };
                let mut count = br.read_bits(count_bits)?;
                while count >= 3 {
                    let v = br.read_bits(10)?;
                    if v >= 1000 {
                        return None;
                    }
                    out.extend_from_slice(format!("{v:03}").as_bytes());
                    count -= 3;
                }
                if count == 2 {
                    let v = br.read_bits(7)?;
                    if v >= 100 {
                        return None;
                    }
                    out.extend_from_slice(format!("{v:02}").as_bytes());
                } else if count == 1 {
                    let v = br.read_bits(4)?;
                    if v >= 10 {
                        return None;
                    }
                    out.push(b'0' + (v as u8));
                }
            }
            0b0010 => {
                // Alphanumeric
                let count_bits = if version <= 9 { 9 } else { 11 };
                let mut count = br.read_bits(count_bits)?;
                while count >= 2 {
                    let v = br.read_bits(11)?;
                    out.push(*ALPHANUM.get(v / 45)?);
                    out.push(*ALPHANUM.get(v % 45)?);
                    count -= 2;
                }
                if count == 1 {
                    let v = br.read_bits(6)?;
                    out.push(*ALPHANUM.get(v)?);
                }
            }
            0b0100 => {
                // 8-bit Byte
                let count_bits = if version <= 9 { 8 } else { 16 };
                let count = br.read_bits(count_bits)?;
                for _ in 0..count {
                    out.push(br.read_bits(8)? as u8);
                }
            }
            0b0111 => {
                // ECI header
                let first = br.read_bits(8)?;
                if (first & 0x80) != 0 {
                    if (first & 0x40) == 0 {
                        let _ = br.read_bits(8)?;
                    } else if (first & 0x20) == 0 {
                        let _ = br.read_bits(16)?;
                    } else {
                        return None;
                    }
                }
            }
            _ => return None,
        }
    }

    if out.is_empty() {
        return None;
    }
    String::from_utf8(out).ok()
}
