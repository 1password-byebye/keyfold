//! Pure safe-Rust (`#![forbid(unsafe_code)]`), zero-dependency ZIP archive reader
//! and RFC 1951 raw Deflate decompressor with strict ZIP-bomb memory caps.
//!
//! Designed specifically for extracting `export.data` from 1Password `.1pux` archives
//! (handles both Stored method 0 and Deflate method 8, including streaming data-descriptor ZIPs
//! where entry sizes live in the Central Directory).

/// Maximum compressed archive bytes accepted (32 MiB).
pub const MAX_ARCHIVE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum decompressed output bytes accepted for `export.data` (64 MiB).
pub const MAX_INFLATED_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZipError {
    TooLarge,
    NotAZipArchive,
    EntryNotFound,
    UnsupportedCompressionMethod(u16),
    CorruptedArchive,
    CorruptedDeflateStream,
}

/// Returns true if `bytes` starts with a standard ZIP local file header (`PK\x03\x04`).
pub fn looks_like_zip(bytes: &[u8]) -> bool {
    bytes.len() >= 4
        && bytes.first() == Some(&0x50)
        && bytes.get(1) == Some(&0x4B)
        && bytes.get(2) == Some(&0x03)
        && bytes.get(3) == Some(&0x04)
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let b0 = *buf.get(off)?;
    let b1 = *buf.get(off.checked_add(1)?)?;
    Some(u16::from_le_bytes([b0, b1]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let b0 = *buf.get(off)?;
    let b1 = *buf.get(off.checked_add(1)?)?;
    let b2 = *buf.get(off.checked_add(2)?)?;
    let b3 = *buf.get(off.checked_add(3)?)?;
    Some(u32::from_le_bytes([b0, b1, b2, b3]))
}

/// Extracts a named file from a ZIP archive (case-insensitive match on basename or exact path).
pub fn extract_zip_entry(archive: &[u8], target_name: &str) -> Result<Vec<u8>, ZipError> {
    if archive.len() > MAX_ARCHIVE_BYTES {
        return Err(ZipError::TooLarge);
    }
    if archive.len() < 22 || !looks_like_zip(archive) {
        return Err(ZipError::NotAZipArchive);
    }

    // Locate End of Central Directory (EOCD: PK\x05\x06) scanning backwards up to 65 KiB + 22 bytes.
    let min_eocd = archive.len().saturating_sub(65_557);
    let mut eocd_off: Option<usize> = None;
    let mut pos = archive.len().saturating_sub(22);
    loop {
        if read_u32_le(archive, pos) == Some(0x0605_4b50) {
            eocd_off = Some(pos);
            break;
        }
        if pos <= min_eocd {
            break;
        }
        pos = pos.saturating_sub(1);
    }

    let eocd = eocd_off.ok_or(ZipError::CorruptedArchive)?;
    let total_entries = usize::from(read_u16_le(archive, eocd.checked_add(10).ok_or(ZipError::CorruptedArchive)?).ok_or(ZipError::CorruptedArchive)?);
    let cd_size = read_u32_le(archive, eocd.checked_add(12).ok_or(ZipError::CorruptedArchive)?).ok_or(ZipError::CorruptedArchive)? as usize;
    let cd_offset = read_u32_le(archive, eocd.checked_add(16).ok_or(ZipError::CorruptedArchive)?).ok_or(ZipError::CorruptedArchive)? as usize;

    let cd_end = cd_offset.checked_add(cd_size).ok_or(ZipError::CorruptedArchive)?;
    if cd_end > archive.len() {
        return Err(ZipError::CorruptedArchive);
    }

    let mut cur = cd_offset;
    for _ in 0..total_entries {
        if cur.checked_add(46).is_none_or(|e| e > cd_end) {
            return Err(ZipError::CorruptedArchive);
        }
        if read_u32_le(archive, cur) != Some(0x0201_4b50) {
            return Err(ZipError::CorruptedArchive);
        }
        let method = read_u16_le(archive, cur + 10).ok_or(ZipError::CorruptedArchive)?;
        let comp_size = read_u32_le(archive, cur + 20).ok_or(ZipError::CorruptedArchive)? as usize;
        let uncomp_size = read_u32_le(archive, cur + 24).ok_or(ZipError::CorruptedArchive)? as usize;
        let name_len = usize::from(read_u16_le(archive, cur + 28).ok_or(ZipError::CorruptedArchive)?);
        let extra_len = usize::from(read_u16_le(archive, cur + 30).ok_or(ZipError::CorruptedArchive)?);
        let comment_len = usize::from(read_u16_le(archive, cur + 32).ok_or(ZipError::CorruptedArchive)?);
        let local_header_off = read_u32_le(archive, cur + 42).ok_or(ZipError::CorruptedArchive)? as usize;

        let name_start = cur + 46;
        let name_end = name_start.checked_add(name_len).ok_or(ZipError::CorruptedArchive)?;
        let name_bytes = archive.get(name_start..name_end).ok_or(ZipError::CorruptedArchive)?;
        let entry_name = core::str::from_utf8(name_bytes).unwrap_or("");

        let next_cur = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or(ZipError::CorruptedArchive)?;

        let normalized = entry_name.trim_start_matches("./");
        let is_match = normalized.eq_ignore_ascii_case(target_name)
            || normalized
                .rsplit('/')
                .next()
                .is_some_and(|base| base.eq_ignore_ascii_case(target_name));

        if is_match {
            if uncomp_size > MAX_INFLATED_BYTES {
                return Err(ZipError::TooLarge);
            }
            if read_u32_le(archive, local_header_off) != Some(0x0403_4b50) {
                return Err(ZipError::CorruptedArchive);
            }
            let lh_name_len = usize::from(
                read_u16_le(archive, local_header_off.checked_add(26).ok_or(ZipError::CorruptedArchive)?)
                    .ok_or(ZipError::CorruptedArchive)?,
            );
            let lh_extra_len = usize::from(
                read_u16_le(archive, local_header_off.checked_add(28).ok_or(ZipError::CorruptedArchive)?)
                    .ok_or(ZipError::CorruptedArchive)?,
            );
            let data_start = local_header_off
                .checked_add(30)
                .and_then(|v| v.checked_add(lh_name_len))
                .and_then(|v| v.checked_add(lh_extra_len))
                .ok_or(ZipError::CorruptedArchive)?;
            let data_end = data_start.checked_add(comp_size).ok_or(ZipError::CorruptedArchive)?;
            let payload = archive.get(data_start..data_end).ok_or(ZipError::CorruptedArchive)?;

            return match method {
                0 => Ok(payload.to_vec()),
                8 => inflate_raw(payload, MAX_INFLATED_BYTES),
                other => Err(ZipError::UnsupportedCompressionMethod(other)),
            };
        }

        cur = next_cur;
    }

    Err(ZipError::EntryNotFound)
}

// ---- Pure safe-Rust RFC 1951 Raw Deflate Decompressor ----

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    fn fill(&mut self, needed: u32) {
        while self.bit_cnt < needed {
            if let Some(&b) = self.data.get(self.byte_pos) {
                self.byte_pos = self.byte_pos.saturating_add(1);
                self.bit_buf |= u64::from(b) << self.bit_cnt;
                self.bit_cnt += 8;
            } else {
                break;
            }
        }
    }

    fn read_bits(&mut self, count: u32) -> Result<u32, ZipError> {
        if count == 0 {
            return Ok(0);
        }
        self.fill(count);
        if self.bit_cnt < count {
            return Err(ZipError::CorruptedDeflateStream);
        }
        let mask = (1u64 << count) - 1;
        let val = (self.bit_buf & mask) as u32;
        self.bit_buf >>= count;
        self.bit_cnt -= count;
        Ok(val)
    }

    fn align_to_byte(&mut self) {
        let drop = self.bit_cnt % 8;
        if drop > 0 {
            self.bit_buf >>= drop;
            self.bit_cnt -= drop;
        }
    }

    fn read_aligned_u16(&mut self) -> Result<u16, ZipError> {
        let lo = self.read_bits(8)? as u8;
        let hi = self.read_bits(8)? as u8;
        Ok(u16::from_le_bytes([lo, hi]))
    }
}

const MAX_BITS: usize = 15;

struct HuffmanTable {
    counts: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffmanTable {
    fn build(lengths: &[u8]) -> Result<Self, ZipError> {
        let mut counts = [0u16; MAX_BITS + 1];
        for &len in lengths {
            let l = usize::from(len);
            if l > MAX_BITS {
                return Err(ZipError::CorruptedDeflateStream);
            }
            if let Some(slot) = counts.get_mut(l) {
                *slot = slot.checked_add(1).ok_or(ZipError::CorruptedDeflateStream)?;
            }
        }
        if let Some(c0) = counts.first_mut() {
            *c0 = 0;
        }

        // Check over-subscribed tree
        let mut left: i32 = 1;
        for bits in 1..=MAX_BITS {
            left <<= 1;
            left -= i32::from(counts.get(bits).copied().unwrap_or(0));
            if left < 0 {
                return Err(ZipError::CorruptedDeflateStream);
            }
        }

        let mut offsets = [0u16; MAX_BITS + 1];
        let mut total: u16 = 0;
        for bits in 1..=MAX_BITS {
            if let Some(off) = offsets.get_mut(bits) {
                *off = total;
            }
            total = total
                .checked_add(counts.get(bits).copied().unwrap_or(0))
                .ok_or(ZipError::CorruptedDeflateStream)?;
        }

        let mut symbols = vec![0u16; usize::from(total)];
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                let l = usize::from(len);
                let idx = offsets.get_mut(l).ok_or(ZipError::CorruptedDeflateStream)?;
                let pos = usize::from(*idx);
                if let Some(dst) = symbols.get_mut(pos) {
                    *dst = sym as u16;
                }
                *idx = idx.saturating_add(1);
            }
        }

        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, ZipError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for bits in 1..=MAX_BITS {
            code |= reader.read_bits(1)? as i32;
            let count = i32::from(self.counts.get(bits).copied().unwrap_or(0));
            if code - count < first {
                let sym_idx = usize::try_from(index + (code - first))
                    .map_err(|_| ZipError::CorruptedDeflateStream)?;
                return self
                    .symbols
                    .get(sym_idx)
                    .copied()
                    .ok_or(ZipError::CorruptedDeflateStream);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(ZipError::CorruptedDeflateStream)
    }
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
    131, 163, 195, 227, 258,
];
const LEN_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
    13, 13,
];
const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn build_fixed_tables() -> Result<(HuffmanTable, HuffmanTable), ZipError> {
    let mut lit_lengths = [0u8; 288];
    for slot in lit_lengths.iter_mut().take(144) {
        *slot = 8;
    }
    for slot in lit_lengths.iter_mut().skip(144).take(112) {
        *slot = 9;
    }
    for slot in lit_lengths.iter_mut().skip(256).take(24) {
        *slot = 7;
    }
    for slot in lit_lengths.iter_mut().skip(280).take(8) {
        *slot = 8;
    }
    let dist_lengths = [5u8; 32];
    Ok((
        HuffmanTable::build(&lit_lengths)?,
        HuffmanTable::build(&dist_lengths)?,
    ))
}

fn read_dynamic_tables(reader: &mut BitReader<'_>) -> Result<(HuffmanTable, HuffmanTable), ZipError> {
    let hlit = (reader.read_bits(5)? as usize) + 257;
    let hdist = (reader.read_bits(5)? as usize) + 1;
    let hclen = (reader.read_bits(4)? as usize) + 4;

    if hlit > 286 || hdist > 30 {
        return Err(ZipError::CorruptedDeflateStream);
    }

    let mut cl_lengths = [0u8; 19];
    for &idx in CL_ORDER.iter().take(hclen) {
        let val = reader.read_bits(3)? as u8;
        if let Some(slot) = cl_lengths.get_mut(idx) {
            *slot = val;
        }
    }
    let cl_table = HuffmanTable::build(&cl_lengths)?;

    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = cl_table.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths.last().ok_or(ZipError::CorruptedDeflateStream)?;
                let repeat = (reader.read_bits(2)? as usize) + 3;
                if lengths.len() + repeat > total {
                    return Err(ZipError::CorruptedDeflateStream);
                }
                lengths.resize(lengths.len() + repeat, prev);
            }
            17 => {
                let repeat = (reader.read_bits(3)? as usize) + 3;
                if lengths.len() + repeat > total {
                    return Err(ZipError::CorruptedDeflateStream);
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = (reader.read_bits(7)? as usize) + 11;
                if lengths.len() + repeat > total {
                    return Err(ZipError::CorruptedDeflateStream);
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => return Err(ZipError::CorruptedDeflateStream),
        }
    }

    let lit_slice = lengths.get(..hlit).ok_or(ZipError::CorruptedDeflateStream)?;
    let dist_slice = lengths.get(hlit..).ok_or(ZipError::CorruptedDeflateStream)?;
    Ok((
        HuffmanTable::build(lit_slice)?,
        HuffmanTable::build(dist_slice)?,
    ))
}

/// Inflates a raw RFC 1951 deflate bitstream with a hard output size limit.
pub fn inflate_raw(input: &[u8], max_output: usize) -> Result<Vec<u8>, ZipError> {
    let mut reader = BitReader::new(input);
    let mut out = Vec::new();

    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;

        match btype {
            0 => {
                reader.align_to_byte();
                let len = usize::from(reader.read_aligned_u16()?);
                let nlen = usize::from(reader.read_aligned_u16()?);
                if (len ^ 0xFFFF) != nlen {
                    return Err(ZipError::CorruptedDeflateStream);
                }
                if out.len().saturating_add(len) > max_output {
                    return Err(ZipError::TooLarge);
                }
                for _ in 0..len {
                    out.push(reader.read_bits(8)? as u8);
                }
            }
            1 | 2 => {
                let (lit_table, dist_table) = if btype == 1 {
                    build_fixed_tables()?
                } else {
                    read_dynamic_tables(&mut reader)?
                };
                loop {
                    let sym = lit_table.decode(&mut reader)?;
                    if sym < 256 {
                        if out.len() >= max_output {
                            return Err(ZipError::TooLarge);
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let len_idx = usize::from(sym.checked_sub(257).ok_or(ZipError::CorruptedDeflateStream)?);
                        let base_len = usize::from(*LEN_BASE.get(len_idx).ok_or(ZipError::CorruptedDeflateStream)?);
                        let extra_bits = *LEN_EXTRA.get(len_idx).ok_or(ZipError::CorruptedDeflateStream)?;
                        let match_len = base_len + (reader.read_bits(extra_bits)? as usize);

                        let dist_sym = usize::from(dist_table.decode(&mut reader)?);
                        let base_dist = usize::from(*DIST_BASE.get(dist_sym).ok_or(ZipError::CorruptedDeflateStream)?);
                        let dist_extra = *DIST_EXTRA.get(dist_sym).ok_or(ZipError::CorruptedDeflateStream)?;
                        let distance = base_dist + (reader.read_bits(dist_extra)? as usize);

                        if distance == 0 || distance > out.len() {
                            return Err(ZipError::CorruptedDeflateStream);
                        }
                        if out.len().saturating_add(match_len) > max_output {
                            return Err(ZipError::TooLarge);
                        }
                        for _ in 0..match_len {
                            let src_idx = out.len().checked_sub(distance).ok_or(ZipError::CorruptedDeflateStream)?;
                            let b = *out.get(src_idx).ok_or(ZipError::CorruptedDeflateStream)?;
                            out.push(b);
                        }
                    }
                }
            }
            _ => return Err(ZipError::CorruptedDeflateStream),
        }

        if bfinal == 1 {
            break;
        }
    }

    Ok(out)
}
