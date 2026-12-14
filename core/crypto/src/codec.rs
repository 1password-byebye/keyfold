//! Minimal deterministic canonical binary codec.
//!
//! Avoids general-purpose deserializers to eliminate ambiguity, allocation bombs,
//! and nested recursion attacks on untrusted transport input.

use crate::error::CryptoError;

/// Hard cap for any single serialized envelope (4 MiB).
pub const MAX_ENVELOPE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub(crate) fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub(crate) fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub(crate) fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub(crate) fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub(crate) fn write_fixed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub(crate) fn write_len_u16(&mut self, bytes: &[u8]) -> Result<(), CryptoError> {
        let len = u16::try_from(bytes.len()).map_err(|_| CryptoError::InvalidInputLength)?;
        self.write_u16(len);
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    pub(crate) fn write_len_u32(&mut self, bytes: &[u8]) -> Result<(), CryptoError> {
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(CryptoError::InvalidInputLength);
        }
        let len = u32::try_from(bytes.len()).map_err(|_| CryptoError::InvalidInputLength)?;
        self.write_u32(len);
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    pub(crate) fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

#[derive(Debug)]
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Result<Self, CryptoError> {
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(CryptoError::InvalidInputLength);
        }
        Ok(Self { bytes, pos: 0 })
    }

    pub(crate) fn read_slice(&mut self, len: usize) -> Result<&'a [u8], CryptoError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(CryptoError::MalformedEncoding)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(CryptoError::MalformedEncoding)?;
        self.pos = end;
        Ok(slice)
    }

    pub(crate) fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], CryptoError> {
        let slice = self.read_slice(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    pub(crate) fn read_u8(&mut self) -> Result<u8, CryptoError> {
        let b = self.read_fixed::<1>()?;
        Ok(b[0])
    }

    pub(crate) fn read_u16(&mut self) -> Result<u16, CryptoError> {
        Ok(u16::from_be_bytes(self.read_fixed::<2>()?))
    }

    pub(crate) fn read_u32(&mut self) -> Result<u32, CryptoError> {
        Ok(u32::from_be_bytes(self.read_fixed::<4>()?))
    }

    pub(crate) fn read_len_u16(&mut self, max_len: usize) -> Result<&'a [u8], CryptoError> {
        let len = usize::from(self.read_u16()?);
        if len > max_len {
            return Err(CryptoError::InvalidInputLength);
        }
        self.read_slice(len)
    }

    pub(crate) fn read_len_u32(&mut self, max_len: usize) -> Result<&'a [u8], CryptoError> {
        let len = usize::try_from(self.read_u32()?).map_err(|_| CryptoError::InvalidInputLength)?;
        if len > max_len {
            return Err(CryptoError::InvalidInputLength);
        }
        self.read_slice(len)
    }

    pub(crate) fn finish(self) -> Result<(), CryptoError> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(CryptoError::MalformedEncoding)
        }
    }
}
