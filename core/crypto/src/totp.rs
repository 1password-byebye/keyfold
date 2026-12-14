//! Offline RFC 6238 TOTP generator (6-digit, 30-second window).
//!
//! Secret bytes are zeroized on drop and never leave local memory.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::CryptoError;

/// Supported TOTP digest algorithms.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TotpAlgorithm {
    /// Standard RFC 6238 default used by most authenticators.
    Sha1,
    /// Stronger SHA-256 variant.
    Sha256,
}

/// Output of a TOTP computation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TotpCode {
    /// Zero-padded 6-digit code (e.g. `"048291"`).
    pub digits: String,
    /// Seconds remaining until the next 30-second rotation (`1..=period`).
    pub remaining_seconds: u32,
}

/// Decode an RFC 4648 Base32 secret (case-insensitive, ignores spaces, hyphens, and `=` padding).
pub fn decode_base32_secret(input: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut out = Zeroizing::new(Vec::new());
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;

    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'-' || b == b'=' {
            continue;
        }
        let val: u32 = match b.to_ascii_uppercase() {
            b'A'..=b'Z' => u32::from(b.to_ascii_uppercase() - b'A'),
            b'2'..=b'7' => u32::from(b - b'2' + 26),
            _ => return Err(CryptoError::InvalidTotpSecret),
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }

    if out.len() < 10 || out.len() > 128 {
        return Err(CryptoError::InvalidTotpSecret);
    }
    Ok(out)
}

/// Compute a 6-digit RFC 6238 TOTP code at `unix_timestamp` seconds with `period` (default 30).
pub fn compute_totp(
    base32_secret: &str,
    unix_timestamp: u64,
    period: u64,
    algorithm: TotpAlgorithm,
) -> Result<TotpCode, CryptoError> {
    if period == 0 || period > 300 {
        return Err(CryptoError::InvalidInputLength);
    }
    let key = decode_base32_secret(base32_secret)?;
    let counter = (unix_timestamp / period).to_be_bytes();

    let digest: Vec<u8> = match algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac =
                Hmac::<Sha1>::new_from_slice(&key).map_err(|_| CryptoError::PrimitiveError)?;
            mac.update(&counter);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(&key).map_err(|_| CryptoError::PrimitiveError)?;
            mac.update(&counter);
            mac.finalize().into_bytes().to_vec()
        }
    };

    let last = *digest.last().ok_or(CryptoError::PrimitiveError)?;
    let offset = usize::from(last & 0x0f);
    let slice = digest
        .get(offset..offset + 4)
        .ok_or(CryptoError::PrimitiveError)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| CryptoError::PrimitiveError)?;
    let raw = u32::from_be_bytes(arr) & 0x7fff_ffff;
    let code = raw % 1_000_000;
    let elapsed = unix_timestamp % period;
    let remaining = u32::try_from(period - elapsed).map_err(|_| CryptoError::PrimitiveError)?;

    Ok(TotpCode {
        digits: format!("{code:06}"),
        remaining_seconds: remaining,
    })
}
