//! Offline RFC 6238 TOTP generator & universal OTP input parser (`otpauth://`,
//! `otpauth-migration://`, and raw Base32).
//!
//! Secret bytes and normalized Base32 strings are zeroized on drop and never leave local memory.

use core::fmt;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::CryptoError;

const MAX_OTP_INPUT_BYTES: usize = 4096;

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
    /// Zero-padded TOTP digits (default 6 digits, e.g. `"048291"`).
    pub digits: String,
    /// Seconds remaining until the next rotation (`1..=period`).
    pub remaining_seconds: u32,
}

/// Parsed TOTP configuration extracted from `otpauth://totp/...`, `otpauth-migration://...`,
/// or a raw Base32 secret pasted from clipboard / decoded from a QR code.
#[derive(Clone, Eq, PartialEq)]
pub struct ParsedOtpConfig {
    /// Normalized uppercase RFC 4648 Base32 secret (whitespace/hyphens stripped), zeroized on drop.
    pub secret: Zeroizing<String>,
    /// Optional service / issuer name (e.g. `"GitHub"`).
    pub issuer: Option<String>,
    /// Optional account identifier (e.g. `"alice@example.com"`).
    pub account: Option<String>,
    /// Digest algorithm (default `Sha1`).
    pub algorithm: TotpAlgorithm,
    /// Time step in seconds (default `30`, valid `1..=300`).
    pub period: u64,
    /// Code length (`6` or `8`, default `6`).
    pub digits: u32,
}

impl fmt::Debug for ParsedOtpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedOtpConfig")
            .field("secret", &"[REDACTED]")
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .field("algorithm", &self.algorithm)
            .field("period", &self.period)
            .field("digits", &self.digits)
            .finish()
    }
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
        let upper = b.to_ascii_uppercase();
        let val: u32 = match upper {
            b'A'..=b'Z' => u32::from(upper - b'A'),
            b'2'..=b'7' => u32::from(upper - b'2' + 26),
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

/// Encode raw secret bytes to canonical uppercase unpadded RFC 4648 Base32.
pub fn encode_base32_secret(bytes: &[u8]) -> Result<Zeroizing<String>, CryptoError> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    if bytes.len() < 10 || bytes.len() > 128 {
        return Err(CryptoError::InvalidTotpSecret);
    }
    let mut out = Zeroizing::new(String::with_capacity((bytes.len() * 8).div_ceil(5)));
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1f) as usize;
            if let Some(&ch) = ALPHABET.get(idx) {
                out.push(char::from(ch));
            }
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1f) as usize;
        if let Some(&ch) = ALPHABET.get(idx) {
            out.push(char::from(ch));
        }
    }
    Ok(out)
}

fn normalize_base32_string(raw: &str) -> Result<Zeroizing<String>, CryptoError> {
    let _ = decode_base32_secret(raw)?;
    let mut cleaned = Zeroizing::new(String::with_capacity(raw.len()));
    for b in raw.bytes() {
        if b.is_ascii_whitespace() || b == b'-' || b == b'=' {
            continue;
        }
        cleaned.push(char::from(b.to_ascii_uppercase()));
    }
    Ok(cleaned)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else { break };
        if b == b'%'
            && let (Some(&hi), Some(&lo)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(h), Some(l)) = (hex_nibble(hi), hex_nibble(lo))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        if b == b'+' {
            out.push(b' ');
        } else {
            out.push(b);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_standard_or_urlsafe_base64(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val: u32 = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a' + 26),
            b'0'..=b'9' => u32::from(b - b'0' + 52),
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn read_protobuf_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while shift < 64 {
        let &byte = data.get(*pos)?;
        *pos += 1;
        result |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn read_protobuf_bytes<'a>(data: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = usize::try_from(read_protobuf_varint(data, pos)?).ok()?;
    let end = pos.checked_add(len)?;
    let slice = data.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

fn skip_protobuf_field(data: &[u8], pos: &mut usize, wire_type: u64) -> Option<()> {
    match wire_type {
        0 => {
            let _ = read_protobuf_varint(data, pos)?;
            Some(())
        }
        1 => {
            let end = pos.checked_add(8)?;
            if end > data.len() {
                return None;
            }
            *pos = end;
            Some(())
        }
        2 => {
            let _ = read_protobuf_bytes(data, pos)?;
            Some(())
        }
        5 => {
            let end = pos.checked_add(4)?;
            if end > data.len() {
                return None;
            }
            *pos = end;
            Some(())
        }
        _ => None,
    }
}

fn parse_google_migration_uri(uri: &str) -> Result<ParsedOtpConfig, CryptoError> {
    let query = uri
        .split_once('?')
        .map(|(_, q)| q)
        .ok_or(CryptoError::InvalidTotpSecret)?;
    let mut data_b64: Option<String> = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k.eq_ignore_ascii_case("data")
        {
            data_b64 = Some(percent_decode(v));
        }
    }
    let b64 = data_b64.ok_or(CryptoError::InvalidTotpSecret)?;
    let payload = decode_standard_or_urlsafe_base64(&b64).ok_or(CryptoError::InvalidTotpSecret)?;

    let mut pos = 0usize;
    while pos < payload.len() {
        let tag = read_protobuf_varint(&payload, &mut pos).ok_or(CryptoError::InvalidTotpSecret)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if field_num == 1 && wire_type == 2 {
            let entry =
                read_protobuf_bytes(&payload, &mut pos).ok_or(CryptoError::InvalidTotpSecret)?;
            if let Ok(parsed) = parse_migration_entry(entry) {
                return Ok(parsed);
            }
        } else {
            skip_protobuf_field(&payload, &mut pos, wire_type)
                .ok_or(CryptoError::InvalidTotpSecret)?;
        }
    }
    Err(CryptoError::InvalidTotpSecret)
}

fn parse_migration_entry(entry: &[u8]) -> Result<ParsedOtpConfig, CryptoError> {
    let mut pos = 0usize;
    let mut secret_bytes: Option<Zeroizing<Vec<u8>>> = None;
    let mut name: Option<String> = None;
    let mut issuer: Option<String> = None;
    let mut algorithm = TotpAlgorithm::Sha1;
    let mut digits = 6u32;
    let mut otp_type = 2u64; // 2 = TOTP, 1 = HOTP

    while pos < entry.len() {
        let tag = read_protobuf_varint(entry, &mut pos).ok_or(CryptoError::InvalidTotpSecret)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match (field_num, wire_type) {
            (1, 2) => {
                let raw =
                    read_protobuf_bytes(entry, &mut pos).ok_or(CryptoError::InvalidTotpSecret)?;
                secret_bytes = Some(Zeroizing::new(raw.to_vec()));
            }
            (2, 2) => {
                let raw =
                    read_protobuf_bytes(entry, &mut pos).ok_or(CryptoError::InvalidTotpSecret)?;
                let s = String::from_utf8_lossy(raw).trim().to_string();
                if !s.is_empty() {
                    name = Some(s);
                }
            }
            (3, 2) => {
                let raw =
                    read_protobuf_bytes(entry, &mut pos).ok_or(CryptoError::InvalidTotpSecret)?;
                let s = String::from_utf8_lossy(raw).trim().to_string();
                if !s.is_empty() {
                    issuer = Some(s);
                }
            }
            (4, 0) => {
                let v =
                    read_protobuf_varint(entry, &mut pos).ok_or(CryptoError::InvalidTotpSecret)?;
                algorithm = match v {
                    0 | 1 => TotpAlgorithm::Sha1,
                    2 => TotpAlgorithm::Sha256,
                    _ => return Err(CryptoError::InvalidTotpSecret),
                };
            }
            (5, 0) => {
                let v =
                    read_protobuf_varint(entry, &mut pos).ok_or(CryptoError::InvalidTotpSecret)?;
                digits = match v {
                    0 | 1 => 6,
                    2 => 8,
                    _ => return Err(CryptoError::InvalidTotpSecret),
                };
            }
            (6, 0) => {
                otp_type =
                    read_protobuf_varint(entry, &mut pos).ok_or(CryptoError::InvalidTotpSecret)?;
            }
            _ => {
                skip_protobuf_field(entry, &mut pos, wire_type)
                    .ok_or(CryptoError::InvalidTotpSecret)?;
            }
        }
    }

    if otp_type == 1 {
        return Err(CryptoError::InvalidTotpSecret);
    }
    let raw_secret = secret_bytes.ok_or(CryptoError::InvalidTotpSecret)?;
    let encoded = encode_base32_secret(&raw_secret)?;
    let (label_issuer, label_account) = split_otp_label(name.as_deref());
    Ok(ParsedOtpConfig {
        secret: encoded,
        issuer: issuer.or(label_issuer),
        account: label_account,
        algorithm,
        period: 30,
        digits,
    })
}

fn split_otp_label(label: Option<&str>) -> (Option<String>, Option<String>) {
    let Some(raw) = label.map(str::trim).filter(|s| !s.is_empty()) else {
        return (None, None);
    };
    if let Some((iss, acc)) = raw.split_once(':') {
        let i = iss.trim();
        let a = acc.trim();
        (
            if i.is_empty() { None } else { Some(i.to_string()) },
            if a.is_empty() { None } else { Some(a.to_string()) },
        )
    } else {
        (None, Some(raw.to_string()))
    }
}

fn extract_embedded_scheme<'a>(input: &'a str, scheme_lower: &str) -> Option<&'a str> {
    let lower = input.to_ascii_lowercase();
    let start = lower.find(scheme_lower)?;
    let tail = input.get(start..)?;
    let end = tail
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']'))
        .unwrap_or(tail.len());
    tail.get(..end)
}

fn parse_otpauth_uri(uri: &str) -> Result<ParsedOtpConfig, CryptoError> {
    let lower = uri.to_ascii_lowercase();
    if !lower.starts_with("otpauth://totp/") {
        return Err(CryptoError::InvalidTotpSecret);
    }
    let rest = uri
        .get("otpauth://totp/".len()..)
        .ok_or(CryptoError::InvalidTotpSecret)?;
    let (label_raw, query) = rest.split_once('?').ok_or(CryptoError::InvalidTotpSecret)?;

    let decoded_label = percent_decode(label_raw);
    let (label_issuer, account) = split_otp_label(Some(&decoded_label));

    let mut secret: Option<Zeroizing<String>> = None;
    let mut query_issuer: Option<String> = None;
    let mut algorithm = TotpAlgorithm::Sha1;
    let mut period = 30u64;
    let mut digits = 6u32;

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let Some((k_raw, v_raw)) = pair.split_once('=') else {
            continue;
        };
        let key = k_raw.trim().to_ascii_lowercase();
        let val = percent_decode(v_raw.trim());
        match key.as_str() {
            "secret" => {
                secret = Some(normalize_base32_string(&val)?);
            }
            "issuer" => {
                let t = val.trim();
                if !t.is_empty() {
                    query_issuer = Some(t.to_string());
                }
            }
            "algorithm" => {
                algorithm = match val.trim().to_ascii_uppercase().as_str() {
                    "" | "SHA1" | "SHA-1" => TotpAlgorithm::Sha1,
                    "SHA256" | "SHA-256" => TotpAlgorithm::Sha256,
                    _ => return Err(CryptoError::InvalidTotpSecret),
                };
            }
            "period" => {
                let p: u64 = val
                    .trim()
                    .parse()
                    .map_err(|_| CryptoError::InvalidTotpSecret)?;
                if p == 0 || p > 300 {
                    return Err(CryptoError::InvalidTotpSecret);
                }
                period = p;
            }
            "digits" => {
                let d: u32 = val
                    .trim()
                    .parse()
                    .map_err(|_| CryptoError::InvalidTotpSecret)?;
                if d != 6 && d != 8 {
                    return Err(CryptoError::InvalidTotpSecret);
                }
                digits = d;
            }
            _ => {}
        }
    }

    let secret = secret.ok_or(CryptoError::InvalidTotpSecret)?;
    Ok(ParsedOtpConfig {
        secret,
        issuer: query_issuer.or(label_issuer),
        account,
        algorithm,
        period,
        digits,
    })
}

/// Parses an OTP secret from:
/// 1. Standard `otpauth://totp/...` URI (standalone or embedded inside pasted text)
/// 2. Google Authenticator `otpauth-migration://offline?data=...` URI
/// 3. Raw RFC 4648 Base32 secret (case-insensitive, spaces/hyphens allowed)
pub fn parse_otp_input(raw: &str) -> Result<ParsedOtpConfig, CryptoError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_OTP_INPUT_BYTES {
        return Err(CryptoError::InvalidTotpSecret);
    }
    if let Some(uri) = extract_embedded_scheme(trimmed, "otpauth://") {
        return parse_otpauth_uri(uri);
    }
    if let Some(mig) = extract_embedded_scheme(trimmed, "otpauth-migration://") {
        return parse_google_migration_uri(mig);
    }
    let secret = normalize_base32_string(trimmed)?;
    Ok(ParsedOtpConfig {
        secret,
        issuer: None,
        account: None,
        algorithm: TotpAlgorithm::Sha1,
        period: 30,
        digits: 6,
    })
}

/// Compute a 6-digit RFC 6238 TOTP code at `unix_timestamp` seconds with `period` (default 30).
///
/// Accepts either a raw Base32 secret or a full `otpauth://totp/...` / `otpauth-migration://...` URI.
pub fn compute_totp(
    secret_or_uri: &str,
    unix_timestamp: u64,
    period: u64,
    algorithm: TotpAlgorithm,
) -> Result<TotpCode, CryptoError> {
    if period == 0 || period > 300 {
        return Err(CryptoError::InvalidInputLength);
    }
    let lower = secret_or_uri.trim().to_ascii_lowercase();
    let (key, effective_period, effective_alg, effective_digits) =
        if lower.starts_with("otpauth://") || lower.starts_with("otpauth-migration://") {
            let parsed = parse_otp_input(secret_or_uri)?;
            (
                decode_base32_secret(&parsed.secret)?,
                parsed.period,
                parsed.algorithm,
                parsed.digits,
            )
        } else {
            (decode_base32_secret(secret_or_uri)?, period, algorithm, 6)
        };

    let counter = (unix_timestamp / effective_period).to_be_bytes();

    let digest: Vec<u8> = match effective_alg {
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
    let modulo = if effective_digits == 8 {
        100_000_000
    } else {
        1_000_000
    };
    let code = raw % modulo;
    let elapsed = unix_timestamp % effective_period;
    let remaining =
        u32::try_from(effective_period - elapsed).map_err(|_| CryptoError::PrimitiveError)?;

    let digits = if effective_digits == 8 {
        format!("{code:08}")
    } else {
        format!("{code:06}")
    };

    Ok(TotpCode {
        digits,
        remaining_seconds: remaining,
    })
}
