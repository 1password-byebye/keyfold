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

/// An exchange destination may accept SHA512 even though the local generator
/// does not. Keep that capability out of the code generation API.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExchangeOtpAlgorithm {
    /// Also supported by Keyfold's generator.
    Native(TotpAlgorithm),
    /// Preserved during credential exchange only.
    Sha512,
}

impl From<TotpAlgorithm> for ExchangeOtpAlgorithm {
    fn from(value: TotpAlgorithm) -> Self {
        Self::Native(value)
    }
}

/// Output of a TOTP computation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TotpCode {
    /// Zero-padded TOTP digits (default 6 digits, e.g. `"048291"`).
    pub digits: String,
    /// Seconds remaining until the next rotation (`1..=period`).
    pub remaining_seconds: u32,
    /// Effective period in seconds, including the override in a stored TOTP URI.
    pub period: u64,
}

/// Parsed TOTP configuration extracted from `otpauth://totp/...`, `otpauth-migration://...`,
/// or a raw Base32 secret pasted from clipboard / decoded from a QR code.
#[derive(Clone, Eq, PartialEq)]
pub struct ParsedOtpConfig<A = TotpAlgorithm> {
    /// Normalized uppercase RFC 4648 Base32 secret (whitespace/hyphens stripped), zeroized on drop.
    pub secret: Zeroizing<String>,
    /// Optional service / issuer name (e.g. `"GitHub"`).
    pub issuer: Option<String>,
    /// Optional account identifier (e.g. `"alice@example.com"`).
    pub account: Option<String>,
    /// Digest algorithm (default `Sha1`).
    pub algorithm: A,
    /// Time step in seconds (default `30`, valid `1..=300`).
    pub period: u64,
    /// Code length (`6` or `8`, default `6`).
    pub digits: u32,
}

impl<A: fmt::Debug> fmt::Debug for ParsedOtpConfig<A> {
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

fn percent_decode_path(input: &str) -> String {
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
        out.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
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

fn parse_google_migration_uri_all(uri: &str) -> Result<Vec<ParsedOtpConfig>, CryptoError> {
    let query = uri
        .split_once('?')
        .map(|(_, q)| q)
        .ok_or(CryptoError::InvalidTotpSecret)?;
    let mut data_b64: Option<String> = None;
    let mut saw_empty_data = false;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if !k.eq_ignore_ascii_case("data") {
            // `%64ata` is `data` to readers that decode parameter names and unknown here, so
            // two readers would import two different payloads: decline.
            if percent_decode(k).trim().eq_ignore_ascii_case("data") {
                return Err(CryptoError::InvalidTotpSecret);
            }
            continue;
        }
        // Preserve literal `+` in standard Base64 `data` payloads (`F478`) instead of turning
        // `+` into whitespace that Base64 decoding would drop.
        let decoded = percent_decode_path(v);
        if decoded.trim().is_empty() {
            saw_empty_data = true;
            continue;
        }
        if let Some(prev) = &data_b64 {
            if prev != &decoded {
                // Reject ambiguous multiple distinct `data=` payloads (`F631`) so lossless
                // callers preserve the full raw URI instead of silently dropping payload A or B!
                return Err(CryptoError::InvalidTotpSecret);
            }
        } else {
            data_b64 = Some(decoded);
        }
    }
    // An empty `data` beside a real one is a second, different value.
    if saw_empty_data && data_b64.is_some() {
        return Err(CryptoError::InvalidTotpSecret);
    }
    let b64 = data_b64.ok_or(CryptoError::InvalidTotpSecret)?;
    let payload = decode_standard_or_urlsafe_base64(&b64).ok_or(CryptoError::InvalidTotpSecret)?;

    let mut pos = 0usize;
    let mut entries = Vec::new();
    while pos < payload.len() {
        let tag = read_protobuf_varint(&payload, &mut pos).ok_or(CryptoError::InvalidTotpSecret)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if field_num == 1 && wire_type == 2 {
            let entry =
                read_protobuf_bytes(&payload, &mut pos).ok_or(CryptoError::InvalidTotpSecret)?;
            // Fail the lossless multi-entry conversion if ANY embedded entry is HOTP, SHA512,
            // or malformed so callers never silently drop accounts #2..N (`F351`).
            entries.push(parse_migration_entry(entry)?);
        } else {
            skip_protobuf_field(&payload, &mut pos, wire_type)
                .ok_or(CryptoError::InvalidTotpSecret)?;
        }
    }
    if entries.is_empty() {
        return Err(CryptoError::InvalidTotpSecret);
    }
    Ok(entries)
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
            // Everyday code generation: the last `data` counts, as it always has. Refusing
            // ambiguous links is the business of the lossless reader
            // (`parse_google_migration_uri_all`), not of this one. Literal `+` in a standard
            // Base64 payload is kept (`F478`) instead of being read as a space.
            data_b64 = Some(percent_decode_path(v));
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

    if !matches!(otp_type, 0 | 2) {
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
    parse_otpauth_uri_with(uri, false, None)
}

/// Compare decoded query values for lossless OTP import, including callers that
/// need to merge a URI with parameters declared separately by the source.
pub fn same_otp_parameter(name: &str, a: &str, b: &str) -> bool {
    match name {
        "secret" => matches!(
            (normalize_base32_string(a), normalize_base32_string(b)),
            (Ok(left), Ok(right)) if *left == *right
        ),
        "algorithm" => a.trim().eq_ignore_ascii_case(b.trim()),
        _ => a.trim() == b.trim(),
    }
}

fn parse_otpauth_uri_with<A: Copy + From<TotpAlgorithm>>(
    uri: &str,
    refuse_conflicting_repeats: bool,
    sha512: Option<A>,
) -> Result<ParsedOtpConfig<A>, CryptoError> {
    let lower = uri.to_ascii_lowercase();
    if !lower.starts_with("otpauth://totp/") {
        return Err(CryptoError::InvalidTotpSecret);
    }
    let rest = uri
        .get("otpauth://totp/".len()..)
        .ok_or(CryptoError::InvalidTotpSecret)?;
    let (label_raw, query) = rest.split_once('?').ok_or(CryptoError::InvalidTotpSecret)?;

    // Split literal `:` BEFORE percent-decoding so issuers containing `%3A` (e.g. `ACME:SSO`)
    // never bleed into the account name (`F229`), and use RFC 3986 path percent-decoding so
    // literal `+` in email aliases (e.g. `alice+work@example.com`) stays intact (`F434`).
    let (label_issuer, account) = if let Some((raw_iss, raw_acc)) = label_raw.split_once(':') {
        let dec_iss = percent_decode_path(raw_iss);
        let dec_acc = percent_decode_path(raw_acc);
        let i = dec_iss.trim();
        let a = dec_acc.trim();
        (
            if i.is_empty() { None } else { Some(i.to_string()) },
            if a.is_empty() { None } else { Some(a.to_string()) },
        )
    } else {
        let decoded_label = percent_decode_path(label_raw);
        split_otp_label(Some(&decoded_label))
    };

    let mut secret: Option<Zeroizing<String>> = None;
    let mut query_issuer: Option<String> = None;
    let mut algorithm = A::from(TotpAlgorithm::Sha1);
    let mut period = 30u64;
    let mut digits = 6u32;
    let mut seen_params: Vec<(String, String)> = Vec::new();

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let known =
            |name: &str| matches!(name, "secret" | "issuer" | "algorithm" | "period" | "digits");
        let Some((k_raw, v_raw)) = pair.split_once('=') else {
            // `&digits` is an empty `digits` to readers that keep value-less parameters and
            // nothing at all here: a lossless conversion declines.
            if refuse_conflicting_repeats && known(&percent_decode(pair).trim().to_ascii_lowercase()) {
                return Err(CryptoError::InvalidTotpSecret);
            }
            continue;
        };
        let key = k_raw.trim().to_ascii_lowercase();
        let val = percent_decode(v_raw.trim());
        // A known parameter spelled with percent-escapes (`%73ecret`) is that parameter to
        // readers that decode names and an unknown one here. Everyday code generation keeps
        // ignoring it; a lossless conversion cannot pick a side, so it declines.
        if refuse_conflicting_repeats
            && !known(&key)
            && known(&percent_decode(&key).trim().to_ascii_lowercase())
        {
            return Err(CryptoError::InvalidTotpSecret);
        }
        if refuse_conflicting_repeats
            && matches!(key.as_str(), "issuer" | "algorithm" | "period" | "digits")
        {
            match seen_params.iter().find(|(k, _)| *k == key) {
                Some((_, prev)) if !same_otp_parameter(&key, prev, &val) => {
                    return Err(CryptoError::InvalidTotpSecret);
                }
                Some(_) => {}
                None => seen_params.push((key.clone(), val.clone())),
            }
        }
        match key.as_str() {
            "secret" => {
                let parsed = normalize_base32_string(&val)?;
                if refuse_conflicting_repeats
                    && secret.as_ref().is_some_and(|prev| **prev != *parsed)
                {
                    return Err(CryptoError::InvalidTotpSecret);
                }
                secret = Some(parsed);
            }
            "issuer" => {
                let t = val.trim();
                if !t.is_empty() {
                    query_issuer = Some(t.to_string());
                }
            }
            "algorithm" => {
                algorithm = match val.trim().to_ascii_uppercase().as_str() {
                    "" | "SHA1" | "SHA-1" => A::from(TotpAlgorithm::Sha1),
                    "SHA256" | "SHA-256" => A::from(TotpAlgorithm::Sha256),
                    "SHA512" | "SHA-512" => sha512.ok_or(CryptoError::InvalidTotpSecret)?,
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

fn is_standalone_scheme(trimmed: &str, scheme_lower: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with(scheme_lower) && !trimmed.chars().any(char::is_whitespace)
}

fn parse_lossless_single_line<A: Copy + From<TotpAlgorithm>>(
    line: &str, sha512: Option<A>,
) -> Result<Vec<ParsedOtpConfig<A>>, CryptoError> {
    let google_entries = |uri: &str| -> Result<Vec<ParsedOtpConfig<A>>, CryptoError> {
        Ok(parse_google_migration_uri_all(uri)?.into_iter().map(|entry| ParsedOtpConfig {
            secret: entry.secret, issuer: entry.issuer, account: entry.account,
            algorithm: entry.algorithm.into(), period: entry.period, digits: entry.digits,
        }).collect())
    };
    let trimmed = line.trim();
    // A fragment is outside the query and cannot be represented by the
    // normalized configuration. Let lossless callers preserve the whole input.
    if trimmed.is_empty() || trimmed.contains('#') {
        return Err(CryptoError::InvalidTotpSecret);
    }
    let lower = trimmed.to_ascii_lowercase();
    let scheme_count =
        lower.matches("otpauth://").count() + lower.matches("otpauth-migration://").count();
    if scheme_count > 1 {
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() < scheme_count {
            return Err(CryptoError::InvalidTotpSecret);
        }
        let mut out = Vec::with_capacity(tokens.len());
        for token in tokens {
            let token_low = token.to_ascii_lowercase();
            let token_schemes = token_low.matches("otpauth://").count()
                + token_low.matches("otpauth-migration://").count();
            if token_schemes != 1 {
                return Err(CryptoError::InvalidTotpSecret);
            }
            if token_low.starts_with("otpauth-migration://") {
                out.extend(google_entries(token)?);
            } else if token_low.starts_with("otpauth://") {
                out.push(parse_otpauth_uri_with(token, true, sha512)?);
            } else {
                return Err(CryptoError::InvalidTotpSecret);
            }
        }
        return if out.is_empty() {
            Err(CryptoError::InvalidTotpSecret)
        } else {
            Ok(out)
        };
    }
    if scheme_count == 1 {
        // Strict lossless rule (`F565`/`F566`/`F595`): NEVER strip prefix text or swallow a
        // trailing Base32 seed separated by whitespace/tab (`otpauth://...?secret=A\tB`); URI
        // entries MUST stand alone with no unencoded whitespace!
        if trimmed.chars().any(char::is_whitespace) {
            return Err(CryptoError::InvalidTotpSecret);
        }
        if lower.starts_with("otpauth-migration://") {
            return google_entries(trimmed);
        }
        if lower.starts_with("otpauth://") {
            return parse_otpauth_uri_with(trimmed, true, sha512).map(|cfg| vec![cfg]);
        }
        return Err(CryptoError::InvalidTotpSecret);
    }
    if lower.contains("://") {
        return Err(CryptoError::InvalidTotpSecret);
    }
    let secret = normalize_base32_string(trimmed)?;
    Ok(vec![ParsedOtpConfig {
        secret,
        issuer: None,
        account: None,
        algorithm: A::from(TotpAlgorithm::Sha1),
        period: 30,
        digits: 6,
    }])
}

/// Losslessly parses one or more TOTP entries from an OTP input (`F351`/`F537`/`F565`).
///
/// For `otpauth-migration://` URIs carrying multiple accounts, or multi-line cells mixing raw
/// Base32 secrets and `otpauth://` URIs, returns ALL entries and fails the entire call if ANY
/// line/entry is HOTP, unsupported, prefixed with extra text, or malformed so exporters/importers
/// fall back to preserving the full raw protected value without silently dropping any secret.
///
/// Standalone `otpauth://` and `otpauth-migration://` URIs are parsed in full without applying
/// pasted-text delimiter truncation (`'` / `)` / `]`) so legitimate values such as
/// `issuer=O'Reilly&algorithm=SHA256&digits=8` are never truncated (`F444`).
pub fn parse_otp_inputs_lossless(raw: &str) -> Result<Vec<ParsedOtpConfig>, CryptoError> {
    parse_lossless_inputs(raw, None)
}

/// Parse an entire field for a credential exchange destination that supports SHA512.
/// One unsupported or malformed entry refuses the whole field, just as for file export.
pub fn parse_otp_inputs_for_exchange(
    raw: &str,
) -> Result<Vec<ParsedOtpConfig<ExchangeOtpAlgorithm>>, CryptoError> {
    parse_lossless_inputs(raw, Some(ExchangeOtpAlgorithm::Sha512))
}

fn parse_lossless_inputs<A: Copy + From<TotpAlgorithm>>(
    raw: &str, sha512: Option<A>,
) -> Result<Vec<ParsedOtpConfig<A>>, CryptoError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_OTP_INPUT_BYTES {
        return Err(CryptoError::InvalidTotpSecret);
    }
    // Split on CR (`\r`), LF (`\n`), and CRLF (`\r\n`) uniformly (`F578`) so standalone CR
    // separators in Apple CSV / CXF never collapse two Base32 seeds into one corrupted key!
    let lines: Vec<&str> = trimmed
        .split(['\n', '\r'])
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return Err(CryptoError::InvalidTotpSecret);
    }
    if let [only] = lines.as_slice() {
        return parse_lossless_single_line(only, sha512);
    }
    let mut out = Vec::with_capacity(lines.len());
    for line in lines {
        out.extend(parse_lossless_single_line(line, sha512)?);
    }
    if out.is_empty() {
        Err(CryptoError::InvalidTotpSecret)
    } else {
        Ok(out)
    }
}

/// Parses a single unambiguous OTP configuration for interactive scan / clipboard / paste import
/// (aligned with 1Password / Bitwarden):
/// - Accepts ONLY a standalone `otpauth://totp/...` URI, a single-entry `otpauth-migration://...`
///   URI (optionally wrapped in one matched pair of quotes or brackets such as `<...>` or `"..."`),
///   or a raw RFC 4648 Base32 secret.
/// - Refuses surrounding prose, multi-entry migration payloads, multi-line seeds, whitespace-split
///   URIs, and conflicting repeated parameters instead of heuristically guessing.
pub fn parse_single_otp_import(raw: &str) -> Result<ParsedOtpConfig, CryptoError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_OTP_INPUT_BYTES {
        return Err(CryptoError::InvalidTotpSecret);
    }
    // Unwrap at most one matched pair of outer delimiters (e.g. `<otpauth://...>` or `"..."`).
    let unwrapped = match [('<', '>'), ('"', '"'), ('\'', '\''), ('(', ')'), ('[', ']')]
        .into_iter()
        .find_map(|(open, close)| trimmed.strip_prefix(open).and_then(|s| s.strip_suffix(close)))
    {
        Some(inner) => inner.trim(),
        None => trimmed,
    };
    if unwrapped.is_empty() {
        return Err(CryptoError::InvalidTotpSecret);
    }
    let mut entries = parse_otp_inputs_lossless(unwrapped)?;
    if entries.len() == 1 {
        entries.pop().ok_or(CryptoError::InvalidTotpSecret)
    } else {
        Err(CryptoError::InvalidTotpSecret)
    }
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
    if is_standalone_scheme(trimmed, "otpauth://") {
        return parse_otpauth_uri(trimmed);
    }
    if is_standalone_scheme(trimmed, "otpauth-migration://") {
        return parse_google_migration_uri(trimmed);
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
        period: effective_period,
    })
}

#[cfg(test)]
mod lossless_repeat_tests {
    use super::*;

    #[test]
    fn exchange_uses_lossless_inputs_and_allows_sha512_only_for_export() {
        let raw = "JBSWY3DPEHPK3PXP\r\notpauth://totp/a?secret=JBSW+Y3DP+EHPK+3PXP&algorithm=SHA512";
        assert!(parse_otp_inputs_lossless(raw).is_err());
        assert!(parse_otp_input(raw.split_once('\n').unwrap().1).is_err());
        let entries = parse_otp_inputs_for_exchange(raw).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].algorithm, ExchangeOtpAlgorithm::Sha512);
        assert_eq!(*entries[0].secret, *entries[1].secret);
        assert!(parse_otp_inputs_for_exchange(&raw.replace('+', "%2B")).is_err());
        assert!(parse_otp_inputs_for_exchange(&format!("{raw}\ninvalid!")).is_err());
    }

    #[test]
    fn lossless_parsing_refuses_conflicting_repeated_parameters() {
        for uri in [
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&secret=KRUGS4ZANFZSAYJA",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=6&digits=8",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=30&period=60",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&algorithm=SHA256",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&issuer=A&issuer=B",
            // The issuer is text to keep exactly, so a different letter case is a different value.
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&issuer=Acme&issuer=ACME",
            // A second seed hidden behind a percent-escaped parameter name.
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&%73ecret=KRUGS4ZANFZSAYJA",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=6&%64igits=8",
            // A parameter with no `=` is an empty value to readers that keep it.
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=8&digits",
        ] {
            assert!(parse_otp_inputs_lossless(uri).is_err(), "{uri}");
            // Everyday code generation keeps its long-standing last-value behaviour.
            assert!(parse_otp_input(uri).is_ok(), "{uri}");
        }
        // The same value twice is not a conflict.
        let same = "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&secret=jbswy3dpehpk3pxp&digits=6&digits=6";
        assert_eq!(parse_otp_inputs_lossless(same).map(|v| v.len()), Ok(1));
        let same_alg = "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=sha256&algorithm=SHA256";
        assert_eq!(parse_otp_inputs_lossless(same_alg).map(|v| v.len()), Ok(1));
        // A second payload behind an escaped name, or an empty one, makes a migration link
        // ambiguous too. The single-payload form stays readable.
        let payload = "CiQKCkhlbGxvId6tvu8SBWFsaWNlGgdFeGFtcGxlIAEoATACEAEYASAA";
        assert!(parse_otp_inputs_lossless(&format!("otpauth-migration://offline?data={payload}")).is_ok());
        for query in [
            format!("data={payload}&%64ata={payload}"),
            format!("data={payload}&data="),
            format!("data={payload}&data"),
        ] {
            let uri = format!("otpauth-migration://offline?{query}");
            assert!(parse_otp_inputs_lossless(&uri).is_err(), "{uri}");
        }
        // Everyday code generation is not the lossless reader: it goes on taking the last
        // `data`, as it did before imports learned to refuse ambiguous links.
        let two = format!("otpauth-migration://offline?data=AAAA&data={payload}");
        assert!(parse_otp_input(&two).is_ok());
        assert!(parse_otp_inputs_lossless(&two).is_err());
        // One conflicting line fails the whole multi-line input, so nothing is dropped silently.
        let multi = "JBSWY3DPEHPK3PXP\notpauth://totp/a?secret=JBSWY3DPEHPK3PXP&secret=KRUGS4ZANFZSAYJA";
        assert!(parse_otp_inputs_lossless(multi).is_err());
    }

    #[test]
    fn single_otp_import_accepts_only_standalone_uri_or_seed() {
        let valid_uri = "otpauth://totp/Acme:bob?secret=JBSWY3DPEHPK3PXP&issuer=Acme&digits=8&period=60";
        let single_mig = "otpauth-migration://offline?data=CiQKCkhlbGxvId6tvu8SBWFsaWNlGgdFeGFtcGxlIAEoATACEAEYASAA";
        let two_mig_entries =
            "otpauth-migration://offline?data=ChEKCjEyMzQ1Njc4OTASAWEwAgoRCgpBQkNERUZHSElKEgFiMAI=";

        // Standalone single URI, optionally wrapped in matched quotes/brackets, raw Base32 seed,
        // and single-account migration URI succeed.
        let p_uri = parse_single_otp_import(valid_uri).unwrap();
        assert_eq!((p_uri.secret.as_str(), p_uri.digits, p_uri.period), ("JBSWY3DPEHPK3PXP", 8, 60));
        let p_angle = parse_single_otp_import(&format!("  <{valid_uri}>  ")).unwrap();
        assert_eq!(p_angle.secret.as_str(), "JBSWY3DPEHPK3PXP");
        let p_quoted = parse_single_otp_import(&format!("\"{valid_uri}\"")).unwrap();
        assert_eq!(p_quoted.secret.as_str(), "JBSWY3DPEHPK3PXP");
        let p_seed = parse_single_otp_import("  jbsw y3dp ehpk 3pxp  ").unwrap();
        assert_eq!(p_seed.secret.as_str(), "JBSWY3DPEHPK3PXP");
        assert!(parse_single_otp_import(single_mig).is_ok());

        // Surrounding prose, whitespace-split URIs, ambiguous/conflicting params, and multi-entry
        // inputs are all strictly rejected.
        for bad in [
            format!("2FA link: {valid_uri}"),
            format!("验证码链接：{valid_uri}"),
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&secret=KRUGS4ZANFZSAYJA".to_string(),
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&issuer=Acme Inc&digits=8".to_string(),
            "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP& digits=8".to_string(),
            "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&issuer= Acme".to_string(),
            "otpauth-migration://offline?data=ChEKCjEyMzQ1Njc4OTASAWEwAg==&data=ChEKCkFCQ0RFRkdISUoSAWIwAg==".to_string(),
            two_mig_entries.to_string(),
            "JBSWY3DPEHPK3PXP\nKRUGS4ZANFZSAYJA".to_string(),
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP\tGEZDGNBVGY3TQOJQ".to_string(),
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP\tGEZDGNBV GY3TQOJQ".to_string(),
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP and otpauth://totp/b?secret=KRUGS4ZANFZSAYJA".to_string(),
        ] {
            assert!(parse_single_otp_import(&bad).is_err(), "MUST reject non-standalone/ambiguous input: {bad}");
        }
    }
}
