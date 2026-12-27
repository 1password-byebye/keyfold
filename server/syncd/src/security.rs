//! Cryptographic helpers, OS CSPRNG, constant-time checks, private file modes,
//! sliding-window rate limiting, and strict escaping for `keyfold-syncd`.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Maximum unique IPs tracked in the rate-limiter table to bound memory usage.
const MAX_TRACKED_IPS: usize = 4096;

/// Auth brute-force limits: 10 failed auth attempts within 60s -> 120s cooldown.
const AUTH_WINDOW: Duration = Duration::from_secs(60);
const AUTH_MAX_FAILURES: u32 = 10;
const AUTH_COOLDOWN: Duration = Duration::from_secs(120);

/// Enrollment endpoint rate limit: 15 requests per 60s per IP.
const ENROLL_WINDOW: Duration = Duration::from_secs(60);
const ENROLL_MAX_REQUESTS: u32 = 15;

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Reads cryptographically secure random bytes from the OS CSPRNG (`/dev/urandom`).
pub fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut buf = [0u8; N];
    let mut f = File::open("/dev/urandom")?;
    f.read_exact(&mut buf)?;
    Ok(buf)
}

pub fn random_hex<const N: usize>() -> io::Result<String> {
    let bytes = random_bytes::<N>()?;
    Ok(bytes_to_hex(&bytes))
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    bytes_to_hex(&sha256_bytes(data))
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn hex_to_bytes32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let raw = hex.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = from_hex_nibble(*raw.get(i * 2)?)?;
        let lo = from_hex_nibble(*raw.get(i * 2 + 1)?)?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn from_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    bool::from(a.ct_eq(b))
}

pub fn ct_eq_str(a: &str, b: &str) -> bool {
    let da = sha256_bytes(a.as_bytes());
    let db = sha256_bytes(b.as_bytes());
    ct_eq_32(&da, &db)
}

/// The secret file holds either the secret itself or `sha256:<hex>` for a password that somebody
/// chose. The same form works in `KEYFOLD_ADMIN_SECRET`.
pub fn admin_secret_digest(stored: &str) -> Option<[u8; 32]> {
    match stored.strip_prefix("sha256:") {
        Some(hex) => hex_to_bytes32(hex),
        None => Some(sha256_bytes(stored.as_bytes())),
    }
}

pub fn enforce_private_dir_mode(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

pub fn enforce_private_file_mode(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

pub fn is_valid_space_id(space: &str) -> bool {
    let Some(hex) = space.strip_prefix("sp_") else {
        return false;
    };
    hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn space_id_to_vault_id(space: &str) -> Option<[u8; 16]> {
    let hex = space.strip_prefix("sp_")?;
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    let raw = hex.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = from_hex_nibble(*raw.get(i * 2)?)?;
        let lo = from_hex_nibble(*raw.get(i * 2 + 1)?)?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

/// Validates canonical encrypted `KFR1` envelope structure AND binds header `vault_id`
/// strictly to the target anonymous space (`sp_<32hex>`) without ever touching decryption keys.
pub fn validate_kfr1_for_space(
    body: &[u8],
    space: &str,
    max_bytes: usize,
) -> Result<(), &'static str> {
    let Some(expected_vid) = space_id_to_vault_id(space) else {
        return Err("invalid_space_id");
    };
    if body.len() < 107 || body.len() > max_bytes {
        return Err("plaintext_or_invalid_envelope_rejected");
    }
    if body.get(0..4) != Some(b"KFR1") || body.get(4) != Some(&1u8) {
        return Err("plaintext_or_invalid_envelope_rejected");
    }
    if !matches!(body.get(5), Some(1..=3)) {
        return Err("plaintext_or_invalid_envelope_rejected");
    }
    if body.get(6..22) != Some(expected_vid.as_slice()) {
        return Err("vault_space_mismatch");
    }
    let gen_bytes: [u8; 4] = body
        .get(22..26)
        .and_then(|s| s.try_into().ok())
        .ok_or("plaintext_or_invalid_envelope_rejected")?;
    if u32::from_be_bytes(gen_bytes) == 0 {
        return Err("plaintext_or_invalid_envelope_rejected");
    }
    let parent_count = usize::from(*body.get(58).ok_or("plaintext_or_invalid_envelope_rejected")?);
    if parent_count > 2 {
        return Err("plaintext_or_invalid_envelope_rejected");
    }
    if parent_count == 2 && body.get(59..91) == body.get(91..123) {
        return Err("plaintext_or_invalid_envelope_rejected");
    }
    let ct_len_offset = 59usize
        .saturating_add(parent_count.saturating_mul(32))
        .saturating_add(16)
        .saturating_add(12);
    let ct_len_bytes: [u8; 4] = body
        .get(ct_len_offset..ct_len_offset.saturating_add(4))
        .and_then(|s| s.try_into().ok())
        .ok_or("plaintext_or_invalid_envelope_rejected")?;
    let ct_len = usize::try_from(u32::from_be_bytes(ct_len_bytes))
        .map_err(|_| "plaintext_or_invalid_envelope_rejected")?;
    if ct_len < 16 {
        return Err("plaintext_or_invalid_envelope_rejected");
    }
    let expected_total = ct_len_offset
        .saturating_add(4)
        .saturating_add(ct_len);
    if expected_total != body.len() {
        return Err("plaintext_or_invalid_envelope_rejected");
    }
    Ok(())
}

/// Validates canonical 115-byte `KFW1` root-wrap envelope AND binds `vault_id` to `space`.
pub fn validate_kfw1_for_space(body: &[u8], space: &str) -> Result<(), &'static str> {
    let Some(expected_vid) = space_id_to_vault_id(space) else {
        return Err("invalid_space_id");
    };
    if body.len() != 115 || body.get(0..4) != Some(b"KFW1") || body.get(4) != Some(&1u8) {
        return Err("invalid_root_wrap");
    }
    if body.get(5..21) != Some(expected_vid.as_slice()) {
        return Err("vault_space_mismatch");
    }
    let gen_bytes: [u8; 4] = body
        .get(21..25)
        .and_then(|s| s.try_into().ok())
        .ok_or("invalid_root_wrap")?;
    if u32::from_be_bytes(gen_bytes) == 0 {
        return Err("invalid_root_wrap");
    }
    let ct_len_bytes: [u8; 2] = body
        .get(65..67)
        .and_then(|s| s.try_into().ok())
        .ok_or("invalid_root_wrap")?;
    if u16::from_be_bytes(ct_len_bytes) != 48 {
        return Err("invalid_root_wrap");
    }
    Ok(())
}

/// Canonical space object inventory digest (`SHA-256` of sorted lowercase object IDs separated by `\n`).
/// Identical across Apple, Android, Windows, and `keyfold-syncd`.
pub fn compute_objects_digest(sorted_ids: &[String]) -> String {
    let mut hasher = Sha256::new();
    for id in sorted_ids {
        hasher.update(id.as_bytes());
        hasher.update(b"\n");
    }
    let digest: [u8; 32] = hasher.finalize().into();
    bytes_to_hex(&digest)
}

pub fn is_valid_object_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_valid_device_id(id: &str) -> bool {
    let Some(hex) = id.strip_prefix("dev_") else {
        return false;
    };
    hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn short_id(raw: &str) -> String {
    match (raw.get(0..10), raw.get(raw.len().saturating_sub(4)..)) {
        (Some(a), Some(b)) if raw.len() > 16 => format!("{a}…{b}"),
        _ => raw.to_string(),
    }
}

/// Sanitizes human-readable device labels / fingerprints against control chars & log injection.
pub fn sanitize_label(input: &str, max_chars: usize) -> String {
    input
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect()
}

pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str(r#"\""#),
            '\\' => out.push_str(r#"\\"#),
            '\n' => out.push_str(r#"\n"#),
            '\r' => out.push_str(r#"\r"#),
            '\t' => out.push_str(r#"\t"#),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

pub fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                // Carrier-grade NAT / Tailscale 100.64.0.0/10
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || ((v6.segments()[0] & 0xfe00) == 0xfc00) // ULA fc00::/7
                || ((v6.segments()[0] & 0xffc0) == 0xfe80) // link-local fe80::/10
        }
    }
}

/// Parses a bounded flat JSON string-to-string object (`{"k":"v",...}`) safely without panics.
pub fn parse_flat_json_object(raw: &[u8]) -> Option<HashMap<String, String>> {
    if raw.len() > 8192 {
        return None;
    }
    let s = std::str::from_utf8(raw).ok()?.trim();
    let inner = s.strip_prefix('{')?.strip_suffix('}')?.trim();
    let mut map = HashMap::new();
    if inner.is_empty() {
        return Some(map);
    }
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        let (key, next_i) = parse_json_string(inner, i)?;
        i = next_i;
        while i < bytes.len() && bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        if bytes.get(i) != Some(&b':') {
            return None;
        }
        i += 1;
        while i < bytes.len() && bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        let (val, next_i) = parse_json_string(inner, i)?;
        i = next_i;
        map.insert(key, val);
        while i < bytes.len() && bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        if i < bytes.len() {
            if bytes.get(i) != Some(&b',') {
                return None;
            }
            i += 1;
        }
    }
    Some(map)
}

fn parse_json_string(src: &str, start: usize) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        let b = *bytes.get(i)?;
        if b == b'"' {
            return Some((out, i + 1));
        }
        if b == b'\\' {
            i += 1;
            let esc = *bytes.get(i)?;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                _ => return None,
            }
            i += 1;
        } else {
            let tail = src.get(i..)?;
            let ch = tail.chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
}

#[derive(Debug)]
struct FailureEntry {
    window_start: Instant,
    count: u32,
    blocked_until: Option<Instant>,
}

/// Per-IP sliding-window brute-force limiter for Auth & Device Enrollment endpoints.
#[derive(Debug, Default)]
pub struct RateLimiter {
    auth_failures: Mutex<HashMap<IpAddr, FailureEntry>>,
    enroll_hits: Mutex<HashMap<IpAddr, FailureEntry>>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_auth_blocked(&self, ip: IpAddr) -> bool {
        let Ok(mut guard) = self.auth_failures.lock() else {
            return false;
        };
        let now = Instant::now();
        if let Some(entry) = guard.get_mut(&ip)
            && let Some(until) = entry.blocked_until
        {
            if now < until {
                return true;
            }
            entry.blocked_until = None;
            entry.count = 0;
            entry.window_start = now;
        }
        false
    }

    pub fn record_auth_failure(&self, ip: IpAddr) {
        let Ok(mut guard) = self.auth_failures.lock() else {
            return;
        };
        let now = Instant::now();
        if guard.len() >= MAX_TRACKED_IPS && !guard.contains_key(&ip) {
            guard.retain(|_, v| {
                now.duration_since(v.window_start) < AUTH_WINDOW
                    || v.blocked_until.is_some_and(|u| now < u)
            });
            if guard.len() >= MAX_TRACKED_IPS {
                guard.clear();
            }
        }
        let entry = guard.entry(ip).or_insert(FailureEntry {
            window_start: now,
            count: 0,
            blocked_until: None,
        });
        if now.duration_since(entry.window_start) > AUTH_WINDOW {
            entry.window_start = now;
            entry.count = 0;
        }
        entry.count = entry.count.saturating_add(1);
        if entry.count >= AUTH_MAX_FAILURES {
            entry.blocked_until = Some(now + AUTH_COOLDOWN);
        }
    }

    pub fn clear_auth_failures(&self, ip: IpAddr) {
        if let Ok(mut guard) = self.auth_failures.lock() {
            guard.remove(&ip);
        }
    }

    pub fn check_and_record_enroll(&self, ip: IpAddr) -> bool {
        let Ok(mut guard) = self.enroll_hits.lock() else {
            return true;
        };
        let now = Instant::now();
        if guard.len() >= MAX_TRACKED_IPS && !guard.contains_key(&ip) {
            guard.clear();
        }
        let entry = guard.entry(ip).or_insert(FailureEntry {
            window_start: now,
            count: 0,
            blocked_until: None,
        });
        if now.duration_since(entry.window_start) > ENROLL_WINDOW {
            entry.window_start = now;
            entry.count = 0;
        }
        entry.count = entry.count.saturating_add(1);
        entry.count <= ENROLL_MAX_REQUESTS
    }
}
