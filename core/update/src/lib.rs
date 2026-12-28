#![forbid(unsafe_code)]
//! Rules for updating an installed client: which release may replace this build, whether the
//! release information can be trusted, and whether a downloaded installer is intact.
//!
//! Clients only fetch files, show the result and hand a checked installer to the system.
//! An error is the locale key of the text to show.

pub mod manifest;
pub mod signing;
pub mod version;

use std::fs::File;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

pub use manifest::{Offer, check};
pub use version::Version;

/// Names of the installers listed in a manifest.
pub mod target {
    pub const WINDOWS_X64: &str = "windows-x64";
    pub const MACOS_ARM64: &str = "macos-arm64";
    pub const ANDROID: &str = "android";
    pub const SYNOLOGY_X86_64: &str = "synology-x86_64";
    pub const SYNOLOGY_ARMV8: &str = "synology-armv8";
}

/// The release information is missing, altered or in an unknown format.
pub const UNTRUSTED: &str = "update.errorUntrusted";
/// The downloaded installer is not the file named in the manifest.
pub const DAMAGED: &str = "update.errorDamaged";

const SITE: &str = "https://1password-byebye.github.io/keyfold/update/";
/// Enough for the signatures and a few hundred installers. Clients stop reading here.
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
const CHECK_INTERVAL_SECS: u64 = 24 * 60 * 60;

/// Where to look for a newer release. `None` for builds that did not come from a release: they
/// never update themselves.
#[must_use]
pub fn manifest_url(current: &str) -> Option<String> {
    let channel = if Version::parse(current)?.is_preview() { "preview" } else { "stable" };
    Some(format!("{SITE}{channel}.json"))
}

/// Automatic checks run once a day. A clock that was set back counts as due, so one wrong date
/// cannot stop them for years.
#[must_use]
pub fn check_due(last_checked_unix: u64, now_unix: u64) -> bool {
    now_unix.checked_sub(last_checked_unix).is_none_or(|passed| passed >= CHECK_INTERVAL_SECS)
}

/// Compares a finished download with the size and SHA-256 from the signed manifest.
pub fn verify_file(path: &Path, sha256: &str, size: u64) -> Result<(), &'static str> {
    let (actual_hash, actual_size) = file_digest(path).map_err(|_| DAMAGED)?;
    if actual_size == size && hex(&actual_hash) == sha256 { Ok(()) } else { Err(DAMAGED) }
}

fn file_digest(path: &Path) -> std::io::Result<([u8; 32], u64)> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut size = 0u64;
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let read = file.read(&mut chunk)?;
        if read == 0 {
            return Ok((hash.finalize().into(), size));
        }
        hash.update(chunk.get(..read).unwrap_or_default());
        size = size.saturating_add(read as u64);
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// Lowercase hexadecimal only, so every value has a single spelling.
pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    let digit = |b: &u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs.iter().map(|[high, low]| Some(digit(high)? << 4 | digit(low)?)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_released_builds_have_a_channel() {
        assert_eq!(
            manifest_url("0.1.0-beta.3").as_deref(),
            Some("https://1password-byebye.github.io/keyfold/update/preview.json")
        );
        assert_eq!(
            manifest_url("1.0.0").as_deref(),
            Some("https://1password-byebye.github.io/keyfold/update/stable.json")
        );
        assert_eq!(manifest_url("0.1.0-dev"), None);
        assert_eq!(manifest_url(""), None);
    }

    #[test]
    fn automatic_checks_run_once_a_day() {
        let day = CHECK_INTERVAL_SECS;
        assert!(check_due(0, 1_800_000_000));
        assert!(!check_due(1_800_000_000, 1_800_000_000 + day - 1));
        assert!(check_due(1_800_000_000, 1_800_000_000 + day));
        assert!(check_due(1_800_000_000, 1_700_000_000), "the clock was set back");
    }

    #[test]
    fn a_download_must_match_in_size_and_content() {
        let path = std::env::temp_dir().join(format!("keyfold-update-{}", std::process::id()));
        let content = vec![7u8; 200_000];
        let hash = hex(&keyfold_crypto::sha256_bytes(&content));
        assert!(std::fs::write(&path, &content).is_ok());
        assert_eq!(verify_file(&path, &hash, 200_000), Ok(()));
        assert_eq!(verify_file(&path, &hash, 200_001), Err(DAMAGED));
        assert_eq!(verify_file(&path, &hash.to_uppercase(), 200_000), Err(DAMAGED));
        assert!(std::fs::write(&path, [&content[1..], &[8]].concat()).is_ok());
        assert_eq!(verify_file(&path, &hash, 200_000), Err(DAMAGED));
        assert!(std::fs::remove_file(&path).is_ok());
        assert_eq!(verify_file(&path, &hash, 200_000), Err(DAMAGED));
    }

    #[test]
    fn hex_has_one_spelling() {
        assert_eq!(unhex("00ff10").as_deref(), Some(&[0u8, 255, 16][..]));
        for bad in ["0", "0g", "FF", "+1", " 1"] {
            assert_eq!(unhex(bad), None, "{bad:?}");
        }
        assert_eq!(hex(&[0, 255, 16]), "00ff10");
    }
}
