//! The signed file that names the newest release and its installers.
//!
//! `{"payload": "<JSON text>", "p256": "<hex>", "mldsa65": "<hex>"}`. Both signatures cover the
//! payload text exactly as received, and nothing inside it is read before they verify.
//! `scripts/release.mjs` writes the payload.

use keyfold_crypto::{DualPublicKey, DualSignature, verify_dual};
use keyfold_migration::json::{JsonValue, jstr, obj, parse_json};

use crate::{MAX_MANIFEST_BYTES, UNTRUSTED, Version, unhex};

pub(crate) const CONTEXT: &[u8] = b"keyfold/update-manifest/v1";
const FORMAT: i64 = 1;

/// The public half of the release key. `scripts/release.mjs keygen` writes this file.
const PUBLIC_KEYS: &str = include_str!("../public-keys.json");

/// A newer release that this build may install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub version: String,
    pub notes_url: String,
    pub url: String,
    /// Lowercase hexadecimal.
    pub sha256: String,
    pub size: u64,
}

impl Offer {
    #[must_use]
    pub fn to_json(&self) -> String {
        obj(vec![
            ("version", jstr(&self.version)),
            ("notesUrl", jstr(&self.notes_url)),
            ("url", jstr(&self.url)),
            ("sha256", jstr(&self.sha256)),
            ("size", JsonValue::Int(i64::try_from(self.size).unwrap_or(i64::MAX))),
        ])
        .to_json_string()
    }
}

/// Reads a manifest and returns the release to offer. `Ok(None)` when this build is up to date or
/// the release has no installer for `target`.
pub fn check(current: &str, target: &str, manifest: &[u8]) -> Result<Option<Offer>, &'static str> {
    check_signed_by(&trusted_keys().ok_or(UNTRUSTED)?, current, target, manifest)
}

pub(crate) fn trusted_keys() -> Option<DualPublicKey> {
    let keys = parse_json(PUBLIC_KEYS)?;
    Some(DualPublicKey { p256_sec1: unhex(keys.get_str("p256")?)?, mldsa65: unhex(keys.get_str("mldsa65")?)? })
}

pub(crate) fn check_signed_by(
    keys: &DualPublicKey, current: &str, target: &str, manifest: &[u8],
) -> Result<Option<Offer>, &'static str> {
    let release = open(keys, manifest).ok_or(UNTRUSTED)?;
    let version = release.get_str("version").ok_or(UNTRUSTED)?;
    let candidate = Version::parse(version).ok_or(UNTRUSTED)?;
    if !Version::parse(current).is_some_and(|current| current.accepts(&candidate)) {
        return Ok(None);
    }
    let Some(asset) = release.get("assets").and_then(|assets| assets.get(target)) else {
        return Ok(None);
    };
    offer(version, &release, asset).ok_or(UNTRUSTED).map(Some)
}

fn open(keys: &DualPublicKey, manifest: &[u8]) -> Option<JsonValue> {
    if manifest.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    let envelope = parse_json(std::str::from_utf8(manifest).ok()?)?;
    let payload = envelope.get_str("payload")?;
    let signature = DualSignature {
        p256_raw: unhex(envelope.get_str("p256")?)?.try_into().ok()?,
        mldsa65: unhex(envelope.get_str("mldsa65")?)?,
    };
    verify_dual(keys, CONTEXT, payload.as_bytes(), &signature).ok()?;
    parse_json(payload).filter(|release| release.get_i64("format") == Some(FORMAT))
}

fn offer(version: &str, release: &JsonValue, asset: &JsonValue) -> Option<Offer> {
    let https = |value: &JsonValue, key: &str| {
        value.get_str(key).filter(|url| url.starts_with("https://") && url.bytes().all(|b| b.is_ascii_graphic())).map(str::to_owned)
    };
    Some(Offer {
        version: version.to_owned(),
        notes_url: https(release, "notesUrl")?,
        url: https(asset, "url")?,
        sha256: asset.get_str("sha256").filter(|hash| unhex(hash).is_some_and(|raw| raw.len() == 32))?.to_owned(),
        size: asset.get_i64("size").and_then(|size| u64::try_from(size).ok()).filter(|size| *size > 0)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::SigningKeys;
    use crate::target::{ANDROID, SYNOLOGY_ARMV8, WINDOWS_X64};

    fn keys(byte: &str) -> SigningKeys {
        SigningKeys::from_seed_hex(&byte.repeat(32)).unwrap()
    }

    fn payload(version: &str) -> String {
        format!(
            r#"{{"format":1,"version":"{version}","notesUrl":"https://example.test/notes","assets":{{"windows-x64":{{"url":"https://example.test/Keyfold.exe","sha256":"{}","size":12}}}}}}"#,
            "ab".repeat(32)
        )
    }

    fn read(current: &str, target: &str, manifest: &str) -> Result<Option<Offer>, &'static str> {
        check_signed_by(&keys("11").public(), current, target, manifest.as_bytes())
    }

    fn signed(payload: &str) -> String {
        keys("11").sign(payload).unwrap()
    }

    #[test]
    fn a_newer_release_is_offered_once_it_verifies() {
        let manifest = signed(&payload("0.2.0"));
        let offer = read("0.1.0", WINDOWS_X64, &manifest).unwrap().unwrap();
        assert_eq!(offer, Offer {
            version: "0.2.0".into(),
            notes_url: "https://example.test/notes".into(),
            url: "https://example.test/Keyfold.exe".into(),
            sha256: "ab".repeat(32),
            size: 12,
        });
        assert_eq!(parse_json(&offer.to_json()).unwrap().get_i64("size"), Some(12));
        assert_eq!(read("0.2.0", WINDOWS_X64, &manifest), Ok(None), "already installed");
        assert_eq!(read("0.3.0", WINDOWS_X64, &manifest), Ok(None), "never goes back");
        assert_eq!(read("0.1.0", ANDROID, &manifest), Ok(None), "nothing for this platform");
        assert_eq!(read("0.1.0-dev", WINDOWS_X64, &manifest), Ok(None), "not a released build");
    }

    #[test]
    fn a_preview_is_only_offered_to_previews() {
        let manifest = signed(&payload("0.2.0-beta.1"));
        assert_eq!(read("0.1.0", WINDOWS_X64, &manifest), Ok(None));
        assert!(read("0.1.0-beta.9", WINDOWS_X64, &manifest).unwrap().is_some());
    }

    #[test]
    fn altered_or_foreign_manifests_are_refused() {
        let good = signed(&payload("0.2.0"));
        let other = keys("22").sign(&payload("0.2.0")).unwrap();
        // Each signature alone is not enough.
        let part = |from: &str, key: &str| parse_json(from).unwrap().get_str(key).unwrap().to_owned();
        let mixed = |p256: &str, mldsa65: &str| {
            obj(vec![
                ("payload", jstr(payload("0.2.0"))),
                ("p256", jstr(part(p256, "p256"))),
                ("mldsa65", jstr(part(mldsa65, "mldsa65"))),
            ])
            .to_json_string()
        };
        assert!(read("0.1.0", WINDOWS_X64, &mixed(&good, &good)).unwrap().is_some());
        for bad in [
            other.clone(),
            mixed(&good, &other),
            mixed(&other, &good),
            good.replace("0.2.0", "0.9.0"),
            good.replace("Keyfold.exe", "Another.exe"),
            good.replace("\"p256\"", "\"p384\""),
            payload("0.2.0"),
            String::new(),
            format!("{good}{}", " ".repeat(MAX_MANIFEST_BYTES)),
        ] {
            assert_eq!(read("0.1.0", WINDOWS_X64, &bad), Err(UNTRUSTED));
        }
    }

    #[test]
    fn signed_but_unusable_details_are_refused() {
        let good = payload("0.2.0");
        for (from, to) in [
            (r#""format":1"#, r#""format":2"#),
            ("0.2.0", "latest"),
            ("https://example.test/Keyfold.exe", "http://example.test/Keyfold.exe"),
            ("https://example.test/Keyfold.exe", "https://example.test/Key fold.exe"),
            ("https://example.test/notes", "javascript:alert(1)"),
            ("abab", "ABAB"),
            ("abab", "ab"),
            (r#""size":12"#, r#""size":0"#),
            (r#""size":12"#, r#""size":-1"#),
        ] {
            let changed = good.replacen(from, to, 1);
            assert_ne!(changed, good);
            assert_eq!(read("0.1.0", WINDOWS_X64, &signed(&changed)), Err(UNTRUSTED), "{to}");
        }
    }

    #[test]
    fn the_built_in_keys_are_complete() {
        let keys = trusted_keys().unwrap();
        assert_eq!((keys.p256_sec1.len(), keys.mldsa65.len()), (65, 1952));
        assert_eq!(check("0.1.0", SYNOLOGY_ARMV8, signed(&payload("0.2.0")).as_bytes()), Err(UNTRUSTED));
    }
}
