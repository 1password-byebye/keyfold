//! Check the authenticated business payload before handing it to a lossy
//! platform decoder. Unversioned Keyfold records are the original v1 schema.
use crate::json::{JsonValue, parse_json};

const COMMON: &[&str] = &[
    "schemaVersion", "minWriterVersion", "recordType", "id", "notes", "isDeleted",
    "updatedAtMs", "revisionIDBase64", "objectIDHex", "authorDeviceName", "keyGeneration",
];
const VAULT: &[&str] = &["name", "icon", "color", "isDefault", "createdAtMs"];
const ITEM: &[&str] = &[
    "vaultId", "deletedAtMs", "isPermanentlyDeleted", "isArchived", "archivedAtMs",
    "itemKind", "title", "domains", "username", "password", "devMeta", "isFavorite",
    "sections", "passkeys", "lastUsedAtMs", "dualSignatureVerified",
];

pub const VERSION: i64 = 1;

pub fn supported(bytes: &[u8]) -> bool {
    let Some(JsonValue::Object(fields)) = std::str::from_utf8(bytes).ok().and_then(parse_json) else {
        return false;
    };
    let version = fields.get("schemaVersion");
    let writer = fields.get("minWriterVersion");
    if !matches!((version, writer), (None, None) |
        (Some(JsonValue::Int(VERSION)), Some(JsonValue::Int(VERSION)))) {
        return false;
    }
    let specific = match fields.get("recordType").and_then(JsonValue::as_str) {
        Some("vault") => VAULT,
        Some("item") => {
            if let Some(kind) = fields.get("itemKind")
                && !matches!(kind.as_str(), Some("login" | "database" | "apiCredential" | "server" | "secureNote"))
            {
                return false;
            }
            ITEM
        }
        _ => return false,
    };
    fields.keys().all(|key| COMMON.contains(&key.as_str()) || specific.contains(&key.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_legacy_and_v1_but_never_drops_unknown_top_level_fields() {
        for (kind, keys) in [("item", ITEM), ("vault", VAULT)] {
            let legacy = format!(r#"{{"recordType":"{kind}"}}"#);
            assert!(supported(legacy.as_bytes()));
            for field in COMMON.iter().chain(keys) {
                if matches!(*field, "recordType" | "schemaVersion" | "minWriterVersion") {
                    continue;
                }
                let v1 = format!(r#"{{"recordType":"{kind}","schemaVersion":1,"minWriterVersion":1,"{field}":"login"}}"#);
                assert!(supported(v1.as_bytes()), "{field}");
            }
            for extra in [r#""schemaVersion":2,"minWriterVersion":1"#, r#""schemaVersion":1,"minWriterVersion":2"#,
                          r#""schemaVersion":1"#, r#""minWriterVersion":1"#, r#""futureLabel":"new""#, r#""itemKind":"unknown""#] {
                let future = format!(r#"{{"recordType":"{kind}",{extra}}}"#);
                assert!(!supported(future.as_bytes()));
            }
        }
    }
}
