//! Strict `kfold://` Secret Reference URI parser.
//!
//! Syntax:
//! - `kfold://<vault>/<item>/<field>`
//! - `kfold://<vault>/<item>/<section>/<field>`
//!
//! Supports standard percent-encoding (e.g. `%20` for spaces) as well as literal spaces
//! when passed inside shell quotes. Rejects control characters, empty segments, and
//! path traversal-like malformed structures.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretRef {
    pub raw: String,
    pub vault: String,
    pub item: String,
    pub section: Option<String>,
    pub field: String,
}

impl SecretRef {
    pub fn parse(input: &str) -> Result<Self, &'static str> {
        let trimmed = input.trim();
        let Some(rest) = trimmed.strip_prefix("kfold://") else {
            return Err("invalid_reference_scheme");
        };
        if rest.is_empty() || rest.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("invalid_reference_chars");
        }
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() != 3 && parts.len() != 4 {
            return Err("invalid_reference_segments");
        }

        let vault = percent_decode(parts.first().copied().unwrap_or(""))?;
        let item = percent_decode(parts.get(1).copied().unwrap_or(""))?;
        let (section, field) = if parts.len() == 3 {
            (None, percent_decode(parts.get(2).copied().unwrap_or(""))?)
        } else {
            let sec = percent_decode(parts.get(2).copied().unwrap_or(""))?;
            let fld = percent_decode(parts.get(3).copied().unwrap_or(""))?;
            if sec.is_empty() {
                return Err("empty_reference_segment");
            }
            (Some(sec), fld)
        };

        if vault.is_empty() || item.is_empty() || field.is_empty() {
            return Err("empty_reference_segment");
        }

        Ok(Self {
            raw: trimmed.to_string(),
            vault,
            item,
            section,
            field,
        })
    }

    pub fn is_secret_ref(input: &str) -> bool {
        input.trim().starts_with("kfold://")
    }
}

fn percent_decode(segment: &str) -> Result<String, &'static str> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = *bytes.get(i).ok_or("invalid_reference_encoding")?;
        if b == b'%' {
            let hi = bytes.get(i + 1).copied().ok_or("invalid_reference_encoding")?;
            let lo = bytes.get(i + 2).copied().ok_or("invalid_reference_encoding")?;
            let val = (hex_nibble(hi)? << 4) | hex_nibble(lo)?;
            if val < 0x20 || val == 0x7f {
                return Err("invalid_reference_chars");
            }
            out.push(val);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    let decoded = String::from_utf8(out).map_err(|_| "invalid_reference_utf8")?;
    Ok(decoded.trim().to_string())
}

fn hex_nibble(b: u8) -> Result<u8, &'static str> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid_reference_encoding"),
    }
}

/// Extracts all `{{ kfold://... }}` spans in a template string as `(start, end, normalized_ref)`.
pub fn find_template_refs(template: &str) -> Result<Vec<(usize, usize, SecretRef)>, &'static str> {
    let mut found = Vec::new();
    let bytes = template.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        let Some(tail) = template.get(pos..) else {
            break;
        };
        let Some(rel_start) = tail.find("{{") else {
            break;
        };
        let abs_start = pos + rel_start;
        let inner_start = abs_start + 2;
        let Some(after_open) = template.get(inner_start..) else {
            return Err("unclosed_template_tag");
        };
        let Some(rel_end) = after_open.find("}}") else {
            return Err("unclosed_template_tag");
        };
        let inner = after_open
            .get(..rel_end)
            .ok_or("invalid_template_bounds")?
            .trim();
        let abs_end = inner_start + rel_end + 2;
        if inner.starts_with("kfold://") {
            let parsed = SecretRef::parse(inner)?;
            found.push((abs_start, abs_end, parsed));
        }
        pos = abs_end;
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_three_and_four_segment_uris_with_percent_encoding() {
        let r3 = SecretRef::parse("kfold://Agent-Dev/Stripe%20Test/secret_key");
        assert_eq!(
            r3,
            Ok(SecretRef {
                raw: "kfold://Agent-Dev/Stripe%20Test/secret_key".to_string(),
                vault: "Agent-Dev".to_string(),
                item: "Stripe Test".to_string(),
                section: None,
                field: "secret_key".to_string(),
            })
        );

        let r4 = SecretRef::parse("kfold://Work/Prod DB/Credentials/API Token");
        assert_eq!(
            r4,
            Ok(SecretRef {
                raw: "kfold://Work/Prod DB/Credentials/API Token".to_string(),
                vault: "Work".to_string(),
                item: "Prod DB".to_string(),
                section: Some("Credentials".to_string()),
                field: "API Token".to_string(),
            })
        );
    }

    #[test]
    fn rejects_malformed_uris() {
        assert!(SecretRef::parse("op://Work/Item/password").is_err());
        assert!(SecretRef::parse("kfold://Work/Item").is_err());
        assert!(SecretRef::parse("kfold://Work//password").is_err());
        assert!(SecretRef::parse("kfold://Work/Item/Sec/Field/Extra").is_err());
        assert!(SecretRef::parse("kfold://Work/Item/bad%00ctrl").is_err());
    }

    #[test]
    fn finds_template_references() {
        let tpl = "key={{ kfold://Dev/OpenAI/secret_key }}\nother={{ not_kf }}\ndsn={{kfold://Dev/PG/dsn}}";
        let refs = find_template_refs(tpl);
        assert!(refs.is_ok());
        if let Ok(list) = refs {
            assert_eq!(list.len(), 2);
            assert_eq!(list.first().map(|x| x.2.item.as_str()), Some("OpenAI"));
            assert_eq!(list.get(1).map(|x| x.2.field.as_str()), Some("dsn"));
        }
    }
}
