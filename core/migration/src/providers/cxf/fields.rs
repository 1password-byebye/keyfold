//! CXF value extraction helpers: credential unwrapping, `EditableField` scalars, aliases, SSH
//! keys, binary identifiers, timestamps and field-type mapping.

use crate::MigratedExtraField;
use crate::base64url_decode_flexible;
use crate::base64url_encode;
use crate::json::JsonValue;
use std::collections::BTreeMap;
use super::limits::{push_bounded_warning, truncate_warn_label};

/// Supports both standard FIDO CXF tagged dicts (`{"type": "passkey", ...}`) and
/// Swift Codable enum-wrapped dicts (`{"passkey": {"_0": {...}}}` or `{"passkey": {...}}`),
/// rejecting any non-object unwrapped payload (`F338`) AND returning any sibling keys alongside
/// `_0` so extra wrapper payloads are audited instead of silently dropped (`F625`).
#[allow(clippy::type_complexity)]
pub(super) fn unwrap_cxf_credential(
    cred: &JsonValue,
) -> Option<(String, &JsonValue, Option<&BTreeMap<String, JsonValue>>)> {
    if let Some(t) = cred.get_str("type") {
        return Some((t.to_string(), cred, None));
    }
    let map = cred.as_object()?;
    if map.len() == 1
        && let Some((k, v)) = map.iter().next()
    {
        if let Some(v_map) = v.as_object()
            && let Some(inner) = v_map.get("_0")
        {
            let extras = (v_map.len() > 1).then_some(v_map);
            return inner.as_object().map(|_| (k.clone(), inner, extras));
        }
        return v.as_object().map(|_| (k.clone(), v, None));
    }
    None
}

/// Inspects ALL compatible CXF field aliases (skipping `null` and empty strings), preserves
/// explicitly concealed values as protected `password` fields, and asks for review if
/// distinct non-empty aliases conflict (`F389`).
#[allow(clippy::too_many_arguments)]
pub(super) fn extract_plain_or_protected_aliases(
    payload: &JsonValue,
    keys: &[&str],
    protected_label: &str,
    alias_label: &str,
    on_conflict: impl FnOnce(),
    malformed_warning_tag: &str,
    title: &str,
    ungrouped_fields: &mut Vec<MigratedExtraField>,
    warnings: &mut Vec<String>,
) -> String {
    let warn_title = truncate_warn_label(title);
    let mut distinct: Vec<(String, bool)> = Vec::new();
    for key in keys {
        let raw = payload.get(key);
        if malformed_editable_value(raw) {
            push_bounded_warning(
                warnings,
                format!("unsupported_credential_skipped:{warn_title}:{malformed_warning_tag}"),
            );
            continue;
        }
        let val = extract_editable_str(raw);
        if val.is_empty() {
            continue;
        }
        let concealed = editable_needs_protection(raw);
        if let Some(ex) = distinct.iter_mut().find(|(v, _)| v == &val) {
            ex.1 |= concealed;
        } else {
            distinct.push((val, concealed));
        }
    }
    if distinct.len() > 1 {
        on_conflict();
    }
    let mut primary = String::new();
    for (idx, (val, concealed)) in distinct.into_iter().enumerate() {
        if idx == 0 && !concealed {
            primary = val;
        } else {
            ungrouped_fields.push(MigratedExtraField {
                field_type: if concealed { "password" } else { "text" }.to_string(),
                label: if concealed {
                    protected_label.to_string()
                } else {
                    alias_label.to_string()
                },
                value: val,
                region: String::new(),
                postal: String::new(),
                ..Default::default()
            });
        }
    }
    primary
}

pub(super) fn malformed_editable_metadata(field: &JsonValue) -> bool {
    malformed_text_member(field, "fieldType") || malformed_text_member(field, "label")
}

/// Explicit secret field types or malformed metadata cannot authorize plain display.
pub(super) fn editable_explicitly_concealed(val: Option<&JsonValue>) -> bool {
    if val.is_some_and(malformed_editable_metadata) {
        return true;
    }
    val.and_then(|v| v.get_str("fieldType"))
        .map(|ft| {
            matches!(
                ft.trim().to_ascii_lowercase().as_str(),
                "concealed-string" | "concealedstring" | "password" | "pin"
            )
        })
        .unwrap_or(false)
}

/// A bad tag, secret type, or URL carrying embedded userinfo (`F1179`) cannot authorize
/// plain display. Keep the scalar available for a protected field and let the credential
/// audit block replacement when metadata is malformed.
pub(super) fn editable_needs_protection(val: Option<&JsonValue>) -> bool {
    if editable_explicitly_concealed(val) {
        return true;
    }
    let is_url = val
        .and_then(|v| v.get_str("fieldType"))
        .is_some_and(|ft| ft.trim().eq_ignore_ascii_case("url"));
    is_url && crate::providers::urls::url_has_embedded_userinfo(&extract_editable_str(val))
}

/// Extracts a CXF editable string while honoring explicit `concealed-string`/`password`/`pin`
/// declarations (`F310`/`F326`): concealed values are stored in a protected `password` field
/// instead of being promoted into plaintext username, provider labels, or OS AutoFill indexes.
pub(super) fn extract_plain_or_protected_editable(
    val: Option<&JsonValue>,
    protected_label: &str,
    ungrouped_fields: &mut Vec<MigratedExtraField>,
) -> String {
    let extracted = extract_editable_str(val);
    if editable_needs_protection(val) && !extracted.is_empty() {
        ungrouped_fields.push(MigratedExtraField {
            field_type: "password".to_string(),
            label: protected_label.to_string(),
            value: extracted,
            region: String::new(),
            postal: String::new(),
            ..Default::default()
        });
        return String::new();
    }
    extracted
}

/// Optional labels and routing tags may be omitted, but a container or number
/// cannot be used as a fallback label or a default plaintext field type.
pub(super) fn malformed_text_member(record: &JsonValue, key: &str) -> bool {
    record.get(key).is_some_and(|v| !matches!(v, JsonValue::String(_) | JsonValue::Null))
}

pub(super) fn extract_optional_str_strict(val: Option<&JsonValue>) -> Result<Option<String>, ()> {
    match val {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                Ok(None)
            } else {
                Ok(Some(t.to_string()))
            }
        }
        Some(_) => Err(()),
    }
}

pub(super) fn extract_optional_i64_strict(val: Option<&JsonValue>) -> Result<Option<i64>, ()> {
    match val {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Int(n)) => Ok(Some(*n)),
        Some(JsonValue::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                Ok(None)
            } else {
                t.parse::<i64>().map(Some).map_err(|_| ())
            }
        }
        Some(_) => Err(()),
    }
}

/// Extracts an SSH private key, returning `(value, malformed)` so callers never rely on
/// bounded warning-vector length changes to detect parse failure (`F837`/`F1109`).
///
/// An omitted or `null` `privateKey` permits public-key-only entries. Any explicitly supplied
/// `privateKey` must yield non-whitespace text after unwrapping and optional Base64URL decoding.
pub(super) fn extract_ssh_private_key(
    val: Option<&JsonValue>,
    item_title: &str,
    warnings: &mut Vec<String>,
) -> (String, bool) {
    let Some(v) = val else {
        return (String::new(), false);
    };
    if matches!(v, JsonValue::Null) {
        return (String::new(), false);
    }
    let extracted = if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            Err("malformed_ssh_private_key")
        } else if trimmed.starts_with("-----BEGIN ") || trimmed.contains('\n') {
            Ok(s.to_string())
        } else if let Some(decoded) = base64url_decode_flexible(trimmed) {
            match String::from_utf8(decoded) {
                Ok(utf8) => Ok(utf8),
                Err(_) => Err("non_utf8_ssh_private_key"),
            }
        } else {
            Ok(s.to_string())
        }
    } else {
        // The compatible editable wrapper carries literal key text. A generic
        // scalar conversion would turn a boolean or number into a replacement key.
        match editable_text(Some(v)) {
            Ok(Some(text)) => Ok(text.to_owned()),
            Ok(None) | Err(()) => Err("malformed_ssh_private_key"),
        }
    };
    match extracted {
        Ok(key) if !key.trim().is_empty() => (key, false),
        Ok(_) => {
            push_bounded_warning(
                warnings,
                format!(
                    "unsupported_credential_skipped:{}:malformed_ssh_private_key",
                    truncate_warn_label(item_title)
                ),
            );
            (String::new(), true)
        }
        Err(reason) => {
            push_bounded_warning(
                warnings,
                format!(
                    "unsupported_credential_skipped:{}:{reason}",
                    truncate_warn_label(item_title)
                ),
            );
            (String::new(), true)
        }
    }
}

pub(super) fn infer_ssh_key_type(private_key: &str, public_key: &str) -> &'static str {
    let pub_low = public_key.trim().to_ascii_lowercase();
    if pub_low.starts_with("ssh-ed25519") || pub_low.starts_with("sk-ssh-ed25519") {
        return "ed25519";
    }
    if pub_low.starts_with("ssh-rsa") {
        return "rsa";
    }
    if pub_low.starts_with("ecdsa-sha2-") || pub_low.starts_with("sk-ecdsa-") {
        return "ecdsa";
    }
    let priv_up = private_key.to_ascii_uppercase();
    if priv_up.contains("BEGIN RSA PRIVATE KEY") {
        return "rsa";
    }
    if priv_up.contains("BEGIN EC PRIVATE KEY") {
        return "ecdsa";
    }
    // Parse OpenSSH v1 binary key-type header inside `BEGIN OPENSSH PRIVATE KEY` (`F211`).
    if priv_up.contains("BEGIN OPENSSH PRIVATE KEY") {
        let body: String = private_key
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("-----"))
            .collect();
        if let Some(raw) = base64url_decode_flexible(&body)
            && raw.starts_with(b"openssh-key-v1\0")
        {
            if raw.windows(b"ssh-ed25519".len()).any(|w| w == b"ssh-ed25519") {
                return "ed25519";
            }
            if raw.windows(b"ssh-rsa".len()).any(|w| w == b"ssh-rsa") {
                return "rsa";
            }
            if raw.windows(b"ecdsa-sha2-".len()).any(|w| w == b"ecdsa-sha2-") {
                return "ecdsa";
            }
        }
    }
    // Never falsely label an unrecognized/encrypted SSH key as `"ed25519"` (`F211`).
    "ssh"
}

/// Encodes an identifier into a spec-compliant CXF Base64URL binary identifier (16 bytes -> 22 chars,
/// zero non-zero trailing pad bits, deterministic for a given input).
pub(super) fn encode_cxf_binary_id(raw: &str) -> String {
    let trimmed = raw.trim();
    // Guard `is_ascii()` BEFORE slicing 2-byte hex pairs (`F607`) so multi-byte UTF-8 inputs of
    // length 36 with matching hyphens (e.g. `aé12345-...`) NEVER panic on a char boundary!
    if trimmed.is_ascii()
        && trimmed.len() == 36
        && trimmed.as_bytes().get(8) == Some(&b'-')
        && trimmed.as_bytes().get(13) == Some(&b'-')
        && trimmed.as_bytes().get(18) == Some(&b'-')
        && trimmed.as_bytes().get(23) == Some(&b'-')
    {
        let hex: Vec<u8> = trimmed
            .bytes()
            .filter(|b| *b != b'-')
            .collect();
        if hex.len() == 32 && hex.iter().all(u8::is_ascii_hexdigit) {
            let mut bytes = [0u8; 16];
            let mut ok = true;
            let (pairs, _) = hex.as_chunks::<2>();
            for (slot, pair) in bytes.iter_mut().zip(pairs) {
                if let Ok(pair_str) = core::str::from_utf8(pair)
                    && let Ok(b) = u8::from_str_radix(pair_str, 16)
                {
                    *slot = b;
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                return base64url_encode(&bytes);
            }
        }
    }
    if let Some(decoded) = base64url_decode_flexible(trimmed)
        && (16..=64).contains(&decoded.len())
        && base64url_encode(&decoded) == trimmed
    {
        return trimmed.to_string();
    }
    let digest = keyfold_crypto::sha256_bytes(trimmed.as_bytes());
    base64url_encode(&digest[..16])
}

// Only the value member of an editable object is field content. Both
// conversion and omission reporting use this same candidate.
fn editable_candidate(raw: &JsonValue) -> Option<&JsonValue> {
    match raw {
        JsonValue::Object(map) => map.get("value"),
        _ => Some(raw),
    }
}

/// Absence and null are optional. An explicit editable object wrapper MUST carry a
/// non-null scalar in `value` (including `""` for deliberate clear); `{"value": null}`
/// or a container is malformed (`F1135`).
fn editable_scalar(val: Option<&JsonValue>) -> Result<Option<&JsonValue>, ()> {
    match val {
        None | Some(JsonValue::Null) => Ok(None),
        Some(raw) => match editable_candidate(raw) {
            Some(v @ (JsonValue::Int(_) | JsonValue::Bool(_) | JsonValue::String(_))) => Ok(Some(v)),
            _ => Err(()),
        },
    }
}

/// Require literal text for a note body or SSH key, both directly and in
/// an editable wrapper. Preserve optional nulls and exact text such as "false".
pub(super) fn editable_text(val: Option<&JsonValue>) -> Result<Option<&str>, ()> {
    match editable_scalar(val)? {
        None => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s)),
        Some(_) => Err(()),
    }
}

pub(super) fn extract_editable_str(val: Option<&JsonValue>) -> String {
    editable_scalar(val).ok().flatten().and_then(JsonValue::exact_scalar_string).unwrap_or_default()
}

/// An editable field carries its candidate inside one value wrapper.
/// Empty content may be malformed without losing a credential.
pub(super) fn editable_has_content(raw: Option<&JsonValue>) -> bool {
    raw.and_then(editable_candidate).is_some_and(|v| !crate::json::is_empty_json_value(v))
}

pub(super) fn malformed_editable_value(val: Option<&JsonValue>) -> bool {
    editable_scalar(val).is_err()
}

pub(super) fn parse_cxf_timestamp_ms(val: Option<&JsonValue>) -> i64 {
    let Some(n) = val.and_then(JsonValue::as_i64) else {
        return 0;
    };
    if n <= 0 {
        return 0;
    }
    // CXF uses Unix seconds; guard against callers that already passed milliseconds.
    if n < 10_000_000_000 {
        n.saturating_mul(1000)
    } else {
        n
    }
}

pub(super) fn map_cxf_field_type(raw_type: &str, label: &str) -> &'static str {
    let low_type = raw_type.trim().to_ascii_lowercase();
    let low_label = label.trim().to_ascii_lowercase();
    let is_question_label =
        low_label.contains("question") || label.contains("安全问题") || label.contains("密保");
    // Explicit semantic CXF field types (`totp`, `email`, `url`, `tel`) take precedence over
    // label heuristics (`F887`) so a TOTP field named e.g. "密保验证码" still runs lossless OTP
    // parsing & damaged detection; `concealed-string`/plain fields preserve security-question mapping.
    match low_type.as_str() {
        "totp" => "otp",
        "concealed-string" | "concealedstring" | "password" | "pin" => {
            if is_question_label {
                "question"
            } else {
                "password"
            }
        }
        "email" => "email",
        "url" => "url",
        "phone" | "tel" => "tel",
        _ if is_question_label => "question",
        _ => "text",
    }
}

/// Address sections reconstructed from CXF may have a numeric suffix.
pub fn is_structured_address_section(name: &str, address_count: usize, has_parts: bool) -> bool {
    if address_count > 1 || (address_count == 0 && !has_parts) {
        return false;
    }
    let name = name.trim();
    name.eq_ignore_ascii_case("Address")
        || name.split_once(' ').is_some_and(|(prefix, suffix)| {
            prefix.eq_ignore_ascii_case("Address")
                && !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
        })
}

/// The standard address credential carries neither a custom label nor a custom group name.
pub fn keep_address_text(label: &str, structured: bool, has_section: bool) -> bool {
    let label = label.trim();
    (!structured && has_section) || (!label.is_empty() && !label.eq_ignore_ascii_case("address"))
}
