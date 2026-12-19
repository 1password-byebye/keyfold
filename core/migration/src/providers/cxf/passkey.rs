//! CXF passkey credential parsing/validation and the `hmac-secret` pair encoding.

use crate::MigratedPasskey;
use crate::base64url_decode_flexible;
use crate::base64url_encode;
use crate::json::JsonValue;
use keyfold_crypto::COSE_ALG_ES256;
use keyfold_crypto::PasskeyPrivateKeyPkcs8;
use keyfold_crypto::normalize_rp_id;
use super::audit::is_empty_json_value;
use super::guards::{key_looks_like_private_key_name, value_contains_private_key_material};
use super::limits::{push_bounded_warning, truncate_warn_label};

/// An alias conflict refuses the entire group, so keep the validated key identity
/// available to the item collector even when this particular copy cannot be used.
pub(super) struct ParsedPasskey {
    pub(super) record: MigratedPasskey,
    pub(super) damaged: bool,
    pub(super) hmac_conflict: bool,
    pub(super) rejection: Option<&'static str>,
}

/// A malformed alias rejects the copy. A unique canonical value can still
/// establish a conflict. Two distinct valid candidates never establish a value.
struct AliasValue {
    value: Option<String>,
    rejection: Option<&'static str>,
}

fn read_aliases(
    payload: &JsonValue,
    aliases: &[&str],
    malformed: &'static str,
    conflict: &'static str,
    normalize: impl Fn(&str) -> Result<String, &'static str>,
) -> AliasValue {
    let mut result = AliasValue { value: None, rejection: None };
    for name in aliases {
        let candidate = match payload.get(name) {
            None | Some(JsonValue::Null) => continue,
            Some(JsonValue::String(raw)) if raw.trim().is_empty() => continue,
            Some(JsonValue::String(raw)) => normalize(raw.trim()),
            Some(_) => Err(malformed),
        };
        match candidate {
            Err(reason) => { result.rejection.get_or_insert(reason); }
            Ok(value) => match &result.value {
                None => result.value = Some(value),
                Some(old) if *old == value => {}
                Some(_) => return AliasValue { value: None, rejection: Some(conflict) },
            },
        }
    }
    result
}

pub(super) struct VerifiedKey {
    pub(super) record: MigratedPasskey,
    rejection: Option<&'static str>,
}

/// Only the unambiguous credential identity and its canonical ES256 key are needed
/// for batch conflict detection. Other fields decide whether the copy can be used.
pub(super) fn validate_passkey_key(
    payload: &JsonValue,
    draft: &super::credentials::ItemDraft,
) -> Result<VerifiedKey, &'static str> {
    let id = read_aliases(
        payload, &["credentialId", "credentialID"],
        "invalid_credential_id_encoding", "conflicting_passkey_credential_id",
        |raw| {
            let bytes = base64url_decode_flexible(raw).ok_or("invalid_credential_id_encoding")?;
            if bytes.is_empty() || bytes.len() > keyfold_crypto::passkey::MAX_CREDENTIAL_ID_LEN {
                return Err("invalid_credential_id_length");
            }
            Ok(base64url_encode(&bytes))
        },
    );
    let credential_id = id.value.ok_or(id.rejection.unwrap_or("invalid_credential_id_encoding"))?;
    let rp = read_aliases(
        payload, &["rpId", "relyingPartyIdentifier", "rpID", "rpid"],
        "invalid_rp_id", "conflicting_passkey_rp_id",
        |raw| normalize_rp_id(raw).map_err(|_| "invalid_rp_id"),
    );
    let rp_id = rp.value.ok_or(rp.rejection.unwrap_or("invalid_rp_id"))?;

    let raw_key = payload.get_str("key").unwrap_or("").trim();
    let private_key_pkcs8 = if draft.has_verified_key(&rp_id, &credential_id, raw_key) {
        raw_key.to_owned()
    } else {
        let raw_key_bytes = base64url_decode_flexible(raw_key).ok_or("invalid_key_encoding")?;
        let canonical_pkcs8 = PasskeyPrivateKeyPkcs8::from_der(&raw_key_bytes)
            .map_err(|_| "unsupported_or_invalid_key")?;
        base64url_encode(canonical_pkcs8.as_der())
    };

    let record = MigratedPasskey {
        rp_id,
        credential_id,
        private_key_pkcs8,
        rp_name: String::new(),
        user_handle: String::new(),
        user_name: String::new(),
        user_display_name: String::new(),
        cose_algorithm: COSE_ALG_ES256,
        created_at_ms: 0,
        last_used_at_ms: 0,
        origin: String::new(),
        hmac_secret: String::new(),
    };
    Ok(VerifiedKey { record, rejection: id.rejection.or(rp.rejection) })
}

pub(super) fn parse_cxf_passkey(
    payload: &JsonValue,
    wrapper: Option<&std::collections::BTreeMap<String, JsonValue>>,
    key: VerifiedKey,
    item_title: &str,
    warnings: &mut Vec<String>,
) -> ParsedPasskey {
    // A malformed copy cannot donate any fields. Read independent observations
    // before discarding it so a known conflict still vetoes the entire group.
    let VerifiedKey { mut record, mut rejection } = key;
    // Reject the whole payload before staging fields, including siblings of Swift's _0.
    let carries_key = |name: &str, value: &JsonValue| {
        value_contains_private_key_material(value, 0)
            || (!is_empty_json_value(value) && key_looks_like_private_key_name(name))
    };
    if payload.as_object().is_some_and(|m| m.iter().any(|(k, v)| k != "key" && carries_key(k, v)))
        || wrapper.is_some_and(|m| m.iter().any(|(k, v)| k != "_0" && carries_key(k, v)))
    {
        rejection = Some("private_key_outside_key_member");
    }

    let raw_user_handle = payload.get_str("userHandle").unwrap_or("").trim();
    match base64url_decode_flexible(raw_user_handle) {
        Some(bytes) if (1..=64).contains(&bytes.len()) => record.user_handle = base64url_encode(&bytes),
        Some(_) => { rejection.get_or_insert("invalid_user_handle_length"); }
        None => { rejection.get_or_insert("invalid_user_handle_encoding"); }
    }

    let user = read_aliases(
        payload, &["username", "userName", "user_name"],
        "malformed_passkey_username", "conflicting_passkey_username",
        |raw| Ok(raw.to_string()),
    );
    // An unreadable name is not evidence that the credential is anonymous.
    let known_user = user.rejection.is_none() || user.value.is_some();
    rejection = rejection.or(user.rejection);
    record.user_name = user.value.unwrap_or_default();
    let mut has_damaged_identity = false;
    let user_display_name = match payload.get("userDisplayName") {
        Some(JsonValue::String(s)) => s.trim().to_string(),
        Some(JsonValue::Null) | None => String::new(),
        Some(_) => {
            has_damaged_identity = true;
            push_bounded_warning(
                warnings,
                format!(
                    "unsupported_credential_skipped:{}:malformed_passkey_user_display_name",
                    truncate_warn_label(item_title)
                ),
            );
            String::new()
        }
    };

    let mut hmac_secret = String::new();
    let mut hmac_conflict = false;
    let mut has_damaged_extensions = false;
    if let Some(ext) = payload.get("fido2Extensions")
        && !matches!(ext, JsonValue::Null)
    {
        if let Some(ext_map) = ext.as_object() {
            // Warn on unsupported FIDO2 extensions (including `largeBlob` and any non-null,
            // non-empty unknown extension key) so source-file shred protection triggers (`F296`).
            for (k, v) in ext_map {
                if matches!(v, JsonValue::Null) {
                    continue;
                }
                if v.as_str().map(|s| s.trim().is_empty()).unwrap_or(false) {
                    continue;
                }
                match k.as_str() {
                    "hmacCredentials" | "hmacSecret" | "hmac-secret" => {}
                    "largeBlob" => {
                        push_bounded_warning(
                            warnings,
                            format!(
                                "unsupported_credential_skipped:{}:passkey_large_blob",
                                truncate_warn_label(item_title)
                            ),
                        );
                    }
                    _ => {
                        push_bounded_warning(
                            warnings,
                            format!(
                                "unsupported_credential_skipped:{}:unsupported_fido2_extension:{}",
                                truncate_warn_label(item_title),
                                truncate_warn_label(k)
                            ),
                        );
                    }
                }
            }
            // Inspect ALL HMAC extension aliases (`hmacCredentials`, `hmacSecret`, `hmac-secret`),
            // skipping explicit `null`s, merging compatible halves across aliases, and warning on
            // unknown non-empty fields, unsupported algorithms, or conflicting halves (`F204`/`F283`/`F316`).
            // Propagate structural corruption of known extensions independently of warning capacity (`F866`).
            let warn_item = truncate_warn_label(item_title);
            let decode_hmac_part =
                |raw: &str, warnings_out: &mut Vec<String>, damaged: &mut bool| -> String {
                    let t = raw.trim();
                    if t.is_empty() {
                        return String::new();
                    }
                    match base64url_decode_flexible(t).filter(|b| !b.is_empty()) {
                        Some(b) => base64url_encode(&b),
                        None => {
                            *damaged = true;
                            push_bounded_warning(
                                warnings_out,
                                format!(
                                    "unsupported_credential_skipped:{warn_item}:invalid_hmac_secret"
                                ),
                            );
                            String::new()
                        }
                    }
                };
            let extract_hmac_field = |val: Option<&JsonValue>,
                                      warnings_out: &mut Vec<String>,
                                      damaged: &mut bool|
             -> String {
                let Some(v) = val else {
                    return String::new();
                };
                if matches!(v, JsonValue::Null) {
                    return String::new();
                }
                if let Some(s) = v.as_str() {
                    return decode_hmac_part(s, warnings_out, damaged);
                }
                *damaged = true;
                push_bounded_warning(
                    warnings_out,
                    format!("unsupported_credential_skipped:{warn_item}:invalid_hmac_secret"),
                );
                String::new()
            };
            let mut merge_hmac_half = |dst: &mut String, cand: &str| {
                if !cand.is_empty() {
                    if dst.is_empty() {
                        *dst = cand.to_string();
                    } else if dst != cand {
                        hmac_conflict = true;
                    }
                }
            };
            let mut merged_uv = String::new();
            let mut merged_no_uv = String::new();
            for alias in ["hmacCredentials", "hmacSecret", "hmac-secret"] {
                let Some(hs) = ext.get(alias) else {
                    continue;
                };
                if matches!(hs, JsonValue::Null) {
                    continue;
                }
                if let Some(raw_str) = hs.as_str() {
                    let trimmed = raw_str.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Some((uv_raw, no_uv_raw)) = trimmed.split_once(':') {
                        let uv = decode_hmac_part(uv_raw, warnings, &mut has_damaged_extensions);
                        let no_uv =
                            decode_hmac_part(no_uv_raw, warnings, &mut has_damaged_extensions);
                        merge_hmac_half(&mut merged_uv, &uv);
                        merge_hmac_half(&mut merged_no_uv, &no_uv);
                    } else {
                        let uv = decode_hmac_part(trimmed, warnings, &mut has_damaged_extensions);
                        merge_hmac_half(&mut merged_uv, &uv);
                    }
                } else if let Some(hs_map) = hs.as_object() {
                    let mut unsupported_hmac_alg = false;
                    for (hk, hv) in hs_map {
                        if matches!(hv, JsonValue::Null)
                            || hv.as_str().map(|s| s.trim().is_empty()).unwrap_or(false)
                        {
                            continue;
                        }
                        match hk.as_str() {
                            "credWithUV"
                            | "credentialWithUV"
                            | "hmacSecret"
                            | "credWithoutUV"
                            | "credentialWithoutUV" => {}
                            "algorithm" | "alg" => {
                                let Some(s) = hv.as_str() else {
                                    unsupported_hmac_alg = true;
                                    has_damaged_extensions = true;
                                    push_bounded_warning(
                                        warnings,
                                        format!(
                                            "unsupported_credential_skipped:{warn_item}:unsupported_hmac_algorithm"
                                        ),
                                    );
                                    continue;
                                };
                                let alg_ok = matches!(
                                    s.trim().to_ascii_lowercase().as_str(),
                                    "hmac-sha256" | "sha-256" | "sha256"
                                );
                                if !alg_ok {
                                    unsupported_hmac_alg = true;
                                    push_bounded_warning(
                                        warnings,
                                        format!(
                                            "unsupported_credential_skipped:{warn_item}:unsupported_hmac_algorithm"
                                        ),
                                    );
                                }
                            }
                            _ => {
                                push_bounded_warning(
                                    warnings,
                                    format!(
                                        "unsupported_credential_skipped:{warn_item}:unsupported_hmac_field:{}",
                                        truncate_warn_label(hk)
                                    ),
                                );
                            }
                        }
                    }
                    // Isolate unsupported HMAC algorithm payloads (e.g. `sha-512`) so they are
                    // NEVER silently merged and relabeled as `sha-256` on re-export (`F347`).
                    if unsupported_hmac_alg {
                        continue;
                    }
                    for uv_k in ["credWithUV", "credentialWithUV", "hmacSecret"] {
                        let uv = extract_hmac_field(
                            hs_map.get(uv_k),
                            warnings,
                            &mut has_damaged_extensions,
                        );
                        merge_hmac_half(&mut merged_uv, &uv);
                    }
                    for no_uv_k in ["credWithoutUV", "credentialWithoutUV"] {
                        let no_uv = extract_hmac_field(
                            hs_map.get(no_uv_k),
                            warnings,
                            &mut has_damaged_extensions,
                        );
                        merge_hmac_half(&mut merged_no_uv, &no_uv);
                    }
                } else {
                    has_damaged_extensions = true;
                    push_bounded_warning(
                        warnings,
                        format!("unsupported_credential_skipped:{warn_item}:invalid_hmac_secret"),
                    );
                }
            }
            hmac_secret = format_hmac_pair(&merged_uv, &merged_no_uv);
        } else {
            has_damaged_extensions = true;
            push_bounded_warning(
                warnings,
                format!(
                    "unsupported_credential_skipped:{}:malformed_fido2_extensions",
                    truncate_warn_label(item_title)
                ),
            );
        }
    }

    if known_user {
        record.user_display_name = user_display_name;
    }
    record.origin = format!("https://{}", record.rp_id);
    record.hmac_secret = hmac_secret;
    ParsedPasskey {
        record,
        damaged: has_damaged_identity || has_damaged_extensions,
        hmac_conflict,
        rejection,
    }
}

pub(super) fn format_hmac_pair(with_uv: &str, without_uv: &str) -> String {
    match (with_uv.is_empty(), without_uv.is_empty()) {
        (true, true) => String::new(),
        (false, true) => with_uv.to_string(),
        (true, false) => format!(":{without_uv}"),
        (false, false) => format!("{with_uv}:{without_uv}"),
    }
}

/// Splits an already-canonicalized `hmac_secret` (`uv`, `:no_uv`, or `uv:no_uv`) into borrowed
/// slices without re-decoding or re-encoding Base64URL (`F860`).
pub(super) fn split_canonical_hmac_pair(stored: &str) -> (&str, &str) {
    let trimmed = stored.trim();
    if trimmed.is_empty() {
        return ("", "");
    }
    if let Some((uv, no_uv)) = trimmed.split_once(':') {
        (uv.trim(), no_uv.trim())
    } else {
        (trimmed, "")
    }
}

pub(super) fn split_hmac_pair(stored: &str) -> (String, String) {
    let (uv, no_uv) = split_canonical_hmac_pair(stored);
    let a = if uv.is_empty() {
        String::new()
    } else {
        base64url_decode_flexible(uv)
            .map(|b| base64url_encode(&b))
            .unwrap_or_default()
    };
    let b = if no_uv.is_empty() {
        String::new()
    } else {
        base64url_decode_flexible(no_uv)
            .map(|b| base64url_encode(&b))
            .unwrap_or_default()
    };
    (a, b)
}
