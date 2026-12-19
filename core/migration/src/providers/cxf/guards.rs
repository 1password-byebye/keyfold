//! Private-key material detectors and URL userinfo guards shared by every import path, so
//! Passkey / PKCS#8 / SEC1 / JWK key material never lands in ordinary (non-passkey) fields.

use crate::base64url_decode_flexible;
use crate::json::JsonValue;
use std::collections::BTreeMap;
use super::fields::extract_editable_str;

pub(super) fn normalize_key_alnum_lower(k: &str) -> String {
    k.bytes()
        .filter(|b| b.is_ascii_alphanumeric())
        .map(|b| b.to_ascii_lowercase() as char)
        .collect()
}

/// Detects binary ASN.1 DER PKCS#8 `PrivateKeyInfo` or SEC1 `ECPrivateKey` bytes encoded as
/// Base64/Base64URL (excluding PEM SSH keys, which legitimately appear in SSH custom fields).
pub(super) fn string_contains_binary_private_key_der(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() < 32 {
        return false;
    }
    let Some(bytes) = base64url_decode_flexible(trimmed) else {
        return false;
    };
    if keyfold_crypto::PasskeyPrivateKeyPkcs8::from_der(&bytes).is_ok() {
        return true;
    }
    // General ASN.1 DER PKCS#8 PrivateKeyInfo (Ed25519/RSA/P-384/etc.) or SEC1 ECPrivateKey:
    // `30 <len> 02 01 00 30 ...` or `30 <len> 02 01 01 04 ...`.
    if bytes.len() >= 26 && bytes.first().copied() == Some(0x30) {
        let body_off = match bytes.get(1).copied() {
            Some(b) if b < 0x80 => 2,
            Some(0x81) => 3,
            Some(0x82) => 4,
            _ => 0,
        };
        if body_off > 0
            && let Some(body) = bytes.get(body_off..)
            && (body.starts_with(&[0x02, 0x01, 0x00, 0x30])
                || body.starts_with(&[0x02, 0x01, 0x01, 0x04]))
        {
            return true;
        }
    }
    false
}

pub(super) fn string_contains_pem_private_key(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() < 24 {
        return false;
    }
    let up = trimmed.to_ascii_uppercase();
    up.contains("BEGIN PRIVATE KEY")
        || up.contains("BEGIN EC PRIVATE KEY")
        || up.contains("BEGIN RSA PRIVATE KEY")
        || up.contains("BEGIN OPENSSH PRIVATE KEY")
        || up.contains("BEGIN ENCRYPTED PRIVATE KEY")
}

/// A PEM private key wrapped once more in Base64URL, which is how an SSH key travels in CXF.
/// The SSH reader unwraps it (`extract_ssh_private_key`), so the check has to as well.
fn string_contains_encoded_pem_private_key(s: &str) -> bool {
    base64url_decode_flexible(s.trim())
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .is_some_and(|text| string_contains_pem_private_key(&text))
}

pub(super) fn json_object_is_jwk_private_key(map: &BTreeMap<String, JsonValue>) -> bool {
    let has_kty = map
        .get("kty")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    if !has_kty {
        return false;
    }
    map.get("d")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
}

pub(super) fn string_contains_jwk_private_key(s: &str) -> bool {
    let trimmed = s.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return false;
    }
    match crate::json::parse_json_checked(trimmed) {
        Ok(JsonValue::Object(map)) => json_object_is_jwk_private_key(&map),
        // A repeated member name leaves open which value a consumer would use, so the object
        // cannot be inspected. Decide from the member names alone and err towards "private key".
        Err(crate::json::JsonParseError::DuplicateMember) => {
            trimmed.contains("\"kty\"") && trimmed.contains("\"d\"")
        }
        _ => false,
    }
}

/// Detects CXF `custom-fields` sections that carry a Passkey payload (`F576`/`F591`/`F599`/
/// `F609`/`F620`), covering DER, PEM, and JWK private keys when Passkey structural markers are
/// present while ignoring empty placeholder key fields so recovery sections are NEVER discarded!
pub(super) fn custom_fields_section_looks_like_passkey(sec_name: &str, fields: &[JsonValue]) -> bool {
    let sec_norm = normalize_key_alnum_lower(sec_name);
    let sec_tagged =
        sec_norm.contains("passkey") || sec_norm.contains("fido") || sec_norm.contains("webauthn");
    let mut has_rp = false;
    let mut has_cred_or_handle = false;
    let mut has_key_material = false;
    for f in fields {
        let lbl = normalize_key_alnum_lower(f.get_str("label").unwrap_or(""));
        let raw_val = f.get("value");
        let val = extract_editable_str(raw_val);
        let val_non_empty = !val.trim().is_empty();
        if matches!(
            lbl.as_str(),
            "rpid" | "rp" | "relyingpartyidentifier" | "relyingpartyid" | "relyingparty"
        ) {
            has_rp = true;
        }
        if matches!(lbl.as_str(), "credentialid" | "credid" | "userhandle") {
            has_cred_or_handle = true;
        }
        let has_key_label = lbl == "key"
            || lbl == "d"
            || lbl.contains("privatekey")
            || lbl.contains("privkey")
            || lbl.contains("pkcs8")
            || lbl.contains("jwk")
            || lbl.contains("cosekey")
            || lbl.contains("keydata")
            || lbl.contains("keymaterial")
            || lbl.contains("keybytes");
        // Require NON-EMPTY value for key-named labels (`F620`) AND detect PEM/DER/JWK payloads
        // regardless of field label (`F609`, e.g. label `"PEM"` or `"JWK"`).
        let has_pk_payload = raw_val.is_some_and(|v| value_contains_private_key_material(v, 0));
        if (has_key_label && val_non_empty) || has_pk_payload {
            has_key_material = true;
        }
    }
    // Require genuine non-empty key material (`F599`/`F620`) so Passkey-named sections carrying
    // only recovery codes or empty placeholders are preserved while real PEM/DER/JWK keys are blocked!
    has_key_material && (sec_tagged || (has_rp && has_cred_or_handle))
}

pub(super) fn key_looks_like_private_key_name(k: &str) -> bool {
    let kn = normalize_key_alnum_lower(k);
    kn == "d"
        || kn.contains("privatekey")
        || kn.contains("privkey")
        || kn.contains("pkcs8")
        || kn.contains("jwk")
        || kn.contains("cosekey")
        || kn.contains("keymaterial")
        || kn.contains("keybytes")
        || kn.contains("signingkey")
}

/// Detects Passkey private keys mislabeled as known non-Passkey credentials (`F622`, e.g.
/// `type: "api-key"` carrying `rpId`/`credentialId`/`userHandle` + PKCS#8 `key`, or binary DER/JWK
/// private keys stored inside `api-key.key`/`basic-auth.password`/etc.) BEFORE secret extraction!
///
/// `wrapper_extras` are the members that sit beside the payload in a `{"type": {"_0": payload,
/// ...}}` wrapper. Passkey markers there describe the payload just as markers inside it do.
pub(super) fn known_non_passkey_cred_carries_passkey_private_key(
    payload: &JsonValue,
    wrapper_extras: Option<&BTreeMap<String, JsonValue>>,
    cred_type_canon: &str,
) -> bool {
    // Real `passkey` credentials are handled by `absorb_passkey` (and its wrapper guard).
    // Every other credential type — including unknown wrapped types (`F810`) — is checked
    // across both `_0` and wrapper siblings for passkey markers combined with private key
    // material. Secret-field unconditional DER/JWK blocking applies to known non-SSH types.
    if cred_type_canon == "passkey" {
        return false;
    }
    let is_known_secret_carrier = matches!(
        cred_type_canon,
        "api-key" | "basic-auth" | "totp" | "note" | "wifi" | "generated-password" | "address"
    );
    let Some(map) = payload.as_object() else {
        return false;
    };
    let mut has_passkey_tag = false;
    let mut has_rp = false;
    let mut has_cred_or_handle = false;
    // One reading of a member name or a field label, wherever it sits.
    let mut note_marker = |name: &str| {
        let kn = normalize_key_alnum_lower(name);
        if kn.contains("passkey") || kn.contains("fido") || kn.contains("webauthn") {
            has_passkey_tag = true;
        }
        if matches!(
            kn.as_str(),
            "rpid" | "rp" | "relyingpartyidentifier" | "relyingpartyid" | "relyingparty"
        ) {
            has_rp = true;
        }
        if matches!(kn.as_str(), "credentialid" | "credid" | "userhandle") {
            has_cred_or_handle = true;
        }
    };
    // The markers are read wherever the credential can spell them: every member name and
    // every label, at every depth the parser accepts, in the payload and in whatever sits
    // beside it in its wrapper. `rpId` on the credential and `credentialId` on one of its
    // fields describe a Passkey just as well as both in one place, and so does a field that
    // calls itself `Passkey Private Key`. The private key is looked for over the same tree
    // below, so there is no position the two readings disagree on.
    match wrapper_extras {
        // The wrapper holds the payload as its `_0`, so reading it reads both.
        Some(wrapper) => names_and_labels_of(wrapper, &mut note_marker),
        None => for_each_name_and_label(payload, &mut note_marker),
    }
    for (k, v) in map {
        // Unconditionally block raw binary DER PKCS#8/SEC1 or JWK private keys in any secret field
        // of a non-SSH known credential!
        if is_known_secret_carrier
            && matches!(
                k.as_str(),
                "key" | "password" | "value" | "secret" | "content" | "networkSecret" | "passphrase"
            )
        {
            let s = extract_editable_str(Some(v));
            if string_contains_binary_private_key_der(&s)
                || string_contains_jwk_private_key(&s)
                || v.as_object().is_some_and(json_object_is_jwk_private_key)
            {
                return true;
            }
        }
    }
    if (has_passkey_tag || (has_rp && has_cred_or_handle))
        && (value_contains_private_key_material(payload, 0)
            || wrapper_extras
                .is_some_and(|wrapper| wrapper.values().any(|v| value_contains_private_key_material(v, 0))))
    {
        return true;
    }
    false
}

/// Calls `note` with every member name in `val`, and with every text a member named `label`
/// holds. The whole value is read: the parser bounds how deep a value can be
/// ([`crate::json::MAX_DEPTH`]), and that is the only bound.
fn for_each_name_and_label(val: &JsonValue, note: &mut impl FnMut(&str)) {
    match val {
        JsonValue::Object(map) => names_and_labels_of(map, note),
        JsonValue::Array(items) => {
            for item in items {
                for_each_name_and_label(item, note);
            }
        }
        _ => {}
    }
}

fn names_and_labels_of(map: &BTreeMap<String, JsonValue>, note: &mut impl FnMut(&str)) {
    for (name, member) in map {
        note(name);
        if name == "label"
            && let Some(text) = member.as_str()
        {
            note(text);
        }
        for_each_name_and_label(member, note);
    }
}

/// Content-based detector for PEM, ASN.1 DER PKCS#8/SEC1, or JWK private key material inside
/// unknown/malformed/custom credential payloads (`F562`/`F563`/`F609`) so NO vendor field naming
/// convention can ever leak a private key into custom fields or UI previews.
///
/// The whole value is searched. `depth` only guards against a value deeper than the parser
/// can produce.
pub(super) fn value_contains_private_key_material(val: &JsonValue, depth: usize) -> bool {
    if depth > crate::json::MAX_DEPTH {
        return false;
    }
    match val {
        JsonValue::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return false;
            }
            string_contains_pem_private_key(trimmed)
                || string_contains_encoded_pem_private_key(trimmed)
                || string_contains_binary_private_key_der(trimmed)
                || string_contains_jwk_private_key(trimmed)
        }
        JsonValue::Array(arr) => arr
            .iter()
            .any(|el| value_contains_private_key_material(el, depth + 1)),
        JsonValue::Object(map) => {
            json_object_is_jwk_private_key(map)
                || map
                    .values()
                    .any(|v| value_contains_private_key_material(v, depth + 1))
        }
        _ => false,
    }
}

/// Unified Passkey / private-key payload classifier shared by BOTH `unwrap_cxf_credential`
/// failure (`F549`/`F563`) AND unknown-credential fallback (`F532`/`F548`/`F562`).
pub(super) fn looks_like_passkey_or_private_key_cred(cred: &JsonValue, cred_type_low: &str) -> bool {
    let type_norm = normalize_key_alnum_lower(cred_type_low);
    if type_norm.contains("passkey")
        || type_norm.contains("fido")
        || type_norm.contains("webauthn")
        || type_norm == "publickey"
        || type_norm == "webauthncredential"
    {
        return true;
    }
    let Some(map) = cred.as_object() else {
        return false;
    };
    let mut has_passkey_tag = false;
    let mut has_rp_field = false;
    let mut has_specific_passkey_id = false;
    let mut has_id_or_user_field = false;
    let mut has_key_material_name = false;
    for (k, v) in map {
        let kn = normalize_key_alnum_lower(k);
        if kn.contains("passkey") || kn.contains("fido") || kn.contains("webauthn") {
            has_passkey_tag = true;
        }
        if matches!(
            kn.as_str(),
            "rpid" | "rp" | "relyingpartyidentifier" | "relyingpartyid" | "relyingparty"
        ) {
            has_rp_field = true;
        }
        if matches!(kn.as_str(), "credentialid" | "credid" | "userhandle") {
            has_specific_passkey_id = true;
            has_id_or_user_field = true;
        } else if matches!(kn.as_str(), "userid" | "id" | "credential") {
            has_id_or_user_field = true;
        }
        if kn == "key"
            || kn == "d"
            || kn.contains("privatekey")
            || kn.contains("privkey")
            || kn.contains("pkcs8")
            || kn.contains("keydata")
            || kn.contains("keymaterial")
            || kn.contains("keybytes")
            || kn.contains("signingkey")
            || kn.contains("secretkey")
            || kn.contains("jwk")
            || kn.contains("cosekey")
        {
            has_key_material_name = true;
        }
        if k == "type"
            && let Some(t) = v.as_str()
        {
            let tn = normalize_key_alnum_lower(t);
            if tn.contains("passkey")
                || tn.contains("fido")
                || tn.contains("webauthn")
                || tn == "publickey"
            {
                has_passkey_tag = true;
            }
        }
    }
    if has_passkey_tag
        || (has_rp_field && (has_id_or_user_field || has_key_material_name))
        || (has_specific_passkey_id && has_key_material_name)
        || value_contains_private_key_material(cred, 0)
    {
        return true;
    }
    if map.len() == 1
        && let Some(inner) = map.values().next()
        && inner.as_object().is_some()
    {
        return looks_like_passkey_or_private_key_cred(inner, "");
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwk_private_key_detection_survives_repeated_member_names() {
        assert!(string_contains_jwk_private_key(r#"{"kty":"EC","crv":"P-256","d":"c2VjcmV0"}"#));
        assert!(!string_contains_jwk_private_key(r#"{"kty":"EC","crv":"P-256","x":"eA","y":"eQ"}"#));
        // Repeating a member must not hide the key from the detector.
        assert!(string_contains_jwk_private_key(r#"{"kty":"EC","d":"c2VjcmV0","d":""}"#));
        assert!(string_contains_jwk_private_key(r#"{"kty":"EC","kty":"EC","d":"c2VjcmV0"}"#));
        assert!(!string_contains_jwk_private_key(r#"{"kty":"EC","x":"eA","x":"eA"}"#));
    }
}
