//! Source-completeness audit for known CXF credential types: extra unconsumed members on known
//! credentials are preserved as protected fields and reported; unrecognized third-party credential
//! types are skipped cleanly in `credentials.rs::absorb_unknown` (`B3`).

use crate::MigratedExtraField;
use crate::json::JsonValue;
use super::fields::{
    extract_editable_str, malformed_editable_metadata, malformed_editable_value,
    malformed_text_member,
};
use super::guards::{key_looks_like_private_key_name, value_contains_private_key_material};
use super::limits::{derived_label, push_bounded_warning, truncate_warn_label};

pub(super) fn canonical_cxf_cred_type(raw: &str) -> std::borrow::Cow<'_, str> {
    let low = raw.trim().to_ascii_lowercase();
    match low.as_str() {
        "basic-auth" | "basicauthentication" => std::borrow::Cow::Borrowed("basic-auth"),
        "generated-password" | "generatedpassword" => {
            std::borrow::Cow::Borrowed("generated-password")
        }
        "ssh-key" | "sshkey" => std::borrow::Cow::Borrowed("ssh-key"),
        "api-key" | "apikey" => std::borrow::Cow::Borrowed("api-key"),
        "custom-fields" | "customfields" => std::borrow::Cow::Borrowed("custom-fields"),
        _ => std::borrow::Cow::Owned(low),
    }
}

pub(super) fn is_empty_json_value(v: &JsonValue) -> bool {
    match v {
        JsonValue::Null => true,
        JsonValue::String(s) => s.is_empty(),
        JsonValue::Array(arr) => arr.is_empty(),
        JsonValue::Object(map) => map.is_empty(),
        _ => false,
    }
}

/// Checks every standard `EditableField` metadata member (`fieldType`, `label`, `id`) consistently
/// across both standard-field and unconsumed-member audit paths (`F1171`/`F1175`).
fn malformed_editable_obj_metadata(field: &JsonValue) -> bool {
    malformed_editable_metadata(field) || malformed_text_member(field, "id")
}

#[allow(clippy::too_many_arguments)]
pub(super) fn preserve_unconsumed_member_value(
    label: &str,
    v: &JsonValue,
    warn_title: &str,
    saw_any_passkey_cred: &mut bool,
    had_unpreserved_content: &mut bool,
    ungrouped_fields: &mut Vec<MigratedExtraField>,
    warnings: &mut Vec<String>,
    depth: usize,
) {
    if is_empty_json_value(v) {
        return;
    }
    if value_contains_private_key_material(v, 0) || key_looks_like_private_key_name(label) {
        *saw_any_passkey_cred = true;
        *had_unpreserved_content = true;
        push_bounded_warning(
            warnings,
            format!("unsupported_credential_skipped:{warn_title}:unrecognized_passkey_payload"),
        );
        return;
    }
    if depth >= 4 {
        // Non-empty content truncated by the nesting depth cap marks the source damaged (`F932`).
        *had_unpreserved_content = true;
        return;
    }
    match v {
        JsonValue::Object(map) => {
            if map.contains_key("value") {
                // Match standard editable fields (`F1207`): legitimate empty string `""` stays
                // healthy, whereas empty containers (`[]`/`{}`), `null`, or floats in `value`
                // mark the source damaged so overwrite cannot replace a healthy record.
                if malformed_editable_obj_metadata(v) || malformed_editable_value(Some(v)) {
                    *had_unpreserved_content = true;
                }
                let scalar = extract_editable_str(Some(v));
                if !scalar.is_empty() {
                    ungrouped_fields.push(MigratedExtraField {
                        field_type: "password".to_string(),
                        label: label.to_string(),
                        value: scalar,
                        region: String::new(),
                        postal: String::new(),
                        is_primary_username: false,
                    });
                } else if let Some(inner_val) = map.get("value")
                    && !is_empty_json_value(inner_val)
                {
                    *had_unpreserved_content = true;
                    preserve_unconsumed_member_value(
                        &derived_label(label, format_args!(".value")),
                        inner_val,
                        warn_title,
                        saw_any_passkey_cred,
                        had_unpreserved_content,
                        ungrouped_fields,
                        warnings,
                        depth + 1,
                    );
                }
                for (ck, cv) in map {
                    if matches!(ck.as_str(), "id" | "fieldType" | "value" | "label")
                        || is_empty_json_value(cv)
                    {
                        continue;
                    }
                    preserve_unconsumed_member_value(
                        &derived_label(label, format_args!(".{ck}")),
                        cv,
                        warn_title,
                        saw_any_passkey_cred,
                        had_unpreserved_content,
                        ungrouped_fields,
                        warnings,
                        depth + 1,
                    );
                }
            } else {
                for (ck, cv) in map {
                    if is_empty_json_value(cv) {
                        continue;
                    }
                    preserve_unconsumed_member_value(
                        &derived_label(label, format_args!(".{ck}")),
                        cv,
                        warn_title,
                        saw_any_passkey_cred,
                        had_unpreserved_content,
                        ungrouped_fields,
                        warnings,
                        depth + 1,
                    );
                }
            }
        }
        JsonValue::Array(arr) => {
            if arr.len() > 64 {
                *had_unpreserved_content = true;
            }
            for (idx, el) in arr.iter().take(64).enumerate() {
                preserve_unconsumed_member_value(
                    &derived_label(label, format_args!("[{idx}]")),
                    el,
                    warn_title,
                    saw_any_passkey_cred,
                    had_unpreserved_content,
                    ungrouped_fields,
                    warnings,
                    depth + 1,
                );
            }
        }
        JsonValue::Float(_) => {
            *had_unpreserved_content = true;
        }
        _ => {
            let scalar = extract_editable_str(Some(v));
            if !scalar.is_empty() {
                ungrouped_fields.push(MigratedExtraField {
                    field_type: "password".to_string(),
                    label: label.to_string(),
                    value: scalar,
                    region: String::new(),
                    postal: String::new(),
                    is_primary_username: false,
                });
            }
        }
    }
}

/// Audits BOTH `EditableField` sub-objects (`F593`/`F624`, including objects omitting `value`) AND
/// unconsumed top-level members (such as `recoveryCode` or credential-level `extensions`, `F611`)
/// across ALL canonicalized known CXF credential types (`F610`).
#[allow(clippy::too_many_arguments)]
pub(super) fn audit_known_cred_payload(
    payload: &JsonValue,
    cred_type_canon: &str,
    warn_title: &str,
    saw_any_passkey_cred: &mut bool,
    had_unpreserved_content: &mut bool,
    ungrouped_fields: &mut Vec<MigratedExtraField>,
    warnings: &mut Vec<String>,
) {
    let consumed_keys: &[&str] = match cred_type_canon {
        "passkey" => &[
            "type",
            "id",
            "credentialId",
            "credentialID",
            "rpId",
            "relyingPartyIdentifier",
            "rpID",
            "rpid",
            "key",
            "userHandle",
            "username",
            "userName",
            "user_name",
            "userDisplayName",
            "fido2Extensions",
        ],
        "basic-auth" => &["type", "id", "urls", "username", "userName", "password"],
        "totp" => &[
            "type",
            "id",
            "secret",
            "algorithm",
            "digits",
            "period",
            "issuer",
            "username",
            "userName",
        ],
        "note" => &["type", "id", "content"],
        "api-key" => &[
            "type",
            "id",
            "username",
            "userName",
            "key",
            "keyType",
            "provider",
            "apiType",
            "url",
            "validFrom",
            "expiryDate",
        ],
        "ssh-key" => &[
            "type",
            "id",
            "keyType",
            "privateKey",
            "publicKey",
            "keyFingerprint",
            "comment",
            "keyComment",
            "creationDate",
            "expiryDate",
            "keyGenerationSource",
        ],
        "wifi" => &[
            "type",
            "id",
            "ssid",
            "networkSecurityType",
            "hidden",
            "networkSecret",
            "passphrase",
            "password",
        ],
        "generated-password" => &["type", "id", "value", "password"],
        "address" => &[
            "type",
            "id",
            "streetAddress",
            "city",
            "territory",
            "country",
            "postalCode",
            "tel",
            "telephone",
        ],
        "custom-fields" => &["type", "id", "label", "fields"],
        _ => return,
    };

    if cred_type_canon != "custom-fields" && malformed_text_member(payload, "id") {
        *had_unpreserved_content = true;
        push_bounded_warning(
            warnings,
            format!("unsupported_credential_skipped:{warn_title}:malformed_editable_metadata"),
        );
    }

    let mut inspect_editable_obj = |parent_key: &str, field: &JsonValue| {
        let Some(obj) = field.as_object() else { return };
        // Type/ID metadata is meaningful even when the malformed tag is
        // an empty container. Check it before skipping metadata members (`F1175`).
        if malformed_editable_obj_metadata(field) {
            *had_unpreserved_content = true;
            let reason = if cred_type_canon == "custom-fields" {
                "malformed_custom_field"
            } else {
                "malformed_editable_metadata"
            };
            push_bounded_warning(warnings, format!("unsupported_credential_skipped:{warn_title}:{reason}"));
        }
        for (ek, ev) in obj {
            if is_empty_json_value(ev)
                || matches!(ek.as_str(), "id" | "fieldType" | "value" | "label")
            {
                continue;
            }
            if value_contains_private_key_material(ev, 0) || key_looks_like_private_key_name(ek) {
                *saw_any_passkey_cred = true;
                *had_unpreserved_content = true;
                push_bounded_warning(
                    warnings,
                    format!(
                        "unsupported_credential_skipped:{warn_title}:unrecognized_passkey_payload"
                    ),
                );
                continue;
            }
            push_bounded_warning(
                warnings,
                format!(
                    "unsupported_credential_skipped:{warn_title}:extra_editable_field_member_{}_{}",
                    truncate_warn_label(parent_key),
                    truncate_warn_label(ek)
                ),
            );
            preserve_unconsumed_member_value(
                &derived_label(parent_key, format_args!(".{ek}")),
                ev,
                warn_title,
                saw_any_passkey_cred,
                had_unpreserved_content,
                ungrouped_fields,
                warnings,
                0,
            );
        }
    };

    if cred_type_canon == "custom-fields" {
        if let Some(JsonValue::Array(fields)) = payload.get("fields") {
            for f in fields {
                let lbl = f.get_str("label").unwrap_or("field");
                inspect_editable_obj(lbl, f);
                // The value can itself be an editable field with its own metadata.
                if let Some(inner) = f.get("value") {
                    inspect_editable_obj(lbl, inner);
                }
            }
        }
    } else if cred_type_canon != "passkey"
        && let Some(map) = payload.as_object()
    {
        for (k, v) in map {
            if consumed_keys.contains(&k.as_str()) {
                inspect_editable_obj(k, v);
            }
        }
    }

    if let Some(map) = payload.as_object() {
        for (k, v) in map {
            if consumed_keys.contains(&k.as_str()) || is_empty_json_value(v) {
                continue;
            }
            if value_contains_private_key_material(v, 0) || key_looks_like_private_key_name(k) {
                *saw_any_passkey_cred = true;
                *had_unpreserved_content = true;
                push_bounded_warning(
                    warnings,
                    format!(
                        "unsupported_credential_skipped:{warn_title}:unrecognized_passkey_payload"
                    ),
                );
                continue;
            }
            push_bounded_warning(
                warnings,
                format!(
                    "unsupported_credential_skipped:{warn_title}:extra_credential_member_{cred_type_canon}_{}",
                    truncate_warn_label(k)
                ),
            );
            preserve_unconsumed_member_value(
                k,
                v,
                warn_title,
                saw_any_passkey_cred,
                had_unpreserved_content,
                ungrouped_fields,
                warnings,
                0,
            );
        }
    }
}
