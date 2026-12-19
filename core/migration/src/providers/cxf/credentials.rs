//! Per-credential-type handlers: each `absorb_*` reads one entry of a CXF item's `credentials[]` into the shared `ItemDraft`.

use crate::MigratedDevMeta;
use crate::MigratedExtraField;
use crate::MigratedFieldSection;
use crate::MigratedPasskey;
use crate::base64url_decode_flexible;
use crate::json::JsonValue;
use std::collections::BTreeSet;
use super::audit::{audit_known_cred_payload, canonical_cxf_cred_type, is_empty_json_value, preserve_unconsumed_member_value};
use super::fields::{editable_explicitly_concealed, editable_needs_protection, editable_text, extract_editable_str, extract_optional_i64_strict, extract_optional_str_strict, extract_plain_or_protected_aliases, extract_plain_or_protected_editable, extract_ssh_private_key, malformed_editable_metadata, malformed_editable_value, malformed_text_member, map_cxf_field_type, unwrap_cxf_credential};
use super::guards::{custom_fields_section_looks_like_passkey, key_looks_like_private_key_name, known_non_passkey_cred_carries_passkey_private_key, looks_like_passkey_or_private_key_cred, string_contains_binary_private_key_der, string_contains_jwk_private_key, value_contains_private_key_material};
use crate::providers::urls::{
    address_lines, parse_strict_port, shown_endpoint, shown_jump_host, shown_location,
    shown_structured_host_lines, shown_structured_jump_host_lines, url_has_embedded_userinfo,
};
use super::limits::{push_bounded_warning, truncate_warn_label};
use super::otp::{extract_single_otp_uri_identity, format_totp_value, parse_complete_unsupported_otp_uri, parse_otpauth_totp_parts_raw};
use super::passkey::{ParsedPasskey, parse_cxf_passkey, split_canonical_hmac_pair, validate_passkey_key};

pub(super) struct ApiKeyEntry {
    pub(super) username: String,
    pub(super) key: String,
    pub(super) provider: String,
    pub(super) url: String,
    pub(super) valid_from: String,
    pub(super) expiry_date: String,
    pub(super) own_fields: Vec<MigratedExtraField>,
}
pub(super) struct SshKeyEntry {
    pub(super) private_key: String,
    pub(super) public_key: String,
    pub(super) fingerprint: String,
    pub(super) comment: String,
    pub(super) creation_date: String,
    pub(super) expiry_date: String,
    pub(super) generation_source: String,
}

/// One `basic-auth` credential that is an account: what it signs in with, the addresses it
/// declared, and its own fields. Secondary accounts become protected fields on the primary.
pub(super) struct BasicAuthEntry {
    /// The name the account goes by, also when the source protects it (it is then kept as a
    /// field, `username` is empty, and this is only compared with, never shown).
    pub(super) identity: String,
    pub(super) username: String,
    pub(super) password: String,
    pub(super) urls: Vec<String>,
    pub(super) own_fields: Vec<MigratedExtraField>,
}

/// All copies of one (RP, credential ID, private key) within a source item.
pub(super) struct PasskeyGroup {
    pub(super) record: MigratedPasskey,
    pub(super) own_fields: Vec<MigratedExtraField>,
    pub(super) refused: bool,
    hmac_colon: Option<usize>,
}

/// Facts from copies of one verified key, kept separately from the fields we can save.
/// Compare only nonempty values. A refused copy never fills a gap in an accepted one.
#[derive(Default)]
pub(super) struct PasskeyObservations {
    pub(super) accepted: Option<usize>,
    refused: bool,
    handle: Option<[u8; 32]>,
    user: Option<[u8; 32]>,
    display: Option<[u8; 32]>,
    uv: Option<[u8; 32]>,
    no_uv: Option<[u8; 32]>,
    unnamed_display: bool,
    different_displays: bool,
}

impl PasskeyObservations {
    fn observe(&mut self, pk: &MigratedPasskey, title: &str, warnings: &mut Vec<String>) {
        fn differs(first: &mut Option<[u8; 32]>, value: &str) -> bool {
            if value.is_empty() { return false; }
            let digest = keyfold_crypto::sha256_bytes(value.as_bytes());
            *first.get_or_insert(digest) != digest
        }
        let (uv, no_uv) = split_canonical_hmac_pair(&pk.hmac_secret);
        self.unnamed_display |= pk.user_name.is_empty() && !pk.user_display_name.is_empty();
        self.different_displays |= differs(&mut self.display, &pk.user_display_name);
        for (conflict, field) in [
            (differs(&mut self.handle, &pk.user_handle), "user_handle"),
            (differs(&mut self.user, &pk.user_name), "username"),
            (differs(&mut self.uv, uv) || differs(&mut self.no_uv, no_uv), "hmac"),
            (self.unnamed_display && self.different_displays, "display_name"),
        ] {
            if conflict {
                self.refused = true;
                push_bounded_warning(warnings, format!(
                    "dropped_credential:{title}:duplicate_passkey_{field}_conflict:{}",
                    truncate_warn_label(&pk.rp_id)
                ));
            }
        }
    }
}

#[derive(Default)]
pub(super) struct ItemDraft {
    pub(super) basic_auth_entries: Vec<BasicAuthEntry>,
    pub(super) placeholder_basic_auth_urls: Vec<String>,
    /// Values a field gave for a host that say more than a host. Only the part that may be
    /// shown was put in the host; these are kept whole when the item is put together.
    pub(super) host_urls: Vec<String>,
    /// Additional sanitized addresses from multi-line Server/Database `host` and `jumpHost` fields (`F1263`/`F1271`).
    pub(super) extra_server_hosts: Vec<String>,
    pub(super) extra_server_jump_hosts: Vec<String>,
    pub(super) extra_db_hosts: Vec<String>,
    /// The addresses already in `placeholder_basic_auth_urls`.
    pub(super) seen_placeholder_urls: BTreeSet<String>,
    pub(super) generated_passwords: Vec<String>,
    pub(super) api_key_entries: Vec<ApiKeyEntry>,
    pub(super) ssh_key_entries: Vec<SshKeyEntry>,
    pub(super) totp_username: String,
    pub(super) totp_secret: String,
    pub(super) totp_primary_label: String,
    pub(super) note_secret_username: String,
    pub(super) note_protected_username_field: Option<MigratedExtraField>,
    pub(super) note_secret_password: String,
    pub(super) note_meta_fields: Vec<MigratedExtraField>,
    pub(super) server_meta_fields: Vec<MigratedExtraField>,
    pub(super) db_meta_fields: Vec<MigratedExtraField>,
    pub(super) api_meta_fields: Vec<MigratedExtraField>,
    pub(super) notes: String,
    pub(super) dev_meta: MigratedDevMeta,
    pub(super) passkeys: Vec<PasskeyGroup>,
    /// All verified keys participate in conflict detection, including refused copies.
    pub(super) passkey_index:
        std::collections::BTreeMap<(String, String), std::collections::BTreeMap<[u8; 32], PasskeyObservations>>,
    pub(super) sections: Vec<MigratedFieldSection>,
    pub(super) ungrouped_fields: Vec<MigratedExtraField>,
    pub(super) address_section_count: usize,
    pub(super) has_basic_auth_marker: bool,
    pub(super) has_basic_auth_cred: bool,
    pub(super) has_api_key: bool,
    pub(super) has_explicit_api_marker: bool,
    pub(super) has_ssh_key: bool,
    pub(super) has_server_meta: bool,
    pub(super) has_explicit_server_marker: bool,
    pub(super) has_database_meta: bool,
    pub(super) has_explicit_database_marker: bool,
    pub(super) has_note_only: bool,
    pub(super) has_note_marker: bool,
    pub(super) saw_any_passkey_cred: bool,
    /// Set whenever any credential in this source item was malformed or refused during parsing.
    /// Propagated to `MigratedVaultItem::has_damaged_credentials` so `overwrite` never replaces
    /// an existing healthy vault item with a damaged source item.
    pub(super) item_had_damaged_cred: bool,
    pub(super) has_declared_scope: bool,
    pub(super) raw_urls: Vec<String>,
    pub(super) primary_cred_had_malformed_urls: bool,
    /// What is left of the document-wide expansion budget when this item starts.
    pub(super) expansion_remaining: usize,
    /// Bytes charged by this item's handlers; `convert_cxf_item` adds them to the document total.
    pub(super) expanded_bytes: usize,
    /// Set when a handler asked for more than the budget allows; the import then fails.
    pub(super) expansion_overflow: bool,
}

impl ItemDraft {
    /// Reuse only the canonical encoding already verified for this exact passkey
    /// in this source item. The digest locates a candidate, equality decides.
    pub(super) fn has_verified_key(&self, rp: &str, id: &str, raw: &str) -> bool {
        self.passkey_index.get(&(rp.to_owned(), id.to_owned()))
            .and_then(|keys| keys.get(&keyfold_crypto::sha256_bytes(raw.as_bytes())))
            .and_then(|facts| facts.accepted)
            .and_then(|i| self.passkeys.get(i))
            .is_some_and(|g| g.record.private_key_pkcs8 == raw)
    }

    /// Must be called before a handler *multiplies* source text, that is, copies one outer value
    /// (issuer, user name, label) into each of several derived entries. Copying a value once is
    /// bounded by the size of the source and needs no charge. Returns `false` when the budget is
    /// exhausted; the handler must then return without building the entries.
    pub(super) fn charge_expansion(&mut self, entries: usize, bytes_per_entry: usize) -> bool {
        let bytes = entries.saturating_mul(bytes_per_entry);
        if bytes > self.expansion_remaining {
            self.expansion_overflow = true;
            return false;
        }
        self.expansion_remaining = self.expansion_remaining.saturating_sub(bytes);
        self.expanded_bytes = self.expanded_bytes.saturating_add(bytes);
        true
    }
}

/// The structured slot a Server / Database / API metadata label fills, aliases folded together.
/// Server and Database both fill `host` and `port`: those two slots are shared between them.
pub(super) fn struct_meta_slot(label_low: &str) -> Option<&'static str> {
    Some(match label_low {
        "host" => "host",
        "port" => "port",
        "jumphost" | "jump host" => "jumphost",
        "sshpublickey" | "ssh public key" => "sshpublickey",
        "dbengine" | "engine" | "database engine" => "dbengine",
        "databasename" | "database" => "databasename",
        "sslmode" | "ssl mode" => "sslmode",
        "envprefix" | "env prefix" => "envprefix",
        "scope" => "scope",
        _ => return None,
    })
}

/// The most text one generated OTP entry can take from the outer issuer and user name. The
/// stored URI carries the issuer twice (label and query) and the user once, percent-encoded,
/// which can triple every byte; the field label carries both once more.
fn otp_entry_expansion(issuer: &str, user: &str) -> usize {
    issuer.len().saturating_mul(7).saturating_add(user.len().saturating_mul(5))
}

fn split_cached_hmac_pair(hmac: &str, colon: Option<usize>) -> (&str, &str) {
    if hmac.is_empty() {
        return ("", "");
    }
    match colon {
        Some(pos) => (
            hmac.get(..pos).unwrap_or(""),
            hmac.get(pos + 1..).unwrap_or(""),
        ),
        None => (hmac, ""),
    }
}

/// Read-only per-item context shared by the credential handlers.
pub(super) struct ItemCx<'a> {
    pub(super) warn_title: &'a str,
}

/// Inspect the original credential, including the wrapper itself and its siblings.
/// Only a complete, independently verifiable key and identity on one object count.
/// This never imports a vendor field or combines pieces of different objects.
/// The ordinary passkey handler validates its own object once, even on rejection.
pub(super) fn observe_passkey_slots(
    d: &mut ItemDraft,
    value: &JsonValue,
    direct: Option<&JsonValue>,
    warn_title: &str,
    warnings: &mut Vec<String>,
) {
    match value {
        JsonValue::Object(fields) => {
            if !direct.is_some_and(|payload| std::ptr::eq(payload, value))
                && value.get_str("key").is_some()
                && let Ok(key) = validate_passkey_key(value, d)
            {
                d.saw_any_passkey_cred = true;
                let parsed = parse_cxf_passkey(value, None, key, warn_title, warnings);
                // This copy can veto its group but cannot contribute fields to it.
                let _ = record_passkey_copy(d, parsed, false, warn_title, warnings);
            }
            for child in fields.values() {
                observe_passkey_slots(d, child, direct, warn_title, warnings);
            }
        }
        JsonValue::Array(entries) => {
            for child in entries {
                observe_passkey_slots(d, child, direct, warn_title, warnings);
            }
        }
        _ => {}
    }
}

/// Unwraps, audits and dispatches one entry of `item.credentials[]` to its type handler.
pub(super) fn absorb_credential(
    d: &mut ItemDraft,
    cx: &ItemCx<'_>,
    cred: &JsonValue,
    warnings: &mut Vec<String>,
) {
    let warn_title = cx.warn_title;
    let Some((cred_type, payload, wrapper_extras)) = unwrap_cxf_credential(cred) else {
        // Even when a credential wrapper fails to unwrap (e.g. malformed Swift-encoded
        // `{"passkey":{"_0":null}}` `F549`, or a type-less passkey object carrying
        // `credentialId`/`rpId`/`userHandle`/`key` `F563`), detect passkey payloads so
        // `source_had_passkeys` stays true and `.overwrite` NEVER wipes existing passwords!
        observe_passkey_slots(d, cred, None, warn_title, warnings);
        d.saw_any_passkey_cred |= looks_like_passkey_or_private_key_cred(cred, "");
        d.item_had_damaged_cred = true;
        push_bounded_warning(
            warnings,
            format!("unsupported_credential_skipped:{warn_title}:malformed_credential"),
        );
        return;
    };
    // Canonicalize ALL CXF credential type aliases ONCE before BOTH secret auditing AND
    // conversion (`F610`) so aliases like `basicAuthentication`/`generatedPassword`/
    // `sshKey`/`apiKey`/`customFields` can NEVER bypass auditing!
    let cred_type_canon = canonical_cxf_cred_type(&cred_type);
    let cred_type_str = cred_type_canon.as_ref();
    observe_passkey_slots(d, cred, (cred_type_str == "passkey").then_some(payload), warn_title, warnings);
    // Block Passkey private keys mislabeled as non-Passkey known credentials (e.g.
    // `type: "api-key"` carrying `rpId`/`credentialId`/`userHandle` + PKCS#8 `key`, `F622`)
    // BEFORE auditing or extracting plain password/API secret fields, and before anything
    // that sits beside the payload in its wrapper is kept: a credential that is refused is
    // refused whole, and leaves no field behind.
    if known_non_passkey_cred_carries_passkey_private_key(payload, wrapper_extras, cred_type_str) {
        d.saw_any_passkey_cred = true;
        d.item_had_damaged_cred = true;
        push_bounded_warning(
            warnings,
            format!(
                "unsupported_credential_skipped:{warn_title}:unrecognized_passkey_payload"
            ),
        );
        return;
    }
    // For unrecognized credential types wrapped in Swift Codable `{"unknown": {"_0": ..., ...}}`,
    // check the ENTIRE wrapper object BEFORE keeping any sibling member (`F810`): private key
    // material or passkey markers in `_0` or beside `_0` refuse the whole credential cleanly.
    let is_known_cred_type = matches!(
        cred_type_str,
        "passkey"
            | "basic-auth"
            | "totp"
            | "note"
            | "api-key"
            | "ssh-key"
            | "wifi"
            | "generated-password"
            | "address"
            | "custom-fields"
    );
    if !is_known_cred_type
        && (looks_like_passkey_or_private_key_cred(cred, cred_type_str)
            || looks_like_passkey_or_private_key_cred(payload, cred_type_str)
            || wrapper_extras.is_some_and(|wmap| {
                wmap.iter().any(|(wk, wv)| {
                    wk != "_0"
                        && !is_empty_json_value(wv)
                        && (value_contains_private_key_material(wv, 0)
                            || key_looks_like_private_key_name(wk))
                })
            }))
    {
        d.saw_any_passkey_cred = true;
        d.item_had_damaged_cred = true;
        push_bounded_warning(
            warnings,
            format!(
                "unsupported_credential_skipped:{warn_title}:unrecognized_passkey_payload"
            ),
        );
        return;
    }
    // Validate a passkey before auditing its fields. Refused copies contribute only
    // to conflict detection, never to the output fields or account placement.
    let accepted_passkey_idx = if cred_type_str == "passkey" {
        match absorb_passkey(d, cx, payload, wrapper_extras, warnings) {
            Ok(idx) => Some(idx),
            Err(()) => {
                d.item_had_damaged_cred = true;
                return;
            }
        }
    } else {
        None
    };
    let accounts_before = d.basic_auth_entries.len();
    let mut staging_fields: Vec<MigratedExtraField> = Vec::new();
    let mut audit_had_unpreserved = false;
    // Audit sibling payloads alongside Swift Codable `_0` enum wrappers (`F625`), e.g.
    // `{"basicAuthentication": {"_0": {...}, "recoveryCode": "backup"}}`!
    // Truncate `cred_type_str` ONCE before the loop (`F940`) so a huge unknown wrapper key paired
    // with many sibling members cannot amplify warning formatting memory.
    if is_known_cred_type
        && let Some(wmap) = wrapper_extras
    {
        let warn_cred_type = truncate_warn_label(cred_type_str);
        for (wk, wv) in wmap {
            if wk == "_0" || is_empty_json_value(wv) {
                continue;
            }
            if value_contains_private_key_material(wv, 0)
                || key_looks_like_private_key_name(wk)
            {
                d.saw_any_passkey_cred = true;
                d.item_had_damaged_cred = true;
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
                    "unsupported_credential_skipped:{warn_title}:extra_wrapper_member_{warn_cred_type}_{}",
                    truncate_warn_label(wk)
                ),
            );
            preserve_unconsumed_member_value(
                wk,
                wv,
                warn_title,
                &mut d.saw_any_passkey_cred,
                &mut audit_had_unpreserved,
                &mut staging_fields,
                warnings,
                0,
            );
        }
    }
    if is_known_cred_type {
        audit_known_cred_payload(
            payload,
            cred_type_str,
            warn_title,
            &mut d.saw_any_passkey_cred,
            &mut audit_had_unpreserved,
            &mut staging_fields,
            warnings,
        );
    }
    let accepted = match cred_type_str {
        "passkey" => Ok(()),
        "basic-auth" => absorb_basic_auth(d, cx, payload, warnings),
        "totp" => absorb_totp(d, cx, payload, &mut staging_fields, warnings),
        "generated-password" => absorb_generated_password(d, cx, payload, warnings),
        "ssh-key" => absorb_ssh_key(d, cx, payload, warnings),
        "api-key" => absorb_api_key(d, cx, payload, warnings),
        "note" => absorb_note(d, cx, payload, warnings),
        "custom-fields" => absorb_custom_fields(d, cx, payload, warnings),
        "address" => absorb_address(d, cx, payload, warnings),
        "wifi" => absorb_wifi(d, cx, payload, warnings),
        _ => absorb_unknown(d, cx, payload, &cred_type, cred_type_str, warnings),
    };
    if accepted.is_err() {
        // Refused atomically: `staging_fields` is dropped and no draft state was mutated.
        d.item_had_damaged_cred = true;
        return;
    }
    if audit_had_unpreserved {
        d.item_had_damaged_cred = true;
    }
    if cred_type_str == "basic-auth"
        && d.basic_auth_entries.len() > accounts_before
        && let Some(account) = d.basic_auth_entries.last_mut()
    {
        staging_fields.append(&mut account.own_fields);
        account.own_fields = staging_fields;
    } else if let Some(pk_idx) = accepted_passkey_idx
        && let Some(group) = d.passkeys.get_mut(pk_idx)
    {
        group.own_fields.extend(staging_fields);
    } else if !staging_fields.is_empty() {
        d.ungrouped_fields.extend(staging_fields);
    }
}

/// Validates one `passkey` credential and merges it into the draft (deduplicated by credential ID + RP),
/// returning the index in `d.passkeys` that owns this credential.
fn absorb_passkey(
    d: &mut ItemDraft,
    cx: &ItemCx<'_>,
    payload: &JsonValue,
    wrapper: Option<&std::collections::BTreeMap<String, JsonValue>>,
    warnings: &mut Vec<String>,
) -> Result<usize, ()> {
    let warn_title = cx.warn_title;
    // Record source-item Passkey presence BEFORE cryptographic validation (`F516`)
    // so an unsupported/rejected key (e.g. Ed25519) still marks `source_had_passkeys`
    // and prevents `.overwrite` from clearing an existing Login's password.
    d.saw_any_passkey_cred = true;
    let key = validate_passkey_key(payload, d).map_err(|reason| {
        push_bounded_warning(warnings, format!("invalid_passkey_skipped:{warn_title}:{reason}"));
    })?;
    let parsed = parse_cxf_passkey(payload, wrapper, key, warn_title, warnings);
    record_passkey_copy(d, parsed, true, warn_title, warnings)
}

/// All copies of a verified credential participate in the same comparison.
/// Only a successfully unwrapped credential can supply a record or a field.
fn record_passkey_copy(
    d: &mut ItemDraft,
    parsed: ParsedPasskey,
    unwrapped: bool,
    warn_title: &str,
    warnings: &mut Vec<String>,
) -> Result<usize, ()> {
    let pk = parsed.record;
    let by_key = d.passkey_index.entry((pk.rp_id.clone(), pk.credential_id.clone())).or_default();
    let digest = pk.key_digest();
    if !by_key.is_empty() && !by_key.contains_key(&digest) {
        d.item_had_damaged_cred = true;
        push_bounded_warning(warnings, format!(
            "dropped_credential:{warn_title}:duplicate_passkey_key_conflict:{}",
            truncate_warn_label(&pk.rp_id)
        ));
    }
    let facts = by_key.entry(digest).or_default();
    d.item_had_damaged_cred |= !unwrapped || parsed.damaged;
    if let Some(reason) = parsed.rejection {
        push_bounded_warning(warnings, format!("invalid_passkey_skipped:{warn_title}:{reason}"));
    }
    if parsed.hmac_conflict {
        facts.refused = true;
        push_bounded_warning(warnings, format!("invalid_passkey_skipped:{warn_title}:conflicting_hmac_secret"));
    }
    facts.observe(&pk, warn_title, warnings);
    if facts.refused {
        if let Some(group) = facts.accepted.take().and_then(|at| d.passkeys.get_mut(at)) {
            group.refused = true;
            group.own_fields.clear();
        }
        return Err(());
    }
    if !unwrapped || parsed.rejection.is_some() {
        return Err(());
    }
    if let Some(at) = facts.accepted {
        let group = d.passkeys.get_mut(at).ok_or(())?;
        let existing = &mut group.record;
        if !pk.hmac_secret.is_empty() {
            if existing.hmac_secret.is_empty() {
                existing.hmac_secret = pk.hmac_secret.clone();
                group.hmac_colon = existing.hmac_secret.find(':');
            } else if existing.hmac_secret != pk.hmac_secret {
                let cached_colon = group.hmac_colon;
                let (ex_uv, ex_no_uv) =
                    split_cached_hmac_pair(&existing.hmac_secret, cached_colon);
                let (inc_uv, inc_no_uv) = split_canonical_hmac_pair(&pk.hmac_secret);
                if (ex_uv.is_empty() && !inc_uv.is_empty())
                    || (ex_no_uv.is_empty() && !inc_no_uv.is_empty())
                {
                    let merged_uv = if !ex_uv.is_empty() { ex_uv } else { inc_uv };
                    let merged_no_uv = if !ex_no_uv.is_empty() {
                        ex_no_uv
                    } else {
                        inc_no_uv
                    };
                    let new_colon = if merged_no_uv.is_empty() {
                        None
                    } else {
                        Some(merged_uv.len())
                    };
                    existing.hmac_secret =
                        match (merged_uv.is_empty(), merged_no_uv.is_empty()) {
                            (true, true) => String::new(),
                            (false, true) => merged_uv.to_string(),
                            (true, false) => format!(":{merged_no_uv}"),
                            (false, false) => format!("{merged_uv}:{merged_no_uv}"),
                        };
                    group.hmac_colon = new_colon;
                }
            }
        }
        if existing.user_name.is_empty() && !pk.user_name.is_empty() {
            existing.user_name = pk.user_name.clone();
        }
        if existing.user_display_name.is_empty() && !pk.user_display_name.is_empty() {
            existing.user_display_name = pk.user_display_name.clone();
        }
        if existing.rp_name.is_empty() && !pk.rp_name.is_empty() {
            existing.rp_name = pk.rp_name.clone();
        }
        Ok(at)
    } else {
        let at = d.passkeys.len();
        let hmac_colon = pk.hmac_secret.find(':');
        d.passkeys.push(PasskeyGroup {
            record: pk,
            own_fields: Vec::new(),
            refused: false,
            hmac_colon,
        });
        facts.accepted = Some(at);
        Ok(at)
    }
}

enum AccountSource {
    BasicAuth,
    ApiKey,
}

struct AccountNames {
    visible: String,
    identity: String,
    fields: Vec<MigratedExtraField>,
    damaged: bool,
}

/// Use the same nonblank aliases to identify an account and to detect conflicts.
/// A protected name can identify an account within the item but is never promoted
/// to the visible username. A placeholder cannot hide a later real name.
fn account_names(
    payload: &JsonValue,
    source: AccountSource,
    warn_title: &str,
    warnings: &mut Vec<String>,
) -> AccountNames {
    let (malformed, conflict) = match source {
        AccountSource::BasicAuth => ("malformed_basic_auth", "conflicting_basic_auth_username"),
        AccountSource::ApiKey => ("malformed_api_key", "conflicting_api_username"),
    };
    let mut damaged = false;
    let mut aliases: Vec<(String, bool)> = Vec::new();
    for key in ["username", "userName"] {
        let raw = payload.get(key);
        if malformed_editable_value(raw) {
            damaged = true;
            push_bounded_warning(warnings, format!("unsupported_credential_skipped:{warn_title}:{malformed}"));
            continue;
        }
        let value = extract_editable_str(raw);
        if value.is_empty() {
            continue;
        }
        let concealed = editable_needs_protection(raw);
        if let Some(existing) = aliases.iter_mut().find(|(v, _)| v.trim() == value.trim()) {
            // The same persisted username stays protected in either alias order.
            if concealed && !existing.1 {
                *existing = (value, true);
            }
        } else {
            aliases.push((value, concealed));
        }
    }
    let mut real = aliases.iter().map(|(v, _)| v.trim()).filter(|s| !s.is_empty());
    let first = real.next().unwrap_or_default();
    if real.any(|name| name != first) {
        damaged = true;
        push_bounded_warning(warnings, format!("dropped_credential:{warn_title}:{conflict}"));
    }
    let mut identity = first.to_string();
    let mut visible = String::new();
    let mut fields = Vec::new();
    let mut emitted_primary_protected = false;
    for (value, concealed) in aliases {
        if !concealed {
            if value.trim().is_empty() {
                continue;
            }
            if visible.is_empty() {
                identity = value.trim().to_string();
                visible = value;
                continue;
            }
        }
        let is_primary_protected = concealed
            && visible.is_empty()
            && !emitted_primary_protected
            && !value.trim().is_empty();
        if is_primary_protected {
            emitted_primary_protected = true;
        }
        let label = match (&source, concealed) {
            (AccountSource::BasicAuth, true) if is_primary_protected => "Username (Protected)",
            (AccountSource::BasicAuth, true) => "Username (Protected Alias)",
            (AccountSource::BasicAuth, false) => "Username (Alias)",
            (AccountSource::ApiKey, true) if is_primary_protected => "API Username (Protected)",
            (AccountSource::ApiKey, true) => "API Username (Protected Alias)",
            (AccountSource::ApiKey, false) => "API Username (Alias)",
        };
        fields.push(MigratedExtraField {
            field_type: if concealed { "password" } else { "text" }.to_string(),
            label: label.to_string(),
            value,
            region: String::new(),
            postal: String::new(),
            is_primary_username: is_primary_protected,
        });
    }
    if !visible.trim().is_empty() {
        for f in &mut fields {
            f.is_primary_username = false;
        }
    }
    AccountNames { visible, identity, fields, damaged }
}

/// Collects one `basic-auth` credential (username/password plus its own URL scope).
fn absorb_basic_auth(
    d: &mut ItemDraft,
    cx: &ItemCx<'_>,
    payload: &JsonValue,
    warnings: &mut Vec<String>,
) -> Result<(), ()> {
    let warn_title = cx.warn_title;
    // Keep each basic-auth credential's declared URLs strictly scoped to that
    // credential so secondary credentials never widen the primary password's
    // autofill domains (`F280`), and report malformed `urls` payloads (`F303`).
    let (cred_urls, cred_had_malformed_urls) =
        super::item::read_scope_urls(payload, warn_title, warnings);
    let p_raw = payload.get("password");
    let password_malformed = malformed_editable_value(p_raw);
    if password_malformed {
        push_bounded_warning(
            warnings,
            format!(
                "unsupported_credential_skipped:{warn_title}:malformed_basic_auth"
            ),
        );
    }
    let names = account_names(payload, AccountSource::BasicAuth, warn_title, warnings);
    let has_real_username = !names.identity.is_empty();
    let had_malformed_cred_field = cred_had_malformed_urls || names.damaged;
    let p = extract_editable_str(p_raw);
    if password_malformed
        || (names.damaged && !has_real_username)
        || (!has_real_username && p.is_empty() && had_malformed_cred_field)
    {
        // Corrupted `basic-auth`: refuse atomically without leaking fields (`A3`/`B2`).
        return Err(());
    }
    if had_malformed_cred_field {
        d.item_had_damaged_cred = true;
    }
    // Distinguish a legitimate empty `basic-auth` placeholder (used only to keep untagged
    // bookmark Logins as `login`) from an actual credential carrying a non-empty username or
    // password (`F441`).
    d.has_basic_auth_marker = true;
    if has_real_username || !p.is_empty() {
        d.has_basic_auth_cred = true;
    }
    // A credential with a user name or a password is an account, also when its only user
    // name is a protected one (which is kept as a field and not as the account's name).
    if has_real_username || !p.is_empty() {
        if d.basic_auth_entries.is_empty() && cred_had_malformed_urls {
            d.has_declared_scope = true;
            d.primary_cred_had_malformed_urls = true;
        }
        d.basic_auth_entries.push(BasicAuthEntry {
            identity: names.identity,
            username: names.visible,
            password: p,
            urls: cred_urls,
            own_fields: names.fields,
        });
    } else {
        d.ungrouped_fields.extend(names.fields);
        // Not an account: what it carries belongs to the item.
        // Preserve URL-only `basic-auth` placeholder scope WITHOUT letting it
        // occupy slot 0 and demote a later real username/password credential (`F475`).
        if !cred_urls.is_empty() {
            d.has_declared_scope = true;
        }
        for cu in cred_urls {
            if d.seen_placeholder_urls.insert(cu.clone()) {
                d.placeholder_basic_auth_urls.push(cu);
            }
        }
    }
    Ok(())
}

/// A credential that holds several one-time codes gives each code the issuer and account its
/// own URI names. The credential's outer issuer or user name is then kept as a field of its
/// own when no code took it over, so it is in the vault like everything else the source held.
fn keep_unused_otp_identity(
    fields: &mut Vec<MigratedExtraField>,
    issuer: &str,
    issuer_used: bool,
    user: &str,
    user_used: bool,
) {
    for (label, value, used) in [("OTP Issuer", issuer, issuer_used), ("OTP Account", user, user_used)] {
        if !used && !value.is_empty() {
            fields.push(MigratedExtraField {
                field_type: "text".to_string(),
                label: label.to_string(),
                value: value.to_string(),
                region: String::new(),
                postal: String::new(),
                is_primary_username: false,
            });
        }
    }
}

/// The user name a `totp` credential gives for itself.
fn totp_outer_user(payload: &JsonValue) -> &str {
    ["username", "userName"]
        .into_iter()
        .find_map(|name| payload.get_str(name).map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("")
}

/// Collects one `totp` credential, expanding multi-entry / migration URIs losslessly.
fn absorb_totp(
    d: &mut ItemDraft,
    cx: &ItemCx<'_>,
    payload: &JsonValue,
    fields: &mut Vec<MigratedExtraField>,
    warnings: &mut Vec<String>,
) -> Result<(), ()> {
    let warn_title = cx.warn_title;
    if malformed_editable_value(payload.get("secret")) {
        push_bounded_warning(
            warnings,
            format!("unsupported_credential_skipped:{warn_title}:malformed_totp"),
        );
    }
    let raw_secret = extract_editable_str(payload.get("secret"));
    let trimmed_secret = raw_secret.trim();
    if trimmed_secret.is_empty() {
        // Without a seed there is no code to import; refuse atomically (`F811`).
        let carries_text = |name: &str| payload.get_str(name).is_some_and(|s| !s.trim().is_empty());
        if carries_text("issuer") || carries_text("username") || carries_text("userName") {
            push_bounded_warning(
                warnings,
                format!("unsupported_credential_skipped:{warn_title}:totp_without_secret"),
            );
        }
        return Err(());
    }
    let alg_opt = extract_optional_str_strict(payload.get("algorithm"));
    let digits_opt = extract_optional_i64_strict(payload.get("digits"));
    let period_opt = extract_optional_i64_strict(payload.get("period"));
    let issuer_opt = extract_optional_str_strict(payload.get("issuer"));
    let user_a_opt = extract_optional_str_strict(payload.get("username"));
    let user_b_opt = extract_optional_str_strict(payload.get("userName"));
    // Distinguish omitted TOTP identity members from explicitly provided malformed ones (`F886`),
    // e.g. `username: ["bob"]` or conflicting `username` vs `userName`, so damaged identity
    // always sets `item_had_damaged_cred` and blocks `overwrite` from clobbering healthy logins.
    if issuer_opt.is_err() || user_a_opt.is_err() || user_b_opt.is_err() {
        d.item_had_damaged_cred = true;
        push_bounded_warning(
            warnings,
            format!("unsupported_credential_skipped:{warn_title}:malformed_totp_identity"),
        );
    }
    if let (Ok(Some(a)), Ok(Some(b))) = (&user_a_opt, &user_b_opt)
        && a != b
    {
        d.item_had_damaged_cred = true;
        // totp_outer_user selects the first nonblank name. Keep the other on this item.
        keep_unused_otp_identity(fields, "", true, b, false);
        push_bounded_warning(
            warnings,
            format!("dropped_credential:{warn_title}:conflicting_totp_username"),
        );
    }
    let issuer = payload
        .get_str("issuer")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("");
    let otp_user = totp_outer_user(payload);
    let make_totp_label = |iss: &str, usr: &str| -> String {
        if !iss.is_empty() && !usr.is_empty() {
            format!("{iss} ({usr})")
        } else if !iss.is_empty() {
            iss.to_string()
        } else if !usr.is_empty() {
            usr.to_string()
        } else {
            "TOTP".to_string()
        }
    };
    let secret_low = trimmed_secret.to_ascii_lowercase();
    // Route ANY URI-containing or multi-line TOTP secret through lossless URI
    // handling (`F566`) so prefixed URIs (`OTP: otpauth://...&algorithm=SHA256&digits=8`)
    // NEVER silently drop algorithm/digits via lossy embedded-URI extraction!
    let is_otp_uri = secret_low.contains("otpauth://")
        || secret_low.contains("otpauth-migration://")
        || secret_low.contains("://")
        || trimmed_secret.contains('\n')
        || trimmed_secret.contains('\r');
    let outer_params_malformed =
        alg_opt.is_err() || digits_opt.is_err() || period_opt.is_err();
    if outer_params_malformed {
        // Explicit malformed outer parameter (`digits: "abc"`, non-string `algorithm`, etc.):
        // preserve raw secret as concealed field (`F350`), flag damaged credential, and still
        // keep unambiguous single-URI account attribution (`F879`).
        d.item_had_damaged_cred = true;
        push_bounded_warning(
            warnings,
            format!(
                "unsupported_credential_skipped:{warn_title}:malformed_totp_params"
            ),
        );
        let uri_id = extract_single_otp_uri_identity(trimmed_secret);
        let eff_user = if !otp_user.is_empty() {
            otp_user
        } else {
            uri_id.as_ref().and_then(|(_, acc)| acc.as_deref()).unwrap_or("")
        };
        let eff_issuer = if !issuer.is_empty() {
            issuer
        } else {
            uri_id.as_ref().and_then(|(iss, _)| iss.as_deref()).unwrap_or("")
        };
        fields.push(MigratedExtraField {
            field_type: "password".to_string(),
            label: make_totp_label(eff_issuer, eff_user),
            value: trimmed_secret.to_string(),
            region: String::new(),
            postal: String::new(),
            is_primary_username: false,
        });
        return Ok(());
    }
    let explicit_alg = alg_opt.unwrap_or(None);
    let explicit_digits = digits_opt.unwrap_or(None);
    let explicit_period = period_opt.unwrap_or(None);

    if is_otp_uri {
        // Preserve URI-encoded parameters (`algorithm`, `digits`, `period`, `issuer`, `account`)
        // instead of resetting to SHA1/6/30 when outer fields are omitted (`F350`), AND merge
        // non-conflicting explicit outer parameters (e.g. URI carries only `?secret=...` while
        // outer CXF specifies `algorithm`/`digits`/`period`, `F368`).
        let norm_alg_id = |s: &str| -> String {
            match s.trim().to_ascii_lowercase().as_str() {
                "" | "sha1" | "sha-1" => "SHA1".to_string(),
                "sha256" | "sha-256" => "SHA256".to_string(),
                "sha512" | "sha-512" => "SHA512".to_string(),
                other => other.to_ascii_uppercase(),
            }
        };
        let has_outer_override = explicit_alg.is_some()
            || explicit_digits.is_some()
            || explicit_period.is_some();
        let lossless_matching_list = if !has_outer_override {
            keyfold_crypto::parse_otp_inputs_lossless(trimmed_secret).ok()
        } else if secret_low.contains("otpauth-migration://") {
            // For `otpauth-migration://` URIs (alone or mixed with `otpauth://totp/` lines in
            // either order, `F889`/`F917`) paired with outer CXF parameters, distinguish agreeing
            // outer parameters (valid lossless conversion) from true conflicts!
            keyfold_crypto::parse_otp_inputs_lossless(trimmed_secret).ok().filter(|list| {
                list.iter().all(|parsed| {
                    let parsed_alg = match parsed.algorithm {
                        keyfold_crypto::TotpAlgorithm::Sha1 => "SHA1",
                        keyfold_crypto::TotpAlgorithm::Sha256 => "SHA256",
                    };
                    explicit_alg.as_deref().is_none_or(|oa| norm_alg_id(oa) == parsed_alg)
                        && explicit_digits.is_none_or(|od| od == i64::from(parsed.digits))
                        && explicit_period.is_none_or(|op| op == parsed.period as i64)
                })
            })
        } else {
            None
        };
        if let Some(parsed_list) = lossless_matching_list {
            let is_multi_account = parsed_list.len() > 1;
            if is_multi_account
                && !d.charge_expansion(parsed_list.len(), otp_entry_expansion(issuer, otp_user))
            {
                return Ok(());
            }
            let (mut outer_issuer_used, mut outer_user_used) = (!is_multi_account, !is_multi_account);
            for parsed in parsed_list {
                let alg_str = match parsed.algorithm {
                    keyfold_crypto::TotpAlgorithm::Sha1 => "SHA1",
                    keyfold_crypto::TotpAlgorithm::Sha256 => "SHA256",
                };
                // For multi-account `otpauth-migration://` URIs, preserve each
                // embedded account's own issuer & account identity (`F418`), using
                // outer fields ONLY to fill empty embedded values.
                let emb_issuer = parsed.issuer.as_deref().unwrap_or("").trim();
                let emb_user = parsed.account.as_deref().unwrap_or("").trim();
                let eff_issuer = if is_multi_account {
                    if !emb_issuer.is_empty() {
                        emb_issuer
                    } else {
                        issuer
                    }
                } else if !issuer.is_empty() {
                    issuer
                } else {
                    emb_issuer
                };
                let eff_user = if is_multi_account {
                    if !emb_user.is_empty() {
                        emb_user
                    } else {
                        otp_user
                    }
                } else if !otp_user.is_empty() {
                    otp_user
                } else {
                    emb_user
                };
                outer_issuer_used |= eff_issuer == issuer;
                outer_user_used |= eff_user == otp_user;
                // What the URI itself says and the credential's own fields override.
                keep_unused_otp_identity(fields, emb_issuer, emb_issuer == eff_issuer, emb_user, emb_user == eff_user);
                if d.totp_username.is_empty() && !eff_user.is_empty() {
                    d.totp_username = eff_user.to_string();
                }
                let stored_val = format_totp_value(
                    parsed.secret.as_str(),
                    alg_str,
                    i64::from(parsed.digits),
                    parsed.period as i64,
                    eff_issuer,
                    eff_user,
                );
                let label = make_totp_label(eff_issuer, eff_user);
                if d.totp_secret.is_empty() {
                    d.totp_secret = stored_val;
                    d.totp_primary_label = label;
                } else {
                    fields.push(MigratedExtraField {
                        field_type: "otp".to_string(),
                        label,
                        value: stored_val,
                        region: String::new(),
                        postal: String::new(),
                        is_primary_username: false,
                    });
                }
            }
            keep_unused_otp_identity(fields, issuer, outer_issuer_used, otp_user, outer_user_used);
            return Ok(());
        }
        if has_outer_override && secret_low.starts_with("otpauth://totp/") {
            // Split multi-URI / multiline `secret` values BEFORE single-URI outer
            // parameter merging (`F551`) so a second `otpauth://` URI is NEVER
            // swallowed into URI #1's query string without warning!
            let scheme_count = secret_low.matches("otpauth://").count()
                + secret_low.matches("otpauth-migration://").count();
            let has_newlines =
                trimmed_secret.contains('\n') || trimmed_secret.contains('\r');
            let uri_candidates: Option<Vec<&str>> = if scheme_count == 1 && !has_newlines {
                Some(vec![trimmed_secret])
            } else {
                let lines: Vec<&str> = trimmed_secret
                    .split(['\n', '\r'])
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .collect();
                let parts: Vec<&str> = if lines.len() > 1 {
                    lines
                } else {
                    let tokens: Vec<&str> = trimmed_secret.split_whitespace().collect();
                    if tokens.len() >= scheme_count {
                        tokens
                    } else {
                        Vec::new()
                    }
                };
                let all_single_totp = !parts.is_empty()
                    && parts.iter().all(|part| {
                        let pl = part.to_ascii_lowercase();
                        pl.starts_with("otpauth://totp/")
                            && (pl.matches("otpauth://").count()
                                + pl.matches("otpauth-migration://").count())
                                == 1
                    });
                all_single_totp.then_some(parts)
            };
            if let Some(uri_list) = uri_candidates {
                let norm_alg_id = |s: &str| -> String {
                    match s.trim().to_ascii_lowercase().as_str() {
                        "" | "sha1" | "sha-1" => "SHA1".to_string(),
                        "sha256" | "sha-256" => "SHA256".to_string(),
                        "sha512" | "sha-512" => "SHA512".to_string(),
                        other => other.to_ascii_uppercase(),
                    }
                };
                #[allow(clippy::type_complexity)]
                let mut merged_results: Vec<(bool, String, String, String, String, String)> =
                    Vec::with_capacity(uri_list.len());
                let mut merge_conflict = false;
                let mut all_parsed_ok = true;
                let is_multi_uri = uri_list.len() > 1;
                let (mut outer_issuer_used, mut outer_user_used) = (!is_multi_uri, !is_multi_uri);
                if is_multi_uri
                    && !d.charge_expansion(
                        uri_list.len(),
                        // Every merged entry repeats the outer issuer and user and the outer
                        // algorithm name.
                        // One more copy of the user name is held per entry until the
                        // merge is finished.
                        otp_entry_expansion(issuer, otp_user)
                            .saturating_add(otp_user.len())
                            .saturating_add(explicit_alg.as_deref().map_or(0, str::len)),
                    )
                {
                    return Ok(());
                }
                for uri_str in uri_list {
                    // Reject whitespace inside a single `otpauth://` candidate (`F595`,
                    // e.g. `otpauth://totp/a?secret=AAA\tBBB`) so trailing seeds aren't merged!
                    if uri_str.chars().any(char::is_whitespace) {
                        all_parsed_ok = false;
                        break;
                    }
                    let Some(uri_parts) = parse_otpauth_totp_parts_raw(uri_str) else {
                        all_parsed_ok = false;
                        break;
                    };
                    let alg_conflict = match (&uri_parts.algorithm, &explicit_alg) {
                        (Some(ua), Some(oa)) => norm_alg_id(ua) != norm_alg_id(oa),
                        _ => false,
                    };
                    let digits_conflict = match (uri_parts.digits, explicit_digits) {
                        (Some(ud), Some(od)) => ud != od,
                        _ => false,
                    };
                    let period_conflict = match (uri_parts.period, explicit_period) {
                        (Some(up), Some(op)) => up != op,
                        _ => false,
                    };
                    if alg_conflict
                        || digits_conflict
                        || period_conflict
                        || uri_parts.malformed_param
                    {
                        merge_conflict = true;
                        break;
                    }
                    let eff_alg = explicit_alg
                        .as_deref()
                        .or(uri_parts.algorithm.as_deref())
                        .map(norm_alg_id)
                        .unwrap_or_else(|| "SHA1".to_string());
                    let eff_digits = explicit_digits.or(uri_parts.digits).unwrap_or(6);
                    let eff_period = explicit_period.or(uri_parts.period).unwrap_or(30);
                    // Preserve each URI's own issuer & account identity when merging
                    // outer params across multiple URIs (`F600`), matching the
                    // no-override multi-account branch!
                    let emb_issuer = uri_parts.issuer.as_deref().unwrap_or("").trim();
                    let emb_user = uri_parts.account.as_deref().unwrap_or("").trim();
                    let eff_issuer = if is_multi_uri {
                        if !emb_issuer.is_empty() {
                            emb_issuer
                        } else {
                            issuer
                        }
                    } else if !issuer.is_empty() {
                        issuer
                    } else {
                        emb_issuer
                    };
                    let eff_user = if is_multi_uri {
                        if !emb_user.is_empty() {
                            emb_user
                        } else {
                            otp_user
                        }
                    } else if !otp_user.is_empty() {
                        otp_user
                    } else {
                        emb_user
                    };
                    // The value is the URI's `secret`, already taken out and decoded. It is read
                    // as Base32 and nothing else: read as "anything a seed can be written as",
                    // a second URI packed into it would hand over its seed and lose its own
                    // algorithm, digits and period.
                    outer_issuer_used |= eff_issuer == issuer;
                    outer_user_used |= eff_user == otp_user;
                    let unused_emb_issuer = if emb_issuer == eff_issuer {
                        String::new()
                    } else {
                        emb_issuer.to_string()
                    };
                    let unused_emb_user = if emb_user == eff_user {
                        String::new()
                    } else {
                        emb_user.to_string()
                    };
                    if let Some(secret) = keyfold_crypto::decode_base32_secret(&uri_parts.secret)
                        .ok()
                        .and_then(|bytes| keyfold_crypto::encode_base32_secret(&bytes).ok())
                        .map(|z| z.as_str().to_string())
                    {
                        if (eff_alg == "SHA1" || eff_alg == "SHA256")
                            && (eff_digits == 6 || eff_digits == 8)
                            && (1..=300).contains(&eff_period)
                        {
                            let stored_val = format_totp_value(
                                &secret,
                                &eff_alg,
                                eff_digits,
                                eff_period,
                                eff_issuer,
                                eff_user,
                            );
                            let label = make_totp_label(eff_issuer, eff_user);
                            merged_results.push((
                                true,
                                stored_val,
                                label,
                                eff_user.to_string(),
                                unused_emb_issuer,
                                unused_emb_user,
                            ));
                        } else if eff_digits > 0 && eff_period > 0 {
                            let merged_uri = format_totp_value(
                                &secret,
                                &eff_alg,
                                eff_digits,
                                eff_period,
                                eff_issuer,
                                eff_user,
                            );
                            let label = make_totp_label(eff_issuer, eff_user);
                            merged_results.push((
                                false,
                                merged_uri,
                                label,
                                eff_user.to_string(),
                                unused_emb_issuer,
                                unused_emb_user,
                            ));
                        } else {
                            all_parsed_ok = false;
                            break;
                        }
                    } else {
                        all_parsed_ok = false;
                        break;
                    }
                }
                if merge_conflict {
                    d.item_had_damaged_cred = true;
                    push_bounded_warning(
                        warnings,
                        format!(
                            "unsupported_credential_skipped:{warn_title}:conflicting_totp_params"
                        ),
                    );
                    let outer_desc = format!(
                        "{trimmed_secret} [outer alg={}, digits={}, period={}]",
                        explicit_alg.as_deref().unwrap_or(""),
                        explicit_digits.map(|d| d.to_string()).unwrap_or_default(),
                        explicit_period.map(|p| p.to_string()).unwrap_or_default()
                    );
                    let uri_id = extract_single_otp_uri_identity(trimmed_secret);
                    let eff_user = if !otp_user.is_empty() {
                        otp_user
                    } else {
                        uri_id.as_ref().and_then(|(_, acc)| acc.as_deref()).unwrap_or("")
                    };
                    let eff_issuer = if !issuer.is_empty() {
                        issuer
                    } else {
                        uri_id.as_ref().and_then(|(iss, _)| iss.as_deref()).unwrap_or("")
                    };
                    fields.push(MigratedExtraField {
                        field_type: "password".to_string(),
                        label: make_totp_label(eff_issuer, eff_user),
                        value: outer_desc,
                        region: String::new(),
                        postal: String::new(),
                        is_primary_username: false,
                    });
                    return Ok(());
                }
                if all_parsed_ok && !merged_results.is_empty() {
                    for (is_otp, val, label, eff_user, unused_emb_issuer, unused_emb_user) in merged_results {
                        keep_unused_otp_identity(
                            fields,
                            &unused_emb_issuer,
                            unused_emb_issuer.is_empty(),
                            &unused_emb_user,
                            unused_emb_user.is_empty(),
                        );
                        if is_otp {
                            if d.totp_username.is_empty() && !eff_user.is_empty() {
                                d.totp_username = eff_user.clone();
                            }
                            if d.totp_secret.is_empty() {
                                d.totp_secret = val;
                                d.totp_primary_label = label;
                            } else {
                                fields.push(MigratedExtraField {
                                    field_type: "otp".to_string(),
                                    label,
                                    value: val,
                                    region: String::new(),
                                    postal: String::new(),
                                    is_primary_username: false,
                                });
                            }
                        } else {
                            fields.push(MigratedExtraField {
                                field_type: "password".to_string(),
                                label,
                                value: val,
                                region: String::new(),
                                postal: String::new(),
                                is_primary_username: false,
                            });
                        }
                    }
                    keep_unused_otp_identity(fields, issuer, outer_issuer_used, otp_user, outer_user_used);
                    return Ok(());
                }
            }
        }
        // Distinguish structurally complete but unsupported OTP URIs (e.g. valid SHA512 / 7-digit /
        // HOTP with valid Base32 secret & counter) from damaged/seedless/conflicting URIs
        // (`F850`/`F865`/`F906`): when outer CXF parameters agree with a complete unsupported URI
        // (e.g. HOTP `digits=6` + outer `digits: 6`), treat it as healthy rather than conflicting!
        let is_hotp_uri = secret_low.starts_with("otpauth://hotp/");
        let complete_parts = parse_complete_unsupported_otp_uri(trimmed_secret).filter(|parts| {
            if !has_outer_override {
                return true;
            }
            let uri_alg = parts
                .algorithm
                .as_deref()
                .map(norm_alg_id)
                .unwrap_or_else(|| "SHA1".to_string());
            let alg_ok = explicit_alg
                .as_deref()
                .is_none_or(|oa| norm_alg_id(oa) == uri_alg);
            let digits_ok = explicit_digits.is_none_or(|od| od == parts.digits.unwrap_or(6));
            let period_ok = if is_hotp_uri {
                explicit_period.is_none()
            } else {
                explicit_period.is_none_or(|op| op == parts.period.unwrap_or(30))
            };
            alg_ok && digits_ok && period_ok
        });
        let complete_unsupported = complete_parts.is_some();
        let outer_conflict = has_outer_override && !complete_unsupported;
        if !complete_unsupported {
            d.item_had_damaged_cred = true;
        }
        if outer_conflict {
            push_bounded_warning(
                warnings,
                format!(
                    "unsupported_credential_skipped:{warn_title}:conflicting_totp_params"
                ),
            );
        } else if !complete_unsupported {
            push_bounded_warning(
                warnings,
                format!(
                    "unsupported_credential_skipped:{warn_title}:unparsed_totp_uri"
                ),
            );
        }
        // Unconvertible OTP URI (e.g. SHA512, 7-digit, HOTP, or damaged/seedless URI):
        // preserve the exact original URI (plus any conflicting outer overrides) as a
        // protected concealed field (`F348`/`F350`/`F368`/`F906`).
        let preserved_val = if outer_conflict {
            format!(
                "{trimmed_secret} [outer alg={}, digits={}, period={}]",
                explicit_alg.as_deref().unwrap_or(""),
                explicit_digits.map(|d| d.to_string()).unwrap_or_default(),
                explicit_period.map(|p| p.to_string()).unwrap_or_default()
            )
        } else {
            trimmed_secret.to_string()
        };
        let fallback_id = if complete_parts.is_none() {
            extract_single_otp_uri_identity(trimmed_secret)
        } else {
            None
        };
        let eff_user = if !otp_user.is_empty() {
            otp_user
        } else {
            complete_parts
                .as_ref()
                .and_then(|p| p.account.as_deref())
                .or_else(|| fallback_id.as_ref().and_then(|(_, acc)| acc.as_deref()))
                .map(str::trim)
                .unwrap_or("")
        };
        let eff_issuer = if !issuer.is_empty() {
            issuer
        } else {
            complete_parts
                .as_ref()
                .and_then(|p| p.issuer.as_deref())
                .or_else(|| fallback_id.as_ref().and_then(|(iss, _)| iss.as_deref()))
                .map(str::trim)
                .unwrap_or("")
        };
        fields.push(MigratedExtraField {
            field_type: "password".to_string(),
            label: make_totp_label(eff_issuer, eff_user),
            value: preserved_val,
            region: String::new(),
            postal: String::new(),
            is_primary_username: false,
        });
        return Ok(());
    }

    let alg_raw = explicit_alg.as_deref().unwrap_or("sha1").trim();
    let alg_low = alg_raw.to_ascii_lowercase();
    let digits = explicit_digits.unwrap_or(6);
    let period = explicit_period.unwrap_or(30);
    let raw_base32_secret: Option<String> =
        keyfold_crypto::decode_base32_secret(trimmed_secret)
            .ok()
            .and_then(|bytes| keyfold_crypto::encode_base32_secret(&bytes).ok())
            .map(|z| z.as_str().to_string());
    if let Some(secret) = raw_base32_secret {
        let alg_norm = match alg_low.as_str() {
            "" | "sha1" | "sha-1" => Some("SHA1"),
            "sha256" | "sha-256" => Some("SHA256"),
            _ => None,
        };
        if let Some(alg_str) = alg_norm
            && (digits == 6 || digits == 8)
            && (1..=300).contains(&period)
        {
            if d.totp_username.is_empty() && !otp_user.is_empty() {
                d.totp_username = otp_user.to_string();
            }
            let stored_val = format_totp_value(&secret, alg_str, digits, period, issuer, otp_user);
            let label = make_totp_label(issuer, otp_user);
            if d.totp_secret.is_empty() {
                d.totp_secret = stored_val;
                d.totp_primary_label = label;
            } else {
                fields.push(MigratedExtraField {
                    field_type: "otp".to_string(),
                    label,
                    value: stored_val,
                    region: String::new(),
                    postal: String::new(),
                    is_primary_username: false,
                });
            }
            Ok(())
        } else if digits > 0 && period > 0 {
            // Valid RFC 4648 secret with parameters outside Keyfold's native TOTP engine
            // (e.g. Apple CXP `algorithm=SHA512` or `digits=7`, `F348`): preserve full
            // lossless `otpauth://totp/...` URI as a protected concealed custom field!
            let canonical_alg = match alg_low.as_str() {
                "" | "sha1" | "sha-1" => "SHA1".to_string(),
                "sha256" | "sha-256" => "SHA256".to_string(),
                "sha512" | "sha-512" => "SHA512".to_string(),
                _ => alg_raw.to_ascii_uppercase(),
            };
            let preserved_uri = format_totp_value(
                &secret,
                &canonical_alg,
                digits,
                period,
                issuer,
                otp_user,
            );
            fields.push(MigratedExtraField {
                field_type: "password".to_string(),
                label: make_totp_label(issuer, otp_user),
                value: preserved_uri,
                region: String::new(),
                postal: String::new(),
                is_primary_username: false,
            });
            Ok(())
        } else {
            push_bounded_warning(
                warnings,
                format!(
                    "unsupported_credential_skipped:{warn_title}:totp_{}_{digits}_{period}",
                    truncate_warn_label(&alg_low)
                ),
            );
            Err(())
        }
    } else {
        push_bounded_warning(
            warnings,
            format!("unsupported_credential_skipped:{warn_title}:invalid_totp"),
        );
        Err(())
    }
}

enum PasswordSource {
    Generated,
    Wifi,
}

/// One credential may spell its password in several ways. Preserve distinct
/// values as secrets, but only an unambiguous choice may replace a stored item.
fn password_aliases(
    d: &mut ItemDraft,
    source: PasswordSource,
    payload: &JsonValue,
    warn_title: &str,
    warnings: &mut Vec<String>,
) -> Result<Vec<String>, ()> {
    let (keys, malformed, conflict): (&[&str], _, _) = match source {
        PasswordSource::Generated => (
            &["value", "password"], "malformed_generated_password", "conflicting_generated_password",
        ),
        PasswordSource::Wifi => (
            &["networkSecret", "passphrase", "password"], "malformed_wifi", "conflicting_wifi_secret",
        ),
    };
    let mut passwords = Vec::new();
    let mut damaged = false;
    for key in keys {
        let raw = payload.get(key);
        if malformed_editable_value(raw) {
            damaged = true;
            continue;
        }
        let value = extract_editable_str(raw);
        if !value.is_empty() && !passwords.contains(&value) {
            passwords.push(value);
        }
    }
    if damaged {
        push_bounded_warning(warnings, format!("unsupported_credential_skipped:{warn_title}:{malformed}"));
        if passwords.is_empty() {
            return Err(());
        }
    }
    if passwords.len() > 1 {
        damaged = true;
        let prefix = match source {
            PasswordSource::Generated => "dropped_credential",
            PasswordSource::Wifi => "unsupported_credential_skipped",
        };
        push_bounded_warning(warnings, format!("{prefix}:{warn_title}:{conflict}"));
    }
    d.item_had_damaged_cred |= damaged;
    Ok(passwords)
}

fn absorb_generated_password(
    d: &mut ItemDraft,
    cx: &ItemCx<'_>,
    payload: &JsonValue,
    warnings: &mut Vec<String>,
) -> Result<(), ()> {
    let values = password_aliases(d, PasswordSource::Generated, payload, cx.warn_title, warnings)?;
    if values.is_empty() {
        push_bounded_warning(
            warnings,
            format!(
                "unsupported_credential_skipped:{}:malformed_generated_password",
                cx.warn_title
            ),
        );
        return Err(());
    }
    d.generated_passwords.extend(values);
    Ok(())
}

/// Collects one `ssh-key` credential.
fn absorb_ssh_key(
    d: &mut ItemDraft,
    cx: &ItemCx<'_>,
    payload: &JsonValue,
    warnings: &mut Vec<String>,
) -> Result<(), ()> {
    let warn_title = cx.warn_title;
    let mut ssh_fields: Vec<MigratedExtraField> = Vec::new();
    let (priv_k, priv_k_malformed) =
        extract_ssh_private_key(payload.get("privateKey"), warn_title, warnings);
    let mut had_malformed = priv_k_malformed;
    let pub_raw = payload.get("publicKey");
    let fp_raw = payload.get("keyFingerprint");
    let created_raw = payload.get("creationDate");
    let expiry_raw = payload.get("expiryDate");
    let gen_raw = payload.get("keyGenerationSource");
    let pub_text = editable_text(pub_raw);
    let pub_malformed = match pub_text {
        Ok(None) => false,
        Ok(Some(s)) => s.trim().is_empty(),
        Err(()) => true,
    };
    if pub_malformed
        || [fp_raw, created_raw, expiry_raw, gen_raw]
            .into_iter()
            .any(malformed_editable_value)
    {
        had_malformed = true;
        push_bounded_warning(
            warnings,
            format!("unsupported_credential_skipped:{warn_title}:malformed_ssh_key"),
        );
    }
    if ["comment", "keyComment"]
        .into_iter()
        .any(|k| malformed_editable_value(payload.get(k)))
    {
        had_malformed = true;
    }
    let pub_k = if pub_malformed {
        String::new()
    } else {
        extract_plain_or_protected_editable(
            pub_raw,
            "SSH Public Key (Protected)",
            &mut ssh_fields,
        )
    };
    let fp = extract_plain_or_protected_editable(
        fp_raw,
        "SSH Fingerprint (Protected)",
        &mut ssh_fields,
    );
    let comment = extract_plain_or_protected_aliases(
        payload,
        &["comment", "keyComment"],
        "SSH Comment (Protected)",
        "SSH Comment (Alias)",
        "conflicting_ssh_comment",
        "malformed_ssh_key",
        warn_title,
        &mut ssh_fields,
        warnings,
    );
    let creation_date = extract_plain_or_protected_editable(
        created_raw,
        "SSH Created (Protected)",
        &mut ssh_fields,
    );
    let expiry_date = extract_plain_or_protected_editable(
        expiry_raw,
        "SSH Expiry (Protected)",
        &mut ssh_fields,
    );
    let generation_source = extract_plain_or_protected_editable(
        gen_raw,
        "SSH Source (Protected)",
        &mut ssh_fields,
    );
    let has_ssh_key_material = !priv_k.trim().is_empty()
        || matches!(pub_text, Ok(Some(s)) if !s.trim().is_empty());
    let has_any_ssh_data = !priv_k.trim().is_empty()
        || !pub_k.trim().is_empty()
        || !fp.trim().is_empty()
        || !comment.trim().is_empty()
        || !creation_date.trim().is_empty()
        || !expiry_date.trim().is_empty()
        || !generation_source.trim().is_empty();
    if priv_k_malformed || !has_ssh_key_material {
        if !had_malformed {
            push_bounded_warning(
                warnings,
                format!("unsupported_credential_skipped:{warn_title}:malformed_ssh_key"),
            );
        }
        return Err(());
    }
    if had_malformed {
        d.item_had_damaged_cred = true;
    }
    d.has_ssh_key = true;
    d.ungrouped_fields.extend(ssh_fields);
    if has_any_ssh_data {
        d.ssh_key_entries.push(SshKeyEntry {
            private_key: priv_k,
            public_key: pub_k,
            fingerprint: fp,
            comment,
            creation_date,
            expiry_date,
            generation_source,
        });
    }
    Ok(())
}

/// Collects one `api-key` credential.
fn absorb_api_key(
    d: &mut ItemDraft,
    cx: &ItemCx<'_>,
    payload: &JsonValue,
    warnings: &mut Vec<String>,
) -> Result<(), ()> {
    let warn_title = cx.warn_title;
    let mut api_fields: Vec<MigratedExtraField> = Vec::new();
    let mut api_host_urls: Vec<String> = Vec::new();
    let key_raw = payload.get("key");
    let url_raw = payload.get("url");
    let valid_from_raw = payload.get("validFrom");
    let exp_raw = payload.get("expiryDate");
    let key_malformed = malformed_editable_value(key_raw);
    let mut had_malformed = key_malformed;
    if key_malformed
        || [url_raw, valid_from_raw, exp_raw]
            .into_iter()
            .any(malformed_editable_value)
    {
        had_malformed = true;
        push_bounded_warning(
            warnings,
            format!(
                "unsupported_credential_skipped:{warn_title}:malformed_api_key"
            ),
        );
    }
    if ["keyType", "provider", "apiType"]
        .into_iter()
        .any(|k| malformed_editable_value(payload.get(k)))
    {
        had_malformed = true;
    }
    let key_val = extract_editable_str(key_raw);
    let names = account_names(payload, AccountSource::ApiKey, warn_title, warnings);
    had_malformed |= names.damaged;
    let user_val = names.visible;
    api_fields.extend(names.fields);
    let key_type = extract_plain_or_protected_aliases(
        payload,
        &["keyType", "provider", "apiType"],
        "API Provider (Protected)",
        "API Provider (Alias)",
        "conflicting_api_provider",
        "malformed_api_key",
        warn_title,
        &mut api_fields,
        warnings,
    );
    // Keep `shown_endpoint` display + `URL Credentials` preservation for `fieldType: "url"` on
    // the dedicated API endpoint slot (`F1179`), while still honoring explicit concealed tags.
    let url_val = {
        let extracted = extract_editable_str(url_raw);
        if editable_explicitly_concealed(url_raw) && !extracted.is_empty() {
            api_fields.push(MigratedExtraField {
                field_type: "password".to_string(),
                label: "API Endpoint (Protected)".to_string(),
                value: extracted,
                region: String::new(),
                postal: String::new(),
                is_primary_username: false,
            });
            String::new()
        } else {
            shown_endpoint(&extracted, &mut api_host_urls)
        }
    };
    let valid_from = extract_plain_or_protected_editable(
        valid_from_raw,
        "API Valid From (Protected)",
        &mut api_fields,
    );
    let exp_val = extract_plain_or_protected_editable(
        exp_raw,
        "API Expiry (Protected)",
        &mut api_fields,
    );
    let has_any_api_data = !key_val.is_empty()
        || !user_val.is_empty()
        || !names.identity.is_empty()
        || !key_type.is_empty()
        || !url_val.is_empty()
        || !valid_from.is_empty()
        || !exp_val.is_empty();
    if key_malformed
        || (!has_any_api_data && api_fields.is_empty() && api_host_urls.is_empty() && had_malformed)
    {
        return Err(());
    }
    if had_malformed {
        d.item_had_damaged_cred = true;
    }
    d.has_api_key = true;
    d.host_urls.extend(api_host_urls);
    if has_any_api_data {
        d.api_key_entries.push(ApiKeyEntry {
            username: user_val,
            key: key_val,
            provider: key_type,
            url: url_val,
            valid_from,
            expiry_date: exp_val,
            own_fields: api_fields,
        });
    } else {
        for f in &mut api_fields {
            f.is_primary_username = false;
        }
        d.ungrouped_fields.extend(api_fields);
    }
    Ok(())
}

/// Collects one `note` credential.
fn absorb_note(
    d: &mut ItemDraft,
    cx: &ItemCx<'_>,
    payload: &JsonValue,
    warnings: &mut Vec<String>,
) -> Result<(), ()> {
    let warn_title = cx.warn_title;
    let raw_content = payload.get("content");
    if !matches!(editable_text(raw_content), Ok(Some(_))) {
        push_bounded_warning(
            warnings,
            format!("unsupported_credential_skipped:{warn_title}:malformed_note"),
        );
        return Err(());
    }
    // Preserve explicit `fieldType: "concealed-string"` confidentiality (`F341`).
    let mut note_fields: Vec<MigratedExtraField> = Vec::new();
    let content = extract_plain_or_protected_editable(
        raw_content,
        "Note (Protected)",
        &mut note_fields,
    );
    d.has_note_only = true;
    d.ungrouped_fields.extend(note_fields);
    if !content.is_empty() {
        if !d.notes.is_empty() {
            d.notes.push_str("\n\n");
        }
        d.notes.push_str(&content);
    }
    Ok(())
}

/// Collects one `custom-fields` credential, including Keyfold metadata groups written by the exporter.
fn absorb_custom_fields(
    d: &mut ItemDraft,
    cx: &ItemCx<'_>,
    payload: &JsonValue,
    warnings: &mut Vec<String>,
) -> Result<(), ()> {
    let warn_title = cx.warn_title;
    let sec_name = payload.get_str("label").unwrap_or("").trim().to_string();
    let raw_group_id = payload.get_str("id").unwrap_or("");
    let decoded_group_id = base64url_decode_flexible(raw_group_id)
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_else(|| raw_group_id.to_string());
    let group_id = decoded_group_id.as_str();
    let is_user_tagged = group_id == "keyfold.user";
    // Resolve Keyfold metadata groups by explicit binary ID FIRST (`F457`) so
    // translated/edited section labels (e.g. `"数据库"`) never drop non-Login kind
    // isolation; retain legacy English label matching ONLY when `id` is empty.
    let meta_kind: Option<&'static str> = if is_user_tagged {
        None
    } else {
        match group_id {
            "keyfold.meta.server" => Some("Keyfold Server"),
            "keyfold.meta.database" => Some("Keyfold Database"),
            "keyfold.meta.api" => Some("Keyfold API"),
            "keyfold.meta.note" => Some("Keyfold Secure Note"),
            "" => match sec_name.as_str() {
                "Keyfold Server" => Some("Keyfold Server"),
                "Keyfold Database" => Some("Keyfold Database"),
                "Keyfold API" => Some("Keyfold API"),
                "Keyfold Secure Note" => Some("Keyfold Secure Note"),
                _ => None,
            },
            _ => None,
        }
    };
    let is_explicit_meta_group = matches!(
        group_id,
        "keyfold.meta.server"
            | "keyfold.meta.database"
            | "keyfold.meta.api"
            | "keyfold.meta.note"
    );
    // Block passkey-shaped `custom-fields` sections BEFORE applying group metadata
    // markers (`F799`), refusing atomically so wrapper fields are dropped cleanly!
    if let Some(JsonValue::Array(fields)) = payload.get("fields")
        && custom_fields_section_looks_like_passkey(&sec_name, fields)
    {
        d.saw_any_passkey_cred = true;
        push_bounded_warning(
            warnings,
            format!(
                "unsupported_credential_skipped:{warn_title}:unrecognized_passkey_payload"
            ),
        );
        return Err(());
    }
    let malformed_group = malformed_text_member(payload, "label") || malformed_text_member(payload, "id");
    if malformed_group {
        push_bounded_warning(warnings, format!("unsupported_credential_skipped:{warn_title}:malformed_custom_group"));
    }
    let mut remaining_fields = Vec::new();
    let mut had_malformed_field = malformed_group;
    let mut consumed_any = false;
    let fields_non_empty;
    match payload.get("fields") {
        Some(JsonValue::Array(fields)) => {
            fields_non_empty = !fields.is_empty();
            for f in fields {
                if !matches!(f, JsonValue::Object(_)) {
                    had_malformed_field = true;
                    push_bounded_warning(
                        warnings,
                        format!(
                            "unsupported_credential_skipped:{warn_title}:malformed_custom_field"
                        ),
                    );
                    continue;
                }
                let raw_label = f.get_str("label").unwrap_or("").trim().to_string();
                let label_low = raw_label.to_ascii_lowercase();
                let raw_val = f.get("value");
                // When routing metadata is malformed, keep a readable value protected
                // without guessing its role or clearing a stored primary password.
                let malformed_routing = malformed_editable_metadata(f)
                    || raw_val.is_some_and(malformed_editable_metadata);
                had_malformed_field |= malformed_routing;
                // A field is concealed when it says so itself or when the value it wraps
                // says so (`{"value": {"fieldType": "concealed-string", "value": "1234"}}`).
                // Likewise, when the outer field omits `fieldType` or leaves it as generic
                // `"string"`, inherit an inner `fieldType` such as `"url"` (`F795`).
                let outer_ftype = f.get_str("fieldType").map(str::trim).filter(|s| !s.is_empty());
                let inner_ftype = raw_val
                    .and_then(|v| v.get_str("fieldType"))
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let raw_ftype = if malformed_group
                    || editable_explicitly_concealed(Some(f))
                    || editable_explicitly_concealed(raw_val)
                {
                    "concealed-string"
                } else {
                    match outer_ftype {
                        Some(ft) if !ft.eq_ignore_ascii_case("string") => ft,
                        _ => inner_ftype.or(outer_ftype).unwrap_or("string"),
                    }
                };
                if malformed_editable_value(raw_val) {
                    had_malformed_field = true;
                    push_bounded_warning(
                        warnings,
                        format!(
                            "unsupported_credential_skipped:{warn_title}:malformed_custom_field"
                        ),
                    );
                    continue;
                }
                let is_note_primary_password = !malformed_group
                    && !malformed_routing
                    && matches!(meta_kind, Some("Keyfold Secure Note"))
                    && (is_explicit_meta_group || (group_id.is_empty() && d.raw_urls.is_empty()))
                    && label_low == "password"
                    && (raw_ftype.eq_ignore_ascii_case("concealed-string")
                        || raw_ftype.eq_ignore_ascii_case("string"));
                let is_note_primary_username = !malformed_group
                    && !malformed_routing
                    && matches!(meta_kind, Some("Keyfold Secure Note"))
                    && label_low == "username"
                    && ((is_explicit_meta_group && raw_ftype.eq_ignore_ascii_case("concealed-string"))
                        || ((is_explicit_meta_group
                            || (group_id.is_empty() && d.raw_urls.is_empty()))
                            && raw_ftype.eq_ignore_ascii_case("string")));
                let is_explicit_totp = raw_ftype.eq_ignore_ascii_case("totp");
                let is_server_ssh_public_key = !malformed_group
                    && !malformed_routing
                    && matches!(meta_kind, Some("Keyfold Server"))
                    && matches!(label_low.as_str(), "sshpublickey" | "ssh public key")
                    && raw_ftype.eq_ignore_ascii_case("string")
                    && (is_explicit_meta_group || (group_id.is_empty() && d.raw_urls.is_empty()));
                // Explicitly declared Server / Database identity-bearing fields (`host`, `port`,
                // `jumpHost`, `databaseName`) with `value: null` or omitted `value` must mark
                // damaged regardless of `fieldType` (`string`, `url`, `concealed-string`, ...)
                // so `scope.urls` backfill cannot overwrite a healthy record (`F1239`/`F1253`).
                let is_struct_meta_endpoint = !malformed_group
                    && !malformed_routing
                    && (is_explicit_meta_group || (group_id.is_empty() && d.raw_urls.is_empty()))
                    && match meta_kind {
                        Some("Keyfold Server") => {
                            matches!(label_low.as_str(), "host" | "port" | "jumphost" | "jump host")
                        }
                        Some("Keyfold Database") => matches!(
                            label_low.as_str(),
                            "host" | "port" | "databasename" | "database"
                        ),
                        _ => false,
                    };
                let missing_or_null_val = matches!(raw_val, None | Some(JsonValue::Null))
                    || raw_val
                        .and_then(JsonValue::as_object)
                        .is_some_and(|m| matches!(m.get("value"), None | Some(JsonValue::Null)));
                if (is_note_primary_password
                    || is_note_primary_username
                    || is_explicit_totp
                    || is_server_ssh_public_key
                    || is_struct_meta_endpoint)
                    && missing_or_null_val
                {
                    had_malformed_field = true;
                    push_bounded_warning(
                        warnings,
                        format!(
                            "unsupported_credential_skipped:{warn_title}:malformed_custom_field"
                        ),
                    );
                    continue;
                }
                if is_server_ssh_public_key
                    && !matches!(editable_text(raw_val), Ok(Some(s)) if !s.trim().is_empty())
                {
                    had_malformed_field = true;
                    push_bounded_warning(
                        warnings,
                        format!("unsupported_credential_skipped:{warn_title}:malformed_ssh_key"),
                    );
                    continue;
                }
                let val = extract_editable_str(raw_val);
                if val.is_empty() {
                    continue;
                }
                // Defense-in-depth (`F576`/`F591`/`F609`): UNCONDITIONALLY block
                // binary DER PKCS#8/SEC1 AND JWK Passkey private key material from
                // entering custom fields or UI previews regardless of section name!
                if string_contains_binary_private_key_der(&val)
                    || string_contains_jwk_private_key(&val)
                {
                    d.saw_any_passkey_cred = true;
                    had_malformed_field = true;
                    push_bounded_warning(
                        warnings,
                        format!(
                            "unsupported_credential_skipped:{warn_title}:unrecognized_passkey_payload"
                        ),
                    );
                    continue;
                }
                let mut consumed = false;
                // Keyfold-exported Server/Database/API metadata ALWAYS uses `fieldType: "string"`
                // and `id: "keyfold.meta.*"` (with backward-compat for untagged domainless exports),
                // so user custom d.sections with reserved names or concealed secrets are NEVER
                // swallowed or downgraded (`F234`).
                // A structured slot holds one value. A second field for the same slot stays an
                // ordinary field of its section instead of replacing the first one. The slot
                // is looked up in every group, because Server and Database share the address
                // and the port: a Server `host` must not replace a Database `host` either.
                let slot_already_filled = matches!(
                    meta_kind,
                    Some("Keyfold Server" | "Keyfold Database" | "Keyfold API")
                ) && struct_meta_slot(&label_low).is_some_and(|slot| {
                    [&d.server_meta_fields, &d.db_meta_fields, &d.api_meta_fields]
                        .into_iter()
                        .flatten()
                        .any(|f| struct_meta_slot(&f.label.to_ascii_lowercase()) == Some(slot))
                });
                // Explicitly declared standalone `port` on Server / Database metadata that fails
                // strict port syntax (`1..=65535`) must mark damaged while preserving the raw
                // value (`F1286`), preventing silent fallback to default port 22/5432 on overwrite.
                if is_struct_meta_endpoint
                    && label_low == "port"
                    && !slot_already_filled
                    && !val.trim().is_empty()
                    && parse_strict_port(val.trim()).is_none()
                {
                    had_malformed_field = true;
                    push_bounded_warning(
                        warnings,
                        format!(
                            "unsupported_credential_skipped:{warn_title}:malformed_custom_field"
                        ),
                    );
                }
                let allow_struct_meta = raw_ftype.eq_ignore_ascii_case("string")
                    && !slot_already_filled
                    && (is_explicit_meta_group
                        || (group_id.is_empty() && d.raw_urls.is_empty()));
                if let Some(mk) = meta_kind.filter(|_| !malformed_group && !malformed_routing) {
                    match (mk, label_low.as_str()) {
                        ("Keyfold Server", "itemkind")
                            if allow_struct_meta && val.eq_ignore_ascii_case("server") =>
                        {
                            d.has_server_meta = true;
                            d.has_explicit_server_marker = true;
                            consumed = true;
                        }
                        ("Keyfold Server", "host") if allow_struct_meta => {
                            // Shown in the clear: only the part of each line that may be, checking
                            // every non-blank line individually so a valid first line cannot mask a
                            // broken second line (`F1233`/`F1237`/`F1241`).
                            let (host, had_hostless_line) =
                                shown_structured_host_lines(&val, &mut d.host_urls, shown_location);
                            if had_hostless_line {
                                had_malformed_field = true;
                                push_bounded_warning(
                                    warnings,
                                    format!("unsupported_credential_skipped:{warn_title}:invalid_url_scope"),
                                );
                            }
                            let mut host_lines = address_lines(&host);
                            let primary_host = host_lines.next().unwrap_or("").to_string();
                            for extra in host_lines {
                                d.extra_server_hosts.push(extra.to_string());
                            }
                            d.dev_meta.host = primary_host;
                            d.server_meta_fields.push(MigratedExtraField {
                                field_type: "text".to_string(),
                                label: raw_label.clone(),
                                value: host,
                                region: String::new(),
                                postal: String::new(),
                                is_primary_username: false,
                            });
                            d.has_server_meta = true;
                            if is_explicit_meta_group {
                                d.has_explicit_server_marker = true;
                            }
                            consumed = true;
                        }
                        ("Keyfold Server", "port") if allow_struct_meta => {
                            d.dev_meta.port = val.clone();
                            d.server_meta_fields.push(MigratedExtraField {
                                field_type: "text".to_string(),
                                label: raw_label.clone(),
                                value: val.clone(),
                                region: String::new(),
                                postal: String::new(),
                                is_primary_username: false,
                            });
                            d.has_server_meta = true;
                            if is_explicit_meta_group {
                                d.has_explicit_server_marker = true;
                            }
                            consumed = true;
                        }
                        ("Keyfold Server", "jumphost" | "jump host") if allow_struct_meta => {
                            // Shown in the clear, and put into the command to copy: the
                            // host and the user to reach it as, without a password, handling
                            // comma-separated multi-hop OpenSSH chains hop-by-hop (`F1292`).
                            let (jump_host, had_hostless_line) =
                                shown_structured_jump_host_lines(&val, &mut d.host_urls);
                            if had_hostless_line {
                                had_malformed_field = true;
                                push_bounded_warning(
                                    warnings,
                                    format!("unsupported_credential_skipped:{warn_title}:invalid_url_scope"),
                                );
                            }
                            let mut jump_lines = address_lines(&jump_host);
                            let primary_jump = jump_lines.next().unwrap_or("").to_string();
                            for extra in jump_lines {
                                d.extra_server_jump_hosts.push(extra.to_string());
                            }
                            d.dev_meta.jump_host = primary_jump;
                            d.server_meta_fields.push(MigratedExtraField {
                                field_type: "text".to_string(),
                                label: raw_label.clone(),
                                value: jump_host,
                                region: String::new(),
                                postal: String::new(),
                                is_primary_username: false,
                            });
                            d.has_server_meta = true;
                            if is_explicit_meta_group {
                                d.has_explicit_server_marker = true;
                            }
                            consumed = true;
                        }
                        ("Keyfold Server", "sshpublickey" | "ssh public key")
                            if allow_struct_meta =>
                        {
                            // Require literal non-blank text for SSH public keys in server
                            // metadata (`F1184`), matching `absorb_ssh_key`'s `editable_text` check.
                            match editable_text(raw_val) {
                                Ok(Some(pub_str)) if !pub_str.trim().is_empty() => {
                                    if d.dev_meta.ssh_public_key.is_empty() {
                                        d.dev_meta.ssh_public_key = pub_str.to_string();
                                    }
                                    d.server_meta_fields.push(MigratedExtraField {
                                        field_type: "text".to_string(),
                                        label: raw_label.clone(),
                                        value: pub_str.to_string(),
                                        region: String::new(),
                                        postal: String::new(),
                                        is_primary_username: false,
                                    });
                                    d.has_server_meta = true;
                                    if is_explicit_meta_group {
                                        d.has_explicit_server_marker = true;
                                    }
                                    consumed = true;
                                }
                                _ => {
                                    had_malformed_field = true;
                                    push_bounded_warning(
                                        warnings,
                                        format!(
                                            "unsupported_credential_skipped:{warn_title}:malformed_ssh_key"
                                        ),
                                    );
                                    consumed = true;
                                }
                            }
                        }
                        ("Keyfold Database", "itemkind")
                            if allow_struct_meta && val.eq_ignore_ascii_case("database") =>
                        {
                            d.has_database_meta = true;
                            d.has_explicit_database_marker = true;
                            consumed = true;
                        }
                        ("Keyfold Database", "host") if allow_struct_meta => {
                            // Shown in the clear: only the part of each line that may be (`F1241`).
                            let (host, had_hostless_line) =
                                shown_structured_host_lines(&val, &mut d.host_urls, shown_location);
                            if had_hostless_line {
                                had_malformed_field = true;
                                push_bounded_warning(
                                    warnings,
                                    format!("unsupported_credential_skipped:{warn_title}:invalid_url_scope"),
                                );
                            }
                            let mut host_lines = address_lines(&host);
                            let primary_host = host_lines.next().unwrap_or("").to_string();
                            for extra in host_lines {
                                d.extra_db_hosts.push(extra.to_string());
                            }
                            d.dev_meta.host = primary_host;
                            d.db_meta_fields.push(MigratedExtraField {
                                field_type: "text".to_string(),
                                label: raw_label.clone(),
                                value: host,
                                region: String::new(),
                                postal: String::new(),
                                is_primary_username: false,
                            });
                            d.has_database_meta = true;
                            if is_explicit_meta_group {
                                d.has_explicit_database_marker = true;
                            }
                            consumed = true;
                        }
                        ("Keyfold Database", "port") if allow_struct_meta => {
                            d.dev_meta.port = val.clone();
                            d.db_meta_fields.push(MigratedExtraField {
                                field_type: "text".to_string(),
                                label: raw_label.clone(),
                                value: val.clone(),
                                region: String::new(),
                                postal: String::new(),
                                is_primary_username: false,
                            });
                            d.has_database_meta = true;
                            if is_explicit_meta_group {
                                d.has_explicit_database_marker = true;
                            }
                            consumed = true;
                        }
                        ("Keyfold Database", "dbengine" | "engine" | "database engine")
                            if allow_struct_meta =>
                        {
                            d.dev_meta.db_engine = val.clone();
                            d.db_meta_fields.push(MigratedExtraField {
                                field_type: "text".to_string(),
                                label: raw_label.clone(),
                                value: val.clone(),
                                region: String::new(),
                                postal: String::new(),
                                is_primary_username: false,
                            });
                            d.has_database_meta = true;
                            if is_explicit_meta_group {
                                d.has_explicit_database_marker = true;
                            }
                            consumed = true;
                        }
                        ("Keyfold Database", "databasename" | "database")
                            if allow_struct_meta =>
                        {
                            d.dev_meta.database_name = val.clone();
                            d.db_meta_fields.push(MigratedExtraField {
                                field_type: "text".to_string(),
                                label: raw_label.clone(),
                                value: val.clone(),
                                region: String::new(),
                                postal: String::new(),
                                is_primary_username: false,
                            });
                            d.has_database_meta = true;
                            if is_explicit_meta_group {
                                d.has_explicit_database_marker = true;
                            }
                            consumed = true;
                        }
                        ("Keyfold Database", "sslmode" | "ssl mode") if allow_struct_meta => {
                            d.dev_meta.ssl_mode = val.clone();
                            d.db_meta_fields.push(MigratedExtraField {
                                field_type: "text".to_string(),
                                label: raw_label.clone(),
                                value: val.clone(),
                                region: String::new(),
                                postal: String::new(),
                                is_primary_username: false,
                            });
                            d.has_database_meta = true;
                            if is_explicit_meta_group {
                                d.has_explicit_database_marker = true;
                            }
                            consumed = true;
                        }
                        ("Keyfold API", "envprefix" | "env prefix") if allow_struct_meta => {
                            d.dev_meta.env_prefix = val.clone();
                            d.api_meta_fields.push(MigratedExtraField {
                                field_type: "text".to_string(),
                                label: raw_label.clone(),
                                value: val.clone(),
                                region: String::new(),
                                postal: String::new(),
                                is_primary_username: false,
                            });
                            d.has_api_key = true;
                            consumed = true;
                        }
                        ("Keyfold API", "scope") if allow_struct_meta => {
                            d.dev_meta.scope = val.clone();
                            d.api_meta_fields.push(MigratedExtraField {
                                field_type: "text".to_string(),
                                label: raw_label.clone(),
                                value: val.clone(),
                                region: String::new(),
                                postal: String::new(),
                                is_primary_username: false,
                            });
                            d.has_api_key = true;
                            consumed = true;
                        }
                        ("Keyfold Secure Note", "password")
                            if (is_explicit_meta_group
                                || (group_id.is_empty() && d.raw_urls.is_empty()))
                                && (raw_ftype.eq_ignore_ascii_case("concealed-string")
                                    || raw_ftype.eq_ignore_ascii_case("string")) =>
                        {
                            if d.note_secret_password.is_empty() {
                                d.note_secret_password = val.clone();
                                // Match the fallback branch (`F908`/`F1201`): treat missing or
                                // whitespace-only outer/inner `fieldType` as undeclared and
                                // default Secure Note passwords to `concealed-string`.
                                let effective_ftype =
                                    if outer_ftype.is_none() && inner_ftype.is_none() {
                                        "concealed-string"
                                    } else {
                                        raw_ftype
                                    };
                                d.note_meta_fields.push(MigratedExtraField {
                                    field_type: map_cxf_field_type(effective_ftype, &raw_label)
                                        .to_string(),
                                    label: raw_label.clone(),
                                    value: val.clone(),
                                    region: String::new(),
                                    postal: String::new(),
                                    is_primary_username: false,
                                });
                                d.has_note_only = true;
                                d.has_note_marker = true;
                                consumed = true;
                            }
                        }
                        // Never promote a third-party `concealed-string` field labeled
                        // "username" into plaintext top-level `username` (`F282`).
                        ("Keyfold Secure Note", "username") if allow_struct_meta => {
                            if d.note_secret_username.is_empty()
                                && d.note_protected_username_field.is_none()
                                && !val.trim().is_empty()
                            {
                                d.note_secret_username = val.trim().to_string();
                                d.note_meta_fields.push(MigratedExtraField {
                                    field_type: map_cxf_field_type(raw_ftype, &raw_label)
                                    .to_string(),
                                    label: raw_label.clone(),
                                    value: val.clone(),
                                    region: String::new(),
                                    postal: String::new(),
                                    is_primary_username: false,
                                });
                                d.has_note_only = true;
                                d.has_note_marker = true;
                                consumed = true;
                            }
                        }
                        // Keyfold-exported Secure Note with a protected primary username carries
                        // `id: keyfold.meta.note` + `concealed-string` `username` (`F1128`).
                        // Keep it concealed (never setting plaintext `note_secret_username`) and
                        // restrict strictly to `is_explicit_meta_group` so untagged third-party
                        // groups (`F282`) are never granted primary ownership.
                        ("Keyfold Secure Note", "username")
                            if is_explicit_meta_group
                                && raw_ftype.eq_ignore_ascii_case("concealed-string") =>
                        {
                            if d.note_secret_username.is_empty()
                                && d.note_protected_username_field.is_none()
                                && !val.trim().is_empty()
                            {
                                d.note_protected_username_field = Some(MigratedExtraField {
                                    field_type: "password".to_string(),
                                    label: raw_label.clone(),
                                    value: val.clone(),
                                    region: String::new(),
                                    postal: String::new(),
                                    is_primary_username: false,
                                });
                                d.has_note_only = true;
                                d.has_note_marker = true;
                                consumed = true;
                            }
                        }
                        ("Keyfold Secure Note", "itemkind")
                            if allow_struct_meta && val.eq_ignore_ascii_case("securenote") =>
                        {
                            d.note_meta_fields.push(MigratedExtraField {
                                field_type: "text".to_string(),
                                label: raw_label.clone(),
                                value: val.clone(),
                                region: String::new(),
                                postal: String::new(),
                                is_primary_username: false,
                            });
                            d.has_note_only = true;
                            d.has_note_marker = true;
                            consumed = true;
                        }
                        ("Keyfold Secure Note", "noteformat")
                            if allow_struct_meta && d.dev_meta.note_format.is_empty() =>
                        {
                            d.dev_meta.note_format = val.clone();
                            d.note_meta_fields.push(MigratedExtraField {
                                field_type: "text".to_string(),
                                label: raw_label.clone(),
                                value: val.clone(),
                                region: String::new(),
                                postal: String::new(),
                                is_primary_username: false,
                            });
                            d.has_note_only = true;
                            d.has_note_marker = true;
                            consumed = true;
                        }
                        _ => {}
                    }
                }
                if consumed {
                    consumed_any = true;
                } else {
                    // Preserve default concealed semantics for duplicate `"password"` fields in
                    // `Keyfold Secure Note` groups when `fieldType` is omitted (`F908`), matching
                    // the primary slot rule so field protection never depends on field order.
                    let effective_ftype = if matches!(meta_kind, Some("Keyfold Secure Note"))
                        && label_low == "password"
                        && outer_ftype.is_none()
                        && inner_ftype.is_none()
                    {
                        "concealed-string"
                    } else {
                        raw_ftype
                    };
                    let ftype = map_cxf_field_type(effective_ftype, &raw_label);
                    if ftype == "otp" {
                        if push_custom_otp_field(
                            d,
                            &raw_label,
                            val,
                            &mut remaining_fields,
                            warn_title,
                            warnings,
                        ) {
                            had_malformed_field = true;
                        }
                        if d.expansion_overflow {
                            return Ok(());
                        }
                    } else {
                        let base_label = if raw_label.is_empty() {
                            "Field".to_string()
                        } else {
                            raw_label
                        };
                        let declares_url = ftype == "url"
                            || outer_ftype.is_some_and(|ft| ft.eq_ignore_ascii_case("url"))
                            || inner_ftype.is_some_and(|ft| ft.eq_ignore_ascii_case("url"));
                        let safe_ftype = if declares_url && url_has_embedded_userinfo(&val) {
                            "password"
                        } else {
                            ftype
                        };
                        // A host or jump host of a Server or Database group that did not get
                        // the structured slot (an earlier field has it) is shown in the clear
                        // whenever it is not a protected field (`F781`/`F808`): strip credentials
                        // and queries for EVERY plaintext type (`text`, `url`, `email`, `tel`, ...).
                        let in_host_group = matches!(meta_kind, Some("Keyfold Server" | "Keyfold Database"));
                        let is_protected_field = matches!(safe_ftype, "password" | "question");
                        let host_show_fn: Option<fn(&str, &mut Vec<String>) -> String> =
                            if in_host_group {
                                match struct_meta_slot(&label_low) {
                                    Some("host") => Some(shown_location),
                                    Some("jumphost") => Some(shown_jump_host),
                                    _ => None,
                                }
                            } else {
                                None
                            };
                        let (val, had_hostless_line) = match host_show_fn {
                            Some(show_one) if !is_protected_field => {
                                shown_structured_host_lines(&val, &mut d.host_urls, show_one)
                            }
                            Some(show_one) => {
                                // Keep protected URL/concealed host values verbatim inside the
                                // protected field, while still validating every line for hostless
                                // damage so broken sources cannot overwrite healthy items (`F1248`).
                                let mut discard_noted = Vec::new();
                                let (_, bad) =
                                    shown_structured_host_lines(&val, &mut discard_noted, show_one);
                                (val, bad)
                            }
                            None => (val, false),
                        };
                        if had_hostless_line {
                            had_malformed_field = true;
                            push_bounded_warning(
                                warnings,
                                format!(
                                    "unsupported_credential_skipped:{warn_title}:invalid_url_scope"
                                ),
                            );
                        }
                        remaining_fields.push(MigratedExtraField {
                            field_type: safe_ftype.to_string(),
                            label: base_label,
                            value: val,
                            region: String::new(),
                            postal: String::new(),
                            is_primary_username: false,
                        });
                    }
                }
            }
        }
        _ => {
            push_bounded_warning(
                warnings,
                format!(
                    "unsupported_credential_skipped:{warn_title}:malformed_custom_fields"
                ),
            );
            return Err(());
        }
    }
    // Refuse atomically when every field in a non-empty `fields` array failed to parse (`F836`),
    // dropping wrapper sibling fields AND setting no explicit item-kind markers (`F834`).
    if fields_non_empty && !consumed_any && remaining_fields.is_empty() && had_malformed_field {
        return Err(());
    }
    if had_malformed_field {
        d.item_had_damaged_cred = true;
    }
    match group_id {
        "keyfold.meta.server" => {
            d.has_server_meta = true;
            d.has_explicit_server_marker = true;
        }
        "keyfold.meta.database" => {
            d.has_database_meta = true;
            d.has_explicit_database_marker = true;
        }
        "keyfold.meta.api" => {
            d.has_explicit_api_marker = true;
        }
        "keyfold.meta.note" => {
            d.has_note_marker = true;
        }
        _ => {}
    }
    if !remaining_fields.is_empty() {
        if sec_name.is_empty() {
            d.ungrouped_fields.extend(remaining_fields);
        } else {
            d.sections.push(MigratedFieldSection {
                name: sec_name,
                fields: remaining_fields,
            });
        }
    }
    Ok(())
}

/// Collects one `address` credential as its own field section.
fn absorb_address(
    d: &mut ItemDraft,
    cx: &ItemCx<'_>,
    payload: &JsonValue,
    warnings: &mut Vec<String>,
) -> Result<(), ()> {
    let warn_title = cx.warn_title;
    let street_raw = payload.get("streetAddress");
    let city_raw = payload.get("city");
    let territory_raw = payload.get("territory");
    let country_raw = payload.get("country");
    let postal_raw = payload.get("postalCode");
    let mut had_malformed = false;
    if [street_raw, city_raw, territory_raw, country_raw, postal_raw]
        .into_iter()
        .any(malformed_editable_value)
    {
        had_malformed = true;
        push_bounded_warning(
            warnings,
            format!(
                "unsupported_credential_skipped:{warn_title}:malformed_address"
            ),
        );
    }
    if ["tel", "telephone"]
        .into_iter()
        .any(|k| malformed_editable_value(payload.get(k)))
    {
        had_malformed = true;
    }
    // Keep each CXF address credential in its own structured section (`Address`,
    // `Address 2`, ...) so `street`, `city`, `territory`, `country`, `postalCode`,
    // AND its linked `tel`/`telephone` survive CXF/CXP roundtrips without merging
    // into a lossy space-separated string or decoupling phones across addresses (`F432`).
    let mut addr_fields: Vec<MigratedExtraField> = Vec::new();
    let street = extract_plain_or_protected_editable(
        street_raw,
        "Address Street (Protected)",
        &mut addr_fields,
    );
    let city = extract_plain_or_protected_editable(
        city_raw,
        "Address City (Protected)",
        &mut addr_fields,
    );
    let territory = extract_plain_or_protected_editable(
        territory_raw,
        "Address State (Protected)",
        &mut addr_fields,
    );
    let country = extract_plain_or_protected_editable(
        country_raw,
        "Address Country (Protected)",
        &mut addr_fields,
    );
    let postal = extract_plain_or_protected_editable(
        postal_raw,
        "Address Postal (Protected)",
        &mut addr_fields,
    );
    // Inspect ALL telephone aliases (`tel`, `telephone`), skipping null/empty,
    // preserving `concealed-string`, and warning on distinct conflicts (`F404`).
    let phone = extract_plain_or_protected_aliases(
        payload,
        &["tel", "telephone"],
        "Phone (Protected)",
        "Phone (Alias)",
        "conflicting_address_phone",
        "malformed_address",
        warn_title,
        &mut addr_fields,
        warnings,
    );
    let mut ordered_addr_fields: Vec<MigratedExtraField> = Vec::new();
    if !street.is_empty() || !city.is_empty() || !postal.is_empty() {
        ordered_addr_fields.push(MigratedExtraField {
            field_type: "address".to_string(),
            label: "Address".to_string(),
            value: street,
            region: city,
            postal,
            is_primary_username: false,
        });
    }
    if !territory.is_empty() {
        ordered_addr_fields.push(MigratedExtraField {
            field_type: "text".to_string(),
            label: "State".to_string(),
            value: territory,
            region: String::new(),
            postal: String::new(),
            is_primary_username: false,
        });
    }
    if !country.is_empty() {
        ordered_addr_fields.push(MigratedExtraField {
            field_type: "text".to_string(),
            label: "Country".to_string(),
            value: country,
            region: String::new(),
            postal: String::new(),
            is_primary_username: false,
        });
    }
    if !phone.is_empty() {
        ordered_addr_fields.push(MigratedExtraField {
            field_type: "tel".to_string(),
            label: "Phone".to_string(),
            value: phone,
            region: String::new(),
            postal: String::new(),
            is_primary_username: false,
        });
    }
    ordered_addr_fields.extend(addr_fields);
    if !ordered_addr_fields.is_empty() {
        if had_malformed {
            d.item_had_damaged_cred = true;
        }
        d.address_section_count += 1;
        let sec_name = if d.address_section_count == 1 {
            "Address".to_string()
        } else {
            format!("Address {}", d.address_section_count)
        };
        d.sections.push(MigratedFieldSection {
            name: sec_name,
            fields: ordered_addr_fields,
        });
        Ok(())
    } else if had_malformed {
        Err(())
    } else {
        Ok(())
    }
}

/// Collects one `wifi` credential.
fn absorb_wifi(
    d: &mut ItemDraft,
    cx: &ItemCx<'_>,
    payload: &JsonValue,
    warnings: &mut Vec<String>,
) -> Result<(), ()> {
    let warn_title = cx.warn_title;
    let mut wifi_fields: Vec<MigratedExtraField> = Vec::new();
    let ssid_raw = payload.get("ssid");
    let sec_type_raw = payload.get("networkSecurityType");
    let hidden_raw = payload.get("hidden");
    let mut had_malformed = false;
    if [ssid_raw, sec_type_raw, hidden_raw]
        .into_iter()
        .any(malformed_editable_value)
    {
        had_malformed = true;
        push_bounded_warning(
            warnings,
            format!("unsupported_credential_skipped:{warn_title}:malformed_wifi"),
        );
    }
    let wifi_secrets = password_aliases(d, PasswordSource::Wifi, payload, warn_title, warnings)?;
    let ssid = extract_plain_or_protected_editable(
        ssid_raw,
        "Wi-Fi SSID (Protected)",
        &mut wifi_fields,
    );
    let sec_type = extract_plain_or_protected_editable(
        sec_type_raw,
        "Wi-Fi Security (Protected)",
        &mut wifi_fields,
    );
    let hidden = extract_plain_or_protected_editable(
        hidden_raw,
        "Wi-Fi Hidden (Protected)",
        &mut wifi_fields,
    );
    if ssid.is_empty()
        && sec_type.is_empty()
        && hidden.is_empty()
        && wifi_secrets.is_empty()
        && wifi_fields.is_empty()
        && had_malformed
    {
        return Err(());
    }
    if had_malformed {
        d.item_had_damaged_cred = true;
    }
    d.ungrouped_fields.extend(wifi_fields);
    if !ssid.is_empty() {
        d.ungrouped_fields.push(MigratedExtraField {
            field_type: "text".to_string(),
            label: "Wi-Fi SSID".to_string(),
            value: ssid,
            region: String::new(),
            postal: String::new(),
            is_primary_username: false,
        });
    }
    for (idx, secret) in wifi_secrets.into_iter().enumerate() {
        d.ungrouped_fields.push(MigratedExtraField {
            field_type: "password".to_string(),
            label: if idx == 0 {
                "Wi-Fi Password".to_string()
            } else {
                format!("Wi-Fi Password {}", idx + 1)
            },
            value: secret,
            region: String::new(),
            postal: String::new(),
            is_primary_username: false,
        });
    }
    if !sec_type.is_empty() {
        d.ungrouped_fields.push(MigratedExtraField {
            field_type: "text".to_string(),
            label: "Wi-Fi Security".to_string(),
            value: sec_type,
            region: String::new(),
            postal: String::new(),
            is_primary_username: false,
        });
    }
    if !hidden.is_empty() {
        d.ungrouped_fields.push(MigratedExtraField {
            field_type: "text".to_string(),
            label: "Wi-Fi Hidden".to_string(),
            value: hidden,
            region: String::new(),
            postal: String::new(),
            is_primary_username: false,
        });
    }
    Ok(())
}

/// Skips an unrecognized third-party CXF credential type cleanly with a warning (still
/// intercepting passkey / private-key material and marking the source item damaged so `overwrite`
/// never clobbers healthy vault records, `B3`).
fn absorb_unknown(
    d: &mut ItemDraft,
    cx: &ItemCx<'_>,
    payload: &JsonValue,
    cred_type: &str,
    cred_type_str: &str,
    warnings: &mut Vec<String>,
) -> Result<(), ()> {
    let warn_title = cx.warn_title;
    if looks_like_passkey_or_private_key_cred(payload, cred_type_str) {
        d.saw_any_passkey_cred = true;
        push_bounded_warning(
            warnings,
            format!(
                "unsupported_credential_skipped:{warn_title}:unrecognized_passkey_payload"
            ),
        );
        return Err(());
    }
    push_bounded_warning(
        warnings,
        format!(
            "unsupported_credential_skipped:{warn_title}:{}",
            truncate_warn_label(cred_type)
        ),
    );
    Err(())
}

/// Losslessly ingests one explicit custom/unknown OTP field value (`F627`/`F864`/`F876`):
/// valid TOTP/migration payloads expand into canonical `"otp"` field(s) (charging expansion budget),
/// while unconvertible payloads fall back to a protected `"password"` field + `invalid_totp` warning.
/// Returns `true` when the payload is damaged (not a complete unsupported OTP URI).
pub(super) fn push_custom_otp_field(
    d: &mut ItemDraft,
    raw_label: &str,
    val: String,
    out: &mut Vec<MigratedExtraField>,
    warn_title: &str,
    warnings: &mut Vec<String>,
) -> bool {
    let trimmed_label = raw_label.trim();
    let has_custom_otp_label = !trimmed_label.is_empty()
        && !trimmed_label.eq_ignore_ascii_case("totp")
        && !trimmed_label.eq_ignore_ascii_case("otp");
    let base_label = if trimmed_label.is_empty() {
        "Field".to_string()
    } else {
        trimmed_label.to_string()
    };
    if let Ok(parsed_list) = keyfold_crypto::parse_otp_inputs_lossless(val.trim()) {
        let multi = parsed_list.len() > 1;
        // Entries without their own issuer or account reuse the field label.
        if multi && !d.charge_expansion(parsed_list.len(), base_label.len()) {
            return false;
        }
        let mut base_label_used = false;
        for parsed in parsed_list {
            let alg_str = match parsed.algorithm {
                keyfold_crypto::TotpAlgorithm::Sha1 => "SHA1",
                keyfold_crypto::TotpAlgorithm::Sha256 => "SHA256",
            };
            let iss = parsed.issuer.as_deref().unwrap_or("");
            let acc = parsed.account.as_deref().unwrap_or("");
            let stored = format_totp_value(
                parsed.secret.as_str(),
                alg_str,
                i64::from(parsed.digits),
                parsed.period as i64,
                iss,
                acc,
            );
            let lbl = if multi {
                if !iss.is_empty() && !acc.is_empty() {
                    format!("{iss} ({acc})")
                } else if !iss.is_empty() {
                    iss.to_string()
                } else if !acc.is_empty() {
                    acc.to_string()
                } else {
                    base_label_used = true;
                    base_label.clone()
                }
            } else {
                base_label_used = true;
                base_label.clone()
            };
            out.push(MigratedExtraField {
                field_type: "otp".to_string(),
                label: lbl,
                value: stored,
                region: String::new(),
                postal: String::new(),
                is_primary_username: false,
            });
        }
        // Preserve a non-generic custom field label once when every expanded
        // URI supplied its own issuer/account (`F827`), matching
        // `keep_unused_otp_identity`.
        if multi && !base_label_used && has_custom_otp_label {
            out.push(MigratedExtraField {
                field_type: "text".to_string(),
                label: "OTP Label".to_string(),
                value: base_label,
                region: String::new(),
                postal: String::new(),
                is_primary_username: false,
            });
        }
        false
    } else {
        let is_damaged = super::otp::fallback_otp_is_damaged(&val);
        out.push(MigratedExtraField {
            field_type: "password".to_string(),
            label: base_label,
            value: val,
            region: String::new(),
            postal: String::new(),
            is_primary_username: false,
        });
        push_bounded_warning(
            warnings,
            format!("unsupported_credential_skipped:{warn_title}:invalid_totp"),
        );
        is_damaged
    }
}
