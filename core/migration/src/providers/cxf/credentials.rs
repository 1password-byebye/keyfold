//! Per-credential-type handlers: each `absorb_*` reads one entry of a CXF item's `credentials[]` into the shared `ItemDraft`.

use crate::ConnectionField;
use crate::providers::{InputIssue, ItemNotices};
use crate::MigratedDevMeta;
use crate::MigratedExtraField;
use crate::MigratedFieldSection;
use crate::MigratedPasskey;
use crate::base64url_decode_flexible;
use crate::json::JsonValue;
use std::collections::BTreeSet;
use super::audit::{audit_known_cred_payload, canonical_cxf_cred_type, is_empty_json_value, preserve_unconsumed_member_value};
use super::fields::{editable_explicitly_concealed, editable_has_content, editable_needs_protection, editable_text, extract_editable_str, extract_optional_i64_strict, extract_optional_str_strict, extract_plain_or_protected_aliases, extract_plain_or_protected_editable, extract_ssh_private_key, malformed_editable_metadata, malformed_editable_value, malformed_text_member, map_cxf_field_type, unwrap_cxf_credential};
use super::guards::{custom_fields_section_looks_like_passkey, key_looks_like_private_key_name, known_non_passkey_cred_carries_passkey_private_key, looks_like_passkey_or_private_key_cred, string_contains_binary_private_key_der, string_contains_jwk_private_key, value_contains_private_key_material};
use crate::providers::urls::{
    address_lines, parse_strict_port, shown_endpoint,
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
    /// Only publish a retention notice when both the credential and
    /// its owning item make it into the preview.
    pub(super) retained_values: Vec<&'static str>,
    /// Keep each reason once, then attach the final preview title.
    pub(super) refusals: BTreeSet<InputIssue>,
    /// Partial omissions and stored values that need review.
    pub(super) notices: ItemNotices,
    pub(super) basic_auth_entries: Vec<BasicAuthEntry>,
    pub(super) placeholder_basic_auth_urls: Vec<String>,
    /// Values a field gave for a host that say more than a host. Only the part that may be
    /// shown was put in the host; these are kept whole when the item is put together.
    pub(super) host_urls: crate::providers::urls::StructuredUrls,
    /// Additional sanitized addresses from multi-line Server `jumpHost` fields (`F1263`/`F1271`).
    pub(super) extra_server_jump_hosts: Vec<String>,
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
    pub(super) connections: Vec<DeclaredConnection>,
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
    /// Both kinds of damage mark the item incomplete. Only primary or unattributed
    /// damage can affect the primary account's use of placeholder addresses.
    pub(super) item_had_damaged_cred: bool,
    pub(super) additional_account_damage: bool,
    // A partially accepted endpoint group cannot authorize a placeholder.
    // Refused groups contribute no values. Unrelated damage leaves the group intact.
    pub(super) damaged_database_meta: bool,
    // A rejected database group can restrict ambiguous site scope, but
    // contributes no fields, connection, or item-kind marker.
    pub(super) rejected_database_group: bool,
    pub(super) rejected_server_group: bool,
    pub(super) damaged_server_meta: bool,
    // A readable URL or concealed host occupies the declared slot without
    // ever becoming a connection candidate.
    pub(super) retained_server_host: bool,
    pub(super) retained_database_host: bool,
    /// Item scope (including application-only scope) or the first real
    /// account's URLs. Placeholder and secondary accounts cannot set it.
    pub(super) primary_has_explicit_scope: bool,
    pub(super) raw_urls: Vec<String>,
    /// What is left of the document-wide expansion budget when this item starts.
    pub(super) expansion_remaining: usize,
    /// Bytes charged by this item's handlers; `convert_cxf_item` adds them to the document total.
    pub(super) expanded_bytes: usize,
    /// Set when a handler asked for more than the budget allows; the import then fails.
    pub(super) expansion_overflow: bool,
}

impl ItemDraft {
    fn retained(&mut self, reason: &'static str) {
        // A fixed set of alias kinds, at most one notice per kind and item.
        if !self.retained_values.contains(&reason) {
            self.retained_values.push(reason);
        }
    }

    fn omitted_credential_value(&mut self, raw: Option<&JsonValue>) {
        if editable_has_content(raw) {
            self.notices.add(InputIssue::UnreadableCredential);
        }
    }

    /// A readable alias is routed by its owner. A nonempty value that
    /// cannot be read counts as an omission only if the credential survives.
    fn credential_alias(&mut self, raw: Option<&JsonValue>, damaged: &mut bool) -> Option<String> {
        if malformed_editable_value(raw) {
            *damaged = true;
            self.omitted_credential_value(raw);
            return None;
        }
        let value = extract_editable_str(raw);
        (!value.is_empty()).then_some(value)
    }

    fn record_damage(&mut self, additional_account: bool) {
        if additional_account {
            self.additional_account_damage = true;
        } else {
            self.item_had_damaged_cred = true;
        }
    }

    // Refusal discards the whole credential. A readable account name or
    // password still tells us it wasn't an item-level URL placeholder.
    fn record_refusal(&mut self, kind: &str, payload: &JsonValue) {
        let additional_account = kind == "basic-auth" && !self.basic_auth_entries.is_empty()
            && ["username", "userName", "password"].iter().any(|key| {
                let value = extract_editable_str(payload.get(key));
                if *key == "password" { !value.is_empty() } else { !value.trim().is_empty() }
            });
        self.record_damage(additional_account);
    }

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
/// Slot names apply within their own metadata group.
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

fn address_issue(slot: Option<&str>) -> crate::providers::InputIssue {
    use crate::providers::InputIssue;
    if slot == Some("jumphost") { InputIssue::JumpHost } else { InputIssue::Host }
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
    pub(super) keyfold_export: bool,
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

// A tagged group is identified by its binary ID even after renaming.
// Labels are eligible only without an ID. In particular, keyfold.user
// never promotes ordinary user fields to a connection or an account.
#[derive(Clone, Copy, Default)]
struct MetadataGroup {
    kind: Option<&'static str>,
    tagged: bool,
    declared_connection: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum DeferredGroup { TaggedServer, NamedDatabase, NamedServer, Label }

impl MetadataGroup {
    fn read(payload: &JsonValue) -> Self {
        const GROUPS: &[(&str, &str, Option<&str>)] = &[
            ("keyfold.meta.database", "Keyfold Database", Some("database")),
            ("keyfold.meta.server", "Keyfold Server", Some("server")),
            ("keyfold.meta.api", "Keyfold API", None),
            ("keyfold.meta.note", "Keyfold Secure Note", None),
        ];
        let raw = payload.get_str("id").unwrap_or("");
        let decoded = base64url_decode_flexible(raw).and_then(|b| String::from_utf8(b).ok());
        let id = decoded.as_deref().unwrap_or(raw);
        let label = payload.get_str("label").unwrap_or("").trim();
        let tagged = !id.is_empty();
        let Some(&(_, name, endpoint)) = GROUPS.iter().find(|(key, name, _)| {
            if tagged { *key == id } else { *name == label }
        }) else { return Self::default() };
        let declared_connection = endpoint.is_some_and(|kind| tagged || declares_connection(payload, kind));
        Self { kind: Some(name), tagged, declared_connection }
    }

    // Match the final item classifier. Try tagged databases first, then
    // tagged servers, then explicit itemKind values before bare labels.
    fn deferred(self) -> Option<DeferredGroup> {
        match self.kind? {
            "Keyfold Server" if self.tagged => Some(DeferredGroup::TaggedServer),
            "Keyfold Database" if !self.tagged && self.declared_connection => Some(DeferredGroup::NamedDatabase),
            "Keyfold Server" if self.declared_connection => Some(DeferredGroup::NamedServer),
            "Keyfold Server" | "Keyfold Database" if !self.tagged => Some(DeferredGroup::Label),
            _ => None,
        }
    }
}

/// Keep the original order within each priority. Only an accepted
/// declaration can claim the connection, so a refusal never reserves it.
pub(super) fn absorb_credentials(
    d: &mut ItemDraft,
    cx: &ItemCx<'_>,
    credentials: &[JsonValue],
    warnings: &mut Vec<String>,
) -> Result<(), crate::MigrationError> {
    let mut deferred = Vec::new();
    for cred in credentials {
        absorb_credential(d, cx, cred, warnings, Some(&mut deferred));
        if d.expansion_overflow {
            return Err(crate::MigrationError::InputTooLarge);
        }
    }
    deferred.sort_by_key(|(priority, _)| *priority);
    for (_, cred) in deferred {
        absorb_credential(d, cx, cred, warnings, None);
        if d.expansion_overflow {
            return Err(crate::MigrationError::InputTooLarge);
        }
    }
    finish_connections(d);
    Ok(())
}

/// Only a successful credential can claim to have retained its aliases.
fn absorb_credential<'a>(
    d: &mut ItemDraft,
    cx: &ItemCx<'_>,
    cred: &'a JsonValue,
    warnings: &mut Vec<String>,
    deferred: Option<&mut Vec<(DeferredGroup, &'a JsonValue)>>,
) {
    let retained_before = d.retained_values.len();
    let notices_before = d.notices.reasons.len();
    if let Err(reason) = try_absorb_credential(d, cx, cred, warnings, deferred) {
        d.retained_values.truncate(retained_before);
        d.notices.reasons.truncate(notices_before);
        d.refusals.insert(reason);
    }
}

/// Unwraps, audits and dispatches one entry of `item.credentials[]` to its type handler.
fn try_absorb_credential<'a>(
    d: &mut ItemDraft,
    cx: &ItemCx<'_>,
    cred: &'a JsonValue,
    warnings: &mut Vec<String>,
    deferred: Option<&mut Vec<(DeferredGroup, &'a JsonValue)>>,
) -> Result<(), InputIssue> {
    let warn_title = cx.warn_title;
    let Some((cred_type, payload, wrapper_extras)) = unwrap_cxf_credential(cred) else {
        // Even when a credential wrapper fails to unwrap (e.g. malformed Swift-encoded
        // `{"passkey":{"_0":null}}` `F549`, or a type-less passkey object carrying
        // `credentialId`/`rpId`/`userHandle`/`key` `F563`), detect passkey payloads so
        // the preview reports them even if conversion fails.
        observe_passkey_slots(d, cred, None, warn_title, warnings);
        d.saw_any_passkey_cred |= looks_like_passkey_or_private_key_cred(cred, "");
        d.item_had_damaged_cred = true;
        push_bounded_warning(
            warnings,
            format!("unsupported_credential_skipped:{warn_title}:malformed_credential"),
        );
        return Err(InputIssue::RejectedCredential);
    };
    // Canonicalize ALL CXF credential type aliases ONCE before BOTH secret auditing AND
    // conversion (`F610`) so aliases like `basicAuthentication`/`generatedPassword`/
    // `sshKey`/`apiKey`/`customFields` can NEVER bypass auditing!
    let cred_type_canon = canonical_cxf_cred_type(&cred_type);
    let cred_type_str = cred_type_canon.as_ref();
    let group = if cred_type_str == "custom-fields" { MetadataGroup::read(payload) } else { MetadataGroup::default() };
    if let Some(deferred) = deferred && let Some(priority) = group.deferred() {
        deferred.push((priority, cred));
        return Ok(());
    }
    observe_passkey_slots(d, cred, (cred_type_str == "passkey").then_some(payload), warn_title, warnings);
    // Block Passkey private keys mislabeled as non-Passkey known credentials (e.g.
    // `type: "api-key"` carrying `rpId`/`credentialId`/`userHandle` + PKCS#8 `key`, `F622`)
    // BEFORE auditing or extracting plain password/API secret fields, and before anything
    // that sits beside the payload in its wrapper is kept: a credential that is refused is
    // refused whole, and leaves no field behind.
    if known_non_passkey_cred_carries_passkey_private_key(payload, wrapper_extras, cred_type_str) {
        d.saw_any_passkey_cred = true;
        d.record_refusal(cred_type_str, payload);
        push_bounded_warning(
            warnings,
            format!(
                "unsupported_credential_skipped:{warn_title}:unrecognized_passkey_payload"
            ),
        );
        return Err(InputIssue::RejectedPasskey);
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
        return Err(InputIssue::RejectedPasskey);
    }
    // Validate a passkey before auditing its fields. Refused copies contribute only
    // to conflict detection, never to the output fields or account placement.
    let accepted_passkey_idx = if cred_type_str == "passkey" {
        match absorb_passkey(d, cx, payload, wrapper_extras, warnings) {
            Ok(idx) => Some(idx),
            Err(()) => {
                d.item_had_damaged_cred = true;
                return Err(InputIssue::RejectedPasskey);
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
        "basic-auth" => absorb_basic_auth(d, cx, payload, warnings)
            .map_err(|()| InputIssue::MalformedBasicAuth),
        "totp" => absorb_totp(d, cx, payload, &mut staging_fields, warnings),
        "generated-password" => absorb_generated_password(d, cx, payload, warnings)
            .map_err(|()| InputIssue::RejectedCredential),
        "ssh-key" => absorb_ssh_key(d, cx, payload, warnings)
            .map_err(|()| InputIssue::RejectedCredential),
        "api-key" => absorb_api_key(d, cx, payload, warnings)
            .map_err(|()| InputIssue::MalformedApiKey),
        "note" => absorb_note(d, cx, payload, warnings)
            .map_err(|()| InputIssue::RejectedCredential),
        "custom-fields" => absorb_custom_fields(d, cx, payload, group, warnings)
            .map_err(|()| InputIssue::RejectedCredential),
        "address" => absorb_address(d, cx, payload, warnings)
            .map_err(|()| InputIssue::RejectedCredential),
        "wifi" => absorb_wifi(d, cx, payload, warnings)
            .map_err(|()| InputIssue::RejectedCredential),
        _ => absorb_unknown(d, cx, payload, &cred_type, cred_type_str, warnings)
            .map_err(|()| InputIssue::UnsupportedType),
    };
    if let Err(reason) = accepted {
        // No fields from a refused credential enter the item.
        d.record_refusal(cred_type_str, payload);
        return Err(reason);
    }
    let accepted_account = cred_type_str == "basic-auth" && d.basic_auth_entries.len() > accounts_before;
    if audit_had_unpreserved {
        d.record_damage(accepted_account && accounts_before > 0);
    }
    if accepted_account && let Some(account) = d.basic_auth_entries.last_mut() {
        staging_fields.append(&mut account.own_fields);
        account.own_fields = staging_fields;
    } else if let Some(pk_idx) = accepted_passkey_idx
        && let Some(group) = d.passkeys.get_mut(pk_idx)
    {
        group.own_fields.extend(staging_fields);
    } else if !staging_fields.is_empty() {
        d.ungrouped_fields.extend(staging_fields);
    }
    Ok(())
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
    // so even a rejected credential is represented in the source metadata.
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
    d: &mut ItemDraft,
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
        let Some(value) = d.credential_alias(raw, &mut damaged) else { continue };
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
    if damaged {
        push_bounded_warning(warnings, format!("unsupported_credential_skipped:{warn_title}:{malformed}"));
    }
    let mut real = aliases.iter().map(|(v, _)| v.trim()).filter(|s| !s.is_empty());
    let first = real.next().unwrap_or_default();
    if real.any(|name| name != first) {
        damaged = true;
        d.retained(conflict);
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
            ..Default::default()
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
    let names = account_names(d, payload, AccountSource::BasicAuth, warn_title, warnings);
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
        if had_malformed_cred_field {
            d.record_damage(!d.basic_auth_entries.is_empty());
        }
        if d.basic_auth_entries.is_empty() {
            d.primary_has_explicit_scope |= cred_had_malformed_urls || !cred_urls.is_empty();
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
                ..Default::default()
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
) -> Result<(), InputIssue> {
    let warn_title = cx.warn_title;
    if malformed_editable_value(payload.get("secret")) {
        return Err(InputIssue::RejectedOtp);
    }
    let raw_secret = extract_editable_str(payload.get("secret"));
    let trimmed_secret = raw_secret.trim();
    if trimmed_secret.is_empty() {
        return Err(InputIssue::TotpWithoutSecret);
    }
    let alg_opt = extract_optional_str_strict(payload.get("algorithm"));
    let digits_opt = extract_optional_i64_strict(payload.get("digits"));
    let period_opt = extract_optional_i64_strict(payload.get("period"));
    let issuer_opt = extract_optional_str_strict(payload.get("issuer"));
    let [user_a_opt, user_b_opt] = ["username", "userName"].map(|key| {
        let raw = payload.get(key);
        let name = extract_optional_str_strict(raw);
        if name.is_err() {
            d.omitted_credential_value(raw);
        }
        name
    });
    // Distinguish omitted TOTP identity members from explicitly provided malformed ones (`F886`),
    // e.g. `username: ["bob"]` or conflicting `username` vs `userName`, so damaged identity
    // always sets the incomplete-item flag.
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
        d.retained("conflicting_totp_username");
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
        fields.push(d.notices.protected_otp(make_totp_label(eff_issuer, eff_user), trimmed_secret.to_string(), InputIssue::PartialOtp));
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
        // Preserve outer parameters even when parsing fails. Only a
        // comparison of two readable settings can establish a conflict.
        let mut settings_conflict = false;
        let lossless_matching_list = if !has_outer_override {
            keyfold_crypto::parse_otp_inputs_lossless(trimmed_secret).ok()
        } else if secret_low.contains("otpauth-migration://") {
            // For `otpauth-migration://` URIs (alone or mixed with `otpauth://totp/` lines in
            // either order, `F889`/`F917`) paired with outer CXF parameters, distinguish agreeing
            // outer parameters (valid lossless conversion) from true conflicts!
            keyfold_crypto::parse_otp_inputs_lossless(trimmed_secret).ok().filter(|list| {
                let agree = list.iter().all(|parsed| {
                    let parsed_alg = match parsed.algorithm {
                        keyfold_crypto::TotpAlgorithm::Sha1 => "SHA1",
                        keyfold_crypto::TotpAlgorithm::Sha256 => "SHA256",
                    };
                    explicit_alg.as_deref().is_none_or(|oa| norm_alg_id(oa) == parsed_alg)
                        && explicit_digits.is_none_or(|od| od == i64::from(parsed.digits))
                        && explicit_period.is_none_or(|op| op == parsed.period as i64)
                });
                settings_conflict = !agree;
                agree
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
                        ..Default::default()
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
                #[allow(clippy::type_complexity)]
                let mut merged_results: Vec<(bool, String, String, String, String, String)> =
                    Vec::with_capacity(uri_list.len());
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
                    if uri_parts.malformed_param {
                        all_parsed_ok = false;
                        break;
                    }
                    if alg_conflict || digits_conflict || period_conflict {
                        settings_conflict = true;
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
                if all_parsed_ok && !settings_conflict && !merged_results.is_empty() {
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
                                    ..Default::default()
                                });
                            }
                        } else {
                            fields.push(d.notices.protected_otp(label, val, InputIssue::InvalidOtp));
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
            settings_conflict = !(alg_ok && digits_ok && period_ok);
            !settings_conflict
        });
        if complete_parts.is_none() {
            d.item_had_damaged_cred = true;
        }
        // Unconvertible OTP URI (e.g. SHA512, 7-digit, HOTP, or damaged/seedless URI):
        // preserve the original URI and any external parameters not
        // accounted for by a complete URI in one protected field.
        let preserved_val = if has_outer_override && complete_parts.is_none() {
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
        let issue = if settings_conflict { InputIssue::ConflictingOtp } else { InputIssue::InvalidOtp };
        fields.push(d.notices.protected_otp(make_totp_label(eff_issuer, eff_user), preserved_val, issue));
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
                    ..Default::default()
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
            fields.push(d.notices.protected_otp(make_totp_label(issuer, otp_user), preserved_uri, InputIssue::InvalidOtp));
            Ok(())
        } else {
            push_bounded_warning(
                warnings,
                format!(
                    "unsupported_credential_skipped:{warn_title}:totp_{}_{digits}_{period}",
                    truncate_warn_label(&alg_low)
                ),
            );
            Err(InputIssue::RejectedOtp)
        }
    } else {
        push_bounded_warning(
            warnings,
            format!("unsupported_credential_skipped:{warn_title}:invalid_totp"),
        );
        Err(InputIssue::RejectedOtp)
    }
}

enum PasswordSource {
    Generated,
    Wifi,
}

/// One credential may spell its password in several ways. Preserve distinct
/// values as secrets and ask the user to check which one to use.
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
        let Some(value) = d.credential_alias(payload.get(key), &mut damaged) else { continue };
        if !passwords.contains(&value) {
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
        d.retained(conflict);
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
        || d.retained("conflicting_ssh_comment"),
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
    let names = account_names(d, payload, AccountSource::ApiKey, warn_title, warnings);
    had_malformed |= names.damaged;
    let user_val = names.visible;
    api_fields.extend(names.fields);
    let key_type = extract_plain_or_protected_aliases(
        payload,
        &["keyType", "provider", "apiType"],
        "API Provider (Protected)",
        "API Provider (Alias)",
        || d.retained("conflicting_api_provider"),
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
                ..Default::default()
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
    d.host_urls.auxiliary.extend(api_host_urls);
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

fn custom_field_types(f: &JsonValue) -> (Option<&str>, Option<&str>, &str) {
    let raw_val = f.get("value");
    // A field is concealed when it says so itself or when the value it wraps
    // says so (`{"value": {"fieldType": "concealed-string", "value": "1234"}}`).
    // Likewise, when the outer field omits `fieldType` or leaves it as generic
    // `"string"`, inherit an inner `fieldType` such as `"url"` (`F795`).
    let outer_ftype = f.get_str("fieldType").map(str::trim).filter(|s| !s.is_empty());
    let inner_ftype = raw_val
        .and_then(|v| v.get_str("fieldType"))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let raw_ftype = if editable_explicitly_concealed(Some(f))
        || editable_explicitly_concealed(raw_val)
    {
        "concealed-string"
    } else {
        match outer_ftype {
            Some(ft) if !ft.eq_ignore_ascii_case("string") => ft,
            _ => inner_ftype.or(outer_ftype).unwrap_or("string"),
        }
    };
    (outer_ftype, inner_ftype, raw_ftype)
}

// Check the same editable value and field type that the converter consumes.
// A concealed, malformed or mismatched itemKind never promotes a named group.
fn declares_connection(payload: &JsonValue, kind: &str) -> bool {
    payload.get("fields").and_then(JsonValue::as_array).is_some_and(|fields| fields.iter().any(|f| {
        f.get_str("label").is_some_and(|s| s.trim().eq_ignore_ascii_case("itemKind"))
            && !malformed_editable_metadata(f)
            && !f.get("value").is_some_and(malformed_editable_metadata)
            && custom_field_types(f).2.eq_ignore_ascii_case("string")
            && matches!(editable_text(f.get("value")), Ok(Some(s)) if s.eq_ignore_ascii_case(kind))
    }))
}

// Keep the source groups separate until every declaration has been
// validated. Only the highest-priority group has staged structured fields.
pub(super) struct DeclaredConnection {
    source: MetadataGroup,
    name: String,
    fields: Vec<MigratedExtraField>,
    originals: crate::providers::urls::StructuredUrls,
    host: bool,
    parameters: bool,
}

impl DeclaredConnection {
    fn ambiguous(groups: &[Self], d: &ItemDraft) -> bool {
        let [first, _, ..] = groups else { return false };
        // Equal declarations cannot resolve an active host by input order.
        // Lower-priority standalone hosts remain ordinary alternatives.
        let (peers, alternatives) = groups.split_at(groups.partition_point(|g| {
            first.source.tagged == g.source.tagged && first.source.kind == g.source.kind
        }));
        // A complete host can be supplied separately by the item scope.
        // The declarations compete before any scope URL is considered.
        if peers.len() > 1 && peers.iter().any(|g| g.host || g.parameters) {
            return true;
        }
        // Scan the declared scope once. A second configuration of the
        // same kind can share the first host. A different service needs
        // an address of its own. A bare backup alone is never a conflict.
        use super::endpoints::{AddressRole, EndpointAddress};
        let primary = d.basic_auth_entries.first().map_or(&[][..], |a| a.urls.as_slice());
        let primary_urls = primary.iter().map(String::as_str).collect::<BTreeSet<_>>();
        // An explicit service isolates every accepted passkey. Account
        // claims must still be resolved over the whole candidate scope.
        let isolated_rps = d.passkeys.iter().filter(|g| !g.refused)
            .map(|g| g.record.rp_id.as_str()).collect::<BTreeSet<_>>();
        let placeholders = (!d.primary_has_explicit_scope).then_some(&d.placeholder_basic_auth_urls).into_iter().flatten();
        let scope = d.raw_urls.iter().chain(primary).chain(placeholders).map(|url| (url.as_str(), AddressRole::Scope));
        let addresses = EndpointAddress::assign(scope, |url| primary_urls.contains(url), &isolated_rps);
        let server = addresses.iter().any(EndpointAddress::supports_server);
        let database = addresses.iter().any(|a| a.supports_database(false));
        let database_with_engine = addresses.iter().any(|a| a.supports_database(true));
        alternatives.iter().any(|g| {
            let in_scope = if g.source.kind != Some("Keyfold Database") {
                server
            } else if g.fields.iter().any(|f| struct_meta_slot(&f.label.to_ascii_lowercase()) == Some("dbengine")) {
                database_with_engine
            } else {
                database
            };
            g.parameters && (g.host || first.source.kind == g.source.kind || in_scope)
        })
    }
}

fn finish_connections(d: &mut ItemDraft) {
    use crate::RetainedFieldRole;
    let mut connections = std::mem::take(&mut d.connections);
    // Protected parameters can be in the original declaration or in
    // user sections after a vault export. They all constrain the active
    // connection. Conflicting values cannot resolve to a missing setting.
    let retained = d.sections.iter().flat_map(|s| &s.fields).chain(&d.ungrouped_fields);
    let declared = connections.iter().flat_map(|g| &g.fields);
    let conflicts = !crate::providers::database::ConnectionSettings::parameters(
        declared.chain(retained).map(|f| (f.retained_role, f.value.as_str())),
    ).unambiguous();
    if conflicts {
        for field in d.sections.iter_mut().flat_map(|s| &mut s.fields).chain(&mut d.ungrouped_fields) {
            if let RetainedFieldRole::Parameter(slot) = field.retained_role {
                field.retained_role = RetainedFieldRole::Unresolved(slot, 0);
            }
        }
    }
    let ambiguous = conflicts || DeclaredConnection::ambiguous(&connections, d);
    if ambiguous && let Some(primary) = connections.first_mut() {
        // Return the staged fields to their own source section. Neither
        // a management website nor a placeholder may elect a host later.
        let mut fields = std::mem::take(if d.has_explicit_database_marker {
            &mut d.db_meta_fields
        } else {
            &mut d.server_meta_fields
        });
        fields.append(&mut primary.fields);
        primary.fields = fields;
    }
    for (index, mut group) in connections.into_iter().enumerate() {
        if ambiguous {
            let index = index as u32;
            for field in &mut group.fields {
                if let Some(slot) = connection_field(group.source.kind, &field.label.to_ascii_lowercase()) {
                    field.retained_role = RetainedFieldRole::Unresolved(slot, index);
                }
            }
            group.originals.preserve_group(index, &mut group.fields, &mut d.notices);
            group.fields.retain(|f| !f.value.is_empty());
        } else {
            d.host_urls.append(group.originals);
        }
        if group.fields.is_empty() { continue; }
        if group.name.is_empty() && !ambiguous {
            d.ungrouped_fields.extend(group.fields);
        } else {
            let name = if group.name.is_empty() { group.source.kind.unwrap_or_default().into() } else { group.name };
            d.sections.push(MigratedFieldSection { name, fields: group.fields });
        }
    }
    // Field roles survive vault writes, group renames and CXF exchange.
    let unresolved = d.sections.iter().flat_map(|s| &s.fields).chain(&d.ungrouped_fields).any(|f| {
        matches!(f.retained_role, RetainedFieldRole::Unresolved(..))
    });
    if ambiguous || unresolved {
        d.item_had_damaged_cred = true;
        d.retained_database_host |= d.db_meta_fields.iter().all(|f| !f.label.eq_ignore_ascii_case("host"));
        d.retained_server_host |= d.server_meta_fields.iter().all(|f| !f.label.eq_ignore_ascii_case("host"));
        d.notices.multiple_connections = true;
    }
    // No parameter is copied into the active connection before this point.
    for field in d.db_meta_fields.iter().chain(&d.server_meta_fields) {
        match struct_meta_slot(&field.label.to_ascii_lowercase()) {
            Some("dbengine") => d.dev_meta.db_engine.clone_from(&field.value),
            Some("databasename") => d.dev_meta.database_name.clone_from(&field.value),
            Some("sslmode") => d.dev_meta.ssl_mode.clone_from(&field.value),
            Some("sshpublickey") => d.dev_meta.ssh_public_key.clone_from(&field.value),
            Some("jumphost") => {
                let mut lines = address_lines(&field.value);
                d.dev_meta.jump_host = lines.next().unwrap_or_default().to_string();
                d.extra_server_jump_hosts.extend(lines.map(str::to_string));
            }
            _ => {}
        }
    }
}

/// The same schema controls which parameters can fill connection slots
/// and which ones identify an independent declaration. Optional settings
/// are real parameters even when their omission isn't a malformed input.
fn connection_field(kind: Option<&str>, label: &str) -> Option<ConnectionField> {
    use ConnectionField::*;
    Some(match (kind?, struct_meta_slot(label)?) {
        ("Keyfold Server", "host") => ServerHost(crate::HostSyntax::Lines),
        ("Keyfold Database", "host") => DatabaseHost(crate::HostSyntax::Lines),
        ("Keyfold Server", "port") => ServerPort,
        ("Keyfold Database", "port") => DatabasePort,
        ("Keyfold Database", "dbengine") => Engine,
        ("Keyfold Database", "databasename") => Name,
        ("Keyfold Server", "jumphost") => JumpHost,
        ("Keyfold Server", "sshpublickey") | ("Keyfold Database", "sslmode") => Optional,
        _ => return None,
    })
}

/// Collects one `custom-fields` credential, including Keyfold metadata groups written by the exporter.
fn absorb_custom_fields(
    d: &mut ItemDraft,
    cx: &ItemCx<'_>,
    payload: &JsonValue,
    group: MetadataGroup,
    warnings: &mut Vec<String>,
) -> Result<(), ()> {
    let warn_title = cx.warn_title;
    let sec_name = payload.get_str("label").unwrap_or("").trim().to_string();
    let MetadataGroup { kind: meta_kind, tagged: is_explicit_meta_group, declared_connection } = group;
    // Web scope can prevent inference, but is never a second connection.
    // An accepted declaration reserves both kinds of connection as a unit.
    let is_endpoint = matches!(meta_kind, Some("Keyfold Server" | "Keyfold Database"));
    let already_declared = is_endpoint && (d.has_explicit_server_marker || d.has_explicit_database_marker);
    let infer_from_label = meta_kind.is_some() && d.raw_urls.is_empty();
    // A validated itemKind is an explicit declaration, not a label
    // heuristic. Web scope prevents inferring a type from a label alone.
    let structured = (is_explicit_meta_group || declared_connection || infer_from_label) && !already_declared;
    // Slot precedence only governs assignment. A second explicit declaration
    // still has to pass validation, even when the first group owns every slot.
    let validate_connection = structured || declared_connection;
    // A reserved label still requires host redaction on ordinary fields,
    // but only the group eligible to supply metadata can damage a connection.
    let connection_group = meta_kind.filter(|_| structured);
    let reject_group = |draft: &mut ItemDraft| {
        draft.rejected_database_group |= connection_group == Some("Keyfold Database");
        draft.rejected_server_group |= connection_group == Some("Keyfold Server");
        Err(())
    };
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
        return reject_group(d);
    }
    let malformed_group = malformed_text_member(payload, "label") || malformed_text_member(payload, "id");
    if malformed_group {
        push_bounded_warning(warnings, format!("unsupported_credential_skipped:{warn_title}:malformed_custom_group"));
    }
    let mut remaining_fields = Vec::new();
    let mut originals = crate::providers::urls::StructuredUrls::default();
    let mut has_host = false;
    let mut has_parameters = false;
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
                let (outer_ftype, inner_ftype, field_type) = custom_field_types(f);
                let raw_ftype = if malformed_group { "concealed-string" } else { field_type };
                let is_note_primary_password = !malformed_group
                    && !malformed_routing
                    && matches!(meta_kind, Some("Keyfold Secure Note"))
                    && structured
                    && label_low == "password"
                    && (raw_ftype.eq_ignore_ascii_case("concealed-string")
                        || raw_ftype.eq_ignore_ascii_case("string"));
                let is_note_primary_username = !malformed_group
                    && !malformed_routing
                    && matches!(meta_kind, Some("Keyfold Secure Note"))
                    && label_low == "username"
                    && ((is_explicit_meta_group && raw_ftype.eq_ignore_ascii_case("concealed-string"))
                        || (structured && raw_ftype.eq_ignore_ascii_case("string")));
                if malformed_editable_value(raw_val) {
                    had_malformed_field = true;
                    // Malformed labels force concealment for display. Only
                    // declared field types or a known role identify credentials.
                    if editable_has_content(raw_val) {
                        let types = [outer_ftype, inner_ftype].map(|ty| ty.map(|v| map_cxf_field_type(v, "")));
                        if types.contains(&Some("password")) || is_note_primary_password || is_note_primary_username {
                            d.refusals.insert(InputIssue::RejectedCredential);
                        } else if types.contains(&Some("otp")) {
                            d.refusals.insert(InputIssue::RejectedOtp);
                        }
                    }
                    push_bounded_warning(
                        warnings,
                        format!(
                            "unsupported_credential_skipped:{warn_title}:malformed_custom_field"
                        ),
                    );
                    continue;
                }
                let is_explicit_totp = raw_ftype.eq_ignore_ascii_case("totp");
                let is_server_ssh_public_key = !malformed_group
                    && !malformed_routing
                    && matches!(meta_kind, Some("Keyfold Server"))
                    && matches!(label_low.as_str(), "sshpublickey" | "ssh public key")
                    && raw_ftype.eq_ignore_ascii_case("string")
                    && validate_connection;
                // Explicitly declared Server / Database identity-bearing fields (`host`, `port`,
                // `jumpHost`, `databaseName`, `dbEngine`) with `value: null` or omitted `value` must mark
                // damaged regardless of the reported field type.
                let connection_field = if !malformed_group && !malformed_routing && validate_connection {
                    connection_field(meta_kind, &label_low)
                } else {
                    None
                };
                use crate::RetainedFieldRole;
                let (exchanged_role, exchanged_text) = if cx.keyfold_export && !malformed_group && !malformed_routing {
                    f.get_str("id").and_then(base64url_decode_flexible)
                        .and_then(|id| String::from_utf8(id).ok())
                        .and_then(|id| RetainedFieldRole::from_exchange_field_id(&id))
                } else {
                    None
                }.unwrap_or_default();
                // Exchanged fields keep their validation slot across
                // renames, without filling visible metadata by label.
                let restored = exchanged_role.validation_slot();
                let validation_slot = connection_field.or(restored);
                let is_struct_meta_endpoint = connection_field.is_some_and(|f| f != ConnectionField::Optional);
                let val = extract_editable_str(raw_val);
                let missing_or_null_val = matches!(raw_val, None | Some(JsonValue::Null))
                    || raw_val
                        .and_then(JsonValue::as_object)
                        .is_some_and(|m| matches!(m.get("value"), None | Some(JsonValue::Null)));
                if (is_note_primary_password
                    || is_note_primary_username
                    || is_explicit_totp
                    || is_server_ssh_public_key
                    || validation_slot.is_some_and(|slot| slot != ConnectionField::Optional))
                    && (missing_or_null_val || (restored.is_some() && val.is_empty()))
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
                // An empty connection slot is absent even when concealed.
                // Passwords and literal database names retain their whitespace.
                if val.is_empty() || validation_slot.is_some_and(|slot| !slot.has_value(&val)) {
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
                if declared_connection {
                    match connection_field {
                        Some(slot) if slot.is_host() => {
                            has_host = true;
                            has_parameters |= super::endpoints::has_connection_settings(slot, &val);
                        }
                        Some(_) => has_parameters = true,
                        None => {}
                    }
                }
                // Keyfold-exported Server/Database/API metadata ALWAYS uses `fieldType: "string"`
                // and `id: "keyfold.meta.*"` (with backward-compat for untagged domainless exports),
                // so user custom d.sections with reserved names or concealed secrets are NEVER
                // swallowed or downgraded (`F234`).
                // Only an earlier value in this group can occupy its slot. A
                // server port and a database port describe different services.
                let group_fields: &[MigratedExtraField] = match meta_kind {
                    Some("Keyfold Server") => &d.server_meta_fields,
                    Some("Keyfold Database") => &d.db_meta_fields,
                    Some("Keyfold API") => &d.api_meta_fields,
                    _ => &[],
                };
                let slot_already_filled = struct_meta_slot(&label_low).is_some_and(|slot| {
                    match (meta_kind, slot) {
                        (Some("Keyfold Server"), "host") if d.retained_server_host => true,
                        (Some("Keyfold Database"), "host") if d.retained_database_host => true,
                        _ => group_fields.iter().any(|f| struct_meta_slot(&f.label.to_ascii_lowercase()) == Some(slot)),
                    }
                });
                // Explicitly declared standalone `port` on Server / Database metadata that fails
                // strict port syntax (`1..=65535`) must mark damaged while preserving the raw
                // value, preventing silent fallback to a default port.
                if matches!(validation_slot, Some(ConnectionField::ServerPort | ConnectionField::DatabasePort))
                    && (restored.is_some() || declared_connection || !slot_already_filled)
                    && (restored.is_some() || !val.trim().is_empty())
                    && parse_strict_port(val.trim()).is_none()
                {
                    had_malformed_field = true;
                    d.notices.add(InputIssue::Port);
                }
                let allow_struct_meta = raw_ftype.eq_ignore_ascii_case("string")
                    && !slot_already_filled
                    && structured;
                if let Some(mk) = meta_kind.filter(|_| !malformed_group && !malformed_routing) {
                    match (mk, label_low.as_str()) {
                        ("Keyfold Server" | "Keyfold Database", _)
                            if allow_struct_meta && (connection_field.is_some()
                                || (declared_connection && label_low == "itemkind"
                                    && ((mk == "Keyfold Server" && val.eq_ignore_ascii_case("server"))
                                        || (mk == "Keyfold Database" && val.eq_ignore_ascii_case("database"))))) =>
                        {
                            let database = mk == "Keyfold Database";
                            let slot = struct_meta_slot(&label_low);
                            let (shown, damaged) = match slot {
                                Some("host") => {
                                    let hosts = if database { &mut originals.database_hosts }
                                        else { &mut originals.server_hosts };
                                    shown_structured_host_lines(&val, hosts)
                                }
                                Some("jumphost") => shown_structured_jump_host_lines(&val, &mut originals.jump_hosts),
                                _ => (val.clone(), false),
                            };
                            if damaged {
                                had_malformed_field = true;
                                d.notices.add(address_issue(slot));
                            }
                            let fields = if database { &mut d.db_meta_fields } else { &mut d.server_meta_fields };
                            fields.push(MigratedExtraField {
                                field_type: "text".to_string(),
                                label: raw_label.clone(),
                                value: shown,
                                region: String::new(),
                                postal: String::new(),
                                ..Default::default()
                            });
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
                                ..Default::default()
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
                                ..Default::default()
                            });
                            d.has_api_key = true;
                            consumed = true;
                        }
                        ("Keyfold Secure Note", "password") if is_note_primary_password =>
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
                                    ..Default::default()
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
                                    ..Default::default()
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
                                    ..Default::default()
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
                                ..Default::default()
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
                                ..Default::default()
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
                    // keyfold.user suppresses inference from the section name.
                    // A field's explicit role travels with it across sections.
                    let service_host = declared_connection && is_struct_meta_endpoint && label_low == "host"
                        && (effective_ftype.eq_ignore_ascii_case("string")
                            || matches!(map_cxf_field_type(effective_ftype, &raw_label), "url" | "password"));
                    let declared_host = structured && service_host && !slot_already_filled;
                    let retained_role = if declared_host {
                        // An explicitly declared but non-bindable host still
                        // identifies the service. Never fill a connection
                        // from a concealed field or a similarly named group.
                        match meta_kind {
                            Some("Keyfold Server") => {
                                d.retained_server_host = true;
                                RetainedFieldRole::ServerHost
                            }
                            Some("Keyfold Database") => {
                                d.retained_database_host = true;
                                RetainedFieldRole::DatabaseHost
                            }
                            _ => RetainedFieldRole::None,
                        }
                    } else if service_host {
                        // A host excluded by group precedence or by an earlier
                        // field still declares a service, without owning a slot.
                        match meta_kind {
                            Some("Keyfold Server") => RetainedFieldRole::Server,
                            Some("Keyfold Database") => RetainedFieldRole::Database,
                            _ => RetainedFieldRole::None,
                        }
                    // A visible field can take precedence when applying
                    // settings. It cannot revoke another field's role
                    // or exclude it from the declaration's validation.
                    } else if structured && declared_connection
                        && matches!(map_cxf_field_type(effective_ftype, ""), "password")
                        && let Some(slot @ (ConnectionField::ServerPort | ConnectionField::DatabasePort
                            | ConnectionField::Engine | ConnectionField::Name | ConnectionField::JumpHost)) = connection_field
                    {
                        match slot {
                            ConnectionField::JumpHost => RetainedFieldRole::JumpHost,
                            _ => RetainedFieldRole::Parameter(slot),
                        }
                    } else if declared_connection
                        && let Some(port @ (ConnectionField::ServerPort | ConnectionField::DatabasePort)) = connection_field
                    {
                        RetainedFieldRole::Validated(port)
                    } else {
                        exchanged_role
                    }.at_address(&val);
                    let service_location = matches!(retained_role, RetainedFieldRole::Server | RetainedFieldRole::Database
                        | RetainedFieldRole::ServerHost | RetainedFieldRole::DatabaseHost)
                        || matches!(retained_role, RetainedFieldRole::Unresolved(slot, _) if slot.is_host());
                    let ftype = match retained_role {
                        // A secondary plain host still has its original text
                        // field plus a separately protected source URL.
                        _ if service_host && !declared_host && effective_ftype.eq_ignore_ascii_case("string") => "text",
                        RetainedFieldRole::None => map_cxf_field_type(effective_ftype, &raw_label),
                        // An explicit connection parameter already has a
                        // role. Its editable label cannot turn it into a
                        // question or change its level of protection.
                        RetainedFieldRole::Parameter(_) => "password",
                        // A service role identifies ownership, not a web URL.
                        // Preserve plain hosts across both grouped and spare fields.
                        _ if service_location && exchanged_text && effective_ftype.eq_ignore_ascii_case("string") => "text",
                        RetainedFieldRole::Unresolved(field, _) | RetainedFieldRole::Validated(field)
                            if !field.is_host() => map_cxf_field_type(effective_ftype, ""),
                        _ if service_location && (effective_ftype.eq_ignore_ascii_case("string")
                                || effective_ftype.eq_ignore_ascii_case("url")) => "url",
                        _ => "password",
                    };
                    if ftype == "otp" {
                        if push_custom_otp_field(d, &raw_label, val, &mut remaining_fields) {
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
                        let declares_url = ftype == "url" || restored.is_some_and(ConnectionField::is_host)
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
                        let slot = if restored == Some(ConnectionField::JumpHost) {
                            Some("jumphost")
                        } else {
                            in_host_group.then(|| struct_meta_slot(&label_low)).flatten()
                        };
                        // Protected values stay intact. Use the same validation as for the
                        // primary slot without adding a second copy to URL Credentials.
                        let mut discard = Vec::new();
                        let noted = match (is_protected_field, service_host, meta_kind) {
                            (true, _, _) => &mut discard,
                            _ if slot == Some("jumphost") => &mut originals.jump_hosts,
                            (_, true, Some("Keyfold Server")) => &mut originals.server_hosts,
                            (_, true, Some("Keyfold Database")) => &mut originals.database_hosts,
                            _ => &mut originals.auxiliary,
                        };
                        let (val, had_hostless_line) = match slot {
                            Some("jumphost") if exchanged_role == RetainedFieldRole::OnePasswordJumpList => {
                                let bad = crate::providers::onepassword::invalid_jump_list(&val);
                                (val, bad)
                            }
                            Some("host" | "jumphost") => {
                                let (shown, bad) = if slot == Some("jumphost") {
                                    shown_structured_jump_host_lines(&val, noted)
                                } else {
                                    shown_structured_host_lines(&val, noted)
                                };
                                (if is_protected_field { val } else { shown }, bad)
                            }
                            _ => (val, false),
                        };
                        let invalid_restored_host = restored.is_some_and(ConnectionField::is_host)
                            && exchanged_role.locations(&val).any(|(_, address)| !crate::providers::urls::has_shown_host(address));
                        if had_hostless_line || invalid_restored_host {
                            had_malformed_field = true;
                            d.notices.add(address_issue(slot));
                        }
                        remaining_fields.push(MigratedExtraField {
                            field_type: safe_ftype.to_string(),
                            label: base_label,
                            value: val,
                            region: String::new(),
                            postal: String::new(),
                            retained_role,
                            ..Default::default()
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
            return reject_group(d);
        }
    }
    // Refuse atomically when every field in a non-empty `fields` array failed to parse (`F836`),
    // dropping wrapper sibling fields AND setting no explicit item-kind markers (`F834`).
    if fields_non_empty && !consumed_any && remaining_fields.is_empty() && had_malformed_field {
        return reject_group(d);
    }
    if had_malformed_field {
        d.item_had_damaged_cred = true;
        d.damaged_database_meta |= connection_group == Some("Keyfold Database");
        d.damaged_server_meta |= connection_group == Some("Keyfold Server");
    }
    // Commit group ownership once, after the entire group was accepted.
    // A later declaration can neither fill a missing slot nor replace one.
    if structured {
        match meta_kind {
            Some("Keyfold Server") if declared_connection || !d.server_meta_fields.is_empty() => {
                d.has_server_meta = true;
                d.has_explicit_server_marker |= declared_connection;
            }
            Some("Keyfold Database") if declared_connection || !d.db_meta_fields.is_empty() => {
                d.has_database_meta = true;
                d.has_explicit_database_marker |= declared_connection;
            }
            Some("Keyfold API") if is_explicit_meta_group => d.has_explicit_api_marker = true,
            Some("Keyfold Secure Note") if is_explicit_meta_group => d.has_note_marker = true,
            _ => {}
        }
    }
    if declared_connection {
        d.connections.push(DeclaredConnection {
            source: group, name: sec_name, fields: remaining_fields, originals, host: has_host, parameters: has_parameters,
        });
    } else {
        d.host_urls.append(originals);
        if sec_name.is_empty() {
            d.ungrouped_fields.extend(remaining_fields);
        } else if !remaining_fields.is_empty() {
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
        || d.retained("conflicting_address_phone"),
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
            ..Default::default()
        });
    }
    if !territory.is_empty() {
        ordered_addr_fields.push(MigratedExtraField {
            field_type: "text".to_string(),
            label: "State".to_string(),
            value: territory,
            region: String::new(),
            postal: String::new(),
            ..Default::default()
        });
    }
    if !country.is_empty() {
        ordered_addr_fields.push(MigratedExtraField {
            field_type: "text".to_string(),
            label: "Country".to_string(),
            value: country,
            region: String::new(),
            postal: String::new(),
            ..Default::default()
        });
    }
    if !phone.is_empty() {
        ordered_addr_fields.push(MigratedExtraField {
            field_type: "tel".to_string(),
            label: "Phone".to_string(),
            value: phone,
            region: String::new(),
            postal: String::new(),
            ..Default::default()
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
            ..Default::default()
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
            ..Default::default()
        });
    }
    if !sec_type.is_empty() {
        d.ungrouped_fields.push(MigratedExtraField {
            field_type: "text".to_string(),
            label: "Wi-Fi Security".to_string(),
            value: sec_type,
            region: String::new(),
            postal: String::new(),
            ..Default::default()
        });
    }
    if !hidden.is_empty() {
        d.ungrouped_fields.push(MigratedExtraField {
            field_type: "text".to_string(),
            label: "Wi-Fi Hidden".to_string(),
            value: hidden,
            region: String::new(),
            postal: String::new(),
            ..Default::default()
        });
    }
    Ok(())
}

/// Warn and mark the source incomplete for unknown credential types.
/// Keep passkey material out of ordinary fields.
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
                ..Default::default()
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
                ..Default::default()
            });
        }
        false
    } else {
        let is_damaged = super::otp::fallback_otp_is_damaged(&val);
        out.push(d.notices.protected_otp(base_label, val, InputIssue::InvalidOtp));
        is_damaged
    }
}
