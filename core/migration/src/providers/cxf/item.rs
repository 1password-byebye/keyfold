//! Converts one CXF item (`accounts[].items[]`) into Keyfold DTOs.

use crate::MAX_MIGRATION_ITEMS;
use crate::MigratedDevMeta;
use crate::MigratedExtraField;
use crate::MigratedFieldSection;
use crate::MigratedPasskey;
use crate::MigratedVaultItem;
use crate::MigrationError;
use crate::domain::{normalize_domain_input, passkey_autofill_domain};
use crate::domain::suggest_platform_name;
use crate::json::JsonValue;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use super::credentials::{
    ApiKeyEntry, BasicAuthEntry, ItemCx, ItemDraft, SshKeyEntry, absorb_credential, observe_passkey_slots, struct_meta_slot,
};
use super::fields::{malformed_text_member, parse_cxf_timestamp_ms};
use super::guards::looks_like_passkey_or_private_key_cred;
use crate::providers::urls::{WholeUrls, address_lines, extract_url_path_trimmed, url_has_embedded_userinfo};
use super::limits::{
    MAX_CXF_EXPANDED_METADATA_BYTES, charge_cxf_metadata_budget, push_bounded_warning,
    truncate_warn_label,
};

pub(super) fn convert_cxf_item(
    raw: &JsonValue,
    vault_name: &str,
    keyfold_export: bool,
    current_item_count: usize,
    batch_passkeys: &mut super::document::BatchPasskeys,
    expanded_metadata_bytes: &mut usize,
    warnings: &mut Vec<String>,
) -> Result<Vec<MigratedVaultItem>, MigrationError> {
    let source_id = raw.get_str("id").unwrap_or("").to_string();
    // Both labels can become the title used to match a stored item. A missing
    // label permits fallback, while a wrong type makes that match unreliable.
    let damaged_label = malformed_text_member(raw, "title") || malformed_text_member(raw, "subtitle");
    let label = |key: &str| raw.get_str(key).unwrap_or("").trim().to_string();
    let mut title = label("title");
    let subtitle = label("subtitle");
    let warn_title = truncate_warn_label(&title);
    if damaged_label {
        push_bounded_warning(warnings, format!("unsupported_credential_skipped:{warn_title}:malformed_item_label"));
    }
    let is_favorite = raw.get_bool("favorite").unwrap_or(false);
    let created_ms = parse_cxf_timestamp_ms(raw.get("creationAt").or_else(|| raw.get("created")));
    let modified_ms =
        parse_cxf_timestamp_ms(raw.get("modifiedAt").or_else(|| raw.get("lastModified")));

    // Warn on non-empty item-level `extensions` (such as Apple/FIDO CXF `shared` extension
    // carrying sharing/ACL metadata) that Keyfold cannot roundtrip yet (`F420`), blocking
    // source-file auto-shred so item-level sharing semantics are never silently discarded.
    if let Some(ext_val) = raw.get("extensions")
        && !matches!(ext_val, JsonValue::Null)
    {
        let is_empty_ext = match ext_val {
            JsonValue::Array(arr) => arr.is_empty(),
            JsonValue::Object(map) => map.is_empty(),
            JsonValue::String(s) => s.trim().is_empty(),
            _ => false,
        };
        if !is_empty_ext {
            push_bounded_warning(
                warnings,
                format!("unsupported_credential_skipped:{warn_title}:unsupported_item_extension"),
            );
        }
    }

    let ItemScope { declared: has_declared_scope, urls: raw_urls, damaged } =
        read_item_scope(raw, &warn_title, warnings);
    let item_level_declared_scope = has_declared_scope;

    let mut d = ItemDraft {
        item_had_damaged_cred: damaged || damaged_label,
        has_declared_scope,
        raw_urls,
        expansion_remaining: MAX_CXF_EXPANDED_METADATA_BYTES.saturating_sub(*expanded_metadata_bytes),
        ..ItemDraft::default()
    };
    let cx = ItemCx { warn_title: &warn_title };
    match raw.get("credentials") {
        Some(JsonValue::Array(creds)) => {
            for cred in creds {
                absorb_credential(&mut d, &cx, cred, warnings);
                if d.expansion_overflow {
                    return Err(MigrationError::InputTooLarge);
                }
            }
            charge_cxf_metadata_budget(d.expanded_bytes, expanded_metadata_bytes)?;
        }
        Some(JsonValue::Null) | None => {
            d.item_had_damaged_cred = true;
            push_bounded_warning(
                warnings,
                format!(
                    "unsupported_credential_skipped:{warn_title}:missing_credentials_container"
                ),
            );
        }
        Some(malformed) => {
            observe_passkey_slots(&mut d, malformed, None, &warn_title, warnings);
            d.saw_any_passkey_cred |= looks_like_passkey_or_private_key_cred(malformed, "");
            d.item_had_damaged_cred = true;
            push_bounded_warning(
                warnings,
                format!(
                    "unsupported_credential_skipped:{warn_title}:malformed_credentials_container"
                ),
            );
        }
    }
    // CXF times belong to the source item. Use them only for a single
    // credential identity, before placement can split a group across logins.
    // With several keys the oldest creation and latest use can belong to
    // different credentials. Leave their individual times unknown.
    if d.passkey_index.len() == 1 && let [group] = d.passkeys.as_mut_slice() {
        group.record.created_at_ms = created_ms;
        group.record.last_used_at_ms = modified_ms;
    }
    let ItemDraft {
        mut basic_auth_entries,
        placeholder_basic_auth_urls,
        generated_passwords,
        mut api_key_entries,
        ssh_key_entries,
        totp_username,
        totp_secret,
        totp_primary_label,
        note_secret_username,
        note_protected_username_field,
        note_secret_password,
        mut note_meta_fields,
        server_meta_fields,
        db_meta_fields,
        api_meta_fields,
        mut notes,
        mut dev_meta,
        passkeys,
        passkey_index,
        mut sections,
        mut ungrouped_fields,
        address_section_count: _,
        has_basic_auth_marker,
        has_basic_auth_cred,
        has_api_key,
        has_explicit_api_marker,
        has_ssh_key,
        has_server_meta,
        has_explicit_server_marker,
        has_database_meta,
        has_explicit_database_marker,
        has_note_only,
        has_note_marker,
        saw_any_passkey_cred,
        mut item_had_damaged_cred,
        mut has_declared_scope,
        mut raw_urls,
        primary_cred_had_malformed_urls,
        expansion_remaining: _,
        expanded_bytes: _,
        expansion_overflow: _,
        seen_placeholder_urls: _,
        host_urls,
        extra_server_hosts,
        extra_server_jump_hosts,
        extra_db_hosts,
    } = d;
    // Credentials may have added addresses of their own since the set was started.
    let mut seen_raw_urls: BTreeSet<String> = raw_urls.iter().cloned().collect();

    if let Some(tags) = raw.get("tags").and_then(JsonValue::as_array) {
        let tag_list: Vec<&str> = tags.iter().filter_map(JsonValue::as_str).collect();
        if !tag_list.is_empty() {
            if !notes.is_empty() {
                notes.push_str("\n\n");
            }
            notes.push_str("Tags: ");
            notes.push_str(&tag_list.join(", "));
        }
    }

    let (api_username, api_secret, api_primary_range) =
        fold_api_and_ssh_keys(&mut api_key_entries, &ssh_key_entries, &mut dev_meta, &mut ungrouped_fields);

    // One CXF item = one primary account (`B2`, aligned with 1Password / Apple Passwords):
    // - Entry 0 provides the primary login's username/password/own_fields and merges its `urls`
    //   into `raw_urls`.
    // - Any additional `basic-auth` credentials stay on the primary item as protected fields (their
    //   URLs are preserved as non-autofill URL fields and NEVER widen primary autofill `domains`).
    let mut first_cred_declared_urls = false;
    let mut first_cred_domains_low: BTreeSet<String> = BTreeSet::new();
    let basic_primary_start = ungrouped_fields.len();
    let (basic_username, mut basic_password) =
        if let Some(first) = basic_auth_entries.first_mut() {
            ungrouped_fields.append(&mut first.own_fields);
            first_cred_declared_urls = !first.urls.is_empty();
            for u_str in &first.urls {
                has_declared_scope = true;
                if seen_raw_urls.insert(u_str.clone()) {
                    raw_urls.push(u_str.clone());
                }
                if let Ok(host) = normalize_domain_input(u_str) {
                    first_cred_domains_low.insert(host.to_ascii_lowercase());
                }
            }
            (first.username.clone(), first.password.clone())
        } else {
            (String::new(), String::new())
        };
    let basic_primary_range = basic_primary_start..ungrouped_fields.len();
    // Every address below is read for its host alone; what else it says is kept by this.
    let mut whole_urls = WholeUrls::default();
    // A value a field gave for a host: the host shows only what may be shown of it.
    for value in &host_urls {
        whole_urls.keep(value, &mut ungrouped_fields, &warn_title, warnings);
    }
    let primary_has_explicit_scope = first_cred_declared_urls
        || primary_cred_had_malformed_urls
        || item_level_declared_scope
        || !raw_urls.is_empty();
    if !primary_has_explicit_scope {
        for u_str in &placeholder_basic_auth_urls {
            if seen_raw_urls.insert(u_str.clone()) {
                raw_urls.push(u_str.clone());
            }
        }
    }

    // Extract each structured URL individually (never splitting on `,`/`;` inside URL paths, `F147`);
    // defer non-site scope damage reporting until `item_kind` is finalized so valid intranet/IPv6
    // Server & Database endpoints are not falsely flagged as damaged (`F1260`).
    let mut explicit_domains: Vec<String> = Vec::new();
    let mut seen_explicit_domains: BTreeSet<String> = BTreeSet::new();
    let mut raw_url_sites: Vec<Option<String>> = Vec::with_capacity(raw_urls.len());
    let mut non_site_raw_urls: Vec<String> = Vec::new();
    for raw_url in &raw_urls {
        let site = normalize_domain_input(raw_url).ok();
        raw_url_sites.push(site.as_ref().map(|host| host.to_ascii_lowercase()));
        if let Some(host) = site {
            if seen_explicit_domains.insert(host.clone()) {
                explicit_domains.push(host);
            }
        } else {
            non_site_raw_urls.push(raw_url.clone());
        }
    }
    let explicit_domains_low: BTreeSet<String> =
        explicit_domains.iter().map(|d| d.to_ascii_lowercase()).collect();

    // Retain any extra `basic-auth` credentials after the primary as protected fields on this
    // item without splitting or mutating the primary item's autofill domain scope (`B2`).
    for (idx, extra) in basic_auth_entries.iter_mut().skip(1).enumerate() {
        let num = idx + 2;
        for field in &mut extra.own_fields {
            field.field_type = "password".to_string();
            // Secondary login accounts NEVER own the item's primary protected username (`F1123`).
            field.is_primary_username = false;
        }
        ungrouped_fields.append(&mut extra.own_fields);
        if !extra.username.is_empty() {
            ungrouped_fields.push(extra_field(
                "password",
                format!("Additional Login {num} Username"),
                extra.username.clone(),
            ));
        }
        if !extra.password.is_empty() {
            ungrouped_fields.push(extra_field(
                "password",
                format!("Additional Login {num} Password"),
                extra.password.clone(),
            ));
        }
        let url_label = format!("Additional Login {num} URL");
        for raw_url in &extra.urls {
            item_had_damaged_cred |= whole_urls.keep_additional_login_location(
                raw_url, &url_label, &mut ungrouped_fields, &warn_title, warnings,
            );
        }
    }
    // Where the item's own share of what its addresses say goes among its fields.
    let url_fields_at = ungrouped_fields.len();
    for (idx, gp) in generated_passwords.into_iter().enumerate() {
        if idx == 0
            && basic_auth_entries.is_empty()
            && basic_password.is_empty()
            && !has_api_key
            && !has_explicit_api_marker
            && !has_note_marker
        {
            basic_password = gp;
        } else {
            ungrouped_fields.push(MigratedExtraField {
                field_type: "password".to_string(),
                label: if idx == 0 {
                    "Generated Password".to_string()
                } else {
                    format!("Generated Password {}", idx + 1)
                },
                value: gp,
                region: String::new(),
                postal: String::new(),
                is_primary_username: false,
            });
        }
    }

    // Isolate passkeys whose RP or user is unrelated to explicit scope URLs whenever the item carries
    // autofillable Login credentials (password, username, top-level TOTP, OR custom-field OTP `F252`),
    // NEVER falling back to passkey RP domains when declared scope URLs all failed validation (`F146`),
    // AND always split passkeys out of non-login / mixed items into standalone Passkey Logins (`B2`).
    let has_custom_otp = ungrouped_fields
        .iter()
        .chain(sections.iter().flat_map(|s| &s.fields))
        .any(|f| f.field_type == "otp" && !f.value.trim().is_empty());
    // An account is one also when all it has of its own is a protected user name.
    let has_scoped_login_secret = !basic_auth_entries.is_empty()
        || !basic_password.is_empty()
        || !basic_username.is_empty()
        || !totp_secret.is_empty()
        || has_custom_otp;
    let is_non_login_or_mixed = has_explicit_server_marker
        || has_explicit_database_marker
        || has_explicit_api_marker
        || has_note_marker
        || has_api_key
        || has_ssh_key
        || has_server_meta
        || has_database_meta;
    // Every validated key contributes to the document check, including groups that
    // cannot supply a usable credential. Only accepted groups participate in placement.
    // Observe before any early return, including an item whose only group was refused.
    let mut rejected_passkey_checks = Vec::new();
    for (id, by_key) in passkey_index {
        for (digest, facts) in &by_key {
            if facts.accepted.is_none() {
                rejected_passkey_checks.push(crate::RejectedPasskeyCheck {
                    rp_id: id.0.clone(),
                    credential_id: id.1.clone(),
                    key_digest: crate::base64url_encode(digest),
                });
            }
        }
        batch_passkeys.observe(id, by_key.into_keys());
    }
    let staged_passkeys: Vec<_> = passkeys.into_iter()
        .filter(|g| !g.refused)
        .map(|g| StagedPasskey { pk: g.record, own_fields: g.own_fields })
        .collect();
    let item_had_any_passkeys = saw_any_passkey_cred || !staged_passkeys.is_empty();
    let is_passkey_only_item = !staged_passkeys.is_empty()
        && !has_scoped_login_secret
        && !is_non_login_or_mixed;

    let PlacedPasskeys {
        attached: attached_passkeys,
        attached_fields: attached_passkey_fields,
        isolated: isolated_passkeys,
        isolated_fields: isolated_passkey_fields,
    } = if is_non_login_or_mixed && !staged_passkeys.is_empty() {
        // Non-login and mixed items (Server, Database, API Key, SSH Key, Secure Note, `B2`):
        // ALWAYS isolate passkeys into standalone Passkey-only Login(s) grouped by `(rp_id, user_name)`
        // so passkeys never mix across users or mutate non-login items into web AutoFill logins.
        let mut isolated = Vec::with_capacity(staged_passkeys.len());
        let mut isolated_fields = PasskeyAccountFields::new();
        for sp in staged_passkeys {
            if !sp.own_fields.is_empty() {
                let key = (
                    sp.pk.rp_id.to_ascii_lowercase(),
                    sp.pk.user_name.trim().to_string(),
                );
                isolated_fields.entry(key).or_default().extend(sp.own_fields);
            }
            isolated.push(sp.pk);
        }
        PlacedPasskeys {
            attached: Vec::new(),
            attached_fields: Vec::new(),
            isolated,
            isolated_fields,
        }
    } else if is_passkey_only_item {
        let has_non_redundant_subtitle = {
            let sub = subtitle.trim();
            !sub.is_empty()
                && !sub.eq_ignore_ascii_case(title.trim())
                && !explicit_domains.iter().any(|d| sub.eq_ignore_ascii_case(d))
                && !staged_passkeys.iter().any(|sp| {
                    (!sp.pk.user_name.trim().is_empty()
                        && sub.eq_ignore_ascii_case(sp.pk.user_name.trim()))
                        || sub.eq_ignore_ascii_case(sp.pk.rp_id.trim())
                })
        };
        let has_extra_payload = !notes.trim().is_empty()
            || !ungrouped_fields.is_empty()
            || !sections.is_empty()
            || has_non_redundant_subtitle
            || raw_urls.iter().any(|raw_url| WholeUrls::says_more(raw_url));
        // An empty stored login name is also part of the source identity. Keep
        // one primary group for Keyfold even when there are no notes or fields,
        // preferring an empty-username group (most-specific to the primary
        // domain when multiple exist) so no split passkey shares the primary's
        // empty username and site (`F1243`).
        place_passkeys_of_a_passkey_item(
            staged_passkeys,
            keyfold_export || has_extra_payload,
            keyfold_export,
            explicit_domains.first().map(String::as_str),
        )
    } else if has_scoped_login_secret && !staged_passkeys.is_empty() {
        place_passkeys_of_an_account_item(
            staged_passkeys,
            &basic_auth_entries,
            has_declared_scope,
            &explicit_domains,
        )
    } else {
        PlacedPasskeys {
            attached: Vec::new(),
            attached_fields: Vec::new(),
            isolated: Vec::new(),
            isolated_fields: PasskeyAccountFields::new(),
        }
    };

    let (own_url_fields, mut passkey_login_fields) = hand_out_item_addresses(
        &raw_urls,
        &raw_url_sites,
        &explicit_domains_low,
        is_passkey_only_item,
        &attached_passkeys,
        &isolated_passkeys,
        &mut whole_urls,
        &warn_title,
        warnings,
    );
    ungrouped_fields.splice(url_fields_at..url_fields_at, own_url_fields);
    ungrouped_fields.extend(attached_passkey_fields);
    for (key, fields) in isolated_passkey_fields {
        passkey_login_fields.entry(key).or_default().extend(fields);
    }

    let declared_explicit_domains = explicit_domains.clone();
    let mut domains = explicit_domains;
    // Never widen a password/TOTP-bearing Login's autofill `domains` by copying attached passkey RPs
    // (`F192`): pure passkey-only Logins populate `domains` from their RP IDs, while hybrid Logins
    // strictly preserve their declared URL scope (including empty `[]` when domainless).
    if !has_scoped_login_secret {
        let mut seen_domains: BTreeSet<String> = domains.iter().cloned().collect();
        for pk in &attached_passkeys {
            if let Some(host) = passkey_autofill_domain(&pk.rp_id)
                && seen_domains.insert(host.clone())
            {
                domains.push(host);
            }
        }
    }
    // When a third-party pure-passkey item keeps its first account on the primary item alongside
    // extra payload and splits other RP accounts into standalone items (`F1231`), prioritize
    // domains matching the attached RP and exclude domains owned strictly by isolated RPs
    // so the primary item cannot inherit an isolated RP's primary domain and collide in dedup.
    // Keyfold exports keep their stored primary domain order verbatim for lossless roundtrip.
    if is_passkey_only_item
        && !keyfold_export
        && !attached_passkeys.is_empty()
        && !isolated_passkeys.is_empty()
    {
        let attached_rps_owned: BTreeSet<String> = attached_passkeys
            .iter()
            .map(|pk| pk.rp_id.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|rp| !rp.is_empty())
            .collect();
        let attached_rps: BTreeSet<&str> = attached_rps_owned.iter().map(String::as_str).collect();
        let isolated_rps_owned: BTreeSet<String> = isolated_passkeys
            .iter()
            .map(|pk| pk.rp_id.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|rp| !rp.is_empty())
            .collect();
        let isolated_rps: BTreeSet<&str> = isolated_rps_owned.iter().map(String::as_str).collect();
        let mut exact_attached = Vec::new();
        let mut attached_only = Vec::new();
        let mut shared_with_more_specific_isolated = Vec::new();
        let mut unowned_domains = Vec::new();
        for d in domains {
            let d_low = d.trim().trim_end_matches('.').to_ascii_lowercase();
            let mut best_attached_len = 0usize;
            for_each_wanted_rp_of_site(&d_low, &attached_rps, |rp| {
                best_attached_len = best_attached_len.max(rp.len());
            });
            let mut best_isolated_len = 0usize;
            for_each_wanted_rp_of_site(&d_low, &isolated_rps, |rp| {
                best_isolated_len = best_isolated_len.max(rp.len());
            });
            if best_attached_len > 0 {
                if attached_rps.contains(d_low.as_str()) {
                    exact_attached.push(d);
                } else if best_isolated_len > best_attached_len {
                    shared_with_more_specific_isolated.push(d);
                } else {
                    attached_only.push(d);
                }
            } else if best_isolated_len == 0 {
                unowned_domains.push(d);
            }
        }
        exact_attached.extend(attached_only);
        exact_attached.extend(shared_with_more_specific_isolated);
        exact_attached.extend(unowned_domains);
        domains = exact_attached;
    }
    let primary_domain = domains.first().cloned().unwrap_or_default();

    // A host can determine the primary kind (notably SSH -> Server). Use the same
    // ownership check for the first endpoint and any additional endpoints.
    let mut covered_explicit_domains = BTreeSet::new();
    let mut endpoint_outcome = EndpointOutcome::default();
    if has_ssh_key || has_server_meta || has_database_meta {
        endpoint_outcome = keep_endpoint_addresses(
            if has_database_meta { "database" } else { "server" },
            &raw_urls,
            &first_cred_domains_low,
            &mut dev_meta,
            &mut whole_urls,
            &mut ungrouped_fields,
            &isolated_passkeys,
            &mut covered_explicit_domains,
        );
        if dev_meta.host.trim().is_empty() && isolated_passkeys.is_empty() && !primary_domain.is_empty() {
            dev_meta.host = primary_domain.clone();
            covered_explicit_domains.insert(primary_domain.to_ascii_lowercase());
        }
    }

    // Only treat the primary item as a Login credential when it actually carries real
    // `basic-auth` credentials, retained `attached_passkeys`, or an empty `basic-auth` placeholder
    // WITHOUT any explicit non-Login kind marker (`F393`/`F441`).
    let has_explicit_non_login_kind = has_explicit_database_marker
        || has_explicit_server_marker
        || has_explicit_api_marker
        || has_note_marker
        || has_api_key
        || has_ssh_key;
    let has_login_cred = has_basic_auth_cred
        || !attached_passkeys.is_empty()
        || (has_basic_auth_marker && !has_explicit_non_login_kind);

    // Distinguish an account that has NO name from one whose name is protected (`F874`):
    // when the primary account carries a protected `Username (Protected)` (`primary_identity`
    // non-empty while display `basic_username` is empty), NEVER borrow another credential's
    // `totp_username`, passkey `user_name`, or Secure Note username onto the primary login!
    let primary_has_account_name = !basic_username.is_empty()
        || basic_auth_entries.first().is_some_and(|first| !first.identity.is_empty());
    // A code stays on the primary item even if its account label names a secondary
    // login. With multiple accounts it cannot identify an unnamed primary.
    // Keyfold exports only a stored login name. An absent name stays empty,
    // including when a passkey-only login has no basic-auth credential at all.
    // The passkey and TOTP account names still belong to those credentials.
    let login_name = |basic: String, attached: &str| {
        if primary_has_account_name || keyfold_export {
            basic
        } else if !attached.is_empty() {
            attached.to_string()
        } else if basic_auth_entries.len() <= 1 {
            totp_username
        } else {
            String::new()
        }
    };
    // Secure Note fields that were read as the note's own user name or password but did not
    // end up as the item's: they go back into their group.
    let mut unpromoted_note_fields: Vec<MigratedExtraField> = Vec::new();
    let (source_category, item_kind, username, password) = if !attached_passkeys.is_empty() {
        if has_ssh_key {
            push_ssh_key_fields(&mut ungrouped_fields, &dev_meta);
        }
        if has_api_key {
            append_primary_api_fields(&mut ungrouped_fields, &api_username, &api_secret, &dev_meta);
        }
        // Infer fallback username strictly from final `attached_passkeys`, NEVER isolated ones (`F194`).
        let attached_passkey_username = attached_passkeys
            .iter()
            .find_map(|pk| {
                let u = pk.user_name.trim();
                (!u.is_empty()).then_some(u)
            })
            .unwrap_or("");
        let resolved_user = login_name(basic_username, attached_passkey_username);
        (
            if basic_password.is_empty() {
                "Passkey"
            } else {
                "Login"
            },
            "login",
            resolved_user,
            basic_password,
        )
    } else if has_explicit_database_marker || (has_database_meta && !dev_meta.host.trim().is_empty()) {
        // Preserve any attached SSH key on an explicit Database item inside protected custom fields
        // (`F476`) so Database type isolation stays intact while CXF/CXP roundtrip never drops it.
        if has_ssh_key {
            push_ssh_key_fields(&mut ungrouped_fields, &dev_meta);
        }
        if has_api_key {
            append_primary_api_fields(&mut ungrouped_fields, &api_username, &api_secret, &dev_meta);
        }
        ("Database", "database", basic_username, basic_password)
    } else if has_explicit_server_marker || ((has_server_meta || has_ssh_key) && !dev_meta.host.trim().is_empty()) {
        if has_api_key {
            append_primary_api_fields(&mut ungrouped_fields, &api_username, &api_secret, &dev_meta);
        }
        (
            if has_ssh_key { "SSH Key" } else { "Server" },
            "server",
            basic_username,
            basic_password,
        )
    } else if has_login_cred {
        if has_ssh_key {
            push_ssh_key_fields(&mut ungrouped_fields, &dev_meta);
        }
        if has_api_key {
            append_primary_api_fields(&mut ungrouped_fields, &api_username, &api_secret, &dev_meta);
        }
        ("Login", "login", login_name(basic_username, ""), basic_password)
    } else if has_api_key || has_explicit_api_marker {
        if has_ssh_key {
            push_ssh_key_fields(&mut ungrouped_fields, &dev_meta);
        }
        if !basic_password.is_empty() {
            ungrouped_fields.push(extra_field("password", "Generated Password", basic_password));
        }
        ("API Key", "apiCredential", api_username, api_secret)
    } else if has_ssh_key {
        push_ssh_key_fields(&mut ungrouped_fields, &dev_meta);
        if notes.trim().is_empty() {
            notes = if !dev_meta.ssh_public_key.is_empty() {
                dev_meta.ssh_public_key.clone()
            } else {
                "SSH Key".to_string()
            };
        }
        // A Secure Note group in the same item can bring a user name and a password of its
        // own. Each becomes the item's own where the SSH credential brought none; otherwise
        // it goes back into its group as the field it was. Neither is dropped.
        let ssh_username = if !primary_has_account_name {
            note_secret_username
        } else {
            unpromoted_note_fields.extend(take_fields_labelled(&mut note_meta_fields, "username"));
            basic_username
        };
        let ssh_password = if basic_password.is_empty() {
            note_secret_password
        } else {
            unpromoted_note_fields.extend(take_fields_labelled(&mut note_meta_fields, "password"));
            basic_password
        };
        ("SSH Key", "secureNote", ssh_username, ssh_password)
    } else if (has_note_marker
        || !note_secret_password.is_empty()
        || !note_secret_username.is_empty()
        || note_protected_username_field.is_some())
        && !has_login_cred
        && basic_password.is_empty()
    {
        // Preserve Keyfold Secure Notes (including those carrying domains and/or TOTP, `F173`/`F198`/`F215`).
        ("Secure Note", "secureNote", note_secret_username, note_secret_password)
    } else if (!primary_domain.is_empty() && (!basic_username.is_empty() || !basic_password.is_empty()))
        || !totp_secret.is_empty()
        || has_custom_otp
        || !basic_password.is_empty()
    {
        ("Login", "login", login_name(basic_username, ""), basic_password)
    } else if has_note_only || !notes.is_empty() || !ungrouped_fields.is_empty() || !sections.is_empty() {
        let resolved_user = if primary_has_account_name {
            basic_username
        } else {
            note_secret_username
        };
        let resolved_pw = if !basic_password.is_empty() {
            basic_password
        } else {
            note_secret_password
        };
        ("Secure Note", "secureNote", resolved_user, resolved_pw)
    } else if !isolated_passkeys.is_empty() {
        ("", "", String::new(), String::new())
    } else {
        return Ok(Vec::new());
    };

    // Guarantee that at most the item's true primary account owns `is_primary_username`, and
    // clear it whenever a visible `username` was resolved (`F1123`).
    if !username.trim().is_empty() {
        for f in ungrouped_fields
            .iter_mut()
            .chain(sections.iter_mut().flat_map(|s| &mut s.fields))
        {
            f.is_primary_username = false;
        }
    } else {
        let primary_is_api = item_kind == "apiCredential";
        let primary_is_basic = !primary_is_api
            && matches!(item_kind, "login" | "server" | "database" | "secureNote")
            && primary_has_account_name;
        if !primary_is_api
            && let Some(slice) = ungrouped_fields.get_mut(api_primary_range.clone())
        {
            for f in slice {
                f.is_primary_username = false;
            }
        }
        if !primary_is_basic
            && let Some(slice) = ungrouped_fields.get_mut(basic_primary_range.clone())
        {
            for f in slice {
                f.is_primary_username = false;
            }
        }
    }
    if let Some(mut prot_note_user) = note_protected_username_field {
        if item_kind == "secureNote" && username.trim().is_empty() && !primary_has_account_name {
            prot_note_user.field_type = "password".to_string();
            prot_note_user.label = "Username (Protected)".to_string();
            prot_note_user.is_primary_username = true;
            ungrouped_fields.push(prot_note_user);
        } else {
            prot_note_user.is_primary_username = false;
            unpromoted_note_fields.push(prot_note_user);
        }
    }

    // Server and Database share the address and port slots, and the first group to name
    // one fills it. When the item turns out to be the other kind, clear the foreign slot
    // (along with any port derived from matching that foreign host) BEFORE building final
    // `saved_endpoints`, and preserve any suppressed scope URLs that are no longer expressed
    // by `(dev_meta.host, dev_meta.port)` (`F1230`).
    let other_kind_fields = match item_kind {
        "database" => Some(&server_meta_fields),
        "server" => Some(&db_meta_fields),
        _ => None,
    };
    let mut cleared_other_kind_host = false;
    let mut cleared_other_kind_port = false;
    if let Some(fields) = other_kind_fields {
        let fills = |slot: &str| {
            fields.iter().any(|f| struct_meta_slot(&f.label.to_ascii_lowercase()) == Some(slot))
        };
        if fills("host") {
            dev_meta.host.clear();
            cleared_other_kind_host = true;
            if endpoint_outcome.derived_port {
                dev_meta.port.clear();
                cleared_other_kind_port = true;
            }
        }
        if fills("port") {
            dev_meta.port.clear();
            cleared_other_kind_port = true;
        }
    }
    if (cleared_other_kind_host || cleared_other_kind_port)
        && matches!(item_kind, "server" | "database")
    {
        let url_label = if item_kind == "database" { "Database URL" } else { "Server URL" };
        for raw_url in &endpoint_outcome.suppressed_primary_urls {
            let needs_preserve = cleared_other_kind_host
                || extract_host_and_port_from_url(raw_url)
                    .is_some_and(|(_, port)| port.is_some());
            if needs_preserve && !url_has_embedded_userinfo(raw_url) {
                whole_urls.show(raw_url, url_label, &mut ungrouped_fields);
            }
        }
    }

    // Now that `item_kind` is finalized, report scope URLs that failed site normalization,
    // exempting valid intranet single-label & IPv6 endpoints on Server/Database items (`F1260`).
    let allow_endpoint_scope_hosts = matches!(item_kind, "server" | "database");
    for raw_url in &non_site_raw_urls {
        if allow_endpoint_scope_hosts && extract_host_and_port_from_url(raw_url).is_some() {
            continue;
        }
        item_had_damaged_cred = true;
        push_bounded_warning(
            warnings,
            format!("unsupported_credential_skipped:{warn_title}:invalid_url_scope"),
        );
    }

    // Preserve secondary addresses from multi-line structured `host` / `jumpHost` fields as
    // `Server URL` / `Additional Jump Host` / `Database URL` without leaving newlines inside
    // `dev_meta.host` or `dev_meta.jump_host` (`F1263`/`F1271`).
    match item_kind {
        "server" => {
            for extra in &extra_server_hosts {
                whole_urls.show(extra, "Server URL", &mut ungrouped_fields);
            }
            let mut seen_jumps: BTreeSet<String> = BTreeSet::new();
            if !dev_meta.jump_host.is_empty() {
                seen_jumps.insert(dev_meta.jump_host.clone());
            }
            for extra in &extra_server_jump_hosts {
                if !extra.is_empty() && seen_jumps.insert(extra.clone()) {
                    ungrouped_fields.push(extra_field("text", "Additional Jump Host", extra.clone()));
                }
            }
        }
        "database" => {
            for extra in &extra_db_hosts {
                whole_urls.show(extra, "Database URL", &mut ungrouped_fields);
            }
        }
        _ => {}
    }

    // Preserve explicit-port URLs (from `raw_urls` and placeholder `basic-auth`) that cannot be
    // expressed by bare autofill `domains` (`F1204`/`F1210`/`F1214`/`F1220`): Server/Database items
    // persist `(dev_meta.host, dev_meta.port)` plus any `whole_urls` already emitted, whereas
    // Login/API/Note `domains` store bare hosts only. Never widen autofill `domains`.
    if !item_kind.is_empty() && (!raw_urls.is_empty() || !placeholder_basic_auth_urls.is_empty()) {
        let mut saved_endpoints: BTreeSet<(String, String)> = BTreeSet::new();
        if matches!(item_kind, "server" | "database") {
            let (host_str, inline_port) = extract_host_and_port_from_url(&dev_meta.host)
                .unwrap_or_else(|| (dev_meta.host.trim().to_ascii_lowercase(), None));
            let host_norm = normalize_domain_input(&host_str)
                .unwrap_or(host_str)
                .trim_end_matches('.')
                .to_ascii_lowercase();
            let port_str = if !dev_meta.port.trim().is_empty() {
                Some(dev_meta.port.trim().to_string())
            } else {
                inline_port
            };
            if !host_norm.is_empty()
                && let Some(p) = port_str
            {
                saved_endpoints.insert((host_norm, p));
            }
        }
        for shown in whole_urls.shown_urls() {
            if let Some((host, Some(p))) = extract_host_and_port_from_url(shown) {
                let norm = normalize_domain_input(shown)
                    .or_else(|_| normalize_domain_input(&host))
                    .unwrap_or(host)
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                saved_endpoints.insert((norm, p));
            }
        }
        if !matches!(item_kind, "server" | "database") {
            let split_primary_domains: Option<BTreeSet<String>> =
                if is_passkey_only_item && !keyfold_export && !isolated_passkeys.is_empty() {
                    Some(domains.iter().map(|d| d.to_ascii_lowercase()).collect())
                } else {
                    None
                };
            let primary_domain_set = split_primary_domains
                .as_ref()
                .unwrap_or(&explicit_domains_low);
            for (u_str, site_opt) in raw_urls.iter().zip(&raw_url_sites) {
                if WholeUrls::says_more(u_str) {
                    continue;
                }
                if let Some(host_low) = site_opt.as_deref()
                    && let Some((_, Some(p))) = extract_host_and_port_from_url(u_str)
                {
                    let owned_by_primary =
                        !is_passkey_only_item || primary_domain_set.contains(host_low);
                    if owned_by_primary && saved_endpoints.insert((host_low.to_string(), p)) {
                        whole_urls.show(u_str, "Additional URL", &mut ungrouped_fields);
                    }
                }
            }
        }
        if !placeholder_basic_auth_urls.is_empty() {
            let mut existing_primary_hosts: BTreeSet<String> = if first_cred_declared_urls {
                first_cred_domains_low.clone()
            } else {
                raw_urls
                    .iter()
                    .filter_map(|u| normalize_domain_input(u).ok())
                    .map(|host| host.to_ascii_lowercase())
                    .collect()
            };
            for u_str in &placeholder_basic_auth_urls {
                whole_urls.keep(u_str, &mut ungrouped_fields, &warn_title, warnings);
                match normalize_domain_input(u_str) {
                    Ok(host) => {
                        let host_low = host.to_ascii_lowercase();
                        let port_opt = extract_host_and_port_from_url(u_str).and_then(|(_, p)| p);
                        let already_covered = match port_opt {
                            Some(ref p) => saved_endpoints.contains(&(host_low.clone(), p.clone())),
                            None => existing_primary_hosts.contains(&host_low),
                        };
                        if !already_covered && !url_has_embedded_userinfo(u_str) {
                            whole_urls.show(u_str, "Additional URL", &mut ungrouped_fields);
                            existing_primary_hosts.insert(host_low.clone());
                            if let Some(p) = port_opt {
                                saved_endpoints.insert((host_low, p));
                            }
                        }
                    }
                    Err(_)
                        if primary_has_explicit_scope
                            && !(allow_endpoint_scope_hosts
                                && extract_host_and_port_from_url(u_str).is_some()) =>
                    {
                        item_had_damaged_cred = true;
                        push_bounded_warning(
                            warnings,
                            format!("unsupported_credential_skipped:{warn_title}:invalid_url_scope"),
                        );
                    }
                    Err(_) => {}
                }
            }
        }
    }

    if item_kind == "secureNote" && dev_meta.note_format.is_empty() {
        dev_meta.note_format = "text".to_string();
    }
    // Only consume reserved Keyfold metadata fields when the item is actually classified as
    // that kind; otherwise restore them verbatim into their original custom section (`F228`/`F234`).
    let mut restore_meta_section = |sec_label: &str, fields: Vec<MigratedExtraField>| {
        if fields.is_empty() {
            return;
        }
        if let Some(existing_sec) = sections.iter_mut().find(|s| s.name == sec_label) {
            existing_sec.fields.splice(0..0, fields);
        } else {
            sections.push(MigratedFieldSection {
                name: sec_label.to_string(),
                fields,
            });
        }
    };
    if item_kind != "secureNote" {
        restore_meta_section("Keyfold Secure Note", note_meta_fields);
    }
    restore_meta_section("Keyfold Secure Note", unpromoted_note_fields);
    if item_kind != "server" {
        restore_meta_section("Keyfold Server", server_meta_fields);
    }
    if item_kind != "database" {
        restore_meta_section("Keyfold Database", db_meta_fields);
    }
    if item_kind != "apiCredential" && !has_api_key {
        restore_meta_section("Keyfold API", api_meta_fields);
    }

    let mut subtitle_used_as_title = false;
    if title.is_empty() && !item_kind.is_empty() {
        title = if !primary_domain.is_empty() {
            suggest_platform_name(&primary_domain, false, false)
                .unwrap_or_else(|| primary_domain.clone())
        } else if !subtitle.is_empty() {
            subtitle_used_as_title = true;
            subtitle.clone()
        } else if !username.is_empty() {
            username.clone()
        } else if !dev_meta.host.trim().is_empty() {
            dev_meta.host.clone()
        } else if let Some(first_pk) = attached_passkeys.first().or_else(|| isolated_passkeys.first()) {
            first_pk.rp_id.clone()
        } else {
            return Ok(Vec::new());
        };
    }

    // Preserve a non-redundant CXF item `subtitle` (distinct from `title`, `username`, primary
    // domain, and host) in a non-sensitive `"Subtitle"` field so Apple CXP / CXF imports never
    // silently drop meaningful subtitle labels (`R27`).
    if !subtitle_used_as_title && !subtitle.is_empty() {
        let sub_trimmed = subtitle.trim();
        let redundant = sub_trimmed.eq_ignore_ascii_case(title.trim())
            || (!username.trim().is_empty() && sub_trimmed.eq_ignore_ascii_case(username.trim()))
            || (!primary_domain.is_empty() && sub_trimmed.eq_ignore_ascii_case(&primary_domain))
            || (!dev_meta.host.trim().is_empty()
                && sub_trimmed.eq_ignore_ascii_case(dev_meta.host.trim()))
            || attached_passkeys.iter().any(|pk| {
                (!pk.user_name.trim().is_empty()
                    && sub_trimmed.eq_ignore_ascii_case(pk.user_name.trim()))
                    || sub_trimmed.eq_ignore_ascii_case(pk.rp_id.trim())
            });
        if !redundant
            && !ungrouped_fields
                .iter()
                .any(|f| f.label.eq_ignore_ascii_case("Subtitle") && f.value.trim() == sub_trimmed)
        {
            ungrouped_fields.push(extra_field("text", "Subtitle", sub_trimmed.to_string()));
        }
    }

    // Ensure custom-field-only Secure Notes (e.g. Wi-Fi/Address without notes) satisfy Windows &
    // Android Secure Note validation using a strictly non-sensitive title body.
    if item_kind == "secureNote" && notes.trim().is_empty() && password.is_empty() {
        notes = title.clone();
    }

    if !totp_secret.is_empty() {
        ungrouped_fields.insert(
            0,
            MigratedExtraField {
                field_type: "otp".to_string(),
                label: if totp_primary_label.is_empty() {
                    "TOTP".to_string()
                } else {
                    totp_primary_label
                },
                value: totp_secret.clone(),
                region: String::new(),
                postal: String::new(),
                is_primary_username: false,
            },
        );
    }

    let mut all_sections = Vec::with_capacity(sections.len() + 1);
    all_sections.push(MigratedFieldSection {
        name: String::new(),
        fields: ungrouped_fields,
    });
    all_sections.extend(sections);

    let mut out = Vec::new();
    let has_primary_content = !item_kind.is_empty()
        && (!attached_passkeys.is_empty()
            || !password.is_empty()
            || !username.is_empty()
            || !totp_secret.is_empty()
            || !notes.is_empty()
            || !dev_meta.host.trim().is_empty()
            || !dev_meta.port.trim().is_empty()
            || !dev_meta.jump_host.trim().is_empty()
            || !dev_meta.db_engine.trim().is_empty()
            || !dev_meta.database_name.trim().is_empty()
            || !dev_meta.ssl_mode.trim().is_empty()
            || !dev_meta.provider.trim().is_empty()
            || !dev_meta.endpoint.trim().is_empty()
            || !dev_meta.expires_at.trim().is_empty()
            || !dev_meta.env_prefix.trim().is_empty()
            || !dev_meta.scope.trim().is_empty()
            || !dev_meta.ssh_private_key.is_empty()
            || !dev_meta.ssh_public_key.is_empty()
            || all_sections.iter().any(|s| !s.fields.is_empty())
            || (((item_kind == "login" && has_login_cred)
                || (item_kind == "apiCredential" && (has_api_key || has_explicit_api_marker)))
                && (!domains.is_empty() || !title.trim().is_empty())));

    let primary_attached_rps: Vec<String> = if has_primary_content && !attached_passkeys.is_empty() {
        attached_passkeys
            .iter()
            .map(|pk| pk.rp_id.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|rp| !rp.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    } else {
        Vec::new()
    };

    if has_primary_content {
        if current_item_count.saturating_add(out.len()) >= MAX_MIGRATION_ITEMS {
            return Err(MigrationError::TooManyItems);
        }
        charge_cxf_metadata_budget(
            vault_name.len().saturating_add(source_id.len()),
            expanded_metadata_bytes,
        )?;
        let emitted_domains = if item_kind == "server" || item_kind == "database" {
            Vec::new()
        } else {
            for d in &domains {
                covered_explicit_domains.insert(d.to_ascii_lowercase());
            }
            domains
        };
        out.push(MigratedVaultItem {
            source_id: source_id.clone(),
            source_vault: vault_name.to_string(),
            source_category: source_category.to_string(),
            item_kind: item_kind.to_string(),
            title: title.clone(),
            domains: emitted_domains,
            username,
            password,
            totp_secret,
            notes,
            is_favorite,
            dev_meta,
            sections: all_sections,
            passkeys: attached_passkeys,
            rejected_passkey_checks,
            source_had_passkeys: item_had_any_passkeys,
            has_damaged_credentials: item_had_damaged_cred,
            has_passkey_conflict: false,
        });
    }

    let emitting = Emitting {
        source_id: &source_id,
        vault_name,
        is_favorite,
        item_had_damaged_cred,
        current_item_count,
    };
    // When every passkey was split out and no primary item was emitted, nothing else carries
    // the source item's title, so the split items keep it instead of a title derived from the RP.
    let orphan_title = if has_primary_content { "" } else { title.trim() };
    emit_passkey_accounts(
        &emitting,
        isolated_passkeys,
        &primary_attached_rps,
        orphan_title,
        &declared_explicit_domains,
        &raw_urls,
        &raw_url_sites,
        passkey_login_fields,
        &mut out,
        &mut covered_explicit_domains,
        expanded_metadata_bytes,
    )?;

    if declared_explicit_domains
        .iter()
        .any(|d| !covered_explicit_domains.contains(&d.to_ascii_lowercase()))
    {
        push_bounded_warning(
            warnings,
            format!("unsupported_credential_skipped:{warn_title}:unassigned_url_scope"),
        );
    }

    Ok(out)
}

/// What an item says about where it is used: the addresses of its `scope`, in order and
/// once each, and whether it declared a scope at all (also one that cannot be read).
struct ItemScope {
    declared: bool,
    damaged: bool,
    urls: Vec<String>,
}

/// Item and basic-auth URL lists have one contract. Keep valid addresses in
/// source order, independently reporting any part that could not be read.
pub(super) fn read_scope_urls(
    container: &JsonValue,
    warn_title: &str,
    warnings: &mut Vec<String>,
) -> (Vec<String>, bool) {
    let mut urls = Vec::new();
    let mut seen = BTreeSet::new();
    let mut damaged = container.as_object().is_none();
    match container.get("urls") {
        Some(JsonValue::Array(entries)) => {
            for entry in entries {
                if let Some(text) = entry.as_str() {
                    for address in address_lines(text) {
                        if seen.insert(address) {
                            urls.push(address.to_string());
                        }
                    }
                } else {
                    damaged = true;
                }
            }
        }
        Some(JsonValue::Null) | None => {}
        Some(_) => damaged = true,
    }
    if damaged {
        push_bounded_warning(warnings, format!("unsupported_credential_skipped:{warn_title}:invalid_url_scope"));
    }
    (urls, damaged)
}

fn read_item_scope(raw: &JsonValue, warn_title: &str, warnings: &mut Vec<String>) -> ItemScope {
    let Some(scope) = raw.get("scope").filter(|v| !matches!(v, JsonValue::Null)) else {
        return ItemScope { declared: false, damaged: false, urls: Vec::new() };
    };
    let (urls, mut damaged) = read_scope_urls(scope, warn_title, warnings);
    let apps_declared = match scope.get("androidApps") {
        Some(JsonValue::Array(apps)) => {
            // App scopes are unsupported. Require a descriptor object without interpreting
            // its platform-specific contents or treating a broken entry as an empty scope.
            damaged |= apps.iter().any(|app| app.as_object().is_none_or(|m| m.is_empty()));
            !apps.is_empty()
        }
        Some(JsonValue::Null) | None => false,
        Some(_) => {
            damaged = true;
            true
        }
    };
    if apps_declared {
        push_bounded_warning(warnings, format!("unsupported_credential_skipped:{warn_title}:android_app_scope"));
    }
    ItemScope { declared: damaged || apps_declared || !urls.is_empty(), damaged, urls }
}

/// Puts the item's API keys and SSH keys where they belong: the first of each kind into the
/// structured slots that are still free, everything else into fields, so that nothing of
/// them is dropped. Returns the first API key's user name and key.
fn fold_api_and_ssh_keys(
    api_key_entries: &mut [ApiKeyEntry],
    ssh_key_entries: &[SshKeyEntry],
    dev_meta: &mut MigratedDevMeta,
    ungrouped_fields: &mut Vec<MigratedExtraField>,
) -> (String, String, std::ops::Range<usize>) {
    // Keep API keys and SSH keys strictly paired; store any additional entries & extra metadata
    // (`validFrom`, provider on keyless API entries, SSH dates/source) as encrypted custom fields
    // so zero metadata is silently dropped (`F245`/`F246`/`F248`).
    let api_primary_start = ungrouped_fields.len();
    let (api_username, api_secret) = if let Some(first) = api_key_entries.first_mut() {
        ungrouped_fields.append(&mut first.own_fields);
        if dev_meta.provider.is_empty() {
            dev_meta.provider = first.provider.clone();
        } else if !first.provider.is_empty() && dev_meta.provider != first.provider {
            ungrouped_fields.push(extra_field("text", "API Provider (Additional)", first.provider.clone()));
        }
        if dev_meta.endpoint.is_empty() {
            dev_meta.endpoint = first.url.clone();
        } else if !first.url.is_empty() && dev_meta.endpoint != first.url {
            ungrouped_fields.push(extra_field("url", "API URL (Additional)", first.url.clone()));
        }
        if dev_meta.expires_at.is_empty() {
            dev_meta.expires_at = first.expiry_date.clone();
        } else if !first.expiry_date.is_empty() && dev_meta.expires_at != first.expiry_date {
            ungrouped_fields.push(extra_field("text", "API Expiry (Additional)", first.expiry_date.clone()));
        }
        if !first.valid_from.is_empty() {
            ungrouped_fields.push(extra_field("text", "API Valid From", first.valid_from.clone()));
        }
        (first.username.clone(), first.key.clone())
    } else {
        (String::new(), String::new())
    };
    let api_primary_range = api_primary_start..ungrouped_fields.len();
    for (idx, entry) in api_key_entries.iter_mut().skip(1).enumerate() {
        let num = idx + 2;
        for f in &mut entry.own_fields {
            // Secondary API keys NEVER own the item's primary protected username (`F1123`).
            f.is_primary_username = false;
            if f.label == "API Username (Protected)" {
                f.label = format!("API Key {num} Username (Protected)");
            } else if f.label == "API Username (Protected Alias)" {
                f.label = format!("API Key {num} Username (Protected Alias)");
            }
        }
        ungrouped_fields.append(&mut entry.own_fields);
        if !entry.key.is_empty() {
            ungrouped_fields.push(MigratedExtraField {
                field_type: "password".to_string(),
                label: if entry.provider.is_empty() {
                    format!("API Key {num}")
                } else {
                    format!("API Key {num} ({})", entry.provider)
                },
                value: entry.key.clone(),
                region: String::new(),
                postal: String::new(),
                is_primary_username: false,
            });
        } else if !entry.provider.is_empty() {
            ungrouped_fields.push(extra_field("text", format!("API Key {num} Provider"), entry.provider.clone()));
        }
        if !entry.username.is_empty() {
            ungrouped_fields.push(extra_field("text", format!("API Key {num} Username"), entry.username.clone()));
        }
        if !entry.url.is_empty() {
            ungrouped_fields.push(extra_field("url", format!("API Key {num} URL"), entry.url.clone()));
        }
        if !entry.valid_from.is_empty() {
            ungrouped_fields.push(extra_field("text", format!("API Key {num} Valid From"), entry.valid_from.clone()));
        }
        if !entry.expiry_date.is_empty() {
            ungrouped_fields.push(extra_field("text", format!("API Key {num} Expiry"), entry.expiry_date.clone()));
        }
    }

    if let Some(first) = ssh_key_entries.first() {
        let mut took_primary_private = false;
        if dev_meta.ssh_private_key.is_empty() {
            if !first.private_key.is_empty() {
                dev_meta.ssh_private_key = first.private_key.clone();
                took_primary_private = true;
            }
        } else if !first.private_key.is_empty() && dev_meta.ssh_private_key != first.private_key {
            ungrouped_fields.push(extra_field(
                "password",
                "SSH Private Key (Additional)",
                first.private_key.clone(),
            ));
        }
        if dev_meta.ssh_public_key.is_empty() {
            dev_meta.ssh_public_key = first.public_key.clone();
        } else if !first.public_key.is_empty() && dev_meta.ssh_public_key != first.public_key {
            // Keep a paired `(privateKey, publicKey)` from `ssh-key` together in `dev_meta`
            // instead of pairing the private key with a different server-metadata public key
            // (`F841`), and preserve the displaced public key as a custom field!
            if took_primary_private {
                let displaced = std::mem::replace(&mut dev_meta.ssh_public_key, first.public_key.clone());
                ungrouped_fields.push(extra_field(
                    "text",
                    "SSH Public Key (Server Metadata)",
                    displaced,
                ));
            } else {
                ungrouped_fields.push(extra_field(
                    "text",
                    "SSH Public Key (Additional)",
                    first.public_key.clone(),
                ));
            }
        }
        for (label, val) in [
            ("SSH Fingerprint", &first.fingerprint),
            ("SSH Comment", &first.comment),
            ("SSH Creation Date", &first.creation_date),
            ("SSH Expiry Date", &first.expiry_date),
            ("SSH Generation Source", &first.generation_source),
        ] {
            if !val.is_empty() {
                ungrouped_fields.push(extra_field("text", label.to_string(), val.clone()));
            }
        }
    }
    for (idx, entry) in ssh_key_entries.iter().skip(1).enumerate() {
        let num = idx + 2;
        if !entry.private_key.is_empty() {
            ungrouped_fields.push(extra_field("password", format!("SSH Private Key {num}"), entry.private_key.clone()));
        }
        for (prefix, val) in [
            ("SSH Public Key", &entry.public_key),
            ("SSH Fingerprint", &entry.fingerprint),
            ("SSH Comment", &entry.comment),
            ("SSH Creation Date", &entry.creation_date),
            ("SSH Expiry Date", &entry.expiry_date),
            ("SSH Generation Source", &entry.generation_source),
        ] {
            if !val.is_empty() {
                ungrouped_fields.push(extra_field("text", format!("{prefix} {num}"), val.clone()));
            }
        }
    }
    (api_username, api_secret, api_primary_range)
}

/// A Server or Database item is not filled in on web sites, so its addresses are not its
/// sites: the first fills the host (and port) when the item has none, and any other that no
/// split-off login covers is shown in a field of its own. Each address dealt with is noted
#[derive(Default)]
struct EndpointOutcome {
    derived_port: bool,
    suppressed_primary_urls: Vec<String>,
}

/// in `covered`.
#[allow(clippy::too_many_arguments)]
fn keep_endpoint_addresses(
    item_kind: &str,
    raw_urls: &[String],
    first_cred_domains_low: &BTreeSet<String>,
    dev_meta: &mut MigratedDevMeta,
    whole_urls: &mut WholeUrls,
    ungrouped_fields: &mut Vec<MigratedExtraField>,
    isolated_passkeys: &[MigratedPasskey],
    covered_explicit_domains: &mut BTreeSet<String>,
) -> EndpointOutcome {
    let mut outcome = EndpointOutcome::default();
    let iso_pk_rps_owned: BTreeSet<String> = isolated_passkeys
        .iter()
        .map(|pk| pk.rp_id.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|rp| !rp.is_empty())
        .collect();
    let iso_pk_rps: BTreeSet<&str> = iso_pk_rps_owned.iter().map(String::as_str).collect();
    let split_domain_covered = |norm_low: &str| -> bool {
        let mut matched = false;
        for_each_wanted_rp_of_site(norm_low, &iso_pk_rps, |_| matched = true);
        matched
    };
    let url_field_label = if item_kind == "database" {
        "Database URL"
    } else {
        "Server URL"
    };
    // Parse the structured display value once. It can itself be a URL or
    // host:port; ownership uses the host, without rewriting the display field.
    let (mut endpoint_host, inline_port) = extract_host_and_port_from_url(&dev_meta.host)
        .unwrap_or_else(|| (dev_meta.host.trim().to_ascii_lowercase(), None));
    let mut primary_db_path = if item_kind == "database" {
        if !dev_meta.database_name.trim().is_empty() {
            dev_meta.database_name.trim().to_string()
        } else {
            extract_url_path_trimmed(&dev_meta.host)
        }
    } else {
        String::new()
    };
    for raw_url in raw_urls {
        if let Some((host, port_opt)) = extract_host_and_port_from_url(raw_url) {
            let norm_host = normalize_domain_input(raw_url)
                .or_else(|_| normalize_domain_input(&host))
                .unwrap_or_else(|_| host.clone());
            let norm_low = norm_host.trim().trim_end_matches('.').to_ascii_lowercase();
            // A split passkey can take the site, but cannot represent a server's
            // port. An explicitly matching endpoint still belongs to the server.
            let matches_host = endpoint_host.eq_ignore_ascii_case(&host)
                || endpoint_host.eq_ignore_ascii_case(&norm_host);
            if !matches_host && !first_cred_domains_low.contains(&norm_low) && split_domain_covered(&norm_low) {
                // A split passkey login only holds the bare domain and cannot express an explicit
                // port (`F1208`). Preserve the port-bearing address via `WholeUrls::show` without
                // changing `dev_meta.host` or widening autofill `domains`.
                if port_opt.is_some() && !url_has_embedded_userinfo(raw_url) {
                    whole_urls.show(raw_url, url_field_label, ungrouped_fields);
                }
                continue;
            }
            if matches_host || dev_meta.host.trim().is_empty() {
                let url_path = if item_kind == "database" {
                    extract_url_path_trimmed(raw_url)
                } else {
                    String::new()
                };
                if !matches_host {
                    endpoint_host = host.clone();
                    dev_meta.host = host;
                    // When backfilling a Database primary host from `scope.urls`, retain any
                    // case-sensitive DB name and recognized scheme engine without overwriting
                    // explicit fields (`F1288`).
                    if item_kind == "database" {
                        if dev_meta.database_name.trim().is_empty() && !url_path.is_empty() {
                            dev_meta.database_name = url_path.clone();
                            primary_db_path = url_path.clone();
                        }
                        if dev_meta.db_engine.trim().is_empty()
                            && let Some(eng) = infer_db_engine_from_url(raw_url)
                        {
                            dev_meta.db_engine = eng.to_string();
                        }
                    }
                }
                let path_conflicts =
                    item_kind == "database" && !url_path.is_empty() && url_path != primary_db_path;
                let mut port_conflicts = false;
                if !path_conflicts
                    && let Some(p) = port_opt
                {
                    let declared = dev_meta.port.trim();
                    let current = if declared.is_empty() { inline_port.as_deref() } else { Some(declared) };
                    if let Some(existing) = current {
                        port_conflicts = existing != p;
                    } else {
                        dev_meta.port = p;
                        outcome.derived_port = true;
                    }
                }
                // Preserve additional same-host different-port (`F488`) or different-DB-path
                // (`F1289`) endpoints in non-autofill URL custom fields. They are shown in the
                // clear, so they hold where the address points; the rest of it was kept whole above (`F612`).
                if port_conflicts || path_conflicts {
                    whole_urls.show(raw_url, url_field_label, ungrouped_fields);
                } else {
                    outcome.suppressed_primary_urls.push(raw_url.clone());
                }
                covered_explicit_domains.insert(norm_low);
            } else {
                whole_urls.show(raw_url, url_field_label, ungrouped_fields);
                covered_explicit_domains.insert(norm_low);
            }
        }
    }
    if !endpoint_host.is_empty() {
        covered_explicit_domains.insert(endpoint_host.to_ascii_lowercase());
    }
    outcome
}

/// Account grouping key for an isolated passkey: `(rp_id_low, exact_trimmed_user_name)` (`F300`).
type PasskeyAccountKey = (String, String);

/// One passkey paired with its own audit-preserved / wrapper sibling fields (`F853`).
struct StagedPasskey {
    pk: MigratedPasskey,
    own_fields: Vec<MigratedExtraField>,
}

impl StagedPasskey {
    fn account_key(&self) -> PasskeyAccountKey {
        (
            self.pk.rp_id.to_ascii_lowercase(),
            self.pk.user_name.trim().to_string(),
        )
    }
}

/// Where the passkeys of an item go: `attached` stay on it, `isolated` become standalone
/// Passkey Logins grouped by `(rp_id, user_name)`, each carrying its own audit-preserved fields.
struct PlacedPasskeys {
    attached: Vec<MigratedPasskey>,
    attached_fields: Vec<MigratedExtraField>,
    isolated: Vec<MigratedPasskey>,
    isolated_fields: PasskeyAccountFields,
}

/// Picks which passkey `(rp_id, user_name)` account stays on the primary item when a
/// pure-passkey item keeps a primary group (`keep_primary`). When the primary item keeps
/// an empty stored login username (`prefer_empty_user`, e.g. Keyfold roundtrip `F1243`),
/// prefer an empty-username passkey group (choosing the most-specific RP matching
/// `primary_explicit_domain` when multiple exist) so no split passkey shares the primary's
/// empty username and site.
fn choose_primary_passkey_account(
    passkeys: &[StagedPasskey],
    prefer_empty_user: bool,
    primary_explicit_domain: Option<&str>,
) -> Option<PasskeyAccountKey> {
    if prefer_empty_user {
        let primary_domain_rps: BTreeSet<String> = primary_explicit_domain
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .map(|d| rps_of_site(&d).into_iter().collect())
            .unwrap_or_default();
        let mut best_matching: Option<(usize, PasskeyAccountKey)> = None;
        let mut first_empty: Option<PasskeyAccountKey> = None;
        for sp in passkeys {
            let key = sp.account_key();
            if !key.1.is_empty() {
                continue;
            }
            if first_empty.is_none() {
                first_empty = Some(key.clone());
            }
            if primary_domain_rps.contains(&key.0) {
                let len = key.0.len();
                if best_matching.as_ref().is_none_or(|(best_len, _)| len > *best_len) {
                    best_matching = Some((len, key));
                }
            }
        }
        if let Some((_, key)) = best_matching {
            return Some(key);
        }
        if let Some(key) = first_empty {
            return Some(key);
        }
    }
    passkeys.first().map(StagedPasskey::account_key)
}

/// An item of passkeys alone. One account: its passkeys stay. Several accounts: each becomes
/// a login of its own, and when the item says more than its passkeys (`has_extra_payload`)
/// one account stays on it to carry that.
fn place_passkeys_of_a_passkey_item(
    passkeys: Vec<StagedPasskey>,
    keep_primary: bool,
    prefer_empty_user: bool,
    primary_explicit_domain: Option<&str>,
) -> PlacedPasskeys {
    let mut isolated_passkeys: Vec<MigratedPasskey> = Vec::new();
    let mut isolated_fields = PasskeyAccountFields::new();
    let mut attached_passkeys: Vec<MigratedPasskey> = Vec::new();
    let mut attached_fields: Vec<MigratedExtraField> = Vec::new();
    let push_isolated = |sp: StagedPasskey,
                         iso: &mut Vec<MigratedPasskey>,
                         iso_fields: &mut PasskeyAccountFields| {
        if !sp.own_fields.is_empty() {
            iso_fields.entry(sp.account_key()).or_default().extend(sp.own_fields);
        }
        iso.push(sp.pk);
    };
    // Preserve exact username case when splitting multi-account passkeys (`F300`) so
    // distinct accounts like `"Alice"` and `"alice"` never coalesce into one item.
    let distinct_pairs: BTreeSet<PasskeyAccountKey> =
        passkeys.iter().map(StagedPasskey::account_key).collect();
    if distinct_pairs.len() > 1 {
        if !keep_primary {
            for sp in passkeys {
                push_isolated(sp, &mut isolated_passkeys, &mut isolated_fields);
            }
        } else if let Some(first_key) = choose_primary_passkey_account(
            &passkeys,
            prefer_empty_user,
            primary_explicit_domain,
        ) {
            // Keep the first (rp, user) group on the primary item alongside notes/tags/fields,
            // and isolate all other accounts so each user still smart-merges cleanly.
            for sp in passkeys {
                if sp.account_key() == first_key {
                    attached_fields.extend(sp.own_fields);
                    attached_passkeys.push(sp.pk);
                } else {
                    push_isolated(sp, &mut isolated_passkeys, &mut isolated_fields);
                }
            }
        }
    } else {
        for sp in passkeys {
            attached_fields.extend(sp.own_fields);
            attached_passkeys.push(sp.pk);
        }
    }
    PlacedPasskeys {
        attached: attached_passkeys,
        attached_fields,
        isolated: isolated_passkeys,
        isolated_fields,
    }
}

/// An item that has an account of its own (a password, a user name, a one-time code) and
/// passkeys beside it: passkeys belonging to the primary account stay attached; all others
/// become standalone Passkey Logins grouped by `(rp_id, user_name)`.
fn place_passkeys_of_an_account_item(
    passkeys: Vec<StagedPasskey>,
    accounts: &[BasicAuthEntry],
    has_declared_scope: bool,
    explicit_domains: &[String],
) -> PlacedPasskeys {
    let mut isolated_passkeys: Vec<MigratedPasskey> = Vec::new();
    let mut isolated_fields = PasskeyAccountFields::new();
    let mut attached_passkeys: Vec<MigratedPasskey> = Vec::new();
    let mut attached_fields: Vec<MigratedExtraField> = Vec::new();
    let push_isolated = |sp: StagedPasskey,
                         iso: &mut Vec<MigratedPasskey>,
                         iso_fields: &mut PasskeyAccountFields| {
        if !sp.own_fields.is_empty() {
            iso_fields.entry(sp.account_key()).or_default().extend(sp.own_fields);
        }
        iso.push(sp.pk);
    };
    let all_pk_rps: BTreeSet<String> = passkeys
        .iter()
        .map(|sp| sp.pk.rp_id.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|rp| !rp.is_empty())
        .collect();
    let primary_matched_rps = if (has_declared_scope || !explicit_domains.is_empty())
        && !explicit_domains.is_empty()
    {
        matched_rps_for_domains(explicit_domains, &all_pk_rps)
    } else {
        BTreeSet::new()
    };
    let belongs_to_primary_scope = |pk: &MigratedPasskey| -> bool {
        if has_declared_scope || !explicit_domains.is_empty() {
            let rp_low = pk.rp_id.trim().trim_end_matches('.').to_ascii_lowercase();
            !rp_low.is_empty() && primary_matched_rps.contains(&rp_low)
        } else {
            true
        }
    };
    // Group primary-scope passkey usernames by registrable site (highest valid RP under PSL,
    // e.g. `login.a.example` and `other.a.example` both map to `a.example`, while `a.example`
    // and `b.example` remain distinct sites). That allows a single-account hybrid to use a
    // different alias per site (`F1119`) while still isolating different users across sibling
    // subdomains of the same site (`F814`).
    let site_key_for_rp = |rp_low: &str| -> String {
        rps_of_site(rp_low)
            .pop()
            .unwrap_or_else(|| rp_low.to_string())
    };
    let mut primary_scope_users_by_site: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut site_cache: BTreeMap<String, String> = BTreeMap::new();
    for sp in &passkeys {
        if belongs_to_primary_scope(&sp.pk) {
            let rp_low = sp.pk.rp_id.trim().trim_end_matches('.').to_ascii_lowercase();
            let site_key = site_cache
                .entry(rp_low.clone())
                .or_insert_with(|| site_key_for_rp(&rp_low))
                .clone();
            let user = sp.pk.user_name.trim();
            if !user.is_empty() {
                primary_scope_users_by_site
                    .entry(site_key)
                    .or_default()
                    .insert(user.to_string());
            }
        }
    }
    // In a single-account hybrid the password login and each site's passkey handle
    // may differ, evaluated per registrable site (`F1119`). When other basic-auth
    // accounts exist, even one named passkey on a site needs a primary match. An exact
    // secondary name wins over an ASCII-only fallback. Pre-index secondary account names
    // and cache the per-site decision once so large batches stay O(A log A + P log S) (`F1126`).
    let primary_identity = accounts.first().map_or("", |a| a.identity.as_str());
    let secondary_identities: BTreeSet<&str> = if accounts.len() > 1 {
        accounts.iter().skip(1).map(|a| a.identity.as_str()).collect()
    } else {
        BTreeSet::new()
    };
    let sole_user_matches_by_site: BTreeMap<&str, bool> = primary_scope_users_by_site
        .iter()
        .map(|(site, users)| {
            let matches = users.len() == 1
                && users.first().is_some_and(|user| {
                    accounts.len() <= 1
                        || (user.eq_ignore_ascii_case(primary_identity)
                            && !secondary_identities.contains(user.as_str()))
                });
            (site.as_str(), matches)
        })
        .collect();
    for sp in passkeys {
        let rp_low = sp.pk.rp_id.trim().trim_end_matches('.').to_ascii_lowercase();
        let user = sp.pk.user_name.trim();
        let site_matches = site_cache
            .get(&rp_low)
            .and_then(|site_key| sole_user_matches_by_site.get(site_key.as_str()))
            .copied()
            .unwrap_or(false);
        let same_account = user.is_empty() || user == primary_identity || site_matches;
        if belongs_to_primary_scope(&sp.pk) && same_account {
            attached_fields.extend(sp.own_fields);
            attached_passkeys.push(sp.pk);
        } else {
            push_isolated(sp, &mut isolated_passkeys, &mut isolated_fields);
        }
    }
    PlacedPasskeys {
        attached: attached_passkeys,
        attached_fields,
        isolated: isolated_passkeys,
        isolated_fields,
    }
}

/// The fields of each account of passkeys alone, by `(rp, exact_user_name)`.
type PasskeyAccountFields = BTreeMap<PasskeyAccountKey, Vec<MigratedExtraField>>;

/// Hands each item-level address that says more than its site to the account it is about.
/// Returns the fields that stay on the item, and the fields of each isolated passkey account.
#[allow(clippy::too_many_arguments)]
fn hand_out_item_addresses(
    raw_urls: &[String],
    raw_url_sites: &[Option<String>],
    explicit_domains_low: &BTreeSet<String>,
    is_passkey_only_item: bool,
    attached_passkeys: &[MigratedPasskey],
    isolated_passkeys: &[MigratedPasskey],
    whole_urls: &mut WholeUrls,
    warn_title: &str,
    warnings: &mut Vec<String>,
) -> (Vec<MigratedExtraField>, PasskeyAccountFields) {
    let staying_rps: BTreeSet<String> =
        attached_passkeys.iter().map(|pk| pk.rp_id.to_ascii_lowercase()).collect();
    let mut takers = SiteTakers::default();
    let mut pk_account_ids: BTreeMap<PasskeyAccountKey, usize> = BTreeMap::new();
    let mut pk_account_keys: Vec<PasskeyAccountKey> = Vec::new();
    for pk in isolated_passkeys {
        let key = (pk.rp_id.to_ascii_lowercase(), pk.user_name.trim().to_string());
        let account_idx = match pk_account_ids.get(&key) {
            Some(&idx) => idx,
            None => {
                let idx = pk_account_keys.len();
                pk_account_ids.insert(key.clone(), idx);
                pk_account_keys.push(key);
                idx
            }
        };
        takers.add_rp(&pk.rp_id, account_idx);
    }
    drop(pk_account_ids);
    let mut pk_account_urls: Vec<WholeUrls> =
        (0..pk_account_keys.len()).map(|_| WholeUrls::default()).collect();
    let mut pk_account_fields: Vec<Vec<MigratedExtraField>> =
        vec![Vec::new(); pk_account_keys.len()];
    let mut own_url_fields: Vec<MigratedExtraField> = Vec::new();
    for (raw_url, site) in raw_urls.iter().zip(raw_url_sites) {
        if !WholeUrls::says_more(raw_url) {
            continue;
        }
        let taker = site.as_ref().and_then(|site| {
            let rps = rps_of_site(site);
            let this_item_has_it = if is_passkey_only_item {
                rps.iter().any(|rp| staying_rps.contains(rp))
            } else {
                explicit_domains_low.contains(site)
            };
            if this_item_has_it { None } else { takers.only_taker_of(&rps) }
        });
        match taker {
            Some(idx) => {
                if let (Some(urls), Some(fields)) =
                    (pk_account_urls.get_mut(idx), pk_account_fields.get_mut(idx))
                {
                    urls.keep(raw_url, fields, warn_title, warnings);
                }
            }
            None => whole_urls.keep(raw_url, &mut own_url_fields, warn_title, warnings),
        }
    }
    let mut passkey_login_fields = PasskeyAccountFields::new();
    for (key, fields) in pk_account_keys.into_iter().zip(pk_account_fields) {
        if !fields.is_empty() {
            passkey_login_fields.insert(key, fields);
        }
    }
    (own_url_fields, passkey_login_fields)
}

/// What every item made from one source item is given, and the count they are checked against.
#[derive(Clone, Copy)]
struct Emitting<'a> {
    source_id: &'a str,
    vault_name: &'a str,
    is_favorite: bool,
    item_had_damaged_cred: bool,
    current_item_count: usize,
}

/// Each account of passkeys alone becomes a login, with the addresses it was handed.
#[allow(clippy::too_many_arguments)]
fn emit_passkey_accounts(
    e: &Emitting,
    isolated_passkeys: Vec<MigratedPasskey>,
    primary_attached_rps: &[String],
    orphan_title: &str,
    declared_explicit_domains: &[String],
    raw_urls: &[String],
    raw_url_sites: &[Option<String>],
    mut passkey_login_fields: PasskeyAccountFields,
    out: &mut Vec<MigratedVaultItem>,
    covered_explicit_domains: &mut BTreeSet<String>,
    expanded_metadata_bytes: &mut usize,
) -> Result<(), MigrationError> {
    let Emitting {
        source_id,
        vault_name,
        is_favorite,
        item_had_damaged_cred,
        current_item_count,
    } = *e;
    let mut by_rp_user: BTreeMap<PasskeyAccountKey, Vec<MigratedPasskey>> = BTreeMap::new();
    for pk in isolated_passkeys {
        by_rp_user
            .entry((pk.rp_id.to_ascii_lowercase(), pk.user_name.trim().to_string()))
            .or_default()
            .push(pk);
    }
    let mut scopes_by_rp: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut explicit_port_urls: Vec<&str> = Vec::new();
    let mut port_urls_by_rp: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let needed_rps_owned: BTreeSet<String> = by_rp_user.keys().map(|(rp, _)| rp.clone()).collect();
    let needed_rps: BTreeSet<&str> = needed_rps_owned.iter().map(String::as_str).collect();
    // Include any RPs retained on the primary item alongside isolated RPs when determining
    // which RP is the most-specific owner of a subdomain (`F1240`), so a split parent RP
    // never collides with a primary subdomain RP sharing the same title and username.
    let all_item_rps: BTreeSet<&str> = needed_rps
        .iter()
        .copied()
        .chain(primary_attached_rps.iter().map(String::as_str))
        .collect();
    if !by_rp_user.is_empty() && (!declared_explicit_domains.is_empty() || !raw_urls.is_empty()) {
        let mut seen_domains: BTreeSet<String> = BTreeSet::new();
        for (idx, d) in declared_explicit_domains.iter().enumerate() {
            let d_low = d.trim().trim_end_matches('.').to_ascii_lowercase();
            if d_low.is_empty() || !seen_domains.insert(d_low.clone()) {
                continue;
            }
            for_each_wanted_rp_of_site(&d_low, &needed_rps, |rp| {
                scopes_by_rp.entry(rp.to_string()).or_default().push(idx);
            });
        }
        // Index explicit-port URLs (which bare `iso_domains` cannot express, `F1224`) by matching
        // RP once so every split passkey account preserves its explicit port without widening
        // autofill domains or scanning quadratically.
        let mut seen_host_port: BTreeSet<(&str, String)> = BTreeSet::new();
        for (u_str, site_opt) in raw_urls.iter().zip(raw_url_sites) {
            if WholeUrls::says_more(u_str) || url_has_embedded_userinfo(u_str) {
                continue;
            }
            if let Some(site_low) = site_opt.as_deref()
                && let Some((_, Some(port))) = extract_host_and_port_from_url(u_str)
                && seen_host_port.insert((site_low, port))
            {
                let idx = explicit_port_urls.len();
                explicit_port_urls.push(u_str.as_str());
                for_each_wanted_rp_of_site(site_low, &needed_rps, |rp| {
                    port_urls_by_rp.entry(rp.to_string()).or_default().push(idx);
                });
            }
        }
    }
    let mut last_covered_rp: Option<String> = None;
    for ((rp, user_key), pks) in by_rp_user {
        if current_item_count.saturating_add(out.len()) >= MAX_MIGRATION_ITEMS {
            return Err(MigrationError::TooManyItems);
        }
        let matched_indices: &[usize] = scopes_by_rp.get(&rp).map(Vec::as_slice).unwrap_or(&[]);
        let matched_port_indices: &[usize] =
            port_urls_by_rp.get(&rp).map(Vec::as_slice).unwrap_or(&[]);
        if last_covered_rp.as_deref() != Some(rp.as_str()) {
            for &idx in matched_indices {
                if let Some(d) = declared_explicit_domains.get(idx) {
                    covered_explicit_domains.insert(d.to_ascii_lowercase());
                }
            }
            last_covered_rp = Some(rp.clone());
        }
        let split_id_len = source_id
            .len()
            .saturating_add(rp.len())
            .saturating_add(user_key.len())
            .saturating_add(2);
        let scope_bytes = matched_indices.iter().fold(0usize, |acc, &idx| {
            acc.saturating_add(declared_explicit_domains.get(idx).map_or(0, String::len))
        });
        let port_url_bytes = matched_port_indices.iter().fold(0usize, |acc, &idx| {
            acc.saturating_add(explicit_port_urls.get(idx).map_or(0, |u| u.len()))
        });
        charge_cxf_metadata_budget(
            vault_name
                .len()
                .saturating_add(split_id_len)
                .saturating_add(scope_bytes)
                .saturating_add(port_url_bytes)
                .saturating_add(orphan_title.len()),
            expanded_metadata_bytes,
        )?;
        let pk_user = pks
            .first()
            .map(|p| p.user_name.clone())
            .unwrap_or_default();
        let split_title = if orphan_title.is_empty() {
            suggest_platform_name(&rp, false, false).unwrap_or_else(|| rp.clone())
        } else {
            orphan_title.to_string()
        };
        let mut iso_domains: Vec<String> = if matched_indices.is_empty() {
            passkey_autofill_domain(&rp).into_iter().collect()
        } else {
            matched_indices
                .iter()
                .filter_map(|&idx| declared_explicit_domains.get(idx).cloned())
                .collect()
        };
        // When multiple RPs exist across the item (including any RP retained on the primary item,
        // `F1235`/`F1240`), prioritize each split item's exact RP (or a domain where this RP is
        // the most-specific match) ahead of domains claimed by a more-specific sibling/primary RP.
        if all_item_rps.len() > 1 && !iso_domains.is_empty() {
            let mut exact = Vec::new();
            let mut most_specific = Vec::new();
            let mut more_specific_elsewhere = Vec::new();
            for d in iso_domains {
                let d_low = d.trim().trim_end_matches('.').to_ascii_lowercase();
                if d_low == rp {
                    exact.push(d);
                } else {
                    let mut max_rp_len = 0usize;
                    for_each_wanted_rp_of_site(&d_low, &all_item_rps, |other_rp| {
                        max_rp_len = max_rp_len.max(other_rp.len());
                    });
                    if max_rp_len > rp.len() {
                        more_specific_elsewhere.push(d);
                    } else {
                        most_specific.push(d);
                    }
                }
            }
            if exact.is_empty()
                && most_specific.is_empty()
                && !more_specific_elsewhere.is_empty()
                && let Some(own_host) = passkey_autofill_domain(&rp)
            {
                charge_cxf_metadata_budget(own_host.len(), expanded_metadata_bytes)?;
                exact.push(own_host);
            }
            exact.extend(most_specific);
            exact.extend(more_specific_elsewhere);
            iso_domains = exact;
        }
        let item_source_id = if user_key.is_empty() {
            format!("{source_id}:{rp}")
        } else {
            format!("{source_id}:{rp}:{user_key}")
        };
        let mut fields = passkey_login_fields
            .remove(&(rp.clone(), user_key))
            .unwrap_or_default();
        if !matched_port_indices.is_empty() {
            let mut split_whole_urls = WholeUrls::default();
            for &idx in matched_port_indices {
                if let Some(&raw_url) = explicit_port_urls.get(idx) {
                    split_whole_urls.show(raw_url, "Additional URL", &mut fields);
                }
            }
        }
        out.push(MigratedVaultItem {
            source_id: item_source_id,
            source_vault: vault_name.to_string(),
            source_category: "Passkey".to_string(),
            item_kind: "login".to_string(),
            title: split_title,
            domains: iso_domains,
            username: pk_user,
            password: String::new(),
            totp_secret: String::new(),
            notes: String::new(),
            is_favorite,
            dev_meta: MigratedDevMeta::default(),
            sections: if fields.is_empty() {
                Vec::new()
            } else {
                vec![MigratedFieldSection { name: String::new(), fields }]
            },
            source_had_passkeys: !pks.is_empty(),
            has_damaged_credentials: item_had_damaged_cred,
            has_passkey_conflict: false,
            rejected_passkey_checks: Vec::new(),
            passkeys: pks,
        });
    }
    Ok(())
}

fn extra_field(field_type: &str, label: impl Into<String>, value: impl Into<String>) -> MigratedExtraField {
    MigratedExtraField {
        field_type: field_type.to_string(),
        label: label.into(),
        value: value.into(),
        region: String::new(),
        postal: String::new(),
        is_primary_username: false,
    }
}

/// An item that is not a Server keeps an SSH key it carries in fields of its own.
fn push_ssh_key_fields(fields: &mut Vec<MigratedExtraField>, dev_meta: &MigratedDevMeta) {
    if !dev_meta.ssh_private_key.is_empty() {
        fields.push(extra_field("password", "SSH Private Key", dev_meta.ssh_private_key.clone()));
    }
    if !dev_meta.ssh_public_key.is_empty() {
        fields.push(extra_field("text", "SSH Public Key", dev_meta.ssh_public_key.clone()));
    }
}

/// Calls `on_match(suffix)` for every label-boundary suffix of `site_low` (including `site_low`
/// itself) that is present in `wanted` and passes WebAuthn RP-ID origin validation (`F814`/`F815`).
///
/// Checks `wanted.contains(suffix)` BEFORE running PSL validation and allocates nothing for
/// suffixes nobody asked for.
fn for_each_wanted_rp_of_site<'a>(
    site_low: &'a str,
    wanted: &BTreeSet<&str>,
    mut on_match: impl FnMut(&'a str),
) {
    if site_low.is_empty() || wanted.is_empty() {
        return;
    }
    if wanted.contains(site_low) {
        on_match(site_low);
    }
    let mut rest = site_low;
    while let Some((_, parent)) = rest.split_once('.') {
        if wanted.contains(parent)
            && keyfold_crypto::validate_rp_id_for_origin(parent, site_low).is_ok()
        {
            on_match(parent);
        }
        rest = parent;
    }
}

/// Returns the subset of `candidate_rps` (normalized lowercase) that bidirectionally match
/// any site in `domains` (same name, or either is a valid WebAuthn parent RP of the other,
/// `F484`/`F814`), in O((|D| + |R|) * depth * log(|D| + |R|)) time with zero unused suffix
/// allocations.
fn matched_rps_for_domains(domains: &[String], candidate_rps: &BTreeSet<String>) -> BTreeSet<String> {
    if domains.is_empty() || candidate_rps.is_empty() {
        return BTreeSet::new();
    }
    let wanted_rps: BTreeSet<&str> = candidate_rps.iter().map(String::as_str).collect();
    let mut matched: BTreeSet<String> = BTreeSet::new();
    let mut exact_sites: BTreeSet<String> = BTreeSet::new();
    for d in domains {
        let d_low = d.trim().trim_end_matches('.').to_ascii_lowercase();
        if d_low.is_empty() || !exact_sites.insert(d_low.clone()) {
            continue;
        }
        // Matches `rp == site` and `validate_rp_id_for_origin(rp, site).is_ok()`.
        for_each_wanted_rp_of_site(&d_low, &wanted_rps, |rp| {
            matched.insert(rp.to_string());
        });
    }
    if matched.len() < candidate_rps.len() && !exact_sites.is_empty() {
        let site_refs: BTreeSet<&str> = exact_sites.iter().map(String::as_str).collect();
        for rp in candidate_rps {
            if matched.contains(rp) {
                continue;
            }
            // Matches `validate_rp_id_for_origin(site, rp).is_ok()` (subdomain RP on parent site).
            let mut hit = false;
            for_each_wanted_rp_of_site(rp, &site_refs, |_| hit = true);
            if hit {
                matched.insert(rp.clone());
            }
        }
    }
    matched
}

/// The RP ids a site can be signed in to with: itself and the domains above it that are
/// valid for it.
fn rps_of_site(site: &str) -> Vec<String> {
    let mut names = vec![site.to_string()];
    let mut rest = site;
    while let Some((_, parent)) = rest.split_once('.') {
        names.push(parent.to_string());
        rest = parent;
    }
    names.retain(|rp| rp == site || keyfold_crypto::validate_rp_id_for_origin(rp, site).is_ok());
    names
}

/// Which split-off passkey accounts have which RP, so asking for a site does not walk every
/// account again. An RP two accounts share is remembered as shared (`None`), not as either's.
#[derive(Default)]
struct SiteTakers {
    by_rp: BTreeMap<String, Option<usize>>,
}

impl SiteTakers {
    fn add_rp(&mut self, rp: &str, account_idx: usize) {
        self.by_rp
            .entry(rp.to_ascii_lowercase())
            .and_modify(|known| {
                if *known != Some(account_idx) {
                    *known = None;
                }
            })
            .or_insert(Some(account_idx));
    }

    /// The one passkey account that matches `rps`, `None` when none has it or more than one.
    fn only_taker_of(&self, rps: &[String]) -> Option<usize> {
        let mut found: Option<usize> = None;
        for known in rps.iter().filter_map(|rp| self.by_rp.get(rp)) {
            match (*known, found) {
                (None, _) => return None,
                (Some(taker), None) => found = Some(taker),
                (Some(taker), Some(other)) if taker != other => return None,
                _ => {}
            }
        }
        found
    }
}

/// Extracts `(host, optional_port)` from a scope URL or `host:port` string for non-autofill
/// Server / Database host backfill (`F477`).
pub(crate) fn extract_host_and_port_from_url(raw: &str) -> Option<(String, Option<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    // Use the same authority boundary as `normalize_domain_input` and URL preservation:
    // reject whitespace/backslashes in the authority, not in the path/query/fragment (`F1206`).
    let (prefix, authority, _) = crate::providers::urls::split_url_authority(trimmed);
    if let Some(scheme) = prefix.strip_suffix("://")
        && (!scheme.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            || !scheme.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            || crate::domain::is_rejected_non_host_scheme(scheme))
    {
        return None;
    }
    if prefix.is_empty()
        && let Some((maybe_scheme, _)) = authority.split_once(':')
        && crate::domain::is_rejected_non_host_scheme(maybe_scheme)
    {
        return None;
    }
    if authority.is_empty()
        || authority.contains('\\')
        || authority.chars().any(char::is_whitespace)
    {
        return None;
    }
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority)
        .trim();
    if host_port.is_empty() {
        return None;
    }
    let parse_strict_port = crate::providers::urls::parse_strict_port;
    let (host_raw, is_bracketed, port_opt) = if let Some(bracketed) = host_port.strip_prefix('[') {
        let (ipv6, rest) = bracketed.split_once(']')?;
        let port = if let Some(p_str) = rest.strip_prefix(':') {
            Some(parse_strict_port(p_str)?)
        } else if rest.is_empty() {
            None
        } else {
            return None;
        };
        (ipv6, true, port)
    } else if host_port.matches(':').count() == 1 {
        let (h, p_str) = host_port.split_once(':')?;
        (h, false, Some(parse_strict_port(p_str)?))
    } else {
        (host_port, false, None)
    };
    let host_trimmed = host_raw.trim();
    let parsed_ipv6 = host_trimmed.parse::<std::net::Ipv6Addr>().ok();
    if is_bracketed {
        // RFC 3986 `[...]` brackets strictly enclose IPv6 literals; never pass bracketed
        // non-IPv6 text like `[prod.example:2222]` into `normalize_domain_input`, which
        // would strip the inner port and turn it into a portless host (`F1229`).
        // Format in RFC 5952 canonical lowercase compressed form (`F1283`).
        return parsed_ipv6.map(|addr| (addr.to_string(), port_opt));
    }
    if let Some(addr) = parsed_ipv6 {
        return Some((addr.to_string(), port_opt));
    }
    // Reject consecutive trailing dots before normalizing, allowing only one valid FQDN dot (`F1232`).
    if host_trimmed.ends_with("..") {
        return None;
    }
    let host_clean = host_trimmed.strip_suffix('.').unwrap_or(host_trimmed);
    if host_clean.is_empty() || host_clean.len() > 253 || host_clean.contains([':', '[', ']']) {
        return None;
    }
    if let Ok(norm) = normalize_domain_input(host_clean) {
        return Some((norm, port_opt));
    }
    // Allow internal single-label ASCII hostnames (e.g. `pg-primary:5432`).
    let is_single_label_internal = !host_clean.contains('.')
        && !host_clean.starts_with('-')
        && !host_clean.ends_with('-')
        && host_clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if is_single_label_internal {
        Some((host_clean.to_ascii_lowercase(), port_opt))
    } else {
        None
    }
}

/// Resolved network endpoint extracted from a Server or Database item's display `host`
/// and explicit `port` (`F1255`/`F1256`).
///
/// Explicit `raw_port` always takes precedence over any inline port in `raw_host`.
/// `host` holds the bare host (for SSH commands and dedup), while `uri_host` brackets
/// IPv6 literals for RFC 3986 database connection URIs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedDevEndpoint {
    pub host: String,
    pub uri_host: String,
    pub port: String,
}

/// Resolves the effective network endpoint from a Server/Database display `host` and
/// explicit `port` without rewriting the stored display string (`F1255`/`F1256`/`F1263`/`F1264`/`F1280`).
///
/// Only the primary (first non-blank) line of `raw_host` is treated as the connection target so
/// legacy multi-line host strings never leak newlines into connection commands or dedup keys, and
/// only strictly valid explicit numeric ports (`1..=65535`) take precedence over inline ports so
/// malformed/multi-line `port` strings never corrupt connection commands or override valid inline ports.
pub fn resolve_dev_endpoint(raw_host: &str, raw_port: &str) -> ResolvedDevEndpoint {
    let primary_host = crate::providers::urls::address_lines(raw_host)
        .next()
        .unwrap_or("");
    let normalized_explicit_port = crate::providers::urls::parse_strict_port(raw_port.trim());
    let (host, port) = if let Some((h, inline_port)) = extract_host_and_port_from_url(primary_host) {
        let p = normalized_explicit_port.unwrap_or_else(|| inline_port.unwrap_or_default());
        (h, p)
    } else {
        (
            primary_host.to_string(),
            normalized_explicit_port.unwrap_or_default(),
        )
    };
    let uri_host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.clone()
    };
    ResolvedDevEndpoint {
        host,
        uri_host,
        port,
    }
}

/// Canonical Keyfold database engine name inferred from a valid DSN URL scheme (`F1288`/`F1291`),
/// or `None` when the URL has no recognized database scheme.
pub fn infer_db_engine_from_url(raw_host: &str) -> Option<&'static str> {
    let primary = crate::providers::urls::address_lines(raw_host)
        .next()
        .unwrap_or("");
    if primary.is_empty() || extract_host_and_port_from_url(primary).is_none() {
        return None;
    }
    let (prefix, _, _) = crate::providers::urls::split_url_authority(primary);
    let scheme = prefix
        .strip_suffix("://")
        .unwrap_or("")
        .to_ascii_lowercase();
    if scheme.contains("redis") {
        Some("Redis")
    } else if scheme.contains("mongo") {
        Some("MongoDB")
    } else if scheme.contains("mysql") || scheme.contains("mariadb") {
        Some("MySQL")
    } else if scheme.contains("postgres") || scheme == "pg" {
        Some("PostgreSQL")
    } else {
        None
    }
}

/// Effective database engine, case-sensitive database name, and known-engine default port
/// resolved with explicit fields taking precedence over DSN scheme/path in `raw_host`
/// (`F1275`/`F1276`/`F1291`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedDevDatabase {
    pub db_engine: String,
    pub database_name: String,
    pub default_port: &'static str,
}

pub fn resolve_dev_database(
    raw_host: &str,
    raw_db_engine: &str,
    raw_db_name: &str,
) -> ResolvedDevDatabase {
    let explicit_engine = raw_db_engine.trim();
    let db_engine = if !explicit_engine.is_empty() {
        explicit_engine.to_string()
    } else {
        infer_db_engine_from_url(raw_host)
            .unwrap_or("")
            .to_string()
    };
    let explicit_db = raw_db_name.trim();
    let database_name = if !explicit_db.is_empty() {
        explicit_db.to_string()
    } else {
        extract_url_path_trimmed(raw_host)
    };
    let eng_low = db_engine.to_ascii_lowercase();
    let default_port = if eng_low.contains("redis") {
        "6379"
    } else if eng_low.contains("mongo") {
        "27017"
    } else if eng_low.contains("mysql") || eng_low.contains("mariadb") {
        "3306"
    } else if eng_low.contains("postgres") || eng_low == "pg" {
        "5432"
    } else {
        ""
    };
    ResolvedDevDatabase {
        db_engine,
        database_name,
        default_port,
    }
}

fn resolve_single_jump_hop(hop: &str) -> Option<String> {
    let trimmed = hop.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (host, port_opt) = extract_host_and_port_from_url(trimmed)?;
    let (_, authority, _) = crate::providers::urls::split_url_authority(trimmed);
    let user = authority
        .rsplit_once('@')
        .map(|(u, _)| u.split(':').next().unwrap_or("").trim())
        .filter(|u| !u.is_empty());
    // Always bracket IPv6 literals for OpenSSH `-J`, even when no port is specified (`F1282`).
    let is_ipv6 = host.parse::<std::net::Ipv6Addr>().is_ok();
    let host_part = match (is_ipv6, port_opt) {
        (true, Some(p)) => format!("[{host}]:{p}"),
        (true, None) => format!("[{host}]"),
        (false, Some(p)) => format!("{host}:{p}"),
        (false, None) => host,
    };
    Some(match user {
        Some(u) => format!("{u}@{host_part}"),
        None => host_part,
    })
}

/// Resolves a single-line OpenSSH `-J` jump-host argument from a Server item's display
/// `jump_host` without mutating stored metadata or leaking newlines/passwords into commands
/// (`F1271`/`F1281`/`F1282`). Preserves comma-separated multi-hop chains (`ops@j1:2222,admin@j2`)
/// by resolving each hop independently.
pub fn resolve_dev_jump_host(raw_jump_host: &str) -> String {
    let primary = crate::providers::urls::address_lines(raw_jump_host)
        .next()
        .unwrap_or("");
    if primary.is_empty() {
        return String::new();
    }
    if let Some(parts) = crate::providers::urls::split_valid_jump_hops(primary) {
        let resolved: Option<Vec<String>> =
            parts.into_iter().map(resolve_single_jump_hop).collect();
        if let Some(hops) = resolved {
            return hops.join(",");
        }
    }
    resolve_single_jump_hop(primary).unwrap_or_else(|| primary.to_string())
}

/// Appends all non-empty primary API credential metadata into ungrouped custom fields when an item
/// classifies as Login / Server / Database so zero API fields are lost (`F225`).
pub(super) fn append_primary_api_fields(
    out: &mut Vec<MigratedExtraField>,
    api_username: &str,
    api_secret: &str,
    dev_meta: &MigratedDevMeta,
) {
    if !api_secret.is_empty() {
        out.push(MigratedExtraField {
            field_type: "password".to_string(),
            label: if dev_meta.provider.is_empty() {
                "API Key".to_string()
            } else {
                format!("API Key ({})", dev_meta.provider)
            },
            value: api_secret.to_string(),
            region: String::new(),
            postal: String::new(),
            is_primary_username: false,
        });
    }
    if !api_username.is_empty() {
        out.push(extra_field("text", "API Username", api_username.to_string()));
    }
    if api_secret.is_empty() && !dev_meta.provider.is_empty() {
        out.push(extra_field("text", "API Provider", dev_meta.provider.clone()));
    }
    if !dev_meta.endpoint.is_empty() {
        out.push(extra_field("url", "API Endpoint", dev_meta.endpoint.clone()));
    }
    if !dev_meta.expires_at.is_empty() {
        out.push(extra_field("text", "API Expiry", dev_meta.expires_at.clone()));
    }
    if !dev_meta.env_prefix.is_empty() {
        out.push(extra_field("text", "API Env Prefix", dev_meta.env_prefix.clone()));
    }
    if !dev_meta.scope.is_empty() {
        out.push(extra_field("text", "API Scope", dev_meta.scope.clone()));
    }
}

/// Removes and returns the fields carrying `label` (ASCII case ignored).
fn take_fields_labelled(fields: &mut Vec<MigratedExtraField>, label: &str) -> Vec<MigratedExtraField> {
    let (taken, kept): (Vec<_>, Vec<_>) = core::mem::take(fields)
        .into_iter()
        .partition(|f| f.label.trim().eq_ignore_ascii_case(label));
    *fields = kept;
    taken
}

#[cfg(test)]
mod tests {
    use crate::json::parse_json;
    use crate::providers::cxf::parse_cxf_json;
    use crate::{MigrationError, MigrationPreview, MigrationSourceId, base64url_encode};

    fn import(items_json: &str) -> Result<MigrationPreview, MigrationError> {
        let doc = format!(
            r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"e.example","exporterDisplayName":"E",
            "timestamp":1,"accounts":[{{"id":"YQ","username":"","email":"","collections":[],
            "items":[{items_json}]}}]}}"#
        );
        let root = parse_json(&doc).expect("json");
        parse_cxf_json(&root, MigrationSourceId::CredentialExchange)
    }

    fn passkey_json(rp: &str, user: &str) -> String {
        let created = keyfold_crypto::create_passkey_credential(rp, true).expect("passkey");
        format!(
            r#"{{"type":"passkey","credentialId":"{}","rpId":"{rp}","username":"{user}",
            "userDisplayName":"{user}","userHandle":"{}","key":"{}"}}"#,
            base64url_encode(&created.credential_id),
            base64url_encode(user.as_bytes()),
            base64url_encode(created.private_key_pkcs8.as_der()),
        )
    }

    #[test]
    fn split_passkey_items_keep_the_source_title() {
        let item = format!(
            r#"{{"id":"aQ","title":"Work Accounts","credentials":[{},{}]}}"#,
            passkey_json("example.com", "alice"),
            passkey_json("example.com", "bob"),
        );
        let preview = import(&item).expect("preview");
        assert_eq!(preview.items.len(), 2);
        for it in &preview.items {
            assert_eq!(it.title, "Work Accounts", "user {}", it.username);
            assert_eq!(it.passkeys.len(), 1);
        }
        assert!(preview.summary.warnings.is_empty(), "{:?}", preview.summary.warnings);
        assert!(preview.summary.source_strictly_recognized);
    }

    #[test]
    fn multi_account_totp_expansion_is_budgeted() {
        // 200 seeds fit the 4096-byte OTP input limit; each would receive the outer issuer three
        // times, so a 1 MiB issuer asks for about 600 MiB.
        let seeds = vec!["JBSWY3DPEHPK3PXP"; 200].join("\\n");
        let totp = |issuer: &str| {
            format!(
                r#"{{"id":"aQ","title":"T","credentials":[{{"type":"totp","secret":"{seeds}","issuer":"{issuer}"}}]}}"#
            )
        };
        assert!(import(&totp("Issuer")).is_ok());
        let huge = "A".repeat(1024 * 1024);
        assert!(matches!(import(&totp(&huge)), Err(MigrationError::InputTooLarge)));
    }

    #[test]
    fn the_outer_algorithm_name_counts_toward_the_multi_uri_budget() {
        // 60 URIs fit the OTP input limit; each merged entry repeats the outer algorithm name.
        let uris = vec!["otpauth://totp/a?secret=JBSWY3DPEHPK3PXP"; 60].join("\\n");
        let totp = |alg: &str| {
            format!(
                r#"{{"id":"aQ","title":"T","credentials":[{{"type":"totp","secret":"{uris}","algorithm":"{alg}"}}]}}"#
            )
        };
        assert!(import(&totp("sha256")).is_ok());
        let huge = "x".repeat(1024 * 1024);
        assert!(matches!(import(&totp(&huge)), Err(MigrationError::InputTooLarge)));
    }

    #[test]
    fn a_repeated_structured_field_is_kept_beside_the_first() {
        let item = r#"{"id":"aQ","title":"Box","credentials":[{"type":"custom-fields","label":"Keyfold Server","fields":[
            {"label":"host","fieldType":"string","value":"a.example"},
            {"label":"host","fieldType":"string","value":"b.example"},
            {"label":"port","fieldType":"string","value":"22"},
            {"label":"Port","fieldType":"string","value":"2222"}]}]}"#;
        let preview = import(item).expect("preview");
        assert_eq!(preview.items.len(), 1);
        let it = preview.items.first().expect("item");
        assert_eq!(it.dev_meta.host, "a.example");
        assert_eq!(it.dev_meta.port, "22");
        let kept: Vec<&str> = it
            .sections
            .iter()
            .flat_map(|s| s.fields.iter())
            .map(|f| f.value.as_str())
            .collect();
        assert!(kept.contains(&"b.example"), "{kept:?}");
        assert!(kept.contains(&"2222"), "{kept:?}");
    }

    #[test]
    fn server_and_database_groups_do_not_replace_each_others_address() {
        let database = r#"{"type":"custom-fields","label":"Keyfold Database","fields":[
            {"label":"host","fieldType":"string","value":"db.example"},
            {"label":"dbEngine","fieldType":"string","value":"postgres"}]}"#;
        let server = r#"{"type":"custom-fields","label":"Keyfold Server","fields":[
            {"label":"host","fieldType":"string","value":"jump.example"}]}"#;
        for (first, second, database_first) in [(database, server, true), (server, database, false)] {
            let item = format!(r#"{{"id":"aQ","title":"Box","credentials":[{first},{second}]}}"#);
            let preview = import(&item).expect("preview");
            let it = preview.items.first().expect("item");
            assert_eq!(it.item_kind, "database");
            // The database address is the database group's own, or nothing: never the server's.
            assert_eq!(it.dev_meta.host, if database_first { "db.example" } else { "" });
            let dump = format!("{:?}", it.to_json());
            assert!(dump.contains("db.example"), "database first: {database_first}: {dump}");
            assert!(dump.contains("jump.example"), "database first: {database_first}: {dump}");
        }
    }

    #[test]
    fn an_ssh_item_keeps_the_password_of_its_secure_note_group() {
        let item = r#"{"id":"aQ","title":"Key","credentials":[
          {"type":"ssh-key","keyType":"ed25519","privateKey":{"value":"-----BEGIN OPENSSH PRIVATE KEY-----\nABC\n-----END OPENSSH PRIVATE KEY-----"}},
          {"type":"custom-fields","label":"Keyfold Secure Note","fields":[
            {"label":"password","fieldType":"concealed-string","value":"note-secret-123"}]}]}"#;
        let preview = import(item).expect("preview");
        let it = preview.items.first().expect("item");
        assert_eq!(it.item_kind, "secureNote");
        assert_eq!(it.password, "note-secret-123");
    }

    #[test]
    fn an_empty_repeat_of_an_otp_parameter_keeps_the_uri_as_it_is() {
        for query in [
            "algorithm=SHA256&algorithm=",
            "algorithm=&algorithm=SHA256",
            "%73ecret=KRUGS4ZANFZSAYJA",
            "digits=8&digits",
        ] {
            let uri = format!("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&{query}");
            let item = format!(
                r#"{{"id":"aQ","title":"T","credentials":[{{"type":"totp","secret":"{uri}","digits":6}}]}}"#
            );
            let preview = import(&item).expect("preview");
            let dump = format!("{:?}", preview.items.iter().map(|i| i.to_json()).collect::<Vec<_>>());
            assert!(dump.contains(query), "{query}: {dump}");
        }
    }

    #[test]
    fn an_outer_issuer_no_code_took_over_is_kept_as_a_field() {
        let two = "otpauth://totp/Acme:alice?secret=JBSWY3DPEHPK3PXP&issuer=Acme\\notpauth://totp/Beta:bob?secret=KRUGS4ZANFZSAYJA&issuer=Beta";
        // Without outer parameters, and with one (the path that merges it into every URI).
        for outer in ["", r#","period":30"#] {
            let item = format!(
                r#"{{"id":"aQ","title":"T","credentials":[{{"type":"totp","secret":"{two}",
                "issuer":"Outer Corp","username":"shared@example.com"{outer}}}]}}"#
            );
            let preview = import(&item).expect("preview");
            let dump = format!("{:?}", preview.items.iter().map(|i| i.to_json()).collect::<Vec<_>>());
            for kept in ["Acme", "alice", "Beta", "bob", "Outer Corp", "shared@example.com"] {
                assert!(dump.contains(kept), "{outer}: {kept} missing in {dump}");
            }
        }
        // One code that takes the outer issuer over needs no extra field.
        let single = r#"{"id":"aQ","title":"T","credentials":[{"type":"totp",
            "secret":"otpauth://totp/a?secret=JBSWY3DPEHPK3PXP","issuer":"Outer Corp"}]}"#;
        let preview = import(single).expect("preview");
        let dump = format!("{:?}", preview.items.iter().map(|i| i.to_json()).collect::<Vec<_>>());
        assert!(dump.contains("Outer Corp") && !dump.contains("OTP Issuer"), "{dump}");
    }

    #[test]
    fn a_uri_packed_into_the_secret_of_another_is_not_taken_for_its_seed() {
        // The inner URI asks for SHA256 and 8 digits. Read as "the seed", it would produce
        // codes with the outer defaults; it is kept whole instead.
        let inner = "otpauth%3A%2F%2Ftotp%2Fx%3Fsecret%3DJBSWY3DPEHPK3PXP%26algorithm%3DSHA256%26digits%3D8";
        let item = format!(
            r#"{{"id":"aQ","title":"T","credentials":[{{"type":"totp",
            "secret":"otpauth://totp/a?secret={inner}","period":30}}]}}"#
        );
        let preview = import(&item).expect("preview");
        let stored = preview.items.first().expect("item");
        assert!(stored.totp_secret.is_empty(), "{}", stored.totp_secret);
        let kept: Vec<_> = stored.sections.iter().flat_map(|s| &s.fields).collect();
        assert!(kept.iter().all(|f| f.field_type != "otp"), "nothing is offered as a working code");
        assert!(kept.iter().any(|f| f.field_type == "password" && f.value.contains(inner)), "the original is kept");
    }

    #[test]
    fn the_outer_issuer_counts_at_its_encoded_size_for_every_otp_entry() {
        let seeds = vec!["JBSWY3DPEHPK3PXP"; 200].join("\\n");
        let totp = |issuer: &str| {
            format!(
                r#"{{"id":"aQ","title":"T","credentials":[{{"type":"totp","secret":"{seeds}","issuer":"{issuer}"}}]}}"#
            )
        };
        assert!(import(&totp("Acme")).is_ok());
        // 200 entries, each with the issuer percent-encoded twice: far more than the budget.
        let huge = "%".repeat(50 * 1024);
        assert!(matches!(import(&totp(&huge)), Err(MigrationError::InputTooLarge)));
    }

    #[test]
    fn a_passkey_key_in_pem_form_is_refused_wherever_the_markers_sit() {
        let created = keyfold_crypto::create_passkey_credential("example.com", true).expect("passkey");
        let mut body = base64url_encode(created.private_key_pkcs8.as_der()).replace('-', "+").replace('_', "/");
        while body.len() % 4 != 0 {
            body.push('=');
        }
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n");
        // An SSH credential carries its key as Base64URL of the PEM text.
        let ssh = format!(
            r#"{{"id":"aQ","title":"K","credentials":[{{"type":"ssh-key","keyType":"ed25519",
            "rpId":"example.com","credentialId":"YWJj","privateKey":"{}"}}]}}"#,
            base64url_encode(pem.as_bytes())
        );
        // A custom-fields credential with the markers on the credential and the key in a field.
        let custom = format!(
            r#"{{"id":"aQ","title":"K","credentials":[{{"type":"custom-fields","label":"Stuff",
            "rpId":"example.com","credentialId":"YWJj","fields":[
            {{"label":"privateKey","fieldType":"concealed-string","value":"{}"}}]}}]}}"#,
            pem.replace('\n', "\\n")
        );
        // The same, with one marker on the credential and the other among the fields.
        let custom_split = format!(
            r#"{{"id":"aQ","title":"K","credentials":[{{"type":"custom-fields","label":"Stuff",
            "rpId":"example.com","fields":[
            {{"label":"credentialId","fieldType":"string","value":"YWJj"}},
            {{"label":"note","fieldType":"string","value":"{}"}}]}}]}}"#,
            pem.replace('\n', "\\n")
        );
        // The marker is nothing but the label of the field that holds the key.
        let custom_label = format!(
            r#"{{"id":"aQ","title":"K","credentials":[{{"type":"custom-fields","label":"Stuff","fields":[
            {{"label":"Passkey Private Key","fieldType":"string","value":"{}"}}]}}]}}"#,
            pem.replace('\n', "\\n")
        );
        // The markers sit beside the payload, in the wrapper another exporter puts around it.
        let ssh_wrapped = format!(
            r#"{{"id":"aQ","title":"K","credentials":[{{"sshKey":{{"_0":{{"keyType":"ed25519",
            "privateKey":"{}"}},"rpId":"example.com","credentialId":"YWJj"}}}}]}}"#,
            base64url_encode(pem.as_bytes())
        );
        let custom_wrapped = format!(
            r#"{{"id":"aQ","title":"K","credentials":[{{"customFields":{{"_0":{{"label":"Stuff","fields":[
            {{"label":"note","fieldType":"string","value":"{}"}}]}},
            "rpId":"example.com","credentialId":"YWJj"}}}}]}}"#,
            pem.replace('\n', "\\n")
        );
        // The markers are members of the very field that holds the key.
        let custom_field_members = format!(
            r#"{{"id":"aQ","title":"K","credentials":[{{"type":"custom-fields","label":"Stuff","fields":[
            {{"label":"note","fieldType":"string","rpId":"example.com","credentialId":"YWJj","value":"{}"}}]}}]}}"#,
            pem.replace('\n', "\\n")
        );
        // The marker is the label, or sits inside a member, of the wrapper around the payload.
        let wrapper_label = format!(
            r#"{{"id":"aQ","title":"K","credentials":[{{"customFields":{{"_0":{{"label":"Stuff","fields":[
            {{"label":"note","fieldType":"string","value":"{}"}}]}},"label":"Passkey Private Key"}}}}]}}"#,
            pem.replace('\n', "\\n")
        );
        let wrapper_member = format!(
            r#"{{"id":"aQ","title":"K","credentials":[{{"customFields":{{"_0":{{"label":"Stuff","fields":[
            {{"label":"note","fieldType":"string","value":"{}"}}]}},
            "metadata":{{"rpId":"example.com","credentialId":"YWJj"}}}}}}]}}"#,
            pem.replace('\n', "\\n")
        );
        // The marker is as deep in the credential as a value can be nested.
        let deep_marker = format!(
            r#"{{"id":"aQ","title":"K","credentials":[{{"type":"custom-fields","label":"Stuff",
            "meta":{}{{"passkey":true}}{},"fields":[
            {{"label":"note","fieldType":"string","value":"{}"}}]}}]}}"#,
            r#"{"m":"#.repeat(40),
            "}".repeat(40),
            pem.replace('\n', "\\n")
        );
        for doc in [
            ssh,
            custom,
            custom_split,
            custom_label,
            ssh_wrapped,
            custom_wrapped,
            custom_field_members,
            wrapper_label,
            wrapper_member,
            deep_marker,
        ] {
            let preview = import(&doc).expect("preview");
            let dump = format!("{:?}", preview.items.iter().map(|i| i.to_json()).collect::<Vec<_>>());
            assert!(!dump.contains(body.get(..40).expect("prefix")), "{doc}");
            assert!(
                preview.summary.warnings.iter().any(|w| w.ends_with(":unrecognized_passkey_payload")),
                "{:?}",
                preview.summary.warnings
            );
        }
        // A credential that is refused leaves nothing behind, not even what sat beside it in
        // its wrapper.
        let refused_with_sibling = format!(
            r#"{{"id":"aQ","title":"K","credentials":[
            {{"type":"basic-auth","username":{{"value":"alice"}},"password":{{"value":"pw"}}}},
            {{"sshKey":{{"_0":{{"keyType":"ed25519","rpId":"example.com","credentialId":"YWJj",
            "privateKey":"{}"}},"recoveryCode":"beside-the-refused"}}}}]}}"#,
            base64url_encode(pem.as_bytes())
        );
        let preview = import(&refused_with_sibling).expect("preview");
        let dump = format!("{:?}", preview.items.iter().map(|i| i.to_json()).collect::<Vec<_>>());
        assert!(dump.contains("alice") && !dump.contains("beside-the-refused"), "{dump}");
        // The same two shapes without the markers are an ordinary SSH key and an ordinary field.
        let plain = format!(
            r#"{{"id":"aQ","title":"K","credentials":[{{"type":"custom-fields","label":"Stuff","fields":[
            {{"label":"privateKey","fieldType":"concealed-string","value":"{}"}}]}}]}}"#,
            pem.replace('\n', "\\n")
        );
        let preview = import(&plain).expect("preview");
        let dump = format!("{:?}", preview.items.iter().map(|i| i.to_json()).collect::<Vec<_>>());
        assert!(dump.contains(body.get(..40).expect("prefix")));
    }

    #[test]
    fn a_totp_credential_without_a_seed_says_what_it_leaves_behind() {
        let item = |extra: &str| {
            format!(
                r#"{{"id":"aQ","title":"T","credentials":[
                {{"type":"basic-auth","username":{{"fieldType":"string","value":"alice"}},"password":{{"fieldType":"concealed-string","value":"pw"}}}},
                {{"type":"totp","secret":""{extra}}}]}}"#
            )
        };
        let warned = |doc: &str| {
            let preview = import(doc).expect("preview");
            preview.summary.warnings.iter().any(|w| w.ends_with(":totp_without_secret"))
        };
        assert!(warned(&item(r#","issuer":"Corp","username":"recovery""#)));
        assert!(!warned(&item("")));
    }

    #[test]
    fn an_item_with_very_many_addresses_keeps_each_once_and_in_order() {
        let urls: Vec<String> = (0..3000).map(|n| format!("\"https://h{n}.example.com/\"")).collect();
        let doubled = [urls.clone(), urls].concat().join(",");
        let item = format!(
            r#"{{"id":"aQ","title":"Many","scope":{{"urls":[{doubled}]}},"credentials":[
            {{"type":"basic-auth","username":{{"fieldType":"string","value":"alice"}},"password":{{"fieldType":"concealed-string","value":"pw"}}}}]}}"#
        );
        let preview = import(&item).expect("preview");
        let it = preview.items.first().expect("item");
        assert_eq!(it.domains.len(), 3000);
        assert_eq!(it.domains.first().map(String::as_str), Some("h0.example.com"));
        assert_eq!(it.domains.last().map(String::as_str), Some("h2999.example.com"));
    }

    #[test]
    fn an_ssh_credential_with_passkey_markers_is_refused() {
        let created = keyfold_crypto::create_passkey_credential("example.com", true).expect("passkey");
        let key = base64url_encode(created.private_key_pkcs8.as_der());
        let marked = format!(
            r#"{{"id":"aQ","title":"K","credentials":[{{"type":"ssh-key","keyType":"ed25519",
            "rpId":"example.com","credentialId":"YWJj","userHandle":"YWJj","privateKey":{{"value":"{key}"}}}}]}}"#
        );
        let preview = import(&marked).expect("preview");
        let dump = format!("{:?}", preview.items.iter().map(|i| i.to_json()).collect::<Vec<_>>());
        assert!(!dump.contains(&key), "the private key must not reach the preview");
        assert!(
            preview.summary.warnings.iter().any(|w| w.ends_with(":unrecognized_passkey_payload")),
            "{:?}",
            preview.summary.warnings
        );
        // An ordinary SSH key is still imported.
        let plain = r#"{"id":"aQ","title":"K","credentials":[{"type":"ssh-key","keyType":"ed25519",
            "privateKey":{"value":"-----BEGIN OPENSSH PRIVATE KEY-----\nABC\n-----END OPENSSH PRIVATE KEY-----"}}]}"#;
        let preview = import(plain).expect("preview");
        let dump = format!("{:?}", preview.items.iter().map(|i| i.to_json()).collect::<Vec<_>>());
        assert!(dump.contains("BEGIN OPENSSH PRIVATE KEY"), "{dump}");
    }

    #[test]
    fn split_passkey_scope_copies_are_budgeted() {
        // Every account of an RP receives a copy of all explicit scopes matching that RP.
        let label = "a".repeat(60);
        let urls: Vec<String> = (0..1000)
            .map(|i| format!(r#""https://s{i}.{label}.{label}.{label}.example.com/""#))
            .collect();
        let item = |accounts: usize| {
            let creds: Vec<String> = (0..accounts)
                .map(|i| passkey_json("example.com", &format!("user{i}")))
                .collect();
            format!(
                r#"{{"id":"aQ","title":"T","scope":{{"urls":[{}]}},"credentials":[{}]}}"#,
                urls.join(","),
                creds.join(",")
            )
        };
        let small = import(&item(2)).expect("two accounts fit");
        assert!(small.items.iter().all(|it| it.domains.len() == 1000));
        // 200 accounts x 1000 scopes x ~200 bytes is about 40 MiB, beyond the 32 MiB budget.
        assert!(matches!(import(&item(200)), Err(MigrationError::InputTooLarge)));
    }
}
