//! Full 1Password Migration Importer supporting ALL 3 official formats:
//! 1. **`.1pux`** (1Password 8 Unencrypted Export ZIP containing `export.data` JSON) —
//!    preserves multi-vault structure, 5 Keyfold item kinds (`login`, `apiCredential`,
//!    `server`, `database`, `secureNote`), SSH keys, TOTP secrets, favorites, and all
//!    custom sections & 8 Keyfold custom field types!
//! 2. **`.csv`** (1Password 8 & 1Password 7 CSV exports) — RFC 4180 multiline quoted parser
//!    with automatic category detection (`Login`, `API Credential`, `Server`, `Database`, `Secure Note`).
//! 3. **1Password Desktop CLI (`op`) live JSON** (`op item get --format=json --reveal` array
//!    or single object) — zero plaintext export file ever hits disk!

use std::collections::{BTreeMap, BTreeSet};

use crate::csv_parser::{ImportCsv, OTP_HEADERS};
use crate::json::{JsonValue, is_empty_json_value};
use super::InputIssue;
use crate::providers::cxf::{
    extract_host_and_port_from_url, fallback_otp_is_damaged, format_totp_value,
    push_bounded_warning, truncate_warn_label,
};
use crate::providers::urls::{
    StructuredUrls, WholeUrls, address_lines, parse_strict_port, represented_by_ssh, shown_structured_host_lines,
    shown_structured_jump_host_lines,
    shown_endpoint, shown_host, shown_jump_host, shown_location, split_url_list,
    url_has_embedded_userinfo,
};
use crate::zip_inflate::{ZipError, extract_zip_entry, looks_like_zip};
use crate::{
    MAX_MIGRATION_ITEMS, MigratedDevMeta, MigratedExtraField, MigratedFieldSection,
    MigratedVaultItem, MigrationError, MigrationPreview, MigrationProviderDescriptor,
    MigrationProviderStatus, MigrationSourceId, MigrationSummary, VaultImporter,
};

/// Splits a 1Password URL value on `,` / `;` / line breaks while preserving non-empty
/// separator-only address lines (e.g. `;`, `, ;`, or `;\nhttps://bank.example`) as unparseable
/// tokens so [`WholeUrls::read_sites`] keeps `Original URL` and marks the scope damaged (`F1195`/`F1211`).
pub(super) fn split_1password_urls(raw: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for line in raw.split(['\n', '\r']) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts = split_url_list(trimmed);
        if parts.is_empty() {
            out.push(trimmed);
        } else {
            out.extend(parts);
        }
    }
    out
}

/// Returns the first individual address from a list of 1Password URL values after splitting on
/// `,` / `;` / line breaks (`F1212`/`F1213`). Never returns an unsplit multi-address string.
fn first_split_1password_url(raw_urls: &[String]) -> &str {
    raw_urls.iter().flat_map(|u| split_1password_urls(u)).next().unwrap_or("")
}

/// Returns `true` if a 1Password URL value (possibly containing `,`/`;`-separated addresses)
/// carries embedded userinfo in any individual address (`F1223`).
fn onepassword_url_has_embedded_userinfo(raw: &str) -> bool {
    url_has_embedded_userinfo(raw)
        || split_1password_urls(raw)
            .into_iter()
            .any(url_has_embedded_userinfo)
}

#[derive(Default)]
struct ServerHostEndpoints {
    retained_host: bool,
    conflicting_settings: bool,
    inline_port: Option<(String, String)>,
    rejected_host_title: Option<String>,
    extra_addrs: Vec<String>,
    database_addrs: Vec<String>,
    extra_jump_addrs: Vec<String>,
}

impl ServerHostEndpoints {
    // Only the visible addresses from this 1Password host field are
    // eligible. Reserved host roles may contain private source data.
    fn fallback_title(&mut self) -> Option<String> {
        self.rejected_host_title.take().or_else(||
            super::urls::stable_shown_host(self.database_addrs.iter().map(String::as_str)))
    }
}

/// Apply one host precedence rule to CLI, 1PUX and CSV. A concealed
/// primary host is already represented by its protected field. Independent
/// URLs can still identify services but cannot fill that slot.
fn finalize_item_urls(
    item_kind: &str,
    output: &mut MigratedDevMeta,
    raw_urls: &[String],
    endpoints: ServerHostEndpoints,
    fields: &mut Vec<MigratedExtraField>,
    sections: &mut [MigratedFieldSection],
) {
    if !matches!(item_kind, "server" | "database") {
        preserve_1password_non_server_ports(item_kind, raw_urls, fields);
        return;
    }
    let mut whole = WholeUrls::default();
    let mut connection = super::database::ConnectionInput::read(
        super::database::ConnectionSource::External, item_kind, output, sections, fields, &mut whole,
    );
    let dev_meta = &mut connection.meta;
    let database_host = whole.show_server_databases(&endpoints.database_addrs, !dev_meta.host.is_empty(), fields);
    let candidates = if endpoints.retained_host || endpoints.conflicting_settings || database_host {
        for url in raw_urls.iter().flat_map(|u| split_1password_urls(u)) {
            whole.show_supplemental_endpoint(item_kind, url, fields);
        }
        &[][..]
    } else {
        raw_urls
    };
    if item_kind == "server" {
        finalize_server_host_and_port(dev_meta, &output.jump_host, candidates, endpoints, fields, &mut whole);
    } else {
        finalize_database_host_and_port(dev_meta, connection.protected_port, candidates, &endpoints.extra_addrs, fields, &mut whole);
    }
    connection.publish(output, sections, fields, &whole);
}

/// Completes a 1Password Server item's host and port from its selected structured host and
/// matching-host URLs without discarding explicit inline ports, secondary structured endpoints,
/// bare IPv6 hosts, or exposing another address's embedded credentials
/// (`F1209`/`F1212`/`F1213`/`F1219`/`F1221`/`F1222`).
fn finalize_server_host_and_port(
    dev_meta: &mut MigratedDevMeta,
    primary_jump: &str,
    raw_urls: &[String],
    server_endpoints: ServerHostEndpoints,
    ungrouped_fields: &mut Vec<MigratedExtraField>,
    whole: &mut WholeUrls,
) {
    let mut host_inline_port = server_endpoints.inline_port;
    let (split_addrs, database_addrs) = super::database::split_server_addresses(
        raw_urls.iter().flat_map(|u| split_1password_urls(u)),
    );
    for address in database_addrs {
        whole.show(address, "Database URL", ungrouped_fields);
    }
    if dev_meta.host.is_empty() {
        // Select the first valid network endpoint in source priority order (including single-label
        // intranet & IPv6 endpoints excluded from web autofill `domains`, `F1278`).
        if let Some((host, _)) = split_addrs
            .iter()
            .find_map(|&addr| extract_host_and_port_from_url(addr))
        {
            dev_meta.host = host;
        }
    }
    let dev_host_norm = extract_host_and_port_from_url(&dev_meta.host)
        .map(|(h, _)| h)
        .unwrap_or_else(|| dev_meta.host.trim().trim_end_matches('.').to_ascii_lowercase());
    // Reconcile explicit ports and secondary endpoints on `raw_urls` even when `dev_meta.host`
    // came from a structured field (`F1219`/`F1290`): first matching-host explicit port fills
    // `host_inline_port` when absent, and EVERY other valid address not expressible by
    // `(dev_meta.host, dev_meta.port)` — with or without an explicit port — is preserved as a
    // sanitized plaintext `Server URL` (excluding any embedded userinfo already kept whole).
    if host_inline_port.is_none() && !dev_host_norm.is_empty() {
        host_inline_port = split_addrs.iter().find_map(|&address| {
            let (host, port) = extract_host_and_port_from_url(address)?;
            let port = port?;
            host.eq_ignore_ascii_case(&dev_host_norm).then(|| (port, address.to_string()))
        });
    }
    let mut push_server_url = |raw_addr: &str| {
        if !onepassword_url_has_embedded_userinfo(raw_addr) {
            whole.show(raw_addr, "Server URL", ungrouped_fields);
        }
    };
    if let Some((inline_port, raw_host_val)) = host_inline_port {
        if dev_meta.port.trim().is_empty() {
            dev_meta.port = inline_port;
        } else if dev_meta.port.trim() != inline_port {
            push_server_url(&raw_host_val);
        }
    }
    if dev_meta.port.is_empty() && !dev_meta.host.is_empty() {
        dev_meta.port = "22".to_string();
    }
    // Raw URLs and extra structured hosts obey the same coverage rule.
    for raw_addr in split_addrs.into_iter().chain(server_endpoints.extra_addrs.iter().map(String::as_str)) {
        if let Some((addr_host, port_opt)) = extract_host_and_port_from_url(raw_addr) {
            let covered = addr_host.eq_ignore_ascii_case(&dev_host_norm)
                && (port_opt.is_none() || port_opt.as_deref() == Some(dev_meta.port.trim()))
                && represented_by_ssh(raw_addr);
            if !covered {
                push_server_url(raw_addr);
            }
        }
    }
    super::urls::append_jump_alternatives(primary_jump, &server_endpoints.extra_jump_addrs, ungrouped_fields);
}

/// Applies a display/preservation helper per individual address in a 1Password `,`/`;`-separated
/// address list so embedded credentials can never leak into plaintext, even when leading/trailing
/// separators leave a single address (`F1217`/`F1234`).
fn shown_1password_addrs(
    val: &str,
    host_urls: &mut Vec<String>,
    show_one: fn(&str, &mut Vec<String>) -> String,
) -> String {
    let parts = split_1password_urls(val);
    if parts.is_empty() {
        show_one(val, host_urls)
    } else {
        parts
            .into_iter()
            .map(|part| show_one(part, host_urls))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Sanitizes a 1Password host or jump-host list per split address, preserving any hostless
/// address (e.g. `alice:secret@` or `ssh:///var/run/sock`) in `host_urls` and returning whether
/// any non-blank part vanished to an invalid/empty host (`F1234`/`F1236`).
fn shown_1password_host_addrs(
    val: &str,
    host_urls: &mut Vec<String>,
    slot: StructuredSlot,
) -> (String, bool) {
    let show_lines = if slot == StructuredSlot::JumpHost {
        shown_structured_jump_host_lines
    } else {
        shown_structured_host_lines
    };
    let parts = split_1password_urls(val);
    if parts.is_empty() {
        return show_lines(val, host_urls);
    }
    let mut kept = Vec::with_capacity(parts.len());
    let mut damaged = false;
    for part in parts {
        let (shown, bad) = show_lines(part, host_urls);
        damaged |= bad;
        if !shown.is_empty() {
            kept.push(shown);
        }
    }
    (kept.join("\n"), damaged)
}

pub(super) fn invalid_jump_list(value: &str) -> bool {
    shown_1password_host_addrs(value, &mut Vec::new(), StructuredSlot::JumpHost).1
}

/// Keeps every address of one item that says more than a site (a user name or password, a
/// query, a fragment) whole, as a protected field. The addresses are otherwise read for
/// their hosts alone.
///
/// `urls` are the item's addresses; the result is the sites they name. `host_urls` are
/// values a structured field gave for a host or an endpoint: they name no site to fill on,
/// and are kept whole like the others when they say more than the host that was taken.
fn read_item_urls(
    urls: &[String],
    host_urls: StructuredUrls,
    item_kind: &str,
    fields: &mut Vec<MigratedExtraField>,
    notices: &mut super::ItemNotices,
) -> (Vec<String>, bool) {
    let mut whole = WholeUrls::default();
    let auxiliary = host_urls.keep_primary(item_kind == "database", &mut whole, fields, notices);
    // 1Password lists several addresses in one value, separated by commas or semicolons.
    let sites = whole.read_sites_with_endpoint_hosts(
        urls.iter().flat_map(|u| split_1password_urls(u)),
        matches!(item_kind, "server" | "database"),
        fields,
        notices,
    );
    for url in auxiliary {
        whole.keep_auxiliary(&url, fields, notices);
    }
    sites
}

/// Backfills a 1Password Database item's primary endpoint (`host`, `port`, case-sensitive
/// `database_name`, and recognized scheme `db_engine`) from `raw_urls` when no structured
/// host was declared, without overwriting explicit fields (`F1268`/`F1287`/`F1288`), and
/// preserves EVERY valid secondary address not expressible by the primary `(host, port, db)`
/// as a sanitized plaintext `Database URL` — whether or not an explicit port was written (`F1279`/`F1290`).
fn finalize_database_host_and_port(
    dev_meta: &mut MigratedDevMeta,
    protected_port: bool,
    raw_urls: &[String],
    extra_db_addrs: &[String],
    fields: &mut Vec<MigratedExtraField>,
    whole: &mut WholeUrls,
) {
    // Invalid locations have already been retained by WholeUrls. They cannot
    // declare a service or supply a host through a display-only fallback.
    let split_addrs = raw_urls.iter().flat_map(|u| split_1password_urls(u));
    let parse = |address| extract_host_and_port_from_url(address)
        .map(|(host, port)| (address, host, port));
    let candidates: Vec<_> = split_addrs.filter_map(parse).collect();
    let database = crate::providers::database::PrimaryDatabase::prepare(dev_meta, protected_port, fields, whole);
    let primary = database.map(|db| db.complete(
        dev_meta, candidates.iter().map(|(url, host, port)| (*url, host.as_str(), port.as_deref())),
        std::iter::empty(), fields, whole,
    ));
    let extra = extra_db_addrs.iter().map(String::as_str).filter_map(parse);
    for (raw_addr, host, port) in candidates.into_iter().chain(extra) {
        let Some(primary) = &primary else {
            whole.show_supplemental_endpoint("database", raw_addr, fields);
            continue;
        };
        if dev_meta.host.is_empty() || !onepassword_url_has_embedded_userinfo(raw_addr) {
            primary.retain_address(raw_addr, &host, port.as_deref(), "Database URL", whole, fields);
        }
    }
}

/// Preserves explicit-port URLs on non-Server/non-Database 1Password items (`.1pux`, CLI, `.csv`,
/// `F1254`) without widening autofill `domains`.
fn preserve_1password_non_server_ports(
    item_kind: &str,
    raw_urls: &[String],
    fields: &mut Vec<MigratedExtraField>,
) {
    if matches!(item_kind, "server" | "database") || raw_urls.is_empty() {
        return;
    }
    let mut whole = WholeUrls::default();
    whole.preserve_explicit_ports(
        raw_urls.iter().flat_map(|u| split_1password_urls(u)),
        "Additional URL",
        None,
        fields,
    );
}

/// Losslessly ingests a 1Password TOTP value (`.1pux`, `op` CLI JSON, or `.csv`, `F613`):
/// - Preserves full `otpauth://totp/...` URI parameters (`algorithm`, `digits`, `period`,
///   `issuer`, `account`) and supports multi-URI / `otpauth-migration://` inputs.
/// - On uncomputable or malformed OTP values (e.g. `SHA512`, `7` digits, `HOTP`), preserves
///   the verbatim value in a protected `"password"` custom field and records a review notice.
///
/// Returns true when the source contains a damaged credential.
#[must_use]
fn ingest_lossless_otp_value(
    raw_otp: &str,
    fallback_label: &str,
    totp_secret: &mut String,
    totp_primary_label: &mut String,
    extra_fields: &mut Vec<MigratedExtraField>,
    notices: &mut super::ItemNotices,
) -> bool {
    let trimmed = raw_otp.trim();
    if trimmed.is_empty() {
        return false;
    }
    let effective_label = if fallback_label.trim().is_empty() {
        "TOTP"
    } else {
        fallback_label.trim()
    };
    let custom_label = {
        let t = fallback_label.trim();
        if t.is_empty()
            || t.eq_ignore_ascii_case("totp")
            || t.eq_ignore_ascii_case("otp")
            || t.eq_ignore_ascii_case("one-time password")
        {
            ""
        } else {
            t
        }
    };
    if let Ok(parsed_list) = keyfold_crypto::parse_otp_inputs_lossless(trimmed) {
        let is_multi = parsed_list.len() > 1;
        let mut custom_label_used = false;
        for (idx, parsed) in parsed_list.into_iter().enumerate() {
            let alg_str = match parsed.algorithm {
                keyfold_crypto::TotpAlgorithm::Sha1 => "SHA1",
                keyfold_crypto::TotpAlgorithm::Sha256 => "SHA256",
            };
            let emb_issuer = parsed.issuer.as_deref().unwrap_or("").trim();
            let emb_user = parsed.account.as_deref().unwrap_or("").trim();
            let formatted = format_totp_value(
                parsed.secret.as_str(),
                alg_str,
                i64::from(parsed.digits),
                parsed.period as i64,
                emb_issuer,
                emb_user,
            );
            if totp_secret.is_empty() {
                *totp_secret = formatted;
                if !is_multi && !custom_label.is_empty() {
                    *totp_primary_label = custom_label.to_string();
                    custom_label_used = true;
                }
            } else {
                // For a single additional OTP field with a custom source name (`F828`),
                // preserve the user's label — issuer and account are already stored inside
                // the normalized `otpauth://` URI.
                let lbl = if !is_multi && !custom_label.is_empty() {
                    custom_label_used = true;
                    custom_label.to_string()
                } else if !emb_issuer.is_empty() && !emb_user.is_empty() {
                    format!("{emb_issuer} ({emb_user})")
                } else if !emb_issuer.is_empty() {
                    emb_issuer.to_string()
                } else if !emb_user.is_empty() {
                    emb_user.to_string()
                } else if is_multi {
                    // The same field title is repeated for every URI of the value, so it is
                    // shortened first: a long title times many URIs must not multiply. Only mark
                    // `custom_label_used` when nothing was truncated (`F843`), so an over-128-char
                    // custom label is still preserved whole once in `"OTP Label"`.
                    let short_label = truncate_warn_label(effective_label);
                    if short_label == custom_label {
                        custom_label_used = true;
                    }
                    format!("{} {}", short_label, idx + 1)
                } else {
                    custom_label_used = true;
                    effective_label.to_string()
                };
                extra_fields.push(MigratedExtraField {
                    field_type: "otp".to_string(),
                    label: lbl,
                    value: formatted,
                    region: String::new(),
                    postal: String::new(),
                    ..Default::default()
                });
            }
        }
        if !custom_label.is_empty() && !custom_label_used {
            extra_fields.push(MigratedExtraField {
                field_type: "text".to_string(),
                label: "OTP Label".to_string(),
                value: custom_label.to_string(),
                region: String::new(),
                postal: String::new(),
                ..Default::default()
            });
        }
        false
    } else {
        extra_fields.push(notices.protected_otp(effective_label.to_string(), trimmed.to_string(), InputIssue::InvalidOtp));
        fallback_otp_is_damaged(trimmed)
    }
}

#[derive(Debug)]
pub struct OnePasswordImporter;

impl VaultImporter for OnePasswordImporter {
    fn descriptor(&self) -> MigrationProviderDescriptor {
        MigrationProviderDescriptor {
            id: MigrationSourceId::OnePassword,
            display_name: "1Password",
            status: MigrationProviderStatus::Available,
            supported_extensions: &["1pux", "csv", "json", "cxf"],
            supports_live_cli: true,
            formats_summary: ".1pux (1Password 8) · .csv · Live CLI (op) · CXP/CXF (Passkey)",
        }
    }

    fn can_handle(&self, filename: &str, bytes: &[u8]) -> bool {
        let lower = filename.to_ascii_lowercase();
        lower.ends_with(".1pux")
            || lower.ends_with(".csv")
            || lower.ends_with(".json")
            || lower.ends_with(".cxf")
            || looks_like_zip(bytes)
    }

    fn parse_bytes(&self, filename: &str, bytes: &[u8]) -> Result<MigrationPreview, MigrationError> {
        // 1. `.1pux` ZIP archive (magic PK\x03\x04)
        if looks_like_zip(bytes) {
            let export_bytes = extract_zip_entry(bytes, "export.data").map_err(|error| match error {
                ZipError::TooLarge => MigrationError::InputTooLarge,
                other => MigrationError::CorruptedArchive(format!("{other:?}")),
            })?;
            let text = core::str::from_utf8(&export_bytes)
                .map_err(|_| MigrationError::MalformedJson("export_data_invalid_utf8".to_string()))?;
            let root = crate::providers::cxf::parse_source_json(text, "export_data_invalid_json")?;
            return parse_1pux_json(&root);
        }

        let text = core::str::from_utf8(bytes)
            .map_err(|_| MigrationError::UnsupportedFormat("invalid_utf8_text".to_string()))?;

        // 2. Live `op` CLI output: every `op item get` document as the CLI printed it, each
        //    introduced by a record separator. Check raw text before stripping BOM/whitespace so
        //    non-JSON Unicode whitespace around separators is never silently accepted (`F1198`).
        if text.starts_with(OP_CLI_RECORD_SEPARATOR) {
            return parse_op_cli_documents(text);
        }

        let without_bom = text.strip_prefix('\u{FEFF}').unwrap_or(text);
        let json_trimmed = without_bom.trim_start_matches([' ', '\t', '\r', '\n']);

        // 3. JSON payload: FIDO CXF v1, raw `export.data` JSON, or `op` CLI JSON array/object
        if json_trimmed.starts_with('{') || json_trimmed.starts_with('[') {
            let root =
                crate::providers::cxf::parse_source_json(without_bom, "invalid_json_syntax")?;
            if crate::providers::cxf::looks_like_cxf_json(&root) {
                return crate::providers::cxf::parse_cxf_json(&root, MigrationSourceId::OnePassword);
            }
            if root.get("accounts").is_some() {
                return parse_1pux_json(&root);
            }
            return parse_op_cli_json(&root);
        }

        let trimmed = without_bom.trim_start();
        // 4. 1Password CSV export
        if filename.to_ascii_lowercase().ends_with(".csv") || trimmed.contains(',') {
            return parse_1password_csv(trimmed);
        }

        Err(MigrationError::UnsupportedFormat(
            "expected_1pux_csv_or_op_json".to_string(),
        ))
    }
}

// ============================================================================
// 1. `.1pux` (`export.data`) JSON Parser
// ============================================================================

fn parse_1pux_json(root: &JsonValue) -> Result<MigrationPreview, MigrationError> {
    let accounts = root
        .get("accounts")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| MigrationError::MalformedJson("missing_accounts_array".to_string()))?;

    let mut items = Vec::new();
    let mut skipped = 0usize;
    let mut warnings = Vec::new();

    for acc in accounts {
        let Some(vaults) = acc.get("vaults").and_then(JsonValue::as_array) else {
            continue;
        };
        for vault in vaults {
            let mut vault_read = ItemRead::default();
            let attrs = vault_read.object(vault.get("attrs"));
            let vault_name = vault_read.text(attrs.and_then(|a| a.get("name"))).unwrap_or("1Password");
            let Some(raw_items) = vault.get("items").and_then(JsonValue::as_array) else {
                continue;
            };
            for raw in raw_items {
                if items.len() >= MAX_MIGRATION_ITEMS {
                    return Err(MigrationError::TooManyItems);
                }
                let state = raw.get_str("state").unwrap_or("active");
                let trashed = raw.get_bool("trashed").unwrap_or(false);
                if trashed || state.eq_ignore_ascii_case("trashed") {
                    skipped += 1;
                    continue;
                }
                let item_read = ItemRead { damaged: vault_read.damaged, ..ItemRead::default() };
                match convert_1pux_item(raw, vault_name, item_read, &mut warnings) {
                    Some(converted) => items.push(converted),
                    None => skipped += 1,
                }
            }
        }
    }

    let summary = MigrationSummary::for_import(&mut items, skipped, warnings);
    Ok(MigrationPreview {
        provider_id: MigrationSourceId::OnePassword,
        detected_format: "1password_1pux".to_string(),
        summary,
        items,
    })
}

/// A provider can declare the same primary field more than once. Keep
/// its normal first/last choice for new items and protect the spare value.
/// A conflict needs review even when both values were preserved.
fn assign_primary(
    slot: &mut String, value: &str, label: &str, keep_first: bool,
    extra: &mut Vec<MigratedExtraField>,
) -> bool {
    if slot.is_empty() {
        *slot = value.to_string();
        return false;
    }
    if slot == value {
        return false;
    }
    let spare = if keep_first { value.to_string() } else { std::mem::replace(slot, value.to_string()) };
    extra.push(MigratedExtraField {
        field_type: "password".to_string(),
        label: label.to_string(),
        value: spare,
        region: String::new(),
        postal: String::new(),
        ..Default::default()
    });
    true
}

fn protected_username_label(item_kind: &str) -> &'static str {
    if item_kind == "apiCredential" {
        "API Username (Protected)"
    } else {
        "Username (Protected)"
    }
}

/// Preserve the distinction between optional, empty data and data of the wrong
/// shape. Both 1PUX and CLI objects must carry this distinction into the merge.
#[derive(Default)]
struct ItemRead {
    damaged: bool,
    unreadable_credential: bool,
    invalid_fields: BTreeSet<InputIssue>,
    notices: super::ItemNotices,
    retained_username: bool,
    retained_password: bool,
    retained_notes: bool,
    explicit_empty_password: bool,
    declared_username: Option<zeroize::Zeroizing<String>>,
    declared_password: Option<zeroize::Zeroizing<String>>,
    emitted_protected_username: bool,
}

/// The declaration scan and the writer must select the same value, even
/// if another member of the tagged union is malformed or unexpected.
enum ArchiveVariant<'a> {
    Totp(&'a str),
    SshKey(&'a JsonValue),
    Address(&'a JsonValue),
    Scalar,
}

impl ItemRead {
    fn archive_variant<'a>(&mut self, value: &'a JsonValue) -> ArchiveVariant<'a> {
        if let Some(raw) = self.text(value.get("totp")) {
            ArchiveVariant::Totp(raw)
        } else if let Some(key) = self.object(value.get("sshKey")) {
            ArchiveVariant::SshKey(key)
        } else if let Some(address) = self.object(value.get("address")) {
            ArchiveVariant::Address(address)
        } else {
            ArchiveVariant::Scalar
        }
    }

    fn address_parts<'a>(&mut self, address: &'a JsonValue, credential: bool) -> [(&'static str, &'a str); 5] {
        ["street", "city", "state", "country", "zip"].map(|name| {
            let raw = address.get(name);
            let text = self.text(raw);
            self.unreadable_credential |= credential && text.is_none() && raw.is_some_and(|v| !is_empty_json_value(v));
            (name, text.unwrap_or("").trim())
        })
    }

    // The displayed username cannot stand in for all primary declarations:
    // a concealed value participates in the comparison but stays protected.
    fn observe_username(&mut self, value: &str) {
        let name = value.trim();
        if name.is_empty() {
            return;
        }
        let first = self.declared_username.get_or_insert_with(|| zeroize::Zeroizing::new(name.to_owned()));
        self.retained_username |= first.as_str() != name;
    }

    // An explicit empty password is a declaration, but it does not
    // produce a spare field. Compare nonempty values independently.
    fn observe_password(&mut self, value: &str) {
        if value.is_empty() {
            self.explicit_empty_password = true;
            return;
        }
        let first = self
            .declared_password
            .get_or_insert_with(|| zeroize::Zeroizing::new(value.to_owned()));
        self.retained_password |= first.as_str() != value;
    }

    fn designated_username(
        &mut self, item_kind: &str, username: &mut String, value: &str, concealed: bool,
        keep_first: bool, extra: &mut Vec<MigratedExtraField>,
    ) {
        self.observe_username(value);
        if concealed {
            let is_primary =
                username.is_empty() && !self.emitted_protected_username && !value.trim().is_empty();
            if is_primary {
                self.emitted_protected_username = true;
            }
            extra.push(MigratedExtraField {
                field_type: "password".into(),
                label: if is_primary {
                    protected_username_label(item_kind)
                } else {
                    "Additional Username"
                }
                .into(),
                value: value.to_owned(),
                region: String::new(),
                postal: String::new(),
                is_primary_username: is_primary,
                ..Default::default()
            });
        } else if !value.trim().is_empty() {
            self.retained_username |= assign_primary(username, value.trim(), "Additional Username", keep_first, extra);
        }
    }

    // A typed SSH key needs at least one usable representation. A CLI
    // OpenSSH export takes precedence over the generic value when present.
    fn ssh_private_key<'a>(&mut self, nested: Option<&'a JsonValue>, fallback: Option<&'a str>) -> Option<&'a str> {
        let usable = |s: &&str| !s.trim().is_empty();
        let key = self.text(nested).filter(usable).or_else(|| fallback.filter(usable));
        self.unreadable_credential |= key.is_none();
        key
    }

    // An optional field may be absent. Once a primary credential field has
    // been declared, a missing value cannot express an intentional clear.
    // Lower-priority custom/alias fields shadowed by a higher-priority declared
    // slot (or by an already-declared designated username) cannot populate the
    // primary slot, so leaving them unfilled must not mark the item damaged (`F1197`).
    #[allow(clippy::too_many_arguments)]
    fn field_input<'a>(
        &mut self,
        field: &'a JsonValue,
        kind: &str,
        id: &str,
        label: &str,
        purpose: &str,
        require_notes: bool,
        declared: &BTreeMap<StructuredSlot, FieldSource>,
    ) -> Option<&'a JsonValue> {
        let value = field.get("value");
        if matches!(value, None | Some(JsonValue::Null)) {
            use StructuredSlot::*;
            let slot_damaged = match structured_slot(kind, id, label) {
                Some((
                    slot @ (Password | Username | PrivateKey | PublicKey | Host | Port | Database | Engine | JumpHost | Endpoint),
                    source,
                )) => {
                    let excluded_by_declared_user = slot == Username
                        && source == FieldSource::Label
                        && self.declared_username.is_some();
                    !excluded_by_declared_user
                        && declared.get(&slot).is_none_or(|best| source >= *best)
                }
                _ => false,
            };
            self.damaged |= purpose.eq_ignore_ascii_case("username")
                || purpose.eq_ignore_ascii_case("password")
                || (purpose.eq_ignore_ascii_case("notes")
                    && (require_notes || matches!(value, Some(JsonValue::Null))))
                || slot_damaged;
        }
        value
    }

    // A non-text value in a credential slot cannot be saved. Keep missing
    // optional fields and intentional empty strings distinct from a failed read.
    fn credential_text<'a>(&mut self, value: Option<&'a JsonValue>) -> Option<&'a str> {
        let text = self.text(value);
        self.unreadable_credential |= text.is_none() && value.is_some_and(|v| !is_empty_json_value(v));
        text
    }

    fn text<'a>(&mut self, value: Option<&'a JsonValue>) -> Option<&'a str> {
        match value {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => Some(s),
            _ => {
                self.damaged = true;
                None
            }
        }
    }

    fn object<'a>(&mut self, value: Option<&'a JsonValue>) -> Option<&'a JsonValue> {
        match value {
            Some(v @ JsonValue::Object(_)) => Some(v),
            None | Some(JsonValue::Null) => None,
            _ => {
                self.damaged = true;
                None
            }
        }
    }

    /// A 1PUX field value is a tagged union. Even an empty string selects
    /// a variant. If another non-null member was supplied, a single dispatch
    /// would lose data, regardless of the order or validity of the variants.
    fn field_value<'a>(&mut self, value: Option<&'a JsonValue>) -> Option<(&'a JsonValue, bool)> {
        let object = self.object(value)?;
        let multi = object
            .as_object()?
            .values()
            .filter(|v| !matches!(v, JsonValue::Null))
            .nth(1)
            .is_some();
        self.damaged |= multi;
        Some((object, multi))
    }

    fn records<'a>(&mut self, value: Option<&'a JsonValue>) -> Option<&'a [JsonValue]> {
        match value {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::Array(rows)) => {
                self.damaged |= rows.iter().any(|row| row.as_object().is_none());
                Some(rows)
            }
            _ => {
                self.damaged = true;
                None
            }
        }
    }

    // Only a nonempty value that cannot be read as credential records
    // indicates an omission. A broken URL list is a separate format issue.
    fn credential_records<'a>(&mut self, value: Option<&'a JsonValue>) -> Option<&'a [JsonValue]> {
        let rows = self.records(value);
        self.unreadable_credential |= match rows {
            Some(rows) => rows.iter().any(|v| v.as_object().is_none() && !is_empty_json_value(v)),
            None => value.is_some_and(|v| !is_empty_json_value(v)),
        };
        rows
    }

    fn urls(&mut self, source: &JsonValue, member: &str) -> Vec<String> {
        let mut urls = Vec::new();
        let mut seen = BTreeSet::new();
        let entries = self.records(source.get("urls")).unwrap_or_default();
        let primary = if member == "url" {
            self.text(source.get("url"))
        } else {
            let mut chosen: Option<&str> = None;
            for entry in entries {
                match entry.get("primary") {
                    None | Some(JsonValue::Null | JsonValue::Bool(false)) => {}
                    Some(JsonValue::Bool(true)) => {
                        let href = entry
                            .get_str(member)
                            .map(str::trim)
                            .filter(|s| !split_url_list(s).is_empty());
                        if let Some(h) = href {
                            if let Some(prev) = chosen {
                                if prev != h {
                                    self.damaged = true;
                                }
                            } else {
                                chosen = Some(h);
                            }
                        } else {
                            self.damaged = true;
                        }
                    }
                    Some(_) => self.damaged = true,
                }
            }
            chosen
        };
        if let Some(url) = primary.map(str::trim).filter(|s| !s.is_empty()) {
            if split_url_list(url).is_empty() {
                self.damaged = true;
            }
            seen.insert(url);
            urls.push(url.to_string());
        }
        for entry in entries {
            let Some(url) = entry.get_str(member).map(str::trim) else {
                self.damaged = true;
                continue;
            };
            if !url.is_empty() && seen.insert(url) {
                urls.push(url.to_string());
            }
        }
        urls
    }

    /// Both sources publish the same completed record. Resolve its display
    /// title independently of whether it has data worth importing.
    fn finish(
        mut self, mut item: MigratedVaultItem, mut endpoints: ServerHostEndpoints,
        raw_urls: &[String], primary_domain: &str, totp_label: String, warnings: &mut Vec<String>,
    ) -> Option<MigratedVaultItem> {
        let conflicting_settings = endpoints.conflicting_settings;
        let fallback = endpoints.fallback_title();
        let (first, grouped) = item.sections.split_first_mut()?;
        let fields = &mut first.fields;
        let kind = item.item_kind.as_str();
        finalize_item_urls(kind, &mut item.dev_meta, raw_urls, endpoints, fields, grouped);
        if item.title.is_empty() {
            let host = &item.dev_meta.host;
            item.title = super::urls::site_title(kind, host, primary_domain, fields)
                .or_else(|| (!host.is_empty()).then(|| host.clone()))
                .or_else(|| (!item.username.is_empty()).then(|| item.username.clone()))
                .or(fallback)
                .or_else(|| super::urls::protected_endpoint_title(
                    kind, fields.iter().chain(grouped.iter().flat_map(|s| &s.fields)),
                ))
                .unwrap_or_default();
        }
        if !item.totp_secret.is_empty() {
            fields.insert(0, MigratedExtraField {
                field_type: "otp".into(),
                label: if totp_label.is_empty() { "TOTP".into() } else { totp_label },
                value: item.totp_secret.clone(),
                region: String::new(),
                postal: String::new(),
                ..Default::default()
            });
        }
        if !item.username.trim().is_empty() {
            for f in item.sections.iter_mut().flat_map(|s| &mut s.fields) {
                f.is_primary_username = false;
            }
        }
        if item.title.is_empty() && item.domains.is_empty() && item.username.is_empty()
            && item.password.is_empty() && item.notes.is_empty() && !item.dev_meta.has_content()
            && item.sections.iter().all(|s| s.fields.is_empty())
        {
            self.notices.report(&item.source_id, warnings);
            if self.damaged || self.unreadable_credential || !self.invalid_fields.is_empty() || item.has_damaged_credentials {
                InputIssue::UnreadableItem.warn(&item.source_id, warnings);
            }
            return None;
        }

        let title = &item.title;
        if self.unreadable_credential {
            InputIssue::UnreadableCredential.warn(title, warnings);
        } else if self.damaged {
            InputIssue::MalformedCredential.warn(title, warnings);
        }
        self.notices.multiple_connections = conflicting_settings;
        for issue in self.invalid_fields {
            self.notices.add(issue);
            item.has_damaged_credentials = true;
        }
        self.notices.report(title, warnings);
        item.has_damaged_credentials |= self.damaged || self.unreadable_credential || conflicting_settings;
        if self.explicit_empty_password && self.declared_password.is_some() {
            push_bounded_warning(warnings, format!("empty_password_conflict:{}", truncate_warn_label(title)));
            item.has_damaged_credentials = true;
        }
        for (retained, reason) in [
            (self.retained_username, "conflicting_primary_username"),
            (self.retained_password, "conflicting_primary_password"),
            (self.retained_notes, "conflicting_primary_notes"),
        ] {
            if retained {
                super::warn_retained_values(title, reason, warnings);
                item.has_damaged_credentials = true;
            }
        }
        Some(item)
    }
}

fn convert_1pux_item(
    raw: &JsonValue,
    vault_name: &str,
    mut read: ItemRead,
    warnings: &mut Vec<String>,
) -> Option<MigratedVaultItem> {
    let source_id = raw.get_str("uuid").unwrap_or("").to_string();
    let cat_uuid = read.text(raw.get("categoryUuid")).unwrap_or("001");
    let fav_index = raw.get_i64("favIndex").unwrap_or(0);

    let overview = read.object(raw.get("overview"));
    let details = read.object(raw.get("details"));
    // Every complete 1PUX item carries a `details` object (even `{}` for empty items).
    // Missing or `null` `details` indicates a truncated record (`F1157`).
    if details.is_none() {
        read.damaged = true;
        read.unreadable_credential |= raw.get("details").is_some_and(|v| !is_empty_json_value(v));
    }

    let title = read.text(overview.and_then(|o| o.get("title")))
        .unwrap_or("")
        .trim()
        .to_string();
    let raw_urls = overview.map(|o| read.urls(o, "url")).unwrap_or_default();
    let mut host_urls = StructuredUrls::default();
    let mut server_endpoints = ServerHostEndpoints::default();

    let (source_category, mut item_kind) = map_1pux_category(cat_uuid);

    let mut username = String::new();
    let mut password = String::new();
    let mut totp_secret = String::new();
    let mut totp_primary_label = String::new();
    let mut notes = read.text(details.and_then(|d| d.get("notesPlain")))
        .unwrap_or("")
        .to_string();
    let mut dev_meta = MigratedDevMeta::default();
    let mut sections: Vec<MigratedFieldSection> = Vec::new();
    let mut ungrouped_fields: Vec<MigratedExtraField> = Vec::new();

    // Keyfold stores the current password, not its history.
    if let Some(history) = details.and_then(|d| d.get("passwordHistory"))
        && !matches!(history, JsonValue::Null)
        && !history.as_array().is_some_and(|values| values.is_empty())
    {
        read.notices.add(InputIssue::PasswordHistory);
    }

    // An ordinary password-type field is only a fallback when the export
    // did not name a primary password anywhere. A second explicit designation
    // must be compared even if it has no field name.
    let sections_raw = read.credential_records(details.and_then(|d| d.get("sections")));
    let mut declared = declared_slots(item_kind, sections_raw.unwrap_or_default().iter()
        .filter_map(|sec| sec.get("fields").and_then(JsonValue::as_array)).flatten(), false, &mut server_endpoints);
    let top_password_raw = details.and_then(|d| d.get("password"));
    let top_password_opt = read.credential_text(top_password_raw);
    let top_password = top_password_opt.unwrap_or("");
    // Category `005` ("Password") treats explicit `details.password` (including `""` for
    // deliberate clear) as an authoritative primary password declaration (`F1145`), while
    // keeping ordinary categories' empty `details.password: ""` placeholder compatibility.
    let cat_005_explicit_top_password = cat_uuid == "005" && top_password_opt.is_some();
    if cat_uuid == "005" && matches!(top_password_raw, Some(JsonValue::Null)) {
        read.damaged = true;
    }
    if cat_005_explicit_top_password || !top_password.is_empty() {
        declared.insert(StructuredSlot::Password, FieldSource::Id);
    }
    if let Some(login_fields) = read.credential_records(details.and_then(|d| d.get("loginFields"))) {
        // Explicit `designation: "password"` with any string value (including `""` for deliberate
        // clear) counts as a declared primary password across both `loginFields` (`F1124`) and
        // `details.sections` (`F1136`), so backup/optional password fields cannot hijack it.
        if login_fields.iter().any(|lf| {
            lf.get_str("designation") == Some("password") && lf.get_str("value").is_some()
        }) {
            declared.insert(StructuredSlot::Password, FieldSource::Id);
        }
        let explicit_password =
            !top_password.is_empty() || declared.contains_key(&StructuredSlot::Password);
        for lf in login_fields {
            let designation = read.text(lf.get("designation")).unwrap_or("");
            let ftype = read.text(lf.get("fieldType")).unwrap_or("");
            let value = read.field_input(lf, item_kind, "", "", designation, false, &declared);
            if matches!(value, None | Some(JsonValue::Null))
                && designation != "username"
                && designation != "password"
                && ftype == "P"
                && !explicit_password
            {
                read.damaged = true;
            }
            let val_opt = if matches!(designation, "username" | "password") || ftype == "P" {
                read.credential_text(value)
            } else {
                read.text(value)
            };
            if designation == "password"
                && let Some(v) = val_opt
            {
                read.observe_password(v);
            }
            let val = val_opt.unwrap_or("");
            if val.is_empty() {
                continue;
            }
            let name = read.text(lf.get("name")).unwrap_or("");
            if designation == "username" {
                read.designated_username(item_kind, &mut username, val, ftype == "P", true, &mut ungrouped_fields);
            } else if designation == "password" {
                read.retained_password |= assign_primary(&mut password, val, "Additional Password", true, &mut ungrouped_fields);
            } else if ftype == "P" && !explicit_password && password.is_empty() {
                password = val.to_string();
            } else if !name.is_empty() || ftype == "P" {
                ungrouped_fields.push(MigratedExtraField {
                    field_type: if ftype == "P" { "password" } else { "text" }.to_string(),
                    label: if name.is_empty() { "Additional Password" } else { name }.to_string(),
                    value: val.to_string(),
                    region: String::new(),
                    postal: String::new(),
                    ..Default::default()
                });
            }
        }
    }
    if cat_005_explicit_top_password {
        read.observe_password(top_password);
    }
    if !top_password.is_empty() {
        if !cat_005_explicit_top_password {
            read.observe_password(top_password);
        }
        read.retained_password |= assign_primary(&mut password, top_password, "Additional Password", true, &mut ungrouped_fields);
    }

    // 2. Parse `details.sections[].fields[]`
    if let Some(raw_sections) = sections_raw {
        for sec in raw_sections {
            let sec_title = read.text(sec.get("title")).unwrap_or("").trim().to_string();
            let Some(fields) = read.credential_records(sec.get("fields")) else {
                continue;
            };
            let mut mapped_fields: Vec<MigratedExtraField> = Vec::new();
            for field in fields {
                let fid = read.text(field.get("id")).unwrap_or("").to_ascii_lowercase();
                let flabel = read.text(field.get("title")).unwrap_or("").trim().to_string();
                let flabel_low = flabel.to_ascii_lowercase();
                let value =
                    read.field_input(field, item_kind, &fid, &flabel_low, "", false, &declared);
                let credential_slot = is_credential_slot(item_kind, &fid, &flabel_low);
                let Some((val_obj, has_multi_variants)) = read.field_value(value) else {
                    read.unreadable_credential |= credential_slot && value.is_some_and(|v| !is_empty_json_value(v));
                    continue;
                };

                // With more than one variant a non-text candidate may still
                // be kept as a protected field. Account for it after routing.
                let selected = read.archive_variant(val_obj);
                if let ArchiveVariant::Totp(totp_raw) = selected {
                    let mismatched_primary =
                        primary_id_rejects_special_type(item_kind, &fid, &flabel_low, "totp");
                    read.damaged |= mismatched_primary;
                    if mismatched_primary {
                        if !totp_raw.is_empty() {
                            mapped_fields.push(MigratedExtraField {
                                field_type: "password".to_string(),
                                label: if flabel.is_empty() {
                                    if fid.is_empty() { "OTP".to_string() } else { fid.clone() }
                                } else {
                                    flabel.clone()
                                },
                                value: totp_raw.to_string(),
                                region: String::new(),
                                postal: String::new(),
                                ..Default::default()
                            });
                        }
                    } else {
                        read.damaged |= ingest_lossless_otp_value(
                            totp_raw,
                            &flabel,
                            &mut totp_secret,
                            &mut totp_primary_label,
                            &mut mapped_fields,
                            &mut read.notices,
                        );
                    }
                    if has_multi_variants {
                        preserve_extra_1pux_union_variants(
                            val_obj,
                            &mut read,
                            Some("totp"),
                            &flabel,
                            &fid,
                            credential_slot,
                            &mut mapped_fields,
                        );
                    }
                    continue;
                }

                if let ArchiveVariant::SshKey(ssh_obj) = selected {
                    let mismatched_primary =
                        primary_id_rejects_special_type(item_kind, &fid, &flabel_low, "sshKey");
                    read.damaged |= mismatched_primary;
                    let mut took_primary_private = false;
                    let ssh_source = typed_ssh_key_source(item_kind, &fid, &flabel_low, false);
                    if let Some(priv_key) = read.ssh_private_key(ssh_obj.get("privateKey"), None) {
                        let can_take_primary = !mismatched_primary
                            && dev_meta.ssh_private_key.is_empty()
                            && ssh_source.is_some_and(|src| {
                                declared
                                    .get(&StructuredSlot::PrivateKey)
                                    .is_none_or(|best| src >= *best)
                            });
                        if can_take_primary {
                            dev_meta.ssh_private_key = priv_key.to_string();
                            took_primary_private = true;
                        } else {
                            mapped_fields.push(MigratedExtraField {
                                field_type: "password".to_string(),
                                label: if flabel.is_empty() {
                                    "SSH Private Key".to_string()
                                } else {
                                    flabel.clone()
                                },
                                value: priv_key.to_string(),
                                region: String::new(),
                                postal: String::new(),
                                ..Default::default()
                            });
                        }
                    }
                    if let Some(meta) = read.object(ssh_obj.get("metadata")) {
                        if let Some(pub_raw) = meta.get("publicKey")
                            && !matches!(pub_raw, JsonValue::Null)
                        {
                            match read.text(Some(pub_raw)) {
                                Some(pub_key) if !pub_key.trim().is_empty() => {
                                    // Keep privateKey/publicKey pairing intact (`F1173`): only bind this
                                    // credential's `metadata.publicKey` to `dev_meta.ssh_public_key` when
                                    // this credential supplied `dev_meta.ssh_private_key` (displacing any
                                    // earlier unrelated `public_key` into custom fields).
                                    if took_primary_private {
                                        if !dev_meta.ssh_public_key.is_empty()
                                            && dev_meta.ssh_public_key != pub_key
                                        {
                                            let displaced = std::mem::replace(
                                                &mut dev_meta.ssh_public_key,
                                                pub_key.to_string(),
                                            );
                                            mapped_fields.push(MigratedExtraField {
                                                field_type: "text".to_string(),
                                                label: "SSH Public Key".to_string(),
                                                value: displaced,
                                                region: String::new(),
                                                postal: String::new(),
                                                ..Default::default()
                                            });
                                        } else {
                                            dev_meta.ssh_public_key = pub_key.to_string();
                                        }
                                    } else {
                                        mapped_fields.push(MigratedExtraField {
                                            field_type: "text".to_string(),
                                            label: "SSH Public Key".to_string(),
                                            value: pub_key.to_string(),
                                            region: String::new(),
                                            postal: String::new(),
                                            ..Default::default()
                                        });
                                    }
                                }
                                _ => {
                                    // Declared empty, whitespace-only, or non-string `metadata.publicKey`
                                    // marks damaged without displacing valid public keys (`F1193`).
                                    read.damaged = true;
                                }
                            }
                        }
                        if let Some(fp) = read.text(meta.get("fingerprint"))
                            && !fp.is_empty()
                        {
                            mapped_fields.push(MigratedExtraField {
                                field_type: "text".to_string(),
                                label: "SSH Fingerprint".to_string(),
                                value: fp.to_string(),
                                region: String::new(),
                                postal: String::new(),
                                ..Default::default()
                            });
                        }
                    }
                    if has_multi_variants {
                        preserve_extra_1pux_union_variants(
                            val_obj,
                            &mut read,
                            Some("sshKey"),
                            &flabel,
                            &fid,
                            credential_slot,
                            &mut mapped_fields,
                        );
                    }
                    continue;
                }

                if let ArchiveVariant::Address(addr_obj) = selected {
                    read.damaged |= primary_id_rejects_special_type(item_kind, &fid, &flabel_low, "address");
                    let is_secret_slot = matches!(
                        structured_slot(item_kind, &fid, &flabel_low),
                        Some((StructuredSlot::Password | StructuredSlot::PrivateKey, FieldSource::Id))
                    );
                    let address_sanitizer = conflict_address_sanitizer(item_kind, &fid, &flabel_low);
                    let [(_, street), (_, city), (_, state), (_, country), (_, zip)] =
                        read.address_parts(addr_obj, credential_slot);
                    if is_secret_slot {
                        // Conflicting secret slot + `address` union must keep every readable component
                        // protected (`password`), never in plaintext `address` (`F1163`).
                        let base_label = if flabel.is_empty() {
                            if fid.is_empty() { "Address" } else { fid.as_str() }
                        } else {
                            flabel.as_str()
                        };
                        for (part_name, part_val) in [
                            ("Street", street),
                            ("City", city),
                            ("State", state),
                            ("Country", country),
                            ("ZIP", zip),
                        ] {
                            if !part_val.is_empty() {
                                mapped_fields.push(MigratedExtraField {
                                    field_type: "password".to_string(),
                                    label: format!("{base_label} ({part_name})"),
                                    value: part_val.to_string(),
                                    region: String::new(),
                                    postal: String::new(),
                                    ..Default::default()
                                });
                            }
                        }
                    } else {
                        let sanitize = |part: &str, urls: &mut Vec<String>| -> String {
                            if let Some(show_one) = address_sanitizer
                                && !part.is_empty()
                            {
                                shown_1password_addrs(part, urls, show_one)
                            } else {
                                part.to_string()
                            }
                        };
                        let street = sanitize(street, &mut host_urls.auxiliary);
                        let country = sanitize(country, &mut host_urls.auxiliary);
                        let state = sanitize(state, &mut host_urls.auxiliary);
                        let city = sanitize(city, &mut host_urls.auxiliary);
                        let zip = sanitize(zip, &mut host_urls.auxiliary);
                        let region = [country.as_str(), state.as_str(), city.as_str()]
                            .into_iter()
                            .filter(|s| !s.is_empty())
                            .collect::<Vec<_>>()
                            .join(" ");
                        if !street.is_empty() || !region.is_empty() || !zip.is_empty() {
                            mapped_fields.push(MigratedExtraField {
                                field_type: "address".to_string(),
                                label: if flabel.is_empty() {
                                    "Address".to_string()
                                } else {
                                    flabel.clone()
                                },
                                value: street,
                                region,
                                postal: zip,
                                ..Default::default()
                            });
                        }
                    }
                    if has_multi_variants {
                        preserve_extra_1pux_union_variants(
                            val_obj,
                            &mut read,
                            Some("address"),
                            &flabel,
                            &fid,
                            credential_slot,
                            &mut mapped_fields,
                        );
                    }
                    continue;
                }

                let mut scalar_probe = ItemRead::default();
                let (kf_type, text_val, matched_key) = extract_1pux_scalar_value(val_obj, &mut scalar_probe);
                read.damaged |= scalar_probe.damaged;
                if !has_multi_variants && matched_key.is_none() {
                    read.unreadable_credential |= val_obj.as_object().is_some_and(|map|
                        map.iter().any(|(key, val)| archive_candidate(key, val)
                            .is_some_and(|candidate| omitted_archive_credential(credential_slot, key, candidate))));
                }
                if has_multi_variants {
                    preserve_extra_1pux_union_variants(
                        val_obj,
                        &mut read,
                        matched_key,
                        &flabel,
                        &fid,
                        credential_slot,
                        &mut mapped_fields,
                    );
                }
                if text_val.as_str().is_empty() {
                    match structured_slot(item_kind, &fid, &flabel_low) {
                        Some((
                            slot @ (StructuredSlot::PrivateKey | StructuredSlot::PublicKey),
                            source,
                        )) if declared.get(&slot).is_none_or(|best| source >= *best) => {
                            read.damaged = true;
                        }
                        Some((StructuredSlot::Password, FieldSource::Id)) if !scalar_probe.damaged => {
                            read.observe_password("");
                        }
                        _ => {}
                    }
                    continue;
                }

                // Route structured developer/infra fields directly into `dev_meta` / `username` / `password`.
                // A second host/endpoint field that falls back to a custom field still passes through
                // the host/endpoint display & preservation rules so credentials/queries are never shown
                // in the clear (`F794`).
                let mut retained_role = crate::RetainedFieldRole::None;
                let (kf_type, text_val, override_label) = match route_structured_field(
                    item_kind,
                    &fid,
                    &flabel_low,
                    &text_val,
                    kf_type == "password",
                    kf_type == "url",
                    &declared,
                    &mut read,
                    &mut username,
                    &mut password,
                    &mut dev_meta,
                    &mut host_urls,
                    &mut server_endpoints,
                ) {
                    StructuredFieldAction::Consumed => continue,
                    StructuredFieldAction::Fallback(v) => (kf_type, v, None),
                    StructuredFieldAction::Protected(v) => ("password", v, None),
                    StructuredFieldAction::RetainedField(v, role) => {
                        retained_role = role;
                        (kf_type, v, None)
                    }
                    StructuredFieldAction::ProtectedPrimaryUsername(v) => {
                        ("password", v, Some(protected_username_label(item_kind)))
                    }
                };

                // Detect security questions heuristically and protect standalone URL fields with userinfo.
                let final_type = if override_label.is_some()
                    || (kf_type == "url" && onepassword_url_has_embedded_userinfo(&text_val))
                {
                    "password"
                } else if retained_role != crate::RetainedFieldRole::None {
                    kf_type
                } else if flabel_low.contains("question")
                    || flabel.contains("安全问题")
                    || flabel.contains("密保")
                {
                    "question"
                } else {
                    kf_type
                };

                mapped_fields.push(MigratedExtraField {
                    field_type: final_type.to_string(),
                    label: if let Some(lbl) = override_label {
                        lbl.to_string()
                    } else if flabel.is_empty() {
                        fid.clone()
                    } else {
                        flabel
                    },
                    value: text_val,
                    region: String::new(),
                    postal: String::new(),
                    is_primary_username: override_label.is_some(),
                    retained_role,
                });
            }

            if !mapped_fields.is_empty() {
                if sec_title.is_empty() {
                    ungrouped_fields.extend(mapped_fields);
                } else {
                    sections.push(MigratedFieldSection {
                        name: sec_title,
                        fields: mapped_fields,
                    });
                }
            }
        }
    }

    // Preserve 1Password tags in notes if present
    if let Some(tags) = overview.and_then(|o| o.get("tags")).and_then(JsonValue::as_array) {
        let tag_list: Vec<&str> = tags.iter().filter_map(JsonValue::as_str).collect();
        if !tag_list.is_empty() {
            if !notes.is_empty() {
                notes.push_str("\n\n");
            }
            notes.push_str("Tags: ");
            notes.push_str(&tag_list.join(", "));
        }
    }

    // Category `005` ("Password") requires an explicit primary password declaration
    // (`details.password`, including deliberate `""`, or another explicit primary password slot).
    // Missing `details`, omitted `details.password`, or `details.password: null` without any
    // explicit primary password declaration marks the record incomplete (`F1140`/`F1144`/`F1146`),
    // even if a fallback `fieldType: "P"` backup field populated `password`.
    if cat_uuid == "005" && !cat_005_explicit_top_password && !read.explicit_empty_password && read.declared_password.is_none() {
        read.damaged = true;
    }
    if cat_uuid == "114"
        && dev_meta.ssh_private_key.trim().is_empty()
        && dev_meta.ssh_public_key.trim().is_empty()
    {
        read.damaged = true;
    }

    // Extract all valid unique domains from `overview.url` + `overview.urls[]`
    let (domains, damaged_scope) = read_item_urls(
        &raw_urls,
        host_urls,
        item_kind,
        &mut ungrouped_fields,
        &mut read.notices,
    );
    let primary_domain = domains
        .first()
        .cloned()
        .unwrap_or_else(|| shown_host(first_split_1password_url(&raw_urls)));
    // If Password category has a URL + password, keep as login; otherwise secureNote
    if cat_uuid == "005" && !primary_domain.is_empty() {
        item_kind = "login";
    }
    if item_kind == "secureNote" && dev_meta.note_format.is_empty() {
        dev_meta.note_format = "text".to_string();
    }
    sections.insert(0, MigratedFieldSection { name: String::new(), fields: ungrouped_fields });
    read.finish(MigratedVaultItem {
        source_id,
        source_vault: vault_name.to_string(),
        source_category: source_category.to_string(),
        item_kind: item_kind.to_string(),
        title,
        domains: if item_kind == "server" || item_kind == "database" {
            Vec::new()
        } else {
            domains
        },
        username,
        password,
        totp_secret,
        notes,
        is_favorite: fav_index > 0,
        dev_meta,
        sections,
        passkeys: Vec::new(),
        source_had_passkeys: false,
        has_damaged_credentials: damaged_scope,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
    }, server_endpoints, &raw_urls, &primary_domain, totp_primary_label, warnings)
}

fn map_1pux_category(cat_uuid: &str) -> (&'static str, &'static str) {
    match cat_uuid {
        "001" => ("Login", "login"),
        "112" => ("API Credential", "apiCredential"),
        "110" => ("Server", "server"),
        "114" => ("SSH Key", "server"),
        "102" => ("Database", "database"),
        "003" => ("Secure Note", "secureNote"),
        "005" => ("Password", "secureNote"),
        "100" => ("Software License", "secureNote"),
        "002" => ("Credit Card", "secureNote"),
        "004" => ("Identity", "secureNote"),
        "109" => ("Wireless Router", "server"),
        "111" => ("Email Account", "login"),
        _ => ("Other", "secureNote"),
    }
}

/// Keep the original type until routing. Ordinary fields can use the exact
/// spelling of an integer or boolean, but SSH keys require source text.
enum SourceScalar<'a> {
    Text(&'a str),
    Converted(String),
}

impl<'a> SourceScalar<'a> {
    fn from_json(value: &'a JsonValue) -> Option<Self> {
        match value {
            JsonValue::String(s) => Some(Self::Text(s)),
            other => other.exact_scalar_string().map(Self::Converted),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Text(s) => s,
            Self::Converted(s) => s,
        }
    }
}

// Selection and omission reporting share the archive's scalar type mapping.
const ARCHIVE_SCALARS: &[(&str, &str)] = &[
    ("concealed", "password"), ("string", "text"), ("url", "url"),
    ("email", "email"), ("phone", "tel"), ("creditCardNumber", "password"), ("menu", "text"),
];

fn archive_candidate<'a>(key: &str, value: &'a JsonValue) -> Option<&'a JsonValue> {
    match (key, value) {
        ("email", JsonValue::Object(email)) => email.get("email_address"),
        _ => Some(value),
    }
}

fn omitted_archive_credential(credential_slot: bool, key: &str, value: &JsonValue) -> bool {
    !is_empty_json_value(value) && (credential_slot || matches!(key, "sshKey" | "totp")
        || ARCHIVE_SCALARS.contains(&(key, "password")))
}

fn extract_1pux_scalar_value<'a>(
    value: &'a JsonValue,
    read: &mut ItemRead,
) -> (&'static str, SourceScalar<'a>, Option<&'static str>) {
    // Read all known scalar slots before routing. A field identified later by its
    // ID or label can carry a password even if its declared type is "string".
    let mut first = None;
    for &(name, field_type) in ARCHIVE_SCALARS {
        let raw = value.get(name).and_then(|v| archive_candidate(name, v));
        if let Some(text) = read.text(raw) {
            first.get_or_insert((field_type, text, name));
        }
    }
    if let Some((kind, text, name)) = first {
        return (kind, SourceScalar::Text(text), Some(name));
    }
    for key in ["date", "monthYear"] {
        if let Some(JsonValue::Int(n)) = value.get(key) {
            return ("text", SourceScalar::Converted(n.to_string()), Some(key));
        }
    }
    // A supplied union has to select a readable variant. Even a deliberate
    // blank comes through a typed string above. An empty object cannot do so.
    read.damaged = true;
    ("text", SourceScalar::Text(""), None)
}

/// Preserves recoverable values from all remaining non-null variants of a conflicting
/// multi-variant 1PUX tagged union (`F1164`) as protected `"password"` fields so `skip`
/// and `keep_both` never silently drop readable password candidates.
fn preserve_extra_1pux_union_variants(
    val_obj: &JsonValue,
    read: &mut ItemRead,
    handled_key: Option<&str>,
    flabel: &str,
    fid: &str,
    credential_slot: bool,
    mapped_fields: &mut Vec<MigratedExtraField>,
) {
    let Some(map) = val_obj.as_object() else {
        return;
    };
    let base_label = if flabel.is_empty() {
        if fid.is_empty() { "Field" } else { fid }
    } else {
        flabel
    };
    // Cap the repeated label prefix to <= 128 chars so a large field title paired with
    // thousands of union members never causes multiplicative memory blowup (`F1169`).
    // If truncated and at least one derived field is emitted, preserve the full title once.
    let short_base = truncate_warn_label(base_label);
    let start = mapped_fields.len();
    for (key, val) in map {
        if matches!(val, JsonValue::Null) || handled_key == Some(key.as_str()) {
            continue;
        }
        let Some(val) = archive_candidate(key, val) else { continue };
        let before = mapped_fields.len();
        if key == "sshKey" {
            if let Some(ssh_obj) = val.as_object() {
                if let Some(priv_key) = read.ssh_private_key(ssh_obj.get("privateKey"), None) {
                    mapped_fields.push(MigratedExtraField {
                        field_type: "password".to_string(),
                        label: format!("{short_base} ({key})"),
                        value: priv_key.to_string(),
                        region: String::new(),
                        postal: String::new(),
                        ..Default::default()
                    });
                }
                if let Some(meta) = read.object(ssh_obj.get("metadata")) {
                    if let Some(pub_key) = read.text(meta.get("publicKey")).filter(|s| !s.trim().is_empty()) {
                        mapped_fields.push(MigratedExtraField {
                            field_type: "text".to_string(),
                            label: "SSH Public Key".to_string(),
                            value: pub_key.to_string(),
                            region: String::new(),
                            postal: String::new(),
                            ..Default::default()
                        });
                    }
                    if let Some(fp) = read.text(meta.get("fingerprint")).filter(|s| !s.trim().is_empty()) {
                        mapped_fields.push(MigratedExtraField {
                            field_type: "text".to_string(),
                            label: "SSH Fingerprint".to_string(),
                            value: fp.to_string(),
                            region: String::new(),
                            postal: String::new(),
                            ..Default::default()
                        });
                    }
                }
            }
        } else if key == "address" {
            if val.as_object().is_some() {
                for (part, text) in read.address_parts(val, credential_slot) {
                    if !text.is_empty() {
                        mapped_fields.push(MigratedExtraField {
                            field_type: "password".to_string(),
                            label: format!("{short_base} ({key}.{part})"),
                            value: text.to_string(),
                            region: String::new(),
                            postal: String::new(),
                            ..Default::default()
                        });
                    }
                }
                // address_parts already accounts for each component.
                continue;
            }
        } else if let Some(scalar) = SourceScalar::from_json(val) {
            let s = scalar.as_str();
            if !s.is_empty() {
                mapped_fields.push(MigratedExtraField {
                    field_type: "password".to_string(),
                    label: format!("{short_base} ({key})"),
                    value: s.to_string(),
                    region: String::new(),
                    postal: String::new(),
                    ..Default::default()
                });
            }
        }
        // Apply the field role to every variant after attempting recovery.
        // A sibling's saved value says nothing about this candidate.
        if mapped_fields.len() == before && omitted_archive_credential(credential_slot, key, val) {
            read.unreadable_credential = true;
        }
    }
    if mapped_fields.len() != start && short_base != base_label {
        mapped_fields.push(MigratedExtraField {
            field_type: "text".to_string(),
            label: "Field Label".to_string(),
            value: base_label.to_string(),
            region: String::new(),
            postal: String::new(),
            ..Default::default()
        });
    }
}

enum StructuredFieldAction {
    Consumed,
    Fallback(String),
    Protected(String),
    ProtectedPrimaryUsername(String),
    RetainedField(String, crate::RetainedFieldRole),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum StructuredSlot {
    Password,
    AuxiliarySecret,
    PrivateKey,
    Username,
    Provider,
    Endpoint,
    Expires,
    Scope,
    JumpHost,
    Host,
    Port,
    PublicKey,
    Engine,
    Database,
    Ssl,
}

// A recognized alias can fill a missing primary, but token and passphrase
// fields often accompany the template's main credential.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum FieldSource { Label, Alias, Id }

fn has_declared_purpose(field: &JsonValue) -> bool {
    field.get_str("purpose").is_some_and(|p|
        ["USERNAME", "PASSWORD", "NOTES"].iter().any(|name| p.eq_ignore_ascii_case(name)))
}

fn typed_ssh_key_source(
    item_kind: &str,
    fid: &str,
    label_low: &str,
    has_primary_purpose: bool,
) -> Option<FieldSource> {
    if item_kind != "server"
        || has_primary_purpose
        || primary_id_rejects_special_type(item_kind, fid, label_low, "sshKey")
    {
        return None;
    }
    match structured_slot(item_kind, fid, label_low) {
        Some((StructuredSlot::PrivateKey, FieldSource::Id)) => Some(FieldSource::Id),
        Some((StructuredSlot::AuxiliarySecret | StructuredSlot::JumpHost, _)) => None,
        _ if refers_to_jump_host(label_low)
            || label_low.contains("bastion")
            || refers_to_jump_host(fid)
            || fid.contains("bastion") =>
        {
            None
        }
        _ => Some(FieldSource::Alias),
    }
}

/// A name inferred from a label must never take a slot explicitly supplied
/// elsewhere in the item. Inspect all sections before assigning any values.
/// Protected accounts and template connection parameters retain their
/// roles even when no display field can be populated.
fn declared_slots<'a>(
    kind: &str,
    fields: impl Iterator<Item = &'a JsonValue>,
    cli: bool,
    endpoints: &mut ServerHostEndpoints,
) -> BTreeMap<StructuredSlot, FieldSource> {
    let mut slots = BTreeMap::new();
    let mut parameters = Vec::new();
    let mut first_priv_id_has_pub: Option<bool> = None;
    let mut first_priv_alias_has_pub: Option<bool> = None;
    for field in fields {
        if cli {
            let ty = field.get_str("type").unwrap_or("");
            if ty.eq_ignore_ascii_case("SSHKEY") {
                // CLI `SSHKEY` may store the key exclusively in `ssh_formats.openssh.private_key`
                // without a top-level `value`; pre-scan before `field.get("value")` (`F1180`).
                let fid = field.get_str("id").unwrap_or("").to_ascii_lowercase();
                let label = field.get_str("label").unwrap_or("").trim().to_ascii_lowercase();
                if let Some(source) =
                    typed_ssh_key_source(kind, &fid, &label, has_declared_purpose(field))
                {
                    let mut probe = ItemRead::default();
                    let raw_val = probe.text(field.get("value"));
                    let openssh_priv = probe
                        .object(field.get("ssh_formats"))
                        .and_then(|s| probe.object(s.get("openssh")))
                        .and_then(|o| o.get("private_key"));
                    if probe.ssh_private_key(openssh_priv, raw_val).is_some() {
                        let best = slots.entry(StructuredSlot::PrivateKey).or_insert(source);
                        *best = source.max(*best);
                    }
                }
                continue;
            }
        }
        let Some(value) = field.get("value") else { continue };
        if cli {
            let ty = field.get_str("type").unwrap_or("");
            if ty.eq_ignore_ascii_case("OTP") || ty.eq_ignore_ascii_case("ADDRESS") {
                continue;
            }
            if field
                .get_str("purpose")
                .is_some_and(|p| p.eq_ignore_ascii_case("PASSWORD"))
            {
                if matches!(
                    value,
                    JsonValue::String(_) | JsonValue::Int(_) | JsonValue::Bool(_)
                ) {
                    slots.insert(StructuredSlot::Password, FieldSource::Id);
                }
                continue;
            }
            if has_declared_purpose(field) {
                continue;
            }
        } else {
            let mut probe = ItemRead::default();
            let Some((val_obj, _)) = probe.field_value(Some(value)) else { continue };
            let selected = probe.archive_variant(val_obj);
            if matches!(selected, ArchiveVariant::Totp(_) | ArchiveVariant::Address(_)) {
                continue;
            }
            if let ArchiveVariant::SshKey(ssh_obj) = selected {
                let fid = field.get_str("id").unwrap_or("").to_ascii_lowercase();
                let label = field.get_str("title").unwrap_or("").trim().to_ascii_lowercase();
                if let Some(source) = typed_ssh_key_source(kind, &fid, &label, false)
                    && probe.ssh_private_key(ssh_obj.get("privateKey"), None).is_some()
                {
                    let best = slots.entry(StructuredSlot::PrivateKey).or_insert(source);
                    *best = source.max(*best);
                    let has_pub = probe
                        .object(ssh_obj.get("metadata"))
                        .and_then(|meta| probe.text(meta.get("publicKey")))
                        .is_some_and(|s| !s.trim().is_empty());
                    match source {
                        FieldSource::Id => {
                            first_priv_id_has_pub.get_or_insert(has_pub);
                        }
                        FieldSource::Alias => {
                            first_priv_alias_has_pub.get_or_insert(has_pub);
                        }
                        FieldSource::Label => {}
                    }
                }
                continue;
            }
        }
        let Some(id) = field.get_str("id") else { continue };
        let label = field
            .get_str(if cli { "label" } else { "title" })
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let Some((slot, source)) = structured_slot(kind, &id.to_ascii_lowercase(), &label) else {
            continue;
        };
        if source == FieldSource::Label {
            continue;
        }
        let is_explicit_password_id =
            slot == StructuredSlot::Password && source == FieldSource::Id;
        let (concealed, scalar) = if cli {
            match value {
                JsonValue::String(s)
                    if (!s.is_empty() || is_explicit_password_id)
                        && (!matches!(
                            slot,
                            StructuredSlot::PrivateKey | StructuredSlot::PublicKey | StructuredSlot::Username
                        ) || !s.trim().is_empty()) => {}
                JsonValue::Int(_) | JsonValue::Bool(_)
                    if !matches!(slot, StructuredSlot::PrivateKey | StructuredSlot::PublicKey) => {}
                _ => continue,
            }
            let ty = field.get_str("type").unwrap_or("");
            let is_protected_url = ty.eq_ignore_ascii_case("URL")
                && !matches!(
                    slot,
                    StructuredSlot::Host | StructuredSlot::Endpoint | StructuredSlot::JumpHost
                )
                && value.as_str().is_some_and(onepassword_url_has_embedded_userinfo);
            let Some(scalar) = SourceScalar::from_json(value) else { continue };
            (ty.eq_ignore_ascii_case("CONCEALED") || is_protected_url, scalar)
        } else {
            // A damaged union can still supply a scalar. Only the selected
            // value participates, never a preserved backup variant.
            let (ty, scalar, selected) = extract_1pux_scalar_value(value, &mut ItemRead::default());
            if selected.is_none() { continue; }
            let explicit_empty_password =
                is_explicit_password_id && matches!(scalar, SourceScalar::Text(""));
            if (scalar.as_str().is_empty() && !explicit_empty_password)
                || (slot == StructuredSlot::Username && scalar.as_str().trim().is_empty())
                || (matches!(slot, StructuredSlot::PrivateKey | StructuredSlot::PublicKey)
                    && !matches!(scalar, SourceScalar::Text(s) if !s.trim().is_empty()))
            {
                continue;
            }
            let is_protected_url = ty == "url"
                && !matches!(
                    slot,
                    StructuredSlot::Host | StructuredSlot::Endpoint | StructuredSlot::JumpHost
                )
                && onepassword_url_has_embedded_userinfo(scalar.as_str());
            (ty == "password" || is_protected_url, scalar)
        };
        let parameter = slot.parameter(kind);
        if !slot.declares_value(kind, scalar.as_str()) {
            continue;
        }
        if concealed && source == FieldSource::Id && let Some(parameter) = parameter {
            parameters.push((parameter, scalar));
        }
        // A declared hidden account or host still reserves its identity.
        // A lower-priority field cannot replace it with a visible value.
        if !concealed || slot.is_secret() || matches!(slot, StructuredSlot::Username | StructuredSlot::Host)
            || parameter.is_some()
        {
            if !cli && slot == StructuredSlot::PrivateKey && source == FieldSource::Id {
                first_priv_id_has_pub.get_or_insert(false);
            }
            let best = slots.entry(slot).or_insert(source);
            *best = source.max(*best);
        }
    }
    if !cli {
        // Reserve `PublicKey` at `Alias` priority if and only if the primary private key
        // that `convert_1pux_item` will actually select is a `value.sshKey` carrying a
        // non-blank paired `metadata.publicKey` (`F1202`).
        let selected_priv_supplies_pub = match slots.get(&StructuredSlot::PrivateKey) {
            Some(FieldSource::Id) => first_priv_id_has_pub == Some(true),
            Some(FieldSource::Alias) => first_priv_alias_has_pub == Some(true),
            _ => false,
        };
        if selected_priv_supplies_pub {
            let pub_best = slots
                .entry(StructuredSlot::PublicKey)
                .or_insert(FieldSource::Alias);
            *pub_best = FieldSource::Alias.max(*pub_best);
        }
    }
    // Compare protected candidates before the first field is assigned.
    // A separate visible setting still takes precedence over a fallback
    // secret, independent of their order. Labels cannot replace IDs.
    let mut settings = super::database::ConnectionSettings::default();
    for (parameter, scalar) in &parameters {
        settings.include(*parameter, scalar.as_str());
    }
    endpoints.conflicting_settings = !settings.unambiguous();
    slots
}

impl StructuredSlot {
    // The priority scan and the field writer must agree on occupancy.
    // Passwords can explicitly be empty, and a database name is literal.
    fn declares_value(self, kind: &str, value: &str) -> bool {
        self.is_secret() || self.parameter(kind).unwrap_or(crate::ConnectionField::Optional).has_value(value)
    }

    fn parameter(self, kind: &str) -> Option<crate::ConnectionField> {
        use crate::ConnectionField;
        match (kind, self) {
            ("server", Self::Port) => Some(ConnectionField::ServerPort),
            ("database", Self::Port) => Some(ConnectionField::DatabasePort),
            ("database", Self::Database) => Some(ConnectionField::Name),
            ("database", Self::Engine) => Some(ConnectionField::Engine),
            _ => None,
        }
    }

    fn is_secret(self) -> bool {
        matches!(self, Self::Password | Self::PrivateKey | Self::AuxiliarySecret)
    }
}

/// An explicit primary credential or identity template ID must not be silently consumed by an
/// incompatible typed value union (`totp`, `sshKey`, `address`) without marking the source item
/// damaged (`F1103`/`F1245`).
fn conflict_address_sanitizer(
    item_kind: &str,
    fid: &str,
    flabel_low: &str,
) -> Option<fn(&str, &mut Vec<String>) -> String> {
    match structured_slot(item_kind, fid, flabel_low) {
        Some((StructuredSlot::Host, _)) => Some(shown_location),
        Some((StructuredSlot::JumpHost, _)) => Some(shown_jump_host),
        Some((StructuredSlot::Endpoint, _)) => Some(shown_endpoint),
        _ => None,
    }
}

fn primary_id_rejects_special_type(
    item_kind: &str,
    fid: &str,
    flabel_low: &str,
    special_kind: &str,
) -> bool {
    match structured_slot(item_kind, fid, flabel_low) {
        Some((
            StructuredSlot::Password
            | StructuredSlot::Username
            | StructuredSlot::PublicKey
            | StructuredSlot::Host
            | StructuredSlot::Port
            | StructuredSlot::Database
            | StructuredSlot::Engine
            | StructuredSlot::JumpHost
            | StructuredSlot::Endpoint,
            FieldSource::Id,
        )) => true,
        Some((StructuredSlot::PrivateKey, FieldSource::Id)) => special_kind != "sshKey",
        _ => false,
    }
}

/// Classify once. IDs belong to the source category and have priority over
/// user-editable titles, even if a title contains a different field's name.
fn structured_slot(kind: &str, id: &str, label: &str) -> Option<(StructuredSlot, FieldSource)> {
    use StructuredSlot::*;
    let slot = match (kind, id) {
        ("apiCredential", "credential" | "password") => Password,
        ("apiCredential", "username" | "access_key" | "access_key_id" | "ak") => Username,
        ("apiCredential", "type" | "provider" | "service") => Provider,
        ("apiCredential", "hostname" | "endpoint" | "region" | "url") => Endpoint,
        ("apiCredential", "expires" | "valid_from" | "expiry") => Expires,
        ("apiCredential", "filename" | "scope" | "permissions") => Scope,
        ("server" | "database", "username" | "user") => Username,
        ("server" | "database", "password") => Password,
        ("server" | "database", "hostname" | "server" | "host") | ("server", "url" | "ip") => Host,
        ("server" | "database", "port") => Port,
        ("server", "private_key" | "private key") => PrivateKey,
        ("server", "public_key" | "public key") => PublicKey,
        ("server", "jumphost" | "jump_host" | "bastion" | "bastion_host") => JumpHost,
        ("database", "database_type" | "type" | "engine") => Engine,
        ("database", "database" | "sid" | "dbname") => Database,
        ("database", "ssl") => Ssl,

        // A template ID is definitive. For aliases and custom IDs, first
        // respect an explicit qualifier identifying an auxiliary credential.
        _ if is_auxiliary_secret(kind, label) => return Some((AuxiliarySecret, FieldSource::Label)),
        ("apiCredential", "secret" | "token" | "api_key") | ("server", "passphrase") =>
            return Some((Password, FieldSource::Alias)),
        _ => return inferred_slot(kind, label).map(|slot| (slot, FieldSource::Label)),
    };
    Some((slot, FieldSource::Id))
}

fn is_credential_slot(kind: &str, id: &str, label: &str) -> bool {
    structured_slot(kind, id, label).is_some_and(|(slot, _)| slot == StructuredSlot::Username || slot.is_secret())
}

fn is_auxiliary_secret(kind: &str, label: &str) -> bool {
    match kind {
        "server" => (refers_to_jump_host(label) || label.contains("bastion"))
            && ["password", "passphrase", "private key", "密码", "口令", "私钥"]
                .iter().any(|name| label.contains(name)),
        "apiCredential" => label.contains("refresh") && label.contains("token"),
        _ => false,
    }
}

fn inferred_slot(kind: &str, label: &str) -> Option<StructuredSlot> {
    use StructuredSlot::*;
    Some(match kind {
        "apiCredential" if label.contains("credential") || label.contains("secret") || label.contains("token") => Password,
        "apiCredential" if label.contains("access key") || label == "username" => Username,
        "apiCredential" if label == "type" || label.contains("provider") => Provider,
        "apiCredential" if label.contains("hostname") || label.contains("endpoint") || label.contains("region") => Endpoint,
        "apiCredential" if label.contains("expir") => Expires,
        "apiCredential" if label.contains("scope") => Scope,
        "server" | "database" if label == "password" => Password,
        "server" if label.contains("passphrase") => Password,
        "server" if label.contains("private key") => PrivateKey,
        "server" if is_jump_host_label(label) => JumpHost,
        "server" if refers_to_jump_host(label) || label.contains("bastion") => return None,
        "server" if label == "url" || label.contains("host") => Host,
        "server" if label.contains("public key") => PublicKey,
        "database" if label == "type" => Engine,
        "database" if refers_to_jump_host(label) || label.contains("bastion") => return None,
        "database" if label == "server" || label.contains("host") => Host,
        "database" if label == "database" => Database,
        "database" if label.contains("ssl") => Ssl,
        "server" | "database" if label == "port" => Port,
        "server" | "database" if label == "username" => Username,
        _ => return None,
    })
}

fn refers_to_jump_host(label: &str) -> bool {
    (label.contains("jump") && label.contains("host"))
        || label.contains("bastion")
        || label.contains("跳板")
}

fn strip_jump_host_format_hints(label: &str) -> String {
    let mut cleaned = label.to_string();
    // Remove address syntax placeholders such as `user@`, `username@`, `[user@]`, `:port`,
    // `[:port]`, `用户@`, `:端口`, `：端口` so format hints like `Jump Host URL (user@host:port)`
    // are not mistaken for standalone username or port fields (`F1258`).
    for pat in [
        "username@", "user@", "username]@", "user]@",
        ":port", "[:port", "：[port", "：port",
        "用户@", "账号@", "用户]@", "账号]@",
        ":端口", "[:端口", "：端口", "：【端口",
    ] {
        if cleaned.contains(pat) {
            cleaned = cleaned.replace(pat, "");
        }
    }
    cleaned
}

fn is_jump_host_label(label: &str) -> bool {
    if !refers_to_jump_host(label) {
        return false;
    }
    if [
        "password", "passphrase", "secret", "token", "key", "note", "comment",
        "密码", "口令", "密钥", "私钥", "备注",
    ]
    .iter()
    .any(|part| label.contains(part))
    {
        return false;
    }
    let aux_parts = ["user", "port", "用户", "账号", "端口"];
    let stripped = strip_jump_host_format_hints(label);
    if !aux_parts.iter().any(|part| stripped.contains(part)) {
        return true;
    }
    // If the label explicitly names a jump-host URL/address before parenthetical hints
    // (e.g. `Jump Host URL (with port)`), keep routing it to `JumpHost` (`F1258`).
    let head = label
        .split(['(', '（', '[', '【'])
        .next()
        .unwrap_or(label);
    let head_names_address = ["url", "uri", "address", "addr", "endpoint", "地址"]
        .iter()
        .any(|noun| head.contains(noun));
    head_names_address && !aux_parts.iter().any(|part| head.contains(part))
}

/// Secret slots accept concealed and ordinary values. Other slots receive
/// only non-concealed values, with host formatting applied on fallback too.
#[allow(clippy::too_many_arguments)]
fn route_structured_field(
    item_kind: &str,
    fid: &str,
    flabel_low: &str,
    value: &SourceScalar<'_>,
    is_concealed: bool,
    is_url: bool,
    declared: &BTreeMap<StructuredSlot, FieldSource>,
    read: &mut ItemRead,
    username: &mut String,
    password: &mut String,
    dev_meta: &mut MigratedDevMeta,
    host_urls: &mut StructuredUrls,
    server_endpoints: &mut ServerHostEndpoints,
) -> StructuredFieldAction {
    use StructuredSlot::*;
    let val = value.as_str();
    let Some((slot, source)) = structured_slot(item_kind, fid, flabel_low) else {
        return StructuredFieldAction::Fallback(val.to_string());
    };
    let parameter = slot.parameter(item_kind);
    // Protect URL fields carrying embedded userinfo (in any split address) before they can enter
    // ordinary plaintext metadata slots (`F1176`/`F1223`), while preserving Host/Endpoint/JumpHost's
    // dedicated display & `URL Credentials` preservation rules.
    let is_concealed = is_concealed
        || (is_url
            && !matches!(slot, Host | Endpoint | JumpHost)
            && onepassword_url_has_embedded_userinfo(val));
    // Designated fields have already been read. Template IDs also assert
    // primary ownership. Use the same equality as the merge key for accounts
    // and byte-for-byte equality for passwords. Labels may name spare values.
    if slot == Username && source == FieldSource::Label && read.declared_username.is_some() {
        // Designations and CLI purposes can declare an account without a template ID.
        return StructuredFieldAction::Fallback(val.to_string());
    }
    if source == FieldSource::Id {
        match slot {
            Username => {
                read.observe_username(val);
                if is_concealed {
                    if username.is_empty()
                        && !read.emitted_protected_username
                        && !val.trim().is_empty()
                    {
                        read.emitted_protected_username = true;
                        return StructuredFieldAction::ProtectedPrimaryUsername(val.to_string());
                    }
                    return StructuredFieldAction::Protected(val.to_string());
                }
                if !val.trim().is_empty() && !username.is_empty() && username != val.trim() {
                    return StructuredFieldAction::Protected(val.to_string());
                }
            }
            Password => {
                read.observe_password(val);
                if !password.is_empty() && !val.is_empty() && password != val {
                    read.retained_password = true;
                }
            }
            _ => {}
        }
    }
    if matches!(slot, PrivateKey | PublicKey)
        && declared.get(&slot).is_none_or(|best| source >= *best)
        && !matches!(value, SourceScalar::Text(s) if !s.trim().is_empty())
    {
        read.damaged = true;
        read.unreadable_credential |= slot == PrivateKey;
        return StructuredFieldAction::Consumed;
    }
    if !slot.declares_value(item_kind, val) {
        return StructuredFieldAction::Fallback(val.to_string());
    }
    let at_slot_priority = declared.get(&slot).is_none_or(|best| source >= *best);
    let unresolved = if server_endpoints.conflicting_settings && at_slot_priority {
        let syntax = if is_concealed { crate::HostSyntax::OnePassword } else { crate::HostSyntax::Lines };
        match (item_kind, slot) {
            ("server", Host) => Some(crate::ConnectionField::ServerHost(syntax)),
            ("database", Host) => Some(crate::ConnectionField::DatabaseHost(syntax)),
            _ => parameter,
        }.map(|field| crate::RetainedFieldRole::Unresolved(field, 0))
    } else {
        None
    };
    // A second template ID can be a service in its own right. Label
    // matches, even "Backup Host", remain ordinary custom fields.
    let auxiliary_host = slot == Host && source == FieldSource::Id
        && (server_endpoints.retained_host || !dev_meta.host.is_empty());
    if is_concealed && !slot.is_secret() {
        // Only a template ID establishes ownership of a concealed host.
        // A custom label is insufficient both for validation and for binding.
        if slot == Host && source != FieldSource::Id {
            return StructuredFieldAction::Fallback(val.to_string());
        }
        // Every protected jump list keeps its source grammar, even when
        // a different field already owns the visible jump host slot.
        if slot == JumpHost {
            if invalid_jump_list(val) { read.invalid_fields.insert(InputIssue::JumpHost); }
            return StructuredFieldAction::RetainedField(val.to_string(), crate::RetainedFieldRole::OnePasswordJumpList);
        }
        if slot == Host && at_slot_priority {
            let mut discard_urls = Vec::new();
            let (_, bad_host) = shown_1password_host_addrs(val, &mut discard_urls, slot);
            let bad_server_endpoint = slot == Host && item_kind == "server" && {
                let parts = split_1password_urls(val);
                if parts.is_empty() {
                    !val.trim().is_empty()
                } else {
                    parts
                        .into_iter()
                        .any(|part| extract_host_and_port_from_url(part).is_none())
                }
            };
            if bad_host || bad_server_endpoint {
                read.invalid_fields.insert(InputIssue::Host);
            }
        }
        if at_slot_priority && slot == Port && !val.trim().is_empty() && parse_strict_port(val.trim()).is_none() {
            read.invalid_fields.insert(InputIssue::Port);
        }
        if let Some(role) = unresolved {
            return StructuredFieldAction::RetainedField(val.to_string(), role);
        }
        if at_slot_priority && source == FieldSource::Id
            && let Some(parameter) = parameter
        {
            return StructuredFieldAction::RetainedField(val.to_string(), crate::RetainedFieldRole::Parameter(parameter));
        }
        if slot == Host && at_slot_priority {
            server_endpoints.retained_host |= !auxiliary_host;
            let role = match (item_kind, auxiliary_host, val.contains([',', ';'])) {
                ("server", false, false) => crate::RetainedFieldRole::ServerHost,
                ("database", false, false) => crate::RetainedFieldRole::DatabaseHost,
                ("server", false, true) => crate::RetainedFieldRole::OnePasswordServerList,
                ("database", false, true) => crate::RetainedFieldRole::OnePasswordDatabaseList,
                ("server", true, false) => crate::RetainedFieldRole::Server,
                ("database", true, false) => crate::RetainedFieldRole::Database,
                ("server", true, true) => crate::RetainedFieldRole::OnePasswordServerAlternatives,
                ("database", true, true) => crate::RetainedFieldRole::OnePasswordDatabaseAlternatives,
                _ => crate::RetainedFieldRole::None,
            };
            return StructuredFieldAction::RetainedField(val.to_string(), role);
        }
        return StructuredFieldAction::Fallback(val.to_string());
    }
    let target = match slot {
        Password => password,
        AuxiliarySecret => return StructuredFieldAction::Protected(val.to_string()),
        PrivateKey => &mut dev_meta.ssh_private_key,
        Username => username,
        Provider => &mut dev_meta.provider,
        Endpoint => &mut dev_meta.endpoint,
        Expires => &mut dev_meta.expires_at,
        Scope => &mut dev_meta.scope,
        JumpHost => &mut dev_meta.jump_host,
        Host => &mut dev_meta.host,
        Port => &mut dev_meta.port,
        PublicKey => &mut dev_meta.ssh_public_key,
        Engine => &mut dev_meta.db_engine,
        Database => &mut dev_meta.database_name,
        Ssl => &mut dev_meta.ssl_mode,
    };
    let assign = unresolved.is_none() && target.is_empty() && at_slot_priority && !(slot == Host && server_endpoints.retained_host);
    let formatted = match slot {
        Endpoint => shown_1password_addrs(val, &mut host_urls.auxiliary, shown_endpoint),
        JumpHost => {
            let (shown, bad) = shown_1password_host_addrs(val, &mut host_urls.jump_hosts, slot);
            if bad { read.invalid_fields.insert(InputIssue::JumpHost); }
            if assign {
                let mut lines = address_lines(&shown);
                let primary = lines.next().unwrap_or("").to_string();
                for extra in lines {
                    server_endpoints.extra_jump_addrs.push(extra.to_string());
                }
                primary
            } else {
                shown
            }
        }
        Host if item_kind == "server" && assign => {
            let parts = split_1password_urls(val);
            for part in &parts {
                if WholeUrls::says_more(part) || extract_host_and_port_from_url(part).is_none() {
                    host_urls.server_hosts.push((*part).to_string());
                }
            }
            let (parts, databases) = super::database::split_server_addresses(parts.into_iter());
            server_endpoints.database_addrs.extend(databases.into_iter().map(str::to_owned));
            let Some(&primary) = parts.first() else { return StructuredFieldAction::Consumed };
            for &extra in parts.iter().skip(1) {
                if extract_host_and_port_from_url(extra).is_none() {
                    read.invalid_fields.insert(InputIssue::Host);
                }
                server_endpoints.extra_addrs.push(extra.to_string());
            }
            if let Some((host, port_opt)) = extract_host_and_port_from_url(primary) {
                if !represented_by_ssh(primary) {
                    server_endpoints.extra_addrs.push(primary.to_string());
                }
                if let Some(p) = port_opt {
                    server_endpoints.inline_port = Some((p, primary.to_string()));
                }
                host
            } else {
                // Explicit invalid server host/port (e.g. `prod.example:70000`) must mark damaged
                // rather than silently falling back to the default port (`F1218`).
                read.invalid_fields.insert(InputIssue::Host);
                // Keep a literal hostname. Never take a host from a rejected URL.
                if super::urls::split_url_authority(primary).0.is_empty() {
                    shown_host(primary)
                } else {
                    let title = shown_host(primary);
                    server_endpoints.rejected_host_title = (!title.is_empty()).then_some(title);
                    String::new()
                }
            }
        }
        Host => {
            let originals = match item_kind {
                "database" if assign || auxiliary_host => &mut host_urls.database_hosts,
                "server" if auxiliary_host => &mut host_urls.server_hosts,
                _ => &mut host_urls.auxiliary,
            };
            let (shown, bad) = shown_1password_host_addrs(val, originals, slot);
            let bad_server_endpoint = item_kind == "server" && {
                let parts = split_1password_urls(val);
                if parts.is_empty() {
                    !val.trim().is_empty()
                } else {
                    parts
                        .into_iter()
                        .any(|part| extract_host_and_port_from_url(part).is_none())
                }
            };
            if (bad || bad_server_endpoint) && at_slot_priority {
                read.invalid_fields.insert(InputIssue::Host);
            }
            if item_kind == "database" && assign {
                let mut lines = address_lines(&shown);
                let primary = lines.next().unwrap_or("").to_string();
                for extra in lines {
                    server_endpoints.extra_addrs.push(extra.to_string());
                }
                primary
            } else {
                shown
            }
        }
        Port => {
            if at_slot_priority && !val.trim().is_empty() && parse_strict_port(val.trim()).is_none() {
                read.invalid_fields.insert(InputIssue::Port);
            }
            val.to_string()
        }
        Engine if assign => normalize_db_engine(val),
        Username if assign => val.trim().to_string(),
        _ => val.to_string(),
    };
    if let Some(role) = unresolved {
        StructuredFieldAction::RetainedField(formatted, role)
    } else if assign {
        *target = formatted;
        StructuredFieldAction::Consumed
    } else if auxiliary_host {
        // Plain hosts were already split into one sanitized address per line.
        let role = if item_kind == "server" { crate::RetainedFieldRole::Server } else { crate::RetainedFieldRole::Database };
        StructuredFieldAction::RetainedField(formatted, role)
    } else if slot == Port && at_slot_priority && source == FieldSource::Id
        && let Some(parameter) = slot.parameter(item_kind)
    {
        StructuredFieldAction::RetainedField(formatted, crate::RetainedFieldRole::Validated(parameter))
    } else if slot.is_secret() {
        StructuredFieldAction::Protected(formatted)
    } else {
        StructuredFieldAction::Fallback(formatted)
    }
}

fn normalize_db_engine(raw: &str) -> String {
    let value = raw.trim();
    crate::providers::database::engine_name(value).unwrap_or(value).to_string()
}

// ============================================================================
// 2. 1Password Desktop CLI (`op item get --format=json --reveal`) JSON Parser
// ============================================================================

/// Introduces each document of a live `op` CLI read (U+001E, as in RFC 7464). It cannot occur
/// unescaped in a valid JSON document. Check that before framing each command result.
pub const OP_CLI_RECORD_SEPARATOR: char = '\u{1E}';

/// Frame exactly one successful invocation. Once byte streams have been
/// concatenated, an extra raw separator is indistinguishable from a new
/// invocation. JSON escapes remain byte-for-byte intact for the strict parser.
pub fn op_cli_record(raw: &[u8], previous_bytes: usize) -> Result<Vec<u8>, MigrationError> {
    if previous_bytes.saturating_add(raw.len()).saturating_add(2) > crate::zip_inflate::MAX_ARCHIVE_BYTES {
        return Err(MigrationError::InputTooLarge);
    }
    if raw.contains(&(OP_CLI_RECORD_SEPARATOR as u8)) {
        return Err(MigrationError::MalformedJson("op_cli_document_must_be_object".into()));
    }
    let mut record = Vec::with_capacity(raw.len() + 2);
    record.push(OP_CLI_RECORD_SEPARATOR as u8);
    record.extend_from_slice(raw);
    record.push(b'\n');
    Ok(record)
}

/// Reads the documents of a live `op` CLI import exactly as the CLI printed them. A platform
/// that parsed them first and wrote them out again would already have settled what a repeated
/// member means; here each one goes through the same strict reader as an export file, and one
/// document that is refused refuses the whole preview.
fn parse_op_cli_documents(sequence: &str) -> Result<MigrationPreview, MigrationError> {
    let mut documents = Vec::new();
    // The sequence starts with a separator, so the first piece is the nothing in front of it.
    // Every other piece is what one `op item get` printed. An empty one is a read that came
    // back with nothing, and is refused like any other document that is not one object.
    for raw in sequence.split(OP_CLI_RECORD_SEPARATOR).skip(1) {
        if documents.len() >= MAX_MIGRATION_ITEMS {
            return Err(MigrationError::TooManyItems);
        }
        let document = crate::providers::cxf::parse_source_json(raw, "invalid_json_syntax")?;
        if !matches!(document, JsonValue::Object(_)) {
            return Err(MigrationError::MalformedJson("op_cli_document_must_be_object".to_string()));
        }
        documents.push(document);
    }
    parse_op_cli_json(&JsonValue::Array(documents))
}

fn parse_op_cli_json(root: &JsonValue) -> Result<MigrationPreview, MigrationError> {
    let slice: Vec<&JsonValue> = match root {
        JsonValue::Array(arr) => arr.iter().collect(),
        JsonValue::Object(_) => vec![root],
        _ => {
            return Err(MigrationError::MalformedJson(
                "op_cli_json_must_be_array_or_object".to_string(),
            ));
        }
    };

    let mut items = Vec::new();
    let mut skipped = 0usize;
    let mut warnings = Vec::new();

    for raw in slice {
        if items.len() >= MAX_MIGRATION_ITEMS {
            return Err(MigrationError::TooManyItems);
        }
        match convert_op_cli_item(raw, &mut warnings) {
            Some(item) => items.push(item),
            None => skipped += 1,
        }
    }

    let summary = MigrationSummary::for_import(&mut items, skipped, warnings);
    Ok(MigrationPreview {
        provider_id: MigrationSourceId::OnePassword,
        detected_format: "1password_op_cli".to_string(),
        summary,
        items,
    })
}

fn convert_op_cli_item(raw: &JsonValue, warnings: &mut Vec<String>) -> Option<MigratedVaultItem> {
    let source_id = raw.get_str("id").unwrap_or("").to_string();
    let mut read = ItemRead::default();
    let vault = read.object(raw.get("vault"));
    let vault_name = read.text(vault.and_then(|v| v.get("name"))).unwrap_or("1Password").to_string();
    let category = read.text(raw.get("category")).unwrap_or("LOGIN");
    let item_kind = match category.to_ascii_uppercase().as_str() {
        "LOGIN" => "login",
        "API_CREDENTIAL" => "apiCredential",
        "SERVER" | "SSH_KEY" | "WIRELESS_ROUTER" => "server",
        "DATABASE" => "database",
        _ => "secureNote",
    };

    let title = read.text(raw.get("title")).unwrap_or("").trim().to_string();
    let is_favorite = raw.get_bool("favorite").unwrap_or(false);

    let raw_urls = read.urls(raw, "href");
    let mut host_urls = StructuredUrls::default();
    let mut server_endpoints = ServerHostEndpoints::default();

    let mut username = String::new();
    let mut password = String::new();
    let mut totp_secret = String::new();
    let mut totp_primary_label = String::new();
    let mut notes = String::new();
    let mut dev_meta = MigratedDevMeta::default();
    let mut grouped: BTreeMap<String, Vec<MigratedExtraField>> = BTreeMap::new();
    let mut ungrouped: Vec<MigratedExtraField> = Vec::new();

    if let Some(fields) = read.credential_records(raw.get("fields")) {
        // Reserve declared slots before inferring them from ids and labels. Preserve
        // source order within each group, including conflicting declarations.
        let declared = declared_slots(item_kind, fields.iter(), true, &mut server_endpoints);
        let designated = |f: &&JsonValue| has_declared_purpose(f);
        for f in fields.iter().filter(designated).chain(fields.iter().filter(|f| !designated(f))) {
            let purpose = read.text(f.get("purpose")).unwrap_or("").to_ascii_uppercase();
            let ftype = read.text(f.get("type")).unwrap_or("STRING").to_ascii_uppercase();
            let fid = read.text(f.get("id")).unwrap_or("").to_ascii_lowercase();
            let label = read.text(f.get("label")).unwrap_or("").trim().to_string();
            let label_low = label.to_ascii_lowercase();
            // Any field can be routed to a secret by purpose, id or label.
            // A container or rounded number must never become a replacement password.
            let value = if ftype == "SSHKEY" {
                f.get("value") // The key can instead live under ssh_formats.openssh.
            } else {
                read.field_input(
                    f,
                    item_kind,
                    &fid,
                    &label_low,
                    &purpose,
                    category.eq_ignore_ascii_case("SECURE_NOTE"),
                    &declared,
                )
            };
            let scalar_opt = if purpose == "NOTES" || ftype == "SSHKEY" {
                read.text(value).map(SourceScalar::Text)
            } else {
                value.and_then(SourceScalar::from_json)
            };
            if scalar_opt.is_none() && value.is_some_and(|v| !matches!(v, JsonValue::Null)) {
                read.damaged = true;
                // SSHKEY may still supply a valid OpenSSH representation below.
                read.unreadable_credential |= ftype != "SSHKEY" && value.is_some_and(|v| !is_empty_json_value(v)) && (
                    matches!(purpose.as_str(), "PASSWORD" | "USERNAME")
                    || matches!(ftype.as_str(), "OTP" | "CONCEALED")
                    || is_credential_slot(item_kind, &fid, &label_low)
                );
            }
            let has_valid_scalar = scalar_opt.is_some();
            let scalar = scalar_opt.unwrap_or(SourceScalar::Text(""));
            let val = scalar.as_str();
            let section = read.object(f.get("section"));
            let sec_label = read.text(section.and_then(|s| s.get("label")))
                .unwrap_or("")
                .trim()
                .to_string();

            let has_primary_purpose =
                matches!(purpose.as_str(), "USERNAME" | "PASSWORD" | "NOTES");
            let primary_id_slot = match structured_slot(item_kind, &fid, &label_low) {
                Some((slot, FieldSource::Id)) => Some(slot),
                _ => None,
            };
            if ftype == "OTP" {
                let mismatched_primary = has_primary_purpose
                    || primary_id_rejects_special_type(item_kind, &fid, &label_low, "totp");
                read.damaged |= mismatched_primary;
                if !has_valid_scalar {
                    read.damaged = true;
                }
                if mismatched_primary {
                    if !val.is_empty() {
                        let ef = MigratedExtraField {
                            field_type: "password".to_string(),
                            label: if label.is_empty() {
                                if fid.is_empty() { "OTP".to_string() } else { fid }
                            } else {
                                label
                            },
                            value: val.to_string(),
                            region: String::new(),
                            postal: String::new(),
                            ..Default::default()
                        };
                        if sec_label.is_empty() {
                            ungrouped.push(ef);
                        } else {
                            grouped.entry(sec_label).or_default().push(ef);
                        }
                    }
                    continue;
                }
                read.damaged |= ingest_lossless_otp_value(
                    val,
                    &label,
                    &mut totp_secret,
                    &mut totp_primary_label,
                    &mut ungrouped,
                    &mut read.notices,
                );
                continue;
            }
            if ftype == "SSHKEY" {
                let mismatched_primary = has_primary_purpose
                    || primary_id_rejects_special_type(item_kind, &fid, &label_low, "sshKey");
                read.damaged |= mismatched_primary;
                let formats = read.object(f.get("ssh_formats"));
                let openssh = read.object(formats.and_then(|s| s.get("openssh")));
                let key =
                    read.ssh_private_key(openssh.and_then(|o| o.get("private_key")), Some(val));
                if mismatched_primary {
                    let base_label = if label.is_empty() {
                        "SSH Private Key".to_string()
                    } else {
                        label
                    };
                    let mut push_protected = |field_label: String, field_value: String| {
                        let ef = MigratedExtraField {
                            field_type: "password".to_string(),
                            label: field_label,
                            value: field_value,
                            region: String::new(),
                            postal: String::new(),
                            ..Default::default()
                        };
                        if sec_label.is_empty() {
                            ungrouped.push(ef);
                        } else {
                            grouped.entry(sec_label.clone()).or_default().push(ef);
                        }
                    };
                    if let Some(k) = key {
                        push_protected(base_label.clone(), k.to_string());
                    }
                    // Preserve any differing raw `value` (e.g. a password candidate alongside
                    // `ssh_formats.openssh.private_key`) in a second protected field (`F1132`).
                    if !val.is_empty() && key != Some(val) {
                        let raw_label = if key.is_some() {
                            format!("{base_label} (Raw Value)")
                        } else {
                            base_label
                        };
                        push_protected(raw_label, val.to_string());
                    }
                } else if let Some(k) = key {
                    let ssh_source =
                        typed_ssh_key_source(item_kind, &fid, &label_low, has_primary_purpose);
                    let can_take_primary = dev_meta.ssh_private_key.is_empty()
                        && ssh_source.is_some_and(|src| {
                            declared
                                .get(&StructuredSlot::PrivateKey)
                                .is_none_or(|best| src >= *best)
                        });
                    if can_take_primary {
                        dev_meta.ssh_private_key = k.to_string();
                    } else {
                        let ef = MigratedExtraField {
                            field_type: "password".to_string(),
                            label: if label.is_empty() {
                                "SSH Private Key".to_string()
                            } else {
                                label
                            },
                            value: k.to_string(),
                            region: String::new(),
                            postal: String::new(),
                            ..Default::default()
                        };
                        if sec_label.is_empty() {
                            ungrouped.push(ef);
                        } else {
                            grouped.entry(sec_label).or_default().push(ef);
                        }
                    }
                }
                continue;
            }
            if ftype == "ADDRESS"
                && (matches!(purpose.as_str(), "USERNAME" | "PASSWORD")
                    || primary_id_rejects_special_type(item_kind, &fid, &label_low, "address"))
            {
                read.damaged = true;
                if !val.is_empty() {
                    let is_secret_slot = purpose == "PASSWORD"
                        || matches!(
                            structured_slot(item_kind, &fid, &label_low),
                            Some((StructuredSlot::Password | StructuredSlot::PrivateKey, FieldSource::Id))
                        );
                    let address_sanitizer = conflict_address_sanitizer(item_kind, &fid, &label_low);
                    let (field_type, display_val) = if is_secret_slot {
                        ("password", val.to_string())
                    } else if let Some(show_one) = address_sanitizer {
                        // Never write embedded credentials from a conflicting Host/JumpHost/Endpoint+ADDRESS
                        // field into plaintext `address`; preserve the full URL via `host_urls` (`F1247`/`F1266`).
                        ("address", shown_1password_addrs(val, &mut host_urls.auxiliary, show_one))
                    } else {
                        ("address", val.to_string())
                    };
                    if !display_val.is_empty() {
                        let ef = MigratedExtraField {
                            field_type: field_type.to_string(),
                            label: if label.is_empty() { fid } else { label },
                            value: display_val,
                            region: String::new(),
                            postal: String::new(),
                            ..Default::default()
                        };
                        if sec_label.is_empty() {
                            ungrouped.push(ef);
                        } else {
                            grouped.entry(sec_label).or_default().push(ef);
                        }
                    }
                }
                continue;
            }
            if purpose == "USERNAME" {
                if matches!(
                    primary_id_slot,
                    Some(
                        StructuredSlot::Password
                            | StructuredSlot::PrivateKey
                            | StructuredSlot::PublicKey
                            | StructuredSlot::Host
                            | StructuredSlot::Port
                            | StructuredSlot::Database
                            | StructuredSlot::JumpHost
                            | StructuredSlot::Endpoint
                    )
                ) {
                    read.damaged = true;
                    if !val.is_empty() {
                        let ef = MigratedExtraField {
                            field_type: "password".to_string(),
                            label: if label.is_empty() { fid } else { label },
                            value: val.to_string(),
                            region: String::new(),
                            postal: String::new(),
                            ..Default::default()
                        };
                        if sec_label.is_empty() {
                            ungrouped.push(ef);
                        } else {
                            grouped.entry(sec_label).or_default().push(ef);
                        }
                    }
                    continue;
                }
                if !val.is_empty() {
                    let protect_user = ftype == "CONCEALED"
                        || (ftype == "URL" && onepassword_url_has_embedded_userinfo(val));
                    read.designated_username(item_kind, &mut username, val, protect_user, false, &mut ungrouped);
                }
                continue;
            }
            if purpose == "PASSWORD" {
                if matches!(
                    primary_id_slot,
                    Some(
                        StructuredSlot::PrivateKey
                            | StructuredSlot::PublicKey
                            | StructuredSlot::Username
                            | StructuredSlot::Host
                            | StructuredSlot::Port
                            | StructuredSlot::Database
                            | StructuredSlot::JumpHost
                            | StructuredSlot::Endpoint
                    )
                ) {
                    read.damaged = true;
                }
                if has_valid_scalar {
                    read.observe_password(val);
                }
                if !val.is_empty() {
                    read.retained_password |= assign_primary(&mut password, val, "Additional Password", false, &mut ungrouped);
                }
                continue;
            }
            if purpose == "NOTES" {
                let conflicting_secret = ftype == "CONCEALED"
                    || (ftype == "URL" && onepassword_url_has_embedded_userinfo(val))
                    || matches!(
                        primary_id_slot,
                        Some(
                            StructuredSlot::Password
                                | StructuredSlot::PrivateKey
                                | StructuredSlot::PublicKey
                                | StructuredSlot::Username
                                | StructuredSlot::Host
                                | StructuredSlot::Port
                                | StructuredSlot::Database
                                | StructuredSlot::JumpHost
                                | StructuredSlot::Endpoint
                        )
                    );
                if conflicting_secret {
                    read.damaged = true;
                    if !val.is_empty() {
                        let ef = MigratedExtraField {
                            field_type: "password".to_string(),
                            label: if label.is_empty() {
                                if fid.is_empty() { "Notes (Protected)".to_string() } else { fid }
                            } else {
                                label
                            },
                            value: val.to_string(),
                            region: String::new(),
                            postal: String::new(),
                            ..Default::default()
                        };
                        if sec_label.is_empty() {
                            ungrouped.push(ef);
                        } else {
                            grouped.entry(sec_label).or_default().push(ef);
                        }
                    }
                    continue;
                }
                if !val.is_empty() {
                    read.retained_notes |= assign_primary(&mut notes, val, "Additional Notes", false, &mut ungrouped);
                }
                continue;
            }
            if val.is_empty() {
                match structured_slot(item_kind, &fid, &label_low) {
                    Some((
                        slot @ (StructuredSlot::PrivateKey | StructuredSlot::PublicKey),
                        source,
                    )) if declared.get(&slot).is_none_or(|best| source >= *best) => {
                        read.damaged = true;
                    }
                    Some((StructuredSlot::Password, FieldSource::Id)) if has_valid_scalar => {
                        read.observe_password("");
                    }
                    _ => {}
                }
                continue;
            }
            let mut retained_role = crate::RetainedFieldRole::None;
            let (ftype, val, override_label) = match route_structured_field(
                item_kind,
                &fid,
                &label_low,
                &scalar,
                ftype == "CONCEALED",
                ftype == "URL",
                &declared,
                &mut read,
                &mut username,
                &mut password,
                &mut dev_meta,
                &mut host_urls,
                &mut server_endpoints,
            ) {
                StructuredFieldAction::Consumed => continue,
                StructuredFieldAction::Fallback(v) => (ftype.as_str(), v, None),
                StructuredFieldAction::Protected(v) => ("CONCEALED", v, None),
                StructuredFieldAction::RetainedField(v, role) => {
                    retained_role = role;
                    (ftype.as_str(), v, None)
                }
                StructuredFieldAction::ProtectedPrimaryUsername(v) => {
                    ("CONCEALED", v, Some(protected_username_label(item_kind)))
                }
            };

            let kf_type = match ftype {
                "CONCEALED" => "password",
                "URL" if onepassword_url_has_embedded_userinfo(&val) => "password",
                "URL" => "url",
                "EMAIL" => "email",
                "PHONE" => "tel",
                "ADDRESS" => "address",
                _ => "text",
            };
            let ef = MigratedExtraField {
                field_type: kf_type.to_string(),
                label: if let Some(lbl) = override_label {
                    lbl.to_string()
                } else if label.is_empty() {
                    fid
                } else {
                    label
                },
                value: val,
                region: String::new(),
                postal: String::new(),
                is_primary_username: override_label.is_some(),
                retained_role,
            };
            if sec_label.is_empty() {
                ungrouped.push(ef);
            } else {
                grouped.entry(sec_label).or_default().push(ef);
            }
        }
    } else {
        // Complete `op item get` payloads always include a `fields` array (even `[]`).
        // Missing or null fields indicate an incomplete source (`F1158`).
        read.damaged = true;
    }

    if category.eq_ignore_ascii_case("PASSWORD") && !read.explicit_empty_password && read.declared_password.is_none() {
        read.damaged = true;
    }
    if category.eq_ignore_ascii_case("SSH_KEY")
        && dev_meta.ssh_private_key.trim().is_empty()
        && dev_meta.ssh_public_key.trim().is_empty()
    {
        read.damaged = true;
    }

    let (domains, damaged_scope) = read_item_urls(
        &raw_urls,
        host_urls,
        item_kind,
        &mut ungrouped,
        &mut read.notices,
    );
    let primary_domain = domains
        .first()
        .cloned()
        .unwrap_or_else(|| shown_host(first_split_1password_url(&raw_urls)));
    let mut sections = grouped.into_iter().map(|(name, fields)| MigratedFieldSection { name, fields }).collect::<Vec<_>>();
    sections.insert(0, MigratedFieldSection { name: String::new(), fields: ungrouped });
    read.finish(MigratedVaultItem {
        source_id,
        source_vault: vault_name,
        source_category: category.to_string(),
        item_kind: item_kind.to_string(),
        title,
        domains: if item_kind == "server" || item_kind == "database" {
            Vec::new()
        } else {
            domains
        },
        username,
        password,
        totp_secret,
        notes,
        is_favorite,
        dev_meta,
        sections,
        passkeys: Vec::new(),
        source_had_passkeys: false,
        has_damaged_credentials: damaged_scope,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
    }, server_endpoints, &raw_urls, &primary_domain, totp_primary_label, warnings)
}

// ============================================================================
// 3. 1Password `.csv` Export Parser (1Password 8 & 7)
// ============================================================================

fn parse_1password_csv(text: &str) -> Result<MigrationPreview, MigrationError> {
    let csv = ImportCsv::read(text)
        .ok_or_else(|| MigrationError::MalformedCsv("empty_csv".to_string()))?;
    let headers = &csv.names;
    let header_row = &csv.header;

    // Must recognize at least one standard 1Password CSV column
    let has_known_col = headers.iter().any(|h| {
        matches!(
            h.as_str(),
            "title" | "name" | "url" | "website" | "urls" | "username" | "password"
        )
    });
    if !has_known_col {
        return Err(MigrationError::MalformedCsv(
            "unrecognized_csv_header".to_string(),
        ));
    }

    let mut items = Vec::new();
    let mut skipped = 0usize;
    let mut warnings = Vec::new();

    for (row_idx, (row, row_issue)) in csv.rows().enumerate() {
        if items.len() >= MAX_MIGRATION_ITEMS {
            return Err(MigrationError::TooManyItems);
        }
        let mut title = String::new();
        let mut raw_urls: Vec<String> = Vec::new();
        let mut seen_raw_urls: BTreeSet<&str> = BTreeSet::new();
        let mut username = String::new();
        let mut password = String::new();
        let mut raw_passwords: Vec<String> = Vec::new();
        let mut seen_raw_passwords: BTreeSet<&str> = BTreeSet::new();
        let mut totp_secret = String::new();
        let mut raw_otps: Vec<String> = Vec::new();
        let mut notes = String::new();
        let mut raw_type = String::new();
        let mut vault_name = String::new();
        let mut ambiguous_scalar = false;
        let mut is_favorite = false;
        let mut is_archived = false;
        let mut tags = String::new();
        let mut extra_fields: Vec<MigratedExtraField> = Vec::new();

        for (col_idx, raw_val) in row.iter().enumerate() {
            let h = headers.get(col_idx).map(String::as_str).unwrap_or("");
            // Preserve leading/trailing whitespace and whitespace-only passwords losslessly (`F614`)
            // AND prevent duplicate `Password` columns from silently clobbering a real password (`F626`)
            // using O(log C) deduplication (`F847`) while preserving column order!
            if h == "password" {
                if !raw_val.is_empty() && seen_raw_passwords.insert(raw_val.as_str()) {
                    raw_passwords.push(raw_val.to_string());
                }
                continue;
            }
            let val = raw_val.trim();
            if val.is_empty() {
                continue;
            }
            match h {
                "title" | "name" => ambiguous_scalar |= assign_primary(&mut title, val, "Title (Duplicate Column)", false, &mut extra_fields),
                "url" | "website" | "urls" => {
                    for p in split_1password_urls(val) {
                        if seen_raw_urls.insert(p) {
                            raw_urls.push(p.to_string());
                        }
                    }
                }
                "username" | "login" | "email" => {
                    ambiguous_scalar |= assign_primary(&mut username, val, "Username (Duplicate Column)", true, &mut extra_fields);
                }
                name if OTP_HEADERS.contains(&name) => {
                    raw_otps.push(val.to_string());
                }
                "notes" | "notesplain" => ambiguous_scalar |= assign_primary(&mut notes, val, "Notes (Duplicate Column)", false, &mut extra_fields),
                "type" | "category" => ambiguous_scalar |= assign_primary(&mut raw_type, val, "Type (Duplicate Column)", false, &mut extra_fields),
                "vault" => ambiguous_scalar |= assign_primary(&mut vault_name, val, "Vault (Duplicate Column)", false, &mut extra_fields),
                "favorite" => {
                    is_favorite = matches!(val.to_ascii_lowercase().as_str(), "true" | "1" | "yes")
                }
                "archived" => {
                    is_archived = matches!(val.to_ascii_lowercase().as_str(), "true" | "1" | "yes")
                }
                "tags" => tags = val.to_string(),
                other if !other.is_empty() => {
                    let orig_label = header_row
                        .get(col_idx)
                        .map(|s| s.trim().to_string())
                        .unwrap_or_else(|| other.to_string());
                    extra_fields.push(MigratedExtraField {
                        field_type: "text".to_string(),
                        label: orig_label,
                        value: val.to_string(),
                        region: String::new(),
                        postal: String::new(),
                        ..Default::default()
                    });
                }
                _ => {}
            }
        }

        if vault_name.is_empty() {
            vault_name = "1Password CSV".to_string();
        }
        if let Some(issue) = row_issue {
            issue.warn(&(row_idx + 1).to_string(), &mut warnings);
        }
        if !raw_passwords.is_empty() {
            // Prefer the first non-whitespace password as primary (falling back to a sole
            // whitespace-only password when no non-blank password exists, `F614`/`F626`), preserve
            // all additional distinct password cells as concealed custom fields, and warn on
            // duplicate password columns so auto-shred stays blocked!
            let primary_idx = raw_passwords
                .iter()
                .position(|p| !p.trim().is_empty())
                .unwrap_or(0);
            for (idx, pw_val) in raw_passwords.iter().enumerate() {
                if idx == primary_idx {
                    password = pw_val.clone();
                } else {
                    extra_fields.push(MigratedExtraField {
                        field_type: "password".to_string(),
                        label: "Password (Duplicate Column)".to_string(),
                        value: pw_val.clone(),
                        region: String::new(),
                        postal: String::new(),
                        ..Default::default()
                    });
                }
            }
        }
        let mut damaged_otp = false;
        let mut csv_totp_label = String::new();
        let mut notices = super::ItemNotices::default();
        for raw_otp in &raw_otps {
            damaged_otp |= ingest_lossless_otp_value(
                raw_otp,
                "TOTP",
                &mut totp_secret,
                &mut csv_totp_label,
                &mut extra_fields,
                &mut notices,
            );
        }

        if is_archived && title.is_empty() && password.is_empty() && totp_secret.is_empty() && extra_fields.is_empty() {
            skipped += 1;
            continue;
        }

        let (domains, damaged_scope) = read_item_urls(
            &raw_urls,
            StructuredUrls::default(),
            classify_csv_type(&raw_type, "", &password, &notes),
            &mut extra_fields,
            &mut notices,
        );
        let first_url = first_split_1password_url(&raw_urls);
        let domain = domains
            .first()
            .cloned()
            .unwrap_or_else(|| shown_host(first_url));
        let item_kind = classify_csv_type(&raw_type, &domain, &password, &notes);
        let mut dev_meta = MigratedDevMeta::default();
        finalize_item_urls(item_kind, &mut dev_meta, &raw_urls, ServerHostEndpoints::default(),
            &mut extra_fields, &mut []);
        if item_kind == "secureNote" {
            dev_meta.note_format = "text".to_string();
        }

        if !tags.is_empty() {
            if !notes.is_empty() {
                notes.push_str("\n\n");
            }
            notes.push_str("Tags: ");
            notes.push_str(&tags);
        }

        if title.is_empty() {
            title = if let Some(title) = super::urls::site_title(item_kind, &dev_meta.host, &domain, &extra_fields) {
                title
            } else if !username.is_empty() {
                username.clone()
            } else if let Some(category) = super::urls::protected_endpoint_title(item_kind, extra_fields.iter()) {
                category
            } else if !password.is_empty() || !totp_secret.is_empty() || !extra_fields.is_empty() {
                format!("Item {}", row_idx + 1)
            } else {
                skipped += 1;
                continue;
            };
        }

        notices.report(&title, &mut warnings);
        // Use the resolved record title for all repeated columns, even
        // when the source had no title and a site supplied its name.
        if ambiguous_scalar {
            super::warn_retained_values(&title, "duplicate_scalar_column", &mut warnings);
        }
        if raw_passwords.len() > 1 {
            ambiguous_scalar = true;
            super::warn_retained_values(&title, "duplicate_password_column", &mut warnings);
        }
        if !totp_secret.is_empty() {
            extra_fields.insert(
                0,
                MigratedExtraField {
                    field_type: "otp".to_string(),
                    label: "TOTP".to_string(),
                    value: totp_secret.clone(),
                    region: String::new(),
                    postal: String::new(),
                    ..Default::default()
                },
            );
        }

        items.push(MigratedVaultItem {
            source_id: format!("csv-row-{}", row_idx + 1),
            source_vault: vault_name,
            source_category: if raw_type.is_empty() {
                "Login".to_string()
            } else {
                raw_type
            },
            item_kind: item_kind.to_string(),
            title,
            domains: if item_kind == "server" || item_kind == "database" {
                Vec::new()
            } else {
                domains
            },
            username,
            password,
            totp_secret,
            notes,
            is_favorite,
            dev_meta,
            sections: vec![MigratedFieldSection {
                name: String::new(),
                fields: extra_fields,
            }],
            passkeys: Vec::new(),
            source_had_passkeys: false,
            has_damaged_credentials: damaged_scope || row_issue.is_some() || ambiguous_scalar || damaged_otp,
            has_passkey_conflict: false,
            rejected_passkey_checks: Vec::new(),
        });
    }

    let summary = MigrationSummary::for_import(&mut items, skipped, warnings);
    Ok(MigrationPreview {
        provider_id: MigrationSourceId::OnePassword,
        detected_format: "1password_csv".to_string(),
        summary,
        items,
    })
}

fn classify_csv_type(raw_type: &str, domain: &str, password: &str, notes: &str) -> &'static str {
    let low = raw_type.trim().to_ascii_lowercase();
    if low.contains("api") {
        "apiCredential"
    } else if low.contains("server") || low.contains("ssh") {
        "server"
    } else if low.contains("database") || low.contains("db") {
        "database"
    } else if low.contains("note") || low.contains("license") || low.contains("card") {
        "secureNote"
    } else if low.contains("login") || !domain.is_empty() {
        "login"
    } else if password.is_empty() && !notes.is_empty() {
        "secureNote"
    } else {
        "login"
    }
}
