//! Full 1Password Migration Importer supporting ALL 3 official formats:
//! 1. **`.1pux`** (1Password 8 Unencrypted Export ZIP containing `export.data` JSON) —
//!    preserves multi-vault structure, 5 Keyfold item kinds (`login`, `apiCredential`,
//!    `server`, `database`, `secureNote`), SSH keys, TOTP secrets, favorites, and all
//!    custom sections & 8 Keyfold custom field types!
//! 2. **`.csv`** (1Password 8 & 1Password 7 CSV exports) — RFC 4180 multiline quoted parser
//!    with automatic category detection (`Login`, `API Credential`, `Server`, `Database`, `Secure Note`).
//! 3. **1Password Desktop CLI (`op`) live JSON** (`op item get --format=json --reveal` array
//!    or single object) — zero plaintext export file ever hits disk!

use std::collections::BTreeMap;

use crate::csv_parser::parse_csv;
use crate::domain::{extract_domains_lossy, suggest_platform_name};
use crate::json::{JsonValue, parse_json};
use crate::zip_inflate::{extract_zip_entry, looks_like_zip};
use crate::{
    MAX_MIGRATION_ITEMS, MigratedDevMeta, MigratedExtraField, MigratedFieldSection,
    MigratedVaultItem, MigrationError, MigrationPreview, MigrationProviderDescriptor,
    MigrationProviderStatus, MigrationSourceId, MigrationSummary, VaultImporter,
    extract_exact_domain, normalize_totp_secret,
};

#[derive(Debug)]
pub struct OnePasswordImporter;

impl VaultImporter for OnePasswordImporter {
    fn descriptor(&self) -> MigrationProviderDescriptor {
        MigrationProviderDescriptor {
            id: MigrationSourceId::OnePassword,
            display_name: "1Password",
            status: MigrationProviderStatus::Available,
            supported_extensions: &["1pux", "csv", "json"],
            supports_live_cli: true,
            formats_summary: ".1pux (1Password 8) · .csv (1Password 7/8) · Live CLI (op)",
        }
    }

    fn can_handle(&self, filename: &str, bytes: &[u8]) -> bool {
        let lower = filename.to_ascii_lowercase();
        lower.ends_with(".1pux")
            || lower.ends_with(".csv")
            || lower.ends_with(".json")
            || looks_like_zip(bytes)
    }

    fn parse_bytes(&self, filename: &str, bytes: &[u8]) -> Result<MigrationPreview, MigrationError> {
        // 1. `.1pux` ZIP archive (magic PK\x03\x04)
        if looks_like_zip(bytes) {
            let export_bytes = extract_zip_entry(bytes, "export.data")
                .map_err(|e| MigrationError::CorruptedArchive(format!("{e:?}")))?;
            let text = core::str::from_utf8(&export_bytes)
                .map_err(|_| MigrationError::MalformedJson("export_data_invalid_utf8".to_string()))?;
            let root = parse_json(text)
                .ok_or_else(|| MigrationError::MalformedJson("export_data_invalid_json".to_string()))?;
            return parse_1pux_json(&root);
        }

        let text = core::str::from_utf8(bytes)
            .map_err(|_| MigrationError::UnsupportedFormat("invalid_utf8_text".to_string()))?;
        let trimmed = text.trim_start_matches('\u{FEFF}').trim_start();

        // 2. JSON payload: either raw `export.data` JSON or `op` CLI JSON array/object
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            let root = parse_json(trimmed)
                .ok_or_else(|| MigrationError::MalformedJson("invalid_json_syntax".to_string()))?;
            if root.get("accounts").is_some() {
                return parse_1pux_json(&root);
            }
            return parse_op_cli_json(&root);
        }

        // 3. 1Password CSV export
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
            let vault_name = vault
                .get("attrs")
                .and_then(|a| a.get_str("name"))
                .unwrap_or("1Password")
                .to_string();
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
                match convert_1pux_item(raw, &vault_name) {
                    Some(converted) => items.push(converted),
                    None => {
                        skipped += 1;
                        let title = raw
                            .get("overview")
                            .and_then(|o| o.get_str("title"))
                            .unwrap_or("(untitled)");
                        warnings.push(format!("skipped_empty_item:{title}"));
                    }
                }
            }
        }
    }

    let summary = MigrationSummary::from_items(&items, skipped, warnings);
    Ok(MigrationPreview {
        provider_id: MigrationSourceId::OnePassword,
        detected_format: "1password_1pux".to_string(),
        summary,
        items,
    })
}

fn convert_1pux_item(raw: &JsonValue, vault_name: &str) -> Option<MigratedVaultItem> {
    let source_id = raw.get_str("uuid").unwrap_or("").to_string();
    let cat_uuid = raw.get_str("categoryUuid").unwrap_or("001");
    let fav_index = raw.get_i64("favIndex").unwrap_or(0);

    let overview = raw.get("overview");
    let details = raw.get("details");

    let mut title = overview
        .and_then(|o| o.get_str("title"))
        .unwrap_or("")
        .trim()
        .to_string();
    let mut raw_urls: Vec<String> = Vec::new();
    if let Some(u) = overview.and_then(|o| o.get_str("url")).map(str::trim)
        && !u.is_empty()
    {
        raw_urls.push(u.to_string());
    }
    if let Some(urls) = overview.and_then(|o| o.get("urls")).and_then(JsonValue::as_array) {
        for u in urls {
            if let Some(href) = u.get_str("url").map(str::trim)
                && !href.is_empty()
                && !raw_urls.iter().any(|existing| existing == href)
            {
                raw_urls.push(href.to_string());
            }
        }
    }
    let primary_url = raw_urls.first().cloned().unwrap_or_default();

    let (source_category, mut item_kind) = map_1pux_category(cat_uuid);

    let mut username = String::new();
    let mut password = String::new();
    let mut totp_secret = String::new();
    let mut notes = details
        .and_then(|d| d.get_str("notesPlain"))
        .unwrap_or("")
        .to_string();
    let mut dev_meta = MigratedDevMeta::default();
    let mut sections: Vec<MigratedFieldSection> = Vec::new();
    let mut ungrouped_fields: Vec<MigratedExtraField> = Vec::new();

    // 1. Parse `details.loginFields[]`
    if let Some(login_fields) = details
        .and_then(|d| d.get("loginFields"))
        .and_then(JsonValue::as_array)
    {
        for lf in login_fields {
            let val = lf.get_str("value").unwrap_or("");
            if val.is_empty() {
                continue;
            }
            let designation = lf.get_str("designation").unwrap_or("");
            let ftype = lf.get_str("fieldType").unwrap_or("");
            let name = lf.get_str("name").unwrap_or("");
            if designation == "username" && username.is_empty() {
                username = val.to_string();
            } else if (designation == "password" || ftype == "P") && password.is_empty() {
                password = val.to_string();
            } else if !name.is_empty() {
                ungrouped_fields.push(MigratedExtraField {
                    field_type: if ftype == "P" {
                        "password".to_string()
                    } else {
                        "text".to_string()
                    },
                    label: name.to_string(),
                    value: val.to_string(),
                    region: String::new(),
                    postal: String::new(),
                });
            }
        }
    }

    // Also check top-level `details.password` (Password category `005`)
    if password.is_empty()
        && let Some(pw) = details.and_then(|d| d.get_str("password"))
        && !pw.is_empty()
    {
        password = pw.to_string();
    }

    // 2. Parse `details.sections[].fields[]`
    if let Some(raw_sections) = details
        .and_then(|d| d.get("sections"))
        .and_then(JsonValue::as_array)
    {
        for sec in raw_sections {
            let sec_title = sec.get_str("title").unwrap_or("").trim().to_string();
            let Some(fields) = sec.get("fields").and_then(JsonValue::as_array) else {
                continue;
            };
            let mut mapped_fields: Vec<MigratedExtraField> = Vec::new();
            for field in fields {
                let fid = field.get_str("id").unwrap_or("").to_ascii_lowercase();
                let flabel = field.get_str("title").unwrap_or("").trim().to_string();
                let flabel_low = flabel.to_ascii_lowercase();
                let Some(val_obj) = field.get("value") else {
                    continue;
                };

                // Extract typed 1PUX value union
                if let Some(totp_raw) = val_obj.get_str("totp") {
                    if let Some(secret) = normalize_totp_secret(totp_raw) {
                        if totp_secret.is_empty() {
                            totp_secret = secret;
                        } else {
                            mapped_fields.push(MigratedExtraField {
                                field_type: "otp".to_string(),
                                label: if flabel.is_empty() {
                                    "TOTP".to_string()
                                } else {
                                    flabel
                                },
                                value: secret,
                                region: String::new(),
                                postal: String::new(),
                            });
                        }
                    }
                    continue;
                }

                if let Some(ssh_obj) = val_obj.get("sshKey") {
                    if let Some(priv_key) = ssh_obj.get_str("privateKey")
                        && !priv_key.trim().is_empty()
                    {
                        dev_meta.ssh_private_key = priv_key.to_string();
                    }
                    if let Some(meta) = ssh_obj.get("metadata") {
                        if let Some(pub_key) = meta.get_str("publicKey") {
                            dev_meta.ssh_public_key = pub_key.to_string();
                        }
                        if let Some(fp) = meta.get_str("fingerprint")
                            && !fp.is_empty()
                        {
                            mapped_fields.push(MigratedExtraField {
                                field_type: "text".to_string(),
                                label: "SSH Fingerprint".to_string(),
                                value: fp.to_string(),
                                region: String::new(),
                                postal: String::new(),
                            });
                        }
                    }
                    continue;
                }

                if let Some(addr_obj) = val_obj.get("address") {
                    let street = addr_obj.get_str("street").unwrap_or("").trim();
                    let city = addr_obj.get_str("city").unwrap_or("").trim();
                    let state = addr_obj.get_str("state").unwrap_or("").trim();
                    let country = addr_obj.get_str("country").unwrap_or("").trim();
                    let zip = addr_obj.get_str("zip").unwrap_or("").trim();
                    let region = [country, state, city]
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
                                flabel
                            },
                            value: street.to_string(),
                            region,
                            postal: zip.to_string(),
                        });
                    }
                    continue;
                }

                let (kf_type, text_val) = extract_1pux_scalar_value(val_obj);
                if text_val.is_empty() {
                    continue;
                }

                // Route structured developer/infra fields directly into `dev_meta` / `username` / `password`
                if route_structured_field(
                    item_kind,
                    &fid,
                    &flabel_low,
                    &text_val,
                    &mut username,
                    &mut password,
                    &mut dev_meta,
                ) {
                    continue;
                }

                // Detect security questions heuristically
                let final_type = if flabel_low.contains("question")
                    || flabel.contains("安全问题")
                    || flabel.contains("密保")
                {
                    "question"
                } else {
                    kf_type
                };

                mapped_fields.push(MigratedExtraField {
                    field_type: final_type.to_string(),
                    label: if flabel.is_empty() {
                        fid.clone()
                    } else {
                        flabel
                    },
                    value: text_val,
                    region: String::new(),
                    postal: String::new(),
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

    // Extract all valid unique domains from `overview.url` + `overview.urls[]`
    let raw_url_refs: Vec<&str> = raw_urls.iter().map(String::as_str).collect();
    let domains = extract_domains_lossy(&raw_url_refs);
    let primary_domain = domains
        .first()
        .cloned()
        .unwrap_or_else(|| extract_exact_domain(&primary_url));
    // If Password category has a URL + password, keep as login; otherwise secureNote
    if cat_uuid == "005" && !primary_domain.is_empty() {
        item_kind = "login";
    }
    if item_kind == "server" && dev_meta.host.is_empty() && !primary_domain.is_empty() {
        dev_meta.host = primary_domain.clone();
    }
    if item_kind == "server" && dev_meta.port.is_empty() && !dev_meta.host.is_empty() {
        dev_meta.port = "22".to_string();
    }
    if item_kind == "secureNote" && dev_meta.note_format.is_empty() {
        dev_meta.note_format = "text".to_string();
    }
    if title.is_empty() {
        title = if !primary_domain.is_empty() {
            suggest_platform_name(&primary_domain, false, false)
                .unwrap_or_else(|| primary_domain.clone())
        } else if !dev_meta.host.is_empty() {
            dev_meta.host.clone()
        } else if !username.is_empty() {
            username.clone()
        } else {
            return None;
        };
    }

    // Place primary TOTP into ungrouped fields (matching Keyfold's `sections[0]` convention)
    if !totp_secret.is_empty() {
        ungrouped_fields.insert(
            0,
            MigratedExtraField {
                field_type: "otp".to_string(),
                label: "TOTP".to_string(),
                value: totp_secret.clone(),
                region: String::new(),
                postal: String::new(),
            },
        );
    }

    let mut all_sections = Vec::with_capacity(sections.len() + 1);
    all_sections.push(MigratedFieldSection {
        name: String::new(),
        fields: ungrouped_fields,
    });
    all_sections.extend(sections);

    Some(MigratedVaultItem {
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
        sections: all_sections,
    })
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

fn extract_1pux_scalar_value(val_obj: &JsonValue) -> (&'static str, String) {
    if let Some(s) = val_obj.get_str("concealed") {
        return ("password", s.to_string());
    }
    if let Some(s) = val_obj.get_str("string") {
        return ("text", s.to_string());
    }
    if let Some(s) = val_obj.get_str("url") {
        return ("url", s.to_string());
    }
    if let Some(s) = val_obj.get_str("email") {
        return ("email", s.to_string());
    }
    if let Some(s) = val_obj.get_str("phone") {
        return ("tel", s.to_string());
    }
    if let Some(s) = val_obj.get_str("creditCardNumber") {
        return ("password", s.to_string());
    }
    if let Some(s) = val_obj.get_str("menu") {
        return ("text", s.to_string());
    }
    if let Some(n) = val_obj.get("date").and_then(JsonValue::as_i64) {
        return ("text", n.to_string());
    }
    if let Some(n) = val_obj.get("monthYear").and_then(JsonValue::as_i64) {
        return ("text", n.to_string());
    }
    if let Some(e) = val_obj.get("email").and_then(|o| o.get_str("email_address")) {
        return ("email", e.to_string());
    }
    ("text", String::new())
}

fn route_structured_field(
    item_kind: &str,
    fid: &str,
    flabel_low: &str,
    val: &str,
    username: &mut String,
    password: &mut String,
    dev_meta: &mut MigratedDevMeta,
) -> bool {
    let assign_if_empty = |slot: &mut String, v: &str| -> bool {
        if slot.is_empty() {
            *slot = v.to_string();
            true
        } else {
            false
        }
    };
    match item_kind {
        "apiCredential" => {
            if matches!(fid, "username" | "access_key" | "access_key_id" | "ak")
                || flabel_low.contains("access key")
                || flabel_low == "username"
            {
                return assign_if_empty(username, val);
            }
            if matches!(fid, "credential" | "password" | "secret" | "token" | "api_key")
                || flabel_low.contains("credential")
                || flabel_low.contains("secret")
                || flabel_low.contains("token")
            {
                return assign_if_empty(password, val);
            }
            if matches!(fid, "type" | "provider" | "service")
                || flabel_low == "type"
                || flabel_low.contains("provider")
            {
                return assign_if_empty(&mut dev_meta.provider, val);
            }
            if matches!(fid, "hostname" | "endpoint" | "region" | "url")
                || flabel_low.contains("hostname")
                || flabel_low.contains("endpoint")
                || flabel_low.contains("region")
            {
                return assign_if_empty(&mut dev_meta.endpoint, val);
            }
            if matches!(fid, "expires" | "valid_from" | "expiry") || flabel_low.contains("expir") {
                return assign_if_empty(&mut dev_meta.expires_at, val);
            }
            if matches!(fid, "filename" | "scope" | "permissions") || flabel_low.contains("scope") {
                return assign_if_empty(&mut dev_meta.scope, val);
            }
        }
        "server" => {
            if matches!(fid, "url" | "hostname" | "host" | "ip" | "server")
                || flabel_low == "url"
                || flabel_low.contains("host")
            {
                if dev_meta.host.is_empty() {
                    let h = extract_exact_domain(val);
                    dev_meta.host = if h.is_empty() { val.to_string() } else { h };
                    return true;
                }
                return false;
            }
            if fid == "port" || flabel_low == "port" {
                return assign_if_empty(&mut dev_meta.port, val);
            }
            if matches!(fid, "username" | "user") || flabel_low == "username" {
                return assign_if_empty(username, val);
            }
            if matches!(fid, "password" | "passphrase")
                || flabel_low == "password"
                || flabel_low.contains("passphrase")
            {
                return assign_if_empty(password, val);
            }
            if matches!(fid, "private_key" | "private key") || flabel_low.contains("private key") {
                return assign_if_empty(&mut dev_meta.ssh_private_key, val);
            }
            if matches!(fid, "public_key" | "public key") || flabel_low.contains("public key") {
                return assign_if_empty(&mut dev_meta.ssh_public_key, val);
            }
        }
        "database" => {
            if matches!(fid, "database_type" | "type" | "engine") || flabel_low == "type" {
                let eng = normalize_db_engine(val);
                return assign_if_empty(&mut dev_meta.db_engine, &eng);
            }
            if matches!(fid, "hostname" | "server" | "host")
                || flabel_low == "server"
                || flabel_low.contains("host")
            {
                return assign_if_empty(&mut dev_meta.host, val);
            }
            if fid == "port" || flabel_low == "port" {
                return assign_if_empty(&mut dev_meta.port, val);
            }
            if matches!(fid, "database" | "sid" | "dbname") || flabel_low == "database" {
                return assign_if_empty(&mut dev_meta.database_name, val);
            }
            if matches!(fid, "username" | "user") || flabel_low == "username" {
                return assign_if_empty(username, val);
            }
            if fid == "password" || flabel_low == "password" {
                return assign_if_empty(password, val);
            }
            if fid == "ssl" || flabel_low.contains("ssl") {
                return assign_if_empty(&mut dev_meta.ssl_mode, val);
            }
        }
        _ => {}
    }
    false
}

fn normalize_db_engine(raw: &str) -> String {
    let low = raw.trim().to_ascii_lowercase();
    if low.contains("postgres") || low == "pg" {
        "PostgreSQL".to_string()
    } else if low.contains("mysql") || low.contains("mariadb") {
        "MySQL".to_string()
    } else if low.contains("redis") {
        "Redis".to_string()
    } else if low.contains("mongo") {
        "MongoDB".to_string()
    } else if raw.trim().is_empty() {
        "PostgreSQL".to_string()
    } else {
        raw.trim().to_string()
    }
}

// ============================================================================
// 2. 1Password Desktop CLI (`op item get --format=json --reveal`) JSON Parser
// ============================================================================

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
        match convert_op_cli_item(raw) {
            Some(item) => items.push(item),
            None => {
                skipped += 1;
                warnings.push("skipped_empty_op_item".to_string());
            }
        }
    }

    let summary = MigrationSummary::from_items(&items, skipped, warnings);
    Ok(MigrationPreview {
        provider_id: MigrationSourceId::OnePassword,
        detected_format: "1password_op_cli".to_string(),
        summary,
        items,
    })
}

fn convert_op_cli_item(raw: &JsonValue) -> Option<MigratedVaultItem> {
    let source_id = raw.get_str("id").unwrap_or("").to_string();
    let vault_name = raw
        .get("vault")
        .and_then(|v| v.get_str("name"))
        .unwrap_or("1Password")
        .to_string();
    let category = raw.get_str("category").unwrap_or("LOGIN");
    let item_kind = match category.to_ascii_uppercase().as_str() {
        "LOGIN" => "login",
        "API_CREDENTIAL" => "apiCredential",
        "SERVER" | "SSH_KEY" | "WIRELESS_ROUTER" => "server",
        "DATABASE" => "database",
        _ => "secureNote",
    };

    let mut title = raw.get_str("title").unwrap_or("").trim().to_string();
    let is_favorite = raw.get_bool("favorite").unwrap_or(false);

    let mut raw_urls: Vec<String> = Vec::new();
    if let Some(arr) = raw.get("urls").and_then(JsonValue::as_array) {
        if let Some(primary) = arr
            .iter()
            .find(|u| u.get_bool("primary").unwrap_or(false))
            .and_then(|u| u.get_str("href"))
            .map(str::trim)
            && !primary.is_empty()
        {
            raw_urls.push(primary.to_string());
        }
        for u in arr {
            if let Some(href) = u.get_str("href").map(str::trim)
                && !href.is_empty()
                && !raw_urls.iter().any(|existing| existing == href)
            {
                raw_urls.push(href.to_string());
            }
        }
    }
    let primary_url = raw_urls.first().cloned().unwrap_or_default();

    let mut username = String::new();
    let mut password = String::new();
    let mut totp_secret = String::new();
    let mut notes = String::new();
    let mut dev_meta = MigratedDevMeta::default();
    let mut grouped: BTreeMap<String, Vec<MigratedExtraField>> = BTreeMap::new();
    let mut ungrouped: Vec<MigratedExtraField> = Vec::new();

    if let Some(fields) = raw.get("fields").and_then(JsonValue::as_array) {
        for f in fields {
            let purpose = f.get_str("purpose").unwrap_or("").to_ascii_uppercase();
            let ftype = f.get_str("type").unwrap_or("STRING").to_ascii_uppercase();
            let fid = f.get_str("id").unwrap_or("").to_ascii_lowercase();
            let label = f.get_str("label").unwrap_or("").trim().to_string();
            let label_low = label.to_ascii_lowercase();
            let val = f
                .get("value")
                .and_then(JsonValue::as_string_lossy)
                .unwrap_or_default();
            let sec_label = f
                .get("section")
                .and_then(|s| s.get_str("label"))
                .unwrap_or("")
                .trim()
                .to_string();

            if purpose == "USERNAME" && !val.is_empty() {
                username = val;
                continue;
            }
            if purpose == "PASSWORD" && !val.is_empty() {
                password = val;
                continue;
            }
            if purpose == "NOTES" && !val.is_empty() {
                notes = val;
                continue;
            }
            if ftype == "OTP" {
                if let Some(secret) = normalize_totp_secret(&val) {
                    if totp_secret.is_empty() {
                        totp_secret = secret;
                    } else {
                        ungrouped.push(MigratedExtraField {
                            field_type: "otp".to_string(),
                            label: if label.is_empty() {
                                "TOTP".to_string()
                            } else {
                                label
                            },
                            value: secret,
                            region: String::new(),
                            postal: String::new(),
                        });
                    }
                }
                continue;
            }
            if ftype == "SSHKEY" {
                let openssh_priv = f
                    .get("ssh_formats")
                    .and_then(|s| s.get("openssh"))
                    .and_then(|o| o.get_str("private_key"))
                    .unwrap_or(&val);
                if !openssh_priv.trim().is_empty() {
                    dev_meta.ssh_private_key = openssh_priv.to_string();
                }
                continue;
            }
            if val.is_empty() {
                continue;
            }
            if route_structured_field(
                item_kind,
                &fid,
                &label_low,
                &val,
                &mut username,
                &mut password,
                &mut dev_meta,
            ) {
                continue;
            }

            let kf_type = match ftype.as_str() {
                "CONCEALED" => "password",
                "URL" => "url",
                "EMAIL" => "email",
                "PHONE" => "tel",
                "ADDRESS" => "address",
                _ => "text",
            };
            let ef = MigratedExtraField {
                field_type: kf_type.to_string(),
                label: if label.is_empty() { fid } else { label },
                value: val,
                region: String::new(),
                postal: String::new(),
            };
            if sec_label.is_empty() {
                ungrouped.push(ef);
            } else {
                grouped.entry(sec_label).or_default().push(ef);
            }
        }
    }

    let raw_url_refs: Vec<&str> = raw_urls.iter().map(String::as_str).collect();
    let domains = extract_domains_lossy(&raw_url_refs);
    let primary_domain = domains
        .first()
        .cloned()
        .unwrap_or_else(|| extract_exact_domain(&primary_url));
    if item_kind == "server" && dev_meta.host.is_empty() && !primary_domain.is_empty() {
        dev_meta.host = primary_domain.clone();
    }
    if item_kind == "server" && dev_meta.port.is_empty() && !dev_meta.host.is_empty() {
        dev_meta.port = "22".to_string();
    }
    if title.is_empty() {
        title = if !primary_domain.is_empty() {
            suggest_platform_name(&primary_domain, false, false)
                .unwrap_or_else(|| primary_domain.clone())
        } else if !dev_meta.host.is_empty() {
            dev_meta.host.clone()
        } else {
            return None;
        };
    }

    if !totp_secret.is_empty() {
        ungrouped.insert(
            0,
            MigratedExtraField {
                field_type: "otp".to_string(),
                label: "TOTP".to_string(),
                value: totp_secret.clone(),
                region: String::new(),
                postal: String::new(),
            },
        );
    }

    let mut sections = vec![MigratedFieldSection {
        name: String::new(),
        fields: ungrouped,
    }];
    for (name, fields) in grouped {
        sections.push(MigratedFieldSection { name, fields });
    }

    Some(MigratedVaultItem {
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
    })
}

// ============================================================================
// 3. 1Password `.csv` Export Parser (1Password 8 & 7)
// ============================================================================

fn parse_1password_csv(text: &str) -> Result<MigrationPreview, MigrationError> {
    let rows = parse_csv(text);
    let Some(header_row) = rows.first() else {
        return Err(MigrationError::MalformedCsv("empty_csv".to_string()));
    };

    let headers: Vec<String> = header_row
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();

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
    let warnings = Vec::new();

    for (row_idx, row) in rows.iter().skip(1).enumerate() {
        if items.len() >= MAX_MIGRATION_ITEMS {
            return Err(MigrationError::TooManyItems);
        }
        let mut title = String::new();
        let mut raw_urls: Vec<String> = Vec::new();
        let mut username = String::new();
        let mut password = String::new();
        let mut totp_secret = String::new();
        let mut notes = String::new();
        let mut raw_type = String::new();
        let mut vault_name = "1Password CSV".to_string();
        let mut is_favorite = false;
        let mut is_archived = false;
        let mut tags = String::new();
        let mut extra_fields: Vec<MigratedExtraField> = Vec::new();

        for (col_idx, raw_val) in row.iter().enumerate() {
            let val = raw_val.trim();
            if val.is_empty() {
                continue;
            }
            let h = headers.get(col_idx).map(String::as_str).unwrap_or("");
            match h {
                "title" | "name" => title = val.to_string(),
                "url" | "website" | "urls" => {
                    for part in val.split([';', ',', '\n', '\r']) {
                        let p = part.trim();
                        if !p.is_empty() && !raw_urls.iter().any(|u| u == p) {
                            raw_urls.push(p.to_string());
                        }
                    }
                }
                "username" | "login" | "email" => {
                    if username.is_empty() {
                        username = val.to_string();
                    }
                }
                "password" => password = val.to_string(),
                "otpauth" | "one-time password" | "totp" | "otp" => {
                    if let Some(secret) = normalize_totp_secret(val) {
                        totp_secret = secret;
                    }
                }
                "notes" | "notesplain" => notes = val.to_string(),
                "type" | "category" => raw_type = val.to_string(),
                "vault" => vault_name = val.to_string(),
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
                    });
                }
                _ => {}
            }
        }

        if is_archived && title.is_empty() && password.is_empty() {
            skipped += 1;
            continue;
        }

        let raw_url = raw_urls.first().cloned().unwrap_or_default();
        let raw_url_refs: Vec<&str> = raw_urls.iter().map(String::as_str).collect();
        let domains = extract_domains_lossy(&raw_url_refs);
        let domain = domains
            .first()
            .cloned()
            .unwrap_or_else(|| extract_exact_domain(&raw_url));
        let item_kind = classify_csv_type(&raw_type, &domain, &password, &notes);
        let mut dev_meta = MigratedDevMeta::default();
        if item_kind == "server" {
            dev_meta.host = if !domain.is_empty() {
                domain.clone()
            } else {
                raw_url.clone()
            };
            dev_meta.port = "22".to_string();
        } else if item_kind == "database" {
            dev_meta.db_engine = "PostgreSQL".to_string();
            dev_meta.host = if !domain.is_empty() {
                domain.clone()
            } else {
                raw_url.clone()
            };
        } else if item_kind == "secureNote" {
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
            title = if !domain.is_empty() {
                suggest_platform_name(&domain, false, false).unwrap_or_else(|| domain.clone())
            } else if !username.is_empty() {
                username.clone()
            } else {
                skipped += 1;
                continue;
            };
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
        });
    }

    let summary = MigrationSummary::from_items(&items, skipped, warnings);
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
