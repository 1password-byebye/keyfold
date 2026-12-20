//! Apple Passwords `.csv` parser (Safari / macOS / iOS Passwords.app CSV).

use crate::MAX_MIGRATION_ITEMS;
use crate::MigratedDevMeta;
use crate::MigratedExtraField;
use crate::MigratedFieldSection;
use crate::MigratedVaultItem;
use crate::MigrationError;
use crate::MigrationPreview;
use crate::MigrationSourceId;
use crate::MigrationSummary;
use crate::csv_parser::{ImportCsv, OTP_HEADERS};
use crate::domain::suggest_platform_name;
use crate::providers::InputIssue;
use crate::providers::urls::WholeUrls;
use super::limits::{push_bounded_warning, truncate_warn_label};
use super::otp::{fallback_otp_is_damaged, format_totp_value};

const TITLES: &[&str] = &["title", "name"];
const USERS: &[&str] = &["username", "login"];
const NOTES: &[&str] = &["notes", "note"];
const ADDRESSES: &[&str] = &["url", "website"];

/// Apple exports include URL. Website alone is also a common 1Password header.
/// A second Website column alongside URL uses the Apple address-list semantics.
pub(in crate::providers) fn has_apple_csv_header(line: &str) -> bool {
    let Some(csv) = ImportCsv::read(line) else { return false };
    let has = |names: &[&str]| csv.names.iter().any(|name| names.contains(&name.as_str()));
    has(TITLES) && has(&["url"]) && has(USERS) && has(&["password"])
        && csv.names.iter().all(|name| {
            name.is_empty() || name == "password" || [TITLES, ADDRESSES, USERS, NOTES, OTP_HEADERS]
                .iter().any(|group| group.contains(&name.as_str()))
        })
}

pub(super) fn parse_apple_passwords_csv(text: &str) -> Result<MigrationPreview, MigrationError> {
    let csv = ImportCsv::read(text)
        .ok_or_else(|| MigrationError::MalformedCsv("empty_csv".to_string()))?;
    let headers = &csv.names;

    let find_col = |names: &[&str]| -> Option<usize> {
        for name in names {
            if let Some(idx) = headers.iter().position(|h| h == name) {
                return Some(idx);
            }
        }
        None
    };

    // URL and OTP are lists. A second nonempty scalar needs an explicit
    // representation as well, even when the designated column was blank.
    let idx_title = find_col(TITLES);
    let idx_user = find_col(USERS);
    let idx_pass = find_col(&["password"]);
    let idx_notes = find_col(NOTES);

    if idx_title.is_none() && find_col(ADDRESSES).is_none() && idx_user.is_none() && idx_pass.is_none() {
        return Err(MigrationError::MalformedCsv(
            "missing_apple_passwords_headers".to_string(),
        ));
    }
    let get = |row: &[String], idx: Option<usize>| -> String {
        idx.and_then(|i| row.get(i))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    let get_raw = |row: &[String], idx: Option<usize>| -> String {
        idx.and_then(|i| row.get(i)).cloned().unwrap_or_default()
    };

    let mut items = Vec::new();
    let mut skipped = 0usize;
    let mut warnings = Vec::new();

    for (row_idx, (row, row_issue)) in csv.rows().enumerate() {
        if items.len() >= MAX_MIGRATION_ITEMS {
            return Err(MigrationError::TooManyItems);
        }
        // Preserve rows whose ONLY non-empty value is a whitespace-only password (`F525`).
        let row_is_empty = row.iter().enumerate().all(|(col_idx, c)| {
            if headers.get(col_idx).is_some_and(|h| h == "password") {
                c.is_empty()
            } else {
                c.trim().is_empty()
            }
        });
        if row_is_empty {
            continue;
        }
        let mut title = get(row, idx_title);
        let username = get(row, idx_user);
        let password = get_raw(row, idx_pass);
        let notes = get(row, idx_notes);

        // Detect any unconsumed non-empty CSV columns (e.g. extra credential/vault/recovery columns
        // from a misselected CSV format) and emit a shred-blocking warning (`F427`).
        // One bounded label for the row, shared by every warning about it: a long title beside
        // many spare columns must not be copied once for each of them.
        let row_label = if title.is_empty() {
            format!("#{}", row_idx + 1)
        } else {
            truncate_warn_label(&title)
        };
        if let Some(issue) = row_issue {
            issue.warn(&(row_idx + 1).to_string(), &mut warnings);
        }
        let mut extra_scalars = Vec::new();
        let mut additional_password = false;
        let mut additional_scalar = false;
        let mut empty_primary = false;
        let mut addresses = Vec::new();
        let mut otp_cells = Vec::new();
        let scalars = [
            (TITLES, idx_title, title.as_str(), "Title"),
            (USERS, idx_user, username.as_str(), "Username"),
            (NOTES, idx_notes, notes.as_str(), "Notes"),
            (&["password"][..], idx_pass, password.as_str(), "Password"),
        ];
        for (col_idx, cell) in row.iter().enumerate() {
            let name = headers.get(col_idx).map(String::as_str).unwrap_or("");
            let value = if name == "password" { cell.as_str() } else { cell.trim() };
            if value.is_empty() {
                continue;
            }
            if ADDRESSES.contains(&name) {
                addresses.push(value);
                continue;
            }
            if OTP_HEADERS.contains(&name) {
                otp_cells.push(value);
                continue;
            }
            if let Some(&(_, primary, original, label)) = scalars.iter().find(|(names, ..)| names.contains(&name)) {
                if primary == Some(col_idx) {
                    continue;
                }
                if value != original {
                    extra_scalars.push(MigratedExtraField {
                        field_type: "password".to_string(),
                        label: format!("{label} (Duplicate Column)"),
                        value: value.to_string(),
                        region: String::new(),
                        postal: String::new(),
                        ..Default::default()
                    });
                    if name == "password" {
                        additional_password = true;
                    } else if original.is_empty() {
                        empty_primary = true;
                    } else {
                        additional_scalar = true;
                    }
                }
                continue;
            }
            if name.is_empty() {
                // The row reader already reported the unassigned cell.
                continue;
            }
            InputIssue::UnknownCsvColumn.warn(&(row_idx + 1).to_string(), &mut warnings);
            let col_name = name;
            push_bounded_warning(
                &mut warnings,
                format!(
                    "unsupported_credential_skipped:{}:unrecognized_csv_column:{}",
                    row_label,
                    truncate_warn_label(col_name)
                ),
            );
        }
        let mut totp_secret = String::new();
        let mut parsed_otp_fields: Vec<MigratedExtraField> = Vec::new();
        let mut damaged_otp = false;
        let mut notices = crate::providers::ItemNotices::default();
        for raw_otp in otp_cells {
            if let Ok(parsed_list) = keyfold_crypto::parse_otp_inputs_lossless(raw_otp) {
                for parsed in parsed_list {
                    let alg_str = match parsed.algorithm {
                        keyfold_crypto::TotpAlgorithm::Sha1 => "SHA1",
                        keyfold_crypto::TotpAlgorithm::Sha256 => "SHA256",
                    };
                    let issuer = parsed.issuer.as_deref().unwrap_or("");
                    let account = parsed.account.as_deref().unwrap_or("");
                    let val = format_totp_value(
                        parsed.secret.as_str(),
                        alg_str,
                        i64::from(parsed.digits),
                        parsed.period as i64,
                        issuer,
                        account,
                    );
                    let lbl = if !issuer.is_empty() && !account.is_empty() {
                        format!("{issuer} ({account})")
                    } else if !issuer.is_empty() {
                        issuer.to_string()
                    } else if !account.is_empty() {
                        account.to_string()
                    } else {
                        "TOTP".to_string()
                    };
                    if totp_secret.is_empty() {
                        totp_secret = val.clone();
                    }
                    parsed_otp_fields.push(MigratedExtraField {
                        field_type: "otp".to_string(),
                        label: lbl,
                        value: val,
                        region: String::new(),
                        postal: String::new(),
                        ..Default::default()
                    });
                }
            } else {
                let damaged = fallback_otp_is_damaged(raw_otp);
                damaged_otp |= damaged;
                // Keep the complete unsupported cell protected, including mixed
                // multi-entry migration URIs. Other columns remain independent.
                parsed_otp_fields.push(notices.protected_otp("TOTP".into(), raw_otp.to_string(), InputIssue::InvalidOtp));
            }
        }

        let ambiguous_scalar = !extra_scalars.is_empty();
        parsed_otp_fields.extend(extra_scalars);
        if scalars.iter().all(|(_, _, value, _)| value.is_empty())
            && addresses.is_empty()
            && totp_secret.is_empty()
            && parsed_otp_fields.is_empty()
        {
            skipped += 1;
            continue;
        }

        // Preserve every address before matching any site, across all aliases,
        // duplicates and multiline cells. A broken address marks the whole scope.
        // Also preserve explicit-port endpoints in `Additional URL` without widening
        // autofill `domains` (`F1254`).
        let mut whole_urls = WholeUrls::default();
        let (domains, damaged_scope) = whole_urls.read_sites(
            addresses.iter().copied(),
            &mut parsed_otp_fields,
            &mut notices,
        );
        whole_urls.preserve_explicit_ports(
            addresses.iter().copied(),
            "Additional URL",
            None,
            &mut parsed_otp_fields,
        );
        let primary_domain = domains.first().cloned().unwrap_or_default();
        if title.is_empty() {
            title = if !primary_domain.is_empty() {
                suggest_platform_name(&primary_domain, false, false)
                    .unwrap_or_else(|| primary_domain.clone())
            } else if !username.is_empty() {
                username.clone()
            } else {
                format!("Apple Password {}", row_idx + 1)
            };
        }

        notices.report(&title, &mut warnings);
        if additional_scalar {
            crate::providers::warn_retained_values(&title, "duplicate_scalar_column", &mut warnings);
        }
        if empty_primary {
            InputIssue::AdditionalColumn.warn(&title, &mut warnings);
        }
        if additional_password {
            if password.is_empty() {
                InputIssue::AdditionalPassword.warn(&title, &mut warnings);
            } else {
                crate::providers::warn_retained_values(&title, "duplicate_password_column", &mut warnings);
            }
        }
        let fields = parsed_otp_fields;

        items.push(MigratedVaultItem {
            source_id: format!("apple-csv-{}", row_idx + 1),
            source_vault: "Apple Passwords".to_string(),
            source_category: "Login".to_string(),
            item_kind: "login".to_string(),
            title,
            domains,
            username,
            password,
            totp_secret,
            notes,
            is_favorite: false,
            dev_meta: MigratedDevMeta::default(),
            sections: vec![MigratedFieldSection {
                name: String::new(),
                fields,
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
        provider_id: MigrationSourceId::ApplePasswords,
        detected_format: "apple_passwords_csv".to_string(),
        summary,
        items,
    })
}

// ============================================================================
// 3. FIDO CXF v1 Exporter (Keyfold -> CXF v1 JSON for CXP / Interop)
// ============================================================================
