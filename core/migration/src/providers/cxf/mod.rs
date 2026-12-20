//! FIDO Credential Exchange Format (CXF v1) & Apple Passwords Importer / Exporter.
//!
//! Implements the FIDO Alliance CXF v1 JSON schema used by:
//! - **1Password** (iOS / Android CXP credential exchange)
//! - **Apple Passwords** (iOS 26+ / macOS 26+ `ASExportedCredentialData` CXF + legacy `.csv`)
//! - **Google Password Manager / Bitwarden / Dashlane** (CXF v1)
//!
//! Security guarantees:
//! - Every imported passkey private key (`key`) is cryptographically validated and
//!   normalized to canonical PKCS#8 DER via `keyfold-crypto` (`P-256` / ES256).
//! - Every `rpId` is normalized and verified as a valid ASCII WebAuthn RP ID.
//! - Passwordless passkey-only Login items (`password == ""` with non-empty `passkeys`)
//!   are first-class citizens matching 1Password's model.
//! - All secret strings reside in `ZeroizeOnDrop` structs.

mod apple_csv;
mod audit;
mod credentials;
mod document;
mod endpoints;
mod export;
mod fields;
mod guards;
mod item;
mod limits;
mod otp;
mod passkey;
mod schema;

use crate::MigrationError;
use crate::MigrationPreview;
use crate::MigrationProviderDescriptor;
use crate::MigrationProviderStatus;
use crate::MigrationSourceId;
use crate::VaultImporter;
use crate::json::JsonValue;
use crate::json::parse_json;
use crate::json::{JsonParseError, parse_json_checked};

pub(super) use apple_csv::has_apple_csv_header;
use apple_csv::parse_apple_passwords_csv;
pub use document::parse_cxf_json;
pub use fields::{is_structured_address_section, keep_address_text};
pub(crate) use item::{extract_host_and_port_from_url, parse_seed, service_endpoint};
pub use super::database::{ResolvedDevDatabase, infer_db_engine_from_url, resolve_dev_database};
pub use item::{ResolvedDevEndpoint, resolve_dev_endpoint, resolve_dev_jump_host};
pub use export::{
    CxfExportVaultMeta, export_items_to_cxf_json, export_items_to_cxf_json_with_vault_notes,
    export_items_to_cxf_json_with_vaults, export_request_json_to_cxf,
};
pub(crate) use limits::{prioritize_warning, push_bounded_warning, truncate_warn_label};
pub use schema::{StructureReport, audit_cxf_structure};
pub(crate) use otp::{fallback_otp_is_damaged, format_totp_value};

#[derive(Debug)]
pub struct CxfImporter;

impl VaultImporter for CxfImporter {
    fn descriptor(&self) -> MigrationProviderDescriptor {
        MigrationProviderDescriptor {
            id: MigrationSourceId::CredentialExchange,
            display_name: "Passkey / CXF Exchange",
            status: MigrationProviderStatus::Available,
            supported_extensions: &["cxf", "json"],
            supports_live_cli: false,
            formats_summary: "FIDO CXF v1 (.cxf / .json · 1Password / Apple / Google CXP)",
        }
    }

    fn can_handle(&self, filename: &str, bytes: &[u8]) -> bool {
        let lower = filename.to_ascii_lowercase();
        if lower.ends_with(".cxf") {
            return true;
        }
        if let Ok(text) = core::str::from_utf8(bytes)
            && let Some(root) = parse_json(text.trim_start_matches('\u{FEFF}'))
        {
            return looks_like_cxf_json(&root);
        }
        false
    }

    fn parse_bytes(&self, _filename: &str, bytes: &[u8]) -> Result<MigrationPreview, MigrationError> {
        let text = core::str::from_utf8(bytes)
            .map_err(|_| MigrationError::UnsupportedFormat("invalid_utf8_cxf".to_string()))?;
        let without_bom = text.strip_prefix('\u{FEFF}').unwrap_or(text);
        let root = parse_source_json(without_bom, "invalid_cxf_json")?;
        parse_cxf_json(&root, MigrationSourceId::CredentialExchange)
    }
}

#[derive(Debug)]
pub struct ApplePasswordsImporter;

impl VaultImporter for ApplePasswordsImporter {
    fn descriptor(&self) -> MigrationProviderDescriptor {
        MigrationProviderDescriptor {
            id: MigrationSourceId::ApplePasswords,
            display_name: "Apple Passwords",
            status: MigrationProviderStatus::Available,
            supported_extensions: &["cxf", "csv", "json"],
            supports_live_cli: false,
            formats_summary: "Apple CXF / CXP (.cxf / .json) · Apple Passwords .csv",
        }
    }

    fn can_handle(&self, filename: &str, bytes: &[u8]) -> bool {
        let lower = filename.to_ascii_lowercase();
        if lower.ends_with(".cxf") || lower.ends_with(".csv") {
            return true;
        }
        if let Ok(text) = core::str::from_utf8(bytes)
            && let Some(root) = parse_json(text.trim_start_matches('\u{FEFF}'))
        {
            return looks_like_cxf_json(&root);
        }
        false
    }

    fn parse_bytes(&self, filename: &str, bytes: &[u8]) -> Result<MigrationPreview, MigrationError> {
        let text = core::str::from_utf8(bytes)
            .map_err(|_| MigrationError::UnsupportedFormat("invalid_utf8_text".to_string()))?;
        let without_bom = text.strip_prefix('\u{FEFF}').unwrap_or(text);
        let json_trimmed = without_bom.trim_start_matches([' ', '\t', '\r', '\n']);

        if json_trimmed.starts_with('{') {
            let root = parse_source_json(without_bom, "invalid_cxf_json")?;
            return parse_cxf_json(&root, MigrationSourceId::ApplePasswords);
        }

        let trimmed = without_bom.trim_start();
        if filename.to_ascii_lowercase().ends_with(".csv") || trimmed.contains(',') {
            return parse_apple_passwords_csv(trimmed);
        }

        Err(MigrationError::UnsupportedFormat(
            "expected_cxf_or_apple_csv".to_string(),
        ))
    }
}

/// Parses an import source document. A repeated member name is reported under its own code so
/// the user is told why the file was refused (nothing is imported and the file is kept).
pub(crate) fn parse_source_json(text: &str, syntax_code: &str) -> Result<JsonValue, MigrationError> {
    parse_json_checked(text).map_err(|e| {
        MigrationError::MalformedJson(
            match e {
                JsonParseError::DuplicateMember => "duplicate_json_member",
                JsonParseError::Syntax => syntax_code,
            }
            .to_string(),
        )
    })
}

/// Returns `true` if `root` matches the FIDO CXF v1 (or Apple `ASExportedCredentialData`) schema.
pub fn looks_like_cxf_json(root: &JsonValue) -> bool {
    let Some(accounts) = root.get("accounts").and_then(JsonValue::as_array) else {
        return false;
    };
    if root.get("version").is_some()
        || root.get("formatVersion").is_some()
        || root.get("exporterRpId").is_some()
        || root.get("exporterRelyingPartyIdentifier").is_some()
        || root.get("exporter").is_some()
    {
        return true;
    }
    // Distinguish from 1Password `.1pux` (`accounts[].vaults`) vs CXF (`accounts[].items`)
    accounts.iter().any(|acc| acc.get("items").is_some())
}
