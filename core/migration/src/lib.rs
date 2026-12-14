//! Shared, extensible, zero-external-dependency Vault Migration Engine for Keyfold.
//!
//! Architecture:
//! - Defines a uniform `VaultImporter` trait + `MigrationRegistry` so Keyfold supports
//!   **1Password** today (`.1pux` archive, `.csv` export, and live `op` CLI JSON pipe)
//!   while reserving clean first-class slots for **Apple Passwords** (macOS/iOS CSV & CXF),
//!   **Chrome / Edge**, **Bitwarden**, and **KeePass**.
//! - Maps all imported items directly into Keyfold's 5 credential kinds (`login`,
//!   `apiCredential`, `server`, `database`, `secureNote`) + structured `devMeta` +
//!   8 custom `ExtraField` types + TOTP Base32 secrets.
//! - Zeroizes all parsed secrets in RAM when dropped (`ZeroizeOnDrop`).

#![forbid(unsafe_code)]

pub mod csv_parser;
pub mod json;
pub mod providers;
pub mod zip_inflate;

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::json::{JsonValue, jstr, obj};
use crate::providers::onepassword::OnePasswordImporter;
use crate::providers::reserved::{
    ApplePasswordsPlaceholder, BitwardenPlaceholder, ChromeEdgePlaceholder, KeePassPlaceholder,
};

/// Maximum parsed items allowed in a single migration batch.
pub const MAX_MIGRATION_ITEMS: usize = 50_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MigrationSourceId {
    OnePassword,
    ApplePasswords,
    ChromeEdge,
    Bitwarden,
    KeePass,
}

impl MigrationSourceId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OnePassword => "onepassword",
            Self::ApplePasswords => "apple_passwords",
            Self::ChromeEdge => "chrome_edge",
            Self::Bitwarden => "bitwarden",
            Self::KeePass => "keepass",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "onepassword" | "1password" | "1p" => Some(Self::OnePassword),
            "apple_passwords" | "apple" | "icloud_keychain" => Some(Self::ApplePasswords),
            "chrome_edge" | "chrome" | "edge" => Some(Self::ChromeEdge),
            "bitwarden" => Some(Self::Bitwarden),
            "keepass" | "keepassxc" => Some(Self::KeePass),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationProviderStatus {
    Available,
    ComingSoon,
}

impl MigrationProviderStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::ComingSoon => "coming_soon",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationProviderDescriptor {
    pub id: MigrationSourceId,
    pub display_name: &'static str,
    pub status: MigrationProviderStatus,
    pub supported_extensions: &'static [&'static str],
    pub supports_live_cli: bool,
    pub formats_summary: &'static str,
}

impl MigrationProviderDescriptor {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("id", jstr(self.id.as_str())),
            ("displayName", jstr(self.display_name)),
            ("status", jstr(self.status.as_str())),
            (
                "supportedExtensions",
                JsonValue::Array(
                    self.supported_extensions
                        .iter()
                        .map(|ext| jstr(*ext))
                        .collect(),
                ),
            ),
            ("supportsLiveCli", JsonValue::Bool(self.supports_live_cli)),
            ("formatsSummary", jstr(self.formats_summary)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MigrationError {
    UnknownProvider(String),
    ProviderNotYetImplemented(MigrationSourceId),
    EmptyInput,
    InputTooLarge,
    UnsupportedFormat(String),
    CorruptedArchive(String),
    MalformedJson(String),
    MalformedCsv(String),
    TooManyItems,
    SecureShredRefused(String),
    IoError(String),
}

impl core::fmt::Display for MigrationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnknownProvider(p) => write!(f, "unknown_provider:{p}"),
            Self::ProviderNotYetImplemented(id) => {
                write!(f, "provider_not_yet_implemented:{}", id.as_str())
            }
            Self::EmptyInput => write!(f, "empty_input"),
            Self::InputTooLarge => write!(f, "input_too_large"),
            Self::UnsupportedFormat(s) => write!(f, "unsupported_format:{s}"),
            Self::CorruptedArchive(s) => write!(f, "corrupted_archive:{s}"),
            Self::MalformedJson(s) => write!(f, "malformed_json:{s}"),
            Self::MalformedCsv(s) => write!(f, "malformed_csv:{s}"),
            Self::TooManyItems => write!(f, "too_many_items"),
            Self::SecureShredRefused(s) => write!(f, "secure_shred_refused:{s}"),
            Self::IoError(s) => write!(f, "io_error:{s}"),
        }
    }
}

impl std::error::Error for MigrationError {}

#[derive(Clone, Debug, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct MigratedDevMeta {
    pub provider: String,
    pub endpoint: String,
    pub env_prefix: String,
    pub expires_at: String,
    pub scope: String,
    pub host: String,
    pub port: String,
    pub ssh_private_key: String,
    pub ssh_public_key: String,
    pub jump_host: String,
    pub db_engine: String,
    pub database_name: String,
    pub ssl_mode: String,
    pub note_format: String,
}

impl MigratedDevMeta {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("provider", jstr(&self.provider)),
            ("endpoint", jstr(&self.endpoint)),
            ("envPrefix", jstr(&self.env_prefix)),
            ("expiresAt", jstr(&self.expires_at)),
            ("scope", jstr(&self.scope)),
            ("host", jstr(&self.host)),
            ("port", jstr(&self.port)),
            ("sshPrivateKey", jstr(&self.ssh_private_key)),
            ("sshPublicKey", jstr(&self.ssh_public_key)),
            ("jumpHost", jstr(&self.jump_host)),
            ("dbEngine", jstr(&self.db_engine)),
            ("databaseName", jstr(&self.database_name)),
            ("sslMode", jstr(&self.ssl_mode)),
            ("noteFormat", jstr(&self.note_format)),
        ])
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct MigratedExtraField {
    /// One of: `question`, `password`, `otp`, `text`, `url`, `email`, `tel`, `address`.
    pub field_type: String,
    pub label: String,
    pub value: String,
    pub region: String,
    pub postal: String,
}

impl MigratedExtraField {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("type", jstr(&self.field_type)),
            ("label", jstr(&self.label)),
            ("value", jstr(&self.value)),
            ("region", jstr(&self.region)),
            ("postal", jstr(&self.postal)),
        ])
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct MigratedFieldSection {
    pub name: String,
    pub fields: Vec<MigratedExtraField>,
}

impl MigratedFieldSection {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("name", jstr(&self.name)),
            (
                "fields",
                JsonValue::Array(self.fields.iter().map(MigratedExtraField::to_json).collect()),
            ),
        ])
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct MigratedVaultItem {
    pub source_id: String,
    pub source_vault: String,
    pub source_category: String,
    /// One of Keyfold's 5 kinds: `login`, `apiCredential`, `server`, `database`, `secureNote`.
    pub item_kind: String,
    pub title: String,
    pub domain: String,
    pub username: String,
    pub password: String,
    pub totp_secret: String,
    pub notes: String,
    pub is_favorite: bool,
    pub dev_meta: MigratedDevMeta,
    pub sections: Vec<MigratedFieldSection>,
}

impl MigratedVaultItem {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("sourceId", jstr(&self.source_id)),
            ("sourceVault", jstr(&self.source_vault)),
            ("sourceCategory", jstr(&self.source_category)),
            ("itemKind", jstr(&self.item_kind)),
            ("title", jstr(&self.title)),
            ("domain", jstr(&self.domain)),
            ("username", jstr(&self.username)),
            ("password", jstr(&self.password)),
            ("totpSecret", jstr(&self.totp_secret)),
            ("notes", jstr(&self.notes)),
            ("isFavorite", JsonValue::Bool(self.is_favorite)),
            ("devMeta", self.dev_meta.to_json()),
            (
                "sections",
                JsonValue::Array(
                    self.sections
                        .iter()
                        .map(MigratedFieldSection::to_json)
                        .collect(),
                ),
            ),
        ])
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MigrationSummary {
    pub total_items: usize,
    pub login_count: usize,
    pub api_credential_count: usize,
    pub server_count: usize,
    pub database_count: usize,
    pub secure_note_count: usize,
    pub totp_count: usize,
    pub skipped_count: usize,
    pub vault_names: Vec<String>,
    pub warnings: Vec<String>,
}

impl MigrationSummary {
    pub fn from_items(
        items: &[MigratedVaultItem],
        skipped_count: usize,
        warnings: Vec<String>,
    ) -> Self {
        let mut s = Self {
            total_items: items.len(),
            skipped_count,
            warnings,
            ..Self::default()
        };
        let mut vaults = BTreeSet::new();
        for item in items {
            match item.item_kind.as_str() {
                "login" => s.login_count += 1,
                "apiCredential" => s.api_credential_count += 1,
                "server" => s.server_count += 1,
                "database" => s.database_count += 1,
                _ => s.secure_note_count += 1,
            }
            let has_totp = !item.totp_secret.is_empty()
                || item.sections.iter().any(|sec| {
                    sec.fields
                        .iter()
                        .any(|f| f.field_type == "otp" && !f.value.is_empty())
                });
            if has_totp {
                s.totp_count += 1;
            }
            if !item.source_vault.trim().is_empty() {
                vaults.insert(item.source_vault.clone());
            }
        }
        s.vault_names = vaults.into_iter().collect();
        s
    }

    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("totalItems", JsonValue::Int(self.total_items as i64)),
            ("loginCount", JsonValue::Int(self.login_count as i64)),
            (
                "apiCredentialCount",
                JsonValue::Int(self.api_credential_count as i64),
            ),
            ("serverCount", JsonValue::Int(self.server_count as i64)),
            ("databaseCount", JsonValue::Int(self.database_count as i64)),
            (
                "secureNoteCount",
                JsonValue::Int(self.secure_note_count as i64),
            ),
            ("totpCount", JsonValue::Int(self.totp_count as i64)),
            ("skippedCount", JsonValue::Int(self.skipped_count as i64)),
            (
                "vaultNames",
                JsonValue::Array(self.vault_names.iter().map(jstr).collect()),
            ),
            (
                "warnings",
                JsonValue::Array(self.warnings.iter().map(jstr).collect()),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationPreview {
    pub provider_id: MigrationSourceId,
    pub detected_format: String,
    pub summary: MigrationSummary,
    pub items: Vec<MigratedVaultItem>,
}

impl MigrationPreview {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("providerId", jstr(self.provider_id.as_str())),
            ("detectedFormat", jstr(&self.detected_format)),
            ("summary", self.summary.to_json()),
            (
                "items",
                JsonValue::Array(self.items.iter().map(MigratedVaultItem::to_json).collect()),
            ),
        ])
    }

    pub fn to_json_string(&self) -> String {
        self.to_json().to_json_string()
    }
}

/// Uniform trait implemented by every password-manager migration provider.
/// Adding Apple Passwords (CSV / CXF), Chrome/Edge, Bitwarden, or KeePass later
/// requires implementing ONLY this trait and registering it in `MigrationRegistry`.
pub trait VaultImporter: core::fmt::Debug + Send + Sync {
    fn descriptor(&self) -> MigrationProviderDescriptor;
    fn can_handle(&self, filename: &str, bytes: &[u8]) -> bool;
    fn parse_bytes(&self, filename: &str, bytes: &[u8]) -> Result<MigrationPreview, MigrationError>;
}

/// Central registry of all active and reserved migration providers.
#[derive(Debug)]
pub struct MigrationRegistry {
    providers: Vec<Box<dyn VaultImporter>>,
}

impl Default for MigrationRegistry {
    fn default() -> Self {
        Self {
            providers: vec![
                Box::new(OnePasswordImporter),
                Box::new(ApplePasswordsPlaceholder),
                Box::new(ChromeEdgePlaceholder),
                Box::new(BitwardenPlaceholder),
                Box::new(KeePassPlaceholder),
            ],
        }
    }
}

impl MigrationRegistry {
    pub fn descriptors(&self) -> Vec<MigrationProviderDescriptor> {
        self.providers.iter().map(|p| p.descriptor()).collect()
    }

    pub fn providers_json_string(&self) -> String {
        JsonValue::Array(
            self.descriptors()
                .iter()
                .map(MigrationProviderDescriptor::to_json)
                .collect(),
        )
        .to_json_string()
    }

    pub fn parse_for_provider(
        &self,
        provider_id_str: &str,
        filename: &str,
        bytes: &[u8],
    ) -> Result<MigrationPreview, MigrationError> {
        if bytes.is_empty() {
            return Err(MigrationError::EmptyInput);
        }
        if bytes.len() > zip_inflate::MAX_ARCHIVE_BYTES {
            return Err(MigrationError::InputTooLarge);
        }
        let target_id = MigrationSourceId::parse(provider_id_str)
            .ok_or_else(|| MigrationError::UnknownProvider(provider_id_str.to_string()))?;

        for provider in &self.providers {
            if provider.descriptor().id == target_id {
                return provider.parse_bytes(filename, bytes);
            }
        }
        Err(MigrationError::UnknownProvider(provider_id_str.to_string()))
    }
}

/// Extracts an exact normalized ASCII lowercase hostname from a URL or bare host string.
pub fn extract_exact_domain(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let without_scheme = if let Some(idx) = trimmed.find("://") {
        trimmed.get(idx + 3..).unwrap_or("")
    } else {
        trimmed
    };
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    // Strip optional userinfo (`user:pass@host`)
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    // Strip IPv6 brackets or trailing `:port`
    let host = if host_port.starts_with('[') {
        host_port
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean.contains(char::is_whitespace) {
        return String::new();
    }
    clean
}

/// Extracts and validates an RFC 4648 Base32 TOTP secret from either an `otpauth://totp/...`
/// URI or a raw Base32 string.
pub fn normalize_totp_secret(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(idx) = lower.find("otpauth://") {
        let uri = trimmed.get(idx..)?;
        if !uri.to_ascii_lowercase().starts_with("otpauth://totp/") {
            return None;
        }
        let q_idx = uri.find('?')?;
        let query = uri.get(q_idx + 1..)?;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k.trim().eq_ignore_ascii_case("secret")
            {
                let decoded = percent_decode(v.trim());
                return validate_base32(&decoded);
            }
        }
        return None;
    }
    validate_base32(trimmed)
}

fn validate_base32(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() || ch == '-' || ch == '=' {
            continue;
        }
        let up = ch.to_ascii_uppercase();
        if matches!(up, 'A'..='Z' | '2'..='7') {
            out.push(up);
        } else {
            return None;
        }
    }
    if out.len() < 8 {
        return None;
    }
    Some(out)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'%')
            && i + 2 < bytes.len()
            && let (Some(h1), Some(h2)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(d1), Some(d2)) = (hex_val(*h1), hex_val(*h2))
        {
            out.push((d1 << 4) | d2);
            i += 3;
            continue;
        }
        if let Some(&b) = bytes.get(i) {
            out.push(b);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Securely overwrites a temporary plaintext export file (`.1pux` / `.csv`) with zeros,
/// flushes to disk, and unlinks it. Refuses symlinks and unexpected file extensions.
pub fn secure_shred_export_file(path: &Path) -> Result<(), MigrationError> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| MigrationError::IoError(e.to_string()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(MigrationError::SecureShredRefused(
            "target_must_be_regular_file".to_string(),
        ));
    }
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if !matches!(ext.as_str(), "1pux" | "csv" | "json") {
        return Err(MigrationError::SecureShredRefused(
            "only_export_extensions_allowed".to_string(),
        ));
    }
    let len = meta.len();
    if len > (zip_inflate::MAX_ARCHIVE_BYTES as u64) * 2 {
        return Err(MigrationError::SecureShredRefused(
            "file_too_large_for_export_shred".to_string(),
        ));
    }

    {
        let mut file = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| MigrationError::IoError(e.to_string()))?;
        let zero_chunk = [0u8; 8192];
        let mut remaining = len;
        while remaining > 0 {
            let chunk_len = usize::try_from(remaining.min(zero_chunk.len() as u64)).unwrap_or(0);
            if let Some(slice) = zero_chunk.get(..chunk_len) {
                file.write_all(slice)
                    .map_err(|e| MigrationError::IoError(e.to_string()))?;
            }
            remaining = remaining.saturating_sub(chunk_len as u64);
        }
        file.sync_all()
            .map_err(|e| MigrationError::IoError(e.to_string()))?;
    }

    std::fs::remove_file(path).map_err(|e| MigrationError::IoError(e.to_string()))
}

#[cfg(test)]
mod tests;
