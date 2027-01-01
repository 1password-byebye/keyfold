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
pub mod domain;
pub mod item_edit;
pub mod json;
pub mod stored;
pub mod merge;
pub mod providers;
pub mod zip_inflate;

pub use merge::is_default_primary_totp_label;
pub use providers::cxf::{
    ResolvedDevDatabase, ResolvedDevEndpoint, infer_db_engine_from_url, resolve_dev_database,
    resolve_dev_endpoint, resolve_dev_jump_host,
};
pub use providers::database::{
    DatabaseAddressEdit, DatabaseFields, EndpointEditor, can_save_unbound_endpoint, database_cli_environment,
    displaced_database_address, preserve_unbound_database_fields,
    resolve_dev_database_with_port,
};
pub use providers::urls::{ServerAddressEdit, SshConnection, resolve_ssh_connection, url_has_embedded_userinfo};

use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::json::{JsonValue, jstr, obj};
use crate::providers::cxf::{ApplePasswordsImporter, CxfImporter};
use crate::providers::onepassword::OnePasswordImporter;
use crate::providers::reserved::{
    BitwardenPlaceholder, ChromeEdgePlaceholder, KeePassPlaceholder,
};

/// Maximum parsed items allowed in a single migration batch.
pub const MAX_MIGRATION_ITEMS: usize = 50_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MigrationSourceId {
    OnePassword,
    ApplePasswords,
    CredentialExchange,
    ChromeEdge,
    Bitwarden,
    KeePass,
}

impl MigrationSourceId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OnePassword => "onepassword",
            Self::ApplePasswords => "apple_passwords",
            Self::CredentialExchange => "cxf",
            Self::ChromeEdge => "chrome_edge",
            Self::Bitwarden => "bitwarden",
            Self::KeePass => "keepass",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "onepassword" | "1password" | "1p" => Some(Self::OnePassword),
            "apple_passwords" | "apple" | "icloud_keychain" => Some(Self::ApplePasswords),
            "cxf" | "cxp" | "credential_exchange" | "passkey" | "fido_cxf" => {
                Some(Self::CredentialExchange)
            }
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
    /// Literal database name, including spaces and percent signs.
    pub database_name: String,
    pub ssl_mode: String,
    pub note_format: String,
}

impl MigratedDevMeta {
    /// A note format alone is a display default, not imported content.
    fn has_content(&self) -> bool {
        !self.host.trim().is_empty()
            || !self.port.trim().is_empty()
            || !self.jump_host.trim().is_empty()
            || !self.db_engine.trim().is_empty()
            || !self.database_name.is_empty()
            || !self.ssl_mode.trim().is_empty()
            || !self.provider.trim().is_empty()
            || !self.endpoint.trim().is_empty()
            || !self.expires_at.trim().is_empty()
            || !self.env_prefix.trim().is_empty()
            || !self.scope.trim().is_empty()
            || !self.ssh_private_key.is_empty()
            || !self.ssh_public_key.is_empty()
    }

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

/// Well-known RFC 4122 UUID v4 assigned to the single protected `ExtraField` that carries an
/// item's declared primary username when `username` is empty (because the source marked the
/// primary username concealed/protected). All three platforms preserve `ExtraField.id` verbatim,
/// so deduplication matches the true primary account without inferring from arbitrary field labels
/// (`F1117`/`F1123`).
pub const PRIMARY_PROTECTED_USERNAME_FIELD_ID: &str = "6b657966-6f6c-4470-8075-7365726e6165";

/// Plain template hosts have already been split into lines. A concealed
/// list keeps the source text and needs its original grammar on every read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostSyntax {
    Lines,
    OnePassword,
}

/// An unresolved declaration is still a group. Only its own fields may
/// constrain its addresses, even after a field is renamed or moved.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConnectionField {
    ServerHost(HostSyntax),
    DatabaseHost(HostSyntax),
    ServerPort,
    DatabasePort,
    Engine,
    Name,
    JumpHost,
    Optional,
}

impl ConnectionField {
    /// Whitespace can be the entire name of a database. Hosts and connection
    /// settings, on the other hand, use surrounding whitespace as formatting.
    pub(crate) fn has_value(self, raw: &str) -> bool {
        if self == Self::Name { !raw.is_empty() } else { !raw.trim().is_empty() }
    }

    pub(crate) fn is_host(self) -> bool {
        matches!(self, Self::ServerHost(_) | Self::DatabaseHost(_))
    }
}

/// Only an importer can assign a service role. The visible field label is
/// editable and users can independently choose exactly the same label.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RetainedFieldRole {
    #[default]
    None,
    Server,
    Database,
    // A host slot may use the explicit connection context. Standalone
    // service addresses in the same item must stay independent.
    ServerHost,
    DatabaseHost,
    Original,
    // Only 1Password treats comma and semicolon as address separators.
    // A protected list keeps its exact text in one field across exchanges.
    OnePasswordServerList,
    OnePasswordDatabaseList,
    OnePasswordServerAlternatives,
    OnePasswordDatabaseAlternatives,
    // Protected jump hosts need source-specific validation on exchange.
    // They do not identify the destination or supply connection settings.
    JumpHost,
    OnePasswordJumpList,
    // An explicitly protected setting is compared with its own service,
    // but never copied into display metadata.
    Parameter(ConnectionField),
    // Validation survives losing a slot. These source values can never
    // supply a setting or become a candidate for the primary host.
    Validated(ConnectionField),
    // The group number links fields within one item. It has no meaning
    // outside the item and is never compared across imports.
    Unresolved(ConnectionField, u32),
}

impl RetainedFieldRole {
    /// A label edit, move or value edit must keep every character of a
    /// secret or a database name, including one consisting only of spaces.
    pub fn preserves_whitespace(self, secret: bool) -> bool {
        secret || matches!(self, Self::Parameter(ConnectionField::Name) | Self::Unresolved(ConnectionField::Name, _))
    }

    // Use the existing field UUID, keeping the version and variant intact.
    const ROLES: [(Self, &'static str, &'static str); 19] = [
        (Self::Server, "server", "6b667572-6c01-"),
        (Self::Database, "database", "6b667572-6c02-"),
        (Self::Original, "original", "6b667572-6c03-"),
        (Self::OnePasswordServerList, "onePasswordServerList", "6b667572-6c04-"),
        (Self::OnePasswordDatabaseList, "onePasswordDatabaseList", "6b667572-6c05-"),
        (Self::ServerHost, "serverHost", "6b667572-6c06-"),
        (Self::DatabaseHost, "databaseHost", "6b667572-6c07-"),
        (Self::OnePasswordServerAlternatives, "onePasswordServerAlternatives", "6b667572-6c08-"),
        (Self::OnePasswordDatabaseAlternatives, "onePasswordDatabaseAlternatives", "6b667572-6c09-"),
        (Self::Parameter(ConnectionField::ServerPort), "serverPort", "6b667572-6c12-"),
        (Self::Parameter(ConnectionField::DatabasePort), "databasePort", "6b667572-6c13-"),
        (Self::Parameter(ConnectionField::Engine), "engine", "6b667572-6c14-"),
        (Self::Parameter(ConnectionField::Name), "databaseName", "6b667572-6c15-"),
        (Self::JumpHost, "jumpHost", "6b667572-6c16-"),
        (Self::OnePasswordJumpList, "onePasswordJumpList", "6b667572-6c17-"),
        (Self::Validated(ConnectionField::ServerHost(HostSyntax::Lines)), "originalServerHost", "6b667572-6c18-"),
        (Self::Validated(ConnectionField::DatabaseHost(HostSyntax::Lines)), "originalDatabaseHost", "6b667572-6c19-"),
        (Self::Validated(ConnectionField::ServerPort), "additionalServerPort", "6b667572-6c1a-"),
        (Self::Validated(ConnectionField::DatabasePort), "additionalDatabasePort", "6b667572-6c1b-"),
    ];

    const GROUP_FIELDS: [(ConnectionField, &'static str, &'static str); 10] = [
        (ConnectionField::ServerHost(HostSyntax::Lines), "serverHost", "6b667572-6c0a-"),
        (ConnectionField::DatabaseHost(HostSyntax::Lines), "databaseHost", "6b667572-6c0b-"),
        (ConnectionField::ServerHost(HostSyntax::OnePassword), "onePasswordServerList", "6b667572-6c1c-"),
        (ConnectionField::DatabaseHost(HostSyntax::OnePassword), "onePasswordDatabaseList", "6b667572-6c1d-"),
        (ConnectionField::ServerPort, "serverPort", "6b667572-6c0c-"),
        (ConnectionField::DatabasePort, "databasePort", "6b667572-6c0d-"),
        (ConnectionField::Engine, "engine", "6b667572-6c0e-"),
        (ConnectionField::Name, "name", "6b667572-6c0f-"),
        (ConnectionField::JumpHost, "jumpHost", "6b667572-6c10-"),
        (ConnectionField::Optional, "optional", "6b667572-6c11-"),
    ];

    pub fn from_raw(raw: &str) -> Self {
        if let Some((name, n)) = raw.split_once('-')
            && let Ok(group @ 0..=0xff_ffff) = n.parse::<u32>()
            && let Some(&(field, _, _)) = Self::GROUP_FIELDS.iter().find(|(_, key, _)| *key == name)
        {
            return Self::Unresolved(field, group);
        }
        Self::ROLES.iter().find(|(_, value, _)| *value == raw).map_or(Self::None, |r| r.0)
    }

    pub fn from_field_id(id: &str) -> Self {
        if id.len() != 36 || !id.is_ascii() { return Self::None; }
        let prefix = &id[..14];
        if let Some(&(field, _, _)) = Self::GROUP_FIELDS.iter().find(|(_, _, p)| prefix.eq_ignore_ascii_case(p))
            && let Ok(hi) = u32::from_str_radix(&id[15..18], 16)
            && let Ok(lo) = u32::from_str_radix(&id[20..23], 16)
        {
            return Self::Unresolved(field, hi << 12 | lo);
        }
        Self::ROLES.iter().find(|(_, _, p)| prefix.eq_ignore_ascii_case(p)).map_or(Self::None, |r| r.0)
    }

    fn name(self) -> Option<String> {
        if let Self::Unresolved(field, group) = self {
            let (_, name, _) = Self::GROUP_FIELDS.iter().find(|r| r.0 == field)?;
            return Some(format!("{name}-{group}"));
        }
        Self::ROLES.iter().find(|r| r.0 == self).map(|r| r.1.to_string())
    }

    /// File CXF and system exchange use the same item-local identifier.
    /// The vault field UUID never leaves the vault as an exchange identifier.
    pub fn exchange_field_id(self, index: usize, plain_text: bool) -> Option<String> {
        // CXF encodes both URL and text as string. Preserve the editor's
        // type separately from the connection role, even for identical values.
        let kind = if plain_text { "text" } else { "url" };
        Some(format!("keyfold.{kind}.{}.{index}", self.name()?))
    }

    fn from_exchange_field_id(id: &str) -> Option<(Self, bool)> {
        let (kind, rest) = id.strip_prefix("keyfold.")?.split_once('.')?;
        let (name, index) = rest.split_once('.')?;
        if !matches!(kind, "url" | "text") || index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let role = Self::from_raw(name);
        (role != Self::None).then_some((role, kind == "text"))
    }

    /// Mint the vault identity for a retained field, whether created
    /// during import or when an edit displaces an existing address.
    pub fn new_field_id(self) -> String {
        let mut uuid = merge::new_id();
        if let Self::Unresolved(field, group) = self
            && let Some((_, _, prefix)) = Self::GROUP_FIELDS.iter().find(|r| r.0 == field)
        {
            // 24 bits cover every possible group in a 32 MiB document.
            // The last 48 random bits and the variant's two free bits
            // still distinguish fields, including repeats within a group.
            uuid.replace_range(..prefix.len(), prefix);
            uuid.replace_range(15..18, &format!("{:03x}", (group >> 12) & 0xfff));
            uuid.replace_range(20..23, &format!("{:03x}", group & 0xfff));
        } else if let Some((_, _, prefix)) = Self::ROLES.iter().find(|r| r.0 == self) {
            uuid.replace_range(..prefix.len(), prefix);
        }
        uuid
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
    /// True only on the single protected field that holds the item's declared primary username
    /// when `username` itself is kept empty (`F1123`).
    #[zeroize(skip)]
    pub is_primary_username: bool,
    #[zeroize(skip)]
    pub retained_role: RetainedFieldRole,
}

impl MigratedExtraField {
    pub fn to_json(&self) -> JsonValue {
        let mut members = vec![
            ("type", jstr(&self.field_type)),
            ("label", jstr(&self.label)),
            ("value", jstr(&self.value)),
            ("region", jstr(&self.region)),
            ("postal", jstr(&self.postal)),
        ];
        if self.is_primary_username {
            members.push(("isPrimaryUsername", JsonValue::Bool(true)));
        }
        if let Some(role) = self.retained_role.name() {
            members.push(("retainedRole", jstr(role)));
        }
        obj(members)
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

/// Synced WebAuthn Passkey migrated via FIDO CXF / CXP.
/// All cryptographic secrets are zeroized on drop and redacted in `Debug`.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct MigratedPasskey {
    pub credential_id: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_handle: String,
    pub user_name: String,
    pub user_display_name: String,
    pub private_key_pkcs8: String,
    pub cose_algorithm: i32,
    pub created_at_ms: i64,
    pub last_used_at_ms: i64,
    pub origin: String,
    pub hmac_secret: String,
}

impl core::fmt::Debug for MigratedPasskey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MigratedPasskey")
            .field("credential_id", &self.credential_id)
            .field("rp_id", &self.rp_id)
            .field("user_name", &self.user_name)
            .field("cose_algorithm", &self.cose_algorithm)
            .field("private_key_pkcs8", &"[REDACTED]")
            .field(
                "hmac_secret",
                if self.hmac_secret.is_empty() {
                    &""
                } else {
                    &"[REDACTED]"
                },
            )
            .finish()
    }
}

impl MigratedPasskey {
    /// Both the CXF reader and the vault use the canonical unpadded PKCS#8 representation.
    pub(crate) fn key_digest(&self) -> [u8; 32] {
        keyfold_crypto::sha256_bytes(self.private_key_pkcs8.as_bytes())
    }

    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("credentialId", jstr(&self.credential_id)),
            ("rpId", jstr(&self.rp_id)),
            ("rpName", jstr(&self.rp_name)),
            ("userHandle", jstr(&self.user_handle)),
            ("userName", jstr(&self.user_name)),
            ("userDisplayName", jstr(&self.user_display_name)),
            ("privateKeyPkcs8", jstr(&self.private_key_pkcs8)),
            ("coseAlgorithm", JsonValue::Int(i64::from(self.cose_algorithm))),
            ("createdAtMs", JsonValue::Int(self.created_at_ms)),
            ("lastUsedAtMs", JsonValue::Int(self.last_used_at_ms)),
            ("origin", jstr(&self.origin)),
            ("hmacSecret", jstr(&self.hmac_secret)),
        ])
    }
}

/// Commit-only evidence for an otherwise valid key whose metadata was refused.
/// Never included in saved items, exports, or the UI projection.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RejectedPasskeyCheck {
    pub rp_id: String,
    pub credential_id: String,
    pub key_digest: String,
}

impl core::fmt::Debug for RejectedPasskeyCheck {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RejectedPasskeyCheck([REDACTED])")
    }
}

impl RejectedPasskeyCheck {
    fn to_json(&self) -> JsonValue {
        obj(vec![
            ("rpId", jstr(&self.rp_id)),
            ("credentialId", jstr(&self.credential_id)),
            ("keyDigest", jstr(&self.key_digest)),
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
    pub domains: Vec<String>,
    pub username: String,
    pub password: String,
    pub totp_secret: String,
    pub notes: String,
    pub is_favorite: bool,
    pub dev_meta: MigratedDevMeta,
    pub sections: Vec<MigratedFieldSection>,
    pub passkeys: Vec<MigratedPasskey>,
    /// The original source carried a passkey, possibly placed on a companion item.
    pub source_had_passkeys: bool,
    /// One or more source credentials were malformed or refused during parsing.
    pub has_damaged_credentials: bool,
    /// A validated credential in this batch had conflicting private keys, including
    /// a copy that was removed because its metadata was inconsistent.
    pub has_passkey_conflict: bool,
    pub rejected_passkey_checks: Vec<RejectedPasskeyCheck>,
}

impl MigratedVaultItem {
    pub fn primary_domain(&self) -> &str {
        self.domains.first().map(String::as_str).unwrap_or("")
    }

    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("sourceId", jstr(&self.source_id)),
            ("sourceVault", jstr(&self.source_vault)),
            ("sourceCategory", jstr(&self.source_category)),
            ("itemKind", jstr(&self.item_kind)),
            ("title", jstr(&self.title)),
            (
                "domains",
                JsonValue::Array(self.domains.iter().map(jstr).collect()),
            ),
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
            (
                "passkeys",
                JsonValue::Array(self.passkeys.iter().map(MigratedPasskey::to_json).collect()),
            ),
            ("sourceHadPasskeys", JsonValue::Bool(self.source_had_passkeys)),
            ("hasPasskeyConflict", JsonValue::Bool(self.has_passkey_conflict)),
            (
                "rejectedPasskeyChecks",
                JsonValue::Array(self.rejected_passkey_checks.iter().map(RejectedPasskeyCheck::to_json).collect()),
            ),
            (
                "hasDamagedCredentials",
                JsonValue::Bool(self.has_damaged_credentials),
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
    pub passkey_count: usize,
    pub skipped_count: usize,
    pub vault_names: Vec<String>,
    /// Optional per-vault notes/subtitles preserved from CXF/CXP collections (`F490`).
    pub vault_notes: BTreeMap<String, String>,
    pub warnings: Vec<String>,
    /// True when every non-empty member of the source is inside the provider's strict structure
    /// table (see `providers::cxf::audit_cxf_structure`). Platforms may auto-shred the source
    /// file only when this holds in addition to zero skips and zero warnings. Providers without
    /// a strict table (`.1pux`, CSV) report `true` and rely on their warnings alone.
    pub source_strictly_recognized: bool,
    /// Bounded list of source member paths outside the strict table (names and indexes only).
    pub unrecognized_source_members: Vec<String>,
}

impl MigrationSummary {
    /// Providers emit one configuration per OTP field and mirror the primary
    /// one in totp_secret. Validate the final encoding before counting codes.
    /// A long encoded issuer can make a valid input unusable for generation.
    pub(crate) fn for_import(
        items: &mut [MigratedVaultItem], skipped: usize, mut warnings: Vec<String>,
    ) -> Self {
        for item in items.iter_mut() {
            let mut protected = false;
            let mut replace_primary = false;
            for field in item.sections.iter_mut().flat_map(|s| &mut s.fields) {
                if field.field_type != "otp" || field.value.is_empty() {
                    continue;
                }
                if merge::prepare_single_otp_import(&field.value).is_err() {
                    field.field_type = "password".into();
                    protected = true;
                    replace_primary |= item.totp_secret == field.value;
                }
            }
            if replace_primary {
                item.totp_secret.zeroize();
                if let Some(primary) = item.sections.iter().flat_map(|s| &s.fields)
                    .find(|f| f.field_type == "otp" && !f.value.is_empty())
                {
                    item.totp_secret.clone_from(&primary.value);
                }
            }
            if protected {
                providers::InputIssue::InvalidOtp.warn(&item.title, &mut warnings);
            }
        }
        Self::from_items(items, skipped, warnings)
    }

    pub fn from_items(
        items: &[MigratedVaultItem],
        skipped_count: usize,
        warnings: Vec<String>,
    ) -> Self {
        // One credential may produce many warnings. Item counts and
        // conversion diagnostics are independent.
        let mut s = Self {
            total_items: items.len(),
            skipped_count,
            warnings,
            source_strictly_recognized: true,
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
            s.passkey_count += item.passkeys.len();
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
            ("passkeyCount", JsonValue::Int(self.passkey_count as i64)),
            ("skippedCount", JsonValue::Int(self.skipped_count as i64)),
            (
                "vaultNames",
                JsonValue::Array(self.vault_names.iter().map(jstr).collect()),
            ),
            (
                "vaultNotes",
                obj(self
                    .vault_notes
                    .iter()
                    .map(|(k, v)| (k.as_str(), jstr(v)))
                    .collect()),
            ),
            (
                "warnings",
                JsonValue::Array(providers::preview_warnings(&self.warnings)),
            ),
            (
                "sourceStrictlyRecognized",
                JsonValue::Bool(self.source_strictly_recognized),
            ),
            (
                "unrecognizedSourceMembers",
                JsonValue::Array(self.unrecognized_source_members.iter().map(jstr).collect()),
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
                Box::new(ApplePasswordsImporter),
                Box::new(CxfImporter),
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

/// Extracts a normalized ASCII lowercase hostname from a URL or bare host string.
pub fn extract_exact_domain(raw: &str) -> String {
    domain::extract_host_raw(raw)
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
    String::from_utf8_lossy(&percent_decode_bytes(input)).into_owned()
}

fn percent_decode_bytes(input: &str) -> Vec<u8> {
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
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Encodes bytes using RFC 4648 §5 Base64URL without `=` padding (FIDO CXF / WebAuthn wire format).
#[must_use]
pub fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input.get(i).copied().unwrap_or(0);
        let b1 = input.get(i + 1).copied();
        let b2 = input.get(i + 2).copied();
        let triple = (u32::from(b0) << 16)
            | (u32::from(b1.unwrap_or(0)) << 8)
            | u32::from(b2.unwrap_or(0));
        if let Some(&c) = TABLE.get(((triple >> 18) & 0x3f) as usize) {
            out.push(c as char);
        }
        if let Some(&c) = TABLE.get(((triple >> 12) & 0x3f) as usize) {
            out.push(c as char);
        }
        if b1.is_some()
            && let Some(&c) = TABLE.get(((triple >> 6) & 0x3f) as usize)
        {
            out.push(c as char);
        }
        if b2.is_some()
            && let Some(&c) = TABLE.get((triple & 0x3f) as usize)
        {
            out.push(c as char);
        }
        i += 3;
    }
    out
}

/// Decodes either RFC 4648 Base64URL (unpadded/padded) or standard Base64 (used by some Apple/Swift JSON encoders).
/// Rejects malformed interior `=` padding (e.g. `AQ==Ag==`, `F567`) and invalid padded lengths.
pub fn base64url_decode_flexible(raw: &str) -> Option<Vec<u8>> {
    let no_ws: Vec<u8> = raw
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if no_ws.is_empty() {
        return None;
    }
    let pad_len = no_ws.iter().rev().take_while(|&&b| b == b'=').count();
    if pad_len > 2 {
        return None;
    }
    let cleaned = no_ws.get(..no_ws.len().saturating_sub(pad_len))?;
    if cleaned.is_empty()
        || cleaned.contains(&b'=')
        || cleaned.len() % 4 == 1
        || (pad_len > 0 && !no_ws.len().is_multiple_of(4))
    {
        return None;
    }
    let mut out = Vec::with_capacity((cleaned.len() * 3) / 4);
    let mut i = 0;
    while i < cleaned.len() {
        let c0 = decode_b64_char(*cleaned.get(i)?)?;
        let c1 = decode_b64_char(*cleaned.get(i + 1)?)?;
        let c2 = cleaned.get(i + 2).copied().map(decode_b64_char);
        let c3 = cleaned.get(i + 3).copied().map(decode_b64_char);
        let v2 = match c2 {
            Some(Some(v)) => Some(v),
            Some(None) => return None,
            None => None,
        };
        let v3 = match c3 {
            Some(Some(v)) => Some(v),
            Some(None) => return None,
            None => None,
        };
        out.push((c0 << 2) | (c1 >> 4));
        if let Some(v2) = v2 {
            out.push((c1 << 4) | (v2 >> 2));
            if let Some(v3) = v3 {
                out.push((v2 << 6) | v3);
            }
        }
        i += 4;
    }
    Some(out)
}

fn decode_b64_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Exports Keyfold items JSON (`{"accountName": "...", "timestampSecs": ..., "items": [...]}`)
/// into a standard FIDO CXF v1 JSON payload.
pub fn export_keyfold_json_to_cxf(input_bytes: &[u8]) -> Result<String, MigrationError> {
    providers::cxf::export_request_json_to_cxf(input_bytes)
}

/// Parses `fsutil hardlink list <path>` output on Windows and returns the count of non-empty
/// hardlink entries (`None` when empty/unparseable so callers fail closed, `F255`).
pub fn count_fsutil_hardlink_lines(stdout: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(stdout);
    let count = text
        .lines()
        .map(|l| l.trim().trim_matches('\0'))
        .filter(|l| !l.is_empty())
        .count();
    (count > 0).then_some(count)
}

/// Stable identity of a local export file observed on its open preview handle (`F851`),
/// verified again on the single open shred handle before any zero-overwrite so replacing the
/// previewed file with an identical-content backup at the same path cannot shred the backup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportFileIdentity {
    /// Unix device ID (`st_dev`) or Windows file creation timestamp (`creation_time`).
    pub primary: u64,
    /// Unix inode number (`st_ino`) or Windows file last-write timestamp (`last_write_time`).
    pub secondary: u64,
}

fn export_file_identity(meta: &std::fs::Metadata) -> ExportFileIdentity {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ExportFileIdentity {
            primary: meta.dev(),
            secondary: meta.ino(),
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ExportFileIdentity {
            primary: meta.creation_time(),
            secondary: meta.last_write_time(),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        ExportFileIdentity {
            primary: meta.len(),
            secondary: 0,
        }
    }
}

/// `(bytes, sha256, optional_open_handle_identity)` returned by [`read_verified_export_file`].
pub type VerifiedExportFile = (Vec<u8>, [u8; 32], Option<ExportFileIdentity>);

/// Reads a bounded local migration export file through ONE open file handle and returns its
/// bytes, SHA-256 content digest, and optional open-handle file identity (`F401`/`F524`/`F851`).
///
/// Symlinks can still be read for preview/import, but return `identity = None` so they are never
/// offered as manual-shred targets.
pub fn read_verified_export_file(
    path: &Path,
    max_bytes: usize,
) -> Result<VerifiedExportFile, MigrationError> {
    read_verified_export_file_with(path, max_bytes, |_, meta| Some(export_file_identity(meta)))
}

/// Same as [`read_verified_export_file`], allowing platform callers (e.g. Windows
/// `GetFileInformationByHandle`) to supply a stronger OS-native handle identity while keeping
/// `core/migration` `#![forbid(unsafe_code)]`.
pub fn read_verified_export_file_with<F>(
    path: &Path,
    max_bytes: usize,
    identity_of: F,
) -> Result<VerifiedExportFile, MigrationError>
where
    F: FnOnce(&std::fs::File, &std::fs::Metadata) -> Option<ExportFileIdentity>,
{
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| MigrationError::IoError(e.to_string()))?;
    let is_symlink = meta.file_type().is_symlink();
    if !is_symlink && !meta.file_type().is_file() {
        return Err(MigrationError::SecureShredRefused(
            "target_must_be_regular_file".to_string(),
        ));
    }
    if !is_symlink && meta.len() > max_bytes as u64 {
        return Err(MigrationError::InputTooLarge);
    }
    let file = std::fs::File::open(path).map_err(|e| MigrationError::IoError(e.to_string()))?;
    let handle_meta = file
        .metadata()
        .map_err(|e| MigrationError::IoError(e.to_string()))?;
    if !handle_meta.file_type().is_file() {
        return Err(MigrationError::SecureShredRefused(
            "target_must_be_regular_file".to_string(),
        ));
    }
    if handle_meta.len() > max_bytes as u64 {
        return Err(MigrationError::InputTooLarge);
    }
    let identity = if is_symlink {
        None
    } else {
        #[cfg(unix)]
        let same_node = {
            use std::os::unix::fs::MetadataExt;
            handle_meta.dev() == meta.dev() && handle_meta.ino() == meta.ino()
        };
        #[cfg(not(unix))]
        let same_node = true;
        if same_node {
            identity_of(&file, &handle_meta)
        } else {
            None
        }
    };
    let mut buf = Vec::with_capacity((handle_meta.len() as usize).min(max_bytes));
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| {
            buf.zeroize();
            MigrationError::IoError(e.to_string())
        })?;
    if buf.len() > max_bytes {
        buf.zeroize();
        return Err(MigrationError::InputTooLarge);
    }
    let sha256 = keyfold_crypto::sha256_bytes(&buf);
    Ok((buf, sha256, identity))
}

/// Securely overwrites a temporary plaintext export file (`.1pux` / `.csv` / `.json` / `.cxf`)
/// with zeros, flushes to disk, and unlinks it. Refuses symlinks, hardlinked files, and unexpected
/// file extensions.
pub fn secure_shred_export_file(path: &Path) -> Result<(), MigrationError> {
    secure_shred_verified_export_file_with_identity(
        path,
        None,
        None,
        zip_inflate::MAX_ARCHIVE_BYTES * 2,
    )
}

/// Atomically verifies (optional SHA-256 digest) AND securely shreds a temporary plaintext export
/// file through ONE open file handle (`F524`) so a concurrent rename/replacement between preview
/// digest validation and zero-overwrite can never wipe a newly created or modified file.
pub fn secure_shred_verified_export_file(
    path: &Path,
    expected_sha256: Option<&[u8; 32]>,
    max_bytes: usize,
) -> Result<(), MigrationError> {
    secure_shred_verified_export_file_with_identity(path, expected_sha256, None, max_bytes)
}

/// Same as [`secure_shred_verified_export_file`], additionally requiring the opened file handle's
/// OS identity (`dev`/`ino` on Unix, creation/write timestamps on Windows) to match the identity
/// recorded when the file was read for preview (`F851`).
pub fn secure_shred_verified_export_file_with_identity(
    path: &Path,
    expected_sha256: Option<&[u8; 32]>,
    expected_identity: Option<ExportFileIdentity>,
    max_bytes: usize,
) -> Result<(), MigrationError> {
    secure_shred_verified_export_file_with(
        path,
        expected_sha256,
        expected_identity,
        max_bytes,
        |_, meta| Some(export_file_identity(meta)),
    )
}

/// Same as [`secure_shred_verified_export_file_with_identity`], using a caller-provided handle
/// identity extractor (e.g. Windows `GetFileInformationByHandle` volume serial + file index).
///
/// On non-Unix platforms (Windows), callers MUST use
/// [`secure_shred_verified_export_file_with_delete`] to supply an open-handle delete callback so
/// deletion never drops the share-restricted handle and re-resolves the path.
pub fn secure_shred_verified_export_file_with<F>(
    path: &Path,
    expected_sha256: Option<&[u8; 32]>,
    expected_identity: Option<ExportFileIdentity>,
    max_bytes: usize,
    identity_of: F,
) -> Result<(), MigrationError>
where
    F: FnOnce(&std::fs::File, &std::fs::Metadata) -> Option<ExportFileIdentity>,
{
    secure_shred_verified_export_file_with_delete(
        path,
        expected_sha256,
        expected_identity,
        max_bytes,
        identity_of,
        None::<fn(&std::fs::File) -> Result<(), MigrationError>>,
    )
}

trait ShredHandle {
    fn write_all_zeros(&mut self, buf: &[u8]) -> std::io::Result<()>;
    fn flush_handle(&mut self) -> std::io::Result<()>;
    fn verify_post_zero_unchanged(&mut self, overwrite_len: u64) -> Result<(), MigrationError>;
    fn verify_all_zeros_before_truncate(&mut self, overwrite_len: u64) -> Result<(), MigrationError>;
    fn sync_all_handle(&self) -> std::io::Result<()>;
    fn set_len_zero(&self) -> std::io::Result<()>;
    fn metadata_len(&self) -> std::io::Result<u64>;
}

impl ShredHandle for std::fs::File {
    fn write_all_zeros(&mut self, buf: &[u8]) -> std::io::Result<()> {
        self.write_all(buf)
    }

    fn flush_handle(&mut self) -> std::io::Result<()> {
        self.flush()
    }

    fn verify_post_zero_unchanged(&mut self, overwrite_len: u64) -> Result<(), MigrationError> {
        let post_zero_meta = self
            .metadata()
            .map_err(|e| MigrationError::IoError(e.to_string()))?;
        let mut post_zero_eof = [0u8; 1];
        let appended_after_zero = self
            .read(&mut post_zero_eof)
            .map_err(|e| MigrationError::IoError(e.to_string()))?;
        if post_zero_meta.len() != overwrite_len || appended_after_zero != 0 {
            return Err(MigrationError::SecureShredRefused(
                "source_file_modified_during_shred".to_string(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if post_zero_meta.nlink() > 1 {
                return Err(MigrationError::SecureShredRefused(
                    "source_file_modified_during_shred".to_string(),
                ));
            }
        }
        Ok(())
    }

    fn verify_all_zeros_before_truncate(&mut self, overwrite_len: u64) -> Result<(), MigrationError> {
        verify_file_all_zeros_before_truncate(self, overwrite_len, || {})
    }

    fn sync_all_handle(&self) -> std::io::Result<()> {
        self.sync_all()
    }

    fn set_len_zero(&self) -> std::io::Result<()> {
        self.set_len(0)
    }

    fn metadata_len(&self) -> std::io::Result<u64> {
        Ok(self.metadata()?.len())
    }
}

/// Re-reads the entire open file after `sync_all` in 8 KB chunks to confirm every byte is zero,
/// and compares `(len, nlink, mtime, ctime)` before vs after the scan so even a concurrent
/// same-length overwrite of an already-scanned earlier chunk aborts before truncation (`F1114`/`F1122`).
fn verify_file_all_zeros_before_truncate<H: FnOnce()>(
    file: &mut std::fs::File,
    overwrite_len: u64,
    after_first_chunk: H,
) -> Result<(), MigrationError> {
    let meta = file
        .metadata()
        .map_err(|e| MigrationError::IoError(e.to_string()))?;
    if meta.len() != overwrite_len {
        return Err(MigrationError::SecureShredRefused(
            "source_file_modified_during_shred".to_string(),
        ));
    }
    #[cfg(unix)]
    let (pre_mtime, pre_mtime_nsec, pre_ctime, pre_ctime_nsec) = {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return Err(MigrationError::SecureShredRefused(
                "source_file_modified_during_shred".to_string(),
            ));
        }
        (meta.mtime(), meta.mtime_nsec(), meta.ctime(), meta.ctime_nsec())
    };
    file.seek(SeekFrom::Start(0))
        .map_err(|e| MigrationError::IoError(e.to_string()))?;
    let mut buf = [0u8; 8192];
    let mut total_read: u64 = 0;
    let mut hook = Some(after_first_chunk);
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| MigrationError::IoError(e.to_string()))?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n)
            && chunk.iter().any(|&b| b != 0)
        {
            return Err(MigrationError::SecureShredRefused(
                "source_file_modified_during_shred".to_string(),
            ));
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > overwrite_len {
            return Err(MigrationError::SecureShredRefused(
                "source_file_modified_during_shred".to_string(),
            ));
        }
        if let Some(cb) = hook.take() {
            cb();
        }
    }
    let post_meta = file
        .metadata()
        .map_err(|e| MigrationError::IoError(e.to_string()))?;
    if total_read != overwrite_len || post_meta.len() != overwrite_len {
        return Err(MigrationError::SecureShredRefused(
            "source_file_modified_during_shred".to_string(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if post_meta.nlink() > 1
            || post_meta.mtime() != pre_mtime
            || post_meta.mtime_nsec() != pre_mtime_nsec
            || post_meta.ctime() != pre_ctime
            || post_meta.ctime_nsec() != pre_ctime_nsec
        {
            return Err(MigrationError::SecureShredRefused(
                "source_file_modified_during_shred".to_string(),
            ));
        }
    }
    Ok(())
}

/// Core destructive shred sequence operating strictly on a single verified open handle:
/// 1. Overwrite `overwrite_len` bytes with zeros and flush.
/// 2. Verify no concurrent writer appended or linked the file.
/// 3. Persist zero-overwritten blocks to storage (`sync_all`) BEFORE truncating (`F1100`);
///    if persistence fails, abort immediately without truncating or deleting.
/// 4. Re-verify through the same handle that length, link count, and EVERY byte are still zero
///    immediately before truncating (`F1111`/`F1114`), catching both appends and same-length overwrites.
/// 5. Truncate to 0 bytes, persist truncation (`sync_all`), and confirm length is 0.
/// 6. Execute deletion while the verified handle is STILL open and locked/share-restricted (`F1101`).
fn zero_sync_truncate_and_delete<H, D>(
    handle: &mut H,
    overwrite_len: u64,
    delete_while_open: D,
) -> Result<(), MigrationError>
where
    H: ShredHandle,
    D: FnOnce(&H) -> Result<(), MigrationError>,
{
    let zero_chunk = [0u8; 8192];
    let mut remaining = overwrite_len;
    while remaining > 0 {
        let chunk_len = usize::try_from(remaining.min(zero_chunk.len() as u64)).unwrap_or(0);
        if let Some(slice) = zero_chunk.get(..chunk_len) {
            handle
                .write_all_zeros(slice)
                .map_err(|e| MigrationError::IoError(e.to_string()))?;
        }
        remaining = remaining.saturating_sub(chunk_len as u64);
    }
    handle
        .flush_handle()
        .map_err(|e| MigrationError::IoError(e.to_string()))?;
    handle.verify_post_zero_unchanged(overwrite_len)?;
    handle
        .sync_all_handle()
        .map_err(|e| MigrationError::IoError(e.to_string()))?;
    // Unix `flock` is advisory (`F1111`/`F1114`): re-verify length, links, and zero contents
    // immediately before `set_len(0)` so neither appends nor same-length overwrites during
    // `sync_all` can be silently truncated.
    handle.verify_all_zeros_before_truncate(overwrite_len)?;
    handle
        .set_len_zero()
        .map_err(|e| MigrationError::IoError(e.to_string()))?;
    handle
        .sync_all_handle()
        .map_err(|e| MigrationError::IoError(e.to_string()))?;
    if handle
        .metadata_len()
        .map_err(|e| MigrationError::IoError(e.to_string()))?
        != 0
    {
        return Err(MigrationError::SecureShredRefused(
            "source_file_replaced_before_unlink".to_string(),
        ));
    }
    delete_while_open(handle)
}

/// Same as [`secure_shred_verified_export_file_with`], additionally accepting a handle-bound
/// deletion callback (`delete_open_handle`) executed while the verified file handle is still open.
///
/// On Windows (`#[cfg(not(unix))]`), `delete_open_handle` is REQUIRED (e.g.
/// `SetFileInformationByHandle` with delete disposition) so the verified file object is marked
/// for deletion before closing the handle, eliminating any post-close path-replacement race.
pub fn secure_shred_verified_export_file_with_delete<F, D>(
    path: &Path,
    expected_sha256: Option<&[u8; 32]>,
    expected_identity: Option<ExportFileIdentity>,
    max_bytes: usize,
    identity_of: F,
    delete_open_handle: Option<D>,
) -> Result<(), MigrationError>
where
    F: FnOnce(&std::fs::File, &std::fs::Metadata) -> Option<ExportFileIdentity>,
    D: FnOnce(&std::fs::File) -> Result<(), MigrationError>,
{
    #[cfg(not(unix))]
    let delete_open_handle = delete_open_handle.ok_or_else(|| {
        MigrationError::SecureShredRefused("handle_delete_callback_required".to_string())
    })?;

    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if !matches!(ext.as_str(), "1pux" | "csv" | "json" | "cxf") {
        return Err(MigrationError::SecureShredRefused(
            "only_export_extensions_allowed".to_string(),
        ));
    }

    let effective_max = (max_bytes as u64).min((zip_inflate::MAX_ARCHIVE_BYTES as u64) * 2);
    let sym_meta = std::fs::symlink_metadata(path)
        .map_err(|e| MigrationError::IoError(e.to_string()))?;
    if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
        return Err(MigrationError::SecureShredRefused(
            "target_must_be_regular_file".to_string(),
        ));
    }
    if sym_meta.len() > effective_max {
        return Err(MigrationError::SecureShredRefused(
            "file_too_large_for_export_shred".to_string(),
        ));
    }

    // Refuse in-place zero-overwrite when other hardlinks share this inode so shredding a
    // selected export file can never destroy another backup path (`F237`/`F255`).
    #[cfg(unix)]
    let (sym_dev, sym_ino) = {
        use std::os::unix::fs::MetadataExt;
        if sym_meta.nlink() > 1 {
            return Err(MigrationError::SecureShredRefused(
                "refusing_to_shred_hardlinked_file".to_string(),
            ));
        }
        (sym_meta.dev(), sym_meta.ino())
    };

    // Open ONE read+write handle so digest verification, zero-overwrite, and deletion operate on
    // the exact same kernel file object (`F524`/`F1101`). On Windows, request `DELETE` alongside
    // read/write and restrict sharing to `FILE_SHARE_READ` (`0x1`) so concurrent writers,
    // renamers, and deleters are blocked until we schedule deletion on this exact open handle.
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const GENERIC_READ: u32 = 0x8000_0000;
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const DELETE: u32 = 0x0001_0000;
        opts.access_mode(GENERIC_READ | GENERIC_WRITE | DELETE);
        opts.share_mode(0x0000_0001); // FILE_SHARE_READ (blocks concurrent WRITE and DELETE/rename)
    }
    let mut file = opts
        .open(path)
        .map_err(|e| MigrationError::IoError(e.to_string()))?;

    // On Unix, acquire a non-blocking exclusive advisory lock (`flock`) on this open file handle
    // AND snapshot nanosecond `(size, mtime, ctime)` before reading (`F540`) so concurrent writers
    // modifying or appending to the same inode during SHA-256 verification are detected & refused
    // before any destructive zero-overwrite or truncation occurs.
    #[cfg(unix)]
    file.try_lock().map_err(|_| {
        MigrationError::SecureShredRefused("source_file_busy_or_locked".to_string())
    })?;

    let handle_meta = file
        .metadata()
        .map_err(|e| MigrationError::IoError(e.to_string()))?;
    if !handle_meta.file_type().is_file() {
        return Err(MigrationError::SecureShredRefused(
            "target_must_be_regular_file".to_string(),
        ));
    }
    if handle_meta.len() > effective_max {
        return Err(MigrationError::SecureShredRefused(
            "file_too_large_for_export_shred".to_string(),
        ));
    }
    if let Some(exp_id) = expected_identity
        && identity_of(&file, &handle_meta) != Some(exp_id)
    {
        return Err(MigrationError::SecureShredRefused(
            "source_file_identity_changed".to_string(),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if handle_meta.dev() != sym_dev || handle_meta.ino() != sym_ino {
            return Err(MigrationError::SecureShredRefused(
                "source_file_replaced_during_open".to_string(),
            ));
        }
        if handle_meta.nlink() > 1 {
            return Err(MigrationError::SecureShredRefused(
                "refusing_to_shred_hardlinked_file".to_string(),
            ));
        }
    }

    // On Unix without a custom delete callback, verify & acquire the isolated `0700` staging
    // directory BEFORE final content/timestamp/identity verification and BEFORE writing a single
    // zero byte (`F1113`/`F1121`). That guarantees:
    // 1. An unwritable parent directory (`EACCES`/`EROFS`/etc.) fails while the file is 100% intact.
    // 2. Zero extra filesystem operations occur between the final pre-write checks and the first
    //    zero-overwrite; if verification fails, `UnixStagingDir::drop` cleans up the empty dir.
    // Under macOS App Sandbox with a single-file `.fileImporter` grant (`APP_SANDBOX_CONTAINER_ID`
    // + `EPERM` on sibling `mkdir`), parent creation is disallowed while unlinking the selected
    // file itself is granted under `NSFileCoordinator(.forDeleting)`; in that case `staging_dir`
    // is `None` and the inode-pinned direct unlink runs.
    #[cfg(unix)]
    let mut precreated_staging = if delete_open_handle.is_none() {
        prepare_unix_staging_dir(path)?
    } else {
        None
    };

    #[cfg(unix)]
    let (pre_len, pre_mtime, pre_mtime_nsec, pre_ctime, pre_ctime_nsec) = {
        use std::os::unix::fs::MetadataExt;
        let fresh_meta = file
            .metadata()
            .map_err(|e| MigrationError::IoError(e.to_string()))?;
        if fresh_meta.len() > effective_max {
            return Err(MigrationError::SecureShredRefused(
                "file_too_large_for_export_shred".to_string(),
            ));
        }
        if fresh_meta.dev() != sym_dev || fresh_meta.ino() != sym_ino {
            return Err(MigrationError::SecureShredRefused(
                "source_file_replaced_during_open".to_string(),
            ));
        }
        if fresh_meta.nlink() > 1 {
            return Err(MigrationError::SecureShredRefused(
                "refusing_to_shred_hardlinked_file".to_string(),
            ));
        }
        (
            fresh_meta.len(),
            fresh_meta.mtime(),
            fresh_meta.mtime_nsec(),
            fresh_meta.ctime(),
            fresh_meta.ctime_nsec(),
        )
    };

    #[cfg(windows)]
    {
        let post_open_sym = std::fs::symlink_metadata(path)
            .map_err(|e| MigrationError::IoError(e.to_string()))?;
        if post_open_sym.file_type().is_symlink() || !post_open_sym.file_type().is_file() {
            return Err(MigrationError::SecureShredRefused(
                "target_must_be_regular_file".to_string(),
            ));
        }
        let out = std::process::Command::new("fsutil")
            .args(["hardlink", "list"])
            .arg(path)
            .output()
            .map_err(|_| {
                MigrationError::SecureShredRefused("unable_to_verify_hardlink_count".to_string())
            })?;
        if !out.status.success() {
            return Err(MigrationError::SecureShredRefused(
                "unable_to_verify_hardlink_count".to_string(),
            ));
        }
        match count_fsutil_hardlink_lines(&out.stdout) {
            Some(1) => {}
            Some(n) if n > 1 => {
                return Err(MigrationError::SecureShredRefused(
                    "refusing_to_shred_hardlinked_file".to_string(),
                ));
            }
            _ => {
                return Err(MigrationError::SecureShredRefused(
                    "unable_to_verify_hardlink_count".to_string(),
                ));
            }
        }
    }

    let overwrite_len = if let Some(expected) = expected_sha256 {
        let mut contents = Vec::new();
        let read_limit = effective_max.saturating_add(1);
        std::io::Read::by_ref(&mut file)
            .take(read_limit)
            .read_to_end(&mut contents)
            .map_err(|e| {
                contents.zeroize();
                MigrationError::IoError(e.to_string())
            })?;
        if (contents.len() as u64) > effective_max {
            contents.zeroize();
            return Err(MigrationError::SecureShredRefused(
                "file_too_large_for_export_shred".to_string(),
            ));
        }
        let actual = keyfold_crypto::sha256_bytes(&contents);
        let content_len = contents.len() as u64;
        contents.zeroize();
        if actual != *expected {
            return Err(MigrationError::SecureShredRefused(
                "source_file_modified_since_preview".to_string(),
            ));
        }
        // Re-check for any concurrent in-place write or append during reading/hashing BEFORE
        // seeking or writing a single zero byte (`F540`).
        let mut eof_probe = [0u8; 1];
        if file
            .read(&mut eof_probe)
            .map_err(|e| MigrationError::IoError(e.to_string()))?
            != 0
        {
            return Err(MigrationError::SecureShredRefused(
                "source_file_modified_during_shred".to_string(),
            ));
        }
        let post_hash_meta = file
            .metadata()
            .map_err(|e| MigrationError::IoError(e.to_string()))?;
        if post_hash_meta.len() != content_len {
            return Err(MigrationError::SecureShredRefused(
                "source_file_modified_during_shred".to_string(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if post_hash_meta.len() != pre_len
                || post_hash_meta.nlink() > 1
                || post_hash_meta.mtime() != pre_mtime
                || post_hash_meta.mtime_nsec() != pre_mtime_nsec
                || post_hash_meta.ctime() != pre_ctime
                || post_hash_meta.ctime_nsec() != pre_ctime_nsec
            {
                return Err(MigrationError::SecureShredRefused(
                    "source_file_modified_during_shred".to_string(),
                ));
            }
            let pre_write_sym = std::fs::symlink_metadata(path)
                .map_err(|e| MigrationError::IoError(e.to_string()))?;
            if pre_write_sym.file_type().is_symlink()
                || !pre_write_sym.file_type().is_file()
                || pre_write_sym.dev() != sym_dev
                || pre_write_sym.ino() != sym_ino
                || pre_write_sym.nlink() > 1
            {
                return Err(MigrationError::SecureShredRefused(
                    "source_file_replaced_before_overwrite".to_string(),
                ));
            }
        }
        file.seek(SeekFrom::Start(0))
            .map_err(|e| MigrationError::IoError(e.to_string()))?;
        content_len
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let pre_write_sym = std::fs::symlink_metadata(path)
                .map_err(|e| MigrationError::IoError(e.to_string()))?;
            if pre_write_sym.file_type().is_symlink()
                || !pre_write_sym.file_type().is_file()
                || pre_write_sym.dev() != sym_dev
                || pre_write_sym.ino() != sym_ino
                || pre_write_sym.nlink() > 1
            {
                return Err(MigrationError::SecureShredRefused(
                    "source_file_replaced_before_overwrite".to_string(),
                ));
            }
            pre_len
        }
        #[cfg(not(unix))]
        {
            handle_meta.len()
        }
    };

    let delete_result = zero_sync_truncate_and_delete(&mut file, overwrite_len, |open_file| {
        #[cfg(unix)]
        {
            if let Some(custom_delete) = delete_open_handle {
                verify_unix_open_and_path_inode(open_file, path, sym_dev, sym_ino)?;
                custom_delete(open_file)
            } else if let Some(staging) = precreated_staging.take() {
                unix_stage_and_unlink_verified_inode_in_dir(open_file, path, sym_dev, sym_ino, staging, || {})
            } else {
                // Single-file macOS App Sandbox fallback (`F1113`): verify both the open handle
                // and `symlink_metadata(path)` right before `remove_file(path)` under the caller's
                // `NSFileCoordinator(.forDeleting)` lock.
                verify_unix_open_and_path_inode(open_file, path, sym_dev, sym_ino)?;
                std::fs::remove_file(path).map_err(|e| MigrationError::IoError(e.to_string()))
            }
        }

        #[cfg(not(unix))]
        {
            // Schedule deletion directly through the still-open, share-restricted handle (`F1101`)
            // so the OS deletes this exact verified kernel file object on close without ever
            // re-resolving `path`.
            delete_open_handle(open_file)
        }
    });
    drop(file);
    delete_result
}

/// RAII guard for a freshly created private (`0700`) staging directory so early errors never leak
/// an empty `.keyfold-shred-*` directory. Disarming leaves the directory intact when an unverified
/// replacement file had to be preserved inside it.
#[cfg(unix)]
struct UnixStagingDir {
    path: std::path::PathBuf,
    cleanup_on_drop: bool,
}

#[cfg(unix)]
impl UnixStagingDir {
    fn disarm(&mut self) {
        self.cleanup_on_drop = false;
    }
}

#[cfg(unix)]
impl Drop for UnixStagingDir {
    fn drop(&mut self) {
        if self.cleanup_on_drop {
            let _ = std::fs::remove_dir(&self.path);
        }
    }
}

#[cfg(unix)]
fn unix_meta_matches_verified_empty(meta: &std::fs::Metadata, sym_dev: u64, sym_ino: u64) -> bool {
    use std::os::unix::fs::MetadataExt;
    !meta.file_type().is_symlink()
        && meta.file_type().is_file()
        && meta.dev() == sym_dev
        && meta.ino() == sym_ino
        && meta.nlink() == 1
        && meta.len() == 0
}

#[cfg(unix)]
fn verify_unix_open_and_path_inode(
    open_file: &std::fs::File,
    path: &Path,
    sym_dev: u64,
    sym_ino: u64,
) -> Result<(), MigrationError> {
    let handle_meta = open_file
        .metadata()
        .map_err(|e| MigrationError::IoError(e.to_string()))?;
    let path_meta = std::fs::symlink_metadata(path)
        .map_err(|e| MigrationError::IoError(e.to_string()))?;
    if !unix_meta_matches_verified_empty(&handle_meta, sym_dev, sym_ino)
        || !unix_meta_matches_verified_empty(&path_meta, sym_dev, sym_ino)
    {
        return Err(MigrationError::SecureShredRefused(
            "source_file_replaced_before_unlink".to_string(),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn prepare_unix_staging_dir(path: &Path) -> Result<Option<UnixStagingDir>, MigrationError> {
    use std::os::unix::fs::DirBuilderExt;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    for _ in 0..8 {
        let mut rand_bytes = [0u8; 16];
        keyfold_crypto::fill_random(&mut rand_bytes)
            .map_err(|e| MigrationError::IoError(format!("rng_failed:{e}")))?;
        let mut name = String::with_capacity(16 + 32);
        name.push_str(".keyfold-shred-");
        for b in rand_bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut name, "{b:02x}");
        }
        let candidate = parent.join(name);
        match std::fs::DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => {
                return Ok(Some(UnixStagingDir {
                    path: candidate,
                    cleanup_on_drop: true,
                }));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e)
                if cfg!(target_os = "macos")
                    && e.raw_os_error() == Some(1)
                    && std::env::var_os("APP_SANDBOX_CONTAINER_ID").is_some() =>
            {
                return Ok(None);
            }
            Err(e) => return Err(MigrationError::IoError(e.to_string())),
        }
    }
    Err(MigrationError::IoError(
        "unable_to_create_shred_staging_dir".to_string(),
    ))
}

/// Stages `path` into a pre-created private (`0700`) sibling directory before unlinking,
/// verifying `(dev, ino, nlink, len == 0)` AFTER isolation (`F1112`) so a concurrent swap at
/// `path` can never cause `remove_file` to destroy an unverified replacement file.
#[cfg(unix)]
fn unix_stage_and_unlink_verified_inode_in_dir<H: FnOnce()>(
    open_file: &std::fs::File,
    path: &Path,
    sym_dev: u64,
    sym_ino: u64,
    mut staging: UnixStagingDir,
    before_stage_rename: H,
) -> Result<(), MigrationError> {
    use std::os::unix::fs::MetadataExt;

    // Fast-fail before touching the directory if `path` or `open_file` already changed.
    verify_unix_open_and_path_inode(open_file, path, sym_dev, sym_ino)?;
    let staged = staging.path.join("target");

    before_stage_rename();

    std::fs::rename(path, &staged).map_err(|e| MigrationError::IoError(e.to_string()))?;

    // Re-verify identity inside our private isolated directory before unlinking.
    let staged_meta = match std::fs::symlink_metadata(&staged) {
        Ok(m) => m,
        Err(e) => {
            staging.disarm();
            return Err(MigrationError::IoError(e.to_string()));
        }
    };
    let handle_post = match open_file.metadata() {
        Ok(m) => m,
        Err(e) => {
            staging.disarm();
            return Err(MigrationError::IoError(e.to_string()));
        }
    };
    if unix_meta_matches_verified_empty(&staged_meta, sym_dev, sym_ino)
        && unix_meta_matches_verified_empty(&handle_post, sym_dev, sym_ino)
    {
        std::fs::remove_file(&staged).map_err(|e| MigrationError::IoError(e.to_string()))?;
        return Ok(());
    }

    // Mismatch: a concurrent replacement entered `path` before `rename`!
    // NEVER delete `staged`. Atomically restore it to `path` without clobbering anything at `path`;
    // if `path` is already occupied again, disarm cleanup so `staged` stays safely intact.
    let mut restored_ok = false;
    if staged_meta.file_type().is_symlink() {
        if let Ok(target) = std::fs::read_link(&staged)
            && std::os::unix::fs::symlink(&target, path).is_ok()
        {
            let _ = std::fs::remove_file(&staged);
            restored_ok = true;
        }
    } else if staged_meta.file_type().is_file()
        && std::fs::hard_link(&staged, path).is_ok()
        && let Ok(restored) = std::fs::symlink_metadata(path)
        && restored.dev() == staged_meta.dev()
        && restored.ino() == staged_meta.ino()
    {
        let _ = std::fs::remove_file(&staged);
        restored_ok = true;
    }
    if !restored_ok {
        staging.disarm();
    }

    Err(MigrationError::SecureShredRefused(
        "source_file_replaced_before_unlink".to_string(),
    ))
}

#[cfg(test)]
mod shred_tests {
    use super::*;
    use std::cell::RefCell;

    struct SpyShredHandle {
        events: RefCell<Vec<&'static str>>,
        written_zeros: u64,
        len: std::cell::Cell<u64>,
        fail_sync_on_call: Option<usize>,
        append_during_first_sync: u64,
        overwrite_nonzero_during_first_sync: bool,
        contains_nonzero: std::cell::Cell<bool>,
        sync_calls: std::cell::Cell<usize>,
        open: bool,
    }

    impl SpyShredHandle {
        fn new(initial_len: u64, fail_sync_on_call: Option<usize>) -> Self {
            Self {
                events: RefCell::new(Vec::new()),
                written_zeros: 0,
                len: std::cell::Cell::new(initial_len),
                fail_sync_on_call,
                append_during_first_sync: 0,
                overwrite_nonzero_during_first_sync: false,
                contains_nonzero: std::cell::Cell::new(false),
                sync_calls: std::cell::Cell::new(0),
                open: true,
            }
        }
    }

    impl ShredHandle for SpyShredHandle {
        fn write_all_zeros(&mut self, buf: &[u8]) -> std::io::Result<()> {
            assert!(buf.iter().all(|&b| b == 0));
            self.written_zeros += buf.len() as u64;
            self.events.borrow_mut().push("write_zeros");
            Ok(())
        }

        fn flush_handle(&mut self) -> std::io::Result<()> {
            self.events.borrow_mut().push("flush");
            Ok(())
        }

        fn verify_post_zero_unchanged(&mut self, overwrite_len: u64) -> Result<(), MigrationError> {
            self.events.borrow_mut().push("verify_post_zero");
            if self.len.get() != overwrite_len {
                return Err(MigrationError::SecureShredRefused(
                    "source_file_modified_during_shred".to_string(),
                ));
            }
            Ok(())
        }

        fn verify_all_zeros_before_truncate(&mut self, overwrite_len: u64) -> Result<(), MigrationError> {
            self.events.borrow_mut().push("verify_all_zeros");
            if self.len.get() != overwrite_len || self.contains_nonzero.get() {
                return Err(MigrationError::SecureShredRefused(
                    "source_file_modified_during_shred".to_string(),
                ));
            }
            Ok(())
        }

        fn sync_all_handle(&self) -> std::io::Result<()> {
            let n = self.sync_calls.get() + 1;
            self.sync_calls.set(n);
            self.events.borrow_mut().push("sync_all");
            if n == 1 && self.append_during_first_sync > 0 {
                self.len.set(self.len.get() + self.append_during_first_sync);
            }
            if n == 1 && self.overwrite_nonzero_during_first_sync {
                self.contains_nonzero.set(true);
            }
            if self.fail_sync_on_call == Some(n) {
                return Err(std::io::Error::other("simulated_sync_failure"));
            }
            Ok(())
        }

        fn set_len_zero(&self) -> std::io::Result<()> {
            self.events.borrow_mut().push("set_len_0");
            self.len.set(0);
            Ok(())
        }

        fn metadata_len(&self) -> std::io::Result<u64> {
            Ok(self.len.get())
        }
    }

    #[test]
    fn shred_syncs_zero_writes_before_truncating_and_deletes_while_handle_is_open() {
        let mut spy = SpyShredHandle::new(64, None);
        let mut deleted_while_open = false;
        let res = zero_sync_truncate_and_delete(&mut spy, 64, |h| {
            h.events.borrow_mut().push("delete_open_handle");
            assert!(h.open);
            assert_eq!(h.len.get(), 0);
            deleted_while_open = true;
            Ok(())
        });
        assert!(res.is_ok());
        assert!(deleted_while_open);
        assert_eq!(spy.written_zeros, 64);
        assert_eq!(
            *spy.events.borrow(),
            vec![
                "write_zeros",
                "flush",
                "verify_post_zero",
                "sync_all",
                "verify_all_zeros",
                "set_len_0",
                "sync_all",
                "delete_open_handle",
            ]
        );
    }

    #[test]
    fn shred_aborts_before_truncating_when_bytes_are_appended_during_pre_truncate_sync() {
        let mut spy = SpyShredHandle::new(64, None);
        spy.append_during_first_sync = 16;
        let mut delete_called = false;
        let err = zero_sync_truncate_and_delete(&mut spy, 64, |_| {
            delete_called = true;
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(
            err,
            MigrationError::SecureShredRefused(ref r) if r == "source_file_modified_during_shred"
        ));
        assert!(!delete_called);
        assert_eq!(spy.len.get(), 80);
        assert_eq!(
            *spy.events.borrow(),
            vec![
                "write_zeros",
                "flush",
                "verify_post_zero",
                "sync_all",
                "verify_all_zeros",
            ]
        );
    }

    #[test]
    fn shred_aborts_before_truncating_on_same_length_in_place_overwrite_during_sync() {
        // Spy verification (`F1114`): same-length non-zero rewrite during `sync_all` blocks `set_len(0)`.
        let mut spy = SpyShredHandle::new(64, None);
        spy.overwrite_nonzero_during_first_sync = true;
        let mut delete_called = false;
        let err = zero_sync_truncate_and_delete(&mut spy, 64, |_| {
            delete_called = true;
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(
            err,
            MigrationError::SecureShredRefused(ref r) if r == "source_file_modified_during_shred"
        ));
        assert!(!delete_called);
        assert_eq!(spy.len.get(), 64);
        assert_eq!(
            *spy.events.borrow(),
            vec![
                "write_zeros",
                "flush",
                "verify_post_zero",
                "sync_all",
                "verify_all_zeros",
            ]
        );

        // Real-file verification of `File::verify_all_zeros_before_truncate`:
        let uniq = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("kf-same-len-{}-{uniq}.cxf", std::process::id()));
        std::fs::write(&path, vec![0u8; 64]).unwrap();
        let mut f = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        f.verify_all_zeros_before_truncate(64).unwrap();
        // Concurrent process overwrites in-place with exact same length (64 bytes, non-zero).
        let mut other = OpenOptions::new().write(true).open(&path).unwrap();
        other.write_all(&[b'N'; 64]).unwrap();
        other.flush().unwrap();
        drop(other);
        let file_err = f.verify_all_zeros_before_truncate(64).unwrap_err();
        assert!(matches!(
            file_err,
            MigrationError::SecureShredRefused(ref r) if r == "source_file_modified_during_shred"
        ));
        drop(f);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn shred_aborts_before_truncating_or_deleting_when_pre_truncate_sync_fails() {
        let mut spy = SpyShredHandle::new(64, Some(1));
        let mut delete_called = false;
        let err = zero_sync_truncate_and_delete(&mut spy, 64, |_| {
            delete_called = true;
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(err, MigrationError::IoError(msg) if msg.contains("simulated_sync_failure")));
        assert!(!delete_called);
        assert_eq!(spy.len.get(), 64);
        assert_eq!(
            *spy.events.borrow(),
            vec!["write_zeros", "flush", "verify_post_zero", "sync_all"]
        );
    }

    #[test]
    fn shred_aborts_before_deleting_when_post_truncate_sync_fails() {
        let mut spy = SpyShredHandle::new(64, Some(2));
        let mut delete_called = false;
        let err = zero_sync_truncate_and_delete(&mut spy, 64, |_| {
            delete_called = true;
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(err, MigrationError::IoError(msg) if msg.contains("simulated_sync_failure")));
        assert!(!delete_called);
        assert_eq!(
            *spy.events.borrow(),
            vec![
                "write_zeros",
                "flush",
                "verify_post_zero",
                "sync_all",
                "verify_all_zeros",
                "set_len_0",
                "sync_all",
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_stage_and_unlink_never_deletes_replacement_swapped_right_before_rename() {
        use std::os::unix::fs::MetadataExt;
        let uniq = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("kf-stage-unlink-{}-{uniq}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        // Case 1: Path replaced right before staging rename; replacement MUST be restored intact.
        let path = dir.join("export.cxf");
        std::fs::write(&path, b"").unwrap();
        let open_file = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        let meta = open_file.metadata().unwrap();
        let staging1 = prepare_unix_staging_dir(&path).unwrap().unwrap();
        let replacement = dir.join("incoming.cxf");
        let err = unix_stage_and_unlink_verified_inode_in_dir(
            &open_file,
            &path,
            meta.dev(),
            meta.ino(),
            staging1,
            || {
                std::fs::write(&replacement, b"FRESH_UNVERIFIED_EXPORT").unwrap();
                std::fs::rename(&replacement, &path).unwrap();
            },
        )
        .unwrap_err();
        assert!(matches!(
            err,
            MigrationError::SecureShredRefused(ref r) if r == "source_file_replaced_before_unlink"
        ));
        assert_eq!(std::fs::read(&path).unwrap(), b"FRESH_UNVERIFIED_EXPORT");
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".keyfold-shred-"))
            .collect();
        assert!(leftovers.is_empty(), "staging dir should be cleaned after atomic restore");
        drop(open_file);

        // Case 2: Normal verified unlink removes both file and private staging directory.
        let clean_path = dir.join("clean.cxf");
        std::fs::write(&clean_path, b"").unwrap();
        let clean_file = OpenOptions::new().read(true).write(true).open(&clean_path).unwrap();
        let clean_meta = clean_file.metadata().unwrap();
        let staging2 = prepare_unix_staging_dir(&clean_path).unwrap().unwrap();
        unix_stage_and_unlink_verified_inode_in_dir(
            &clean_file,
            &clean_path,
            clean_meta.dev(),
            clean_meta.ino(),
            staging2,
            || {},
        )
        .unwrap();
        assert!(!clean_path.exists());
        let leftovers2: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".keyfold-shred-"))
            .collect();
        assert!(leftovers2.is_empty(), "staging dir must be removed after verified unlink");
        drop(clean_file);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn unix_shred_refuses_before_zeroing_when_parent_dir_disallows_creating_staging_dir() {
        use std::os::unix::fs::PermissionsExt;
        let uniq = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("kf-ro-parent-{}-{uniq}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("export.cxf");
        let payload = b"KEEP_INTACT_ON_UNWRITABLE_PARENT";
        std::fs::write(&path, payload).unwrap();
        let sha = keyfold_crypto::sha256_bytes(payload);
        // Make parent read+execute only (0555) while the file itself stays writable (0644).
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let res = secure_shred_verified_export_file(&path, Some(&sha), 1024 * 1024);
        // Restore directory permissions immediately before assertions so cleanup always succeeds.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(res.is_err(), "unwritable parent directory must fail shred");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            payload,
            "failed shred MUST NOT zero or truncate the file when staging dir cannot be created (`F1113`)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn unix_shred_cleans_up_precreated_staging_dir_when_sha256_mismatch_refuses() {
        let uniq = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("kf-stage-cleanup-{}-{uniq}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("export.cxf");
        let payload = b"MODIFIED_AFTER_PREVIEW";
        std::fs::write(&path, payload).unwrap();
        let wrong_sha = keyfold_crypto::sha256_bytes(b"ORIGINAL_AT_PREVIEW");

        let err = secure_shred_verified_export_file(&path, Some(&wrong_sha), 1024 * 1024).unwrap_err();
        assert!(matches!(
            err,
            MigrationError::SecureShredRefused(ref r) if r == "source_file_modified_since_preview"
        ));
        assert_eq!(std::fs::read(&path).unwrap(), payload);
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".keyfold-shred-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "precreated staging dir must be removed on early verification refusal (`F1121`)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn unix_zero_scan_rejects_same_length_rewrite_of_already_scanned_first_chunk() {
        let uniq = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("kf-zeroscan-{}-{uniq}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("large-zero.cxf");
        let total_len: usize = 8192 * 3;
        std::fs::write(&path, vec![0u8; total_len]).unwrap();

        let mut file = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        file.sync_all().unwrap();
        let path_clone = path.clone();
        let err = verify_file_all_zeros_before_truncate(&mut file, total_len as u64, || {
            // Wait briefly so coarse filesystem mtime/ctime clocks advance deterministically,
            // then overwrite bytes in chunk 0 (ALREADY scanned as zeros!) keeping identical file length.
            std::thread::sleep(std::time::Duration::from_millis(5));
            let mut concurrent = OpenOptions::new().write(true).open(&path_clone).unwrap();
            concurrent.seek(SeekFrom::Start(0)).unwrap();
            concurrent.write_all(b"CONCURRENT_WRITE").unwrap();
            concurrent.sync_all().unwrap();
        })
        .unwrap_err();
        assert!(
            matches!(err, MigrationError::SecureShredRefused(ref r) if r == "source_file_modified_during_shred"),
            "same-length rewrite of already-scanned chunk must abort truncation (`F1122`), got: {err:?}"
        );
        // Clean unchanged file must pass.
        std::fs::write(&path, vec![0u8; total_len]).unwrap();
        let mut clean = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        clean.sync_all().unwrap();
        verify_file_all_zeros_before_truncate(&mut clean, total_len as u64, || {}).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod tests;
