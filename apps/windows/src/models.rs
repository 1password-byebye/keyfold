//! Cross-platform Keyfold vault data models for Keyfold for Windows.
//!
//! 100% JSON-compatible with Apple (`Models.swift`), Android (`Models.kt`),
//! and Rust Native Host (`core/native-host/src/vault.rs`) so encrypted `KFR1`
//! objects sync transparently across macOS, iOS, Android, Chrome, and Windows.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Encoding};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn hex_to_bytes(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let raw = hex.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        let pair = std::str::from_utf8(raw.get(i..i + 2)?).ok()?;
        let b = u8::from_str_radix(pair, 16).ok()?;
        out.push(b);
        i += 2;
    }
    Some(out)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum HonestSyncState {
    LocalOnly,
    Queued {
        count: usize,
    },
    P2pVerified {
        #[serde(rename = "peerName")]
        peer_name: String,
        #[serde(rename = "verifiedAtMs")]
        verified_at_ms: u64,
    },
    PeerDeliveredPendingUnlock {
        #[serde(rename = "peerName")]
        peer_name: String,
        #[serde(rename = "deliveredAtMs")]
        delivered_at_ms: u64,
    },
    HubUnverified {
        #[serde(rename = "endpointHost")]
        endpoint_host: String,
        #[serde(rename = "pendingUploads")]
        pending_uploads: usize,
        #[serde(rename = "lastSyncAtMs")]
        last_sync_at_ms: Option<u64>,
    },
    HubOffline {
        #[serde(rename = "endpointHost")]
        endpoint_host: String,
        #[serde(rename = "pendingUploads")]
        pending_uploads: usize,
    },
    ConcurrentConflict {
        #[serde(rename = "branchCount")]
        branch_count: usize,
        #[serde(rename = "itemTitle")]
        item_title: String,
    },
    HistoryGapPaused {
        #[serde(rename = "missingParentShortHex")]
        missing_parent_short_hex: String,
    },
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum IdentityGlyph {
    #[default]
    User,
    Work,
    House,
    Shield,
    Star,
}

impl IdentityGlyph {
    pub fn from_raw(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "work" => Self::Work,
            "house" => Self::House,
            "shield" => Self::Shield,
            "star" => Self::Star,
            _ => Self::User,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Work => "work",
            Self::House => "house",
            Self::Shield => "shield",
            Self::Star => "star",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum VaultIcon {
    #[default]
    Lock,
    User,
    Work,
    House,
    Server,
    CreditCard,
    Shield,
    Star,
    Folder,
}

impl VaultIcon {
    pub fn from_raw(raw: &str) -> Self {
        match raw.trim() {
            "user" => Self::User,
            "work" => Self::Work,
            "house" => Self::House,
            "server" => Self::Server,
            "creditCard" => Self::CreditCard,
            "shield" => Self::Shield,
            "star" => Self::Star,
            "folder" => Self::Folder,
            _ => Self::Lock,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Lock => "lock",
            Self::User => "user",
            Self::Work => "work",
            Self::House => "house",
            Self::Server => "server",
            Self::CreditCard => "creditCard",
            Self::Shield => "shield",
            Self::Star => "star",
            Self::Folder => "folder",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum VaultColor {
    #[default]
    Indigo,
    Emerald,
    Amber,
    Rose,
    Violet,
    Teal,
    Slate,
}

impl VaultColor {
    pub const ALL: [Self; 7] = [
        Self::Indigo,
        Self::Emerald,
        Self::Amber,
        Self::Rose,
        Self::Violet,
        Self::Teal,
        Self::Slate,
    ];

    pub fn from_raw(raw: &str) -> Self {
        match raw.trim() {
            "emerald" => Self::Emerald,
            "amber" => Self::Amber,
            "rose" => Self::Rose,
            "violet" => Self::Violet,
            "teal" => Self::Teal,
            "slate" => Self::Slate,
            _ => Self::Indigo,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Indigo => "indigo",
            Self::Emerald => "emerald",
            Self::Amber => "amber",
            Self::Rose => "rose",
            Self::Violet => "violet",
            Self::Teal => "teal",
            Self::Slate => "slate",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultDeleteStrategy {
    MoveItems(String),
    DeleteItems,
}

fn default_vault_record_type() -> String {
    "vault".to_string()
}

fn default_item_record_type() -> String {
    "item".to_string()
}

/// Encrypted, DAG-synced vault container belonging to an account (`IdentityProfile`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VaultRecord {
    #[serde(default = "default_vault_record_type")]
    pub record_type: String,
    #[serde(default = "new_uuid")]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub icon: VaultIcon,
    #[serde(default)]
    pub color: VaultColor,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub is_deleted: bool,
    #[serde(default = "now_unix_ms")]
    pub created_at_ms: u64,
    #[serde(default = "now_unix_ms")]
    pub updated_at_ms: u64,
    #[serde(rename = "revisionIDBase64", default)]
    pub revision_id_base64: String,
    #[serde(rename = "objectIDHex", default)]
    pub object_id_hex: String,
    #[serde(default = "default_author")]
    pub author_device_name: String,
    #[serde(default = "default_key_gen")]
    pub key_generation: u32,
    #[serde(skip)]
    pub head_revision_ids: Vec<[u8; 32]>,
}

impl VaultRecord {
    pub fn revision_id_bytes(&self) -> Option<[u8; 32]> {
        let raw = Base64::decode_vec(&self.revision_id_base64).ok()?;
        raw.try_into().ok()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrustedPeer {
    pub id: String,
    pub name: String,
    #[serde(rename = "deviceIDHex")]
    pub device_id_hex: String,
    pub p256_fingerprint: String,
    pub mldsa65_fingerprint: String,
    pub last_verified_at_ms: Option<u64>,
    #[serde(default)]
    pub last_ciphertext_delivered_at_ms: Option<u64>,
    #[serde(default)]
    pub pending_versions: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SynologyHubConfig {
    #[serde(rename = "endpointURL")]
    pub endpoint_url: String,
    pub tls_fingerprint: String,
    pub device_auth_public_key_fingerprint: String,
    #[serde(default = "default_hub_token")]
    pub auth_token: String,
    #[serde(rename = "isApprovedByDSM", default)]
    pub is_approved_by_dsm: bool,
    #[serde(default)]
    pub is_simulated_offline: bool,
    pub last_synced_at_ms: Option<u64>,
}

fn default_hub_token() -> String {
    "keyfold-dev-token".to_string()
}

impl SynologyHubConfig {
    pub fn host_display(&self) -> String {
        if let Ok(url) = Url::parse(&self.endpoint_url)
            && let Some(host) = url.host_str()
        {
            return match url.port() {
                Some(p) => format!("{host}:{p}"),
                None => host.to_string(),
            };
        }
        self.endpoint_url.clone()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IdentityProfile {
    pub id: String,
    #[serde(rename = "vaultIDBase64", alias = "vaultID")]
    pub vault_id_base64: String,
    pub display_name: String,
    #[serde(default)]
    pub glyph: IdentityGlyph,
    #[serde(default = "default_key_gen")]
    pub key_generation: u32,
    #[serde(rename = "localDeviceIDBase64", alias = "localDeviceID")]
    pub local_device_id_base64: String,
    #[serde(default = "now_unix_ms")]
    pub created_at_ms: u64,
    #[serde(default)]
    pub trusted_peers: Vec<TrustedPeer>,
    #[serde(default)]
    pub synology_hub: Option<SynologyHubConfig>,
    #[serde(default)]
    pub last_peer_verified_at_ms: Option<u64>,
    #[serde(default)]
    pub last_peer_delivered_at_ms: Option<u64>,
    #[serde(default)]
    pub pending_peer_count: usize,
    #[serde(default)]
    pub pending_hub_count: usize,
    #[serde(default)]
    pub has_conflict: bool,
    #[serde(default)]
    pub conflict_item_title: Option<String>,
    #[serde(default)]
    pub missing_parent_hex: Option<String>,
    #[serde(default = "default_true")]
    pub sync_while_locked: bool,
    #[serde(default)]
    pub unverified_locked_object_count: usize,
    #[serde(rename = "defaultAccountIDs", default)]
    pub default_account_ids: BTreeMap<String, String>,
    /// Protected on disk via DPAPI-wrapped local LAN settings; NEVER written to plaintext `profiles.json`.
    #[serde(skip)]
    pub lan_discovery_key: Option<String>,
    /// Per-peer 256-bit `linkSecret` (Base64); NEVER written to plaintext `profiles.json`.
    #[serde(skip)]
    pub lan_links: BTreeMap<String, String>,
}

fn default_key_gen() -> u32 {
    1
}

impl IdentityProfile {
    pub fn vault_id_bytes(&self) -> Option<[u8; 16]> {
        let raw = Base64::decode_vec(&self.vault_id_base64).ok()?;
        raw.try_into().ok()
    }

    pub fn local_device_id_bytes(&self) -> Option<[u8; 16]> {
        let raw = Base64::decode_vec(&self.local_device_id_base64).ok()?;
        raw.try_into().ok()
    }

    pub fn space_id(&self) -> String {
        match self.vault_id_bytes() {
            Some(v) => format!("sp_{}", bytes_to_hex(&v)),
            None => "sp_invalid".to_string(),
        }
    }

    pub fn short_space_id(&self) -> String {
        let full = self.space_id();
        if full.len() > 14 {
            format!("{}…{}", &full[..9], &full[full.len() - 4..])
        } else {
            full
        }
    }

    pub fn total_queue_count(&self) -> usize {
        self.pending_peer_count.max(self.pending_hub_count)
    }

    pub fn honest_sync_state(&self) -> HonestSyncState {
        if let Some(ref missing) = self.missing_parent_hex {
            return HonestSyncState::HistoryGapPaused {
                missing_parent_short_hex: missing.clone(),
            };
        }
        if self.has_conflict {
            return HonestSyncState::ConcurrentConflict {
                branch_count: 2,
                item_title: self
                    .conflict_item_title
                    .clone()
                    .unwrap_or_else(|| "账号".to_string()),
            };
        }
        if let Some(ref hub) = self.synology_hub
            && hub.is_approved_by_dsm
            && hub.is_simulated_offline
        {
            return HonestSyncState::HubOffline {
                endpoint_host: hub.host_display(),
                pending_uploads: self.pending_hub_count,
            };
        }
        if self.total_queue_count() > 0
            && (!self.trusted_peers.is_empty()
                || self
                    .synology_hub
                    .as_ref()
                    .is_some_and(|h| h.is_approved_by_dsm))
        {
            return HonestSyncState::Queued {
                count: self.total_queue_count(),
            };
        }
        let verified_peer = self.last_peer_verified_at_ms.and_then(|ts| {
            self.trusted_peers
                .iter()
                .find(|tp| tp.last_verified_at_ms == Some(ts))
                .or_else(|| self.trusted_peers.first())
                .map(|tp| (tp, ts))
        });
        let delivered_peer = self.last_peer_delivered_at_ms.and_then(|ts| {
            self.trusted_peers
                .iter()
                .find(|tp| tp.last_ciphertext_delivered_at_ms == Some(ts))
                .or_else(|| self.trusted_peers.first())
                .map(|tp| (tp, ts))
        });
        if let Some((peer, verified_at)) = verified_peer
            && delivered_peer.is_none_or(|(_, d_at)| verified_at >= d_at)
        {
            if let Some(ref hub) = self.synology_hub
                && let Some(hub_at) = hub.last_synced_at_ms
                && hub_at > verified_at
            {
                return HonestSyncState::HubUnverified {
                    endpoint_host: hub.host_display(),
                    pending_uploads: self.pending_hub_count,
                    last_sync_at_ms: Some(hub_at),
                };
            }
            return HonestSyncState::P2pVerified {
                peer_name: peer.name.clone(),
                verified_at_ms: verified_at,
            };
        }
        if let Some((peer, delivered_at)) = delivered_peer {
            if let Some(ref hub) = self.synology_hub
                && let Some(hub_at) = hub.last_synced_at_ms
                && hub_at > delivered_at
            {
                return HonestSyncState::HubUnverified {
                    endpoint_host: hub.host_display(),
                    pending_uploads: self.pending_hub_count,
                    last_sync_at_ms: Some(hub_at),
                };
            }
            return HonestSyncState::PeerDeliveredPendingUnlock {
                peer_name: peer.name.clone(),
                delivered_at_ms: delivered_at,
            };
        }
        if let Some(ref hub) = self.synology_hub
            && hub.is_approved_by_dsm
        {
            return HonestSyncState::HubUnverified {
                endpoint_host: hub.host_display(),
                pending_uploads: self.pending_hub_count,
                last_sync_at_ms: hub.last_synced_at_ms,
            };
        }
        HonestSyncState::LocalOnly
    }
}

/// All 8 custom account field types matching Apple & Android.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ExtraFieldType {
    #[serde(alias = "QUESTION")]
    Question,
    #[serde(alias = "PASSWORD")]
    Password,
    #[serde(alias = "OTP")]
    Otp,
    #[serde(alias = "TEXT")]
    Text,
    #[serde(alias = "URL")]
    Url,
    #[serde(alias = "EMAIL")]
    Email,
    #[serde(alias = "TEL")]
    Tel,
    #[serde(alias = "ADDRESS")]
    Address,
}

impl ExtraFieldType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Question => "question",
            Self::Password => "password",
            Self::Otp => "otp",
            Self::Text => "text",
            Self::Url => "url",
            Self::Email => "email",
            Self::Tel => "tel",
            Self::Address => "address",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExtraField {
    #[serde(default = "new_uuid")]
    pub id: String,
    #[serde(rename = "type")]
    pub field_type: ExtraFieldType,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub postal: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FieldSection {
    #[serde(default = "new_uuid")]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub fields: Vec<ExtraField>,
}

fn new_uuid() -> String {
    Uuid::new_v4().to_string()
}

/// 5 unified cross-platform vault item kinds.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum VaultItemKind {
    #[default]
    Login,
    ApiCredential,
    Server,
    Database,
    SecureNote,
}

impl VaultItemKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::ApiCredential => "apiCredential",
            Self::Server => "server",
            Self::Database => "database",
            Self::SecureNote => "secureNote",
        }
    }

    pub fn from_raw(raw: Option<&str>) -> Self {
        match raw.unwrap_or("login").trim() {
            "apiCredential" => Self::ApiCredential,
            "server" => Self::Server,
            "database" => Self::Database,
            "secureNote" => Self::SecureNote,
            _ => Self::Login,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DevCredentialMeta {
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub env_prefix: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: String,
    #[serde(default)]
    pub ssh_private_key: String,
    #[serde(default)]
    pub ssh_public_key: String,
    #[serde(default)]
    pub jump_host: String,
    #[serde(default)]
    pub db_engine: String,
    #[serde(default)]
    pub database_name: String,
    #[serde(default)]
    pub ssl_mode: String,
    #[serde(default)]
    pub note_format: String,
}

impl DevCredentialMeta {
    pub fn to_string_map(&self, include_secrets: bool) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let mut put = |k: &str, v: &str| {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                out.insert(k.to_string(), trimmed.to_string());
            }
        };
        put("provider", &self.provider);
        put("endpoint", &self.endpoint);
        put("envPrefix", &self.env_prefix);
        put("expiresAt", &self.expires_at);
        put("scope", &self.scope);
        put("host", &self.host);
        put("port", &self.port);
        if include_secrets {
            put("sshPrivateKey", &self.ssh_private_key);
        }
        put("sshPublicKey", &self.ssh_public_key);
        put("jumpHost", &self.jump_host);
        put("dbEngine", &self.db_engine);
        put("databaseName", &self.database_name);
        put("sslMode", &self.ssl_mode);
        put("noteFormat", &self.note_format);
        out
    }

    pub fn from_string_map(map: &BTreeMap<String, String>) -> Self {
        let get = |k: &str| map.get(k).cloned().unwrap_or_default();
        Self {
            provider: get("provider"),
            endpoint: get("endpoint"),
            env_prefix: get("envPrefix"),
            expires_at: get("expiresAt"),
            scope: get("scope"),
            host: get("host"),
            port: get("port"),
            ssh_private_key: get("sshPrivateKey"),
            ssh_public_key: get("sshPublicKey"),
            jump_host: get("jumpHost"),
            db_engine: get("dbEngine"),
            database_name: get("databaseName"),
            ssl_mode: get("sslMode"),
            note_format: get("noteFormat"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct QuickCopySnippet {
    pub label: String,
    pub masked_hint: String,
    pub value: String,
}

pub const RECENTLY_DELETED_RETENTION_DAYS: u64 = 30;
pub const RECENTLY_DELETED_RETENTION_MS: u64 = RECENTLY_DELETED_RETENTION_DAYS * 24 * 60 * 60 * 1000;

fn default_cose_alg() -> i32 {
    -7
}

/// Synced WebAuthn / FIDO2 Passkey stored inside a `LoginItem` (1Password-compatible model:
/// supports both passkey-only passwordless logins and passkey + password + TOTP logins).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyRecord {
    pub credential_id: String,
    pub rp_id: String,
    #[serde(default)]
    pub rp_name: String,
    #[serde(default)]
    pub user_handle: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub user_display_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub private_key_pkcs8: String,
    #[serde(default = "default_cose_alg")]
    pub cose_algorithm: i32,
    #[serde(default)]
    pub created_at_ms: i64,
    #[serde(default)]
    pub last_used_at_ms: i64,
    #[serde(default)]
    pub origin: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hmac_secret: String,
}

impl std::fmt::Debug for PasskeyRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasskeyRecord")
            .field("rp_id", &self.rp_id)
            .field("user_name", &self.user_name)
            .field("credential_id_prefix", &self.credential_id.chars().take(8).collect::<String>())
            .field("private_key_pkcs8", &"[REDACTED]")
            .finish()
    }
}

impl PasskeyRecord {
    pub fn redacted_for_ui(&self) -> Self {
        let mut copy = self.clone();
        copy.private_key_pkcs8.clear();
        copy.hmac_secret.clear();
        copy
    }

    pub fn public_summary_json(&self) -> serde_json::Value {
        serde_json::json!({
            "credentialId": self.credential_id,
            "rpId": self.rp_id,
            "rpName": self.rp_name,
            "userHandle": self.user_handle,
            "userName": self.user_name,
            "userDisplayName": self.user_display_name,
            "coseAlgorithm": self.cose_algorithm,
            "createdAtMs": self.created_at_ms,
            "lastUsedAtMs": self.last_used_at_ms,
            "origin": self.origin,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedEndpointDTO {
    pub host: String,
    pub uri_host: String,
    pub port: String,
    #[serde(default)]
    pub jump_host: String,
    #[serde(default)]
    pub db_engine: String,
    #[serde(default)]
    pub database_name: String,
    #[serde(default)]
    pub default_db_port: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LoginItem {
    #[serde(default = "default_item_record_type")]
    pub record_type: String,
    #[serde(default = "new_uuid")]
    pub id: String,
    #[serde(default)]
    pub vault_id: String,
    #[serde(default)]
    pub is_deleted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_permanently_deleted: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_archived: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_at_ms: Option<u64>,
    #[serde(default)]
    pub item_kind: VaultItemKind,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub dev_meta: DevCredentialMeta,
    #[serde(default)]
    pub is_favorite: bool,
    #[serde(default)]
    pub sections: Vec<FieldSection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passkeys: Vec<PasskeyRecord>,
    #[serde(default = "now_unix_ms")]
    pub updated_at_ms: u64,
    #[serde(default = "now_unix_ms")]
    pub last_used_at_ms: u64,
    #[serde(rename = "revisionIDBase64", alias = "revisionID", default)]
    pub revision_id_base64: String,
    #[serde(rename = "objectIDHex", default)]
    pub object_id_hex: String,
    #[serde(default = "default_author")]
    pub author_device_name: String,
    #[serde(default = "default_key_gen")]
    pub key_generation: u32,
    #[serde(default = "default_true")]
    pub dual_signature_verified: bool,
    /// Runtime-only DAG head revision IDs populated by `sync::evaluate_history`.
    #[serde(skip)]
    pub head_revision_ids: Vec<[u8; 32]>,
    /// UI-only core-resolved endpoint populated exclusively by `redacted_for_ui` (`F1256`).
    /// Never written to encrypted vault records (`None` on stored items).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_endpoint: Option<ResolvedEndpointDTO>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn default_author() -> String {
    "Windows".to_string()
}

fn default_true() -> bool {
    true
}

impl LoginItem {
    /// Returns a UI-safe clone with all Passkey private keys and HMAC secrets stripped
    /// so WebView JavaScript never receives raw Passkey key material.
    pub fn redacted_for_ui(&self) -> Self {
        let mut copy = self.clone();
        copy.passkeys = self.passkeys.iter().map(PasskeyRecord::redacted_for_ui).collect();
        copy.resolved_endpoint = if matches!(self.item_kind, VaultItemKind::Server | VaultItemKind::Database)
            && !self.dev_meta.host.trim().is_empty()
        {
            let ep = keyfold_migration::resolve_dev_endpoint(&self.dev_meta.host, &self.dev_meta.port);
            let jump_host = keyfold_migration::resolve_dev_jump_host(&self.dev_meta.jump_host);
            let db = keyfold_migration::resolve_dev_database(
                &self.dev_meta.host,
                &self.dev_meta.db_engine,
                &self.dev_meta.database_name,
            );
            Some(ResolvedEndpointDTO {
                host: ep.host,
                uri_host: ep.uri_host,
                port: ep.port,
                jump_host,
                db_engine: db.db_engine,
                database_name: db.database_name,
                default_db_port: db.default_port.to_string(),
            })
        } else {
            None
        };
        copy
    }

    pub fn has_passkeys(&self) -> bool {
        self.item_kind == VaultItemKind::Login && !self.passkeys.is_empty()
    }

    pub fn is_passkey_only(&self) -> bool {
        self.has_passkeys() && self.password.is_empty()
    }

    /// Returns true when the item carries a non-blank protected primary username field
    /// assigned by the migration core (`PRIMARY_PROTECTED_USERNAME_FIELD_ID`, `F1131`).
    pub fn has_protected_primary_username(&self) -> bool {
        self.username.trim().is_empty()
            && self.sections.iter().flat_map(|s| &s.fields).any(|f| {
                f.field_type == ExtraFieldType::Password
                    && f.id.eq_ignore_ascii_case(keyfold_migration::PRIMARY_PROTECTED_USERNAME_FIELD_ID)
                    && !f.value.trim().is_empty()
            })
    }

    pub fn is_expired_in_recently_deleted(&self, now_ms: u64) -> bool {
        if !self.is_deleted || self.is_permanently_deleted {
            return false;
        }
        match self.deleted_at_ms {
            Some(deleted_at) => now_ms.saturating_sub(deleted_at) >= RECENTLY_DELETED_RETENTION_MS,
            None => false,
        }
    }

    pub fn days_remaining_in_recently_deleted(&self, now_ms: u64) -> u64 {
        let Some(deleted_at) = self.deleted_at_ms else {
            return 0;
        };
        let elapsed = now_ms.saturating_sub(deleted_at);
        if elapsed >= RECENTLY_DELETED_RETENTION_MS {
            return 0;
        }
        let rem = RECENTLY_DELETED_RETENTION_MS - elapsed;
        let day_ms = 24 * 60 * 60 * 1000;
        rem.div_ceil(day_ms).clamp(1, RECENTLY_DELETED_RETENTION_DAYS)
    }

    pub fn revision_id_bytes(&self) -> Option<[u8; 32]> {
        let raw = Base64::decode_vec(&self.revision_id_base64).ok()?;
        raw.try_into().ok()
    }

    pub fn short_revision_hex(&self) -> String {
        match self.revision_id_bytes() {
            Some(rev) => format!("rev_{}", bytes_to_hex(&rev[..4])),
            None => "rev_00000000".to_string(),
        }
    }

    pub fn primary_domain(&self) -> &str {
        self.domains.first().map(String::as_str).unwrap_or("")
    }

    pub fn match_rank(&self, target_host: &str) -> Option<u8> {
        if self.item_kind != VaultItemKind::Login {
            return None;
        }
        keyfold_migration::domain::domains_match_rank(&self.domains, target_host)
    }

    pub fn matches_domain(&self, target_host: &str) -> bool {
        self.match_rank(target_host).is_some()
    }

    pub fn display_domains_summary(&self) -> String {
        match self.domains.first() {
            Some(first) if !first.is_empty() => {
                if self.domains.len() > 1 {
                    format!("{first} +{}", self.domains.len() - 1)
                } else {
                    first.clone()
                }
            }
            _ => String::new(),
        }
    }

    pub fn group_key(&self) -> String {
        if self.item_kind == VaultItemKind::Login && !self.primary_domain().is_empty() {
            keyfold_migration::domain::registrable_domain(self.primary_domain())
        } else {
            format!("item:{}", self.id)
        }
    }

    pub fn primary_totp_secret(&self) -> Option<String> {
        for sec in &self.sections {
            for f in &sec.fields {
                if f.field_type == ExtraFieldType::Otp && !f.value.trim().is_empty() {
                    return Some(f.value.trim().to_string());
                }
            }
        }
        None
    }

    pub fn subtitle_text(&self) -> String {
        let m = &self.dev_meta;
        match self.item_kind {
            // Usernames are optional; fall back to the domains so the row is never blank.
            VaultItemKind::Login if self.username.trim().is_empty() => self.display_domains_summary(),
            VaultItemKind::Login => self.username.clone(),
            VaultItemKind::ApiCredential => {
                let parts: Vec<&str> = [m.provider.trim(), self.username.trim(), m.endpoint.trim()]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .take(2)
                    .collect();
                if parts.is_empty() {
                    "API / AK-SK".to_string()
                } else {
                    parts.join(" · ")
                }
            }
            VaultItemKind::Server => {
                let raw_host = if m.host.trim().is_empty() {
                    self.primary_domain().trim()
                } else {
                    m.host.trim()
                };
                let ep = keyfold_migration::resolve_dev_endpoint(raw_host, &m.port);
                let addr = if ep.port.is_empty() || ep.port == "22" {
                    ep.host
                } else {
                    format!("{}:{}", ep.uri_host, ep.port)
                };
                if self.username.trim().is_empty() {
                    addr
                } else {
                    format!("{}@{addr}", self.username.trim())
                }
            }
            VaultItemKind::Database => {
                let ep = keyfold_migration::resolve_dev_endpoint(&m.host, &m.port);
                let db = keyfold_migration::resolve_dev_database(&m.host, &m.db_engine, &m.database_name);
                let eng = db.db_engine.trim();
                let host = if ep.host.is_empty() { m.host.trim() } else { ep.host.as_str() };
                let target = if db.database_name.is_empty() {
                    host.to_string()
                } else {
                    format!("{host}/{}", db.database_name)
                };
                if eng.is_empty() {
                    target
                } else {
                    format!("{eng} · {target}")
                }
            }
            VaultItemKind::SecureNote => {
                let fmt = m.note_format.trim();
                if !fmt.is_empty() && !fmt.eq_ignore_ascii_case("text") {
                    format!("安全笔记 · {}", fmt.to_ascii_uppercase())
                } else {
                    "安全笔记".to_string()
                }
            }
        }
    }

    pub fn quick_copy_snippet(&self) -> Option<QuickCopySnippet> {
        let m = &self.dev_meta;
        match self.item_kind {
            VaultItemKind::Login => None,
            VaultItemKind::ApiCredential => {
                let p = {
                    let t = m.env_prefix.trim().to_ascii_uppercase();
                    if t.is_empty() { "API".to_string() } else { t }
                };
                if !self.username.trim().is_empty() {
                    let mut lines = vec![
                        format!("export {p}_ACCESS_KEY_ID='{}'", self.username.trim()),
                        format!("export {p}_SECRET_ACCESS_KEY='{}'", self.password),
                    ];
                    if !m.endpoint.trim().is_empty() {
                        lines.push(format!("export {p}_REGION='{}'", m.endpoint.trim()));
                    }
                    Some(QuickCopySnippet {
                        label: "复制 export 环境变量".to_string(),
                        masked_hint: format!("export {p}_ACCESS_KEY_ID / SECRET_ACCESS_KEY"),
                        value: lines.join("\n"),
                    })
                } else if !self.password.is_empty() {
                    Some(QuickCopySnippet {
                        label: "复制 export API_KEY".to_string(),
                        masked_hint: format!("export {p}_API_KEY='••••••'"),
                        value: format!("export {p}_API_KEY='{}'", self.password),
                    })
                } else {
                    None
                }
            }
            VaultItemKind::Server => {
                if m.host.trim().is_empty() {
                    return None;
                }
                let ep = keyfold_migration::resolve_dev_endpoint(&m.host, &m.port);
                let host = ep.host.as_str();
                if host.is_empty() {
                    return None;
                }
                let user = if self.username.trim().is_empty() {
                    "root"
                } else {
                    self.username.trim()
                };
                let port = ep.port.as_str();
                let port_arg = if !port.is_empty() && port != "22" {
                    format!(" -p {port}")
                } else {
                    String::new()
                };
                let jump = keyfold_migration::resolve_dev_jump_host(&m.jump_host);
                let jump_arg = if !jump.is_empty() {
                    format!(" -J {jump}")
                } else {
                    String::new()
                };
                let cmd = format!("ssh{jump_arg} {user}@{host}{port_arg}");
                Some(QuickCopySnippet {
                    label: "复制 SSH 连接命令".to_string(),
                    masked_hint: cmd.clone(),
                    value: cmd,
                })
            }
            VaultItemKind::Database => {
                if m.host.trim().is_empty() {
                    return None;
                }
                let ep = keyfold_migration::resolve_dev_endpoint(&m.host, &m.port);
                let db_meta = keyfold_migration::resolve_dev_database(&m.host, &m.db_engine, &m.database_name);
                let host = ep.uri_host.as_str();
                if host.is_empty() {
                    return None;
                }
                let eng = db_meta.db_engine.to_ascii_lowercase();
                let port = ep.port.as_str();
                let db = db_meta.database_name.as_str();
                if eng.contains("redis") {
                    let p = if port.is_empty() { "6379" } else { port };
                    let auth = if self.password.is_empty() {
                        String::new()
                    } else {
                        format!(":{}@", self.password)
                    };
                    let masked_auth = if self.password.is_empty() { "" } else { ":••••@" };
                    let db_num = if db.is_empty() { "0" } else { db };
                    Some(QuickCopySnippet {
                        label: "复制 Redis DSN".to_string(),
                        masked_hint: format!("redis://{masked_auth}{host}:{p}/{db_num}"),
                        value: format!("redis://{auth}{host}:{p}/{db_num}"),
                    })
                } else if eng.contains("mongo") {
                    let p = if port.is_empty() { "27017" } else { port };
                    Some(QuickCopySnippet {
                        label: "复制 MongoDB URI".to_string(),
                        masked_hint: format!("mongodb://{}:••••@{host}:{p}/{db}", self.username),
                        value: format!("mongodb://{}:{}@{host}:{p}/{db}", self.username, self.password),
                    })
                } else if eng.contains("mysql") || eng.contains("maria") {
                    let p = if port.is_empty() { "3306" } else { port };
                    Some(QuickCopySnippet {
                        label: "复制 MySQL DSN".to_string(),
                        masked_hint: format!("mysql://{}:••••@{host}:{p}/{db}", self.username),
                        value: format!("mysql://{}:{}@{host}:{p}/{db}", self.username, self.password),
                    })
                } else {
                    let p = if port.is_empty() { "5432" } else { port };
                    let ssl = if m.ssl_mode.trim().is_empty() {
                        String::new()
                    } else {
                        format!("?sslmode={}", m.ssl_mode.trim())
                    };
                    Some(QuickCopySnippet {
                        label: "复制 PostgreSQL DSN".to_string(),
                        masked_hint: format!(
                            "postgresql://{}:••••@{host}:{p}/{db}{ssl}",
                            self.username
                        ),
                        value: format!(
                            "postgresql://{}:{}@{host}:{p}/{db}{ssl}",
                            self.username, self.password
                        ),
                    })
                }
            }
            VaultItemKind::SecureNote => {
                if self.notes.is_empty() {
                    None
                } else {
                    Some(QuickCopySnippet {
                        label: "复制加密笔记正文".to_string(),
                        masked_hint: format!("加密正文 · {} 字符", self.notes.chars().count()),
                        value: self.notes.clone(),
                    })
                }
            }
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlatformGroup {
    pub domain: String,
    pub item_kind: VaultItemKind,
    pub title: String,
    pub subtitle: String,
    pub is_favorite: bool,
    pub is_multi_account: bool,
    pub most_recent_use_ms: u64,
    pub accounts: Vec<LoginItem>,
}

impl PlatformGroup {
    pub fn redacted_for_ui(&self) -> Self {
        let mut copy = self.clone();
        copy.accounts = self.accounts.iter().map(LoginItem::redacted_for_ui).collect();
        copy
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ConflictBranch {
    pub id: String,
    pub item_title: String,
    pub domain: String,
    pub branches: Vec<LoginItem>,
}

impl ConflictBranch {
    pub fn redacted_for_ui(&self) -> Self {
        let mut copy = self.clone();
        copy.branches = self.branches.iter().map(LoginItem::redacted_for_ui).collect();
        copy
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum SyncChannelKind {
    PeerDirect,
    SynologyHub,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncRunSummary {
    pub channel: SyncChannelKind,
    pub uploaded_count: usize,
    pub downloaded_count: usize,
    pub skipped_count: usize,
    pub conflict_count: usize,
    pub missing_parent_hex: Option<String>,
    pub checkpoint_verified: bool,
    #[serde(default)]
    pub peer_locked_delivered: bool,
    pub log_lines: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncPersistenceState {
    #[serde(rename = "uploadedPeerObjectIDs", default)]
    pub uploaded_peer_object_ids: BTreeSet<String>,
    #[serde(rename = "uploadedHubObjectIDs", default)]
    pub uploaded_hub_object_ids: BTreeSet<String>,
    #[serde(default)]
    pub last_verified_head_hexes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CreatedIdentityReceipt {
    pub profile: IdentityProfile,
    pub session_epoch: u64,
    pub emergency_kit_string: String,
    pub emergency_kit_groups: Vec<String>,
}

fn default_pairing_version() -> u32 {
    2
}

/// Wire-compatible X-Wing pairing offer matching Apple & Android `PairingOfferDTO`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PairingOfferDTO {
    #[serde(default = "default_pairing_version")]
    pub protocol_version: u32,
    pub receiver_device_name: String,
    #[serde(rename = "receiverDeviceIDHex", default, skip_serializing_if = "String::is_empty")]
    pub receiver_device_id_hex: String,
    pub xwing_public_key_base64: String,
    pub session_nonce_base64: String,
    pub expires_at_unix: u64,
}

/// Wire-compatible X-Wing encrypted secret payload matching Apple & Android `PairingSecretPayload`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PairingSecretPayload {
    #[serde(rename = "vaultID")]
    pub vault_id: String,
    pub display_name: String,
    pub glyph_raw: String,
    pub key_generation: u32,
    pub secret_key: String,
    pub wrapped_root_key: String,
    pub link_secret: String,
    pub lan_discovery_key: String,
    pub sender_device_name: String,
    #[serde(rename = "senderDeviceIDHex")]
    pub sender_device_id_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChromeBrowserRegistration {
    pub browser: String,
    pub target_path: String,
    pub installed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChromeBridgeStatus {
    pub share_session_with_browser: bool,
    pub ipc_endpoint: String,
    pub ipc_transport: String,
    pub active_connections: usize,
    pub last_sas_code: Option<String>,
    pub native_host_binary: String,
    pub manifest_path: String,
    pub browsers: Vec<ChromeBrowserRegistration>,
    pub platform: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_copy_and_redacted_ui_use_core_resolved_endpoint() {
        let mut db_meta = DevCredentialMeta::default();
        db_meta.db_engine = "PostgreSQL".into();
        db_meta.host = "db.example:6432".into();
        db_meta.database_name = "orders".into();
        let db_item = LoginItem {
            record_type: default_item_record_type(),
            id: "db1".into(),
            vault_id: "v1".into(),
            is_archived: false,
            is_deleted: false,
            is_permanently_deleted: false,
            deleted_at_ms: None,
            archived_at_ms: None,
            item_kind: VaultItemKind::Database,
            title: "DB".into(),
            domains: Vec::new(),
            username: "dba".into(),
            password: "pw".into(),
            notes: String::new(),
            dev_meta: db_meta,
            is_favorite: false,
            sections: Vec::new(),
            passkeys: Vec::new(),
            updated_at_ms: 0,
            last_used_at_ms: 0,
            revision_id_base64: String::new(),
            object_id_hex: String::new(),
            author_device_name: "Windows".into(),
            key_generation: 1,
            dual_signature_verified: true,
            head_revision_ids: Vec::new(),
            resolved_endpoint: None,
        };
        assert_eq!(
            db_item.quick_copy_snippet().unwrap().value,
            "postgresql://dba:pw@db.example:6432/orders"
        );
        let ui_db = db_item.redacted_for_ui();
        assert_eq!(ui_db.dev_meta.host, "db.example:6432");
        assert_eq!(
            ui_db.resolved_endpoint,
            Some(ResolvedEndpointDTO {
                host: "db.example".into(),
                uri_host: "db.example".into(),
                port: "6432".into(),
                jump_host: String::new(),
                db_engine: "PostgreSQL".into(),
                database_name: "orders".into(),
                default_db_port: "5432".into(),
            })
        );

        let mut srv_item = db_item;
        srv_item.item_kind = VaultItemKind::Server;
        srv_item.username = "ops".into();
        srv_item.dev_meta = DevCredentialMeta::default();
        srv_item.dev_meta.host = "srv.example:2222".into();
        srv_item.dev_meta.jump_host = "jump1.example\njump2.example".into();
        assert_eq!(
            srv_item.quick_copy_snippet().unwrap().value,
            "ssh -J jump1.example ops@srv.example -p 2222"
        );
        assert_eq!(srv_item.subtitle_text(), "ops@srv.example:2222");
        assert_eq!(srv_item.redacted_for_ui().resolved_endpoint.unwrap().jump_host, "jump1.example");
    }

    #[test]
    fn f1291_database_quick_copy_uses_dsn_engine_and_name_when_fields_empty() {
        let mut dsn_meta = DevCredentialMeta::default();
        dsn_meta.host = "mysql://db.example/orders".into();
        let dsn_item = LoginItem {
            record_type: "item".into(),
            id: "db-dsn-1291".into(),
            vault_id: "v1".into(),
            is_archived: false,
            is_deleted: false,
            is_permanently_deleted: false,
            deleted_at_ms: None,
            archived_at_ms: None,
            item_kind: VaultItemKind::Database,
            title: "MySQL Orders".into(),
            domains: Vec::new(),
            username: "dba".into(),
            password: "pw".into(),
            notes: String::new(),
            dev_meta: dsn_meta,
            is_favorite: false,
            sections: Vec::new(),
            passkeys: Vec::new(),
            updated_at_ms: 0,
            last_used_at_ms: 0,
            revision_id_base64: String::new(),
            object_id_hex: String::new(),
            author_device_name: "Windows".into(),
            key_generation: 1,
            dual_signature_verified: true,
            head_revision_ids: Vec::new(),
            resolved_endpoint: None,
        };
        assert_eq!(
            dsn_item.quick_copy_snippet().unwrap().value,
            "mysql://dba:pw@db.example:3306/orders",
            "Database quick_copy_snippet must derive MySQL engine, default port 3306, and DB name from DSN host (`F1291`)"
        );
    }
}
