//! The vault as the merge engine sees it, plus the JSON form used across the C ABI.
//!
//! These types carry only what a merge decision needs. Timestamps, signatures, sync heads
//! and every other piece of bookkeeping stay with the platform that owns the storage; the
//! engine hands back content and the platform applies it to its own record.

use std::collections::BTreeMap;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::json::{JsonValue, jstr, obj};
use crate::{
    MigratedDevMeta, MigratedExtraField, MigratedFieldSection, MigratedPasskey, MigratedVaultItem,
};

/// A stored passkey. Same shape as the migrated one, so the engine never converts.
pub type PasskeyRecord = MigratedPasskey;
/// Developer-credential metadata of a stored item.
pub type DevCredentialMeta = MigratedDevMeta;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

    /// Unknown kinds are treated as logins, as every platform's item decoder does.
    pub fn from_raw(raw: &str) -> Self {
        match raw.trim() {
            "apiCredential" => Self::ApiCredential,
            "server" => Self::Server,
            "database" => Self::Database,
            "secureNote" => Self::SecureNote,
            _ => Self::Login,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExtraFieldType {
    Question,
    Password,
    Otp,
    #[default]
    Text,
    Url,
    Email,
    Tel,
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

    /// Unknown types are stored as plain text.
    pub fn from_raw(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "question" => Self::Question,
            "password" => Self::Password,
            "otp" => Self::Otp,
            "url" => Self::Url,
            "email" => Self::Email,
            "tel" => Self::Tel,
            "address" => Self::Address,
            _ => Self::Text,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ExtraField {
    pub id: String,
    #[zeroize(skip)]
    pub field_type: ExtraFieldType,
    pub label: String,
    pub value: String,
    pub region: String,
    pub postal: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct FieldSection {
    pub id: String,
    pub name: String,
    pub fields: Vec<ExtraField>,
}

/// One active (neither deleted nor archived) vault item.
#[derive(Clone, Debug, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct LoginItem {
    pub id: String,
    pub vault_id: String,
    #[zeroize(skip)]
    pub item_kind: VaultItemKind,
    pub title: String,
    pub domains: Vec<String>,
    pub username: String,
    pub password: String,
    pub notes: String,
    pub dev_meta: DevCredentialMeta,
    pub is_favorite: bool,
    pub sections: Vec<FieldSection>,
    pub passkeys: Vec<PasskeyRecord>,
    /// Opaque version tag. A save that names it is refused when the stored item has moved on.
    pub revision: String,
    /// The item has unresolved concurrent versions; nothing may be shredded on its account.
    pub in_conflict: bool,
}

impl LoginItem {
    pub fn primary_domain(&self) -> &str {
        self.domains.first().map(String::as_str).unwrap_or("")
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultRecord {
    pub id: String,
    pub name: String,
    pub notes: String,
    pub is_deleted: bool,
    pub is_default: bool,
    /// The vault record has unresolved concurrent versions.
    pub in_conflict: bool,
}

/// Everything the engine reads. Passkeys must carry their private keys: the engine
/// compares them, and it sends whole items back to be saved.
#[derive(Clone, Debug, Default)]
pub struct StoreState {
    pub vaults: Vec<VaultRecord>,
    pub default_vault_id: Option<String>,
    pub items: Vec<LoginItem>,
    /// The passkeys of everything the identity holds that is not in `items`: archived items,
    /// items in the trash that can still be restored, and every version of an item whose
    /// concurrent versions are not resolved yet. None of them is ever a merge target. The
    /// engine reads their names and private keys only, so that a passkey one of them holds
    /// is not stored a second time under another private key.
    pub set_aside_passkeys: Vec<PasskeyRecord>,
}

/// Outcome of one commit, in the shape every platform already reports.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MigrationCommitReport {
    pub imported_count: usize,
    pub skipped_count: usize,
    pub failed_count: usize,
    pub created_vaults_count: usize,
    pub errors: Vec<String>,
}

/// A fresh random identifier in UUID v4 text form, for sections and fields the engine creates.
pub fn new_id() -> String {
    let mut b = [0u8; 16];
    if keyfold_crypto::fill_random(&mut b).is_err() {
        // No entropy: uniqueness inside one process is all a section id needs.
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        for (dst, src) in b.iter_mut().skip(8).zip(n.iter()) {
            *dst = *src;
        }
    }
    let [b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15] = b;
    let b6 = (b6 & 0x0f) | 0x40;
    let b8 = (b8 & 0x3f) | 0x80;
    format!(
        "{b0:02x}{b1:02x}{b2:02x}{b3:02x}-{b4:02x}{b5:02x}-{b6:02x}{b7:02x}-{b8:02x}{b9:02x}-{b10:02x}{b11:02x}{b12:02x}{b13:02x}{b14:02x}{b15:02x}"
    )
}

// ---------------------------------------------------------------------------------------
// JSON form
// ---------------------------------------------------------------------------------------

fn text(v: &JsonValue, key: &str) -> String {
    v.get_str(key).unwrap_or("").to_string()
}

fn flag(v: &JsonValue, key: &str) -> bool {
    v.get_bool(key).unwrap_or(false)
}

fn list<'a>(v: &'a JsonValue, key: &str) -> &'a [JsonValue] {
    v.get(key).and_then(JsonValue::as_array).unwrap_or(&[])
}

fn text_list(v: &JsonValue, key: &str) -> Vec<String> {
    list(v, key)
        .iter()
        .filter_map(|d| d.as_str().map(str::to_string))
        .collect()
}

fn json_array<T>(items: &[T], f: impl Fn(&T) -> JsonValue) -> JsonValue {
    JsonValue::Array(items.iter().map(f).collect())
}

pub fn passkey_from_json(v: &JsonValue) -> Option<PasskeyRecord> {
    v.as_object()?;
    let cose = v
        .get_i64("coseAlgorithm")
        .and_then(|n| i32::try_from(n).ok())
        .filter(|n| *n != 0)
        .unwrap_or(-7);
    Some(PasskeyRecord {
        credential_id: text(v, "credentialId"),
        rp_id: text(v, "rpId"),
        rp_name: text(v, "rpName"),
        user_handle: text(v, "userHandle"),
        user_name: text(v, "userName"),
        user_display_name: text(v, "userDisplayName"),
        private_key_pkcs8: text(v, "privateKeyPkcs8"),
        cose_algorithm: cose,
        created_at_ms: v.get_i64("createdAtMs").unwrap_or(0),
        last_used_at_ms: v.get_i64("lastUsedAtMs").unwrap_or(0),
        origin: text(v, "origin"),
        hmac_secret: text(v, "hmacSecret"),
    })
}

pub fn dev_meta_from_json(v: Option<&JsonValue>) -> DevCredentialMeta {
    let Some(v) = v.filter(|v| v.as_object().is_some()) else {
        return DevCredentialMeta::default();
    };
    DevCredentialMeta {
        provider: text(v, "provider"),
        endpoint: text(v, "endpoint"),
        env_prefix: text(v, "envPrefix"),
        expires_at: text(v, "expiresAt"),
        scope: text(v, "scope"),
        host: text(v, "host"),
        port: text(v, "port"),
        ssh_private_key: text(v, "sshPrivateKey"),
        ssh_public_key: text(v, "sshPublicKey"),
        jump_host: text(v, "jumpHost"),
        db_engine: text(v, "dbEngine"),
        database_name: text(v, "databaseName"),
        ssl_mode: text(v, "sslMode"),
        note_format: text(v, "noteFormat"),
    }
}

impl ExtraField {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("id", jstr(&self.id)),
            ("type", jstr(self.field_type.as_str())),
            ("label", jstr(&self.label)),
            ("value", jstr(&self.value)),
            ("region", jstr(&self.region)),
            ("postal", jstr(&self.postal)),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        v.as_object()?;
        let id = text(v, "id");
        Some(Self {
            id: if id.trim().is_empty() { new_id() } else { id },
            field_type: ExtraFieldType::from_raw(v.get_str("type").unwrap_or("text")),
            label: text(v, "label"),
            value: text(v, "value"),
            region: text(v, "region"),
            postal: text(v, "postal"),
        })
    }
}

impl FieldSection {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("id", jstr(&self.id)),
            ("name", jstr(&self.name)),
            ("fields", json_array(&self.fields, ExtraField::to_json)),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        v.as_object()?;
        let id = text(v, "id");
        Some(Self {
            id: if id.trim().is_empty() { new_id() } else { id },
            name: text(v, "name"),
            fields: list(v, "fields").iter().filter_map(ExtraField::from_json).collect(),
        })
    }
}

impl LoginItem {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("id", jstr(&self.id)),
            ("vaultId", jstr(&self.vault_id)),
            ("itemKind", jstr(self.item_kind.as_str())),
            ("title", jstr(&self.title)),
            ("domains", json_array(&self.domains, |d| jstr(d))),
            ("username", jstr(&self.username)),
            ("password", jstr(&self.password)),
            ("notes", jstr(&self.notes)),
            ("devMeta", self.dev_meta.to_json()),
            ("isFavorite", JsonValue::Bool(self.is_favorite)),
            ("sections", json_array(&self.sections, FieldSection::to_json)),
            ("passkeys", json_array(&self.passkeys, PasskeyRecord::to_json)),
            ("revision", jstr(&self.revision)),
            ("inConflict", JsonValue::Bool(self.in_conflict)),
        ])
    }

    /// `None` when the value is not an object or has no id: an item the engine could not
    /// name in a later save must not be silently treated as absent data.
    pub fn from_json(v: &JsonValue) -> Option<Self> {
        v.as_object()?;
        let id = text(v, "id");
        if id.trim().is_empty() {
            return None;
        }
        Some(Self {
            id,
            vault_id: text(v, "vaultId"),
            item_kind: VaultItemKind::from_raw(v.get_str("itemKind").unwrap_or("login")),
            title: text(v, "title"),
            domains: text_list(v, "domains"),
            username: text(v, "username"),
            password: text(v, "password"),
            notes: text(v, "notes"),
            dev_meta: dev_meta_from_json(v.get("devMeta")),
            is_favorite: flag(v, "isFavorite"),
            sections: list(v, "sections").iter().filter_map(FieldSection::from_json).collect(),
            passkeys: list(v, "passkeys").iter().filter_map(passkey_from_json).collect(),
            revision: text(v, "revision"),
            in_conflict: flag(v, "inConflict"),
        })
    }
}

impl VaultRecord {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("id", jstr(&self.id)),
            ("name", jstr(&self.name)),
            ("notes", jstr(&self.notes)),
            ("isDeleted", JsonValue::Bool(self.is_deleted)),
            ("isDefault", JsonValue::Bool(self.is_default)),
            ("inConflict", JsonValue::Bool(self.in_conflict)),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        v.as_object()?;
        let id = text(v, "id");
        if id.trim().is_empty() {
            return None;
        }
        Some(Self {
            id,
            name: text(v, "name"),
            notes: text(v, "notes"),
            is_deleted: flag(v, "isDeleted"),
            is_default: flag(v, "isDefault"),
            in_conflict: flag(v, "inConflict"),
        })
    }
}

impl StoreState {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("vaults", json_array(&self.vaults, VaultRecord::to_json)),
            (
                "defaultVaultId",
                self.default_vault_id.as_deref().map(jstr).unwrap_or(JsonValue::Null),
            ),
            ("items", json_array(&self.items, LoginItem::to_json)),
            ("setAsidePasskeys", json_array(&self.set_aside_passkeys, PasskeyRecord::to_json)),
        ])
    }

    /// Refuses the whole state when any entry is unreadable: a partial view of the vault
    /// would turn into wrong "no such item" decisions. `setAsidePasskeys` has to be there,
    /// if only as an empty list: a platform that does not say what it set aside has not
    /// told the engine which passkeys the identity holds.
    pub fn from_json(v: &JsonValue) -> Option<Self> {
        v.as_object()?;
        let raw_vaults = v.get("vaults")?.as_array()?;
        let vaults: Vec<VaultRecord> = raw_vaults.iter().filter_map(VaultRecord::from_json).collect();
        let raw_items = v.get("items")?.as_array()?;
        let items: Vec<LoginItem> = raw_items.iter().filter_map(LoginItem::from_json).collect();
        let raw_set_aside = v.get("setAsidePasskeys")?.as_array()?;
        let set_aside_passkeys: Vec<PasskeyRecord> = raw_set_aside.iter().filter_map(passkey_from_json).collect();
        if vaults.len() != raw_vaults.len()
            || items.len() != raw_items.len()
            || set_aside_passkeys.len() != raw_set_aside.len()
        {
            return None;
        }
        Some(Self {
            vaults,
            default_vault_id: v
                .get_str("defaultVaultId")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            items,
            set_aside_passkeys,
        })
    }
}

impl MigrationCommitReport {
    pub fn to_json(&self) -> JsonValue {
        let count = |n: usize| JsonValue::Int(i64::try_from(n).unwrap_or(i64::MAX));
        obj(vec![
            ("importedCount", count(self.imported_count)),
            ("skippedCount", count(self.skipped_count)),
            ("failedCount", count(self.failed_count)),
            ("createdVaultsCount", count(self.created_vaults_count)),
            ("errors", json_array(&self.errors, |e| jstr(e))),
        ])
    }
}

/// Reads one incoming item in the form `MigratedVaultItem::to_json` writes it.
pub fn incoming_item_from_json(v: &JsonValue) -> Option<MigratedVaultItem> {
    v.as_object()?;
    let mut domains = text_list(v, "domains");
    if domains.is_empty() {
        // Older callers send a single `domain`.
        let single = text(v, "domain");
        if !single.trim().is_empty() {
            domains.push(single);
        }
    }
    let sections = list(v, "sections")
        .iter()
        .filter(|s| s.as_object().is_some())
        .map(|s| MigratedFieldSection {
            name: text(s, "name"),
            fields: list(s, "fields")
                .iter()
                .filter(|f| f.as_object().is_some())
                .map(|f| MigratedExtraField {
                    field_type: f.get_str("type").unwrap_or("text").to_string(),
                    label: text(f, "label"),
                    value: text(f, "value"),
                    region: text(f, "region"),
                    postal: text(f, "postal"),
                    is_primary_username: flag(f, "isPrimaryUsername"),
                    retained_role: crate::RetainedFieldRole::from_raw(&text(f, "retainedRole")),
                })
                .collect(),
        })
        .collect();
    let raw_passkeys = list(v, "passkeys");
    let passkeys: Vec<PasskeyRecord> = raw_passkeys.iter().filter_map(passkey_from_json).collect();
    if passkeys.len() != raw_passkeys.len() {
        return None;
    }
    let kind = v.get_str("itemKind").map(str::trim).filter(|s| !s.is_empty()).unwrap_or("login");
    Some(MigratedVaultItem {
        source_id: text(v, "sourceId"),
        source_vault: text(v, "sourceVault"),
        source_category: text(v, "sourceCategory"),
        item_kind: kind.to_string(),
        title: text(v, "title"),
        domains,
        username: text(v, "username"),
        password: text(v, "password"),
        totp_secret: text(v, "totpSecret"),
        notes: text(v, "notes"),
        is_favorite: flag(v, "isFavorite"),
        dev_meta: dev_meta_from_json(v.get("devMeta")),
        sections,
        passkeys,
        source_had_passkeys: flag(v, "sourceHadPasskeys"),
        has_damaged_credentials: flag(v, "hasDamagedCredentials"),
        has_passkey_conflict: flag(v, "hasPasskeyConflict"),
        rejected_passkey_checks: match v.get("rejectedPasskeyChecks") {
            None => Vec::new(),
            Some(raw) => raw.as_array()?.iter().map(|check| {
                let digest = check.get_str("keyDigest")?;
                if crate::base64url_decode_flexible(digest)?.len() != 32 { return None; }
                Some(crate::RejectedPasskeyCheck {
                    rp_id: check.get_str("rpId")?.to_owned(),
                    credential_id: check.get_str("credentialId")?.to_owned(),
                    key_digest: digest.to_owned(),
                })
            }).collect::<Option<Vec<_>>>()?,
        },
    })
}

/// Reads the `vaultNotes` map of a commit request.
pub fn text_map(v: Option<&JsonValue>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(map) = v.and_then(JsonValue::as_object) {
        for (k, val) in map {
            if let Some(s) = val.as_str() {
                out.insert(k.clone(), s.to_string());
            }
        }
    }
    out
}
