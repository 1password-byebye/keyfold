//! Zero-plaintext encrypted vault bridge backed directly by `keyfold-crypto` & `keyfold-sync`.
//!
//! Security invariants:
//! - Uses the exact same `KFW1` (Argon2id 64 MiB + AES-256-GCM) and `KFR1` (HKDF-SHA-256 +
//!   AES-256-GCM) immutable content-addressed `.kfobj` format as macOS / iOS / Android.
//! - Supports multiple domains per login item and safe same-site / subdomain matching while
//!   blocking Punycode (`xn--`), non-ASCII homographs, multi-tenant cross-matches, and phishing.
//! - `query_domain` returns ONLY non-secret metadata; passwords and live RFC 6238 TOTP codes are
//!   served exclusively via explicit `get_credentials` bound to `expected_domain`.
//! - `lock()` immediately drops and zeroes `VaultRootKey` and all decrypted items in RAM.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Encoding};
use keyfold_crypto::{
    Argon2Params, DeviceId, KeyGeneration, RecordHeader, RecordKind, RecordParents, RevisionId,
    SealedRecord, SecretKey, TotpAlgorithm, VaultId, VaultRootKey, WrappedRootKey, compute_totp,
    fill_random, generate_passphrase, generate_random_password,
};
use keyfold_migration::domain::{
    domains_match_rank, normalize_domains, registrable_domain, suggest_platform_name,
    validate_normalized_host,
};
use keyfold_sync::Scope as SyncScope;
use sha2::{Digest, Sha256};

use crate::json::{JsonValue, jstr, obj, parse_json};

#[derive(Clone, Debug)]
pub struct BridgeProfile {
    pub id: String,
    pub vault_id: [u8; 16],
    pub display_name: String,
    pub glyph: String,
    pub key_generation: u32,
    pub device_id: [u8; 16],
}

impl BridgeProfile {
    pub fn space_id(&self) -> String {
        format!("sp_{}", bytes_to_hex(&self.vault_id))
    }

    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("id", jstr(self.id.clone())),
            ("vaultIDBase64", jstr(Base64::encode_string(&self.vault_id))),
            ("displayName", jstr(self.display_name.clone())),
            ("glyph", jstr(self.glyph.clone())),
            ("keyGeneration", JsonValue::Number(i64::from(self.key_generation))),
            ("localDeviceIDBase64", jstr(Base64::encode_string(&self.device_id))),
            ("spaceId", jstr(self.space_id())),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct BridgeVault {
    pub id: String,
    pub name: String,
    pub icon: String,
    pub color: String,
    pub notes: String,
    pub is_default: bool,
    pub is_deleted: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub revision_id: [u8; 32],
    pub object_id_hex: String,
}

impl BridgeVault {
    pub fn to_summary_json(&self, item_count: usize) -> JsonValue {
        obj(vec![
            ("id", jstr(self.id.clone())),
            ("name", jstr(self.name.clone())),
            ("icon", jstr(self.icon.clone())),
            ("color", jstr(self.color.clone())),
            ("notes", jstr(self.notes.clone())),
            ("isDefault", JsonValue::Bool(self.is_default)),
            ("itemCount", JsonValue::Number(item_count as i64)),
        ])
    }

    fn to_record_json(&self) -> JsonValue {
        obj(vec![
            ("schemaVersion", JsonValue::Number(keyfold_migration::stored::VERSION)),
            ("minWriterVersion", JsonValue::Number(keyfold_migration::stored::VERSION)),
            ("recordType", jstr("vault")),
            ("id", jstr(self.id.clone())),
            ("name", jstr(self.name.clone())),
            ("icon", jstr(self.icon.clone())),
            ("color", jstr(self.color.clone())),
            ("notes", jstr(self.notes.clone())),
            ("isDefault", JsonValue::Bool(self.is_default)),
            ("isDeleted", JsonValue::Bool(self.is_deleted)),
            ("createdAtMs", JsonValue::Number(self.created_at_ms as i64)),
            ("updatedAtMs", JsonValue::Number(self.updated_at_ms as i64)),
            ("revisionIDBase64", jstr(Base64::encode_string(&self.revision_id))),
            ("objectIDHex", jstr(self.object_id_hex.clone())),
            ("authorDeviceName", jstr("Chrome Native Bridge")),
            ("keyGeneration", JsonValue::Number(1)),
        ])
    }
}

impl std::fmt::Debug for BridgeLoginItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeLoginItem").finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct BridgeLoginItem {
    pub id: String,
    pub vault_id: String,
    pub is_deleted: bool,
    pub is_archived: bool,
    pub is_permanently_deleted: bool,
    pub item_kind: String,
    pub title: String,
    pub domains: Vec<String>,
    pub username: String,
    pub password: String,
    pub notes: String,
    pub totp_secret: String,
    pub dev_meta: BTreeMap<String, String>,
    pub updated_at_ms: u64,
    pub revision_id: [u8; 32],
    pub object_id_hex: String,
}

pub fn normalize_item_kind(raw: Option<&str>) -> &'static str {
    match raw.unwrap_or("login").trim() {
        "apiCredential" => "apiCredential",
        "server" => "server",
        "database" => "database",
        "secureNote" => "secureNote",
        _ => "login",
    }
}

fn dev_meta_to_json(meta: &BTreeMap<String, String>, include_secrets: bool) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in meta {
        if !include_secrets && k == "sshPrivateKey" {
            if !v.trim().is_empty() {
                map.insert("hasSshPrivateKey".to_string(), JsonValue::Bool(true));
            }
            continue;
        }
        map.insert(k.clone(), jstr(v.clone()));
    }
    JsonValue::Object(map)
}

impl BridgeLoginItem {
    pub fn primary_domain(&self) -> &str {
        self.domains.first().map(String::as_str).unwrap_or("")
    }

    pub fn match_rank(&self, target_domain: &str) -> Option<u8> {
        if self.item_kind != "login" {
            return None;
        }
        domains_match_rank(&self.domains, target_domain)
    }

    pub fn group_key(&self) -> String {
        if self.item_kind == "login" && !self.domains.is_empty() {
            registrable_domain(self.primary_domain())
        } else {
            format!("item:{}", self.id)
        }
    }

    pub fn subtitle(&self) -> String {
        match self.item_kind.as_str() {
            "apiCredential" => {
                let provider = self.dev_meta.get("provider").map(String::as_str).unwrap_or("");
                let ak = self.username.as_str();
                match (provider.is_empty(), ak.is_empty()) {
                    (false, false) => format!("{provider} · {ak}"),
                    (false, true) => provider.to_string(),
                    (true, false) => ak.to_string(),
                    (true, true) => "API / AK-SK 凭据".to_string(),
                }
            }
            "server" => {
                let host = self.dev_meta.get("host").map(String::as_str).unwrap_or("");
                let port = self.dev_meta.get("port").map(String::as_str).unwrap_or("22");
                if self.username.is_empty() {
                    format!("{host}:{port}")
                } else {
                    format!("{}@{}:{}", self.username, host, port)
                }
            }
            "database" => {
                let engine = self.dev_meta.get("dbEngine").map(String::as_str).unwrap_or("DB");
                let host = self.dev_meta.get("host").map(String::as_str).unwrap_or("");
                let db = self.dev_meta.get("databaseName").map(String::as_str).unwrap_or("");
                if db.is_empty() {
                    format!("{engine} · {host}")
                } else {
                    format!("{engine} · {host}/{db}")
                }
            }
            "secureNote" => {
                let fmt = self.dev_meta.get("noteFormat").map(String::as_str).unwrap_or("text");
                format!("加密笔记 ({fmt})")
            }
            _ => self.username.clone(),
        }
    }

    pub fn to_metadata_json(&self, is_default: bool, vault: Option<&BridgeVault>) -> JsonValue {
        obj(vec![
            ("id", jstr(self.id.clone())),
            ("vaultId", jstr(self.vault_id.clone())),
            ("vaultName", jstr(vault.map(|v| v.name.as_str()).unwrap_or(""))),
            ("vaultColor", jstr(vault.map(|v| v.color.as_str()).unwrap_or("indigo"))),
            ("itemKind", jstr(self.item_kind.clone())),
            ("title", jstr(self.title.clone())),
            ("domain", jstr(self.primary_domain())),
            (
                "domains",
                JsonValue::Array(self.domains.iter().map(|d| jstr(d.clone())).collect()),
            ),
            ("username", jstr(self.username.clone())),
            ("subtitle", jstr(self.subtitle())),
            ("devMeta", dev_meta_to_json(&self.dev_meta, false)),
            ("hasPassword", JsonValue::Bool(!self.password.is_empty())),
            ("hasTotp", JsonValue::Bool(!self.totp_secret.trim().is_empty())),
            ("isDefault", JsonValue::Bool(is_default)),
            ("updatedAtMs", JsonValue::Number(self.updated_at_ms as i64)),
        ])
    }

    fn to_record_json(&self) -> JsonValue {
        let mut fields = Vec::new();
        if !self.totp_secret.trim().is_empty() {
            fields.push(obj(vec![
                ("id", jstr("otp-primary")),
                ("type", jstr("OTP")),
                ("label", jstr("动态验证码")),
                ("value", jstr(self.totp_secret.trim())),
            ]));
        }
        let sections = JsonValue::Array(vec![obj(vec![
            ("id", jstr("sec-default")),
            ("name", jstr("")),
            ("fields", JsonValue::Array(fields)),
        ])]);

        obj(vec![
            ("schemaVersion", JsonValue::Number(keyfold_migration::stored::VERSION)),
            ("minWriterVersion", JsonValue::Number(keyfold_migration::stored::VERSION)),
            ("recordType", jstr("item")),
            ("id", jstr(self.id.clone())),
            ("vaultId", jstr(self.vault_id.clone())),
            ("isDeleted", JsonValue::Bool(self.is_deleted)),
            ("isArchived", JsonValue::Bool(self.is_archived)),
            ("isPermanentlyDeleted", JsonValue::Bool(self.is_permanently_deleted)),
            ("itemKind", jstr(self.item_kind.clone())),
            ("title", jstr(self.title.clone())),
            (
                "domains",
                JsonValue::Array(self.domains.iter().map(|d| jstr(d.clone())).collect()),
            ),
            ("username", jstr(self.username.clone())),
            ("password", jstr(self.password.clone())),
            ("notes", jstr(self.notes.clone())),
            ("devMeta", dev_meta_to_json(&self.dev_meta, true)),
            ("isFavorite", JsonValue::Bool(false)),
            ("sections", sections),
            ("updatedAtMs", JsonValue::Number(self.updated_at_ms as i64)),
            ("lastUsedAtMs", JsonValue::Number(self.updated_at_ms as i64)),
            ("revisionIDBase64", jstr(Base64::encode_string(&self.revision_id))),
            ("authorDeviceName", jstr("Chrome Native Bridge")),
            ("keyGeneration", JsonValue::Number(1)),
        ])
    }
}

pub struct VaultBridge {
    root_dir: PathBuf,
    profiles: Vec<BridgeProfile>,
    active_profile_id: Option<String>,
    active_root_key: Option<VaultRootKey>,
    vaults: Vec<BridgeVault>,
    items: Vec<BridgeLoginItem>,
    last_objects_digest: [u8; 32],
}

impl std::fmt::Debug for VaultBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultBridge")
            .field("root_dir", &self.root_dir)
            .field("profiles_count", &self.profiles.len())
            .field("unlocked", &self.active_root_key.is_some())
            .field("vaults_count", &self.vaults.len())
            .field("items_count", &self.items.len())
            .finish()
    }
}

impl VaultBridge {
    pub fn open(root_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&root_dir);
        enforce_private_dir(&root_dir);
        let profiles = load_profiles(&root_dir);
        let active_profile_id = profiles.first().map(|p| p.id.clone());
        Self {
            root_dir,
            profiles,
            active_profile_id,
            active_root_key: None,
            vaults: Vec::new(),
            items: Vec::new(),
            last_objects_digest: [0u8; 32],
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.active_root_key.is_some()
    }

    pub fn lock(&mut self) {
        self.active_root_key = None; // Zeroized automatically on Drop by VaultRootKey!
        self.vaults.clear();
        self.items.clear();
        self.last_objects_digest = [0u8; 32];
    }

    fn vault_by_id(&self, id: &str) -> Option<&BridgeVault> {
        self.vaults.iter().find(|v| v.id == id)
    }

    fn default_vault_id(&self) -> Option<String> {
        self.vaults
            .iter()
            .find(|v| v.is_default)
            .or_else(|| self.vaults.first())
            .map(|v| v.id.clone())
    }

    /// Hot-reloads `profiles.json` and any new `.kfobj` written on disk by Keyfold Desktop App.
    pub fn refresh_from_disk_if_changed(&mut self) {
        let loaded = load_profiles(&self.root_dir);
        if !loaded.is_empty() {
            self.profiles = loaded;
            if self.active_profile_id.is_none() {
                self.active_profile_id = self.profiles.first().map(|p| p.id.clone());
            }
        }
        let Some(root_key) = self.active_root_key.as_ref() else {
            return;
        };
        let Some(profile) = self
            .active_profile_id
            .as_ref()
            .and_then(|id| self.profiles.iter().find(|p| &p.id == id))
            .cloned()
        else {
            return;
        };
        let digest = compute_objects_dir_digest(&self.root_dir, &profile.space_id());
        if digest != self.last_objects_digest {
            let Ok((vaults, items)) = reconstruct_state(&self.root_dir, &profile, root_key) else {
                self.lock();
                return;
            };
            self.vaults = vaults;
            self.items = items;
            self.last_objects_digest = digest;
        }
    }

    pub fn status_json(&mut self, sas_code: &str) -> JsonValue {
        self.refresh_from_disk_if_changed();
        let identities = JsonValue::Array(self.profiles.iter().map(BridgeProfile::to_json).collect());
        let vaults = JsonValue::Array(
            self.vaults
                .iter()
                .map(|v| {
                    let count = self.items.iter().filter(|i| i.vault_id == v.id).count();
                    v.to_summary_json(count)
                })
                .collect(),
        );
        let default_vault_id = self.default_vault_id().unwrap_or_default();
        obj(vec![
            ("locked", JsonValue::Bool(!self.is_unlocked())),
            ("vaultDir", jstr(self.root_dir.to_string_lossy().to_string())),
            ("activeIdentityId", match &self.active_profile_id {
                Some(id) => jstr(id.clone()),
                None => JsonValue::Null,
            }),
            ("identities", identities),
            ("defaultVaultId", jstr(default_vault_id)),
            ("vaults", vaults),
            ("itemCount", JsonValue::Number(self.items.len() as i64)),
            ("sasCode", jstr(sas_code)),
            ("desktopBridge", JsonValue::Bool(false)),
            ("cipherSuite", jstr("ECDH-P256 + HKDF-SHA-256 + AES-256-GCM (KFNM1)")),
        ])
    }

    pub fn create_identity(
        &mut self,
        display_name: &str,
        glyph: &str,
        master_password: &str,
    ) -> Result<JsonValue, &'static str> {
        let trimmed = display_name.trim();
        if trimmed.is_empty() || master_password.is_empty() {
            return Err("empty_name_or_password");
        }
        if self.profiles.iter().any(|p| p.display_name == trimmed) {
            return Err("duplicate_identity_name");
        }
        self.lock();

        let mut vault_id = [0u8; 16];
        let mut device_id = [0u8; 16];
        let mut id_rand = [0u8; 16];
        fill_random(&mut vault_id).map_err(|_| "rng_failed")?;
        fill_random(&mut device_id).map_err(|_| "rng_failed")?;
        fill_random(&mut id_rand).map_err(|_| "rng_failed")?;

        let secret_key = SecretKey::generate().map_err(|_| "rng_failed")?;
        let root_key = VaultRootKey::generate().map_err(|_| "rng_failed")?;
        let emergency_kit = secret_key.to_emergency_kit_string();

        let wrapped = WrappedRootKey::seal_with_password(
            &root_key,
            master_password,
            &secret_key,
            VaultId(vault_id),
            KeyGeneration::INITIAL,
            Argon2Params::RECOMMENDED,
        )
        .map_err(|_| "wrap_root_key_failed")?;
        let wrapped_bytes = wrapped.to_bytes().map_err(|_| "encode_wrap_failed")?;

        let profile = BridgeProfile {
            id: format!("id_{}", bytes_to_hex(&id_rand)),
            vault_id,
            display_name: trimmed.to_string(),
            glyph: if glyph.trim().is_empty() {
                "user".to_string()
            } else {
                glyph.trim().to_string()
            },
            key_generation: 1,
            device_id,
        };

        // Store 256-bit Secret Key in chmod 0600 local keyfile inside bridge-keys/
        save_secret_key(&self.root_dir, &vault_id, &secret_key)?;
        save_wrapped_root(&self.root_dir, &profile.space_id(), &wrapped_bytes)?;

        self.profiles.push(profile.clone());
        save_profiles(&self.root_dir, &self.profiles)?;

        self.active_profile_id = Some(profile.id.clone());
        self.active_root_key = Some(root_key);
        self.vaults.clear();
        self.items.clear();

        let _ = self.create_vault("个人", "user", "indigo", "", true)?;

        Ok(obj(vec![
            ("profile", profile.to_json()),
            ("emergencyKit", jstr(emergency_kit)),
        ]))
    }

    pub fn create_vault(
        &mut self,
        name: &str,
        icon: &str,
        color: &str,
        notes: &str,
        is_default: bool,
    ) -> Result<JsonValue, &'static str> {
        let Some(root_key) = self.active_root_key.as_ref() else {
            return Err("vault_locked");
        };
        let active_id = self.active_profile_id.clone().ok_or("vault_locked")?;
        let profile = self
            .profiles
            .iter()
            .find(|p| p.id == active_id)
            .cloned()
            .ok_or("identity_not_found")?;

        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err("empty_vault_name");
        }
        if self
            .vaults
            .iter()
            .any(|v| v.name.eq_ignore_ascii_case(clean_name))
        {
            return Err("duplicate_vault_name");
        }

        let mut id_raw = [0u8; 16];
        let mut rev_bytes = [0u8; 32];
        fill_random(&mut id_raw).map_err(|_| "rng_failed")?;
        fill_random(&mut rev_bytes).map_err(|_| "rng_failed")?;
        let now_ms = now_unix_secs().saturating_mul(1000);
        let make_default = is_default || self.vaults.is_empty();

        let mut vault = BridgeVault {
            id: format_uuid_v4(&id_raw),
            name: clean_name.to_string(),
            icon: if icon.trim().is_empty() { "lock".to_string() } else { icon.trim().to_string() },
            color: if color.trim().is_empty() { "indigo".to_string() } else { color.trim().to_string() },
            notes: notes.trim().to_string(),
            is_default: make_default,
            is_deleted: false,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            revision_id: rev_bytes,
            object_id_hex: String::new(),
        };

        let header = RecordHeader {
            kind: RecordKind::ItemRevision,
            vault_id: VaultId(profile.vault_id),
            key_generation: KeyGeneration::new(profile.key_generation)
                .map_err(|_| "invalid_generation")?,
            revision_id: RevisionId(rev_bytes),
            parents: RecordParents::Genesis,
            author: DeviceId(profile.device_id),
        };
        let plaintext = vault.to_record_json().to_json_string();
        let sealed = SealedRecord::seal(root_key, header, plaintext.as_bytes())
            .map_err(|_| "seal_failed")?;
        let sealed_bytes = sealed.to_bytes().map_err(|_| "encode_failed")?;
        let oid_hex = bytes_to_hex(sealed.object_id().map_err(|_| "oid_failed")?.as_bytes());
        save_sealed_object(&self.root_dir, &profile.space_id(), &oid_hex, &sealed_bytes)?;
        vault.object_id_hex = oid_hex;

        if make_default {
            for existing in &mut self.vaults {
                existing.is_default = false;
            }
        }
        self.vaults.push(vault.clone());
        self.last_objects_digest = compute_objects_dir_digest(&self.root_dir, &profile.space_id());

        Ok(obj(vec![
            ("created", JsonValue::Bool(true)),
            ("vault", vault.to_summary_json(0)),
        ]))
    }

    pub fn unlock(&mut self, identity_id: Option<&str>, master_password: &str) -> Result<JsonValue, &'static str> {
        if master_password.is_empty() {
            return Err("empty_password");
        }
        let target_id = identity_id
            .map(String::from)
            .or_else(|| self.active_profile_id.clone())
            .or_else(|| self.profiles.first().map(|p| p.id.clone()))
            .ok_or("no_identity_found")?;

        let profile = self
            .profiles
            .iter()
            .find(|p| p.id == target_id)
            .cloned()
            .ok_or("identity_not_found")?;

        self.lock();

        let secret_key = load_secret_key(&self.root_dir, &profile.vault_id)?;
        let wrap_bytes = load_wrapped_root(&self.root_dir, &profile.space_id())?;
        let wrapped = WrappedRootKey::from_bytes(&wrap_bytes).map_err(|_| "corrupt_root_wrap")?;
        let root_key = wrapped
            .open_with_password(master_password, &secret_key, VaultId(profile.vault_id))
            .map_err(|_| "auth_failed")?;

        let (vaults, items) = reconstruct_state(&self.root_dir, &profile, &root_key)?;
        self.last_objects_digest = compute_objects_dir_digest(&self.root_dir, &profile.space_id());
        self.active_profile_id = Some(profile.id.clone());
        self.active_root_key = Some(root_key);
        self.vaults = vaults;
        self.items = items;

        Ok(obj(vec![
            ("unlocked", JsonValue::Bool(true)),
            ("profile", profile.to_json()),
            ("itemCount", JsonValue::Number(self.items.len() as i64)),
        ]))
    }

    /// Returns ONLY non-secret metadata matching `domain` (`itemKind == "login"` ONLY).
    pub fn query_domain(&mut self, domain: &str) -> Result<JsonValue, &'static str> {
        self.refresh_from_disk_if_changed();
        if !self.is_unlocked() {
            return Err("vault_locked");
        }
        let clean = normalize_exact_domain(domain)?;
        let mut scored: Vec<(u8, &BridgeLoginItem)> = self
            .items
            .iter()
            .filter_map(|i| i.match_rank(&clean).map(|rank| (rank, i)))
            .collect();
        scored.sort_by_key(|a| std::cmp::Reverse(a.0));
        let matched: Vec<JsonValue> = scored
            .into_iter()
            .enumerate()
            .map(|(idx, (_, i))| i.to_metadata_json(idx == 0, self.vault_by_id(&i.vault_id)))
            .collect();
        Ok(obj(vec![
            ("domain", jstr(clean)),
            ("accounts", JsonValue::Array(matched)),
        ]))
    }

    pub fn list_items(
        &mut self,
        query: &str,
        kind_filter: Option<&str>,
        vault_id: Option<&str>,
    ) -> Result<JsonValue, &'static str> {
        self.refresh_from_disk_if_changed();
        if !self.is_unlocked() {
            return Err("vault_locked");
        }
        let q = query.trim().to_ascii_lowercase();
        let kf = kind_filter.unwrap_or("").trim();
        let vf = vault_id.unwrap_or("").trim();
        let matched: Vec<JsonValue> = self
            .items
            .iter()
            .filter(|i| vf.is_empty() || vf == "all" || i.vault_id == vf)
            .filter(|i| kf.is_empty() || kf == "all" || i.item_kind == kf)
            .filter(|i| {
                q.is_empty()
                    || i.title.to_ascii_lowercase().contains(&q)
                    || i.domains.iter().any(|d| d.contains(&q))
                    || i.username.to_ascii_lowercase().contains(&q)
                    || i.subtitle().to_ascii_lowercase().contains(&q)
                    || i.dev_meta
                        .iter()
                        .filter(|(k, _)| k.as_str() != "sshPrivateKey")
                        .any(|(_, v)| v.to_ascii_lowercase().contains(&q))
            })
            .map(|i| i.to_metadata_json(false, self.vault_by_id(&i.vault_id)))
            .collect();
        Ok(obj(vec![("items", JsonValue::Array(matched))]))
    }

    /// Returns full credentials + live RFC 6238 TOTP bound to `expected_domain` when supplied.
    pub fn get_credentials(
        &mut self,
        item_id: &str,
        expected_domain: Option<&str>,
    ) -> Result<JsonValue, &'static str> {
        self.refresh_from_disk_if_changed();
        if !self.is_unlocked() {
            return Err("vault_locked");
        }
        let item = self
            .items
            .iter()
            .find(|i| i.id == item_id)
            .ok_or("item_not_found")?;

        if let Some(dom) = expected_domain {
            let clean = normalize_exact_domain(dom)?;
            if item.match_rank(&clean).is_none() {
                return Err("domain_mismatch_blocked");
            }
        }

        let (totp_code, totp_remaining) = if !item.totp_secret.trim().is_empty() {
            let now = now_unix_secs();
            match compute_totp(item.totp_secret.trim(), now, 30, TotpAlgorithm::Sha1) {
                Ok(t) => (jstr(t.digits), JsonValue::Number(i64::from(t.remaining_seconds))),
                Err(_) => (JsonValue::Null, JsonValue::Number(0)),
            }
        } else {
            (JsonValue::Null, JsonValue::Number(0))
        };

        let item_vault = self.vault_by_id(&item.vault_id);
        Ok(obj(vec![
            ("id", jstr(item.id.clone())),
            ("vaultId", jstr(item.vault_id.clone())),
            ("vaultName", jstr(item_vault.map(|v| v.name.as_str()).unwrap_or(""))),
            ("vaultColor", jstr(item_vault.map(|v| v.color.as_str()).unwrap_or("indigo"))),
            ("itemKind", jstr(item.item_kind.clone())),
            ("title", jstr(item.title.clone())),
            ("domain", jstr(item.primary_domain())),
            (
                "domains",
                JsonValue::Array(item.domains.iter().map(|d| jstr(d.clone())).collect()),
            ),
            ("username", jstr(item.username.clone())),
            ("password", jstr(item.password.clone())),
            ("notes", jstr(item.notes.clone())),
            ("devMeta", dev_meta_to_json(&item.dev_meta, true)),
            ("totpCode", totp_code),
            ("totpRemaining", totp_remaining),
            ("hasTotp", JsonValue::Bool(!item.totp_secret.trim().is_empty())),
        ]))
    }

    pub fn check_capture(&mut self, domain: &str, username: &str, password: &str) -> Result<JsonValue, &'static str> {
        self.refresh_from_disk_if_changed();
        if !self.is_unlocked() {
            return Err("vault_locked");
        }
        let clean = normalize_exact_domain(domain)?;
        let user = username.trim();
        if user.is_empty() || password.is_empty() {
            return Ok(obj(vec![("action", jstr("ignore"))]));
        }
        if let Some(existing) = self
            .items
            .iter()
            .filter(|i| i.username == user && i.match_rank(&clean).is_some())
            .max_by_key(|i| (
                keyfold_migration::domain::password_capture_rank(!i.password.is_empty(), i.password == password),
                i.match_rank(&clean).unwrap_or(0),
            ))
        {
            if existing.password == password {
                Ok(obj(vec![("action", jstr("unchanged"))]))
            } else {
                Ok(obj(vec![
                    ("action", jstr("update")),
                    ("existingId", jstr(existing.id.clone())),
                    ("title", jstr(existing.title.clone())),
                    ("domain", jstr(clean)),
                ]))
            }
        } else {
            Ok(obj(vec![
                ("action", jstr("new")),
                ("domain", jstr(clean)),
            ]))
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn save_item(
        &mut self,
        existing_id: Option<&str>,
        vault_id: Option<&str>,
        item_kind: Option<&str>,
        title: &str,
        domains_in: &[String],
        username: &str,
        password: &str,
        notes: &str,
        totp_secret: &str,
        dev_meta_in: BTreeMap<String, String>,
    ) -> Result<JsonValue, &'static str> {
        let Some(root_key) = self.active_root_key.as_ref() else {
            return Err("vault_locked");
        };
        let active_id = self.active_profile_id.clone().ok_or("vault_locked")?;
        let profile = self
            .profiles
            .iter()
            .find(|p| p.id == active_id)
            .cloned()
            .ok_or("identity_not_found")?;

        let kind = normalize_item_kind(item_kind);
        let clean_domains = if kind == "login" {
            normalize_domains(domains_in)?
        } else {
            domains_in
                .iter()
                .map(|d| d.trim().to_ascii_lowercase())
                .filter(|d| !d.is_empty())
                .collect()
        };
        let primary_domain = clean_domains.first().cloned().unwrap_or_default();
        let clean_user = username.trim();
        let clean_title = if title.trim().is_empty() {
            if !primary_domain.is_empty() {
                suggest_platform_name(&primary_domain, false, false).unwrap_or(primary_domain.clone())
            } else {
                String::new()
            }
        } else {
            title.trim().to_string()
        };

        // Only what identifies a record is required: its name, plus the host of a server /
        // database and the body of a secure note. Usernames, passwords and keys are optional.
        if clean_title.is_empty() {
            return Err("empty_required_fields");
        }
        match kind {
            "server" | "database" => {
                let has_host = dev_meta_in.get("host").is_some_and(|h| !h.trim().is_empty());
                if !has_host {
                    return Err("empty_required_fields");
                }
            }
            "secureNote" if notes.trim().is_empty() => {
                return Err("empty_required_fields");
            }
            _ => {}
        }

        let target_group_key = if kind == "login" && !primary_domain.is_empty() {
            Some(registrable_domain(&primary_domain))
        } else {
            None
        };

        let existing = existing_id
            .and_then(|id| self.items.iter().find(|i| i.id == id))
            .or_else(|| {
                // A save without an id updates the account with the same username on that site.
                // Username-less accounts never match each other, so they are always added.
                if kind == "login" && !clean_user.is_empty() {
                    let gkey = target_group_key.as_ref()?;
                    self.items.iter().find(|i| {
                        i.item_kind == "login" && i.group_key() == *gkey && i.username == clean_user
                    })
                } else {
                    None
                }
            })
            .cloned();

        let target_vault_id = vault_id
            .map(str::trim)
            .filter(|v| !v.is_empty() && self.vaults.iter().any(|x| x.id == *v))
            .map(String::from)
            .or_else(|| existing.as_ref().map(|e| e.vault_id.clone()))
            .or_else(|| self.default_vault_id())
            .ok_or("no_vault_available")?;

        let mut rev_bytes = [0u8; 32];
        fill_random(&mut rev_bytes).map_err(|_| "rng_failed")?;

        let item_id = match &existing {
            Some(ex) => ex.id.clone(),
            None => {
                let mut id_raw = [0u8; 16];
                fill_random(&mut id_raw).map_err(|_| "rng_failed")?;
                format_uuid_v4(&id_raw)
            }
        };

        let parents = match &existing {
            Some(ex) => RecordParents::Edit(RevisionId(ex.revision_id)),
            None => RecordParents::Genesis,
        };

        let merged_notes = if notes.is_empty() {
            existing.as_ref().map(|e| e.notes.clone()).unwrap_or_default()
        } else {
            notes.to_string()
        };
        let merged_totp = if totp_secret.is_empty() {
            existing.as_ref().map(|e| e.totp_secret.clone()).unwrap_or_default()
        } else {
            keyfold_crypto::parse_otp_input(totp_secret)
                .map(|p| p.secret.to_string())
                .unwrap_or_else(|_| totp_secret.trim().to_string())
        };
        let merged_meta = if dev_meta_in.is_empty() {
            existing.as_ref().map(|e| e.dev_meta.clone()).unwrap_or_default()
        } else {
            dev_meta_in
        };

        let new_item = BridgeLoginItem {
            id: item_id,
            vault_id: target_vault_id,
            is_deleted: false,
            is_archived: false,
            is_permanently_deleted: false,
            item_kind: kind.to_string(),
            title: clean_title,
            domains: clean_domains,
            username: clean_user.to_string(),
            password: password.to_string(),
            notes: merged_notes,
            totp_secret: merged_totp,
            dev_meta: merged_meta,
            updated_at_ms: now_unix_secs().saturating_mul(1000),
            revision_id: rev_bytes,
            object_id_hex: String::new(),
        };

        let header = RecordHeader {
            kind: RecordKind::ItemRevision,
            vault_id: VaultId(profile.vault_id),
            key_generation: KeyGeneration::new(profile.key_generation)
                .map_err(|_| "invalid_generation")?,
            revision_id: RevisionId(rev_bytes),
            parents,
            author: DeviceId(profile.device_id),
        };
        let plaintext = new_item.to_record_json().to_json_string();
        let sealed = SealedRecord::seal(root_key, header, plaintext.as_bytes())
            .map_err(|_| "seal_failed")?;
        let sealed_bytes = sealed.to_bytes().map_err(|_| "encode_failed")?;
        let object_id_hex = bytes_to_hex(sealed.object_id().map_err(|_| "oid_failed")?.as_bytes());

        save_sealed_object(&self.root_dir, &profile.space_id(), &object_id_hex, &sealed_bytes)?;
        self.last_objects_digest = compute_objects_dir_digest(&self.root_dir, &profile.space_id());
        let saved_item = BridgeLoginItem {
            object_id_hex,
            ..new_item
        };

        if let Some(pos) = self.items.iter().position(|i| i.id == saved_item.id) {
            if let Some(slot) = self.items.get_mut(pos) {
                *slot = saved_item.clone();
            }
        } else {
            self.items.insert(0, saved_item.clone());
        }

        let item_vault = self.vault_by_id(&saved_item.vault_id);
        Ok(obj(vec![
            ("saved", JsonValue::Bool(true)),
            ("item", saved_item.to_metadata_json(false, item_vault)),
        ]))
    }

    pub fn generate_password_json(
        &self,
        mode: &str,
        length: usize,
        include_symbols: bool,
        word_count: usize,
    ) -> Result<JsonValue, &'static str> {
        let value = if mode == "passphrase" {
            let clamped = word_count.clamp(4, 10);
            generate_passphrase(clamped)
                .map_err(|_| "gen_failed")?
                .to_string()
        } else {
            let clamped = length.clamp(12, 64);
            generate_random_password(clamped, include_symbols)
                .map_err(|_| "gen_failed")?
                .to_string()
        };
        Ok(obj(vec![("password", jstr(value))]))
    }
}

/// Strictly validates a bare lowercase ASCII hostname and rejects Punycode (`xn--`) homographs.
pub fn normalize_exact_domain(input: &str) -> Result<String, &'static str> {
    let clean = input.trim().to_ascii_lowercase();
    validate_normalized_host(&clean)?;
    Ok(clean)
}

fn reconstruct_state(
    root_dir: &Path,
    profile: &BridgeProfile,
    root_key: &VaultRootKey,
) -> Result<(Vec<BridgeVault>, Vec<BridgeLoginItem>), &'static str> {
    let obj_dir = root_dir.join("spaces").join(profile.space_id()).join("objects");
    let entries = match fs::read_dir(&obj_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), Vec::new())),
        Err(_) => return Err("sync.invalidHistory"),
    };

    let vid = VaultId(profile.vault_id);
    let key_gen = KeyGeneration::new(profile.key_generation).map_err(|_| "invalid_gen")?;

    struct OpenedItemRec {
        item: BridgeLoginItem,
        rev: [u8; 32],
        parents: RecordParents,
    }
    struct OpenedVaultRec {
        vault: BridgeVault,
        rev: [u8; 32],
        parents: RecordParents,
    }

    let mut by_vault: BTreeMap<String, Vec<OpenedVaultRec>> = BTreeMap::new();
    let mut by_item: BTreeMap<String, Vec<OpenedItemRec>> = BTreeMap::new();
    let mut revisions = std::collections::BTreeSet::new();
    for entry in entries {
        let path = entry.map_err(|_| "sync.invalidHistory")?.path();
        if path.file_name().and_then(|s| s.to_str()).is_some_and(|s| s.starts_with(".batch-"))
            && path.join("commit").try_exists().map_err(|_| "sync.invalidHistory")?
        {
            // Only the desktop storage owner may resume a published transaction.
            return Err("sync.invalidHistory");
        }
        if path.extension().and_then(|s| s.to_str()) != Some("kfobj") {
            continue;
        }
        let oid_hex = path.file_stem().and_then(|s| s.to_str()).ok_or("sync.invalidHistory")?.to_owned();
        let bytes = fs::read(&path).map_err(|_| "sync.invalidHistory")?;
        if bytes_to_hex(&Sha256::digest(&bytes)) != oid_hex {
            return Err("sync.invalidHistory");
        }
        let sealed = SealedRecord::from_bytes(&bytes).map_err(|_| "sync.invalidHistory")?;
        let plain = sealed.open(root_key, vid, key_gen).map_err(|_| "sync.invalidHistory")?;
        if !revisions.insert(*sealed.header.revision_id.as_bytes()) {
            return Err("sync.invalidHistory");
        }
        if !keyfold_migration::stored::supported(&plain) {
            return Err("sync.unsupportedRecord");
        }
        let text = std::str::from_utf8(&plain).map_err(|_| "sync.invalidHistory")?;
        let val = parse_json(text).ok_or("sync.invalidHistory")?;

        match val.get_str("recordType") {
            Some("vault") => {
                let vault_id = val.get_str("id").unwrap_or("").to_string();
                if vault_id.is_empty() {
                    continue;
                }
                let vault = BridgeVault {
                    id: vault_id.clone(),
                    name: val.get_str("name").unwrap_or("").to_string(),
                    icon: val.get_str("icon").unwrap_or("lock").to_string(),
                    color: val.get_str("color").unwrap_or("indigo").to_string(),
                    notes: val.get_str("notes").unwrap_or("").to_string(),
                    is_default: val.get_bool("isDefault").unwrap_or(false),
                    is_deleted: val.get_bool("isDeleted").unwrap_or(false),
                    created_at_ms: val.get_u64("createdAtMs").unwrap_or(0),
                    updated_at_ms: val.get_u64("updatedAtMs").unwrap_or(0),
                    revision_id: *sealed.header.revision_id.as_bytes(),
                    object_id_hex: oid_hex,
                };
                by_vault.entry(vault_id).or_default().push(OpenedVaultRec {
                    rev: *sealed.header.revision_id.as_bytes(),
                    parents: sealed.header.parents,
                    vault,
                });
            }
            Some("item") => {
                let item_id = val.get_str("id").unwrap_or("").to_string();
                let item_vault_id = val.get_str("vaultId").unwrap_or("").to_string();
                if item_id.is_empty() || item_vault_id.is_empty() {
                    continue;
                }
                let totp_secret = extract_primary_totp(&val);
                let mut dev_meta = BTreeMap::new();
                if let Some(dm) = val.get("devMeta").and_then(JsonValue::as_object) {
                    for (k, v) in dm {
                        if let Some(s) = v.as_str() {
                            dev_meta.insert(k.clone(), s.to_string());
                        }
                    }
                }
                let domains: Vec<String> = val
                    .get("domains")
                    .and_then(JsonValue::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(JsonValue::as_str)
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                let item = BridgeLoginItem {
                    id: item_id.clone(),
                    vault_id: item_vault_id,
                    is_deleted: val.get_bool("isDeleted").unwrap_or(false),
                    is_archived: val.get_bool("isArchived").unwrap_or(false),
                    is_permanently_deleted: val.get_bool("isPermanentlyDeleted").unwrap_or(false),
                    item_kind: normalize_item_kind(val.get_str("itemKind")).to_string(),
                    title: val.get_str("title").unwrap_or("").to_string(),
                    domains,
                    username: val.get_str("username").unwrap_or("").to_string(),
                    password: val.get_str("password").unwrap_or("").to_string(),
                    notes: val.get_str("notes").unwrap_or("").to_string(),
                    totp_secret,
                    dev_meta,
                    updated_at_ms: val.get_u64("updatedAtMs").unwrap_or(0),
                    revision_id: *sealed.header.revision_id.as_bytes(),
                    object_id_hex: oid_hex,
                };
                by_item.entry(item_id).or_default().push(OpenedItemRec {
                    rev: *sealed.header.revision_id.as_bytes(),
                    parents: sealed.header.parents,
                    item,
                });
            }
            _ => continue,
        }
    }

    let mut scope_hasher = Sha256::new();
    scope_hasher.update(keyfold_sync::wire::SYNC_SCOPE_DOMAIN);
    scope_hasher.update(profile.vault_id);
    scope_hasher.update(profile.key_generation.to_be_bytes());
    let scope = SyncScope(scope_hasher.finalize().into());

    let mut resolved_vaults: Vec<BridgeVault> = Vec::new();
    for (_id, recs) in by_vault {
        let heads = resolve_dag_heads(
            scope,
            &recs.iter().map(|r| (r.rev, r.parents)).collect::<Vec<_>>(),
        )?;
        let head_recs: Vec<BridgeVault> = recs
            .into_iter()
            .filter(|r| heads.contains(&r.rev))
            .map(|r| r.vault)
            .collect();
        if let Some(best) = head_recs.into_iter().min_by(|a, b| keyfold_sync::head_order(
            (a.updated_at_ms as i64, &a.revision_id), (b.updated_at_ms as i64, &b.revision_id)
        )) && !best.is_deleted {
            resolved_vaults.push(best);
        }
    }
    resolved_vaults.sort_by(|a, b| {
        b.is_default
            .cmp(&a.is_default)
            .then_with(|| a.created_at_ms.cmp(&b.created_at_ms))
            .then_with(|| a.id.cmp(&b.id))
    });
    for (index, vault) in resolved_vaults.iter_mut().enumerate() {
        vault.is_default = index == 0;
    }
    let default_vault_id = resolved_vaults
        .iter()
        .find(|v| v.is_default)
        .or_else(|| resolved_vaults.first())
        .map(|v| v.id.clone());

    let mut resolved_items = Vec::new();
    for (_id, recs) in by_item {
        let heads = resolve_dag_heads(
            scope,
            &recs.iter().map(|r| (r.rev, r.parents)).collect::<Vec<_>>(),
        )?;
        let head_recs: Vec<BridgeLoginItem> = recs
            .into_iter()
            .filter(|r| heads.contains(&r.rev))
            .map(|r| r.item)
            .collect();
        let active: Vec<BridgeLoginItem> = head_recs
            .into_iter()
            .filter(|i| !i.is_deleted && !i.is_archived && !i.is_permanently_deleted)
            .collect();
        if let Some(mut best) = active.into_iter().min_by(|a, b| keyfold_sync::head_order(
            (a.updated_at_ms as i64, &a.revision_id), (b.updated_at_ms as i64, &b.revision_id)
        )) {
            if !resolved_vaults.iter().any(|v| v.id == best.vault_id)
                && let Some(ref fallback) = default_vault_id
            {
                best.vault_id = fallback.clone();
            }
            resolved_items.push(best);
        }
    }

    resolved_items.sort_by_key(|a| std::cmp::Reverse(a.updated_at_ms));
    Ok((resolved_vaults, resolved_items))
}

fn resolve_dag_heads(
    scope: SyncScope,
    nodes: &[([u8; 32], RecordParents)],
) -> Result<std::collections::BTreeSet<[u8; 32]>, &'static str> {
    let mut graph = Vec::new();
    for (id, parents) in nodes {
        graph.extend(id);
        match parents {
            RecordParents::Genesis => graph.push(0),
            RecordParents::Edit(p) => {
                graph.push(1);
                graph.extend(p.as_bytes());
            }
            RecordParents::Merge(a, b) => {
                graph.push(2);
                graph.extend(a.as_bytes());
                graph.extend(b.as_bytes());
            }
        }
    }
    keyfold_sync::graph::resolve_authenticated(scope, &graph)
        .map(|heads| heads.into_iter().map(|id| id.0).collect())
        .map_err(|_| "sync.invalidHistory")
}

fn format_uuid_v4(raw: &[u8; 16]) -> String {
    let mut b = *raw;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn extract_primary_totp(val: &JsonValue) -> String {
    let Some(sections) = val.get("sections").and_then(JsonValue::as_array) else {
        return String::new();
    };
    for sec in sections {
        let Some(fields) = sec.get("fields").and_then(JsonValue::as_array) else {
            continue;
        };
        for f in fields {
            let ftype = f.get_str("type").unwrap_or("");
            if ftype.eq_ignore_ascii_case("otp") {
                let v = f.get_str("value").unwrap_or("").trim();
                if !v.is_empty() {
                    return v.to_string();
                }
            }
        }
    }
    String::new()
}

fn profiles_path(root: &Path) -> PathBuf {
    root.join("profiles.json")
}

fn load_profiles(root: &Path) -> Vec<BridgeProfile> {
    let Ok(text) = fs::read_to_string(profiles_path(root)) else {
        return Vec::new();
    };
    let Some(JsonValue::Array(arr)) = parse_json(&text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let Some(id) = item.get_str("id") else { continue };
        let Some(name) = item.get_str("displayName") else { continue };
        let vid_b64 = item
            .get_str("vaultIDBase64")
            .or_else(|| item.get_str("vaultID"))
            .unwrap_or("");
        let dev_b64 = item
            .get_str("localDeviceIDBase64")
            .or_else(|| item.get_str("localDeviceID"))
            .unwrap_or("");
        let Ok(vid_vec) = Base64::decode_vec(vid_b64) else { continue };
        let Ok(dev_vec) = Base64::decode_vec(dev_b64) else { continue };
        let Ok(vault_id): Result<[u8; 16], _> = vid_vec.try_into() else { continue };
        let Ok(device_id): Result<[u8; 16], _> = dev_vec.try_into() else { continue };
        let glyph = item.get_str("glyph").unwrap_or("user").to_string();
        let key_gen = item.get_u64("keyGeneration").unwrap_or(1) as u32;
        out.push(BridgeProfile {
            id: id.to_string(),
            vault_id,
            display_name: name.to_string(),
            glyph,
            key_generation: key_gen.max(1),
            device_id,
        });
    }
    out
}

fn save_profiles(root: &Path, profiles: &[BridgeProfile]) -> Result<(), &'static str> {
    // Desktop records include opaque sealed settings that this bridge does not own.
    let path = profiles_path(root);
    let mut entries = match fs::read_to_string(&path) {
        Ok(raw) => match parse_json(&raw) {
            Some(JsonValue::Array(values)) => values,
            _ => return Err("disk_write_failed"),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(_) => return Err("disk_write_failed"),
    };
    for p in profiles {
        if !entries.iter().any(|item| item.get_str("id") == Some(p.id.as_str())) {
            entries.push(p.to_json());
        }
    }
    atomic_write(&path, JsonValue::Array(entries).to_json_string().as_bytes())
}

fn secret_key_path(root: &Path, vault_id: &[u8; 16]) -> PathBuf {
    root.join("bridge-keys")
        .join(format!("{}.ksk", bytes_to_hex(vault_id)))
}

fn save_secret_key(root: &Path, vault_id: &[u8; 16], sk: &SecretKey) -> Result<(), &'static str> {
    let p = secret_key_path(root, vault_id);
    if let Some(dir) = p.parent() {
        let _ = fs::create_dir_all(dir);
        enforce_private_dir(dir);
    }
    let protected = crate::dpapi::protect_secret_key(sk.as_bytes())?;
    atomic_write(&p, &protected)
}

fn load_secret_key(root: &Path, vault_id: &[u8; 16]) -> Result<SecretKey, &'static str> {
    let bytes = fs::read(secret_key_path(root, vault_id)).map_err(|_| "secret_key_missing")?;
    let unwrapped = crate::dpapi::unprotect_secret_key(&bytes)?;
    Ok(SecretKey::from_bytes(*unwrapped))
}

fn compute_objects_dir_digest(root: &Path, space_id: &str) -> [u8; 32] {
    let dir = root.join("spaces").join(space_id).join("objects");
    let mut names: Vec<String> = fs::read_dir(&dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.ends_with(".kfobj"))
        .collect();
    names.sort();
    let mut hasher = Sha256::new();
    for n in names {
        hasher.update(n.as_bytes());
        hasher.update(b"\n");
    }
    hasher.finalize().into()
}

fn save_wrapped_root(root: &Path, space_id: &str, bytes: &[u8]) -> Result<(), &'static str> {
    let dir = root.join("spaces").join(space_id);
    let _ = fs::create_dir_all(&dir);
    enforce_private_dir(&dir);
    atomic_write(&dir.join("root-key.kfwrap"), bytes)
}

fn load_wrapped_root(root: &Path, space_id: &str) -> Result<Vec<u8>, &'static str> {
    fs::read(root.join("spaces").join(space_id).join("root-key.kfwrap"))
        .map_err(|_| "root_wrap_missing")
}

fn save_sealed_object(
    root: &Path,
    space_id: &str,
    oid_hex: &str,
    bytes: &[u8],
) -> Result<(), &'static str> {
    let dir = root.join("spaces").join(space_id).join("objects");
    let _ = fs::create_dir_all(&dir);
    enforce_private_dir(&dir);
    let target = dir.join(format!("{oid_hex}.kfobj"));
    if !target.exists() {
        atomic_write(&target, bytes)?;
    }
    Ok(())
}

fn atomic_write(target: &Path, data: &[u8]) -> Result<(), &'static str> {
    let mut random = [0u8; 16];
    fill_random(&mut random).map_err(|_| "disk_write_failed")?;
    let tmp = target.with_extension(format!("{}.tmp", bytes_to_hex(&random)));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|_| "disk_write_failed")?;
    enforce_private_file(&tmp);
    let result = (|| {
        f.write_all(data).map_err(|_| "disk_write_failed")?;
        f.sync_all().map_err(|_| "disk_sync_failed")?;
        drop(f);
        fs::rename(&tmp, target).map_err(|_| "disk_rename_failed")
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result?;
    enforce_private_file(target);
    Ok(())
}

fn enforce_private_dir(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn enforce_private_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_bridge_multi_vault_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "kf-nh-mv-{}-{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut bridge = VaultBridge::open(dir.clone());
        bridge.create_identity("Alice", "user", "nh-master-pw!").unwrap();

        let status = bridge.status_json("000000");
        let vaults = status.get("vaults").and_then(JsonValue::as_array).unwrap();
        assert_eq!(vaults.len(), 1);
        let default_vault_id = status.get_str("defaultVaultId").unwrap().to_string();
        assert!(!default_vault_id.is_empty());

        let work_resp = bridge
            .create_vault("Work", "work", "emerald", "Team", false)
            .unwrap();
        let work_id = work_resp
            .get("vault")
            .and_then(|v| v.get_str("id"))
            .unwrap()
            .to_string();

        bridge
            .save_item(
                None,
                Some(&work_id),
                Some("login"),
                "Work Git",
                &["git.work.test".to_string()],
                "alice",
                "secret-pw-1",
                "",
                "",
                BTreeMap::new(),
            )
            .unwrap();

        let filtered = bridge.list_items("", None, Some(&work_id)).unwrap();
        assert_eq!(
            filtered.get("items").and_then(JsonValue::as_array).unwrap().len(),
            1
        );
        let empty = bridge.list_items("", None, Some(&default_vault_id)).unwrap();
        assert_eq!(
            empty.get("items").and_then(JsonValue::as_array).unwrap().len(),
            0
        );

        bridge.lock();
        bridge.unlock(None, "nh-master-pw!").unwrap();
        let status2 = bridge.status_json("000000");
        assert_eq!(
            status2.get("vaults").and_then(JsonValue::as_array).unwrap().len(),
            2
        );
        let filtered2 = bridge.list_items("", None, Some(&work_id)).unwrap();
        assert_eq!(
            filtered2.get("items").and_then(JsonValue::as_array).unwrap().len(),
            1
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_bridge_excludes_archived_and_deleted_items() {
        let dir = std::env::temp_dir().join(format!(
            "kf-nh-lifecycle-{}-{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut bridge = VaultBridge::open(dir.clone());
        bridge.create_identity("Lifecycle", "user", "nh-lifecycle-pw!").unwrap();

        bridge
            .save_item(
                None,
                None,
                Some("login"),
                "Active Login",
                &["active-site.test".to_string()],
                "alice",
                "pw-active",
                "",
                "",
                BTreeMap::new(),
            )
            .unwrap();
        bridge
            .save_item(
                None,
                None,
                Some("login"),
                "Archived Login",
                &["archived-site.test".to_string()],
                "bob",
                "pw-archived",
                "",
                "",
                BTreeMap::new(),
            )
            .unwrap();
        bridge
            .save_item(
                None,
                None,
                Some("login"),
                "Deleted Login",
                &["deleted-site.test".to_string()],
                "carol",
                "pw-deleted",
                "",
                "",
                BTreeMap::new(),
            )
            .unwrap();

        // Seal an archived child revision and a soft-deleted child revision directly onto disk
        let profile = bridge.profiles[0].clone();
        let root_key = bridge.active_root_key.as_ref().unwrap();
        let archived_orig = bridge.items.iter().find(|i| i.title == "Archived Login").unwrap().clone();
        let deleted_orig = bridge.items.iter().find(|i| i.title == "Deleted Login").unwrap().clone();

        for (orig, is_archived, is_deleted) in [
            (archived_orig, true, false),
            (deleted_orig, false, true),
        ] {
            let mut rev_bytes = [0u8; 32];
            fill_random(&mut rev_bytes).unwrap();
            let mut updated = orig.clone();
            updated.is_archived = is_archived;
            updated.is_deleted = is_deleted;
            updated.revision_id = rev_bytes;
            updated.updated_at_ms = orig.updated_at_ms + 1000;
            let header = RecordHeader {
                kind: RecordKind::ItemRevision,
                vault_id: VaultId(profile.vault_id),
                key_generation: KeyGeneration::new(profile.key_generation).unwrap(),
                revision_id: RevisionId(rev_bytes),
                parents: RecordParents::Edit(RevisionId(orig.revision_id)),
                author: DeviceId(profile.device_id),
            };
            let sealed = SealedRecord::seal(
                root_key,
                header,
                updated.to_record_json().to_json_string().as_bytes(),
            )
            .unwrap();
            let oid_hex = bytes_to_hex(sealed.object_id().unwrap().as_bytes());
            save_sealed_object(&dir, &profile.space_id(), &oid_hex, &sealed.to_bytes().unwrap()).unwrap();
        }

        bridge.lock();
        bridge.unlock(None, "nh-lifecycle-pw!").unwrap();

        let all = bridge.list_items("", None, None).unwrap();
        let items = all.get("items").and_then(JsonValue::as_array).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].get_str("title"), Some("Active Login"));

        let q_arch = bridge.query_domain("archived-site.test").unwrap();
        assert!(q_arch.get("accounts").and_then(JsonValue::as_array).unwrap().is_empty());
        let q_del = bridge.query_domain("deleted-site.test").unwrap();
        assert!(q_del.get("accounts").and_then(JsonValue::as_array).unwrap().is_empty());
        let q_act = bridge.query_domain("active-site.test").unwrap();
        assert_eq!(q_act.get("accounts").and_then(JsonValue::as_array).unwrap().len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
