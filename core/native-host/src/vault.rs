//! Zero-plaintext encrypted vault bridge backed directly by `keyfold-crypto` & `keyfold-sync`.
//!
//! Security invariants:
//! - Uses the exact same `KFW1` (Argon2id 64 MiB + AES-256-GCM) and `KFR1` (HKDF-SHA-256 +
//!   AES-256-GCM) immutable content-addressed `.kfobj` format as macOS / iOS / Android.
//! - Exact lowercase ASCII domain matching ONLY; rejects Punycode (`xn--`), non-ASCII homographs,
//!   URLs, paths, or cross-origin spoofing.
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
use keyfold_sync::{History, Parents as SyncParents, RevisionId as SyncRevision, Scope as SyncScope};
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
pub struct BridgeLoginItem {
    pub id: String,
    pub item_kind: String,
    pub title: String,
    pub domain: String,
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

    pub fn to_metadata_json(&self, is_default: bool) -> JsonValue {
        obj(vec![
            ("id", jstr(self.id.clone())),
            ("itemKind", jstr(self.item_kind.clone())),
            ("title", jstr(self.title.clone())),
            ("domain", jstr(self.domain.clone())),
            ("username", jstr(self.username.clone())),
            ("subtitle", jstr(self.subtitle())),
            ("devMeta", dev_meta_to_json(&self.dev_meta, false)),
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
            ("id", jstr(self.id.clone())),
            ("itemKind", jstr(self.item_kind.clone())),
            ("title", jstr(self.title.clone())),
            ("domain", jstr(self.domain.clone())),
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
    items: Vec<BridgeLoginItem>,
    last_objects_digest: [u8; 32],
}

impl std::fmt::Debug for VaultBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultBridge")
            .field("root_dir", &self.root_dir)
            .field("profiles_count", &self.profiles.len())
            .field("unlocked", &self.active_root_key.is_some())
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
            items: Vec::new(),
            last_objects_digest: [0u8; 32],
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.active_root_key.is_some()
    }

    pub fn lock(&mut self) {
        self.active_root_key = None; // Zeroized automatically on Drop by VaultRootKey!
        self.items.clear();
        self.last_objects_digest = [0u8; 32];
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
        if digest != self.last_objects_digest
            && let Ok(items) = reconstruct_items(&self.root_dir, &profile, root_key)
        {
            self.items = items;
            self.last_objects_digest = digest;
        }
    }

    pub fn status_json(&mut self, sas_code: &str) -> JsonValue {
        self.refresh_from_disk_if_changed();
        let identities = JsonValue::Array(self.profiles.iter().map(BridgeProfile::to_json).collect());
        obj(vec![
            ("locked", JsonValue::Bool(!self.is_unlocked())),
            ("vaultDir", jstr(self.root_dir.to_string_lossy().to_string())),
            ("activeIdentityId", match &self.active_profile_id {
                Some(id) => jstr(id.clone()),
                None => JsonValue::Null,
            }),
            ("identities", identities),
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
        self.items.clear();

        Ok(obj(vec![
            ("profile", profile.to_json()),
            ("emergencyKit", jstr(emergency_kit)),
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

        let items = reconstruct_items(&self.root_dir, &profile, &root_key)?;
        self.last_objects_digest = compute_objects_dir_digest(&self.root_dir, &profile.space_id());
        self.active_profile_id = Some(profile.id.clone());
        self.active_root_key = Some(root_key);
        self.items = items;

        Ok(obj(vec![
            ("unlocked", JsonValue::Bool(true)),
            ("profile", profile.to_json()),
            ("itemCount", JsonValue::Number(self.items.len() as i64)),
        ]))
    }

    /// Returns ONLY non-secret metadata matching exact lowercase ASCII domain (`itemKind == "login"` ONLY).
    pub fn query_domain(&mut self, domain: &str) -> Result<JsonValue, &'static str> {
        self.refresh_from_disk_if_changed();
        if !self.is_unlocked() {
            return Err("vault_locked");
        }
        let clean = normalize_exact_domain(domain)?;
        let matched: Vec<JsonValue> = self
            .items
            .iter()
            .filter(|i| i.item_kind == "login" && i.domain == clean)
            .enumerate()
            .map(|(idx, i)| i.to_metadata_json(idx == 0))
            .collect();
        Ok(obj(vec![
            ("domain", jstr(clean)),
            ("accounts", JsonValue::Array(matched)),
        ]))
    }

    pub fn list_items(&mut self, query: &str, kind_filter: Option<&str>) -> Result<JsonValue, &'static str> {
        self.refresh_from_disk_if_changed();
        if !self.is_unlocked() {
            return Err("vault_locked");
        }
        let q = query.trim().to_ascii_lowercase();
        let kf = kind_filter.unwrap_or("").trim();
        let matched: Vec<JsonValue> = self
            .items
            .iter()
            .filter(|i| kf.is_empty() || kf == "all" || i.item_kind == kf)
            .filter(|i| {
                q.is_empty()
                    || i.title.to_ascii_lowercase().contains(&q)
                    || i.domain.contains(&q)
                    || i.username.to_ascii_lowercase().contains(&q)
                    || i.subtitle().to_ascii_lowercase().contains(&q)
                    || i.dev_meta
                        .iter()
                        .filter(|(k, _)| k.as_str() != "sshPrivateKey")
                        .any(|(_, v)| v.to_ascii_lowercase().contains(&q))
            })
            .map(|i| i.to_metadata_json(false))
            .collect();
        Ok(obj(vec![("items", JsonValue::Array(matched))]))
    }

    /// Returns full credentials + live RFC 6238 TOTP strictly bound to `expected_domain` when supplied.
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
            if item.item_kind != "login" || item.domain != clean {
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

        Ok(obj(vec![
            ("id", jstr(item.id.clone())),
            ("itemKind", jstr(item.item_kind.clone())),
            ("title", jstr(item.title.clone())),
            ("domain", jstr(item.domain.clone())),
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
            .find(|i| i.item_kind == "login" && i.domain == clean && i.username == user)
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
        item_kind: Option<&str>,
        title: &str,
        domain: &str,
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
        let clean_domain = if kind == "login" {
            normalize_exact_domain(domain)?
        } else if domain.trim().is_empty() {
            String::new()
        } else {
            domain.trim().to_ascii_lowercase()
        };
        let clean_user = username.trim();
        let clean_title = if title.trim().is_empty() {
            clean_domain.clone()
        } else {
            title.trim().to_string()
        };

        match kind {
            "login" => {
                if clean_title.is_empty() || clean_user.is_empty() || password.is_empty() {
                    return Err("empty_required_fields");
                }
            }
            "apiCredential" => {
                if clean_title.is_empty() || password.is_empty() {
                    return Err("empty_required_fields");
                }
            }
            "server" => {
                let has_host = dev_meta_in.get("host").is_some_and(|h| !h.trim().is_empty());
                let has_key = dev_meta_in.get("sshPrivateKey").is_some_and(|k| !k.trim().is_empty());
                if clean_title.is_empty() || !has_host || (password.is_empty() && !has_key) {
                    return Err("empty_required_fields");
                }
            }
            "database" => {
                let has_host = dev_meta_in.get("host").is_some_and(|h| !h.trim().is_empty());
                if clean_title.is_empty() || !has_host || password.is_empty() {
                    return Err("empty_required_fields");
                }
            }
            "secureNote" if clean_title.is_empty() || notes.trim().is_empty() => {
                return Err("empty_required_fields");
            }
            _ => {}
        }

        let existing = existing_id
            .and_then(|id| self.items.iter().find(|i| i.id == id))
            .or_else(|| {
                if kind == "login" {
                    self.items
                        .iter()
                        .find(|i| i.item_kind == "login" && i.domain == clean_domain && i.username == clean_user)
                } else {
                    None
                }
            })
            .cloned();

        let mut rev_bytes = [0u8; 32];
        fill_random(&mut rev_bytes).map_err(|_| "rng_failed")?;

        let item_id = match &existing {
            Some(ex) => ex.id.clone(),
            None => {
                let mut id_raw = [0u8; 16];
                fill_random(&mut id_raw).map_err(|_| "rng_failed")?;
                format!("itm_{}", bytes_to_hex(&id_raw))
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
            item_kind: kind.to_string(),
            title: clean_title,
            domain: clean_domain,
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

        Ok(obj(vec![
            ("saved", JsonValue::Bool(true)),
            ("item", saved_item.to_metadata_json(false)),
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

/// Strictly validates exact lowercase ASCII hostname and rejects Punycode (`xn--`) homographs.
pub fn normalize_exact_domain(input: &str) -> Result<String, &'static str> {
    let clean = input.trim().to_ascii_lowercase();
    if clean.is_empty() || clean.len() > 253 || !clean.is_ascii() {
        return Err("invalid_or_non_ascii_domain");
    }
    if clean == "localhost" || clean == "127.0.0.1" {
        return Ok(clean);
    }
    let labels: Vec<&str> = clean.split('.').collect();
    if labels.len() < 2 {
        return Err("invalid_domain");
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 || label.starts_with("xn--") {
            return Err("punycode_or_invalid_domain_blocked");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("invalid_domain");
        }
        if !label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err("invalid_domain");
        }
    }
    Ok(clean)
}

fn reconstruct_items(
    root_dir: &Path,
    profile: &BridgeProfile,
    root_key: &VaultRootKey,
) -> Result<Vec<BridgeLoginItem>, &'static str> {
    let obj_dir = root_dir.join("spaces").join(profile.space_id()).join("objects");
    let Ok(entries) = fs::read_dir(&obj_dir) else {
        return Ok(Vec::new());
    };

    let vid = VaultId(profile.vault_id);
    let key_gen = KeyGeneration::new(profile.key_generation).map_err(|_| "invalid_gen")?;

    struct OpenedRec {
        item: BridgeLoginItem,
        rev: [u8; 32],
        parents: RecordParents,
    }

    let mut by_item: BTreeMap<String, Vec<OpenedRec>> = BTreeMap::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("kfobj") {
            continue;
        }
        let Some(oid_hex) = path.file_stem().and_then(|s| s.to_str()).map(String::from) else {
            continue;
        };
        let Ok(bytes) = fs::read(&path) else { continue };
        let Ok(sealed) = SealedRecord::from_bytes(&bytes) else { continue };
        let Ok(plain) = sealed.open(root_key, vid, key_gen) else { continue };
        let Ok(text) = std::str::from_utf8(&plain) else { continue };
        let Some(val) = parse_json(text) else { continue };

        let item_id = val.get_str("id").unwrap_or("").to_string();
        if item_id.is_empty() {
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
        let item = BridgeLoginItem {
            id: item_id.clone(),
            item_kind: normalize_item_kind(val.get_str("itemKind")).to_string(),
            title: val.get_str("title").unwrap_or("").to_string(),
            domain: val.get_str("domain").unwrap_or("").to_ascii_lowercase(),
            username: val.get_str("username").unwrap_or("").to_string(),
            password: val.get_str("password").unwrap_or("").to_string(),
            notes: val.get_str("notes").unwrap_or("").to_string(),
            totp_secret,
            dev_meta,
            updated_at_ms: val.get_u64("updatedAtMs").unwrap_or(0),
            revision_id: *sealed.header.revision_id.as_bytes(),
            object_id_hex: oid_hex,
        };
        by_item.entry(item_id).or_default().push(OpenedRec {
            rev: *sealed.header.revision_id.as_bytes(),
            parents: sealed.header.parents,
            item,
        });
    }

    let mut scope_hasher = Sha256::new();
    scope_hasher.update(keyfold_sync::wire::SYNC_SCOPE_DOMAIN);
    scope_hasher.update(profile.vault_id);
    scope_hasher.update(profile.key_generation.to_be_bytes());
    let scope = SyncScope(scope_hasher.finalize().into());
    let mut resolved = Vec::new();

    for (_id, recs) in by_item {
        let genesis = recs.iter().find(|r| matches!(r.parents, RecordParents::Genesis));
        let Some(gen_rec) = genesis else {
            if let Some(latest) = recs.into_iter().max_by_key(|r| r.item.updated_at_ms) {
                resolved.push(latest.item);
            }
            continue;
        };

        let mut hist = History::from_checkpoint(scope, SyncRevision(gen_rec.rev));
        let mut observed: Vec<[u8; 32]> = vec![gen_rec.rev];
        let mut remaining: Vec<&OpenedRec> = recs.iter().filter(|r| r.rev != gen_rec.rev).collect();

        while !remaining.is_empty() {
            let mut progressed = false;
            let mut next = Vec::new();
            for r in remaining {
                let ready = match r.parents {
                    RecordParents::Genesis => true,
                    RecordParents::Edit(p) => observed.contains(p.as_bytes()),
                    RecordParents::Merge(a, b) => {
                        observed.contains(a.as_bytes()) && observed.contains(b.as_bytes())
                    }
                };
                if ready {
                    match r.parents {
                        RecordParents::Edit(p) => {
                            let _ = hist.observe_authenticated(
                                scope,
                                SyncRevision(r.rev),
                                SyncParents::Edit(SyncRevision(*p.as_bytes())),
                            );
                        }
                        RecordParents::Merge(a, b) => {
                            let _ = hist.observe_authenticated(
                                scope,
                                SyncRevision(r.rev),
                                SyncParents::Merge(
                                    SyncRevision(*a.as_bytes()),
                                    SyncRevision(*b.as_bytes()),
                                ),
                            );
                        }
                        RecordParents::Genesis => {}
                    }
                    observed.push(r.rev);
                    progressed = true;
                } else {
                    next.push(r);
                }
            }
            if !progressed {
                break;
            }
            remaining = next;
        }

        let heads: Vec<[u8; 32]> = hist.heads().iter().map(|h| h.0).collect();
        if let Some(best) = recs
            .into_iter()
            .filter(|r| heads.contains(&r.rev))
            .max_by_key(|r| r.item.updated_at_ms)
        {
            resolved.push(best.item);
        }
    }

    resolved.sort_by_key(|a| std::cmp::Reverse(a.updated_at_ms));
    Ok(resolved)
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
    let arr = JsonValue::Array(profiles.iter().map(BridgeProfile::to_json).collect());
    atomic_write(&profiles_path(root), arr.to_json_string().as_bytes())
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
    let tmp = target.with_extension("tmp");
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)
        .map_err(|_| "disk_write_failed")?;
    f.write_all(data).map_err(|_| "disk_write_failed")?;
    f.sync_all().map_err(|_| "disk_sync_failed")?;
    enforce_private_file(&tmp);
    fs::rename(&tmp, target).map_err(|_| "disk_rename_failed")?;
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
