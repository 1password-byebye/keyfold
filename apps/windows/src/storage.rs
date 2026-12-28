//! Zero-plaintext atomic encrypted vault storage for Keyfold for Windows.
//!
//! Layout inside `%LOCALAPPDATA%\Keyfold` (shared byte-for-byte with `keyfold-native-host.exe`):
//! - `profiles.json`                       (identity metadata and sealed device settings)
//! - `bridge-keys/<vault_id_hex>.ksk`      (256-bit Secret Key wrapped via Windows DPAPI `KFDP1`)
//! - `spaces/<space_id>/root-key.kfwrap`   (115-byte `KFW1` Argon2id + AES-256-GCM root wrap)
//! - `spaces/<space_id>/objects/<oid>.kfobj` (immutable content-addressed `KFR1` sealed records)
//! - `spaces/<space_id>/sync-state.json`   (opaque uploaded object IDs only — zero plaintext)

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use base64ct::{Base64, Encoding};
use zeroize::Zeroizing;
use keyfold_crypto::{
    DeviceId, KeyGeneration, RecordHeader, RecordKind, RecordParents, RevisionId, SealedRecord,
    SecretKey, VaultId, VaultRootKey, fill_random,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::models::{IdentityProfile, SynologyHubConfig, SyncPersistenceState, bytes_to_hex};
use crate::platform_win;

#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LocalSettings {
    #[serde(default)]
    hub: Option<SynologyHubConfig>,
    #[serde(default)]
    defaults: BTreeMap<String, String>,
    discovery_key: Option<String>,
    links: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DiskProfile {
    #[serde(flatten)]
    profile: IdentityProfile,
    #[serde(default)]
    sealed_local_settings: Option<String>,
}

#[derive(Clone, Debug)]
pub struct EncryptedVaultStorage {
    root_dir: PathBuf,
}

/// OS adapter for the shared commit marker. Staged objects are invisible to
/// normal inventory scans. Never remove a published batch on a failed move.
pub(crate) struct IncomingBatch {
    path: PathBuf,
    ids: Vec<String>,
    published: bool,
}

impl IncomingBatch {
    pub(crate) fn stage(&mut self, id: &str, bytes: &[u8]) -> Result<(), String> {
        if keyfold_crypto::ObjectId::of_bytes(bytes).to_hex() != id {
            return Err("sync.invalidHistory".into());
        }
        if self.ids.is_empty() {
            fs::create_dir_all(&self.path).map_err(|_| "settings.failed")?;
            enforce_private_dir(&self.path);
        }
        atomic_write(&self.path.join(format!("{id}.kfobj")), bytes)?;
        self.ids.push(id.to_string());
        Ok(())
    }

    pub(crate) fn commit(mut self) -> Result<(), String> {
        if self.ids.is_empty() {
            return Ok(());
        }
        let marker = keyfold_crypto::batch::marker(self.ids.join("\n").as_bytes())
            .ok_or("sync.invalidHistory")?;
        atomic_write(&self.path.join("commit"), &marker)?;
        self.published = true;
        Self::resume(&self.path)
    }

    fn resume(batch: &Path) -> Result<(), String> {
        let marker = batch.join("commit");
        let raw = match fs::read(&marker) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err("settings.failed".into()),
        };
        let parent = batch.parent().ok_or("settings.failed")?;
        let ids = keyfold_crypto::batch::inventory(&raw).ok_or("sync.invalidHistory")?;
        for id in std::str::from_utf8(ids).map_err(|_| "sync.invalidHistory")?.split('\n') {
            let name = format!("{id}.kfobj");
            let src = batch.join(&name);
            let dst = parent.join(name);
            let exists = dst.try_exists().map_err(|_| "settings.failed")?;
            let bytes = fs::read(if exists { &dst } else { &src }).map_err(|_| "settings.failed")?;
            if keyfold_crypto::ObjectId::of_bytes(&bytes).to_hex() != id {
                return Err("sync.invalidHistory".into());
            }
            if !exists {
                fs::rename(&src, &dst).map_err(|_| "settings.failed")?;
            } else if src.try_exists().map_err(|_| "settings.failed")? {
                fs::remove_file(&src).map_err(|_| "settings.failed")?;
            }
        }
        fs::remove_file(&marker).map_err(|_| "settings.failed")?;
        let _ = fs::remove_dir(batch);
        Ok(())
    }
}

impl Drop for IncomingBatch {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

impl EncryptedVaultStorage {
    pub fn open(root_dir: PathBuf) -> Result<Self, String> {
        fs::create_dir_all(&root_dir).map_err(|e| format!("无法创建保险库目录：{e}"))?;
        enforce_private_dir(&root_dir);
        Ok(Self { root_dir })
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn load_profiles(&self) -> Result<Vec<IdentityProfile>, String> {
        let p = self.root_dir.join("profiles.json");
        let bytes = match fs::read(p) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("读取 profiles.json 失败：{e}")),
        };
        let entries: Vec<DiskProfile> = serde_json::from_slice(&bytes)
            .map_err(|_| "settings.failed".to_owned())?;
        let mut profiles = Vec::with_capacity(entries.len());
        let mut migrate = false;
        for entry in entries {
            let mut profile = entry.profile;
            let settings = if let Some(encoded) = entry.sealed_local_settings {
                let raw = Base64::decode_vec(&encoded).map_err(|_| "settings.failed".to_owned())?;
                self.open_settings(&profile, &raw)?
            } else {
                // Legacy format: only LAN credentials lived in a separate sealed file.
                // Preserve catalog settings until every entry can be decrypted.
                let path = self.lan_settings_file_path(&profile.space_id());
                let mut old = match fs::read(path) {
                    Ok(raw) => self.open_settings(&profile, &raw)?,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => LocalSettings::default(),
                    Err(_) => return Err("settings.failed".into()),
                };
                old.hub = profile.synology_hub.take();
                old.defaults = std::mem::take(&mut profile.default_account_ids);
                migrate = true;
                old
            };
            profile.synology_hub = settings.hub;
            profile.default_account_ids = settings.defaults;
            profile.lan_discovery_key = settings.discovery_key;
            profile.lan_links = settings.links;
            profile.conflict_item_title = None;
            profiles.push(profile);
        }
        if migrate {
            self.save_profiles(&profiles)?;
        }
        Ok(profiles)
    }

    pub fn save_profiles(&self, profiles: &[IdentityProfile]) -> Result<(), String> {
        let mut entries = Vec::with_capacity(profiles.len());
        for profile in profiles {
            let mut disk = profile.clone();
            let settings = LocalSettings {
                discovery_key: disk.lan_discovery_key.take(),
                links: std::mem::take(&mut disk.lan_links),
                hub: disk.synology_hub.take(),
                defaults: std::mem::take(&mut disk.default_account_ids),
            };
            disk.conflict_item_title = None;
            let sealed = self.seal_settings(profile, &settings)?;
            entries.push(DiskProfile { profile: disk, sealed_local_settings: Some(Base64::encode_string(&sealed)) });
        }
        let bytes = serde_json::to_vec_pretty(&entries).map_err(|_| "settings.failed".to_owned())?;
        atomic_write(&self.root_dir.join("profiles.json"), &bytes)
    }

    fn lan_settings_key_path(&self, vid: &[u8; 16], dev_id: &[u8; 16]) -> PathBuf {
        self.root_dir
            .join("bridge-keys")
            .join(format!("lan-{}-{}.lsk", bytes_to_hex(vid), bytes_to_hex(dev_id)))
    }

    fn lan_settings_file_path(&self, space_id: &str) -> PathBuf {
        self.root_dir
            .join("spaces")
            .join(space_id)
            .join("local-lan.kfset")
    }

    fn load_or_create_lan_settings_key(
        &self,
        vid: &[u8; 16],
        dev_id: &[u8; 16],
    ) -> Result<VaultRootKey, String> {
        let path = self.lan_settings_key_path(vid, dev_id);
        if path.exists() {
            let raw = fs::read(&path).map_err(|e| format!("读取本地同步配置密钥失败：{e}"))?;
            let unwrapped = platform_win::unprotect_secret_key(&raw)?;
            return Ok(VaultRootKey::from_bytes(*unwrapped));
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建密钥目录失败：{e}"))?;
            enforce_private_dir(parent);
        }
        let mut raw_key = Zeroizing::new([0u8; 32]);
        fill_random(&mut *raw_key).map_err(|_| "生成本地同步密钥失败".to_string())?;
        let protected = platform_win::protect_secret_key(&raw_key)?;
        atomic_write(&path, &protected)?;
        Ok(VaultRootKey::from_bytes(*raw_key))
    }

    fn seal_settings(&self, profile: &IdentityProfile, settings: &LocalSettings) -> Result<Vec<u8>, String> {
        let vid = profile.vault_id_bytes().ok_or("settings.failed")?;
        let dev_id = profile.local_device_id_bytes().ok_or("settings.failed")?;
        let key = self.load_or_create_lan_settings_key(&vid, &dev_id)?;
        let plaintext = Zeroizing::new(serde_json::to_vec(settings).map_err(|_| "settings.failed")?);
        let mut rev = [0u8; 32];
        fill_random(&mut rev).map_err(|_| "随机数生成失败".to_string())?;
        let kgen = KeyGeneration::new(profile.key_generation.max(1))
            .map_err(|_| "无效密钥代次".to_string())?;
        let sealed = SealedRecord::seal(
            &key,
            RecordHeader {
                kind: RecordKind::ItemRevision,
                vault_id: VaultId(vid),
                key_generation: kgen,
                revision_id: RevisionId(rev),
                parents: RecordParents::Genesis,
                author: DeviceId(dev_id),
            },
            &plaintext,
        )
        .and_then(|r| r.to_bytes())
        .map_err(|_| "加密本地同步配置失败".to_string())?;
        Ok(sealed)
    }

    fn open_settings(&self, profile: &IdentityProfile, bytes: &[u8]) -> Result<LocalSettings, String> {
        let vid = profile.vault_id_bytes().ok_or("settings.failed")?;
        let dev_id = profile.local_device_id_bytes().ok_or("settings.failed")?;
        let key_path = self.lan_settings_key_path(&vid, &dev_id);
        let raw_key = fs::read(&key_path).map_err(|e| format!("读取本地同步配置密钥失败：{e}"))?;
        let unwrapped = platform_win::unprotect_secret_key(&raw_key)?;
        let key = VaultRootKey::from_bytes(*unwrapped);
        let record =
            SealedRecord::from_bytes(bytes).map_err(|_| "本地同步配置已损坏".to_string())?;
        let kgen = KeyGeneration::new(profile.key_generation.max(1))
            .map_err(|_| "无效密钥代次".to_string())?;
        let plain = record
            .open(&key, VaultId(vid), kgen)
            .map_err(|_| "解密本地同步配置失败".to_string())?;
        serde_json::from_slice(&plain).map_err(|_| "settings.failed".to_owned())
    }

    pub fn save_secret_key(&self, vault_id: &[u8; 16], sk: &SecretKey) -> Result<(), String> {
        let dir = self.root_dir.join("bridge-keys");
        fs::create_dir_all(&dir).map_err(|e| format!("创建密钥目录失败：{e}"))?;
        enforce_private_dir(&dir);
        let target = dir.join(format!("{}.ksk", bytes_to_hex(vault_id)));
        let protected = platform_win::protect_secret_key(sk.as_bytes())?;
        atomic_write(&target, &protected)
    }

    pub fn load_secret_key(&self, vault_id: &[u8; 16]) -> Result<SecretKey, String> {
        let target = self
            .root_dir
            .join("bridge-keys")
            .join(format!("{}.ksk", bytes_to_hex(vault_id)));
        let raw = fs::read(&target).map_err(|_| "这台电脑缺少解锁信息，请使用应急卡恢复。".to_string())?;
        let unwrapped = platform_win::unprotect_secret_key(&raw)?;
        Ok(SecretKey::from_bytes(*unwrapped))
    }

    pub fn has_secret_key(&self, vault_id: &[u8; 16]) -> bool {
        self.root_dir
            .join("bridge-keys")
            .join(format!("{}.ksk", bytes_to_hex(vault_id)))
            .exists()
    }

    pub fn save_wrapped_root_key(&self, space_id: &str, bytes: &[u8]) -> Result<(), String> {
        let dir = self.root_dir.join("spaces").join(space_id);
        fs::create_dir_all(&dir).map_err(|e| format!("创建空间目录失败：{e}"))?;
        enforce_private_dir(&dir);
        atomic_write(&dir.join("root-key.kfwrap"), bytes)
    }

    fn wrap_history(&self, space: &str) -> Result<Vec<u8>, String> {
        match fs::read(self.root_dir.join("spaces").join(space).join("wrap-history")) {
            Ok(history) => Ok(history),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(_) => Err("settings.failed".into()),
        }
    }

    pub fn rewrap(&self, space: &str, current: &[u8], next: &[u8]) -> Result<(), String> {
        let path = self.root_dir.join("spaces").join(space).join("wrap-history");
        let history = keyfold_crypto::wrap_history::record_change(&self.wrap_history(space)?, current, next);
        atomic_write(&path, &history)?;
        self.save_wrapped_root_key(space, next)
    }

    pub fn upload_wrap(&self, space: &str, client: &crate::synology::SynologyHubClient) -> Result<(), String> {
        let wrap = self.load_wrapped_root_key(space)?;
        let tags = keyfold_crypto::wrap_history::predecessors(&self.wrap_history(space)?, &wrap);
        client.put_root_wrap_if_match(&wrap, &tags)
    }

    pub fn load_wrapped_root_key(&self, space_id: &str) -> Result<Vec<u8>, String> {
        let p = self
            .root_dir
            .join("spaces")
            .join(space_id)
            .join("root-key.kfwrap");
        fs::read(&p).map_err(|_| "缺少解锁所需的备份文件 root-key.kfwrap。".to_string())
    }

    pub(crate) fn begin_batch(&self, space_id: &str) -> IncomingBatch {
        let path = self.root_dir.join("spaces").join(space_id).join("objects")
            .join(format!(".batch-{}", uuid::Uuid::new_v4()));
        IncomingBatch { path, ids: Vec::new(), published: false }
    }

    pub fn save_sealed_object(
        &self,
        space_id: &str,
        oid_hex: &str,
        bytes: &[u8],
    ) -> Result<(), String> {
        let dir = self.root_dir.join("spaces").join(space_id).join("objects");
        fs::create_dir_all(&dir).map_err(|e| format!("创建对象目录失败：{e}"))?;
        enforce_private_dir(&dir);
        let target = dir.join(format!("{}.kfobj", oid_hex.to_ascii_lowercase()));
        if !target.exists() {
            atomic_write(&target, bytes)?;
        }
        Ok(())
    }

    pub fn load_sealed_object(&self, space_id: &str, oid_hex: &str) -> Option<Vec<u8>> {
        self.load_sealed_object_strict(space_id, oid_hex).ok()
    }

    pub fn load_sealed_object_strict(&self, space_id: &str, oid_hex: &str) -> Result<Vec<u8>, String> {
        let p = self
            .root_dir
            .join("spaces")
            .join(space_id)
            .join("objects")
            .join(format!("{}.kfobj", oid_hex.to_ascii_lowercase()));
        fs::read(&p).map_err(|e| format!("读取加密对象 {oid_hex} 失败：{e}"))
    }

    pub fn list_sealed_object_ids(&self, space_id: &str) -> Vec<String> {
        self.list_sealed_object_ids_strict(space_id)
            .unwrap_or_default()
    }

    pub fn list_sealed_object_ids_strict(&self, space_id: &str) -> Result<Vec<String>, String> {
        let dir = self.root_dir.join("spaces").join(space_id).join("objects");
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("读取加密对象目录失败：{e}")),
        };
        for entry in entries {
            let e = entry.map_err(|_| "settings.failed")?;
            if e.file_name().to_string_lossy().starts_with(".batch-") {
                if !e.file_type().map_err(|_| "settings.failed")?.is_dir() {
                    return Err("sync.invalidHistory".to_owned());
                }
                IncomingBatch::resume(&e.path())?;
            }
        }
        let mut ids = Vec::new();
        for entry_res in fs::read_dir(&dir).map_err(|_| "settings.failed")? {
            let entry = entry_res.map_err(|e| format!("枚举加密对象目录失败：{e}"))?;
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) == Some("kfobj") {
                let stem = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| "加密对象文件名无效".to_string())?;
                ids.push(stem.to_ascii_lowercase());
            }
        }
        ids.sort();
        Ok(ids)
    }

    pub fn load_all_sealed_objects(&self, space_id: &str) -> Vec<(String, Vec<u8>)> {
        self.list_sealed_object_ids(space_id)
            .into_iter()
            .filter_map(|oid| self.load_sealed_object(space_id, &oid).map(|b| (oid, b)))
            .collect()
    }

    /// Strict object loader for vault reconstruction & security-sensitive refresh paths (`F378`):
    /// propagates directory enumeration AND individual `.kfobj` read failures instead of silently
    /// dropping unreadable revisions (such as a newly synced passkey deletion tombstone).
    pub fn load_all_sealed_objects_strict(
        &self,
        space_id: &str,
    ) -> Result<Vec<(String, Vec<u8>)>, String> {
        let ids = self.list_sealed_object_ids_strict(space_id)?;
        let mut out = Vec::with_capacity(ids.len());
        for oid in ids {
            let bytes = self.load_sealed_object_strict(space_id, &oid)?;
            out.push((oid, bytes));
        }
        Ok(out)
    }

    pub fn objects_digest(&self, space_id: &str) -> [u8; 32] {
        let mut hasher = Sha256::new();
        for id in self.list_sealed_object_ids(space_id) {
            hasher.update(id.as_bytes());
            hasher.update(b"\n");
        }
        hasher.finalize().into()
    }

    pub fn objects_digest_strict(&self, space_id: &str) -> Result<[u8; 32], String> {
        let mut hasher = Sha256::new();
        for id in self.list_sealed_object_ids_strict(space_id)? {
            hasher.update(id.as_bytes());
            hasher.update(b"\n");
        }
        Ok(hasher.finalize().into())
    }

    pub fn objects_digest_hex(&self, space_id: &str) -> String {
        bytes_to_hex(&self.objects_digest(space_id))
    }

    pub fn total_objects_bytes(&self, space_id: &str) -> u64 {
        let dir = self.root_dir.join("spaces").join(space_id).join("objects");
        let mut total = 0u64;
        if let Ok(entries) = fs::read_dir(&dir) {
            for e in entries.flatten() {
                if e.path().extension().and_then(|s| s.to_str()) == Some("kfobj")
                    && let Ok(meta) = e.metadata()
                    && meta.is_file()
                {
                    total = total.saturating_add(meta.len());
                }
            }
        }
        total
    }

    pub fn load_sync_state(&self, space_id: &str) -> SyncPersistenceState {
        let p = self
            .root_dir
            .join("spaces")
            .join(space_id)
            .join("sync-state.json");
        fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save_sync_state(
        &self,
        space_id: &str,
        state: &SyncPersistenceState,
    ) -> Result<(), String> {
        let dir = self.root_dir.join("spaces").join(space_id);
        fs::create_dir_all(&dir).map_err(|e| format!("创建同步目录失败：{e}"))?;
        let bytes =
            serde_json::to_vec_pretty(state).map_err(|e| format!("序列化 sync-state 失败：{e}"))?;
        atomic_write(&dir.join("sync-state.json"), &bytes)
    }
}

pub(crate) fn atomic_write(target: &Path, data: &[u8]) -> Result<(), String> {
    let tmp = target.with_extension(format!("{}.tmp", uuid::Uuid::new_v4().simple()));
    let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)
        .map_err(|e| format!("写入临时文件失败：{e}"))?;
    enforce_private_file(&tmp);
    let result = (|| -> std::io::Result<()> {
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        // Never unlink the previous copy, even if another process holds it open.
        fs::rename(&tmp, target)
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(format!("替换目标文件失败：{e}"));
    }
    Ok(())
}

/// Replaces a helper program that may be running. Windows refuses to overwrite it, but lets it be
/// renamed. The renamed copy goes away the next time.
pub(crate) fn replace_program(target: &Path, data: &[u8]) -> Result<(), String> {
    let old = target.with_extension("old");
    let _ = fs::remove_file(&old);
    if fs::read(target).is_ok_and(|current| current == data) {
        return Ok(());
    }
    atomic_write(target, data).or_else(|error| {
        fs::rename(target, &old).map_err(|_| error)?;
        atomic_write(target, data).inspect_err(|_| {
            let _ = fs::rename(&old, target);
        })
    })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_catalog_migrates_once_and_unreadable_settings_are_preserved() -> Result<(), String> {
        let root = std::env::temp_dir().join(format!("keyfold-catalog-{}", uuid::Uuid::new_v4()));
        let storage = EncryptedVaultStorage::open(root.clone())?;
        let catalog = root.join("profiles.json");
        let fixture = serde_json::json!([{
            "id": "synthetic", "displayName": "Fixture",
            "vaultIDBase64": Base64::encode_string(&[1;16]),
            "localDeviceIDBase64": Base64::encode_string(&[2;16]),
            "defaultAccountIDs": {"example.invalid":"marker-default"},
            "conflictItemTitle": "marker-conflict",
            "synologyHub": {
                "endpointURL": "https://marker-host.invalid", "tlsFingerprint":"test",
                "deviceAuthPublicKeyFingerprint":"test", "authToken":"marker-authorization"
            }
        }]);
        fs::write(&catalog, fixture.to_string()).map_err(|e| e.to_string())?;
        let profiles = storage.load_profiles()?;
        let profile = profiles.first().ok_or("missing profile")?;
        assert!(profile.synology_hub.as_ref().is_some_and(|h| h.auth_token == "marker-authorization"));
        assert!(profile.default_account_ids.get("example.invalid").is_some_and(|id| id == "marker-default"));
        assert!(profile.conflict_item_title.is_none());
        assert!(!format!("{profile:?}").contains("marker-"));
        let text = fs::read_to_string(&catalog).map_err(|e| e.to_string())?;
        assert!(!text.contains("marker-") && !text.contains("example.invalid"));
        let reopened = EncryptedVaultStorage::open(root.clone())?.load_profiles()?;
        assert!(reopened == profiles);
        let mut entries: Vec<DiskProfile> = serde_json::from_str(&text).map_err(|_| "decode catalog")?;
        entries.first_mut().ok_or("missing entry")?.sealed_local_settings = Some("AA==".to_owned());
        let damaged = serde_json::to_vec(&entries).map_err(|_| "encode catalog")?;
        fs::write(&catalog, &damaged).map_err(|e| e.to_string())?;
        assert!(storage.load_profiles().is_err());
        assert!(fs::read(&catalog).map_err(|e| e.to_string())? == damaged);
        fs::remove_dir_all(root).map_err(|e| e.to_string())
    }

    #[test]
    fn restart_finishes_partial_batch_without_publishing_uncommitted_files() -> Result<(), String> {
        let root = std::env::temp_dir().join(format!("keyfold-batch-{}", uuid::Uuid::new_v4()));
        let storage = EncryptedVaultStorage::open(root.clone())?;
        let mut batch = storage.begin_batch("fixture");
        let mut ids = Vec::new();
        for data in [b"first".as_slice(), b"second"] {
            let id = keyfold_crypto::ObjectId::of_bytes(data).to_hex();
            batch.stage(&id, data)?;
            ids.push(id);
        }
        assert!(storage.list_sealed_object_ids_strict("fixture")?.is_empty());
        let commit = keyfold_crypto::batch::marker(ids.join("\n").as_bytes()).ok_or("marker")?;
        atomic_write(&batch.path.join("commit"), &commit)?;
        batch.published = true;
        let name = format!("{}.kfobj", ids.first().ok_or("id")?);
        fs::rename(batch.path.join(&name), batch.path.parent().ok_or("parent")?.join(name))
            .map_err(|e| e.to_string())?;
        drop(batch);
        let reopened = EncryptedVaultStorage::open(root.clone())?;
        ids.sort();
        assert_eq!(reopened.list_sealed_object_ids_strict("fixture")?, ids);
        assert_eq!(reopened.list_sealed_object_ids_strict("fixture")?, ids);
        fs::remove_dir_all(root).map_err(|e| e.to_string())
    }

    #[test]
    fn failed_replace_keeps_target_and_cleans_temporary_file() -> std::io::Result<()> {
        let root = std::env::temp_dir().join(format!("keyfold-write-{}", uuid::Uuid::new_v4()));
        let target = root.join("root-key.kfwrap");
        fs::create_dir_all(&target)?;
        fs::write(target.join("marker"), b"previous")?;
        assert!(atomic_write(&target, b"new").is_err());
        assert!(fs::read(target.join("marker"))? == b"previous");
        assert_eq!(fs::read_dir(&root)?.count(), 1);
        fs::remove_dir_all(root)
    }
}
