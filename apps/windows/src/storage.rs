//! Zero-plaintext atomic encrypted vault storage for Keyfold for Windows.
//!
//! Layout inside `%LOCALAPPDATA%\Keyfold` (shared byte-for-byte with `keyfold-native-host.exe`):
//! - `profiles.json`                       (non-sensitive local identity list & hub bindings)
//! - `bridge-keys/<vault_id_hex>.ksk`      (256-bit Secret Key wrapped via Windows DPAPI `KFDP1`)
//! - `spaces/<space_id>/root-key.kfwrap`   (115-byte `KFW1` Argon2id + AES-256-GCM root wrap)
//! - `spaces/<space_id>/objects/<oid>.kfobj` (immutable content-addressed `KFR1` sealed records)
//! - `spaces/<space_id>/sync-state.json`   (opaque uploaded object IDs only — zero plaintext)

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use keyfold_crypto::{
    DeviceId, KeyGeneration, RecordHeader, RecordKind, RecordParents, RevisionId, SealedRecord,
    SecretKey, VaultId, VaultRootKey, fill_random,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::models::{IdentityProfile, SyncPersistenceState, bytes_to_hex};
use crate::platform_win;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SealedLanLocalSettings {
    discovery_key: Option<String>,
    links: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct EncryptedVaultStorage {
    root_dir: PathBuf,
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
        if !p.exists() {
            return Ok(Vec::new());
        }
        let text = fs::read_to_string(&p).map_err(|e| format!("读取 profiles.json 失败：{e}"))?;
        let mut profiles: Vec<IdentityProfile> =
            serde_json::from_str(&text).map_err(|e| format!("解析 profiles.json 失败：{e}"))?;
        for profile in &mut profiles {
            if let Ok(Some(settings)) = self.load_lan_local_settings(profile) {
                profile.lan_discovery_key = settings.discovery_key;
                profile.lan_links = settings.links;
            }
        }
        Ok(profiles)
    }

    pub fn save_profiles(&self, profiles: &[IdentityProfile]) -> Result<(), String> {
        for profile in profiles {
            if profile.lan_discovery_key.is_some() || !profile.lan_links.is_empty() {
                self.save_lan_local_settings(profile)?;
            }
        }
        let p = self.root_dir.join("profiles.json");
        let bytes =
            serde_json::to_vec_pretty(profiles).map_err(|e| format!("序列化 profiles 失败：{e}"))?;
        atomic_write(&p, &bytes)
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
        let mut raw_key = [0u8; 32];
        fill_random(&mut raw_key).map_err(|_| "生成本地同步密钥失败".to_string())?;
        let protected = platform_win::protect_secret_key(&raw_key)?;
        atomic_write(&path, &protected)?;
        Ok(VaultRootKey::from_bytes(raw_key))
    }

    fn save_lan_local_settings(&self, profile: &IdentityProfile) -> Result<(), String> {
        let Some(vid) = profile.vault_id_bytes() else {
            return Ok(());
        };
        let Some(dev_id) = profile.local_device_id_bytes() else {
            return Ok(());
        };
        let key = self.load_or_create_lan_settings_key(&vid, &dev_id)?;
        let settings = SealedLanLocalSettings {
            discovery_key: profile.lan_discovery_key.clone(),
            links: profile.lan_links.clone(),
        };
        let plaintext = serde_json::to_vec(&settings)
            .map_err(|e| format!("序列化本地同步配置失败：{e}"))?;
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
        let target = self.lan_settings_file_path(&profile.space_id());
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建空间目录失败：{e}"))?;
            enforce_private_dir(parent);
        }
        atomic_write(&target, &sealed)
    }

    fn load_lan_local_settings(
        &self,
        profile: &IdentityProfile,
    ) -> Result<Option<SealedLanLocalSettings>, String> {
        let (Some(vid), Some(dev_id)) = (profile.vault_id_bytes(), profile.local_device_id_bytes()) else {
            return Ok(None);
        };
        let path = self.lan_settings_file_path(&profile.space_id());
        if !path.exists() {
            return Ok(None);
        }
        let key_path = self.lan_settings_key_path(&vid, &dev_id);
        if !key_path.exists() {
            return Ok(None);
        }
        let raw_key = fs::read(&key_path).map_err(|e| format!("读取本地同步配置密钥失败：{e}"))?;
        let unwrapped = platform_win::unprotect_secret_key(&raw_key)?;
        let key = VaultRootKey::from_bytes(*unwrapped);
        let bytes = fs::read(&path).map_err(|e| format!("读取本地同步配置失败：{e}"))?;
        let record =
            SealedRecord::from_bytes(&bytes).map_err(|_| "本地同步配置已损坏".to_string())?;
        let kgen = KeyGeneration::new(profile.key_generation.max(1))
            .map_err(|_| "无效密钥代次".to_string())?;
        let plain = record
            .open(&key, VaultId(vid), kgen)
            .map_err(|_| "解密本地同步配置失败".to_string())?;
        let decoded: SealedLanLocalSettings = serde_json::from_slice(&plain)
            .map_err(|e| format!("解析本地同步配置失败：{e}"))?;
        Ok(Some(decoded))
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

    pub fn load_wrapped_root_key(&self, space_id: &str) -> Result<Vec<u8>, String> {
        let p = self
            .root_dir
            .join("spaces")
            .join(space_id)
            .join("root-key.kfwrap");
        fs::read(&p).map_err(|_| "缺少解锁所需的备份文件 root-key.kfwrap。".to_string())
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
        let mut ids = Vec::new();
        for entry_res in entries {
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
    let tmp = target.with_extension("tmp");
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)
        .map_err(|e| format!("写入临时文件失败：{e}"))?;
    f.write_all(data).map_err(|e| format!("写入数据失败：{e}"))?;
    f.sync_all().map_err(|e| format!("刷盘失败：{e}"))?;
    drop(f);
    enforce_private_file(&tmp);
    // On Windows, `fs::rename` can fail if destination already exists; remove-then-rename fallback handles NTFS cleanly.
    if fs::rename(&tmp, target).is_err() {
        let _ = fs::remove_file(target);
        fs::rename(&tmp, target).map_err(|e| format!("替换目标文件失败：{e}"))?;
    }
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
