//! Zero-plaintext atomic encrypted vault storage for Keyfold for Windows.
//!
//! Layout inside `%LOCALAPPDATA%\Keyfold` (shared byte-for-byte with `keyfold-native-host.exe`):
//! - `profiles.json`                       (non-sensitive local identity list & hub bindings)
//! - `bridge-keys/<vault_id_hex>.ksk`      (256-bit Secret Key wrapped via Windows DPAPI `KFDP1`)
//! - `spaces/<space_id>/root-key.kfwrap`   (115-byte `KFW1` Argon2id + AES-256-GCM root wrap)
//! - `spaces/<space_id>/objects/<oid>.kfobj` (immutable content-addressed `KFR1` sealed records)
//! - `spaces/<space_id>/sync-state.json`   (opaque uploaded object IDs only — zero plaintext)

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use keyfold_crypto::SecretKey;
use sha2::{Digest, Sha256};

use crate::models::{IdentityProfile, SyncPersistenceState, bytes_to_hex};
use crate::platform_win;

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
        serde_json::from_str(&text).map_err(|e| format!("解析 profiles.json 失败：{e}"))
    }

    pub fn save_profiles(&self, profiles: &[IdentityProfile]) -> Result<(), String> {
        let p = self.root_dir.join("profiles.json");
        let bytes =
            serde_json::to_vec_pretty(profiles).map_err(|e| format!("序列化 profiles 失败：{e}"))?;
        atomic_write(&p, &bytes)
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
        let raw = fs::read(&target).map_err(|_| "本机未找到该身份的 DPAPI Secret Key".to_string())?;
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
        fs::read(&p).map_err(|_| "未找到该身份的 root-key.kfwrap 根密钥信封".to_string())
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
        let p = self
            .root_dir
            .join("spaces")
            .join(space_id)
            .join("objects")
            .join(format!("{}.kfobj", oid_hex.to_ascii_lowercase()));
        fs::read(&p).ok()
    }

    pub fn list_sealed_object_ids(&self, space_id: &str) -> Vec<String> {
        let dir = self.root_dir.join("spaces").join(space_id).join("objects");
        let mut ids: Vec<String> = fs::read_dir(&dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if p.extension().and_then(|s| s.to_str()) == Some("kfobj") {
                    p.file_stem()
                        .and_then(|s| s.to_str())
                        .map(|s| s.to_ascii_lowercase())
                } else {
                    None
                }
            })
            .collect();
        ids.sort();
        ids
    }

    pub fn load_all_sealed_objects(&self, space_id: &str) -> Vec<(String, Vec<u8>)> {
        self.list_sealed_object_ids(space_id)
            .into_iter()
            .filter_map(|oid| self.load_sealed_object(space_id, &oid).map(|b| (oid, b)))
            .collect()
    }

    pub fn objects_digest(&self, space_id: &str) -> [u8; 32] {
        let mut hasher = Sha256::new();
        for id in self.list_sealed_object_ids(space_id) {
            hasher.update(id.as_bytes());
            hasher.update(b"\n");
        }
        hasher.finalize().into()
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
