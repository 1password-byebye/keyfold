//! One-file backup and offline restore. Format and checks live in `keyfold_crypto::backup`.
//! Errors are `backup.*` locale keys.

use std::fs;
use std::path::{Path, PathBuf};

use keyfold_crypto::backup::{self, BackupError, Info, Reminder};
use keyfold_crypto::{ObjectId, SecretKey, WrappedRootKey, sha256_bytes};
use serde::{Deserialize, Serialize};

use super::{Recovered, VaultController, VaultState, active_profile_from, now_unix_ms};
use crate::models::{IdentityGlyph, IdentityProfile, bytes_to_hex};
use crate::platform_win;
use crate::storage::{EncryptedVaultStorage, atomic_write};
use crate::sync::compute_object_ids_digest;

/// Kept beside the encrypted records. Holds no names and no secrets.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LastBackup {
    at_ms: i64,
    fingerprint: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupStatus {
    pub last_at_ms: Option<i64>,
    /// Records or the master password changed after the last backup.
    pub changed: bool,
    pub remind: bool,
}

fn key(e: BackupError) -> String {
    e.key().to_string()
}

fn failed<E>(_: E) -> String {
    key(BackupError::Internal)
}

fn state_path(storage: &EncryptedVaultStorage, space: &str) -> PathBuf {
    storage.root_dir().join("spaces").join(space).join("backup-state.json")
}

/// A password change counts, because an older backup still needs the older password.
fn fingerprint(objects_digest: &[u8; 32], wrap: &[u8]) -> String {
    bytes_to_hex(&sha256_bytes(&[objects_digest, wrap].concat()))
}

fn remember(storage: &EncryptedVaultStorage, space: &str, last: &LastBackup) -> Result<(), String> {
    let bytes = serde_json::to_vec(last).map_err(failed)?;
    atomic_write(&state_path(storage, space), &bytes).map_err(failed)
}

/// `None` while locked: whether records changed is known only after unlocking.
pub(super) fn status(storage: &EncryptedVaultStorage, st: &VaultState) -> Option<BackupStatus> {
    st.active_root_key.as_ref()?;
    let profile = active_profile_from(st)?;
    let space = profile.space_id();
    let last: Option<LastBackup> = fs::read(state_path(storage, &space)).ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok());
    let wrap = storage.load_wrapped_root_key(&space).unwrap_or_default();
    let now = fingerprint(&st.last_objects_digest, &wrap);
    let changed = last.as_ref().is_none_or(|l| l.fingerprint != now);
    let last_at_ms = last.map(|l| l.at_ms);
    let other_copy = !profile.trusted_peers.is_empty()
        || profile.synology_hub.as_ref().is_some_and(|h| h.last_synced_at_ms.is_some());
    let has_records = !st.items.is_empty() || !st.archived_items.is_empty();
    let now_ms = i64::try_from(now_unix_ms()).unwrap_or(i64::MAX);
    let remind = backup::reminder(has_records, other_copy, last_at_ms, changed, now_ms) != Reminder::None;
    Some(BackupStatus { last_at_ms, changed, remind })
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path).map_err(failed)?;
    if !meta.is_file() {
        return Err(failed(()));
    }
    if meta.len() > backup::MAX_BYTES as u64 {
        return Err(key(BackupError::TooLarge));
    }
    fs::read(path).map_err(failed)
}

/// Tells the user right after choosing a file whether it is a Keyfold backup at all.
pub fn check_file(path: &Path) -> Result<(), String> {
    backup::wrapped_root(&read(path)?).map(|_| ()).map_err(key)
}

impl VaultController {
    /// `date` is the user's local date, `YYYY-MM-DD`.
    pub fn backup_file_name(&self, date: &str) -> Result<String, String> {
        let date: String = date.chars().filter(|c| c.is_ascii_digit() || *c == '-').take(10).collect();
        let st = self.lock_state()?;
        let profile = active_profile_from(&st).ok_or("backup.sessionChanged")?;
        Ok(backup::file_name(&profile.display_name, &date))
    }

    pub fn export_backup(&self, session_epoch: u64, target: &Path) -> Result<PathBuf, String> {
        let mut target = platform_win::absolutize_path(target).map_err(failed)?;
        if !target.extension().is_some_and(|e| e.eq_ignore_ascii_case(backup::EXTENSION)) {
            let mut name = target.into_os_string();
            name.push(format!(".{}", backup::EXTENSION));
            target = name.into();
            // The save dialog asked about replacing the name without the extension only.
            if target.exists() {
                return Err(failed(()));
            }
        }
        if platform_win::is_path_inside_dir(&target, self.storage.root_dir()) {
            return Err("backup.insideVault".into());
        }
        let (space, file, last) = {
            let st = self.lock_state()?;
            let root = st.active_root_key.as_ref().filter(|_| st.session_epoch == session_epoch)
                .ok_or("backup.sessionChanged")?;
            let profile = active_profile_from(&st).ok_or("backup.sessionChanged")?;
            let space = profile.space_id();
            let local = |_| key(BackupError::LocalDamaged);
            let wrap = self.storage.load_wrapped_root_key(&space).map_err(local)?;
            let (ids, objects): (Vec<_>, Vec<_>) =
                self.storage.load_all_sealed_objects_strict(&space).map_err(local)?.into_iter().unzip();
            let info = Info {
                created_ms: i64::try_from(now_unix_ms()).map_err(failed)?,
                name: profile.display_name.clone(),
                glyph: profile.glyph.as_str().to_string(),
            };
            let file = backup::build(root, &wrap, &info, &objects).map_err(key)?;
            let digest = compute_object_ids_digest(ids.iter().map(String::as_str));
            (space, file, LastBackup { at_ms: info.created_ms, fingerprint: fingerprint(&digest, &wrap) })
        };
        atomic_write(&target, &file).map_err(failed)?;
        // Removable and network drives can accept a write and still lose it.
        if fs::read(&target).map_err(failed)? != file {
            return Err(failed(()));
        }
        remember(&self.storage, &space, &last)?;
        Ok(target)
    }

    /// Restores a complete identity without a sync hub. Nothing on this device changes
    /// until the password, the emergency kit and every record in the file are verified.
    pub fn restore_backup(&self, path: &Path, emergency_kit: &str, master_password: &str) -> Result<IdentityProfile, String> {
        let file = read(path)?;
        let wrap_bytes = backup::wrapped_root(&file).map_err(key)?;
        let wrap = WrappedRootKey::from_bytes(wrap_bytes).map_err(|_| key(BackupError::Damaged))?;
        let space = wrap.vault_id.to_space_id_string();
        let secret = SecretKey::from_emergency_kit_string(emergency_kit).map_err(|_| "backup.badKit")?;
        self.refuse_usable_identity(&*self.lock_state()?, &space, &wrap.vault_id.0)?;
        let root = wrap.open_with_password(master_password, &secret, wrap.vault_id)
            .map_err(|_| "backup.wrongSecret")?;
        let opened = backup::open(&file, &root).map_err(key)?;
        let objects = backup::records(opened.frames).ok_or_else(|| key(BackupError::Damaged))?;
        let ids: Vec<String> = objects.iter().map(|o| ObjectId::of_bytes(o).to_hex()).collect();

        let mut st = self.lock_state()?;
        self.refuse_usable_identity(&st, &space, &wrap.vault_id.0)?;
        let dir = self.storage.root_dir().join("spaces").join(&space);
        let created = !dir.exists();
        let installed = (|| {
            let mut batch = self.storage.begin_batch(&space);
            for (id, object) in ids.iter().zip(&objects) {
                batch.stage(id, object).map_err(failed)?;
            }
            batch.commit().map_err(failed)?;
            self.install_recovered(&mut st, Recovered {
                display_name: &opened.info.name,
                glyph: IdentityGlyph::from_raw(&opened.info.glyph),
                secret_key: &secret,
                wrap: &wrap,
                wrap_bytes,
                root_key: root,
                hub: None,
                require_complete: true,
                master_password,
            })
        })();
        if installed.is_err() && created {
            let _ = fs::remove_dir_all(&dir);
        }
        let profile = installed?;
        let digest = compute_object_ids_digest(ids.iter().map(String::as_str));
        // The data is back. Failing to note the backup time only means an earlier reminder.
        let _ = remember(&self.storage, &space, &LastBackup {
            at_ms: opened.info.created_ms, fingerprint: fingerprint(&digest, wrap_bytes),
        });
        Ok(profile)
    }

    /// A backup may hold an older password. It must never replace a working identity.
    fn refuse_usable_identity(&self, st: &VaultState, space: &str, vault_id: &[u8; 16]) -> Result<(), String> {
        if st.profiles.iter().any(|p| p.space_id() == space)
            && self.storage.load_secret_key(vault_id).is_ok()
            && self.storage.load_wrapped_root_key(space).is_ok()
        {
            return Err("backup.exists".into());
        }
        Ok(())
    }
}
