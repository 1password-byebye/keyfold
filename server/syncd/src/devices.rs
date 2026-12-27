//! Per-device independent sync credential registry (`devices.json`, chmod `0600`).
//!
//! Security invariants:
//! - Stores ONLY `SHA-256` digests of per-device `kfd_<64-hex>` Bearer tokens — never raw tokens.
//! - Enforces optional per-space isolation (`space_scope = "*"` or `"sp_<32-hex>"`).
//! - Supports DSM approval queue (`Pending` -> `Active`) and instant revocation (`Revoked`).
//! - Revoking hub access immediately invalidates transport tokens while never claiming to revoke
//!   local vault keys held by that device.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::security::{
    ct_eq_32, enforce_private_file_mode, hex_to_bytes32, is_valid_device_id, is_valid_space_id,
    json_escape, now_unix_secs, random_hex, sanitize_label, sha256_bytes, sha256_hex,
};

const MAX_DEVICES: usize = 256;
/// Anyone who can reach the sync port may ask to join. Unanswered requests must not use up the
/// device list or stay around forever.
const MAX_PENDING: usize = 32;
const PENDING_TTL_SECS: u64 = 7 * 24 * 3600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceStatus {
    Pending,
    Active,
    Revoked,
}

impl DeviceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "active" => Some(Self::Active),
            "revoked" => Some(Self::Revoked),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct DeviceRecord {
    pub id: String,
    pub name: String,
    /// Either `"*"` (all spaces) or a specific `"sp_<32-hex>"`.
    pub space_scope: String,
    pub pubkey_fingerprint: String,
    /// SHA-256 hex of the per-device Bearer token (cleared upon revocation).
    pub token_sha256_hex: String,
    pub status: DeviceStatus,
    pub created_at_unix: u64,
    pub last_seen_unix: u64,
    pub uploaded_objects: u64,
    pub source_ip: String,
}

impl DeviceRecord {
    /// Shown on both the device and the console, so an administrator can tell the real request from
    /// another one with the same name. The server picks it, never the client.
    pub fn code(&self) -> String {
        self.id.chars().skip(4).take(6).collect::<String>().to_ascii_uppercase()
    }

    pub fn to_public_json(&self) -> String {
        format!(
            r#"{{"id":"{}","code":"{}","name":"{}","space_scope":"{}","pubkey_fingerprint":"{}","status":"{}","created_at_unix":{},"last_seen_unix":{},"uploaded_objects":{},"source_ip":"{}"}}"#,
            json_escape(&self.id),
            json_escape(&self.code()),
            json_escape(&self.name),
            json_escape(&self.space_scope),
            json_escape(&self.pubkey_fingerprint),
            self.status.as_str(),
            self.created_at_unix,
            self.last_seen_unix,
            self.uploaded_objects,
            json_escape(&self.source_ip),
        )
    }
}

#[derive(Clone, Debug)]
pub struct AuthIdentity {
    pub device_id: Option<String>,
    pub label: String,
}

#[derive(Debug)]
pub struct DeviceRegistry {
    path: PathBuf,
    records: Mutex<Vec<DeviceRecord>>,
}

impl DeviceRegistry {
    pub fn load(data_dir: &Path) -> Self {
        let path = data_dir.join("devices.tsv");
        let records = load_tsv(&path).unwrap_or_default();
        Self {
            path,
            records: Mutex::new(records),
        }
    }

    /// Authenticates a Bearer token against active per-device hashes AND optional bootstrap token.
    pub fn authenticate(
        &self,
        raw_token: &str,
        requested_space: &str,
        bootstrap_token_sha256: Option<&[u8; 32]>,
    ) -> Option<AuthIdentity> {
        if raw_token.is_empty() {
            return None;
        }
        let actual_digest = sha256_bytes(raw_token.as_bytes());

        // 1. Check per-device registry (constant-time scan over active devices).
        if let Ok(mut guard) = self.records.lock() {
            let mut matched_idx: Option<usize> = None;
            for (idx, rec) in guard.iter().enumerate() {
                if rec.status != DeviceStatus::Active {
                    continue;
                }
                if rec.space_scope != "*" && rec.space_scope != requested_space {
                    continue;
                }
                if let Some(expected) = hex_to_bytes32(&rec.token_sha256_hex)
                    && ct_eq_32(&actual_digest, &expected)
                {
                    matched_idx = Some(idx);
                }
            }
            if let Some(idx) = matched_idx
                && let Some(rec) = guard.get_mut(idx)
            {
                rec.last_seen_unix = now_unix_secs();
                let id = rec.id.clone();
                let label = rec.name.clone();
                let _ = save_tsv(&self.path, &guard);
                return Some(AuthIdentity {
                    device_id: Some(id),
                    label,
                });
            }
        }

        // 2. Fallback to optional bootstrap static token (for Docker / legacy clients).
        if let Some(expected) = bootstrap_token_sha256
            && ct_eq_32(&actual_digest, expected)
        {
            return Some(AuthIdentity {
                device_id: None,
                label: "bootstrap-token".to_string(),
            });
        }

        None
    }

    /// Lets a device ask about its own request. `None` means rejected, expired or revoked.
    pub fn enrollment_status(&self, raw_token: &str) -> Option<DeviceStatus> {
        let digest = sha256_bytes(raw_token.as_bytes());
        self.list()
            .iter()
            .find(|r| hex_to_bytes32(&r.token_sha256_hex).is_some_and(|expected| ct_eq_32(&digest, &expected)))
            .map(|r| r.status)
            .filter(|s| *s != DeviceStatus::Revoked)
    }

    pub fn record_upload(&self, device_id: &str) {
        if let Ok(mut guard) = self.records.lock() {
            for rec in guard.iter_mut() {
                if rec.id == device_id {
                    rec.uploaded_objects = rec.uploaded_objects.saturating_add(1);
                    rec.last_seen_unix = now_unix_secs();
                    let _ = save_tsv(&self.path, &guard);
                    break;
                }
            }
        }
    }

    pub fn list(&self) -> Vec<DeviceRecord> {
        let now = now_unix_secs();
        self.records
            .lock()
            .map(|g| g.iter().filter(|r| !is_expired(r, now)).cloned().collect())
            .unwrap_or_default()
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        let list = self.list();
        let active = list.iter().filter(|d| d.status == DeviceStatus::Active).count();
        let pending = list.iter().filter(|d| d.status == DeviceStatus::Pending).count();
        let revoked = list.iter().filter(|d| d.status == DeviceStatus::Revoked).count();
        (active, pending, revoked)
    }

    /// DSM Admin immediately issues a new active 256-bit per-device Bearer token (`kfd_<64-hex>`).
    /// Returns `(record, raw_one_time_token)`.
    pub fn issue_active_device(
        &self,
        name: &str,
        space_scope: &str,
        pubkey_fingerprint: &str,
        source_ip: &str,
    ) -> Result<(DeviceRecord, String), &'static str> {
        self.create_device(name, space_scope, pubkey_fingerprint, source_ip, DeviceStatus::Active)
    }

    /// Client submits a pending enrollment request awaiting explicit DSM Admin approval.
    pub fn request_enrollment(
        &self,
        name: &str,
        space_scope: &str,
        pubkey_fingerprint: &str,
        source_ip: &str,
    ) -> Result<(DeviceRecord, String), &'static str> {
        self.create_device(name, space_scope, pubkey_fingerprint, source_ip, DeviceStatus::Pending)
    }

    fn create_device(
        &self,
        name: &str,
        space_scope: &str,
        pubkey_fingerprint: &str,
        source_ip: &str,
        initial_status: DeviceStatus,
    ) -> Result<(DeviceRecord, String), &'static str> {
        let clean_name = sanitize_label(name, 64);
        if clean_name.is_empty() {
            return Err("invalid_device_name");
        }
        let scope = space_scope.trim();
        let normalized_scope = if scope.is_empty() || scope == "*" {
            "*".to_string()
        } else if is_valid_space_id(scope) {
            scope.to_string()
        } else {
            return Err("invalid_space_scope");
        };
        let clean_fp = sanitize_label(pubkey_fingerprint, 80);
        let clean_ip = sanitize_label(source_ip, 64);

        let id_hex = random_hex::<8>().map_err(|_| "entropy_failed")?;
        let token_hex = random_hex::<32>().map_err(|_| "entropy_failed")?;
        let raw_token = format!("kfd_{token_hex}");
        let token_sha256_hex = sha256_hex(raw_token.as_bytes());
        let now = now_unix_secs();

        let rec = DeviceRecord {
            id: format!("dev_{id_hex}"),
            name: clean_name,
            space_scope: normalized_scope,
            pubkey_fingerprint: if clean_fp.is_empty() {
                "independent-bearer-256".to_string()
            } else {
                clean_fp
            },
            token_sha256_hex,
            status: initial_status,
            created_at_unix: now,
            last_seen_unix: 0,
            uploaded_objects: 0,
            source_ip: clean_ip,
        };

        let Ok(mut guard) = self.records.lock() else {
            return Err("lock_poisoned");
        };
        guard.retain(|r| !is_expired(r, now));
        if initial_status == DeviceStatus::Pending
            && guard.iter().filter(|r| r.status == DeviceStatus::Pending).count() >= MAX_PENDING
        {
            return Err("too_many_pending");
        }
        if guard.len() >= MAX_DEVICES {
            return Err("device_limit_reached");
        }
        guard.push(rec.clone());
        save_tsv(&self.path, &guard).map_err(|_| "persist_failed")?;
        Ok((rec, raw_token))
    }

    pub fn approve(&self, device_id: &str) -> bool {
        if !is_valid_device_id(device_id) {
            return false;
        }
        let Ok(mut guard) = self.records.lock() else {
            return false;
        };
        for rec in guard.iter_mut() {
            if rec.id == device_id && rec.status == DeviceStatus::Pending {
                rec.status = DeviceStatus::Active;
                let _ = save_tsv(&self.path, &guard);
                return true;
            }
        }
        false
    }

    pub fn reject_pending(&self, device_id: &str) -> bool {
        if !is_valid_device_id(device_id) {
            return false;
        }
        let Ok(mut guard) = self.records.lock() else {
            return false;
        };
        let before = guard.len();
        guard.retain(|r| !(r.id == device_id && r.status == DeviceStatus::Pending));
        if guard.len() != before {
            let _ = save_tsv(&self.path, &guard);
            return true;
        }
        false
    }

    pub fn reject_all_pending(&self) -> usize {
        let Ok(mut guard) = self.records.lock() else {
            return 0;
        };
        let before = guard.len();
        guard.retain(|r| r.status != DeviceStatus::Pending);
        let removed = before - guard.len();
        if removed > 0 {
            let _ = save_tsv(&self.path, &guard);
        }
        removed
    }

    pub fn rename(&self, device_id: &str, name: &str) -> bool {
        let name = sanitize_label(name, 64);
        let Ok(mut guard) = self.records.lock() else {
            return false;
        };
        let Some(rec) = guard.iter_mut().find(|r| r.id == device_id).filter(|_| !name.is_empty()) else {
            return false;
        };
        rec.name = name;
        save_tsv(&self.path, &guard).is_ok()
    }

    /// Issues a new token for an active device. The previous one stops working immediately.
    pub fn replace_token(&self, device_id: &str) -> Result<String, &'static str> {
        let token = format!("kfd_{}", random_hex::<32>().map_err(|_| "entropy_failed")?);
        let mut guard = self.records.lock().map_err(|_| "lock_poisoned")?;
        let rec = guard
            .iter_mut()
            .find(|r| r.id == device_id && r.status == DeviceStatus::Active)
            .ok_or("not_found")?;
        let previous = std::mem::replace(&mut rec.token_sha256_hex, sha256_hex(token.as_bytes()));
        if save_tsv(&self.path, &guard).is_err() {
            // Keep memory and disk in agreement, or a restart would bring the old token back.
            if let Some(rec) = guard.iter_mut().find(|r| r.id == device_id) {
                rec.token_sha256_hex = previous;
            }
            return Err("persist_failed");
        }
        Ok(token)
    }

    /// Removes the record of a device that no longer has access.
    pub fn forget_revoked(&self, device_id: &str) -> bool {
        let Ok(mut guard) = self.records.lock() else {
            return false;
        };
        let before = guard.len();
        guard.retain(|r| !(r.id == device_id && r.status == DeviceStatus::Revoked));
        guard.len() != before && save_tsv(&self.path, &guard).is_ok()
    }

    pub fn revoke(&self, device_id: &str) -> bool {
        if !is_valid_device_id(device_id) {
            return false;
        }
        let Ok(mut guard) = self.records.lock() else {
            return false;
        };
        for rec in guard.iter_mut() {
            if rec.id == device_id && rec.status != DeviceStatus::Revoked {
                rec.status = DeviceStatus::Revoked;
                // Wipe stored hash so even an accidental status flip cannot revive it.
                rec.token_sha256_hex.clear();
                let _ = save_tsv(&self.path, &guard);
                return true;
            }
        }
        false
    }
}

fn is_expired(rec: &DeviceRecord, now: u64) -> bool {
    rec.status == DeviceStatus::Pending && now.saturating_sub(rec.created_at_unix) >= PENDING_TTL_SECS
}

fn sanitize_tsv_field(s: &str) -> String {
    s.chars()
        .filter(|c| *c != '\t' && *c != '\n' && *c != '\r' && !c.is_control())
        .collect()
}

fn save_tsv(path: &Path, records: &[DeviceRecord]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tsv.tmp");
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        for r in records {
            writeln!(
                f,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                sanitize_tsv_field(&r.id),
                sanitize_tsv_field(&r.name),
                sanitize_tsv_field(&r.space_scope),
                sanitize_tsv_field(&r.pubkey_fingerprint),
                sanitize_tsv_field(&r.token_sha256_hex),
                r.status.as_str(),
                r.created_at_unix,
                r.last_seen_unix,
                r.uploaded_objects,
                sanitize_tsv_field(&r.source_ip),
            )?;
        }
        f.sync_all()?;
    }
    enforce_private_file_mode(&tmp);
    fs::rename(&tmp, path)?;
    enforce_private_file_mode(path);
    Ok(())
}

fn load_tsv(path: &Path) -> io::Result<Vec<DeviceRecord>> {
    let text = fs::read_to_string(path)?;
    let mut out = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 10 {
            continue;
        }
        let (Some(id), Some(name), Some(scope), Some(fp), Some(hash), Some(st), Some(c), Some(l), Some(u), Some(ip)) = (
            cols.first(),
            cols.get(1),
            cols.get(2),
            cols.get(3),
            cols.get(4),
            cols.get(5),
            cols.get(6),
            cols.get(7),
            cols.get(8),
            cols.get(9),
        ) else {
            continue;
        };
        let Some(status) = DeviceStatus::parse(st) else {
            continue;
        };
        out.push(DeviceRecord {
            id: (*id).to_string(),
            name: (*name).to_string(),
            space_scope: (*scope).to_string(),
            pubkey_fingerprint: (*fp).to_string(),
            token_sha256_hex: (*hash).to_string(),
            status,
            created_at_unix: c.parse::<u64>().unwrap_or(0),
            last_seen_unix: l.parse::<u64>().unwrap_or(0),
            uploaded_objects: u.parse::<u64>().unwrap_or(0),
            source_ip: (*ip).to_string(),
        });
    }
    Ok(out)
}
