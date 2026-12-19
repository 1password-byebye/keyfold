//! 5-step authenticated SyncEngine backed directly by `keyfold-crypto` & `keyfold-sync::History`.
//!
//! Security invariants (`protocol/README.md` v0):
//! - Channel-agnostic `CiphertextTransport` shared identically by LAN direct TCP (`KFS1`)
//!   and Synology / self-hosted `keyfold-syncd` Hub.
//! - Verifies SHA-256 content addressing + AES-256-GCM AAD + `core/sync::History` BEFORE
//!   persisting any remote objects locally.
//! - Rejects `MissingParent` history gaps atomically without overwriting local state.
//! - Preserves concurrent offline edits as explicit `ConflictBranch`es (`PreserveBranches`)
//!   until resolved via a real 2-parent merge revision (`SingleHead`).

use std::collections::{BTreeMap, BTreeSet};

use base64ct::{Base64, Encoding};
use keyfold_crypto::{KeyGeneration, RecordParents, SealedRecord, VaultId, VaultRootKey};
use keyfold_sync::{History, Parents as SyncParents, RevisionId as SyncRevision, Scope as SyncScope};
use sha2::{Digest, Sha256};

use crate::models::{
    ConflictBranch, LoginItem, SyncChannelKind, SyncRunSummary, VaultRecord, bytes_to_hex,
};
use crate::storage::EncryptedVaultStorage;

pub const MAX_OBJECT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_LOCKED_SPACE_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_LOCKED_OBJECT_COUNT: usize = 50_000;
const MAX_PAGES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointOutcome {
    Verified,
    PeerLockedDelivered,
    Mismatch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlindSyncResult {
    pub uploaded: usize,
    pub downloaded: usize,
    pub skipped: usize,
    pub object_digest: String,
}

/// Validates canonical encrypted `KFR1` framing, header `vault_id`, `key_generation`,
/// and exact `SHA-256` content addressing WITHOUT ever touching `VaultRootKey`.
pub fn validate_blind_kfr1(
    bytes: &[u8],
    expected_vault_id: &[u8; 16],
    expected_generation: u32,
    expected_object_id_hex: &str,
) -> bool {
    if bytes.len() < 107 || bytes.len() > MAX_OBJECT_BYTES {
        return false;
    }
    if bytes.get(0..4) != Some(b"KFR1") || bytes.get(4) != Some(&1u8) {
        return false;
    }
    if !matches!(bytes.get(5), Some(1..=3)) {
        return false;
    }
    if bytes.get(6..22) != Some(expected_vault_id.as_slice()) {
        return false;
    }
    let Some(gen_bytes) = bytes.get(22..26).and_then(|s| <[u8; 4]>::try_from(s).ok()) else {
        return false;
    };
    let key_gen = u32::from_be_bytes(gen_bytes);
    if key_gen == 0 || key_gen != expected_generation {
        return false;
    }
    let Some(&pc_byte) = bytes.get(58) else {
        return false;
    };
    let parent_count = usize::from(pc_byte);
    if parent_count > 2 {
        return false;
    }
    if parent_count == 2 && bytes.get(59..91) == bytes.get(91..123) {
        return false;
    }
    let ct_len_offset = 59usize
        .saturating_add(parent_count.saturating_mul(32))
        .saturating_add(16)
        .saturating_add(12);
    let Some(ct_len_bytes) = bytes
        .get(ct_len_offset..ct_len_offset.saturating_add(4))
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
    else {
        return false;
    };
    let Ok(ct_len) = usize::try_from(u32::from_be_bytes(ct_len_bytes)) else {
        return false;
    };
    if ct_len < 16 || ct_len_offset.saturating_add(4).saturating_add(ct_len) != bytes.len() {
        return false;
    }
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    bytes_to_hex(&digest) == expected_object_id_hex.to_ascii_lowercase()
}

/// Blind ciphertext bidirectional sync executed while locked (zero `VaultRootKey` in RAM).
pub fn run_blind_sync_while_locked<T: CiphertextTransport + ?Sized>(
    transport: &T,
    channel: SyncChannelKind,
    vault_id: &[u8; 16],
    generation: u32,
    space_id: &str,
    storage: &EncryptedVaultStorage,
) -> Result<BlindSyncResult, String> {
    let mut sync_state = storage.load_sync_state(space_id);
    let local_ids = storage.list_sealed_object_ids(space_id);
    let local_set: BTreeSet<String> = local_ids.iter().cloned().collect();
    let uploaded_set = match channel {
        SyncChannelKind::PeerDirect => &mut sync_state.uploaded_peer_object_ids,
        SyncChannelKind::SynologyHub => &mut sync_state.uploaded_hub_object_ids,
    };

    let mut remote_ids = Vec::new();
    let mut seen_remote = BTreeSet::new();
    let mut seen_cursors = BTreeSet::new();
    let mut cursor: Option<String> = None;
    let mut page_count = 0usize;

    loop {
        page_count += 1;
        if page_count > MAX_PAGES {
            return Err("远端分页超过安全上限，已暂停同步".to_string());
        }
        let page = transport.list(cursor.as_deref())?;
        for id in page.ids {
            let lower = id.to_ascii_lowercase();
            if seen_remote.insert(lower.clone()) {
                remote_ids.push(lower);
            }
        }
        match page.next {
            Some(next) if !next.is_empty() => {
                if !seen_cursors.insert(next.clone()) {
                    return Err("远端分页游标循环，已安全终止".to_string());
                }
                cursor = Some(next);
            }
            _ => break,
        }
    }

    let mut uploaded_count = 0usize;
    let mut skipped_count = 0usize;
    for oid in &local_ids {
        if seen_remote.contains(oid) {
            skipped_count += 1;
            continue;
        }
        let Some(raw) = storage.load_sealed_object(space_id, oid) else {
            continue;
        };
        if !validate_blind_kfr1(&raw, vault_id, generation, oid) {
            return Err("本机记录未通过完整性检查，同步已暂停。".to_string());
        }
        let verified = VerifiedSealedObject::verify(raw, MAX_OBJECT_BYTES)?;
        transport.put(&verified)?;
        uploaded_count += 1;
        uploaded_set.insert(oid.clone());
    }

    let missing_ids: Vec<String> = remote_ids
        .into_iter()
        .filter(|id| !local_set.contains(id))
        .collect();
    let mut downloaded_count = 0usize;
    let mut current_bytes = storage.total_objects_bytes(space_id);
    let mut current_count = local_ids.len();

    for oid in missing_ids {
        if current_count >= MAX_LOCKED_OBJECT_COUNT {
            return Err("锁定同步对象数量超出安全配额".to_string());
        }
        let obj = transport.fetch_matching(&oid, MAX_OBJECT_BYTES)?;
        if !validate_blind_kfr1(&obj.bytes, vault_id, generation, &oid) {
            return Err("收到的密文信封格式或空间不匹配，已拒绝保存。".to_string());
        }
        let next_bytes = current_bytes.saturating_add(obj.bytes.len() as u64);
        if next_bytes > MAX_LOCKED_SPACE_BYTES {
            return Err("锁定同步存储容量超出安全配额".to_string());
        }
        if storage.load_sealed_object(space_id, &obj.id_hex).is_none() {
            storage.save_sealed_object(space_id, &obj.id_hex, &obj.bytes)?;
            current_bytes = next_bytes;
            current_count += 1;
            downloaded_count += 1;
        }
        uploaded_set.insert(obj.id_hex);
    }

    storage.save_sync_state(space_id, &sync_state)?;
    let object_digest = storage.objects_digest_hex(space_id);
    Ok(BlindSyncResult {
        uploaded: uploaded_count,
        downloaded: downloaded_count,
        skipped: skipped_count,
        object_digest,
    })
}

#[derive(Clone, Debug)]
pub struct ObjectPage {
    pub ids: Vec<String>,
    pub next: Option<String>,
}

#[derive(Clone, Debug)]
pub struct VerifiedSealedObject {
    pub id_hex: String,
    pub bytes: Vec<u8>,
}

impl VerifiedSealedObject {
    pub fn verify(bytes: Vec<u8>, limit: usize) -> Result<Self, String> {
        if bytes.is_empty() || bytes.len() > limit {
            return Err(format!("记录过大，无法同步（{} 字节）。", bytes.len()));
        }
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        Ok(Self {
            id_hex: bytes_to_hex(&digest),
            bytes,
        })
    }
}

pub trait CiphertextTransport: Send + Sync {
    fn list(&self, after_cursor: Option<&str>) -> Result<ObjectPage, String>;
    fn put(&self, obj: &VerifiedSealedObject) -> Result<(), String>;
    fn fetch(&self, object_id_hex: &str, limit: usize) -> Result<Vec<u8>, String>;

    fn fetch_matching(&self, object_id_hex: &str, limit: usize) -> Result<VerifiedSealedObject, String> {
        let raw = self.fetch(object_id_hex, limit)?;
        let verified = VerifiedSealedObject::verify(raw, limit)?;
        if verified.id_hex != object_id_hex.to_ascii_lowercase() {
            return Err("收到的记录未通过完整性检查，已拒绝保存。".to_string());
        }
        Ok(verified)
    }
}

#[derive(Clone, Debug)]
pub struct ReconstructedVaultState {
    pub vaults: Vec<VaultRecord>,
    pub items: Vec<LoginItem>,
    pub archived_items: Vec<LoginItem>,
    pub deleted_items: Vec<LoginItem>,
    pub expired_deleted_items: Vec<LoginItem>,
    pub conflicts: Vec<ConflictBranch>,
    /// All non-permanently-deleted DAG head branches for multi-head items (including trashed
    /// items omitted from UI `conflicts`) so restoring concurrently deleted items losslessly
    /// unions passkeys across every merged parent revision (`F339`).
    pub item_head_branches: BTreeMap<String, Vec<LoginItem>>,
    pub head_revision_hexes: Vec<String>,
    pub missing_parent_hex: Option<String>,
    /// Exact SHA-256 digest of the sorted `.kfobj` object IDs that produced this snapshot (`F363`).
    pub objects_digest: [u8; 32],
}

pub fn compute_object_ids_digest<'a>(ids: impl IntoIterator<Item = &'a str>) -> [u8; 32] {
    let unique_sorted: BTreeSet<String> = ids.into_iter().map(|id| id.to_ascii_lowercase()).collect();
    let mut hasher = Sha256::new();
    for id in unique_sorted {
        hasher.update(id.as_bytes());
        hasher.update(b"\n");
    }
    hasher.finalize().into()
}

#[allow(clippy::large_enum_variant)]
enum DecodedPayload {
    Vault(VaultRecord),
    Item(LoginItem),
}

struct AuthenticatedRecord {
    payload: DecodedPayload,
    revision_id: [u8; 32],
    parents: Vec<[u8; 32]>,
}

pub fn compute_sync_scope(vault_id: &[u8; 16], generation: u32) -> SyncScope {
    let mut hasher = Sha256::new();
    hasher.update(keyfold_sync::wire::SYNC_SCOPE_DOMAIN);
    hasher.update(vault_id);
    hasher.update(generation.to_be_bytes());
    SyncScope(hasher.finalize().into())
}

pub fn reconstruct_vault_state(
    root_key: &VaultRootKey,
    vault_id: &[u8; 16],
    generation: u32,
    space_id: &str,
    storage: &EncryptedVaultStorage,
) -> Result<ReconstructedVaultState, String> {
    reconstruct_vault_state_at(
        root_key,
        vault_id,
        generation,
        space_id,
        storage,
        crate::models::now_unix_ms(),
    )
}

pub fn reconstruct_vault_state_at(
    root_key: &VaultRootKey,
    vault_id: &[u8; 16],
    generation: u32,
    space_id: &str,
    storage: &EncryptedVaultStorage,
    now_ms: u64,
) -> Result<ReconstructedVaultState, String> {
    let sealed = storage.load_all_sealed_objects_strict(space_id)?;
    let objects_digest = compute_object_ids_digest(sealed.iter().map(|(id, _)| id.as_str()));
    let auth = authenticate_records(&sealed, root_key, vault_id, generation)?;
    let mut rec = evaluate_history(auth, vault_id, generation, now_ms);
    // NEVER stamp an incomplete DAG snapshot (missing parent) with the disk object digest (`F377`):
    // keeping `[0u8; 32]` guarantees strict refresh paths ALWAYS re-verify and fail closed until
    // the missing parent arrives and complete reconstruction succeeds.
    rec.objects_digest = if rec.missing_parent_hex.is_some() {
        [0u8; 32]
    } else {
        objects_digest
    };
    Ok(rec)
}

#[allow(clippy::too_many_arguments)]
pub fn run_sync<T, F>(
    transport: &T,
    channel: SyncChannelKind,
    root_key: &VaultRootKey,
    vault_id: &[u8; 16],
    generation: u32,
    space_id: &str,
    storage: &EncryptedVaultStorage,
    checkpoint_verifier: Option<F>,
) -> Result<(SyncRunSummary, ReconstructedVaultState), String>
where
    T: CiphertextTransport + ?Sized,
    F: FnOnce(&[String], &str) -> Result<CheckpointOutcome, String>,
{
    let mut logs = Vec::new();
    let mut sync_state = storage.load_sync_state(space_id);

    // Step 1: Paginate remote inventory first so we only skip objects present on THIS destination.
    let local_ids = storage.list_sealed_object_ids(space_id);
    let local_set: BTreeSet<String> = local_ids.iter().cloned().collect();
    let uploaded_set = match channel {
        SyncChannelKind::PeerDirect => &mut sync_state.uploaded_peer_object_ids,
        SyncChannelKind::SynologyHub => &mut sync_state.uploaded_hub_object_ids,
    };

    let mut remote_ids = Vec::new();
    let mut seen_remote = BTreeSet::new();
    let mut seen_cursors = BTreeSet::new();
    let mut cursor: Option<String> = None;
    let mut page_count = 0usize;

    loop {
        page_count += 1;
        if page_count > MAX_PAGES {
            return Err("远端分页超过安全上限，已暂停同步".to_string());
        }
        let page = transport.list(cursor.as_deref())?;
        for id in page.ids {
            let lower = id.to_ascii_lowercase();
            if seen_remote.insert(lower.clone()) {
                remote_ids.push(lower);
            }
        }
        match page.next {
            Some(next) if !next.is_empty() => {
                if !seen_cursors.insert(next.clone()) {
                    return Err("远端分页游标循环，已安全终止".to_string());
                }
                cursor = Some(next);
            }
            _ => break,
        }
    }

    // Step 2: Push locally sealed `.kfobj` not yet present on this peer/hub.
    let mut uploaded_count = 0usize;
    let mut skipped_count = 0usize;
    for oid in &local_ids {
        if seen_remote.contains(oid) {
            skipped_count += 1;
            continue;
        }
        let Some(raw) = storage.load_sealed_object(space_id, oid) else {
            continue;
        };
        let verified = VerifiedSealedObject::verify(raw, MAX_OBJECT_BYTES)?;
        if verified.id_hex != *oid {
            return Err("本机记录未通过完整性检查，同步已暂停。".to_string());
        }
        transport.put(&verified)?;
        uploaded_count += 1;
        uploaded_set.insert(oid.clone());
    }
    logs.push(format!(
        "[1/4] 已上传 {uploaded_count} 项，跳过 {skipped_count} 项已有内容。"
    ));

    // Step 3: Fetch missing objects (size cap + SHA-256) & authenticate AES-256-GCM BEFORE saving!
    let missing_ids: Vec<String> = remote_ids
        .into_iter()
        .filter(|id| !local_set.contains(id))
        .collect();
    let vid = VaultId(*vault_id);
    let key_gen = KeyGeneration::new(generation).map_err(|_| "无效密钥代次".to_string())?;

    let mut verified_remote: Vec<(String, Vec<u8>)> = Vec::new();
    for oid in missing_ids {
        let obj = transport.fetch_matching(&oid, MAX_OBJECT_BYTES)?;
        let sealed = SealedRecord::from_bytes(&obj.bytes)
            .map_err(|_| "无法读取收到的加密记录。".to_string())?;
        let _ = sealed
            .open(root_key, vid, key_gen)
            .map_err(|_| "收到的记录未通过安全检查，已拒绝保存。".to_string())?;
        verified_remote.push((obj.id_hex, obj.bytes));
    }
    logs.push(format!(
        "[2/4] 已下载并检查 {} 项更新。",
        verified_remote.len()
    ));

    // Step 4: Evaluate combined DAG history via `core/sync::History` BEFORE committing!
    let mut combined = storage.load_all_sealed_objects_strict(space_id)?;
    combined.extend(verified_remote.iter().cloned());
    let combined_digest = compute_object_ids_digest(combined.iter().map(|(id, _)| id.as_str()));
    let combined_auth = authenticate_records(&combined, root_key, vault_id, generation)?;
    let mut reconstructed =
        evaluate_history(combined_auth, vault_id, generation, crate::models::now_unix_ms());
    reconstructed.objects_digest = if reconstructed.missing_parent_hex.is_some() {
        [0u8; 32]
    } else {
        combined_digest
    };

    if let Some(ref missing_hex) = reconstructed.missing_parent_hex {
        logs.push(format!(
            "[3/4] 缺少版本 {missing_hex}，同步已暂停。本机记录已保留。"
        ));
        let mut local_only =
            reconstruct_vault_state(root_key, vault_id, generation, space_id, storage)?;
        local_only.missing_parent_hex = Some(missing_hex.clone());
        let summary = SyncRunSummary {
            channel,
            uploaded_count,
            downloaded_count: 0,
            skipped_count,
            conflict_count: local_only.conflicts.len(),
            missing_parent_hex: Some(missing_hex.clone()),
            checkpoint_verified: false,
            peer_locked_delivered: false,
            log_lines: logs,
        };
        return Ok((summary, local_only));
    }

    // Step 5: Persist verified remote objects now that full DAG ancestry is intact.
    for (oid, bytes) in &verified_remote {
        storage.save_sealed_object(space_id, oid, bytes)?;
        uploaded_set.insert(oid.clone());
    }

    if reconstructed.conflicts.is_empty() {
        logs.push(format!(
            "[3/4] 已检查 {} 条记录，没有版本冲突。",
            reconstructed.items.len()
        ));
    } else {
        logs.push(format!(
            "[3/4] 有 {} 条记录在多台设备上被修改。所有版本均已保留，请选择要使用的版本。",
            reconstructed.conflicts.len()
        ));
    }

    let mut checkpoint_verified = false;
    let mut peer_locked_delivered = false;
    match channel {
        SyncChannelKind::PeerDirect => {
            let local_digest = storage.objects_digest_hex(space_id);
            let outcome = match checkpoint_verifier {
                Some(verify) => verify(&reconstructed.head_revision_hexes, &local_digest)?,
                None => CheckpointOutcome::Mismatch,
            };
            match outcome {
                CheckpointOutcome::Verified => {
                    checkpoint_verified = true;
                    logs.push("[4/4] 两台设备上的记录一致。".to_string());
                    sync_state.last_verified_head_hexes = reconstructed.head_revision_hexes.clone();
                }
                CheckpointOutcome::PeerLockedDelivered => {
                    peer_locked_delivered = true;
                    logs.push(
                        "[4/4] 密文已送达对方设备，待对方解锁后完成解密与一致性核验。".to_string(),
                    );
                }
                CheckpointOutcome::Mismatch => {
                    logs.push("[4/4] 两台设备的记录还不一致，请再次同步。".to_string());
                }
            }
        }
        SyncChannelKind::SynologyHub => {
            logs.push(
                "[4/4] 已与同步中心同步，尚未和其他设备核对。请定期与已配对的设备直接同步。"
                    .to_string(),
            );
        }
    };
    storage.save_sync_state(space_id, &sync_state)?;

    let summary = SyncRunSummary {
        channel,
        uploaded_count,
        downloaded_count: verified_remote.len(),
        skipped_count,
        conflict_count: reconstructed.conflicts.len(),
        missing_parent_hex: None,
        checkpoint_verified,
        peer_locked_delivered,
        log_lines: logs,
    };
    Ok((summary, reconstructed))
}

fn authenticate_records(
    sealed_objects: &[(String, Vec<u8>)],
    root_key: &VaultRootKey,
    vault_id: &[u8; 16],
    generation: u32,
) -> Result<Vec<AuthenticatedRecord>, String> {
    let vid = VaultId(*vault_id);
    let key_gen = KeyGeneration::new(generation).map_err(|_| "无效密钥代次".to_string())?;
    let mut by_rev: BTreeMap<String, AuthenticatedRecord> = BTreeMap::new();

    for (oid_hex, bytes) in sealed_objects {
        let sealed = SealedRecord::from_bytes(bytes)
            .map_err(|_| format!("记录 {oid_hex} 的格式有误。"))?;
        let plain = sealed
            .open(root_key, vid, key_gen)
            .map_err(|_| format!("记录 {oid_hex} 未通过安全检查，无法解密。"))?;
        let rev_bytes = *sealed.header.revision_id.as_bytes();
        let val: serde_json::Value = serde_json::from_slice(&plain)
            .map_err(|e| format!("对象 {oid_hex} JSON 解析失败：{e}"))?;
        let rec_type = val
            .get("recordType")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("对象 {oid_hex} 缺少 recordType"))?;

        let payload = match rec_type {
            "vault" => {
                let mut v: VaultRecord = serde_json::from_value(val)
                    .map_err(|e| format!("对象 {oid_hex} 保险库解析失败：{e}"))?;
                v.record_type = "vault".to_string();
                v.id = v.id.to_ascii_lowercase();
                v.object_id_hex = oid_hex.clone();
                v.revision_id_base64 = Base64::encode_string(&rev_bytes);
                DecodedPayload::Vault(v)
            }
            "item" => {
                let mut item: LoginItem = serde_json::from_value(val)
                    .map_err(|e| format!("对象 {oid_hex} 条目解析失败：{e}"))?;
                if item.vault_id.trim().is_empty() {
                    return Err(format!("对象 {oid_hex} 缺少所属保险库 vaultId"));
                }
                item.record_type = "item".to_string();
                item.id = item.id.to_ascii_lowercase();
                item.vault_id = item.vault_id.to_ascii_lowercase();
                item.object_id_hex = oid_hex.clone();
                item.revision_id_base64 = Base64::encode_string(&rev_bytes);
                if item.sections.is_empty() {
                    item.sections = vec![crate::models::FieldSection {
                        id: uuid::Uuid::new_v4().to_string(),
                        name: String::new(),
                        fields: Vec::new(),
                    }];
                }
                DecodedPayload::Item(item)
            }
            other => return Err(format!("对象 {oid_hex} 包含未知记录类型 {other}")),
        };

        let parents = match sealed.header.parents {
            RecordParents::Genesis => Vec::new(),
            RecordParents::Edit(p) => vec![*p.as_bytes()],
            RecordParents::Merge(a, b) => vec![*a.as_bytes(), *b.as_bytes()],
        };
        by_rev.insert(
            bytes_to_hex(&rev_bytes),
            AuthenticatedRecord {
                payload,
                revision_id: rev_bytes,
                parents,
            },
        );
    }
    Ok(by_rev.into_values().collect())
}

enum DagOutcome {
    Resolved(Vec<String>),
    MissingParent(String),
}

fn evaluate_entity_dag(entity_recs: &[&AuthenticatedRecord], scope: SyncScope) -> DagOutcome {
    let by_rev: BTreeMap<String, &AuthenticatedRecord> = entity_recs
        .iter()
        .map(|r| (bytes_to_hex(&r.revision_id), *r))
        .collect();

    for rec in entity_recs {
        for p in &rec.parents {
            let p_hex = bytes_to_hex(p);
            if !by_rev.contains_key(&p_hex) {
                return DagOutcome::MissingParent(format!("rev_{}", &p_hex[..8.min(p_hex.len())]));
            }
        }
    }

    let mut roots: Vec<&AuthenticatedRecord> = entity_recs
        .iter()
        .copied()
        .filter(|r| r.parents.is_empty())
        .collect();
    roots.sort_by_key(|r| bytes_to_hex(&r.revision_id));

    let Some(genesis) = roots.first().copied() else {
        if let Some(p) = entity_recs.first().and_then(|r| r.parents.first()) {
            let p_hex = bytes_to_hex(p);
            return DagOutcome::MissingParent(format!("rev_{}", &p_hex[..8.min(p_hex.len())]));
        }
        return DagOutcome::Resolved(Vec::new());
    };

    let gen_hex = bytes_to_hex(&genesis.revision_id);
    let mut history = History::from_checkpoint(scope, SyncRevision(genesis.revision_id));
    let mut observed: BTreeSet<String> = BTreeSet::new();
    observed.insert(gen_hex.clone());

    let mut extra_roots = Vec::new();
    let mut remaining: Vec<&AuthenticatedRecord> = Vec::new();
    for rec in entity_recs {
        let r_hex = bytes_to_hex(&rec.revision_id);
        if r_hex == gen_hex {
            continue;
        }
        if rec.parents.is_empty() {
            extra_roots.push(r_hex);
        } else {
            remaining.push(*rec);
        }
    }

    while !remaining.is_empty() {
        let mut progressed = false;
        let mut next = Vec::new();
        for rec in remaining {
            let ready = rec
                .parents
                .iter()
                .all(|p| observed.contains(&bytes_to_hex(p)));
            if ready {
                let sync_parents = match rec.parents.as_slice() {
                    [p] => SyncParents::Edit(SyncRevision(*p)),
                    [a, b, ..] => SyncParents::Merge(SyncRevision(*a), SyncRevision(*b)),
                    [] => continue,
                };
                if let Err(keyfold_sync::Problem::MissingParent(missing)) =
                    history.observe_authenticated(scope, SyncRevision(rec.revision_id), sync_parents)
                {
                    let m_hex = bytes_to_hex(&missing.0);
                    let short: String = m_hex.chars().take(8).collect();
                    return DagOutcome::MissingParent(format!("rev_{short}"));
                }
                observed.insert(bytes_to_hex(&rec.revision_id));
                progressed = true;
            } else {
                next.push(rec);
            }
        }
        if !progressed {
            if let Some(p) = next.first().and_then(|r| {
                r.parents
                    .iter()
                    .find(|p| !observed.contains(&bytes_to_hex(p.as_slice())))
            }) {
                let m_hex = bytes_to_hex(p.as_slice());
                let short: String = m_hex.chars().take(8).collect();
                return DagOutcome::MissingParent(format!("rev_{short}"));
            }
            break;
        }
        remaining = next;
    }

    let mut head_hexes: Vec<String> = history.heads().iter().map(|h| bytes_to_hex(&h.0)).collect();
    for er in extra_roots {
        if !head_hexes.contains(&er) {
            head_hexes.push(er);
        }
    }
    DagOutcome::Resolved(head_hexes)
}

fn evaluate_history(
    records: Vec<AuthenticatedRecord>,
    vault_id: &[u8; 16],
    generation: u32,
    now_ms: u64,
) -> ReconstructedVaultState {
    let scope = compute_sync_scope(vault_id, generation);
    let mut vault_groups: BTreeMap<String, Vec<&AuthenticatedRecord>> = BTreeMap::new();
    let mut item_groups: BTreeMap<String, Vec<&AuthenticatedRecord>> = BTreeMap::new();
    for rec in &records {
        match &rec.payload {
            DecodedPayload::Vault(v) => vault_groups.entry(v.id.clone()).or_default().push(rec),
            DecodedPayload::Item(it) => item_groups.entry(it.id.clone()).or_default().push(rec),
        }
    }

    let mut resolved_vaults: Vec<VaultRecord> = Vec::new();
    let mut resolved_items: Vec<LoginItem> = Vec::new();
    let mut archived_items: Vec<LoginItem> = Vec::new();
    let mut deleted_items: Vec<LoginItem> = Vec::new();
    let mut expired_deleted_items: Vec<LoginItem> = Vec::new();
    let mut conflicts: Vec<ConflictBranch> = Vec::new();
    let mut item_head_branches: BTreeMap<String, Vec<LoginItem>> = BTreeMap::new();
    let mut all_heads: Vec<String> = Vec::new();

    // 1. Evaluate Vault DAGs
    for vault_recs in vault_groups.values() {
        let by_rev: BTreeMap<String, &AuthenticatedRecord> = vault_recs
            .iter()
            .map(|r| (bytes_to_hex(&r.revision_id), *r))
            .collect();
        match evaluate_entity_dag(vault_recs, scope) {
            DagOutcome::MissingParent(short) => {
                return ReconstructedVaultState {
                    vaults: Vec::new(),
                    items: Vec::new(),
                    archived_items: Vec::new(),
                    deleted_items: Vec::new(),
                    expired_deleted_items: Vec::new(),
                    conflicts: Vec::new(),
                    item_head_branches: BTreeMap::new(),
                    head_revision_hexes: Vec::new(),
                    missing_parent_hex: Some(short),
                    objects_digest: [0u8; 32],
                };
            }
            DagOutcome::Resolved(head_hexes) => {
                all_heads.extend(head_hexes.iter().cloned());
                let mut head_vaults: Vec<VaultRecord> = head_hexes
                    .iter()
                    .filter_map(|h| match by_rev.get(h).map(|r| &r.payload) {
                        Some(DecodedPayload::Vault(v)) => Some(v.clone()),
                        _ => None,
                    })
                    .collect();
                head_vaults.sort_by(|a, b| {
                    b.updated_at_ms
                        .cmp(&a.updated_at_ms)
                        .then_with(|| a.revision_id_base64.cmp(&b.revision_id_base64))
                });
                if let Some(mut primary) = head_vaults.into_iter().next()
                    && !primary.is_deleted
                {
                    primary.head_revision_ids = head_hexes
                        .iter()
                        .filter_map(|h| by_rev.get(h).map(|r| r.revision_id))
                        .collect();
                    resolved_vaults.push(primary);
                }
            }
        }
    }

    resolved_vaults.sort_by(|a, b| {
        b.is_default
            .cmp(&a.is_default)
            .then_with(|| a.created_at_ms.cmp(&b.created_at_ms))
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            .then_with(|| a.id.cmp(&b.id))
    });
    if !resolved_vaults.is_empty() {
        let default_idx = resolved_vaults
            .iter()
            .position(|v| v.is_default)
            .unwrap_or(0);
        for (idx, v) in resolved_vaults.iter_mut().enumerate() {
            v.is_default = idx == default_idx;
        }
    }

    let active_vault_ids: BTreeSet<String> = resolved_vaults.iter().map(|v| v.id.clone()).collect();
    let fallback_vault_id = resolved_vaults
        .iter()
        .find(|v| v.is_default)
        .or_else(|| resolved_vaults.first())
        .map(|v| v.id.clone());

    // 2. Evaluate Item DAGs
    for (item_id, item_recs) in item_groups {
        let by_rev: BTreeMap<String, &AuthenticatedRecord> = item_recs
            .iter()
            .map(|r| (bytes_to_hex(&r.revision_id), *r))
            .collect();
        match evaluate_entity_dag(&item_recs, scope) {
            DagOutcome::MissingParent(short) => {
                return ReconstructedVaultState {
                    vaults: Vec::new(),
                    items: Vec::new(),
                    archived_items: Vec::new(),
                    deleted_items: Vec::new(),
                    expired_deleted_items: Vec::new(),
                    conflicts: Vec::new(),
                    item_head_branches: BTreeMap::new(),
                    head_revision_hexes: Vec::new(),
                    missing_parent_hex: Some(short),
                    objects_digest: [0u8; 32],
                };
            }
            DagOutcome::Resolved(head_hexes) => {
                all_heads.extend(head_hexes.iter().cloned());
                let head_rev_bytes: Vec<[u8; 32]> = head_hexes
                    .iter()
                    .filter_map(|h| by_rev.get(h).map(|r| r.revision_id))
                    .collect();
                let mut head_items: Vec<LoginItem> = head_hexes
                    .iter()
                    .filter_map(|h| match by_rev.get(h).map(|r| &r.payload) {
                        Some(DecodedPayload::Item(it)) => Some(it.clone()),
                        _ => None,
                    })
                    .collect();
                head_items.sort_by(|a, b| {
                    b.updated_at_ms
                        .cmp(&a.updated_at_ms)
                        .then_with(|| a.revision_id_base64.cmp(&b.revision_id_base64))
                });
                if head_items.is_empty() {
                    continue;
                }
                let active_heads: Vec<LoginItem> = head_items
                    .iter()
                    .filter(|i| !i.is_deleted && !i.is_permanently_deleted && !i.is_archived)
                    .cloned()
                    .collect();
                let archived_heads: Vec<LoginItem> = head_items
                    .iter()
                    .filter(|i| !i.is_deleted && !i.is_permanently_deleted && i.is_archived)
                    .cloned()
                    .collect();
                let trashed_heads: Vec<LoginItem> = head_items
                    .iter()
                    .filter(|i| {
                        i.is_deleted
                            && !i.is_permanently_deleted
                            && i.deleted_at_ms.is_some()
                            && !i.is_expired_in_recently_deleted(now_ms)
                    })
                    .cloned()
                    .collect();
                let expired_heads: Vec<LoginItem> = head_items
                    .iter()
                    .filter(|i| i.is_expired_in_recently_deleted(now_ms))
                    .cloned()
                    .collect();

                let normalize = |it: &mut LoginItem| {
                    it.head_revision_ids = head_rev_bytes.clone();
                    if !active_vault_ids.contains(&it.vault_id)
                        && let Some(ref fb) = fallback_vault_id
                    {
                        it.vault_id = fb.clone();
                    }
                };

                if head_items.len() > 1 {
                    let non_purged: Vec<LoginItem> = head_items
                        .iter()
                        .filter(|i| !i.is_permanently_deleted)
                        .cloned()
                        .collect();
                    if !non_purged.is_empty() {
                        item_head_branches.insert(item_id.clone(), non_purged);
                    }
                }

                if let Some(mut primary) = active_heads.into_iter().next() {
                    normalize(&mut primary);
                    if head_items.len() > 1 {
                        conflicts.push(ConflictBranch {
                            id: item_id,
                            item_title: primary.title.clone(),
                            domain: primary.primary_domain().to_string(),
                            branches: head_items,
                        });
                    }
                    resolved_items.push(primary);
                } else if let Some(mut primary) = archived_heads.into_iter().next() {
                    normalize(&mut primary);
                    if head_items.len() > 1 {
                        conflicts.push(ConflictBranch {
                            id: item_id,
                            item_title: primary.title.clone(),
                            domain: primary.primary_domain().to_string(),
                            branches: head_items,
                        });
                    }
                    archived_items.push(primary);
                } else if let Some(mut primary) = trashed_heads.into_iter().next() {
                    normalize(&mut primary);
                    deleted_items.push(primary);
                } else if let Some(mut expired) = expired_heads.into_iter().next() {
                    normalize(&mut expired);
                    expired_deleted_items.push(expired);
                }
            }
        }
    }

    resolved_items.sort_by_key(|a| std::cmp::Reverse(a.last_used_at_ms));
    archived_items.sort_by_key(|a| std::cmp::Reverse(a.archived_at_ms.unwrap_or(a.updated_at_ms)));
    deleted_items.sort_by_key(|a| std::cmp::Reverse(a.deleted_at_ms.unwrap_or(a.updated_at_ms)));
    conflicts.sort_by(|a, b| {
        a.item_title
            .to_ascii_lowercase()
            .cmp(&b.item_title.to_ascii_lowercase())
    });
    all_heads.sort();

    ReconstructedVaultState {
        vaults: resolved_vaults,
        items: resolved_items,
        archived_items,
        deleted_items,
        expired_deleted_items,
        conflicts,
        item_head_branches,
        head_revision_hexes: all_heads,
        missing_parent_hex: None,
        objects_digest: [0u8; 32],
    }
}
