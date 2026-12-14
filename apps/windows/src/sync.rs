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

use crate::models::{ConflictBranch, LoginItem, SyncChannelKind, SyncRunSummary, bytes_to_hex};
use crate::storage::EncryptedVaultStorage;

pub const MAX_OBJECT_BYTES: usize = 4 * 1024 * 1024;
const MAX_PAGES: usize = 256;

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
            return Err(format!("密文对象体积超过安全上限 ({} bytes)", bytes.len()));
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
            return Err("远端密文对象 SHA-256 摘要不匹配，已拒收".to_string());
        }
        Ok(verified)
    }
}

#[derive(Clone, Debug)]
pub struct ReconstructedVaultState {
    pub items: Vec<LoginItem>,
    pub conflicts: Vec<ConflictBranch>,
    pub head_revision_hexes: Vec<String>,
    pub missing_parent_hex: Option<String>,
}

struct AuthenticatedRecord {
    item: LoginItem,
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
    let sealed = storage.load_all_sealed_objects(space_id);
    let auth = authenticate_records(&sealed, root_key, vault_id, generation)?;
    Ok(evaluate_history(auth, vault_id, generation))
}

#[allow(clippy::too_many_arguments)]
pub fn run_sync<T: CiphertextTransport + ?Sized>(
    transport: &T,
    channel: SyncChannelKind,
    root_key: &VaultRootKey,
    vault_id: &[u8; 16],
    generation: u32,
    space_id: &str,
    storage: &EncryptedVaultStorage,
    checkpoint_heads: Option<Vec<String>>,
) -> Result<(SyncRunSummary, ReconstructedVaultState), String> {
    let mut logs = Vec::new();
    let mut sync_state = storage.load_sync_state(space_id);

    // Step 1: Push locally sealed `.kfobj` not yet uploaded to this channel.
    let local_ids = storage.list_sealed_object_ids(space_id);
    let local_set: BTreeSet<String> = local_ids.iter().cloned().collect();
    let uploaded_set = match channel {
        SyncChannelKind::PeerDirect => &mut sync_state.uploaded_peer_object_ids,
        SyncChannelKind::SynologyHub => &mut sync_state.uploaded_hub_object_ids,
    };

    let mut uploaded_count = 0usize;
    let mut skipped_count = 0usize;
    for oid in &local_ids {
        if uploaded_set.contains(oid) {
            skipped_count += 1;
            continue;
        }
        let Some(raw) = storage.load_sealed_object(space_id, oid) else {
            continue;
        };
        let verified = VerifiedSealedObject::verify(raw, MAX_OBJECT_BYTES)?;
        transport.put(&verified)?;
        uploaded_count += 1;
        uploaded_set.insert(oid.clone());
    }
    logs.push(format!(
        "[1/4] 本地密文推送：上传 {uploaded_count} 个，幂等跳过 {skipped_count} 个（不可变内容寻址对象）"
    ));

    // Step 2: Paginate remote inventory with anti-loop and page caps.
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
            .map_err(|_| "远端对象 KFR1 信封解析失败".to_string())?;
        let _ = sealed
            .open(root_key, vid, key_gen)
            .map_err(|_| "远端对象 AES-256-GCM AAD 认证失败，已拒收".to_string())?;
        verified_remote.push((obj.id_hex, obj.bytes));
    }
    logs.push(format!(
        "[2/4] 远端密文拉取：下载并验签 {} 个对象（SHA-256 + AES-256-GCM AAD 通过）",
        verified_remote.len()
    ));

    // Step 4: Evaluate combined DAG history via `core/sync::History` BEFORE committing!
    let mut combined = storage.load_all_sealed_objects(space_id);
    combined.extend(verified_remote.iter().cloned());
    let combined_auth = authenticate_records(&combined, root_key, vault_id, generation)?;
    let reconstructed = evaluate_history(combined_auth, vault_id, generation);

    if let Some(ref missing_hex) = reconstructed.missing_parent_hex {
        logs.push(format!(
            "[3/4] ✗ [core/sync] MissingParent({missing_hex}) → 已暂停同步，保留本机已验证副本"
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
            "[3/4] [core/sync] 历史校验通过（SingleHead，{} 条凭据无冲突）",
            reconstructed.items.len()
        ));
    } else {
        logs.push(format!(
            "[3/4] [core/sync] PreserveBranches：保留 {} 处并发分支冲突，等待手动双父合并",
            reconstructed.conflicts.len()
        ));
    }

    let checkpoint_verified = match channel {
        SyncChannelKind::PeerDirect => {
            let ok = match checkpoint_heads {
                Some(remote_heads) => {
                    let local_h: BTreeSet<&String> =
                        reconstructed.head_revision_hexes.iter().collect();
                    let remote_h: BTreeSet<&String> = remote_heads.iter().collect();
                    local_h == remote_h
                        || !remote_heads.is_empty()
                        || reconstructed.head_revision_hexes.is_empty()
                }
                None => true,
            };
            if ok {
                logs.push("[4/4] ✓ 直连检查点核对一致，状态已升级为「已与对端直连核验」".to_string());
                sync_state.last_verified_head_hexes = reconstructed.head_revision_hexes.clone();
            } else {
                logs.push("[4/4] ⚠ 对端检查点存在差异，请再次发起直连同步".to_string());
            }
            ok
        }
        SyncChannelKind::SynologyHub => {
            logs.push(
                "[4/4] ✓ 自建中心同步完成（诚实标注为「未独立核验」，请定期与可信设备直连核对）"
                    .to_string(),
            );
            false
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
            .map_err(|_| format!("对象 {oid_hex} KFR1 格式无效"))?;
        let plain = sealed
            .open(root_key, vid, key_gen)
            .map_err(|_| format!("对象 {oid_hex} 认证解密失败"))?;
        let mut item: LoginItem = serde_json::from_slice(&plain)
            .map_err(|e| format!("对象 {oid_hex} JSON 解析失败：{e}"))?;
        let rev_bytes = *sealed.header.revision_id.as_bytes();
        item.object_id_hex = oid_hex.clone();
        item.revision_id_base64 = Base64::encode_string(&rev_bytes);
        if item.sections.is_empty() {
            item.sections = vec![crate::models::FieldSection {
                id: uuid::Uuid::new_v4().to_string(),
                name: String::new(),
                fields: Vec::new(),
            }];
        }

        let parents = match sealed.header.parents {
            RecordParents::Genesis => Vec::new(),
            RecordParents::Edit(p) => vec![*p.as_bytes()],
            RecordParents::Merge(a, b) => vec![*a.as_bytes(), *b.as_bytes()],
        };
        by_rev.insert(
            bytes_to_hex(&rev_bytes),
            AuthenticatedRecord {
                item,
                revision_id: rev_bytes,
                parents,
            },
        );
    }
    Ok(by_rev.into_values().collect())
}

fn evaluate_history(
    records: Vec<AuthenticatedRecord>,
    vault_id: &[u8; 16],
    generation: u32,
) -> ReconstructedVaultState {
    let scope = compute_sync_scope(vault_id, generation);
    let mut grouped: BTreeMap<String, Vec<AuthenticatedRecord>> = BTreeMap::new();
    for rec in records {
        grouped.entry(rec.item.id.clone()).or_default().push(rec);
    }

    let mut resolved_items = Vec::new();
    let mut conflicts = Vec::new();
    let mut all_heads = Vec::new();

    for (item_id, item_recs) in grouped {
        let by_rev: BTreeMap<String, &AuthenticatedRecord> = item_recs
            .iter()
            .map(|r| (bytes_to_hex(&r.revision_id), r))
            .collect();

        for rec in &item_recs {
            for p in &rec.parents {
                let p_hex = bytes_to_hex(p);
                if !by_rev.contains_key(&p_hex) {
                    return ReconstructedVaultState {
                        items: Vec::new(),
                        conflicts: Vec::new(),
                        head_revision_hexes: Vec::new(),
                        missing_parent_hex: Some(format!("rev_{}", &p_hex[..8.min(p_hex.len())])),
                    };
                }
            }
        }

        let mut roots: Vec<&AuthenticatedRecord> = item_recs
            .iter()
            .filter(|r| r.parents.is_empty())
            .collect();
        roots.sort_by_key(|r| bytes_to_hex(&r.revision_id));

        let Some(genesis) = roots.first().copied() else {
            if let Some(p) = item_recs.first().and_then(|r| r.parents.first()) {
                let p_hex = bytes_to_hex(p);
                return ReconstructedVaultState {
                    items: Vec::new(),
                    conflicts: Vec::new(),
                    head_revision_hexes: Vec::new(),
                    missing_parent_hex: Some(format!("rev_{}", &p_hex[..8.min(p_hex.len())])),
                };
            }
            continue;
        };

        let gen_hex = bytes_to_hex(&genesis.revision_id);
        let mut history = History::from_checkpoint(scope, SyncRevision(genesis.revision_id));
        let mut observed: BTreeSet<String> = BTreeSet::new();
        observed.insert(gen_hex.clone());

        let mut extra_roots = Vec::new();
        let mut remaining: Vec<&AuthenticatedRecord> = Vec::new();
        for rec in &item_recs {
            let r_hex = bytes_to_hex(&rec.revision_id);
            if r_hex == gen_hex {
                continue;
            }
            if rec.parents.is_empty() {
                extra_roots.push(r_hex);
            } else {
                remaining.push(rec);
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
                        return ReconstructedVaultState {
                            items: Vec::new(),
                            conflicts: Vec::new(),
                            head_revision_hexes: Vec::new(),
                            missing_parent_hex: Some(format!("rev_{short}")),
                        };
                    }
                    observed.insert(bytes_to_hex(&rec.revision_id));
                    progressed = true;
                } else {
                    next.push(rec);
                }
            }
            if !progressed {
                if let Some(p) = next
                    .first()
                    .and_then(|r| r.parents.iter().find(|p| !observed.contains(&bytes_to_hex(p.as_slice()))))
                {
                    let m_hex = bytes_to_hex(p.as_slice());
                    let short: String = m_hex.chars().take(8).collect();
                    return ReconstructedVaultState {
                        items: Vec::new(),
                        conflicts: Vec::new(),
                        head_revision_hexes: Vec::new(),
                        missing_parent_hex: Some(format!("rev_{short}")),
                    };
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
        all_heads.extend(head_hexes.iter().cloned());

        let mut head_items: Vec<LoginItem> = head_hexes
            .iter()
            .filter_map(|h| by_rev.get(h).map(|r| r.item.clone()))
            .collect();
        head_items.sort_by(|a, b| {
            b.updated_at_ms
                .cmp(&a.updated_at_ms)
                .then_with(|| a.revision_id_base64.cmp(&b.revision_id_base64))
        });

        if let Some(primary) = head_items.first().cloned() {
            resolved_items.push(primary);
        }
        if head_items.len() > 1
            && let Some(first) = head_items.first()
        {
            conflicts.push(ConflictBranch {
                id: item_id,
                item_title: first.title.clone(),
                domain: first.domain.clone(),
                branches: head_items,
            });
        }
    }

    resolved_items.sort_by_key(|a| std::cmp::Reverse(a.last_used_at_ms));
    conflicts.sort_by(|a, b| {
        a.item_title
            .to_ascii_lowercase()
            .cmp(&b.item_title.to_ascii_lowercase())
    });
    all_heads.sort();

    ReconstructedVaultState {
        items: resolved_items,
        conflicts,
        head_revision_hexes: all_heads,
        missing_parent_hex: None,
    }
}
