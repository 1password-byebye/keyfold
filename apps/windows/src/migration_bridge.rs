//! Windows Desktop bridge to the shared `keyfold-migration` engine.
//!
//! Supports:
//! - Discovering active (`onepassword`) and reserved (`apple_passwords`, `chrome_edge`,
//!   `bitwarden`, `keepass`) migration providers from `keyfold_migration::MigrationRegistry`.
//! - Parsing 1Password `.1pux`, `.csv`, and live `op` CLI JSON strictly in RAM.
//! - Detecting installed 1Password CLI (`op` / `op.exe`) and streaming items through stdout
//!   pipes without ever writing a plaintext export file to disk.
//! - Committing parsed items into `VaultController` with configurable deduplication
//!   (`skip` / `overwrite` / `keep_both`), plus explicit user-triggered post-import secure
//!   zero-overwrite shredding after reviewing the import report.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use keyfold_migration::merge;
use keyfold_migration::{
    MigratedExtraField, MigratedFieldSection, MigratedVaultItem, MigrationRegistry,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::models::{
    DevCredentialMeta, ExtraField, ExtraFieldType, FieldSection, LoginItem, PasskeyRecord,
    VaultColor, VaultIcon, VaultItemKind, VaultRecord,
};
use crate::vault::{ImportGuard, SaveItemInput, VaultController};

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpCliStatus {
    pub installed: bool,
    pub binary_path: Option<String>,
    pub version: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitMigratedItemInput {
    #[serde(default)]
    pub source_vault: String,
    pub item_kind: String,
    pub title: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub totp_secret: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub is_favorite: bool,
    #[serde(default)]
    pub dev_meta: DevCredentialMeta,
    #[serde(default)]
    pub sections: Vec<CommitSectionInput>,
    #[serde(default)]
    pub passkeys: Vec<PasskeyRecord>,
    #[serde(default)]
    pub source_had_passkeys: bool,
    #[serde(default)]
    pub has_damaged_credentials: bool,
    #[serde(default)]
    pub has_passkey_conflict: bool,
    #[serde(default)]
    pub rejected_passkey_checks: Vec<CommitRejectedPasskeyCheck>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitRejectedPasskeyCheck {
    pub rp_id: String,
    pub credential_id: String,
    pub key_digest: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitSectionInput {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub fields: Vec<CommitFieldInput>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitFieldInput {
    #[serde(rename = "type")]
    pub field_type: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub postal: String,
    #[serde(default)]
    pub is_primary_username: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationCommitReport {
    pub imported_count: usize,
    pub updated_count: usize,
    pub skipped_count: usize,
    pub failed_count: usize,
    pub created_vaults_count: usize,
    /// At least one write is durable but the visible vault may be stale.
    pub refresh_failed: bool,
    /// True when the committed preview came from a verified local file on disk and can now be
    /// shredded by an explicit user confirmation after reviewing this report.
    pub can_shred_source_file: bool,
    /// Per-commit opaque token required to confirm shredding this exact report's source file
    /// so a stale tab/report can never shred a newer commit's file (`F863`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shred_token: Option<String>,
    pub errors: Vec<String>,
    /// Why the commit stopped before the end of the batch, when it did and its session is
    /// still open. The counts then say what had been done by that point: items already
    /// stored stay stored, and everything not reached is counted as failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aborted: Option<String>,
}

/// Returns all registered providers (1Password active + Apple Passwords / Chrome / Bitwarden / KeePass reserved)
/// along with live 1Password CLI (`op`) availability.
pub fn providers_payload() -> Value {
    let reg = MigrationRegistry::default();
    let providers: Value = serde_json::from_str(&reg.providers_json_string())
        .unwrap_or_else(|_| Value::Array(Vec::new()));
    let op_cli = detect_1password_cli();
    json!({
        "providers": providers,
        "opCli": op_cli,
    })
}

/// Probes standard OS locations and `PATH` for the official 1Password CLI (`op` / `op.exe`).
pub fn detect_1password_cli() -> OpCliStatus {
    let mut candidates: Vec<PathBuf> = vec![PathBuf::from("op")];

    #[cfg(target_os = "windows")]
    {
        candidates.push(PathBuf::from("op.exe"));
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            candidates.push(
                PathBuf::from(&local)
                    .join("Microsoft")
                    .join("WinGet")
                    .join("Links")
                    .join("op.exe"),
            );
            candidates.push(PathBuf::from(&local).join("1PasswordCLI").join("op.exe"));
        }
        candidates.push(PathBuf::from(r"C:\Program Files\1Password CLI\op.exe"));
    }

    #[cfg(not(target_os = "windows"))]
    {
        candidates.push(PathBuf::from("/opt/homebrew/bin/op"));
        candidates.push(PathBuf::from("/usr/local/bin/op"));
        candidates.push(PathBuf::from("/usr/bin/op"));
    }

    for cand in candidates {
        if let Ok(out) = Command::new(&cand).arg("--version").output()
            && out.status.success()
        {
            let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !ver.is_empty() {
                return OpCliStatus {
                    installed: true,
                    binary_path: Some(cand.to_string_lossy().into_owned()),
                    version: Some(ver),
                };
            }
        }
    }

    OpCliStatus {
        installed: false,
        binary_path: None,
        version: None,
    }
}

/// Parses raw migration file bytes (`.1pux`, `.csv`, `.cxf`, or `op` JSON) via the shared Rust engine,
/// annotating duplicate matches against the currently unlocked vault.
pub fn preview_from_bytes(
    vault: &VaultController,
    provider_id: &str,
    filename: &str,
    bytes: &[u8],
) -> Result<Value, String> {
    preview_from_bytes_with_session(vault, provider_id, filename, bytes, None, None, None)
}

/// Session-bound preview parser used by desktop endpoints so lock/identity switch races
/// fail closed and post-import shredding is strictly bound to both the previewed local path
/// and its exact SHA-256 content digest.
pub fn preview_from_bytes_with_session(
    vault: &VaultController,
    provider_id: &str,
    filename: &str,
    bytes: &[u8],
    expected_session_epoch: Option<u64>,
    source_local_path: Option<String>,
    source_file_sha256: Option<[u8; 32]>,
) -> Result<Value, String> {
    preview_from_bytes_with_request(
        vault,
        provider_id,
        filename,
        bytes,
        expected_session_epoch,
        None,
        source_local_path,
        source_file_sha256,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn preview_from_bytes_with_request(
    vault: &VaultController,
    provider_id: &str,
    filename: &str,
    bytes: &[u8],
    expected_session_epoch: Option<u64>,
    expected_preview_seq: Option<u64>,
    source_local_path: Option<String>,
    source_file_sha256: Option<[u8; 32]>,
    source_file_identity: Option<keyfold_migration::ExportFileIdentity>,
) -> Result<Value, String> {
    let initial_epoch = vault.active_unlocked_session_epoch()?;
    if let Some(exp) = expected_session_epoch
        && exp != initial_epoch
    {
        return Err("会话已切换或重新锁定，请重新预览迁移文件".to_string());
    }
    let reg = MigrationRegistry::default();
    let preview = reg
        .parse_for_provider(provider_id, filename, bytes)
        .map_err(|e| format!("解析迁移文件失败：{e}"))?;

    annotate_preview_with_duplicates(
        vault,
        &preview.to_json_string(),
        &preview.items,
        initial_epoch,
        expected_preview_seq,
        source_local_path,
        source_file_sha256,
        source_file_identity,
    )
}

/// Streams items directly from 1Password 8 Desktop via `op` CLI (Touch ID / Windows Hello)
/// strictly in RAM — zero plaintext files are ever written to disk.
pub fn preview_from_1password_cli_live(vault: &VaultController) -> Result<Value, String> {
    let request = vault.begin_replacing_migration_preview(None, None, None, None)?;
    preview_from_1password_cli_for_request(vault, request)
}

pub(crate) fn preview_from_1password_cli_for_request(
    vault: &VaultController,
    request: crate::vault::MigrationPreviewRequest<'_>,
) -> Result<Value, String> {
    let (initial_epoch, req_seq) = (request.epoch, request.seq);
    let cli = detect_1password_cli();
    let Some(bin) = cli.binary_path else {
        return Err("未检测到 1Password CLI (op)，请安装 1Password CLI 或使用 .1pux / .csv 文件导入".to_string());
    };

    let list_out = Command::new(&bin)
        .args(["item", "list", "--format=json"])
        .output()
        .map_err(|e| format!("启动 1Password CLI 失败：{e}"))?;
    if !list_out.status.success() {
        let err = String::from_utf8_lossy(&list_out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            "1Password CLI 授权未完成，请确认已在 1Password 桌面端开启「与 1Password CLI 集成」".to_string()
        } else {
            format!("1Password CLI 读取失败：{err}")
        });
    }

    let listed: Vec<Value> = serde_json::from_slice(&list_out.stdout)
        .map_err(|e| format!("解析 1Password CLI 条目列表失败：{e}"))?;
    // Every `op item get` document goes to the core exactly as the CLI printed it, each
    // introduced by a record separator: reading it here first would already settle what a
    // repeated member means, and the core's strict reader would never see it.
    let mut documents: Vec<u8> = Vec::new();

    for entry in listed.iter().take(2000) {
        if vault.active_unlocked_session_epoch().ok() != Some(initial_epoch) {
            return Err("会话已切换或重新锁定，已取消 1Password CLI 预览".to_string());
        }
        let Some(id) = entry.get("id").and_then(Value::as_str) else {
            continue;
        };
        let get_out = Command::new(&bin)
            .args(["item", "get", id, "--format=json", "--reveal"])
            .output()
            .map_err(|e| format!("读取 1Password 条目 {id} 失败：{e}"))?;
        if get_out.status.success() {
            let record = keyfold_migration::providers::onepassword::op_cli_record(&get_out.stdout, documents.len())
                .map_err(|e| format!("解析迁移文件失败：{e}"))?;
            documents.extend(record);
        }
    }

    let combined = if documents.is_empty() { b"[]".to_vec() } else { documents };
    let reg = MigrationRegistry::default();
    let preview = reg
        .parse_for_provider("onepassword", "op-live.json", &combined)
        .map_err(|e| format!("解析迁移文件失败：{e}"))?;
    annotate_preview_with_duplicates(
        vault,
        &preview.to_json_string(),
        &preview.items,
        initial_epoch,
        Some(req_seq),
        None,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn annotate_preview_with_duplicates(
    vault: &VaultController,
    raw_preview_json: &str,
    items: &[MigratedVaultItem],
    initial_session_epoch: u64,
    expected_preview_seq: Option<u64>,
    source_local_path: Option<String>,
    source_file_sha256: Option<[u8; 32]>,
    source_file_identity: Option<keyfold_migration::ExportFileIdentity>,
) -> Result<Value, String> {
    let mut val: Value = serde_json::from_str(raw_preview_json)
        .map_err(|e| format!("编码迁移预览失败：{e}"))?;

    let snap = vault.snapshot()?;
    if !snap.is_unlocked || snap.session_epoch != initial_session_epoch {
        return Err("会话已切换或重新锁定，请重新预览迁移文件".to_string());
    }
    // Which incoming items the vault already holds is the core's call, on the same rules the
    // commit applies afterwards (including excluding unresolved sync-conflicted items, `F875`).
    let conflicted: BTreeSet<&str> = snap.conflicts.iter().map(|c| c.id.as_str()).collect();
    let existing: Vec<merge::LoginItem> = snap
        .items
        .iter()
        .filter(|i| !i.is_deleted && !i.is_archived)
        .map(|i| core_item(i, &conflicted))
        .collect();
    // Flags are computed when the file is parsed, before the user picks a vault mode, so an
    // identical item counts wherever it is stored.
    let dup_flags = merge::duplicate_flags(&existing, items, None);
    let dup_count = dup_flags.iter().filter(|d| **d).count();

    let vault_notes: BTreeMap<String, String> = val
        .get("summary")
        .and_then(|s| s.get("vaultNotes"))
        .and_then(Value::as_object)
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();

    // Store full parsed items (including Passkey PKCS#8 keys) strictly in server RAM bound to
    // the original unlocked session epoch; fail closed if locked or switched during parsing.
    let parsed_inputs: Vec<CommitMigratedItemInput> = val
        .get("items")
        .ok_or_else(|| "迁移预览缺少条目列表".to_string())
        .and_then(|v| {
            serde_json::from_value(v.clone()).map_err(|e| format!("解析预览条目失败：{e}"))
        })?;
    let (preview_id, session_epoch) = vault.store_migration_preview(
        parsed_inputs,
        vault_notes,
        initial_session_epoch,
        expected_preview_seq,
        source_local_path,
        source_file_sha256,
        source_file_identity,
    )?;
    if let Some(root_obj) = val.as_object_mut() {
        root_obj.insert("previewId".to_string(), Value::String(preview_id));
        root_obj.insert("sessionEpoch".to_string(), json!(session_epoch));
    }

    if let Some(summary) = val.get_mut("summary").and_then(Value::as_object_mut) {
        summary.insert("duplicateCount".to_string(), json!(dup_count));
        summary.remove("vaultNotes");
    }
    if let Some(arr) = val.get_mut("items").and_then(Value::as_array_mut) {
        for (idx, item_val) in arr.iter_mut().enumerate() {
            if let Some(obj) = item_val.as_object_mut() {
                let is_dup = dup_flags.get(idx).copied().unwrap_or(false);
                obj.insert("isDuplicate".to_string(), Value::Bool(is_dup));
                obj.remove("rejectedPasskeyChecks");
                if let Some(pks) = obj.get_mut("passkeys").and_then(Value::as_array_mut) {
                    for pk in pks {
                        if let Some(pk_obj) = pk.as_object_mut() {
                            pk_obj.remove("privateKeyPkcs8");
                            pk_obj.remove("hmacSecret");
                        }
                    }
                }
            }
        }
    }
    Ok(val)
}

/// Commits a server-side session-bound migration preview stored in `VaultController`, refusing
/// stale or cross-identity commits. Never shreds the source file automatically; instead records
/// the verified source path + SHA-256 digest on `VaultController` so the user may explicitly
/// confirm shredding after reviewing the import report.
///
/// The preview is used up by the attempt. A commit that stops early while its session is
/// still open therefore answers with its report and the reason in `aborted`, not with an
/// error, so the caller can show what was stored. Only a lost session is an error.
pub fn commit_stored_preview(
    vault: &VaultController,
    preview_id: &str,
    expected_session_epoch: Option<u64>,
    dedup_policy: &str,
    vault_mode: &str,
    target_vault_id: Option<&str>,
) -> Result<MigrationCommitReport, String> {
    commit_stored_preview_with_hook(
        vault,
        preview_id,
        expected_session_epoch,
        dedup_policy,
        vault_mode,
        target_vault_id,
        &mut |_| {},
    )
}

/// Test seam: `commit_stored_preview` with a callback that runs on the committing thread
/// before each incoming item, that is, between two store operations of the commit.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn commit_stored_preview_with_hook(
    vault: &VaultController,
    preview_id: &str,
    expected_session_epoch: Option<u64>,
    dedup_policy: &str,
    vault_mode: &str,
    target_vault_id: Option<&str>,
    between_items: &mut dyn FnMut(usize),
) -> Result<MigrationCommitReport, String> {
    // Claimed before the preview is taken: a commit refused as busy keeps its preview.
    let hold = vault.begin_import()?;
    let stored = vault.take_migration_preview(preview_id, expected_session_epoch)?;
    let mut report = commit_migrated_items_internal(
        vault,
        &hold,
        stored.items,
        dedup_policy,
        vault_mode,
        target_vault_id,
        &stored.vault_notes,
        Some(stored.session_epoch),
        between_items,
    )?;
    if report.aborted.is_none() && !report.refresh_failed
        && let (Some(path), Some(sha256), Some(identity)) = (
            stored.source_local_path,
            stored.source_file_sha256,
            stored.source_file_identity,
        )
    {
        report.shred_token = vault.record_committed_migration_source(
            stored.session_epoch,
            &stored.profile_id,
            path,
            sha256,
            Some(identity),
        );
        report.can_shred_source_file = report.shred_token.is_some();
    }
    Ok(report)
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn windows_open_handle_identity(
    file: &std::fs::File,
    _meta: &std::fs::Metadata,
) -> Option<keyfold_migration::ExportFileIdentity> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) };
    if ok == 0 {
        return None;
    }
    if info.dwVolumeSerialNumber == 0 && info.nFileIndexHigh == 0 && info.nFileIndexLow == 0 {
        return None;
    }
    Some(keyfold_migration::ExportFileIdentity {
        primary: u64::from(info.dwVolumeSerialNumber),
        secondary: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
    })
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn windows_mark_open_handle_deleted(
    file: &std::fs::File,
) -> Result<(), keyfold_migration::MigrationError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_DISPOSITION_FLAG_DELETE,
        FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX,
        FileDispositionInfo, FileDispositionInfoEx, GetFileInformationByHandle,
        SetFileInformationByHandle,
    };
    let handle = file.as_raw_handle() as HANDLE;
    // Re-verify through the open handle that it is still empty and has no extra hardlinks before
    // scheduling delete-on-close, without ever releasing the handle or re-resolving the path (`F1101`).
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(keyfold_migration::MigrationError::IoError(
            std::io::Error::last_os_error().to_string(),
        ));
    }
    if info.nNumberOfLinks > 1 || info.nFileSizeHigh != 0 || info.nFileSizeLow != 0 {
        return Err(keyfold_migration::MigrationError::SecureShredRefused(
            "source_file_replaced_before_unlink".to_string(),
        ));
    }
    let disp_ex = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    let ex_ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfoEx,
            (&raw const disp_ex).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if ex_ok != 0 {
        return Ok(());
    }
    let disp = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    let legacy_ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            (&raw const disp).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if legacy_ok != 0 {
        return Ok(());
    }
    Err(keyfold_migration::MigrationError::IoError(
        std::io::Error::last_os_error().to_string(),
    ))
}

/// Explicitly shreds the local source file of the most recently completed file-backed migration
/// in the active unlocked session, verifying its exact SHA-256 digest, regular-file identity,
/// and open-handle OS identity (`F851`) through a single open file handle before zero-overwriting
/// and unlinking.
pub fn shred_last_committed_source(
    vault: &VaultController,
    expected_session_epoch: Option<u64>,
    expected_shred_token: &str,
) -> Result<bool, String> {
    let src = vault.take_committed_migration_source(expected_session_epoch, expected_shred_token)?;
    #[cfg(windows)]
    let res = keyfold_migration::secure_shred_verified_export_file_with_delete(
        Path::new(&src.local_path),
        Some(&src.file_sha256),
        src.file_identity,
        MAX_MIGRATION_FILE_BYTES,
        windows_open_handle_identity,
        Some(windows_mark_open_handle_deleted),
    );
    #[cfg(not(windows))]
    let res = keyfold_migration::secure_shred_verified_export_file_with_identity(
        Path::new(&src.local_path),
        Some(&src.file_sha256),
        src.file_identity,
        MAX_MIGRATION_FILE_BYTES,
    );
    res.map_err(|e| format!("安全粉碎源文件失败：{e}"))?;
    Ok(true)
}

/// A direct commit takes its items from the caller, who still has them after an abort. For
/// it an abort stays what it has always been: an error.
fn abort_as_error(report: MigrationCommitReport) -> Result<MigrationCommitReport, String> {
    match report.aborted {
        Some(reason) => Err(reason),
        None => Ok(report),
    }
}

/// Encrypts and writes migrated items into the unlocked Keyfold vault with the chosen
/// deduplication policy (`skip`, `overwrite`, or `keep_both`) and vault allocation mode
/// (`preserve` to auto-recreate 1Password source vaults, or `single` to import into one vault).
pub fn commit_migrated_items(
    vault: &VaultController,
    items: Vec<CommitMigratedItemInput>,
    dedup_policy: &str,
    vault_mode: &str,
    target_vault_id: Option<&str>,
) -> Result<MigrationCommitReport, String> {
    let hold = vault.begin_import()?;
    vault.clear_last_committed_migration_source();
    let empty_vault_notes = BTreeMap::new();
    commit_migrated_items_internal(
        vault,
        &hold,
        items,
        dedup_policy,
        vault_mode,
        target_vault_id,
        &empty_vault_notes,
        None,
        &mut |_| {},
    )
    .and_then(abort_as_error)
}

#[allow(clippy::too_many_arguments)]
pub fn commit_migrated_items_with_guard(
    vault: &VaultController,
    items: Vec<CommitMigratedItemInput>,
    dedup_policy: &str,
    vault_mode: &str,
    target_vault_id: Option<&str>,
    expected_session_epoch: Option<u64>,
) -> Result<MigrationCommitReport, String> {
    if items.iter().any(|i| !i.passkeys.is_empty()) {
        return Err("包含通行密钥的迁移提交必须绑定服务端预览 previewId，禁止直接提交未验证凭据".to_string());
    }
    if let Some(exp) = expected_session_epoch {
        let cur = vault.current_session_epoch()?;
        if exp != cur {
            return Err("会话已切换或重新锁定，请重新预览迁移文件".to_string());
        }
    }
    let hold = vault.begin_import()?;
    vault.clear_last_committed_migration_source();
    let empty_vault_notes = BTreeMap::new();
    commit_migrated_items_internal(
        vault,
        &hold,
        items,
        dedup_policy,
        vault_mode,
        target_vault_id,
        &empty_vault_notes,
        expected_session_epoch,
        &mut |_| {},
    )
    .and_then(abort_as_error)
}

pub const MAX_MIGRATION_FILE_BYTES: usize = 32 * 1024 * 1024;

pub type VerifiedMigrationFile = (Vec<u8>, [u8; 32], Option<keyfold_migration::ExportFileIdentity>);

/// Reads a local migration export file with a strict upper bound (default 32 MiB) through ONE
/// open file handle and returns `(bytes, sha256, optional_identity)` (`F401`/`F851`).
pub fn read_bounded_verified_migration_file(
    path: &Path,
    max_bytes: usize,
) -> Result<VerifiedMigrationFile, String> {
    #[cfg(windows)]
    let res = keyfold_migration::read_verified_export_file_with(
        path,
        max_bytes,
        windows_open_handle_identity,
    );
    #[cfg(not(windows))]
    let res = keyfold_migration::read_verified_export_file(path, max_bytes);
    res.map_err(|err| match err {
        keyfold_migration::MigrationError::InputTooLarge => {
            let max_mib = (max_bytes / (1024 * 1024)).max(1);
            format!("迁移文件超过 {max_mib} MiB 安全上限，已中止读取")
        }
        keyfold_migration::MigrationError::SecureShredRefused(_) => {
            "迁移路径不是有效的常规文件".to_string()
        }
        other => format!("无法读取本地文件：{other}"),
    })
}

/// Reads a local migration export file with a strict upper bound (default 32 MiB) so oversized
/// archives fail cleanly BEFORE allocating full memory (`F401`).
pub fn read_bounded_migration_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    read_bounded_verified_migration_file(path, max_bytes).map(|(buf, _, _)| buf)
}

/// Runs the shared merge engine against this vault. Every decision is the core's; this
/// function only wires the vault in and translates the report.
///
/// `hold` is the caller's exclusive claim on the vault (`VaultController::begin_import`):
/// for as long as this runs, nothing but this thread writes to the vault and no sync run
/// touches it.
#[allow(clippy::too_many_arguments)]
fn commit_migrated_items_internal(
    vault: &VaultController,
    hold: &ImportGuard<'_>,
    items: Vec<CommitMigratedItemInput>,
    dedup_policy: &str,
    vault_mode: &str,
    target_vault_id: Option<&str>,
    vault_notes: &BTreeMap<String, String>,
    expected_session_epoch: Option<u64>,
    between_items: &mut dyn FnMut(usize),
) -> Result<MigrationCommitReport, String> {
    let incoming: Vec<MigratedVaultItem> = items.iter().map(core_incoming_item).collect();
    let opts = merge::CommitOptions {
        dedup_policy: dedup_policy.to_string(),
        vault_mode: vault_mode.to_string(),
        target_vault_id: target_vault_id.map(str::to_string),
        vault_notes: vault_notes.clone(),
        default_vault_name: "个人".to_string(),
        otp_field_label: "动态验证码".to_string(),
        default_item_title: "未命名条目".to_string(),
    };
    let mut store = VaultMergeStore {
        vault,
        hold,
        expected_session_epoch,
        epoch: None,
        fingerprint: 0,
        vaults_fingerprint: 0,
        known_generation: 0,
        between_items,
    };
    let outcome = merge::commit_migration(&mut store, &incoming, &opts);
    let aborted = match outcome.aborted {
        None => None,
        Some(err) => {
            let reason = err.message.clone();
            // What a commit did is told to the session it ran in and to no other: once that
            // session is gone (locked, identity switched) only the reason goes out.
            let session = store.epoch.or(expected_session_epoch);
            if session.is_none() || vault.active_unlocked_session_epoch().ok() != session {
                return Err(reason);
            }
            Some(reason)
        }
    };
    let report = outcome.report;
    Ok(MigrationCommitReport {
        imported_count: report.imported_count,
        updated_count: report.updated_count,
        skipped_count: report.skipped_count,
        failed_count: report.failed_count,
        created_vaults_count: report.created_vaults_count,
        refresh_failed: hold.refresh_failed(),
        can_shred_source_file: false,
        shred_token: None,
        // The core's own refusals stay as codes (`merge.passkey_conflict`,
        // `merge.damaged_source_item`); the desktop UI shows each in the user's language.
        errors: report.errors.clone(),
        aborted,
    })
}

/// Vault methods report a lost session as text. This is the one place that reads it.
fn store_error(message: String) -> merge::StoreError {
    let fatal = message.contains("会话已切换") || message.contains("锁定");
    merge::StoreError { fatal, message }
}

/// Returned from a write closure when the stored item is not the revision the core decided on.
const STALE_TARGET: &str = crate::vault::STALE_ITEM_REVISION;

/// One item's contribution to the vault fingerprint.
fn item_mark(id: &str, revision: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    id.hash(&mut h);
    revision.hash(&mut h);
    h.finish()
}

/// Order-independent digest of which item revisions are active. With `vaults_fingerprint`
/// it is how a commit notices a change it did not make. An import has the vault to itself,
/// so inside this process there is none; the check stays as a guard against anything that
/// reaches the vault another way.
fn items_fingerprint(items: &[LoginItem]) -> u64 {
    items
        .iter()
        .filter(|i| !i.is_deleted && !i.is_archived)
        .fold(0u64, |acc, i| acc.wrapping_add(item_mark(&i.id, &i.revision_id_base64)))
}

/// Order-independent digest of the vault list as the core uses it: which vaults exist, under
/// which names, and which one is the default. A rename or a new default leaves every item
/// revision as it was, so `items_fingerprint` alone would miss it.
fn vaults_fingerprint(vaults: &[VaultRecord]) -> u64 {
    use std::hash::{Hash, Hasher};
    vaults.iter().fold(0u64, |acc, v| {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        v.id.hash(&mut h);
        v.name.hash(&mut h);
        v.is_default.hash(&mut h);
        acc.wrapping_add(h.finish())
    })
}

fn core_passkey(pk: &PasskeyRecord) -> merge::PasskeyRecord {
    merge::PasskeyRecord {
        credential_id: pk.credential_id.clone(),
        rp_id: pk.rp_id.clone(),
        rp_name: pk.rp_name.clone(),
        user_handle: pk.user_handle.clone(),
        user_name: pk.user_name.clone(),
        user_display_name: pk.user_display_name.clone(),
        private_key_pkcs8: pk.private_key_pkcs8.clone(),
        cose_algorithm: pk.cose_algorithm,
        created_at_ms: pk.created_at_ms,
        last_used_at_ms: pk.last_used_at_ms,
        origin: pk.origin.clone(),
        hmac_secret: pk.hmac_secret.clone(),
    }
}

fn local_passkey(pk: &merge::PasskeyRecord) -> PasskeyRecord {
    PasskeyRecord {
        credential_id: pk.credential_id.clone(),
        rp_id: pk.rp_id.clone(),
        rp_name: pk.rp_name.clone(),
        user_handle: pk.user_handle.clone(),
        user_name: pk.user_name.clone(),
        user_display_name: pk.user_display_name.clone(),
        private_key_pkcs8: pk.private_key_pkcs8.clone(),
        cose_algorithm: pk.cose_algorithm,
        created_at_ms: pk.created_at_ms,
        last_used_at_ms: pk.last_used_at_ms,
        origin: pk.origin.clone(),
        hmac_secret: pk.hmac_secret.clone(),
    }
}

fn core_dev_meta(m: &DevCredentialMeta) -> merge::DevCredentialMeta {
    merge::DevCredentialMeta {
        provider: m.provider.clone(),
        endpoint: m.endpoint.clone(),
        env_prefix: m.env_prefix.clone(),
        expires_at: m.expires_at.clone(),
        scope: m.scope.clone(),
        host: m.host.clone(),
        port: m.port.clone(),
        ssh_private_key: m.ssh_private_key.clone(),
        ssh_public_key: m.ssh_public_key.clone(),
        jump_host: m.jump_host.clone(),
        db_engine: m.db_engine.clone(),
        database_name: m.database_name.clone(),
        ssl_mode: m.ssl_mode.clone(),
        note_format: m.note_format.clone(),
    }
}

fn local_dev_meta(m: &merge::DevCredentialMeta) -> DevCredentialMeta {
    DevCredentialMeta {
        provider: m.provider.clone(),
        endpoint: m.endpoint.clone(),
        env_prefix: m.env_prefix.clone(),
        expires_at: m.expires_at.clone(),
        scope: m.scope.clone(),
        host: m.host.clone(),
        port: m.port.clone(),
        ssh_private_key: m.ssh_private_key.clone(),
        ssh_public_key: m.ssh_public_key.clone(),
        jump_host: m.jump_host.clone(),
        db_engine: m.db_engine.clone(),
        database_name: m.database_name.clone(),
        ssl_mode: m.ssl_mode.clone(),
        note_format: m.note_format.clone(),
    }
}

fn local_field_type(t: merge::ExtraFieldType) -> ExtraFieldType {
    match t {
        merge::ExtraFieldType::Question => ExtraFieldType::Question,
        merge::ExtraFieldType::Password => ExtraFieldType::Password,
        merge::ExtraFieldType::Otp => ExtraFieldType::Otp,
        merge::ExtraFieldType::Text => ExtraFieldType::Text,
        merge::ExtraFieldType::Url => ExtraFieldType::Url,
        merge::ExtraFieldType::Email => ExtraFieldType::Email,
        merge::ExtraFieldType::Tel => ExtraFieldType::Tel,
        merge::ExtraFieldType::Address => ExtraFieldType::Address,
    }
}

pub(crate) fn core_field(f: &ExtraField) -> merge::ExtraField {
    merge::ExtraField {
        id: f.id.clone(),
        field_type: merge::ExtraFieldType::from_raw(f.field_type.as_str()),
        label: f.label.clone(),
        value: f.value.clone(),
        region: f.region.clone(),
        postal: f.postal.clone(),
    }
}

pub(crate) fn local_field(f: &merge::ExtraField) -> ExtraField {
    ExtraField {
        id: f.id.clone(),
        field_type: local_field_type(f.field_type),
        label: f.label.clone(),
        value: f.value.clone(),
        region: f.region.clone(),
        postal: f.postal.clone(),
    }
}

fn core_sections(sections: &[FieldSection]) -> Vec<merge::FieldSection> {
    sections
        .iter()
        .map(|s| merge::FieldSection {
            id: s.id.clone(),
            name: s.name.clone(),
            fields: s
                .fields
                .iter()
                .map(core_field)
                .collect(),
        })
        .collect()
}

fn local_sections(sections: &[merge::FieldSection]) -> Vec<FieldSection> {
    sections
        .iter()
        .map(|s| FieldSection {
            id: s.id.clone(),
            name: s.name.clone(),
            fields: s
                .fields
                .iter()
                .map(local_field)
                .collect(),
        })
        .collect()
}

fn local_item_kind(kind: merge::VaultItemKind) -> VaultItemKind {
    VaultItemKind::from_raw(Some(kind.as_str()))
}

fn core_item(li: &LoginItem, conflicted: &BTreeSet<&str>) -> merge::LoginItem {
    merge::LoginItem {
        id: li.id.clone(),
        vault_id: li.vault_id.clone(),
        item_kind: merge::VaultItemKind::from_raw(li.item_kind.as_str()),
        title: li.title.clone(),
        domains: li.domains.clone(),
        username: li.username.clone(),
        password: li.password.clone(),
        notes: li.notes.clone(),
        dev_meta: core_dev_meta(&li.dev_meta),
        is_favorite: li.is_favorite,
        sections: core_sections(&li.sections),
        passkeys: li.passkeys.iter().map(core_passkey).collect(),
        revision: li.revision_id_base64.clone(),
        in_conflict: conflicted.contains(li.id.as_str()) || li.head_revision_ids.len() > 1,
    }
}

fn core_vault(v: &VaultRecord) -> merge::VaultRecord {
    merge::VaultRecord {
        id: v.id.clone(),
        name: v.name.clone(),
        notes: v.notes.clone(),
        is_deleted: v.is_deleted,
        is_default: v.is_default,
        in_conflict: v.head_revision_ids.len() > 1,
    }
}

fn core_incoming_item(item: &CommitMigratedItemInput) -> MigratedVaultItem {
    let domains = if item.domains.is_empty() && !item.domain.trim().is_empty() {
        vec![item.domain.clone()]
    } else {
        item.domains.clone()
    };
    MigratedVaultItem {
        source_id: String::new(),
        source_vault: item.source_vault.clone(),
        source_category: String::new(),
        item_kind: item.item_kind.clone(),
        title: item.title.clone(),
        domains,
        username: item.username.clone(),
        password: item.password.clone(),
        totp_secret: item.totp_secret.clone(),
        notes: item.notes.clone(),
        is_favorite: item.is_favorite,
        dev_meta: core_dev_meta(&item.dev_meta),
        sections: item
            .sections
            .iter()
            .map(|s| MigratedFieldSection {
                name: s.name.clone(),
                fields: s
                    .fields
                    .iter()
                    .map(|f| MigratedExtraField {
                        field_type: f.field_type.clone(),
                        label: f.label.clone(),
                        value: f.value.clone(),
                        region: f.region.clone(),
                        postal: f.postal.clone(),
                        is_primary_username: f.is_primary_username,
                    })
                    .collect(),
            })
            .collect(),
        passkeys: item.passkeys.iter().map(core_passkey).collect(),
        source_had_passkeys: item.source_had_passkeys,
        has_damaged_credentials: item.has_damaged_credentials,
        has_passkey_conflict: item.has_passkey_conflict,
        rejected_passkey_checks: item.rejected_passkey_checks.iter().map(|check| {
            keyfold_migration::RejectedPasskeyCheck {
                rp_id: check.rp_id.clone(),
                credential_id: check.credential_id.clone(),
                key_digest: check.key_digest.clone(),
            }
        }).collect(),
    }
}

/// Lays the content the core decided on over the stored item, leaving every piece of
/// bookkeeping (ids, timestamps, revisions, signatures) to the vault.
fn apply_core_content(content: &merge::LoginItem, stored: &LoginItem) -> LoginItem {
    let mut next = stored.clone();
    next.title = content.title.clone();
    next.domains = content.domains.clone();
    next.username = content.username.clone();
    next.password = content.password.clone();
    next.notes = content.notes.clone();
    next.dev_meta = local_dev_meta(&content.dev_meta);
    next.is_favorite = content.is_favorite;
    next.sections = local_sections(&content.sections);
    next.passkeys = content.passkeys.iter().map(local_passkey).collect();
    next
}

/// The vault as the core merge engine uses it.
struct VaultMergeStore<'a> {
    vault: &'a VaultController,
    hold: &'a ImportGuard<'a>,
    expected_session_epoch: Option<u64>,
    /// Session this commit is bound to, fixed by the first read.
    epoch: Option<u64>,
    /// Digest of the active item revisions as this commit last read or wrote them.
    fingerprint: u64,
    /// Digest of the vault list as this commit last read it or left it.
    vaults_fingerprint: u64,
    /// In-memory vault content generation as of the last verified read or own write (`F845`).
    known_generation: u64,
    /// Test seam, see `commit_stored_preview_with_hook`.
    between_items: &'a mut dyn FnMut(usize),
}

impl VaultMergeStore<'_> {
    fn epoch(&self) -> Result<u64, merge::StoreError> {
        // A saved item or created vault has already been acknowledged. Never
        // do the next write (including a star) against an obsolete inventory.
        if self.hold.refresh_failed() {
            return Err(merge::StoreError::fatal(merge::ERR_STORE_UNREADABLE));
        }
        self.epoch
            .ok_or_else(|| merge::StoreError::fatal("请先解锁当前 Keyfold 身份后再执行迁移导入"))
    }

    fn saved(&mut self, replaced_revision: Option<(&str, &str)>, saved: &LoginItem) -> merge::LoginItem {
        if let Some((id, revision)) = replaced_revision {
            self.fingerprint = self.fingerprint.wrapping_sub(item_mark(id, revision));
        }
        self.fingerprint = self.fingerprint.wrapping_add(item_mark(&saved.id, &saved.revision_id_base64));
        // Advance `known_generation` only when exactly one in-memory state replacement
        // (our own write) occurred since the last verified generation; otherwise leave it behind
        // so the next `checkpoint` falls back to full `(items, vaults)` fingerprint verification.
        if let Ok(epoch) = self.epoch()
            && let Ok(cur_gen) = self.vault.content_generation_for_session(epoch)
            && cur_gen == self.known_generation.wrapping_add(1)
        {
            self.known_generation = cur_gen;
        }
        core_item(saved, &BTreeSet::new())
    }
}

impl merge::MergeStore for VaultMergeStore<'_> {
    fn load(&mut self) -> Result<merge::StoreState, merge::StoreError> {
        if self.hold.refresh_failed() {
            return Err(merge::StoreError::fatal(merge::ERR_STORE_UNREADABLE));
        }
        self.vault.refresh_from_disk_if_changed_strict().map_err(store_error)?;
        let snap = self.vault.snapshot().map_err(store_error)?;
        if !snap.is_unlocked {
            return Err(merge::StoreError::fatal("请先解锁当前 Keyfold 身份后再执行迁移导入"));
        }
        let epoch = *self
            .epoch
            .get_or_insert(self.expected_session_epoch.unwrap_or(snap.session_epoch));
        if snap.session_epoch != epoch {
            return Err(merge::StoreError::fatal("会话已切换或重新锁定，请重新预览迁移文件"));
        }
        let conflicted: BTreeSet<&str> = snap.conflicts.iter().map(|c| c.id.as_str()).collect();
        let set_aside = self.vault.set_aside_passkeys_for_session(epoch).map_err(store_error)?;
        self.fingerprint = items_fingerprint(&snap.items);
        self.vaults_fingerprint = vaults_fingerprint(&snap.vaults);
        self.known_generation = snap.content_generation;
        Ok(merge::StoreState {
            vaults: snap.vaults.iter().map(core_vault).collect(),
            default_vault_id: snap.default_vault_id.clone(),
            items: snap
                .items
                .iter()
                .filter(|i| !i.is_deleted && !i.is_archived)
                .map(|i| core_item(i, &conflicted))
                .collect(),
            set_aside_passkeys: set_aside.iter().map(core_passkey).collect(),
        })
    }

    fn checkpoint(&mut self, done: usize, _total: usize) -> Result<bool, merge::StoreError> {
        (self.between_items)(done);
        let epoch = self.epoch()?;
        let changed = self
            .vault
            .with_active_items_if_generation_changed_for_session(
                epoch,
                self.known_generation,
                |items, vaults| (items_fingerprint(items), vaults_fingerprint(vaults)),
            )
            .map_err(store_error)?;
        let Some((cur_gen, now)) = changed else {
            return Ok(false);
        };
        if now == (self.fingerprint, self.vaults_fingerprint) {
            self.known_generation = cur_gen;
            Ok(false)
        } else {
            Ok(true)
        }
    }

    fn create_vault(&mut self, req: &merge::CreateVaultRequest) -> Result<merge::VaultRecord, merge::StoreError> {
        let epoch = self.epoch()?;
        let icon = match req.icon_key {
            "work" => VaultIcon::Work,
            "server" => VaultIcon::Server,
            "house" => VaultIcon::House,
            "creditCard" => VaultIcon::CreditCard,
            "user" => VaultIcon::User,
            _ => VaultIcon::Folder,
        };
        let color = if req.mark_as_default {
            VaultColor::Indigo
        } else {
            VaultColor::ALL
                .get(req.palette_index % VaultColor::ALL.len())
                .copied()
                .unwrap_or_default()
        };
        let created = self
            .vault
            .create_vault_for_session(&req.name, icon, color, &req.notes, req.mark_as_default, Some(epoch))
            .map_err(store_error)?;
        // The new vault, and a default it may have replaced, are this commit's own doing.
        // Leave `known_generation` unchanged so the next checkpoint verifies once that no
        // foreign item arrived from disk during vault creation.
        self.vaults_fingerprint = self
            .vault
            .with_active_items_for_session(epoch, |_, vaults| vaults_fingerprint(vaults))
            .map_err(store_error)?;
        Ok(core_vault(&created))
    }

    fn save_item(&mut self, req: &merge::SaveRequest) -> Result<merge::SaveOutcome, merge::StoreError> {
        let epoch = self.epoch()?;
        let content = &req.item;
        let replaced = req.existing_id.as_deref().zip(req.expected_revision.as_deref());
        let result = match req.purpose {
            merge::SavePurpose::Create | merge::SavePurpose::Replace => {
                // A replacement names the revision it was decided on. Without one there is
                // nothing to hold the write to, so it is not attempted.
                if req.purpose == merge::SavePurpose::Replace
                    && (req.existing_id.is_none() || req.expected_revision.is_none())
                {
                    return Err(merge::StoreError::item(merge::ERR_TARGET_MISSING));
                }
                let kind = local_item_kind(content.item_kind);
                let input = SaveItemInput {
                    existing_id: req.existing_id.clone(),
                    vault_id: Some(content.vault_id.clone()),
                    item_kind: kind,
                    title: content.title.clone(),
                    domain: content.primary_domain().to_string(),
                    domains: Some(content.domains.clone()),
                    username: content.username.clone(),
                    password: content.password.clone(),
                    totp_secret: String::new(),
                    notes: content.notes.clone(),
                    dev_meta: local_dev_meta(&content.dev_meta),
                    sections: Some(local_sections(&content.sections)),
                };
                let passkeys = (kind == VaultItemKind::Login)
                    .then(|| content.passkeys.iter().map(local_passkey).collect());
                self.vault.save_item_with_passkeys_for_migration_session(
                    input,
                    passkeys,
                    Some(epoch),
                    req.allow_duplicate_username,
                    req.expected_revision.as_deref(),
                )
            }
            merge::SavePurpose::Overwrite => {
                let Some(item_id) = req.existing_id.as_deref() else {
                    return Err(merge::StoreError::item(merge::ERR_TARGET_MISSING));
                };
                let expected = req.expected_revision.as_deref();
                self.vault.update_item_atomically_for_session(
                    item_id,
                    Some(epoch),
                    req.allow_duplicate_username,
                    |stored: &LoginItem| {
                        if Some(stored.revision_id_base64.as_str()) != expected {
                            return Err(STALE_TARGET.to_string());
                        }
                        Ok(apply_core_content(content, stored))
                    },
                )
            }
        };
        match result {
            Ok(saved) => Ok(merge::SaveOutcome::Saved(Box::new(self.saved(replaced, &saved)))),
            Err(e) if e == STALE_TARGET => Ok(merge::SaveOutcome::Stale),
            Err(e) => Err(store_error(e)),
        }
    }

    fn set_favorite(&mut self, item_id: &str) -> Result<merge::LoginItem, merge::StoreError> {
        let epoch = self.epoch()?;
        let before = self
            .vault
            .active_item_by_id_for_session(item_id, epoch)
            .map_err(store_error)?
            .map(|i| i.revision_id_base64);
        let saved = self
            .vault
            .set_item_favorite_for_session(item_id, true, Some(epoch))
            .map_err(store_error)?;
        Ok(self.saved(before.as_deref().map(|rev| (item_id, rev)), &saved))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_keeps_conflict_flag_without_an_emitted_passkey() {
        let wire = json!([
            {"itemKind": "login", "title": "First", "hasPasskeyConflict": true,
             "rejectedPasskeyChecks": [{"rpId":"site.example","credentialId":"YQ","keyDigest":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]},
            {"itemKind": "login", "title": "Second"}
        ]);
        let items: Vec<CommitMigratedItemInput> = serde_json::from_value(wire).unwrap();
        let flags: Vec<_> = items.iter().map(|item| core_incoming_item(item).has_passkey_conflict).collect();
        assert_eq!(flags, [true, false]);
        assert_eq!(core_incoming_item(&items[0]).rejected_passkey_checks[0].credential_id, "YQ");
        assert!(core_incoming_item(&items[1]).rejected_passkey_checks.is_empty());
    }
}
