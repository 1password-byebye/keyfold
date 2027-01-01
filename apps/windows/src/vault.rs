//! Multi-identity thread-safe VaultController for Keyfold for Windows.
//!
//! Shares a single `Arc<VaultController>` across:
//! 1. The Indigo 21 Desktop UI server
//! 2. The LAN direct `KFS1` TCP sync & X-Wing HPKE pairing server
//! 3. The Windows Named Pipe / Unix Socket `KFNM1` Chrome Native Host encrypted bridge

pub mod backup;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Instant;

use base64ct::{Base64, Encoding};
use keyfold_crypto::{
    master_password,
    Argon2Params, DeviceId, KeyGeneration, RecordHeader, RecordKind, RecordParents, RevisionId,
    SealedRecord, SecretKey, TotpAlgorithm, VaultId, VaultRootKey, WrappedRootKey,
    compute_totp, fill_random, generate_passphrase, generate_random_password, session_lock,
};
use keyfold_migration::merge::{merge_compatible_hmac, prepare_single_otp_import};
use keyfold_sync::hub_join::Answer;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::lan_peer::{
    LanIdentity, LanPeerDelegate, LanPeerServerHandle, LanPeerTransport, PeerCheckpointReply,
    start_lan_peer_server,
};
use crate::models::{
    ChromeBridgeStatus, ChromeBrowserRegistration, ConflictBranch, CreatedIdentityReceipt,
    DevCredentialMeta, ExtraField, ExtraFieldType, FieldSection, HonestSyncState, IdentityGlyph,
    IdentityProfile, LoginItem, PairingOfferDTO, PairingSecretPayload, PasskeyRecord,
    PlatformGroup, SyncChannelKind, SyncRunSummary, SynologyHubConfig, TrustedPeer, VaultColor,
    VaultDeleteStrategy, VaultIcon, VaultItemKind, VaultRecord, bytes_to_hex, now_unix_ms,
    now_unix_secs,
};
use crate::pairing::{
    EphemeralPairingSession, compute_pairing_offer_fingerprint, seal_pairing_payload,
};
use crate::{device_unlock, platform_win};
use crate::storage::EncryptedVaultStorage;
use crate::sync::{
    BlindSyncResult, CheckpointOutcome, CiphertextTransport, MAX_LOCKED_OBJECT_COUNT,
    MAX_LOCKED_SPACE_BYTES, ObjectPage, ReconstructedVaultState, reconstruct_vault_state,
    reconstruct_vault_state_at,
    run_blind_sync_while_locked, run_sync, validate_blind_kfr1,
};
use crate::synology::{evaluate_network_safety, SynologyHubClient, SynologyNetworkSafety};

crate::models::redact_debug!(
    SaveItemInput, OtpImportResult, StoredMigrationPreview, CommittedMigrationSource, VaultSnapshot,
);

/// Lightweight public metadata for passkey discovery queries (`F323`), avoiding O(N^2)
/// full `LoginItem` deep cloning and keeping passwords / private keys out of query results.
#[derive(Clone, Debug)]
pub struct MatchedPasskeyCandidate {
    pub item_id: String,
    pub title: String,
    pub is_favorite: bool,
    pub credential_id: String,
    pub rp_id: String,
    pub user_name: String,
    pub user_display_name: String,
    pub user_handle: String,
    pub last_used_at_ms: i64,
}

/// Error text of anything refused because a migration import is being committed into the
/// vault. The desktop UI shows the `migrate.busy` text of the user's language in its place.
pub const IMPORT_BUSY: &str = "正在导入，请等导入完成后再操作";
pub const INVALID_SERVER_ADDRESS: &str = "editor.invalidServerAddress";
pub const INVALID_DATABASE_ADDRESS: &str = "editor.invalidDatabaseAddress";

/// How often a thread waiting at the import gate looks again without being woken. Locking
/// or switching identity ends an import's claim without notifying anyone.
const IMPORT_GATE_POLL: std::time::Duration = std::time::Duration::from_millis(100);

/// The import being committed into the vault: which thread runs it, in which session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ImportHold {
    owner: std::thread::ThreadId,
    session_epoch: u64,
}

/// One import's exclusive claim on the unlocked vault, given up when dropped: on return, on
/// error and while unwinding from a panic alike.
#[derive(Debug)]
pub(crate) struct ImportGuard<'a> {
    vault: &'a VaultController,
    hold: ImportHold,
}

impl ImportGuard<'_> {
    pub(crate) fn refresh_failed(&self) -> bool {
        let st = self.vault.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        st.current_import() == Some(self.hold) && st.import_refresh_failed
    }
}

impl Drop for ImportGuard<'_> {
    fn drop(&mut self) {
        // A poisoned lock must not leave the claim behind.
        let mut st = self.vault.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.import_hold == Some(self.hold) {
            st.import_hold = None;
        }
        drop(st);
        self.vault.import_gate.notify_all();
    }
}

/// Counts one sync run as under way from its start until its result is installed.
struct SyncRunGuard<'a>(&'a VaultController);

impl Drop for SyncRunGuard<'_> {
    fn drop(&mut self) {
        let mut st = self.0.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        st.sync_runs = st.sync_runs.saturating_sub(1);
        drop(st);
        self.0.import_gate.notify_all();
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveItemInput {
    pub existing_id: Option<String>,
    #[serde(default)]
    pub vault_id: Option<String>,
    #[serde(default)]
    pub item_kind: VaultItemKind,
    pub title: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub domains: Option<Vec<String>>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub totp_secret: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub dev_meta: DevCredentialMeta,
    #[serde(default)]
    pub sections: Option<Vec<FieldSection>>,
}

/// Transient input from either desktop editor, never stored with the item.
#[derive(Default)]
struct EditorFields<'a> {
    preserve_user: bool,
    preserve_password: bool,
    server_address: Option<&'a str>,
    database_address: Option<&'a str>,
}

impl DevCredentialMeta {
    pub(crate) fn database_fields(&self) -> keyfold_migration::DatabaseFields<&str> {
        keyfold_migration::DatabaseFields {
            host: &self.host,
            port: &self.port,
            db_engine: &self.db_engine,
            database_name: &self.database_name,
        }
    }

    fn apply_database_address(
        &mut self, editor: &keyfold_migration::EndpointEditor, address: &str, previous: Option<&Self>,
    ) -> Result<(String, String), String> {
        let parsed = editor.parse_database_address(
            previous.map(Self::database_fields).unwrap_or_default(),
            address, &self.db_engine, &self.ssl_mode,
        ).ok_or_else(|| INVALID_DATABASE_ADDRESS.to_string())?;
        let edited = parsed.fields;
        self.host = edited.host;
        self.port = edited.port;
        self.db_engine = edited.db_engine;
        self.database_name = edited.database_name;
        self.ssl_mode = parsed.ssl_mode;
        Ok((parsed.username, parsed.password))
    }
}

/// Shared wire format for a single code and each result of a batch.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LiveTotp {
    digits: String,
    formatted: String,
    period: u64,
    remaining_seconds: u64,
    remaining_ms: u64,
    expires_at_ms: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OtpImportResult {
    pub secret: String,
    pub issuer: Option<String>,
    pub account: Option<String>,
    pub period: u64,
    pub digits: u32,
    pub source: String,
    pub live_code: String,
    pub live_formatted: String,
    pub remaining_seconds: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultSnapshot {
    pub quick_unlock: device_unlock::Status,
    pub auto_lock_minutes: i32,
    pub auto_lock_choices: &'static [i32],
    pub profiles: Vec<IdentityProfile>,
    pub selected_profile_id: Option<String>,
    pub active_profile: Option<IdentityProfile>,
    pub honest_sync_state: HonestSyncState,
    pub backup: Option<backup::BackupStatus>,
    pub weak_password: bool,
    pub is_unlocked: bool,
    pub is_import_in_progress: bool,
    pub import_generation: u64,
    pub session_epoch: u64,
    /// A reloaded UI resumes after the most recent clipboard request.
    pub last_copy_sequence: u64,
    /// Stable UUID assigned by core to an item's protected primary username field (`F1141`).
    pub primary_protected_username_field_id: String,
    /// Monotonic in-memory content generation bumped whenever `items` or `vaults` is replaced
    /// (`F845`), allowing migration checkpoints to avoid O(N^2) re-hashing when nothing changed.
    pub content_generation: u64,
    pub is_syncing: bool,
    pub vaults: Vec<VaultRecord>,
    pub default_vault_id: Option<String>,
    pub items: Vec<LoginItem>,
    pub archived_items: Vec<LoginItem>,
    pub deleted_items: Vec<LoginItem>,
    pub conflicts: Vec<ConflictBranch>,
    pub sync_activity_log: Vec<String>,
    pub lan_listening_port: Option<u16>,
    pub active_pairing_offer: Option<PairingOfferDTO>,
    pub active_pairing_fingerprint: Option<String>,
    pub active_pairing_code: Option<String>,
    pub last_paired_notice: Option<String>,
    pub locked_sync_notice: Option<String>,
    pub device_name: String,
    pub vault_dir: String,
    pub chrome_bridge: ChromeBridgeStatus,
}

impl VaultSnapshot {
    /// Returns a WebView-safe snapshot with all Passkey private keys and HMAC secrets stripped.
    pub fn redacted_for_ui(&self) -> Self {
        let mut copy = self.clone();
        copy.items = self.items.iter().map(LoginItem::redacted_for_ui).collect();
        copy.archived_items = self.archived_items.iter().map(LoginItem::redacted_for_ui).collect();
        copy.deleted_items = self.deleted_items.iter().map(LoginItem::redacted_for_ui).collect();
        copy.conflicts = self.conflicts.iter().map(ConflictBranch::redacted_for_ui).collect();
        copy
    }
}

/// Server-side session-bound migration preview stored strictly in Rust RAM so Passkey
/// private keys never enter WebView JS and stale previews cannot cross lock/identity switch.
#[derive(Clone)]
pub struct StoredMigrationPreview {
    pub preview_id: String,
    selection_id: String,
    pub session_epoch: u64,
    pub profile_id: String,
    pub source_local_path: Option<String>,
    pub source_file_sha256: Option<[u8; 32]>,
    pub source_file_identity: Option<keyfold_migration::ExportFileIdentity>,
    pub vault_notes: BTreeMap<String, String>,
    pub items: Vec<crate::migration_bridge::CommitMigratedItemInput>,
}

/// The local migration source file from the most recent completed file-backed commit in the
/// active unlocked session, bound to its exact path, SHA-256 digest, OS file identity (`F851`),
/// session epoch, and profile. Cleared on lock, identity switch, new preview request, preview
/// clear, next commit, or manual shred.
#[derive(Clone)]
pub struct CommittedMigrationSource {
    pub shred_token: String,
    pub session_epoch: u64,
    pub profile_id: String,
    pub local_path: String,
    pub file_sha256: [u8; 32],
    pub file_identity: Option<keyfold_migration::ExportFileIdentity>,
}

/// Everything needed to install an identity after its root key was opened.
struct Recovered<'a> {
    display_name: &'a str,
    glyph: IdentityGlyph,
    secret_key: &'a SecretKey,
    wrap: &'a WrappedRootKey,
    wrap_bytes: &'a [u8],
    root_key: VaultRootKey,
    hub: Option<SynologyHubConfig>,
    /// Refuse records with gaps. A sync hub fills them in after this step.
    require_complete: bool,
    master_password: &'a str,
}

#[derive(Debug)]
struct VaultState {
    profiles: Vec<IdentityProfile>,
    selected_profile_id: Option<String>,
    active_root_key: Option<VaultRootKey>,
    password_verified_at: i64,
    /// The password typed for this session would not be accepted as a new one. Memory only.
    weak_password: bool,
    auto_lock_minutes: i32,
    /// The last thing the user did here, in a paired browser or through an approved command.
    last_active: Instant,
    /// Set by an idle lock until the open windows are told to clear themselves.
    idle_locked: bool,
    session_epoch: u64,
    last_copy_sequence: u64,
    content_generation: u64,
    next_preview_seq: u64,
    preview_requests: BTreeMap<u64, String>,
    preview_generations: BTreeMap<String, u64>,
    pending_migration_previews: Vec<StoredMigrationPreview>,
    last_committed_migration_source: Option<CommittedMigrationSource>,
    vaults: Vec<VaultRecord>,
    items: Vec<LoginItem>,
    archived_items: Vec<LoginItem>,
    deleted_items: Vec<LoginItem>,
    conflicts: Vec<ConflictBranch>,
    item_head_branches: BTreeMap<String, Vec<LoginItem>>,
    cached_heads_by_space: BTreeMap<String, Vec<String>>,
    sync_activity_log: Vec<String>,
    is_syncing: bool,
    /// Sync runs under way. An import starts only once there are none.
    sync_runs: usize,
    /// The import being committed. While it belongs to the current session the vault takes
    /// writes from its thread only; see `import_excludes_caller`.
    import_hold: Option<ImportHold>,
    // A sealed write succeeded but the inventory could not be rebuilt.
    // Only the owner of the current import can observe this flag.
    import_refresh_failed: bool,
    /// Lets a background window notice a whole import between status checks.
    import_generation: u64,
    lan_server: Option<LanPeerServerHandle>,
    active_pairing: Option<Arc<EphemeralPairingSession>>,
    last_paired_notice: Option<String>,
    locked_sync_notice: Option<String>,
    last_objects_digest: [u8; 32],
    browser_access: crate::browser_access::BrowserAccess,
    cli_access: crate::cli_access::CliAccess,
    share_session_with_browser: bool,
    active_chrome_connections: usize,
    last_chrome_sas: Option<String>,
}

impl VaultState {
    /// False once the idle period is over, even if the timer has not run yet, so that a late
    /// request cannot revive the session. An import keeps the vault open until it finishes.
    fn stay_unlocked(&mut self, active: bool) -> bool {
        let now = Instant::now();
        if self.current_import().is_none() {
            let idle = now.duration_since(self.last_active).as_secs();
            if session_lock::remaining(self.auto_lock_minutes, i64::try_from(idle).unwrap_or(i64::MAX)) == 0 {
                self.lock_session();
                self.idle_locked = true;
                return false;
            }
            if !active { return true; }
        }
        self.last_active = now;
        true
    }

    fn lock_session(&mut self) {
        self.browser_access.cancel();
        self.cli_access.invalidate_all();
        self.password_verified_at = 0;
        self.active_root_key = None; // Zeroized on drop by VaultRootKey!
        self.session_epoch = self.session_epoch.wrapping_add(1);
        self.reset_preview_session();
        self.vaults.clear();
        self.items.clear();
        self.archived_items.clear();
        self.deleted_items.clear();
        self.conflicts.clear();
        self.item_head_branches.clear();
        self.last_objects_digest = [0u8; 32];
    }

    fn preview_position(&mut self, preview_id: &str, expected_epoch: Option<u64>) -> Result<usize, String> {
        if self.active_root_key.is_none() {
            self.reset_preview_session();
            return Err("保险库已锁定，迁移预览已失效，请重新导入文件".to_string());
        }
        let cur_epoch = self.session_epoch;
        let cur_profile = self.selected_profile_id.as_deref().unwrap_or("");
        if let Some(exp) = expected_epoch
            && exp != cur_epoch
        {
            return Err("会话已切换或重新锁定，请重新预览迁移文件".to_string());
        }
        let Some(pos) = self.pending_migration_previews.iter().position(|p| {
            p.preview_id == preview_id
                && p.session_epoch == cur_epoch
                && p.profile_id == cur_profile
        }) else {
            return Err("迁移预览已失效或属于其他身份，请重新选择文件".to_string());
        };
        Ok(pos)
    }

    fn current_import(&self) -> Option<ImportHold> {
        self.import_hold.filter(|hold| hold.session_epoch == self.session_epoch)
    }

    fn reset_preview_session(&mut self) {
        self.preview_requests.clear();
        self.preview_generations.clear();
        self.pending_migration_previews.clear();
        self.last_committed_migration_source = None;
    }

    // Keep the last client sequence through cancellation, publication and consumption.
    // A delayed request must not retire a newer choice in the same window.
    fn advance_preview_selection(&mut self, id: &str, seq: Option<u64>) -> bool {
        if !id.is_empty() {
            if let Some(last) = self.preview_generations.get(id)
                && seq.is_none_or(|current| current <= *last)
            {
                return false;
            }
            if let Some(current) = seq {
                self.preview_generations.insert(id.to_owned(), current);
            }
            // Includes a result published by Rust but not yet delivered to the window.
            self.pending_migration_previews.retain(|p| p.selection_id != id);
        }
        self.preview_requests.retain(|_, owner| owner != id);
        true
    }
}

const AUTO_LOCK_FILE: &str = "auto-lock-minutes";

/// A paired browser asks the desktop to verify the user. The browser never sends a password.
pub(crate) struct BrowserUnlock {
    pub use_password: bool,
    pub quick: bool,
}
type ShowUnlock = dyn Fn(Option<BrowserUnlock>) -> Option<&'static str> + Send + Sync;
pub(crate) struct UnlockHost(pub Box<ShowUnlock>);

impl std::fmt::Debug for UnlockHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UnlockHost(..)")
    }
}

#[derive(Debug)]
pub struct VaultController {
    storage: EncryptedVaultStorage,
    device_name: String,
    ipc_endpoint: String,
    cli_ipc_endpoint: String,
    state: Mutex<VaultState>,
    /// Signalled when an import ends and when a sync run ends.
    import_gate: Condvar,
    unlock_host: OnceLock<UnlockHost>,
}

/// Owns one outstanding picker, file read or CLI request. Returning early
/// (including cancellation) retires only this request, never its successor.
pub(crate) struct MigrationPreviewRequest<'a> {
    vault: &'a VaultController,
    pub epoch: u64,
    pub seq: u64,
}

impl Drop for MigrationPreviewRequest<'_> {
    fn drop(&mut self) {
        if let Ok(mut st) = self.vault.state.lock() {
            st.preview_requests.remove(&self.seq);
        }
    }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct StoredRecord<'a, T> {
    schema_version: i64,
    min_writer_version: i64,
    #[serde(flatten)]
    value: &'a T,
}

fn stored_bytes<T: serde::Serialize>(value: &T) -> serde_json::Result<Vec<u8>> {
    let version = keyfold_migration::stored::VERSION;
    serde_json::to_vec(&StoredRecord { schema_version: version, min_writer_version: version, value })
}

impl VaultController {
    pub fn open(
        vault_dir: PathBuf,
        device_name_override: Option<String>,
        ipc_endpoint_override: Option<String>,
    ) -> Result<Arc<Self>, String> {
        let storage = EncryptedVaultStorage::open(vault_dir.clone())?;
        let profiles = storage.load_profiles()?;
        let selected = profiles.first().map(|p| p.id.clone());
        let ipc_endpoint = ipc_endpoint_override.unwrap_or_else(|| {
            keyfold_native_host::desktop_ipc::default_desktop_ipc_endpoint(&vault_dir)
        });
        let cli_ipc_endpoint =
            keyfold_native_host::desktop_ipc::default_cli_ipc_endpoint(&vault_dir);
        let device_name = device_name_override.unwrap_or_else(platform_win::default_device_name);
        let cli_access = crate::cli_access::CliAccess::load(&vault_dir);

        Ok(Arc::new(Self {
            storage,
            device_name,
            ipc_endpoint,
            cli_ipc_endpoint,
            state: Mutex::new(VaultState {
                profiles,
                selected_profile_id: selected,
                active_root_key: None,
                password_verified_at: 0,
                weak_password: false,
                auto_lock_minutes: session_lock::minutes(
                    std::fs::read_to_string(vault_dir.join(AUTO_LOCK_FILE)).ok()
                        .and_then(|saved| saved.trim().parse().ok()).unwrap_or(0)),
                last_active: Instant::now(),
                idle_locked: false,
                session_epoch: 1,
                last_copy_sequence: 0,
                content_generation: 0,
                next_preview_seq: 0,
                preview_requests: BTreeMap::new(),
                preview_generations: BTreeMap::new(),
                pending_migration_previews: Vec::new(),
                last_committed_migration_source: None,
                vaults: Vec::new(),
                items: Vec::new(),
                archived_items: Vec::new(),
                deleted_items: Vec::new(),
                conflicts: Vec::new(),
                item_head_branches: BTreeMap::new(),
                cached_heads_by_space: BTreeMap::new(),
                sync_activity_log: Vec::new(),
                is_syncing: false,
                sync_runs: 0,
                import_hold: None,
                import_refresh_failed: false,
                import_generation: 0,
                lan_server: None,
                active_pairing: None,
                last_paired_notice: None,
                locked_sync_notice: None,
                last_objects_digest: [0u8; 32],
                browser_access: Default::default(),
                cli_access,
                share_session_with_browser: !vault_dir.join("disable-browser-sharing").exists(),
                active_chrome_connections: 0,
                last_chrome_sas: None,
            }),
            import_gate: Condvar::new(),
            unlock_host: OnceLock::new(),
        }))
    }

    pub fn storage(&self) -> &EncryptedVaultStorage {
        &self.storage
    }

    pub fn ipc_endpoint(&self) -> &str {
        &self.ipc_endpoint
    }

    pub fn cli_ipc_endpoint(&self) -> &str {
        &self.cli_ipc_endpoint
    }

    pub fn is_unlocked(&self) -> bool {
        self.state
            .lock()
            .map(|s| s.active_root_key.is_some())
            .unwrap_or(false)
    }

    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    /// Validates a bare lowercase ASCII hostname (rejects non-ASCII homographs & Punycode).
    pub fn is_valid_exact_domain(domain: &str) -> bool {
        let d = domain.trim().to_ascii_lowercase();
        keyfold_migration::domain::validate_normalized_host(&d).is_ok()
    }

    /// Offline platform name suggestion using existing vault titles first, then built-in directory.
    pub fn suggest_platform_name(
        &self,
        raw_domains: &[String],
        vault_id: Option<&str>,
        locale: &str,
    ) -> Option<String> {
        let refs: Vec<&str> = raw_domains.iter().map(String::as_str).collect();
        let normalized = keyfold_migration::domain::extract_domains_lossy(&refs);
        if let Ok(st) = self.state.lock() {
            for host in &normalized {
                let existing = accounts_for_domain_locked(&st, host, vault_id);
                if let Some(first) = existing.first()
                    && !first.title.trim().is_empty()
                {
                    return Some(first.title.clone());
                }
                if vault_id.is_some() {
                    let any = accounts_for_domain_locked(&st, host, None);
                    if let Some(first) = any.first()
                        && !first.title.trim().is_empty()
                    {
                        return Some(first.title.clone());
                    }
                }
            }
        }
        let prefer_zh = locale.to_ascii_lowercase().starts_with("zh");
        let trad_zh = locale.eq_ignore_ascii_case("zh-hant")
            || locale.eq_ignore_ascii_case("zh-tw")
            || locale.eq_ignore_ascii_case("zh-hk");
        for host in &normalized {
            if let Some(name) =
                keyfold_migration::domain::suggest_platform_name(host, prefer_zh, trad_zh)
            {
                return Some(name);
            }
        }
        None
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, VaultState>, String> {
        self.state.lock().map_err(|_| "内部状态锁异常".to_string())
    }

    /// Starts a migration import. Until the returned guard is dropped, the vault of the
    /// current session takes writes from the calling thread only and no sync run touches it;
    /// reads go on as usual. Refused while another import is running. Sync runs already
    /// under way finish first, and none can start in the meantime.
    ///
    /// Locking or switching identity never waits for an import: it moves the session on,
    /// which ends this claim on the spot and fails the import's next step.
    pub(crate) fn begin_import(&self) -> Result<ImportGuard<'_>, String> {
        let mut st = self.lock_state()?;
        if st.current_import().is_some() {
            return Err(IMPORT_BUSY.to_string());
        }
        let hold = ImportHold {
            owner: std::thread::current().id(),
            session_epoch: st.session_epoch,
        };
        st.import_hold = Some(hold);
        st.import_refresh_failed = false;
        st.import_generation = st.import_generation.wrapping_add(1);
        let guard = ImportGuard { vault: self, hold };
        while st.sync_runs > 0 && st.session_epoch == hold.session_epoch {
            st = self
                .import_gate
                .wait_timeout(st, IMPORT_GATE_POLL)
                .map_err(|_| "内部状态锁异常".to_string())?
                .0;
        }
        drop(st);
        Ok(guard)
    }

    /// Holds a sync run back while an import is being committed, so that it starts as soon
    /// as the import ends instead of failing or landing in the middle of it.
    ///
    /// The caller prepared the run (peer, hub, credentials) for the session that was unlocked
    /// when it arrived. If that session has ended by the time the wait is over, the run is
    /// dropped: another identity may be unlocked by now, and its keys and records must never
    /// travel over a connection set up for the earlier one.
    fn wait_out_import<'a>(
        &'a self,
        mut st: std::sync::MutexGuard<'a, VaultState>,
    ) -> Result<std::sync::MutexGuard<'a, VaultState>, String> {
        let arrived_in = st.session_epoch;
        while import_excludes_caller(&st) {
            st = self
                .import_gate
                .wait_timeout(st, IMPORT_GATE_POLL)
                .map_err(|_| "内部状态锁异常".to_string())?
                .0;
        }
        if st.session_epoch != arrived_in {
            return Err("会话已切换或重新锁定，已取消这次同步".to_string());
        }
        Ok(st)
    }

    pub fn snapshot(&self) -> Result<VaultSnapshot, String> {
        self.refresh_from_disk_if_changed();
        let st = self.lock_state()?;
        let active = active_profile_from(&st).cloned();
        let honest = active
            .as_ref()
            .map(IdentityProfile::honest_sync_state)
            .unwrap_or(HonestSyncState::LocalOnly);
        let chrome_bridge = self.build_chrome_bridge_status(&st);

        let default_vault_id = st
            .vaults
            .iter()
            .find(|v| v.is_default)
            .or_else(|| st.vaults.first())
            .map(|v| v.id.clone());

        Ok(VaultSnapshot {
            quick_unlock: device_unlock::status(
                self.storage.root_dir(), active.as_ref().and_then(IdentityProfile::vault_id_bytes),
                st.active_root_key.is_some() && st.password_verified_at > 0,
            ),
            auto_lock_minutes: st.auto_lock_minutes,
            auto_lock_choices: &session_lock::MINUTES,
            profiles: st.profiles.clone(),
            selected_profile_id: st.selected_profile_id.clone(),
            active_profile: active,
            honest_sync_state: honest,
            backup: backup::status(&self.storage, &st),
            weak_password: st.active_root_key.is_some() && st.password_verified_at > 0 && st.weak_password,
            is_unlocked: st.active_root_key.is_some(),
            is_import_in_progress: st.current_import().is_some(),
            import_generation: st.import_generation,
            session_epoch: st.session_epoch,
            last_copy_sequence: st.last_copy_sequence,
            primary_protected_username_field_id:
                keyfold_migration::PRIMARY_PROTECTED_USERNAME_FIELD_ID.to_string(),
            content_generation: st.content_generation,
            is_syncing: st.is_syncing,
            vaults: st.vaults.clone(),
            default_vault_id,
            items: st.items.clone(),
            archived_items: st.archived_items.clone(),
            deleted_items: st.deleted_items.clone(),
            conflicts: st.conflicts.clone(),
            sync_activity_log: st.sync_activity_log.clone(),
            lan_listening_port: st.lan_server.as_ref().map(|s| s.port),
            active_pairing_offer: st.active_pairing.as_ref().map(|p| p.offer.clone()),
            active_pairing_fingerprint: st.active_pairing.as_ref().map(|p| p.fingerprint.clone()),
            active_pairing_code: st.active_pairing.as_ref().map(|p| p.code.clone()),
            last_paired_notice: st.last_paired_notice.clone(),
            locked_sync_notice: st.locked_sync_notice.clone(),
            device_name: self.device_name.clone(),
            vault_dir: self.storage.root_dir().to_string_lossy().to_string(),
            chrome_bridge,
        })
    }

    fn build_chrome_bridge_status(&self, st: &VaultState) -> ChromeBridgeStatus {
        ChromeBridgeStatus {
            share_session_with_browser: st.share_session_with_browser,
            ipc_endpoint: self.ipc_endpoint.clone(),
            ipc_transport: keyfold_native_host::desktop_ipc::ipc_transport_label().to_string(),
            active_connections: st.active_chrome_connections,
            last_sas_code: st.last_chrome_sas.clone(),
            native_host_binary: platform_win::resolve_native_host_binary(self.storage.root_dir())
                .to_string_lossy()
                .to_string(),
            manifest_path: platform_win::native_host_manifest_path(self.storage.root_dir())
                .to_string_lossy()
                .to_string(),
            browsers: platform_win::inspect_chrome_registrations(self.storage.root_dir()),
            platform: platform_win::platform_label().to_string(),
        }
    }

    pub fn set_share_session_with_browser(&self, enabled: bool) -> Result<ChromeBridgeStatus, String> {
        let mut st = self.lock_state()?;
        let flag = self.storage.root_dir().join("disable-browser-sharing");
        if !enabled {
            crate::storage::atomic_write(&flag, b"disabled")?;
            st.browser_access.cancel();
        } else if flag.exists() {
            std::fs::remove_file(flag).map_err(|e| e.to_string())?;
            #[cfg(windows)]
            if let Err(err) = crate::prepare_browser_connections(self.storage.root_dir()) {
                eprintln!("无法自动配置浏览器连接：{err}");
            }
        }
        st.share_session_with_browser = enabled;
        Ok(self.build_chrome_bridge_status(&st))
    }

    pub fn is_browser_session_sharing_enabled(&self) -> bool {
        self.state
            .lock()
            .map(|s| s.share_session_with_browser)
            .unwrap_or(false)
    }

    pub(crate) fn browser_status(&self) -> Result<serde_json::Value, String> {
        let st = self.lock_state()?;
        if st.active_root_key.is_none() { return Err("vault_locked".into()); }
        let vaults: Vec<serde_json::Value> = st
            .vaults
            .iter()
            .map(|v| {
                let count = st.items.iter().filter(|i| i.vault_id == v.id).count();
                serde_json::json!({
                    "id": v.id,
                    "name": v.name,
                    "icon": v.icon.as_str(),
                    "color": v.color.as_str(),
                    "isDefault": v.is_default,
                    "itemCount": count,
                })
            })
            .collect();
        let default_vault_id = st
            .vaults
            .iter()
            .find(|v| v.is_default)
            .or_else(|| st.vaults.first())
            .map(|v| v.id.clone())
            .unwrap_or_default();
        Ok(serde_json::json!({
            "locked": false, "activeIdentityId": st.selected_profile_id,
            "sessionToken": st.session_epoch.to_string(),
            "identityName": active_profile_from(&st).map(|p| &p.display_name),
            "itemCount": st.items.len(), "desktopBridge": true,
            "supportsEndpointAddressEdit": true,
            "desktopDeviceName": self.device_name,
            "autoLockMinutes": st.auto_lock_minutes,
            "defaultVaultId": default_vault_id,
            "vaults": vaults,
        }))
    }

    pub fn browser_connection_status(&self) -> Result<serde_json::Value, String> {
        let st = self.lock_state()?;
        Ok(serde_json::json!({
            "activeConnections": st.active_chrome_connections,
            "lastSasCode": st.last_chrome_sas,
            "locked": st.active_root_key.is_none(),
            "sessionEpoch": st.session_epoch,
            "isImportInProgress": st.current_import().is_some(),
            "importGeneration": st.import_generation,
            "contentGeneration": st.content_generation,
            "pending": st.browser_access.prompt(),
        }))
    }

    pub fn decide_browser(&self, request: &str, allow: bool) -> Result<(), String> {
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() || !st.share_session_with_browser {
            return Err("vault_locked".into());
        }
        st.browser_access.decide(self.storage.root_dir(), request, allow)
    }

    pub fn forget_browsers(&self) -> Result<(), String> {
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() { return Err("vault_locked".into()); }
        st.browser_access.forget(self.storage.root_dir())
    }

    pub(crate) fn connect_browser(&self, connection: &mut crate::browser_access::Connection,
        session: &keyfold_native_host::tunnel::TunnelSession, req: &serde_json::Value)
        -> Result<serde_json::Value, String> {
        let mut st = self.lock_state()?;
        if !st.share_session_with_browser { return Ok(serde_json::json!({"state":"disabled"})); }
        if st.active_root_key.is_none() || !st.stay_unlocked(false) {
            // A pairing must never start from here, and an unknown caller learns nothing else.
            let dir = self.storage.root_dir();
            if !st.browser_access.is_paired(dir, session, req) {
                return Ok(serde_json::json!({"state":"locked"}));
            }
            let password = match req["unlock"].as_str() {
                Some("device") => Some(false),
                Some("password") => Some(true),
                _ => None,
            };
            let quick = device_unlock::status(
                dir, active_profile_from(&st).and_then(IdentityProfile::vault_id_bytes), false);
            drop(st);
            let shown = self.unlock_host.get().and_then(|host| (host.0)(password.map(|use_password| {
                BrowserUnlock { use_password, quick: quick.supported && quick.remaining > 0 }
            })));
            return Ok(serde_json::json!({"state":"locked", "unlock":shown}));
        }
        st.browser_access.connect(self.storage.root_dir(), connection, session, req)
    }

    /// `active` marks something the user did. Polls and lookups must not extend the session.
    pub(crate) fn check_browser(
        &self, connection: &crate::browser_access::Connection, active: bool,
    ) -> Result<(), String> {
        let mut st = self.lock_state()?;
        if !st.share_session_with_browser || !st.browser_access.allows(connection) {
            return Err("approval_required".into());
        }
        if st.active_root_key.is_none() || !st.stay_unlocked(active) { return Err("vault_locked".into()); }
        Ok(())
    }

    // MARK: - Idle lock and unlock requests

    /// Shows verification for a paired browser. Without a request it only reports a visible prompt.
    pub(crate) fn set_unlock_host(&self, host: UnlockHost) {
        let _ = self.unlock_host.set(host);
    }

    /// Returns false when the vault is locked, including when this call found it idle for too long.
    pub(crate) fn stay_unlocked(&self, active: bool) -> bool {
        self.state.lock().is_ok_and(|mut st| st.active_root_key.is_some() && st.stay_unlocked(active))
    }

    /// True once after an idle lock, no matter which request or timer noticed it.
    pub(crate) fn take_idle_lock(&self) -> bool {
        self.state.lock().is_ok_and(|mut st| std::mem::take(&mut st.idle_locked))
    }

    #[cfg(test)]
    pub(crate) fn set_idle_secs(&self, secs: u64) {
        self.state.lock().unwrap().last_active = Instant::now().checked_sub(std::time::Duration::from_secs(secs)).unwrap();
    }

    #[cfg(test)]
    pub(crate) fn idle_secs(&self) -> u64 {
        self.state.lock().unwrap().last_active.elapsed().as_secs()
    }

    /// Stores a new version of an item to the byte, as it can arrive from another device.
    #[cfg(test)]
    pub(crate) fn store_as_is(&self, mut item: LoginItem) {
        let mut st = self.state.lock().unwrap();
        let previous = item.revision_id_bytes();
        let mut revision = [0u8; 32];
        fill_random(&mut revision).unwrap();
        item.revision_id_base64 = Base64::encode_string(&revision);
        self.persist_sealed_update_locked(&mut st, item, previous, None, true, None).unwrap();
    }

    pub(crate) fn set_auto_lock(&self, minutes: i32, epoch: u64) -> Result<i32, String> {
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() || st.session_epoch != epoch { return Err("extension.locked".into()); }
        if session_lock::minutes(minutes) != minutes { return Err("settings.failed".into()); }
        crate::storage::atomic_write(&self.storage.root_dir().join(AUTO_LOCK_FILE), minutes.to_string().as_bytes())
            .map_err(|_| "settings.failed")?;
        st.auto_lock_minutes = minutes;
        st.last_active = Instant::now();
        Ok(minutes)
    }

    pub(crate) fn disconnect_browser(&self, connection: &crate::browser_access::Connection) {
        if let Ok(mut st) = self.state.lock() {
            st.browser_access.disconnect(connection);
        }
    }

    // MARK: - CLI & Agent Bridge (`KFCLI1`)

    pub fn is_cli_enabled(&self) -> bool {
        self.state
            .lock()
            .map(|s| s.cli_access.settings.enabled)
            .unwrap_or(false)
    }

    pub fn cli_auth_window_secs(&self) -> u64 {
        self.state
            .lock()
            .map(|s| s.cli_access.settings.auth_window_secs)
            .unwrap_or(600)
    }

    pub fn cli_status(&self) -> Result<serde_json::Value, String> {
        let mut st = self.lock_state()?;
        let unlocked = st.active_root_key.is_some();
        let mut val = st.cli_access.status_json(&self.cli_ipc_endpoint, unlocked);
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "install".into(),
                platform_win::inspect_cli_install(self.storage.root_dir()),
            );
        }
        Ok(val)
    }

    pub fn install_cli(&self) -> Result<serde_json::Value, String> {
        platform_win::install_cli_binary(self.storage.root_dir())
    }

    pub fn update_cli_settings(
        &self,
        settings: crate::cli_access::CliSettings,
    ) -> Result<serde_json::Value, String> {
        let mut st = self.lock_state()?;
        if !settings.enabled || settings.restrict_vaults != st.cli_access.settings.restrict_vaults
            || settings.allowed_vault_ids != st.cli_access.settings.allowed_vault_ids
        {
            st.cli_access.invalidate_all();
        }
        settings.save(self.storage.root_dir())?;
        st.cli_access.settings = settings;
        let unlocked = st.active_root_key.is_some();
        Ok(st.cli_access.status_json(&self.cli_ipc_endpoint, unlocked))
    }

    pub fn verify_active_master_password(&self, master_password: &str) -> Result<(), String> {
        if master_password.is_empty() {
            return Err("主密码不能为空".to_string());
        }
        let profile = {
            let st = self.lock_state()?;
            active_profile_from(&st)
                .cloned()
                .ok_or_else(|| "未选择身份".to_string())?
        };
        let vid = profile
            .vault_id_bytes()
            .ok_or_else(|| "VaultId 无效".to_string())?;
        let space_id = profile.space_id();
        let sk = self.storage.load_secret_key(&vid)?;
        let existing_bytes = self.storage.load_wrapped_root_key(&space_id)?;
        let existing = WrappedRootKey::from_bytes(&existing_bytes)
            .map_err(|_| "解锁信息已损坏".to_string())?;
        let _rk = existing
            .open_with_password(master_password, &sk, VaultId(vid))
            .map_err(|_| "主密码验证失败".to_string())?;
        Ok(())
    }

    pub fn decide_cli_approval(
        &self,
        request_id: &str,
        allow: bool,
        master_password: Option<&str>,
        grant_window: bool,
        window_secs: Option<u64>,
        allow_plain_read: bool,
    ) -> Result<(), String> {
        if allow {
            let pw = master_password.unwrap_or("");
            if !self.is_unlocked() {
                self.unlock_selected_identity(None, pw)?;
            } else {
                self.verify_active_master_password(pw)?;
            }
        }
        let mut st = self.lock_state()?;
        st.cli_access.decide_pending(
            request_id,
            allow,
            grant_window,
            window_secs,
            allow_plain_read,
        )
    }

    pub fn revoke_cli_session(&self, session_id: &str) {
        if let Ok(mut st) = self.state.lock() {
            st.cli_access.revoke_session(session_id);
        }
    }

    pub fn revoke_all_cli_sessions(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.cli_access.invalidate_all();
        }
    }

    pub(crate) fn lookup_cli_lease(&self, token: &str) -> Option<crate::cli_access::ScopedAgentLease> {
        self.state.lock().ok()?.cli_access.lookup_lease(token)
    }

    pub(crate) fn increment_cli_lease_usage(&self, lease_id: &str) {
        if let Ok(mut st) = self.state.lock() {
            st.cli_access.increment_lease_usage(lease_id);
        }
    }

    pub(crate) fn effective_cli_scope(
        &self,
        lease: Option<&crate::cli_access::ScopedAgentLease>,
    ) -> crate::cli_access::CliScope {
        self.state
            .lock()
            .map(|st| st.cli_access.effective_scope(lease))
            .unwrap_or(crate::cli_access::CliScope {
                allowed_vault_ids: None,
                allowed_item_ids: None,
            })
    }

    pub(crate) fn should_prompt_cli_interactive(
        &self,
        tier: crate::cli_access::CliTier,
        op: &str,
    ) -> bool {
        self.state
            .lock()
            .map(|mut st| {
                let unlocked = st.active_root_key.is_some();
                st.cli_access.should_prompt_interactive(tier, op, unlocked)
            })
            .unwrap_or(true)
    }

    pub(crate) fn begin_cli_approval(
        &self,
        view: crate::cli_access::PendingPromptView,
    ) -> Result<std::sync::mpsc::Receiver<crate::cli_access::ApprovalOutcome>, &'static str> {
        let mut st = self.state.lock().map_err(|_| "lock_failed")?;
        st.cli_access.begin_approval(view)
    }

    pub(crate) fn cancel_cli_pending(&self, request_id: &str) {
        if let Ok(mut st) = self.state.lock() {
            st.cli_access.cancel_pending_by_id(request_id);
        }
    }

    pub(crate) fn grant_cli_interactive_window(&self, window_secs: u64, allow_plain_read: bool) {
        if let Ok(mut st) = self.state.lock() {
            st.cli_access
                .grant_interactive_window(window_secs, allow_plain_read);
        }
    }

    pub(crate) fn touch_cli_interactive(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.cli_access.touch_interactive();
        }
    }

    pub(crate) fn enforce_cli_rate_limit(
        &self,
        tier: crate::cli_access::CliTier,
        actor: &str,
        op: &str,
    ) -> Result<(), &'static str> {
        let mut st = self.state.lock().map_err(|_| "lock_failed")?;
        st.cli_access.enforce_rate_limit(tier, actor, op)
    }

    pub(crate) fn record_cli_audit(&self, actor: &str, op: &str, target: &str, outcome: &str) {
        if let Ok(mut st) = self.state.lock() {
            st.cli_access.append_audit(actor, op, target, outcome);
        }
    }

    pub(crate) fn cli_sessions_json(&self) -> Vec<serde_json::Value> {
        self.state
            .lock()
            .map(|mut st| st.cli_access.sessions_json())
            .unwrap_or_default()
    }

    pub(crate) fn create_cli_lease(
        &self,
        name: String,
        vault_ids: Option<std::collections::BTreeSet<String>>,
        item_ids: Option<std::collections::BTreeSet<String>>,
        capabilities: std::collections::BTreeSet<String>,
        allowed_commands: std::collections::BTreeSet<String>,
        ttl_secs: u64,
    ) -> Result<(String, crate::cli_access::ScopedAgentLease), String> {
        let mut st = self.lock_state()?;
        st.cli_access.create_lease(
            name,
            vault_ids,
            item_ids,
            capabilities,
            allowed_commands,
            ttl_secs,
        )
    }

    pub(crate) fn install_extension(
        &self,
        browser: crate::extension::Browser,
    ) -> Result<crate::extension::InstallResult, String> {
        if self.lock_state()?.active_root_key.is_none() {
            return Err("extension.locked".into());
        }
        crate::extension::install(self.storage.root_dir(), browser)
    }

    pub fn note_chrome_bridge_connected(&self, sas_code: &str) {
        if let Ok(mut st) = self.state.lock() {
            st.active_chrome_connections = st.active_chrome_connections.saturating_add(1);
            st.last_chrome_sas = Some(sas_code.to_string());
        }
    }

    pub fn note_chrome_bridge_disconnected(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.active_chrome_connections = st.active_chrome_connections.saturating_sub(1);
        }
    }

    pub fn register_chrome_host(
        &self,
        extension_id: &str,
        custom_binary: Option<PathBuf>,
    ) -> Result<Vec<ChromeBrowserRegistration>, String> {
        platform_win::register_chrome_native_host(
            self.storage.root_dir(),
            extension_id,
            custom_binary.as_deref(),
        )
    }

    pub fn unregister_chrome_host(&self) -> Result<Vec<ChromeBrowserRegistration>, String> {
        platform_win::unregister_chrome_native_host(self.storage.root_dir())
    }

    /// Hot-reloads items if standalone `keyfold-native-host` wrote new `.kfobj` objects on disk.
    pub fn refresh_from_disk_if_changed(&self) {
        let _ = self.refresh_from_disk_if_changed_strict();
    }

    /// Strict disk refresh for security-critical paths (passkey signing/mutation, CXF export,
    /// vault deletion): fails closed if disk objects changed and cannot be completely reconstructed
    /// (e.g. IO/auth error or `missing_parent_hex.is_some()`), ensuring stale/deleted passkeys are
    /// NEVER served or exported (`F359`/`F360`/`F363`).
    pub fn refresh_from_disk_if_changed_strict(&self) -> Result<(), String> {
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Ok(());
        }
        let Some(profile) = active_profile_from(&st).cloned() else {
            return Ok(());
        };
        let Some(vid) = profile.vault_id_bytes() else {
            return Err("VaultId 无效".to_string());
        };
        let space_id = profile.space_id();
        let digest = self.storage.objects_digest_strict(&space_id)?;
        if digest != st.last_objects_digest {
            let Some(ref rk) = st.active_root_key else {
                return Ok(());
            };
            let rec = reconstruct_vault_state(
                rk,
                &vid,
                profile.key_generation,
                &space_id,
                &self.storage,
            )?;
            if let Some(ref missing) = rec.missing_parent_hex {
                st.last_objects_digest = [0u8; 32];
                return Err(format!("shared_storage_incomplete:{missing}"));
            }
            // Verify that the reconstructed object set matches the exact disk directory snapshot
            // (`F378`), failing closed if objects vanished or changed concurrently during load.
            if rec.objects_digest != digest {
                st.last_objects_digest = [0u8; 32];
                return Err("shared_storage_changed_during_refresh".to_string());
            }
            st.last_objects_digest = rec.objects_digest;
            apply_reconstructed_state(&mut st, &space_id, rec, &self.storage);
        }
        Ok(())
    }

    // MARK: - Stage 1 & 2: Multi-Identity Lifecycle (Create / Unlock / Switch / Lock / Rotate)

    pub fn create_identity(
        &self,
        display_name: &str,
        glyph: IdentityGlyph,
        master_password: &str,
    ) -> Result<CreatedIdentityReceipt, String> {
        let trimmed = display_name.trim();
        if trimmed.is_empty() {
            return Err("请输入身份名称".to_string());
        }
        if master_password.is_empty() {
            return Err("请设置主密码".to_string());
        }
        master_password::check(master_password, trimmed)?;
        {
            let st = self.lock_state()?;
            if st.profiles.iter().any(|p| p.display_name == trimmed) {
                return Err("该身份名称已存在，请选择其他名称".to_string());
            }
        }

        let mut vault_id = [0u8; 16];
        let mut device_id = [0u8; 16];
        fill_random(&mut vault_id).map_err(|_| "随机数生成失败".to_string())?;
        fill_random(&mut device_id).map_err(|_| "随机数生成失败".to_string())?;
        let secret_key = SecretKey::generate().map_err(|_| "无法生成应急卡，请重试。".to_string())?;
        let root_key = VaultRootKey::generate().map_err(|_| "无法创建保险库，请重试。".to_string())?;
        let kit_str = secret_key.to_emergency_kit_string();
        let wrapped = WrappedRootKey::seal_with_password(
            &root_key,
            master_password,
            &secret_key,
            VaultId(vault_id),
            KeyGeneration::INITIAL,
            Argon2Params::RECOMMENDED,
        )
        .map_err(|e| format!("无法设置主密码（{e:?}）。"))?;
        let wrapped_bytes = wrapped
            .to_bytes()
            .map_err(|e| format!("无法保存解锁信息（{e:?}）。"))?;

        let mut discovery_key = [0u8; 32];
        fill_random(&mut discovery_key).map_err(|_| "随机数生成失败".to_string())?;
        let profile = IdentityProfile {
            id: Uuid::new_v4().to_string(),
            vault_id_base64: Base64::encode_string(&vault_id),
            display_name: trimmed.to_string(),
            glyph,
            key_generation: 1,
            local_device_id_base64: Base64::encode_string(&device_id),
            created_at_ms: now_unix_ms(),
            trusted_peers: Vec::new(),
            synology_hub: None,
            last_peer_verified_at_ms: None,
            last_peer_delivered_at_ms: None,
            pending_peer_count: 0,
            pending_hub_count: 0,
            has_conflict: false,
            conflict_item_title: None,
            missing_parent_hex: None,
            sync_while_locked: true,
            unverified_locked_object_count: 0,
            default_account_ids: BTreeMap::new(),
            lan_discovery_key: Some(Base64::encode_string(&discovery_key)),
            lan_links: BTreeMap::new(),
        };

        self.storage.save_secret_key(&vault_id, &secret_key)?;
        self.storage
            .save_wrapped_root_key(&profile.space_id(), &wrapped_bytes)?;

        let session_epoch = {
            let mut st = self.lock_state()?;
            st.profiles.push(profile.clone());
            self.storage.save_profiles(&st.profiles)?;
            st.browser_access.cancel();
            st.cli_access.invalidate_all();
            st.selected_profile_id = Some(profile.id.clone());
            st.active_root_key = Some(root_key);
            st.last_active = Instant::now();
            st.password_verified_at = device_unlock::now();
            st.weak_password = false;
            st.session_epoch = st.session_epoch.wrapping_add(1);
            st.reset_preview_session();
            st.vaults.clear();
            st.items.clear();
            st.archived_items.clear();
            st.deleted_items.clear();
            st.conflicts.clear();
            st.item_head_branches.clear();
            st.last_paired_notice = None;
            st.last_objects_digest = self
                .storage
                .objects_digest_strict(&profile.space_id())
                .unwrap_or([0u8; 32]);
            st.session_epoch
        };

        // Seed the account's default vault ("个人") as an encrypted KFR1 genesis record.
        let _ = self.create_vault("个人", VaultIcon::User, VaultColor::Indigo, "", true)?;

        let groups: Vec<String> = kit_str.split('-').skip(1).map(String::from).collect();
        Ok(CreatedIdentityReceipt {
            profile,
            session_epoch,
            emergency_kit_string: kit_str,
            emergency_kit_groups: groups,
        })
    }

    pub fn active_unlocked_session_epoch(&self) -> Result<u64, String> {
        let st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("请先解锁当前 Keyfold 身份".to_string());
        }
        Ok(st.session_epoch)
    }

    /// Lightweight single-item lookup bound to `expected_session_epoch` without refreshing disk
    /// or cloning the full vault (`F276`).
    pub fn active_item_by_id_for_session(
        &self,
        item_id: &str,
        expected_session_epoch: u64,
    ) -> Result<Option<LoginItem>, String> {
        let st = self.lock_state()?;
        if st.active_root_key.is_none() || st.session_epoch != expected_session_epoch {
            return Err("会话已切换或重新锁定，已中止剩余迁移写入".to_string());
        }
        Ok(st
            .items
            .iter()
            .find(|i| i.id == item_id && !i.is_deleted && !i.is_archived)
            .cloned())
    }

    /// Executes a read-only closure against the live `&[LoginItem]` and `&[VaultRecord]` slices
    /// under `VaultState`'s mutex while verifying the unlocked session epoch (`F324`). Eliminates
    /// O(N^2) full-vault deep cloning of passwords and private keys during smart passkey merge
    /// and ownership checks.
    pub fn with_active_items_for_session<R, F>(
        &self,
        expected_session_epoch: u64,
        f: F,
    ) -> Result<R, String>
    where
        F: FnOnce(&[LoginItem], &[VaultRecord]) -> R,
    {
        let st = self.lock_state()?;
        if st.active_root_key.is_none() || st.session_epoch != expected_session_epoch {
            return Err("会话已切换或重新锁定，已中止剩余迁移写入".to_string());
        }
        Ok(f(&st.items, &st.vaults))
    }

    /// Returns the current in-memory content generation for `expected_session_epoch` in O(1).
    pub fn content_generation_for_session(&self, expected_session_epoch: u64) -> Result<u64, String> {
        let st = self.lock_state()?;
        if st.active_root_key.is_none() || st.session_epoch != expected_session_epoch {
            return Err("会话已切换或重新锁定，已中止剩余迁移写入".to_string());
        }
        Ok(st.content_generation)
    }

    /// Runs `f(&st.items, &st.vaults)` ONLY when `st.content_generation != known_generation`
    /// (`F845`), returning `Ok(None)` in O(1) when neither items nor vaults have been replaced.
    pub fn with_active_items_if_generation_changed_for_session<R, F>(
        &self,
        expected_session_epoch: u64,
        known_generation: u64,
        f: F,
    ) -> Result<Option<(u64, R)>, String>
    where
        F: FnOnce(&[LoginItem], &[VaultRecord]) -> R,
    {
        let st = self.lock_state()?;
        if st.active_root_key.is_none() || st.session_epoch != expected_session_epoch {
            return Err("会话已切换或重新锁定，已中止剩余迁移写入".to_string());
        }
        if st.content_generation == known_generation {
            return Ok(None);
        }
        Ok(Some((st.content_generation, f(&st.items, &st.vaults))))
    }

    /// The passkeys of everything this identity holds outside its active items: archived
    /// items, items in the trash, and every version of an item whose concurrent versions are
    /// not resolved (resolving them joins the passkeys of all versions). An import is never
    /// written to any of them; the core reads them so that a passkey one of them holds is
    /// not stored a second time under another private key.
    pub fn set_aside_passkeys_for_session(&self, expected_session_epoch: u64) -> Result<Vec<PasskeyRecord>, String> {
        let st = self.lock_state()?;
        if st.active_root_key.is_none() || st.session_epoch != expected_session_epoch {
            return Err("会话已切换或重新锁定，已中止剩余迁移写入".to_string());
        }
        Ok(st
            .archived_items
            .iter()
            .chain(&st.deleted_items)
            .chain(st.item_head_branches.values().flatten())
            .chain(st.conflicts.iter().flat_map(|c| &c.branches))
            .filter(|item| !item.is_permanently_deleted)
            .flat_map(|item| item.passkeys.iter().cloned())
            .collect())
    }

    /// Lightweight active-Login lookup bound to `expected_session_epoch` for passkey ownership
    /// routing without cloning archived/deleted/conflict sets or touching disk (`F276`).
    pub fn active_login_items_for_session(
        &self,
        expected_session_epoch: u64,
    ) -> Result<Vec<LoginItem>, String> {
        let st = self.lock_state()?;
        if st.active_root_key.is_none() || st.session_epoch != expected_session_epoch {
            return Err("会话已切换或重新锁定，已中止剩余迁移写入".to_string());
        }
        Ok(st
            .items
            .iter()
            .filter(|i| i.item_kind == VaultItemKind::Login && !i.is_deleted && !i.is_archived)
            .cloned()
            .collect())
    }

    /// Claims a monotonic preview request sequence bound to the unlocked session so slower,
    /// superseded parse tasks can NEVER overwrite or FIFO-evict the latest preview (`F277`).
    pub fn begin_migration_preview_request(
        &self,
        expected_session_epoch: Option<u64>,
    ) -> Result<(u64, u64), String> {
        self.claim_preview_request(expected_session_epoch, None, None, None)
    }

    /// A new source replaces only the selection visible to this caller. Other
    /// independently held previews in the same session remain usable.
    pub(crate) fn begin_replacing_migration_preview(
        &self,
        expected_session_epoch: Option<u64>,
        replaces_preview_id: Option<&str>,
        selection_id: Option<&str>,
        selection_seq: Option<u64>,
    ) -> Result<MigrationPreviewRequest<'_>, String> {
        let (epoch, seq) = self.claim_preview_request(
            expected_session_epoch, replaces_preview_id, selection_id, selection_seq,
        )?;
        Ok(MigrationPreviewRequest { vault: self, epoch, seq })
    }

    fn claim_preview_request(
        &self,
        expected_session_epoch: Option<u64>,
        replaces_preview_id: Option<&str>,
        selection_id: Option<&str>,
        selection_seq: Option<u64>,
    ) -> Result<(u64, u64), String> {
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("请先解锁当前 Keyfold 身份后再预览迁移文件".to_string());
        }
        if let Some(exp) = expected_session_epoch
            && st.session_epoch != exp
        {
            return Err("会话已切换或重新锁定，请重新预览迁移文件".to_string());
        }
        // Tickets are unique across windows and sessions. Supersession applies
        // only within this selection. Older clients share the unnamed selection.
        let selection = selection_id.unwrap_or_default();
        if !st.advance_preview_selection(selection, selection_seq) {
            return Err("已有更新的迁移预览请求，已忽略过期预览".to_string());
        }
        let seq = st.next_preview_seq.wrapping_add(1);
        st.next_preview_seq = seq;
        st.preview_requests.insert(seq, selection.to_owned());
        if let Some(old) = replaces_preview_id {
            st.pending_migration_previews.retain(|p| p.preview_id != old);
        }
        // Revoke any previous completed import's manual-shred eligibility immediately as soon as
        // a new preview is initiated, even if reading or parsing the new file fails (`F849`).
        st.last_committed_migration_source = None;
        Ok((st.session_epoch, seq))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn store_migration_preview(
        &self,
        items: Vec<crate::migration_bridge::CommitMigratedItemInput>,
        vault_notes: BTreeMap<String, String>,
        expected_session_epoch: u64,
        expected_preview_seq: Option<u64>,
        source_local_path: Option<String>,
        source_file_sha256: Option<[u8; 32]>,
        source_file_identity: Option<keyfold_migration::ExportFileIdentity>,
    ) -> Result<(String, u64), String> {
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("请先解锁当前 Keyfold 身份后再预览迁移文件".to_string());
        }
        if st.session_epoch != expected_session_epoch {
            return Err("会话已切换或重新锁定，请重新预览迁移文件".to_string());
        }
        let selection_id = if let Some(req_seq) = expected_preview_seq {
            st.preview_requests.remove(&req_seq)
                .ok_or_else(|| "已有更新的迁移预览请求，已忽略过期预览".to_string())?
        } else {
            st.preview_requests.retain(|_, selection| !selection.is_empty());
            String::new()
        };
        let profile_id = st
            .selected_profile_id
            .clone()
            .ok_or_else(|| "未选择身份".to_string())?;
        let preview_id = Uuid::new_v4().to_string();
        let epoch = st.session_epoch;
        st.last_committed_migration_source = None;
        st.pending_migration_previews.push(StoredMigrationPreview {
            selection_id,
            preview_id: preview_id.clone(),
            session_epoch: epoch,
            profile_id,
            source_local_path,
            source_file_sha256,
            source_file_identity,
            vault_notes,
            items,
        });
        while st.pending_migration_previews.len() > 4 {
            st.pending_migration_previews.remove(0);
        }
        Ok((preview_id, epoch))
    }

    /// Obtain a read-only projection without consuming the preview or its source handle.
    pub(crate) fn read_migration_preview<T>(
        &self, preview_id: &str, epoch: u64, read: impl FnOnce(&StoredMigrationPreview) -> T,
    ) -> Result<T, String> {
        let mut st = self.lock_state()?;
        let pos = st.preview_position(preview_id, Some(epoch))?;
        st.pending_migration_previews.get(pos).map(read).ok_or_else(|| "迁移预览已失效".to_string())
    }

    pub fn take_migration_preview(
        &self,
        preview_id: &str,
        expected_epoch: Option<u64>,
    ) -> Result<StoredMigrationPreview, String> {
        let mut st = self.lock_state()?;
        let pos = st.preview_position(preview_id, expected_epoch)?;
        st.last_committed_migration_source = None;
        Ok(st.pending_migration_previews.remove(pos))
    }

    pub fn record_committed_migration_source(
        &self,
        expected_session_epoch: u64,
        profile_id: &str,
        local_path: String,
        file_sha256: [u8; 32],
        file_identity: Option<keyfold_migration::ExportFileIdentity>,
    ) -> Option<String> {
        let path_trimmed = local_path.trim();
        if path_trimmed.is_empty() {
            return None;
        }
        if let Ok(mut st) = self.state.lock()
            && st.active_root_key.is_some()
            && st.session_epoch == expected_session_epoch
            && st.selected_profile_id.as_deref() == Some(profile_id)
        {
            let shred_token = Uuid::new_v4().to_string();
            st.last_committed_migration_source = Some(CommittedMigrationSource {
                shred_token: shred_token.clone(),
                session_epoch: expected_session_epoch,
                profile_id: profile_id.to_string(),
                local_path: path_trimmed.to_string(),
                file_sha256,
                file_identity,
            });
            return Some(shred_token);
        }
        None
    }

    pub fn clear_last_committed_migration_source(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.last_committed_migration_source = None;
        }
    }

    pub fn take_committed_migration_source(
        &self,
        expected_session_epoch: Option<u64>,
        expected_shred_token: &str,
    ) -> Result<CommittedMigrationSource, String> {
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            st.last_committed_migration_source = None;
            return Err("保险库已锁定，无法粉碎源文件".to_string());
        }
        refuse_during_import(&st)?;
        let cur_epoch = st.session_epoch;
        if let Some(exp) = expected_session_epoch
            && exp != cur_epoch
        {
            return Err("会话已切换或重新锁定，无法粉碎源文件".to_string());
        }
        let token = expected_shred_token.trim();
        if token.is_empty() {
            return Err("缺少源文件粉碎确认凭证，请以最新导入结果为准".to_string());
        }
        let cur_profile = st.selected_profile_id.as_deref().unwrap_or("");
        let Some(src) = st.last_committed_migration_source.as_ref() else {
            return Err("没有可粉碎的本地导入源文件".to_string());
        };
        if src.session_epoch != cur_epoch || src.profile_id != cur_profile {
            st.last_committed_migration_source = None;
            return Err("没有可粉碎的本地导入源文件".to_string());
        }
        // Reject stale confirmations from another tab/report WITHOUT clearing a newer commit's
        // live shred handle (`F863`).
        if src.shred_token != token {
            return Err("源文件粉碎请求已过期，请以最新导入结果为准".to_string());
        }
        st.last_committed_migration_source
            .take()
            .ok_or_else(|| "没有可粉碎的本地导入源文件".to_string())
    }

    pub fn clear_migration_preview(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.reset_preview_session();
        }
    }

    pub fn remove_migration_preview(&self, preview_id: Option<&str>) {
        self.clear_preview_selection(preview_id, None, None, None);
    }

    pub(crate) fn clear_preview_selection(
        &self, preview_id: Option<&str>, selection_id: Option<&str>,
        selection_seq: Option<u64>, expected_epoch: Option<u64>,
    ) {
        if let Ok(mut st) = self.state.lock() {
            if expected_epoch.is_some_and(|epoch| epoch != st.session_epoch)
                || selection_id.is_some_and(|id| !st.advance_preview_selection(id, selection_seq))
            {
                return;
            }
            // Session-wide resets use clear_migration_preview().
            if let Some(pid) = preview_id.map(str::trim).filter(|s| !s.is_empty()) {
                st.pending_migration_previews.retain(|p| p.preview_id != pid);
            }
            st.last_committed_migration_source = None;
        }
    }

    pub fn current_session_epoch(&self) -> Result<u64, String> {
        let st = self.lock_state()?;
        Ok(st.session_epoch)
    }

    pub(crate) fn configure_device_unlock(
        &self, identity: &str, epoch: u64, enabled: bool, hours: i32,
    ) -> Result<(), String> {
        let dir = self.storage.root_dir();
        let (vid, space_id, envelope, policy, prior) = {
            let st = self.lock_state()?;
            let profile = active_profile_from(&st).ok_or(device_unlock::FAILED)?;
            if st.active_root_key.is_none() || profile.id != identity || st.session_epoch != epoch {
                return Err(device_unlock::FAILED.into());
            }
            let vid = profile.vault_id_bytes().ok_or(device_unlock::FAILED)?;
            if !enabled { return device_unlock::remove(dir, &vid); }
            let space_id = profile.space_id();
            let envelope = self.storage.load_wrapped_root_key(&space_id)?;
            let policy = keyfold_crypto::quick_unlock::Policy {
                mode: 3, hours, verified_at: st.password_verified_at,
            };
            if policy.remaining(device_unlock::now()) == 0 { return Err("quick.passwordFirst".into()); }
            (vid, space_id, envelope, policy, device_unlock::Record::read(dir, &vid))
        };
        let pending = device_unlock::Enrollment::begin()?;
        let st = self.lock_state()?;
        let root = st.active_root_key.as_ref().ok_or(device_unlock::FAILED)?;
        if st.session_epoch != epoch || st.selected_profile_id.as_deref() != Some(identity)
            || prior != device_unlock::Record::read(dir, &vid)
            || self.storage.load_wrapped_root_key(&space_id)? != envelope
        {
            return Err(device_unlock::FAILED.into());
        }
        let pair = keyfold_crypto::quick_unlock::enroll(
            policy, device_unlock::now(), root.as_bytes(), &envelope,
        ).ok_or(device_unlock::SETUP)?;
        pending.commit(dir, &vid, &pair)
    }

    pub(crate) fn unlock_with_device(&self, identity: &str, epoch: u64) -> Result<IdentityProfile, String> {
        self.unlock_identity(Some(identity), None, Some(epoch))
    }

    pub fn unlock_selected_identity(
        &self, identity_id: Option<&str>, master_password: &str,
    ) -> Result<IdentityProfile, String> {
        if master_password.is_empty() {
            return Err("请输入主密码".to_string());
        }
        self.unlock_identity(identity_id, Some(master_password), None)
    }

    fn unlock_identity(
        &self, identity_id: Option<&str>, password: Option<&str>, expected: Option<u64>,
    ) -> Result<IdentityProfile, String> {
        let (profile, epoch) = {
            let st = self.lock_state()?;
            if let Some(epoch) = expected
                && (epoch != st.session_epoch || st.active_root_key.is_some()
                    || st.selected_profile_id.as_deref() != identity_id)
            {
                return Err(device_unlock::FAILED.into());
            }
            let profile = match identity_id {
                Some(id) => st.profiles.iter().find(|p| p.id == id),
                None => active_profile_from(&st),
            }.cloned().ok_or_else(|| "未找到可解锁的身份".to_string())?;
            (profile, st.session_epoch)
        };
        let vid = profile.vault_id_bytes().ok_or_else(|| "身份 VaultId 损坏".to_string())?;
        let space_id = profile.space_id();
        let wrapped_bytes = self.storage.load_wrapped_root_key(&space_id)?;
        let wrapped = WrappedRootKey::from_bytes(&wrapped_bytes)
            .map_err(|_| "解锁信息已损坏，请使用备份和应急卡恢复。".to_string())?;
        let dir = self.storage.root_dir();
        let (root_key, record) = if let Some(pw) = password {
            let secret_key = self.storage.load_secret_key(&vid)?;
            let root = wrapped.open_with_password(pw, &secret_key, VaultId(vid))
                .map_err(|_| "无法解锁，请检查所选身份和主密码。".to_string())?;
            (root, None)
        } else {
            let record = device_unlock::Record::read(dir, &vid).ok_or(device_unlock::FAILED)?;
            (record.open(&wrapped_bytes)?, Some(record))
        };

        let reconstructed = reconstruct_vault_state(
            &root_key,
            &vid,
            wrapped.key_generation.get(),
            &space_id,
            &self.storage,
        )?;
        let digest = reconstructed.objects_digest;

        let mut st = self.lock_state()?;
        if st.session_epoch != epoch || self.storage.load_wrapped_root_key(&space_id)? != wrapped_bytes {
            return Err(device_unlock::FAILED.into());
        }
        if let Some(record) = record {
            if !record.valid() || device_unlock::Record::read(dir, &vid).as_ref() != Some(&record) {
                return Err(device_unlock::FAILED.into());
            }
            st.password_verified_at = 0;
        } else {
            st.password_verified_at = device_unlock::now();
            st.weak_password = password.is_some_and(|pw| master_password::check(pw, &profile.display_name).is_err());
            device_unlock::renew(dir, &vid, &root_key, &wrapped_bytes, st.password_verified_at);
        }
        st.browser_access.cancel();
        st.active_root_key = Some(root_key);
        st.last_active = Instant::now();
        st.session_epoch = st.session_epoch.wrapping_add(1);
        st.reset_preview_session();
        st.selected_profile_id = Some(profile.id.clone());
        st.last_objects_digest = digest;
        st.last_paired_notice = None;
        st.locked_sync_notice = None;
        if let Some(p) = active_profile_mut(&mut st) {
            p.unverified_locked_object_count = 0;
        }
        let expired = reconstructed.expired_deleted_items.clone();
        apply_reconstructed_state(&mut st, &space_id, reconstructed, &self.storage);
        if !expired.is_empty() {
            let _ = self.purge_expired_items_locked(&mut st, &profile, &expired, now_unix_ms());
        }
        Ok(active_profile_from(&st).cloned().unwrap_or(profile))
    }

    pub fn switch_identity(&self, profile_id: &str) -> Result<(), String> {
        let mut st = self.lock_state()?;
        if !st.profiles.iter().any(|p| p.id == profile_id) {
            return Err("未找到目标身份".to_string());
        }
        if st.selected_profile_id.as_deref() == Some(profile_id) && st.active_root_key.is_some() {
            return Ok(());
        }
        st.browser_access.cancel();
        st.cli_access.invalidate_all();
        // Strictly lock & zeroize root key and wipe all decrypted items in RAM!
        st.password_verified_at = 0;
        st.active_root_key = None;
        st.session_epoch = st.session_epoch.wrapping_add(1);
        st.reset_preview_session();
        st.vaults.clear();
        st.items.clear();
        st.archived_items.clear();
        st.deleted_items.clear();
        st.conflicts.clear();
        st.item_head_branches.clear();
        st.selected_profile_id = Some(profile_id.to_string());
        Ok(())
    }

    pub fn lock_current_session(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.lock_session();
        }
    }

    pub fn set_sync_while_locked(&self, enabled: bool) -> Result<IdentityProfile, String> {
        let mut st = self.lock_state()?;
        let Some(p) = active_profile_mut(&mut st) else {
            return Err("未选择身份".to_string());
        };
        p.sync_while_locked = enabled;
        let updated = p.clone();
        let all = st.profiles.clone();
        self.storage.save_profiles(&all)?;
        Ok(updated)
    }

    pub fn change_master_password(
        &self,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), String> {
        if new_password.is_empty() {
            return Err("新主密码不能为空".to_string());
        }
        let (profile, epoch) = {
            let st = self.lock_state()?;
            if st.active_root_key.is_none() {
                return Err("保险库已锁定，请先解锁".to_string());
            }
            (active_profile_from(&st).cloned().ok_or_else(|| "未选择身份".to_string())?, st.session_epoch)
        };
        master_password::check(new_password, &profile.display_name)?;
        let vid = profile
            .vault_id_bytes()
            .ok_or_else(|| "VaultId 无效".to_string())?;
        let space_id = profile.space_id();
        let sk = self.storage.load_secret_key(&vid)?;
        let existing_bytes = self.storage.load_wrapped_root_key(&space_id)?;
        let existing =
            WrappedRootKey::from_bytes(&existing_bytes).map_err(|_| "解锁信息已损坏，请使用备份和应急卡恢复。".to_string())?;
        let rk = existing
            .open_with_password(current_password, &sk, VaultId(vid))
            .map_err(|_| "当前主密码验证失败".to_string())?;

        let rewrapped = WrappedRootKey::seal_with_password(
            &rk,
            new_password,
            &sk,
            VaultId(vid),
            existing.key_generation,
            Argon2Params::RECOMMENDED,
        )
        .map_err(|_| "无法更新主密码，请重试。".to_string())?;
        let out_bytes = rewrapped
            .to_bytes()
            .map_err(|_| "无法保存新的解锁信息，请重试。".to_string())?;
        let mut st = self.lock_state()?;
        if st.session_epoch != epoch || st.active_root_key.is_none()
            || self.storage.load_wrapped_root_key(&space_id)? != existing_bytes
        {
            return Err(device_unlock::FAILED.into());
        }
        self.storage.rewrap(&space_id, &existing_bytes, &out_bytes)?;
        let _ = device_unlock::remove(self.storage.root_dir(), &vid);
        st.password_verified_at = device_unlock::now();
        st.weak_password = false;
        Ok(())
    }

    pub const EMERGENCY_KIT_NOTE_FORMAT: &'static str = "emergency-kit";

    pub fn load_emergency_kit(&self) -> Result<(String, Vec<String>), String> {
        let profile = {
            let st = self.lock_state()?;
            active_profile_from(&st)
                .cloned()
                .ok_or_else(|| "未选择身份".to_string())?
        };
        let vid = profile
            .vault_id_bytes()
            .ok_or_else(|| "VaultId 无效".to_string())?;
        let sk = self.storage.load_secret_key(&vid)?;
        let formatted = sk.to_emergency_kit_string();
        let groups: Vec<String> = formatted.split('-').skip(1).map(String::from).collect();
        Ok((formatted, groups))
    }

    pub fn has_emergency_kit_in_vault(&self) -> bool {
        let Ok(st) = self.lock_state() else { return false };
        if st.active_root_key.is_none() {
            return false;
        }
        let Some(profile) = active_profile_from(&st) else {
            return false;
        };
        let space_id = profile.space_id();
        st.items.iter().any(|it| {
            it.item_kind == VaultItemKind::SecureNote
                && it.dev_meta.note_format == Self::EMERGENCY_KIT_NOTE_FORMAT
                && it.primary_domain() == space_id
        })
    }

    /// Saves (or updates in-place) the active identity's offline Emergency Kit as an encrypted
    /// `SecureNote` in the default vault. Never stores the Master Password and is strictly
    /// isolated from browser autofill.
    #[allow(clippy::too_many_arguments)]
    pub fn save_emergency_kit_to_default_vault(
        &self,
        title: Option<&str>,
        section_name: Option<&str>,
        key_label: Option<&str>,
        space_label: Option<&str>,
        identity_label: Option<&str>,
        notes: Option<&str>,
    ) -> Result<LoginItem, String> {
        let (profile, existing_id, existing_vault_id) = {
            let st = self.lock_state()?;
            if st.active_root_key.is_none() {
                return Err("请先解锁身份".to_string());
            }
            let profile = active_profile_from(&st)
                .cloned()
                .ok_or_else(|| "未选择身份".to_string())?;
            let space_id = profile.space_id();
            let existing = st.items.iter().find(|it| {
                it.item_kind == VaultItemKind::SecureNote
                    && it.dev_meta.note_format == Self::EMERGENCY_KIT_NOTE_FORMAT
                    && it.primary_domain() == space_id
            });
            (
                profile,
                existing.map(|e| e.id.clone()),
                existing.map(|e| e.vault_id.clone()),
            )
        };

        let (kit_string, _) = self.load_emergency_kit()?;
        let space_id = profile.space_id();
        let resolved_title = title
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| format!("Keyfold 应急卡 · {}", profile.display_name));
        let resolved_section = section_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("离线应急卡")
            .to_string();
        let resolved_key_label = key_label
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("应急卡密钥（14 组）")
            .to_string();
        let resolved_space_label = space_label
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("同步空间 ID")
            .to_string();
        let resolved_id_label = identity_label
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("身份名称")
            .to_string();
        let resolved_notes = notes
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("此记录仅包含离线应急卡（256-bit Secret Key）与同步空间 ID，不包含主密码，也不会自动填入任何网页。库内副本仅用于已解锁时查看或重新导出 PDF，不能替代纸质或离线 U 盘等外部备份。")
            .to_string();

        let section = FieldSection {
            id: Uuid::new_v4().to_string(),
            name: resolved_section,
            fields: vec![
                ExtraField {
                    id: Uuid::new_v4().to_string(),
                    field_type: ExtraFieldType::Password,
                    label: resolved_key_label,
                    value: kit_string,
                    region: String::new(),
                    postal: String::new(),
                },
                ExtraField {
                    id: Uuid::new_v4().to_string(),
                    field_type: ExtraFieldType::Text,
                    label: resolved_space_label,
                    value: space_id.clone(),
                    region: String::new(),
                    postal: String::new(),
                },
                ExtraField {
                    id: Uuid::new_v4().to_string(),
                    field_type: ExtraFieldType::Text,
                    label: resolved_id_label,
                    value: profile.display_name.clone(),
                    region: String::new(),
                    postal: String::new(),
                },
            ],
        };

        let saved = self.save_item(SaveItemInput {
            vault_id: existing_vault_id,
            existing_id,
            item_kind: VaultItemKind::SecureNote,
            title: resolved_title,
            domain: space_id,
            domains: None,
            username: String::new(),
            password: String::new(),
            totp_secret: String::new(),
            notes: resolved_notes,
            dev_meta: DevCredentialMeta {
                note_format: Self::EMERGENCY_KIT_NOTE_FORMAT.to_string(),
                ..DevCredentialMeta::default()
            },
            sections: Some(vec![section]),
        })?;

        if !saved.is_favorite {
            let _ = self.toggle_platform_favorite(&saved.group_key());
        }
        let updated = self
            .snapshot()?
            .items
            .into_iter()
            .find(|i| i.id == saved.id)
            .unwrap_or(saved);
        Ok(updated)
    }

    // MARK: - Multi-Vault Management (1..N Vaults per Account)

    pub fn list_vaults(&self) -> Vec<VaultRecord> {
        self.refresh_from_disk_if_changed();
        self.state.lock().map(|s| s.vaults.clone()).unwrap_or_default()
    }

    pub fn create_vault(
        &self,
        name: &str,
        icon: VaultIcon,
        color: VaultColor,
        notes: &str,
        mark_as_default: bool,
    ) -> Result<VaultRecord, String> {
        self.create_vault_for_session(name, icon, color, notes, mark_as_default, None)
    }

    pub fn create_vault_for_session(
        &self,
        name: &str,
        icon: VaultIcon,
        color: VaultColor,
        notes: &str,
        mark_as_default: bool,
        expected_session_epoch: Option<u64>,
    ) -> Result<VaultRecord, String> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err("请填写保险库名称".to_string());
        }
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("保险库已锁定，请先解锁".to_string());
        }
        if let Some(exp) = expected_session_epoch
            && st.session_epoch != exp
        {
            return Err("会话已切换或重新锁定，已中止剩余迁移写入".to_string());
        }
        let trimmed_lower = keyfold_crypto::normalize_nfc_lowercase(trimmed);
        if st
            .vaults
            .iter()
            .any(|v| keyfold_crypto::normalize_nfc_lowercase(v.name.trim()) == trimmed_lower)
        {
            return Err("已存在同名保险库，请换一个名称".to_string());
        }
        let profile = active_profile_from(&st)
            .cloned()
            .ok_or_else(|| "未选择身份".to_string())?;
        let now = now_unix_ms();
        let should_be_default = mark_as_default || st.vaults.is_empty();
        let mut written = 0usize;

        if should_be_default {
            let old_defaults: Vec<VaultRecord> =
                st.vaults.iter().filter(|v| v.is_default).cloned().collect();
            for old_def in old_defaults {
                let mut rev = [0u8; 32];
                fill_random(&mut rev).map_err(|_| "随机数生成失败".to_string())?;
                let mut demoted = old_def.clone();
                demoted.is_default = false;
                demoted.updated_at_ms = now;
                demoted.revision_id_base64 = Base64::encode_string(&rev);
                demoted.author_device_name = self.device_name.clone();
                let parents = merge_parents_for_vault(&old_def);
                self.seal_and_write_vault_locked(&st, &profile, &demoted, parents)?;
                written += 1;
            }
        }

        let mut rev = [0u8; 32];
        fill_random(&mut rev).map_err(|_| "随机数生成失败".to_string())?;
        let mut created = VaultRecord {
            record_type: "vault".to_string(),
            id: Uuid::new_v4().to_string(),
            name: trimmed.to_string(),
            icon,
            color,
            notes: notes.trim().to_string(),
            is_default: should_be_default,
            is_deleted: false,
            created_at_ms: now,
            updated_at_ms: now,
            revision_id_base64: Base64::encode_string(&rev),
            object_id_hex: String::new(),
            author_device_name: self.device_name.clone(),
            key_generation: profile.key_generation,
            head_revision_ids: vec![rev],
        };
        let oid = self.seal_and_write_vault_locked(&st, &profile, &created, RecordParents::Genesis)?;
        created.object_id_hex = oid;
        written += 1;

        self.refresh_state_locked(&mut st, &profile, written)?;
        Ok(st
            .vaults
            .iter()
            .find(|v| v.id == created.id)
            .cloned()
            .unwrap_or(created))
    }

    pub fn update_vault(
        &self,
        vault_id: &str,
        name: &str,
        icon: VaultIcon,
        color: VaultColor,
        notes: &str,
        is_default: Option<bool>,
    ) -> Result<VaultRecord, String> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err("请填写保险库名称".to_string());
        }
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("保险库已锁定，请先解锁".to_string());
        }
        let existing = st
            .vaults
            .iter()
            .find(|v| v.id == vault_id)
            .cloned()
            .ok_or_else(|| "未找到目标保险库".to_string())?;
        if st
            .vaults
            .iter()
            .any(|v| v.id != vault_id && v.name.eq_ignore_ascii_case(trimmed))
        {
            return Err("已存在同名保险库，请换一个名称".to_string());
        }
        let profile = active_profile_from(&st)
            .cloned()
            .ok_or_else(|| "未选择身份".to_string())?;
        let now = now_unix_ms();
        let next_default = is_default.unwrap_or(existing.is_default);
        let mut written = 0usize;

        if next_default && !existing.is_default {
            let old_defaults: Vec<VaultRecord> = st
                .vaults
                .iter()
                .filter(|v| v.id != vault_id && v.is_default)
                .cloned()
                .collect();
            for old_def in old_defaults {
                let mut rev = [0u8; 32];
                fill_random(&mut rev).map_err(|_| "随机数生成失败".to_string())?;
                let mut demoted = old_def.clone();
                demoted.is_default = false;
                demoted.updated_at_ms = now;
                demoted.revision_id_base64 = Base64::encode_string(&rev);
                demoted.author_device_name = self.device_name.clone();
                let parents = merge_parents_for_vault(&old_def);
                self.seal_and_write_vault_locked(&st, &profile, &demoted, parents)?;
                written += 1;
            }
        }

        let mut rev = [0u8; 32];
        fill_random(&mut rev).map_err(|_| "随机数生成失败".to_string())?;
        let mut updated = existing.clone();
        updated.name = trimmed.to_string();
        updated.icon = icon;
        updated.color = color;
        updated.notes = notes.trim().to_string();
        updated.is_default = next_default || (existing.is_default && st.vaults.len() == 1);
        updated.updated_at_ms = now;
        updated.revision_id_base64 = Base64::encode_string(&rev);
        updated.author_device_name = self.device_name.clone();
        let parents = merge_parents_for_vault(&existing);
        let oid = self.seal_and_write_vault_locked(&st, &profile, &updated, parents)?;
        updated.object_id_hex = oid;
        written += 1;

        self.refresh_state_locked(&mut st, &profile, written)?;
        Ok(st
            .vaults
            .iter()
            .find(|v| v.id == updated.id)
            .cloned()
            .unwrap_or(updated))
    }

    pub fn delete_vault(&self, vault_id: &str, strategy: VaultDeleteStrategy) -> Result<(), String> {
        self.refresh_from_disk_if_changed_strict()?;
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("保险库已锁定，请先解锁".to_string());
        }
        let target = st
            .vaults
            .iter()
            .find(|v| v.id == vault_id)
            .cloned()
            .ok_or_else(|| "未找到目标保险库".to_string())?;
        if st.vaults.len() <= 1 {
            return Err("至少需要保留一个保险库，无法删除最后一个".to_string());
        }
        let profile = active_profile_from(&st)
            .cloned()
            .ok_or_else(|| "未选择身份".to_string())?;
        let now = now_unix_ms();
        let vault_items: Vec<LoginItem> = st
            .items
            .iter()
            .chain(st.archived_items.iter())
            .filter(|i| i.vault_id == vault_id)
            .cloned()
            .collect();
        let mut written = 0usize;
        let mut promoted_id: Option<String> = None;

        match strategy {
            VaultDeleteStrategy::MoveItems(dest_id) => {
                if dest_id == vault_id || !st.vaults.iter().any(|v| v.id == dest_id) {
                    return Err("请选择有效的目标保险库".to_string());
                }
                promoted_id = Some(dest_id.clone());
                for item in vault_items {
                    let parents = merge_parents_for_item(&item);
                    let mut rev = [0u8; 32];
                    fill_random(&mut rev).map_err(|_| "随机数生成失败".to_string())?;
                    let mut moved = item;
                    union_conflict_passkeys_for_merge_locked(&st, &mut moved, &parents);
                    moved.vault_id = dest_id.clone();
                    moved.updated_at_ms = now;
                    moved.revision_id_base64 = Base64::encode_string(&rev);
                    moved.author_device_name = self.device_name.clone();
                    self.seal_and_write_item_locked(&st, &profile, &moved, parents)?;
                    written += 1;
                }
            }
            VaultDeleteStrategy::DeleteItems => {
                for item in vault_items {
                    let parents = merge_parents_for_item(&item);
                    let mut rev = [0u8; 32];
                    fill_random(&mut rev).map_err(|_| "随机数生成失败".to_string())?;
                    let mut tombstone = item;
                    union_conflict_passkeys_for_merge_locked(&st, &mut tombstone, &parents);
                    tombstone.is_deleted = true;
                    tombstone.deleted_at_ms = Some(now);
                    tombstone.is_permanently_deleted = false;
                    tombstone.is_archived = false;
                    tombstone.archived_at_ms = None;
                    tombstone.updated_at_ms = now;
                    tombstone.revision_id_base64 = Base64::encode_string(&rev);
                    tombstone.author_device_name = self.device_name.clone();
                    self.seal_and_write_item_locked(&st, &profile, &tombstone, parents)?;
                    written += 1;
                }
            }
        }

        if target.is_default {
            let promote = promoted_id
                .as_deref()
                .and_then(|pid| st.vaults.iter().find(|v| v.id == pid))
                .or_else(|| st.vaults.iter().find(|v| v.id != vault_id))
                .cloned();
            if let Some(p_vault) = promote
                && !p_vault.is_default
            {
                let mut rev = [0u8; 32];
                fill_random(&mut rev).map_err(|_| "随机数生成失败".to_string())?;
                let mut promoted = p_vault.clone();
                promoted.is_default = true;
                promoted.updated_at_ms = now;
                promoted.revision_id_base64 = Base64::encode_string(&rev);
                promoted.author_device_name = self.device_name.clone();
                let parents = merge_parents_for_vault(&p_vault);
                self.seal_and_write_vault_locked(&st, &profile, &promoted, parents)?;
                written += 1;
            }
        }

        let mut rev = [0u8; 32];
        fill_random(&mut rev).map_err(|_| "随机数生成失败".to_string())?;
        let mut deleted = target.clone();
        deleted.is_deleted = true;
        deleted.is_default = false;
        deleted.updated_at_ms = now;
        deleted.revision_id_base64 = Base64::encode_string(&rev);
        deleted.author_device_name = self.device_name.clone();
        let parents = merge_parents_for_vault(&target);
        self.seal_and_write_vault_locked(&st, &profile, &deleted, parents)?;
        written += 1;

        self.refresh_state_locked(&mut st, &profile, written)
    }

    pub fn move_item(&self, item_id: &str, target_vault_id: &str) -> Result<LoginItem, String> {
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("保险库已锁定，请先解锁".to_string());
        }
        if !st.vaults.iter().any(|v| v.id == target_vault_id) {
            return Err("请选择有效的目标保险库".to_string());
        }
        let old = st
            .items
            .iter()
            .find(|i| i.id == item_id)
            .cloned()
            .ok_or_else(|| "未找到目标条目".to_string())?;
        if old.vault_id == target_vault_id {
            return Ok(old);
        }
        let profile = active_profile_from(&st)
            .cloned()
            .ok_or_else(|| "未选择身份".to_string())?;
        let prev = old.revision_id_bytes();
        let mut rev = [0u8; 32];
        fill_random(&mut rev).map_err(|_| "随机数生成失败".to_string())?;
        let mut moved = old;
        moved.vault_id = target_vault_id.to_string();
        moved.updated_at_ms = now_unix_ms();
        moved.revision_id_base64 = Base64::encode_string(&rev);
        moved.author_device_name = self.device_name.clone();
        let parents = prev
            .map(|p| RecordParents::Edit(RevisionId(p)))
            .unwrap_or(RecordParents::Genesis);
        let oid = self.seal_and_write_item_locked(&st, &profile, &moved, parents)?;
        moved.object_id_hex = oid;
        self.refresh_state_locked(&mut st, &profile, 1)?;
        Ok(st
            .items
            .iter()
            .find(|i| i.id == moved.id)
            .cloned()
            .unwrap_or(moved))
    }

    pub fn archive_item(&self, item_id: &str) -> Result<LoginItem, String> {
        self.archive_item_at(item_id, now_unix_ms())
    }

    pub fn archive_item_at(&self, item_id: &str, now: u64) -> Result<LoginItem, String> {
        self.archive_version_at(item_id, None, now)
    }

    /// `seen` is the version that the user agreed to archive. No other one is touched.
    pub(crate) fn archive_version_at(
        &self, item_id: &str, seen: Option<&LoginItem>, now: u64,
    ) -> Result<LoginItem, String> {
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("保险库已锁定，请先解锁".to_string());
        }
        let old = find_version(&st.items, item_id, seen)?.ok_or_else(|| "未找到目标条目".to_string())?;
        let profile = active_profile_from(&st)
            .cloned()
            .ok_or_else(|| "未选择身份".to_string())?;
        let parents = merge_parents_for_item(&old);
        let mut rev = [0u8; 32];
        fill_random(&mut rev).map_err(|_| "随机数生成失败".to_string())?;
        let mut archived = old;
        union_conflict_passkeys_for_merge_locked(&st, &mut archived, &parents);
        archived.is_archived = true;
        archived.archived_at_ms = Some(now);
        archived.is_deleted = false;
        archived.deleted_at_ms = None;
        archived.is_permanently_deleted = false;
        archived.updated_at_ms = now;
        archived.revision_id_base64 = Base64::encode_string(&rev);
        archived.author_device_name = self.device_name.clone();
        let oid = self.seal_and_write_item_locked(&st, &profile, &archived, parents)?;
        archived.object_id_hex = oid;
        self.refresh_state_locked(&mut st, &profile, 1)?;
        Ok(st
            .archived_items
            .iter()
            .find(|i| i.id == archived.id)
            .cloned()
            .unwrap_or(archived))
    }

    pub fn unarchive_item(&self, item_id: &str) -> Result<LoginItem, String> {
        self.unarchive_item_at(item_id, now_unix_ms())
    }

    pub fn unarchive_item_at(&self, item_id: &str, now: u64) -> Result<LoginItem, String> {
        self.unarchive_version_at(item_id, None, now)
    }

    /// `seen` is the version that the user agreed to restore. No other one is touched.
    pub(crate) fn unarchive_version_at(
        &self, item_id: &str, seen: Option<&LoginItem>, now: u64,
    ) -> Result<LoginItem, String> {
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("保险库已锁定，请先解锁".to_string());
        }
        let old = find_version(&st.archived_items, item_id, seen)?.ok_or_else(|| "未找到目标存档条目".to_string())?;
        let profile = active_profile_from(&st)
            .cloned()
            .ok_or_else(|| "未选择身份".to_string())?;
        let target_vault_id = if st.vaults.iter().any(|v| v.id == old.vault_id) {
            old.vault_id.clone()
        } else {
            st.vaults
                .iter()
                .find(|v| v.is_default)
                .or_else(|| st.vaults.first())
                .map(|v| v.id.clone())
                .unwrap_or_else(|| old.vault_id.clone())
        };
        let parents = merge_parents_for_item(&old);
        let mut rev = [0u8; 32];
        fill_random(&mut rev).map_err(|_| "随机数生成失败".to_string())?;
        let mut restored = old;
        union_conflict_passkeys_for_merge_locked(&st, &mut restored, &parents);
        restored.vault_id = target_vault_id;
        restored.is_archived = false;
        restored.archived_at_ms = None;
        restored.is_deleted = false;
        restored.deleted_at_ms = None;
        restored.is_permanently_deleted = false;
        restored.updated_at_ms = now;
        restored.last_used_at_ms = now;
        restored.revision_id_base64 = Base64::encode_string(&rev);
        restored.author_device_name = self.device_name.clone();
        let oid = self.seal_and_write_item_locked(&st, &profile, &restored, parents)?;
        restored.object_id_hex = oid;
        self.refresh_state_locked(&mut st, &profile, 1)?;
        Ok(st
            .items
            .iter()
            .find(|i| i.id == restored.id)
            .cloned()
            .unwrap_or(restored))
    }

    pub fn delete_item(&self, item_id: &str) -> Result<(), String> {
        self.delete_item_at(item_id, now_unix_ms())
    }

    pub fn delete_item_at(&self, item_id: &str, now: u64) -> Result<(), String> {
        self.delete_version_at(item_id, None, now)
    }

    /// `seen` is the version that the user agreed to delete. No other one is touched.
    pub(crate) fn delete_version_at(
        &self, item_id: &str, seen: Option<&LoginItem>, now: u64,
    ) -> Result<(), String> {
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("保险库已锁定，请先解锁".to_string());
        }
        let Some(old) = find_version(st.items.iter().chain(&st.archived_items), item_id, seen)? else {
            return Ok(());
        };
        let profile = active_profile_from(&st)
            .cloned()
            .ok_or_else(|| "未选择身份".to_string())?;
        let parents = merge_parents_for_item(&old);
        let mut rev = [0u8; 32];
        fill_random(&mut rev).map_err(|_| "随机数生成失败".to_string())?;
        let mut tombstone = old;
        union_conflict_passkeys_for_merge_locked(&st, &mut tombstone, &parents);
        tombstone.is_deleted = true;
        tombstone.deleted_at_ms = Some(now);
        tombstone.is_permanently_deleted = false;
        tombstone.is_archived = false;
        tombstone.archived_at_ms = None;
        tombstone.updated_at_ms = now;
        tombstone.revision_id_base64 = Base64::encode_string(&rev);
        tombstone.author_device_name = self.device_name.clone();
        self.seal_and_write_item_locked(&st, &profile, &tombstone, parents)?;
        self.refresh_state_locked(&mut st, &profile, 1)
    }

    pub fn restore_deleted_item(&self, item_id: &str) -> Result<LoginItem, String> {
        self.restore_deleted_item_at(item_id, now_unix_ms())
    }

    pub fn restore_deleted_item_at(&self, item_id: &str, now: u64) -> Result<LoginItem, String> {
        self.restore_deleted_version_at(item_id, None, now)
    }

    /// `seen` is the version that the user agreed to restore. No other one with content is touched.
    pub(crate) fn restore_deleted_version_at(
        &self, item_id: &str, seen: Option<&LoginItem>, now: u64,
    ) -> Result<LoginItem, String> {
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("保险库已锁定，请先解锁".to_string());
        }
        let mut old = find_version(&st.deleted_items, item_id, seen)?.ok_or_else(|| "未找到最近删除中的条目".to_string())?;
        if seen.is_some() {
            // A deleted item is not listed as a conflict, so whoever agreed to this version does not
            // know of another one. It stays, and the app asks which one to keep. A version that was
            // deleted for good is empty and leaves nothing to choose.
            let with_content = st.item_head_branches.get(item_id).into_iter().flatten();
            let with_content: Vec<_> = with_content.filter_map(LoginItem::revision_id_bytes).collect();
            old.head_revision_ids.retain(|head| !with_content.contains(head));
        }
        let profile = active_profile_from(&st)
            .cloned()
            .ok_or_else(|| "未选择身份".to_string())?;
        let target_vault_id = if st.vaults.iter().any(|v| v.id == old.vault_id) {
            old.vault_id.clone()
        } else {
            st.vaults
                .iter()
                .find(|v| v.is_default)
                .or_else(|| st.vaults.first())
                .map(|v| v.id.clone())
                .unwrap_or_else(|| old.vault_id.clone())
        };
        let parents = merge_parents_for_item(&old);
        let mut rev = [0u8; 32];
        fill_random(&mut rev).map_err(|_| "随机数生成失败".to_string())?;
        let mut restored = old;
        union_conflict_passkeys_for_merge_locked(&st, &mut restored, &parents);
        restored.vault_id = target_vault_id;
        restored.is_deleted = false;
        restored.deleted_at_ms = None;
        restored.is_permanently_deleted = false;
        restored.is_archived = false;
        restored.archived_at_ms = None;
        restored.updated_at_ms = now;
        restored.last_used_at_ms = now;
        restored.revision_id_base64 = Base64::encode_string(&rev);
        restored.author_device_name = self.device_name.clone();
        let oid = self.seal_and_write_item_locked(&st, &profile, &restored, parents)?;
        restored.object_id_hex = oid;
        self.refresh_state_locked(&mut st, &profile, 1)?;
        Ok(st
            .items
            .iter()
            .find(|i| i.id == restored.id)
            .cloned()
            .unwrap_or(restored))
    }

    pub fn permanently_delete_item(&self, item_id: &str) -> Result<(), String> {
        self.permanently_delete_item_at(item_id, now_unix_ms())
    }

    pub fn permanently_delete_item_at(&self, item_id: &str, now: u64) -> Result<(), String> {
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("保险库已锁定，请先解锁".to_string());
        }
        let Some(old) = st
            .deleted_items
            .iter()
            .chain(st.archived_items.iter())
            .chain(st.items.iter())
            .find(|i| i.id == item_id)
            .cloned()
        else {
            return Ok(());
        };
        let profile = active_profile_from(&st)
            .cloned()
            .ok_or_else(|| "未选择身份".to_string())?;
        let parents = merge_parents_for_item(&old);
        let purged = self.make_permanent_tombstone(&old, &profile, now)?;
        self.seal_and_write_item_locked(&st, &profile, &purged, parents)?;
        self.refresh_state_locked(&mut st, &profile, 1)
    }

    pub fn empty_recently_deleted(&self) -> Result<usize, String> {
        self.empty_recently_deleted_at(now_unix_ms())
    }

    pub fn empty_recently_deleted_at(&self, now: u64) -> Result<usize, String> {
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("保险库已锁定，请先解锁".to_string());
        }
        let targets = st.deleted_items.clone();
        if targets.is_empty() {
            return Ok(0);
        }
        let profile = active_profile_from(&st)
            .cloned()
            .ok_or_else(|| "未选择身份".to_string())?;
        for old in &targets {
            let parents = merge_parents_for_item(old);
            let purged = self.make_permanent_tombstone(old, &profile, now)?;
            self.seal_and_write_item_locked(&st, &profile, &purged, parents)?;
        }
        let count = targets.len();
        self.refresh_state_locked(&mut st, &profile, count)?;
        Ok(count)
    }

    pub fn purge_expired_deleted_items_at(&self, now_ms: u64) -> Result<usize, String> {
        let mut st = self.lock_state()?;
        refuse_during_import(&st)?;
        let Some(ref root_key) = st.active_root_key else {
            return Err("保险库已锁定，请先解锁".to_string());
        };
        let profile = active_profile_from(&st)
            .cloned()
            .ok_or_else(|| "未选择身份".to_string())?;
        let vid = profile.vault_id_bytes().ok_or_else(|| "VaultId 无效".to_string())?;
        let space_id = profile.space_id();
        let rec = reconstruct_vault_state_at(
            root_key,
            &vid,
            profile.key_generation,
            &space_id,
            &self.storage,
            now_ms,
        )?;
        let expired = rec.expired_deleted_items.clone();
        if expired.is_empty() {
            apply_reconstructed_state(&mut st, &space_id, rec, &self.storage);
            return Ok(0);
        }
        self.purge_expired_items_locked(&mut st, &profile, &expired, now_ms)
    }

    fn purge_expired_items_locked(
        &self,
        st: &mut VaultState,
        profile: &IdentityProfile,
        expired: &[LoginItem],
        now_ms: u64,
    ) -> Result<usize, String> {
        if expired.is_empty() {
            return Ok(0);
        }
        for old in expired {
            let parents = merge_parents_for_item(old);
            let purged = self.make_permanent_tombstone(old, profile, now_ms)?;
            self.seal_and_write_item_locked(st, profile, &purged, parents)?;
        }
        let count = expired.len();
        self.queue_local_versions_locked(st, count)?;
        let Some(ref root_key) = st.active_root_key else {
            return Ok(count);
        };
        let vid = profile.vault_id_bytes().ok_or_else(|| "VaultId 无效".to_string())?;
        let space_id = profile.space_id();
        let rec = reconstruct_vault_state_at(
            root_key,
            &vid,
            profile.key_generation,
            &space_id,
            &self.storage,
            now_ms,
        )?;
        st.last_objects_digest = rec.objects_digest;
        apply_reconstructed_state(st, &space_id, rec, &self.storage);
        Ok(count)
    }

    fn make_permanent_tombstone(
        &self,
        old: &LoginItem,
        profile: &IdentityProfile,
        now_ms: u64,
    ) -> Result<LoginItem, String> {
        let mut rev = [0u8; 32];
        fill_random(&mut rev).map_err(|_| "随机数生成失败".to_string())?;
        Ok(LoginItem {
            record_type: "item".to_string(),
            id: old.id.clone(),
            vault_id: old.vault_id.clone(),
            is_deleted: true,
            deleted_at_ms: Some(old.deleted_at_ms.unwrap_or(now_ms)),
            is_permanently_deleted: true,
            is_archived: false,
            archived_at_ms: None,
            item_kind: old.item_kind,
            title: String::new(),
            domains: Vec::new(),
            username: String::new(),
            password: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            is_favorite: false,
            sections: Vec::new(),
            passkeys: Vec::new(),
            updated_at_ms: now_ms,
            last_used_at_ms: old.last_used_at_ms,
            revision_id_base64: Base64::encode_string(&rev),
            object_id_hex: String::new(),
            author_device_name: self.device_name.clone(),
            key_generation: profile.key_generation,
            dual_signature_verified: false,
            head_revision_ids: Vec::new(),
            resolved_endpoint: None,
        })
    }

    fn seal_and_write_vault_locked(
        &self,
        st: &VaultState,
        profile: &IdentityProfile,
        record: &VaultRecord,
        parents: RecordParents,
    ) -> Result<String, String> {
        refuse_during_import(st)?;
        let Some(ref root_key) = st.active_root_key else {
            return Err("保险库已锁定，请先解锁".to_string());
        };
        let vid = profile.vault_id_bytes().ok_or_else(|| "VaultId 无效".to_string())?;
        let dev_id = profile.local_device_id_bytes().ok_or_else(|| "DeviceId 无效".to_string())?;
        let rev_id = record.revision_id_bytes().ok_or_else(|| "RevisionId 无效".to_string())?;
        let header = RecordHeader {
            kind: RecordKind::ItemRevision,
            vault_id: VaultId(vid),
            key_generation: KeyGeneration::new(profile.key_generation)
                .map_err(|_| "密钥代次无效".to_string())?,
            revision_id: RevisionId(rev_id),
            parents,
            author: DeviceId(dev_id),
        };
        let payload = stored_bytes(record).map_err(|e| format!("序列化保险库失败：{e}"))?;
        let sealed = SealedRecord::seal(root_key, header, &payload)
            .map_err(|e| format!("加密封装保险库失败：{e:?}"))?;
        let sealed_bytes = sealed.to_bytes().map_err(|e| format!("无法保存加密记录（{e:?}）。"))?;
        let oid_hex = bytes_to_hex(
            sealed
                .object_id()
                .map_err(|_| "计算对象摘要失败".to_string())?
                .as_bytes(),
        );
        self.storage
            .save_sealed_object(&profile.space_id(), &oid_hex, &sealed_bytes)?;
        Ok(oid_hex)
    }

    fn seal_and_write_item_locked(
        &self,
        st: &VaultState,
        profile: &IdentityProfile,
        item: &LoginItem,
        parents: RecordParents,
    ) -> Result<String, String> {
        refuse_during_import(st)?;
        let Some(ref root_key) = st.active_root_key else {
            return Err("保险库已锁定，请先解锁".to_string());
        };
        let vid = profile.vault_id_bytes().ok_or_else(|| "VaultId 无效".to_string())?;
        let dev_id = profile.local_device_id_bytes().ok_or_else(|| "DeviceId 无效".to_string())?;
        let rev_id = item.revision_id_bytes().ok_or_else(|| "RevisionId 无效".to_string())?;
        let header = RecordHeader {
            kind: RecordKind::ItemRevision,
            vault_id: VaultId(vid),
            key_generation: KeyGeneration::new(profile.key_generation)
                .map_err(|_| "密钥代次无效".to_string())?,
            revision_id: RevisionId(rev_id),
            parents,
            author: DeviceId(dev_id),
        };
        let payload = stored_bytes(item).map_err(|e| format!("序列化条目失败：{e}"))?;
        let sealed = SealedRecord::seal(root_key, header, &payload)
            .map_err(|e| format!("加密封装条目失败：{e:?}"))?;
        let sealed_bytes = sealed.to_bytes().map_err(|e| format!("无法保存加密记录（{e:?}）。"))?;
        let oid_hex = bytes_to_hex(
            sealed
                .object_id()
                .map_err(|_| "计算对象摘要失败".to_string())?
                .as_bytes(),
        );
        self.storage
            .save_sealed_object(&profile.space_id(), &oid_hex, &sealed_bytes)?;
        Ok(oid_hex)
    }

    fn queue_local_versions_locked(&self, st: &mut VaultState, count: usize) -> Result<(), String> {
        if count == 0 {
            return Ok(());
        }
        let p = active_profile_mut(st).ok_or_else(|| "未选择身份".to_string())?;
        for peer in &mut p.trusted_peers {
            peer.pending_versions = peer.pending_versions.saturating_add(count);
        }
        if !p.trusted_peers.is_empty() {
            p.pending_peer_count = p.pending_peer_count.saturating_add(count);
        }
        if p.synology_hub.as_ref().is_some_and(|h| h.is_approved_by_dsm) {
            p.pending_hub_count = p.pending_hub_count.saturating_add(count);
        }
        self.storage.save_profiles(&st.profiles)
    }

    fn refresh_state_locked(
        &self,
        st: &mut VaultState,
        profile: &IdentityProfile,
        new_versions: usize,
    ) -> Result<(), String> {
        self.finish_local_write_locked(st, profile, new_versions, true)
    }

    /// Called only after storage accepted the sealed objects. Count them before
    /// reading the inventory. An import must acknowledge the durable operation
    /// and stop before the next one if that read fails.
    fn finish_local_write_locked(
        &self,
        st: &mut VaultState,
        profile: &IdentityProfile,
        new_versions: usize,
        purge_expired: bool,
    ) -> Result<(), String> {
        st.last_objects_digest = [0u8; 32];
        let space_id = profile.space_id();
        let refresh = self.queue_local_versions_locked(st, new_versions).and_then(|()| {
            let root_key = st.active_root_key.as_ref().ok_or_else(|| "保险库已锁定，请先解锁".to_string())?;
            let vid = profile.vault_id_bytes().ok_or_else(|| "VaultId 无效".to_string())?;
            let rec = reconstruct_vault_state(root_key, &vid, profile.key_generation, &space_id, &self.storage)?;
            if let Some(ref missing) = rec.missing_parent_hex {
                return Err(format!("shared_storage_incomplete:{missing}"));
            }
            Ok(rec)
        });
        let rec = match refresh {
            Ok(rec) => rec,
            Err(_) if st.current_import().is_some() && !import_excludes_caller(st) => {
                st.import_refresh_failed = true;
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        st.last_objects_digest = rec.objects_digest;
        let expired = purge_expired.then(|| rec.expired_deleted_items.clone());
        apply_reconstructed_state(st, &space_id, rec, &self.storage);
        if let Some(expired) = expired && !expired.is_empty() {
            let _ = self.purge_expired_items_locked(st, profile, &expired, now_unix_ms());
        }
        Ok(())
    }

    // MARK: - Queries, Grouping & Strict Web-Autofill Isolation

    /// Strictly returns ONLY `VaultItemKind::Login` items matching exact lowercase ASCII domain.
    pub fn accounts_for_domain(&self, domain: &str) -> Vec<LoginItem> {
        self.refresh_from_disk_if_changed();
        let Ok(st) = self.state.lock() else {
            return Vec::new();
        };
        accounts_for_domain_locked(&st, domain, None)
    }

    pub fn accounts_for_group_key(&self, group_key: &str) -> Vec<LoginItem> {
        self.refresh_from_disk_if_changed();
        let Ok(st) = self.state.lock() else {
            return Vec::new();
        };
        accounts_for_group_key_locked(&st, group_key, None)
    }

    pub fn platform_groups(
        &self,
        query: &str,
        sort_alphabetical: bool,
        kind_filter: Option<VaultItemKind>,
    ) -> Vec<PlatformGroup> {
        self.platform_groups_in_vault(query, sort_alphabetical, kind_filter, None)
    }

    pub fn platform_groups_in_vault(
        &self,
        query: &str,
        sort_alphabetical: bool,
        kind_filter: Option<VaultItemKind>,
        vault_id: Option<&str>,
    ) -> Vec<PlatformGroup> {
        self.refresh_from_disk_if_changed();
        let Ok(st) = self.state.lock() else {
            return Vec::new();
        };
        let q = query.trim().to_ascii_lowercase();
        let mut seen_keys = BTreeSet::new();
        let mut ordered_keys = Vec::new();
        for item in &st.items {
            if let Some(vid) = vault_id
                && item.vault_id != vid
            {
                continue;
            }
            if let Some(kf) = kind_filter
                && item.item_kind != kf
            {
                continue;
            }
            let key = item.group_key();
            if seen_keys.insert(key.clone()) {
                ordered_keys.push(key);
            }
        }

        let mut groups = Vec::new();
        for key in ordered_keys {
            let all = accounts_for_group_key_locked(&st, &key, vault_id);
            let filtered: Vec<LoginItem> = all
                .into_iter()
                .filter(|acc| kind_filter.is_none_or(|kf| acc.item_kind == kf))
                .filter(|acc| {
                    if q.is_empty() {
                        return true;
                    }
                    let m = &acc.dev_meta;
                    acc.title.to_ascii_lowercase().contains(&q)
                        || acc.domains.iter().any(|d| d.to_ascii_lowercase().contains(&q))
                        || acc.username.to_ascii_lowercase().contains(&q)
                        || acc.subtitle_text().to_ascii_lowercase().contains(&q)
                        || m.provider.to_ascii_lowercase().contains(&q)
                        || m.host.to_ascii_lowercase().contains(&q)
                        || m.database_name.to_ascii_lowercase().contains(&q)
                        || m.endpoint.to_ascii_lowercase().contains(&q)
                        || m.scope.to_ascii_lowercase().contains(&q)
                        || (acc.item_kind == VaultItemKind::SecureNote
                            && acc.notes.to_ascii_lowercase().contains(&q))
                })
                .collect();

            if let Some(primary) = filtered.first() {
                let is_fav = filtered.iter().any(|a| a.is_favorite);
                let is_multi = primary.item_kind == VaultItemKind::Login && filtered.len() > 1;
                let most_recent = filtered
                    .iter()
                    .map(|a| a.last_used_at_ms)
                    .max()
                    .unwrap_or(primary.updated_at_ms);
                let mut all_domains: Vec<String> = Vec::new();
                for acc in &filtered {
                    for d in &acc.domains {
                        if !d.is_empty() && !all_domains.contains(d) {
                            all_domains.push(d.clone());
                        }
                    }
                }
                let display_domain = match all_domains.first() {
                    Some(first) if all_domains.len() > 1 => {
                        format!("{first} +{}", all_domains.len() - 1)
                    }
                    Some(first) => first.clone(),
                    None => primary.primary_domain().to_string(),
                };
                groups.push(PlatformGroup {
                    domain: key,
                    item_kind: primary.item_kind,
                    title: primary.title.clone(),
                    subtitle: if is_multi {
                        display_domain
                    } else {
                        primary.subtitle_text()
                    },
                    is_favorite: is_fav,
                    is_multi_account: is_multi,
                    most_recent_use_ms: most_recent,
                    accounts: filtered,
                });
            }
        }

        if sort_alphabetical {
            groups.sort_by(|a, b| {
                a.title
                    .to_ascii_lowercase()
                    .cmp(&b.title.to_ascii_lowercase())
            });
        } else {
            groups.sort_by_key(|a| std::cmp::Reverse(a.most_recent_use_ms));
        }
        groups
    }

    pub fn set_default_account(&self, account_id: &str, domain: &str) -> Result<(), String> {
        let mut st = self.lock_state()?;
        let normalized = keyfold_migration::domain::extract_host_raw(domain);
        if normalized.is_empty() {
            return Err("未找到目标登录账号".to_string());
        }
        let target_group_key = st
            .items
            .iter()
            .find(|i| {
                i.id == account_id
                    && i.item_kind == VaultItemKind::Login
                    && (i.group_key() == normalized || i.matches_domain(&normalized))
            })
            .map(LoginItem::group_key)
            .ok_or_else(|| "未找到目标登录账号".to_string())?;
        if let Some(profile) = active_profile_mut(&mut st) {
            profile
                .default_account_ids
                .insert(normalized.clone(), account_id.to_string());
            if target_group_key != normalized && !target_group_key.starts_with("item:") {
                profile
                    .default_account_ids
                    .insert(target_group_key, account_id.to_string());
            }
            let all = st.profiles.clone();
            self.storage.save_profiles(&all)?;
        }
        Ok(())
    }

    pub fn toggle_platform_favorite(&self, group_key: &str) -> Result<bool, String> {
        let (fav_epoch, accounts) = {
            let st = self.lock_state()?;
            if st.active_root_key.is_none() {
                return Err("保险库已锁定，请先解锁".to_string());
            }
            (st.session_epoch, accounts_for_group_key_locked(&st, group_key.trim(), None))
        };
        if accounts.is_empty() {
            return Err("未找到目标条目".to_string());
        }
        let new_fav = !accounts.iter().any(|a| a.is_favorite);
        for mut acc in accounts {
            let prev = acc.revision_id_bytes();
            let mut new_rev = [0u8; 32];
            fill_random(&mut new_rev).map_err(|_| "随机数生成失败".to_string())?;
            acc.is_favorite = new_fav;
            acc.updated_at_ms = now_unix_ms();
            acc.revision_id_base64 = Base64::encode_string(&new_rev);
            self.persist_sealed_update_for_session(acc, prev, None, false, Some(fav_epoch))?;
        }
        Ok(new_fav)
    }

    /// Explicitly sets `is_favorite` on a SINGLE item inside its own vault while strictly bound
    /// to `expected_session_epoch` (`F406`), never toggling or flipping sibling items across vaults.
    pub fn set_item_favorite_for_session(
        &self,
        item_id: &str,
        is_favorite: bool,
        expected_session_epoch: Option<u64>,
    ) -> Result<LoginItem, String> {
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("保险库已锁定，请先解锁".to_string());
        }
        let effective_epoch = expected_session_epoch.unwrap_or(st.session_epoch);
        if st.session_epoch != effective_epoch {
            return Err("会话已切换或重新锁定，已中止剩余迁移写入".to_string());
        }
        let mut target = st
            .items
            .iter()
            .find(|i| i.id == item_id && !i.is_deleted && !i.is_archived)
            .cloned()
            .ok_or_else(|| "未找到目标条目".to_string())?;
        if target.is_favorite == is_favorite {
            return Ok(target);
        }
        let prev = target.revision_id_bytes();
        let mut new_rev = [0u8; 32];
        fill_random(&mut new_rev).map_err(|_| "随机数生成失败".to_string())?;
        target.is_favorite = is_favorite;
        target.updated_at_ms = now_unix_ms();
        target.revision_id_base64 = Base64::encode_string(&new_rev);
        target.object_id_hex = String::new();
        target.author_device_name = self.device_name.clone();
        self.persist_sealed_update_locked(
            &mut st,
            target,
            prev,
            None,
            true,
            Some(effective_epoch),
        )
    }

    /// The order check, session check and synchronous clipboard write must be
    /// indivisible with respect to other copy requests and session changes.
    /// The delayed clipboard cleanup runs separately, without holding the vault.
    pub(crate) fn with_clipboard_copy<T>(
        &self,
        session_epoch: u64,
        sequence: u64,
        account_id: Option<&str>,
        copy: impl FnOnce(Option<&LoginItem>) -> Result<T, String>,
    ) -> Result<Option<T>, String> {
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() || st.session_epoch != session_epoch || sequence <= st.last_copy_sequence {
            return Ok(None);
        }
        st.last_copy_sequence = sequence;
        let mut selected = account_id.and_then(|id| st.items.iter_mut().find(|i| i.id == id));
        if let Some(item) = &mut selected {
            item.last_used_at_ms = now_unix_ms();
        }
        let result = copy(selected.as_deref());
        drop(st);
        result.map(Some)
    }

    pub fn mark_account_used(&self, account_id: &str) {
        if let Ok(mut st) = self.state.lock()
            && let Some(item) = st.items.iter_mut().find(|i| i.id == account_id)
        {
            item.last_used_at_ms = now_unix_ms();
        }
    }

    // MARK: - Save / Edit Encrypted 5-Kind Item (8-Type Custom Sections)

    pub fn save_item(&self, input: SaveItemInput) -> Result<LoginItem, String> {
        self.save_item_with_passkeys(input, None)
    }

    /// Apply edits against the stored record read by the save operation.
    pub fn save_item_from_editor(
        &self,
        input: SaveItemInput,
        request: &serde_json::Value,
    ) -> Result<LoginItem, String> {
        let fields = EditorFields {
            preserve_user: request.get("username").is_none(),
            preserve_password: request.get("password").is_none(),
            server_address: request.get("devMeta")
                .and_then(|meta| meta.get("serverEditorAddress"))
                .and_then(serde_json::Value::as_str),
            database_address: request.get("devMeta")
                .and_then(|meta| meta.get("dbEditorAddress"))
                .and_then(serde_json::Value::as_str),
        };
        self.save_item_with_passkeys_impl(input, None, None, false, None, fields)
    }

    /// HTTP editor save entry point preserving omitted `username`/`password` on existing
    /// `SecureNote` records whose editor does not render those inputs (`F1138`).
    pub fn save_item_preserving_omitted(
        &self,
        input: SaveItemInput,
        preserve_omitted_username: bool,
        preserve_omitted_password: bool,
    ) -> Result<LoginItem, String> {
        self.save_item_with_passkeys_impl(
            input,
            None,
            None,
            false,
            None,
            EditorFields {
                preserve_user: preserve_omitted_username,
                preserve_password: preserve_omitted_password,
                ..EditorFields::default()
            },
        )
    }

    pub fn save_item_with_passkeys(
        &self,
        input: SaveItemInput,
        passkeys_override: Option<Vec<PasskeyRecord>>,
    ) -> Result<LoginItem, String> {
        self.save_item_with_passkeys_for_session(input, passkeys_override, None)
    }

    pub fn save_item_with_passkeys_for_session(
        &self,
        input: SaveItemInput,
        passkeys_override: Option<Vec<PasskeyRecord>>,
        expected_session_epoch: Option<u64>,
    ) -> Result<LoginItem, String> {
        self.save_item_with_passkeys_impl(
            input,
            passkeys_override,
            expected_session_epoch,
            false,
            None,
            EditorFields::default(),
        )
    }

    /// The import adapter can only insert, never edit an existing item.
    pub fn create_item_for_migration_session(
        &self,
        input: SaveItemInput,
        passkeys_override: Option<Vec<PasskeyRecord>>,
        expected_session_epoch: Option<u64>,
        allow_duplicate_username: bool,
        favorite: bool,
    ) -> Result<LoginItem, String> {
        if input.existing_id.is_some() {
            return Err("merge.target_changed".into());
        }
        self.save_item_with_passkeys_impl(
            input,
            passkeys_override,
            expected_session_epoch,
            allow_duplicate_username,
            Some(favorite),
            EditorFields::default(),
        )
    }

    /// Executes an atomic read-modify-write update on an existing active item under `VaultState` mutex
    /// so concurrent browser password saves or passkey registrations can NEVER be overwritten via TOCTOU (`F182`).
    ///
    /// `allow_duplicate_username` is the caller's word that another login of the same site may
    /// have the same user name. An import says so (the vault may hold a passkey-only login
    /// beside the password login of one account); an edit by hand does not.
    pub fn update_item_atomically_for_session<F>(
        &self,
        item_id: &str,
        expected_session_epoch: Option<u64>,
        allow_duplicate_username: bool,
        transform: F,
    ) -> Result<LoginItem, String>
    where
        F: FnOnce(&LoginItem) -> Result<LoginItem, String>,
    {
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("保险库已锁定，请先解锁".to_string());
        }
        if let Some(exp) = expected_session_epoch
            && st.session_epoch != exp
        {
            return Err("会话已切换或重新锁定，已中止剩余迁移写入".to_string());
        }
        let profile = active_profile_from(&st)
            .cloned()
            .ok_or_else(|| "未选择身份".to_string())?;
        let latest = st
            .items
            .iter()
            .find(|i| i.id == item_id && !i.is_deleted && !i.is_archived)
            .cloned()
            .ok_or_else(|| "目标条目不存在或已被删除".to_string())?;

        let mut updated = transform(&latest)?;
        updated.id = latest.id.clone();
        updated.vault_id = latest.vault_id.clone();
        updated.is_deleted = false;
        updated.deleted_at_ms = None;
        updated.is_permanently_deleted = false;
        updated.is_archived = false;
        updated.archived_at_ms = None;

        updated.domains = match updated.item_kind {
            VaultItemKind::Login | VaultItemKind::ApiCredential => {
                keyfold_migration::domain::normalize_domains(&updated.domains)
                    .map_err(|_| "请输入有效域名或网址（不支持伪装域名），留空也可保存".to_string())?
            }
            VaultItemKind::Server | VaultItemKind::Database | VaultItemKind::SecureNote => {
                let mut out = Vec::new();
                for d in &updated.domains {
                    let clean = d.trim().to_ascii_lowercase();
                    if !clean.is_empty() && !out.contains(&clean) {
                        out.push(clean);
                    }
                }
                out
            }
        };
        // Text that the update leaves alone stays as it is stored: an import keeps it to the byte.
        for (text, stored) in [
            (&mut updated.username, &latest.username),
            (&mut updated.notes, &latest.notes),
            (&mut updated.title, &latest.title),
        ] {
            if text != stored {
                *text = text.trim().to_string();
            }
        }
        if updated.title.is_empty() {
            return Err("请填写条目名称".to_string());
        }

        let username = updated.username.trim();
        let unchanged_login_identity = latest.item_kind == VaultItemKind::Login
            && latest.vault_id == updated.vault_id
            && latest.username.trim() == username
            && same_domain_set_ci(&latest.domains, &updated.domains);
        if !allow_duplicate_username
            && updated.item_kind == VaultItemKind::Login
            && !unchanged_login_identity
            && !username.is_empty()
            && !updated.domains.is_empty()
            && has_overlapping_login_username_locked(
                &st,
                &updated.vault_id,
                username,
                &updated.domains,
                Some(&updated.id),
            )
        {
            return Err("这个用户名在当前站点下已存在，请打开原账号编辑".to_string());
        }

        let stored_otps = stored_otp_values(Some(&latest));
        for sec in &mut updated.sections {
            expand_and_normalize_otp_fields(&mut sec.fields, &stored_otps);
        }

        let mut rev_bytes = [0u8; 32];
        fill_random(&mut rev_bytes).map_err(|_| "随机数生成失败".to_string())?;
        let now = now_unix_ms();
        updated.updated_at_ms = now;
        updated.last_used_at_ms = now;
        updated.revision_id_base64 = Base64::encode_string(&rev_bytes);
        updated.object_id_hex = String::new();
        updated.author_device_name = self.device_name.clone();
        updated.key_generation = profile.key_generation;
        updated.dual_signature_verified = false;
        updated.head_revision_ids = Vec::new();

        self.persist_sealed_update_locked(
            &mut st,
            updated,
            latest.revision_id_bytes(),
            None,
            true,
            expected_session_epoch,
        )
    }

    fn save_item_with_passkeys_impl(
        &self,
        mut input: SaveItemInput,
        passkeys_override: Option<Vec<PasskeyRecord>>,
        expected_session_epoch: Option<u64>,
        allow_duplicate_username: bool,
        imported_favorite: Option<bool>,
        editor: EditorFields<'_>,
    ) -> Result<LoginItem, String> {
        // Bind the entire read-modify-write sequence to the exact unlocked session epoch captured
        // when reading the original item (`F395`), preventing passkeys copied from identity A from
        // ever being sealed under identity B if a concurrent request switches identities.
        let (effective_epoch, default_or_created_vault_id, import_write) = {
            let st = self.lock_state()?;
            if st.active_root_key.is_none() {
                return Err("保险库已锁定，请先解锁".to_string());
            }
            let epoch = expected_session_epoch.unwrap_or(st.session_epoch);
            if st.session_epoch != epoch {
                return Err("会话已切换或重新锁定，已中止剩余迁移写入".to_string());
            }
            let vid = st
                .vaults
                .iter()
                .find(|v| v.is_default)
                .or_else(|| st.vaults.first())
                .map(|v| v.id.clone());
            (epoch, vid, st.current_import().is_some() && !import_excludes_caller(&st))
        };
        let fallback_vault_id = match default_or_created_vault_id {
            Some(id) => id,
            None => self
                .create_vault_for_session(
                    "个人",
                    VaultIcon::User,
                    VaultColor::Indigo,
                    "",
                    true,
                    Some(effective_epoch),
                )?
                .id,
        };

        let raw_domains: Vec<String> = match input.domains {
            Some(list) => list,
            None => {
                if input.domain.trim().is_empty() {
                    Vec::new()
                } else {
                    vec![input.domain.clone()]
                }
            }
        };
        let clean_domains: Vec<String> = match input.item_kind {
            VaultItemKind::Login | VaultItemKind::ApiCredential => {
                keyfold_migration::domain::normalize_domains(&raw_domains)
                    .map_err(|_| "请输入有效域名或网址（不支持伪装域名），留空也可保存".to_string())?
            }
            VaultItemKind::Server | VaultItemKind::Database | VaultItemKind::SecureNote => {
                let mut out = Vec::new();
                for d in raw_domains {
                    let clean = d.trim().to_ascii_lowercase();
                    if !clean.is_empty() && !out.contains(&clean) {
                        out.push(clean);
                    }
                }
                out
            }
        };
        let primary_domain = clean_domains.first().cloned().unwrap_or_default();
        // Only a username check or favorite inheritance needs the site's accounts.
        let needs_site_accounts = !allow_duplicate_username || imported_favorite.is_none();
        let target_group_key = if needs_site_accounts
            && input.item_kind == VaultItemKind::Login && !primary_domain.is_empty()
        {
            Some(keyfold_migration::domain::registrable_domain(&primary_domain))
        } else {
            None
        };

        let (profile, resolved_vault_id, existing_site, old_item) = {
            let st = self.lock_state()?;
            if st.active_root_key.is_none() {
                return Err("保险库已锁定，请先解锁".to_string());
            }
            if st.session_epoch != effective_epoch {
                return Err("会话已切换或重新锁定，已中止剩余迁移写入".to_string());
            }
            let profile = active_profile_from(&st)
                .cloned()
                .ok_or_else(|| "未选择身份".to_string())?;
            let old = input
                .existing_id
                .as_deref()
                .and_then(|id| st.items.iter().find(|i| i.id == id).cloned());
            let resolved_vid = if let Some(explicit) = input.vault_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if !st.vaults.iter().any(|v| v.id == explicit) {
                    return Err("请选择有效的目标保险库".to_string());
                }
                explicit.to_string()
            } else if let Some(ref o) = old
                && st.vaults.iter().any(|v| v.id == o.vault_id)
            {
                o.vault_id.clone()
            } else {
                fallback_vault_id
            };
            let site_in_vault = if let Some(ref gkey) = target_group_key {
                accounts_for_group_key_locked(&st, gkey, Some(&resolved_vid))
            } else {
                Vec::new()
            };
            (profile, resolved_vid, site_in_vault, old)
        };

        // A partial edit must inspect and keep the same set of fields,
        // including parameters in sections other than the first.
        if input.sections.is_none() && input.totp_secret.trim().is_empty()
            && matches!(input.item_kind, VaultItemKind::Server | VaultItemKind::Database)
        {
            input.sections = old_item.as_ref().map(|old| old.sections.clone());
        }
        let endpoint_editor = || {
            let ids = input.sections.iter().flatten().flat_map(|s| &s.fields).map(|f| f.id.as_str());
            keyfold_migration::EndpointEditor::from_field_ids(ids)
        };
        if input.item_kind == VaultItemKind::Server
            && let Some(address) = editor.server_address
        {
            let previous = old_item.as_ref()
                .filter(|old| old.item_kind == VaultItemKind::Server)
                .map_or(&input.dev_meta, |old| &old.dev_meta);
            let parsed = endpoint_editor().parse_server_address(&previous.host, &previous.port, address)
                .ok_or_else(|| INVALID_SERVER_ADDRESS.to_string())?;
            input.dev_meta.host = parsed.host;
            input.dev_meta.port = parsed.port;
            if input.username.trim().is_empty() {
                input.username = parsed.username;
            }
        }
        if input.item_kind == VaultItemKind::Database
            && let Some(address) = editor.database_address
        {
            let previous = old_item.as_ref()
                .filter(|old| old.item_kind == VaultItemKind::Database)
                .map(|old| &old.dev_meta);
            let (user, password) = input.dev_meta.apply_database_address(&endpoint_editor(), address, previous)?;
            if input.username.trim().is_empty() {
                input.username = user;
            }
            if input.password.is_empty() {
                input.password = password;
            }
        }
        let clean_user = if input.item_kind == VaultItemKind::SecureNote
            && editor.preserve_user
            && let Some(ref old) = old_item
        {
            old.username.trim().to_string()
        } else {
            input.username.trim().to_string()
        };
        let resolved_password = if input.item_kind == VaultItemKind::SecureNote
            && editor.preserve_password
            && let Some(ref old) = old_item
        {
            old.password.clone()
        } else {
            input.password
        };
        let raw_title = input.title.trim().to_string();
        let clean_title = if !raw_title.is_empty() {
            raw_title
        } else if input.item_kind == VaultItemKind::Login && !primary_domain.is_empty() {
            self.suggest_platform_name(&clean_domains, Some(&resolved_vault_id), "zh-Hans")
                .unwrap_or_else(|| primary_domain.clone())
        } else {
            String::new()
        };

        if clean_title.is_empty() {
            return Err("请填写条目名称".to_string());
        }

        match input.item_kind {
            // Usernames, passwords and keys are optional for every kind; only the name, the host
            // of a server / database and the body of a secure note identify a record.
            VaultItemKind::Login => {
                // Updating an ALREADY-existing `keep_both` duplicate-username Login without
                // changing its `(vault_id, username, domains)` identity MUST remain allowed so
                // passkey removal/registration and item edits stay manageable (`F424`).
                let unchanged_login_identity = old_item.as_ref().is_some_and(|old| {
                    old.item_kind == VaultItemKind::Login
                        && old.vault_id == resolved_vault_id
                        && old.username.trim() == clean_user
                        && same_domain_set_ci(&old.domains, &clean_domains)
                });
                if !allow_duplicate_username
                    && !unchanged_login_identity
                    && !clean_user.is_empty()
                    && !clean_domains.is_empty()
                    && existing_site.iter().any(|a| {
                        a.username.trim() == clean_user
                            && Some(a.id.as_str()) != input.existing_id.as_deref()
                            && domains_overlap_bidirectional(&a.domains, &clean_domains)
                    })
                {
                    return Err("这个用户名在当前站点下已存在，请打开原账号编辑".to_string());
                }
            }
            VaultItemKind::ApiCredential => {}
            VaultItemKind::Server | VaultItemKind::Database => {
                let server = input.item_kind == VaultItemKind::Server;
                if input.dev_meta.host.trim().is_empty()
                    && (!server || primary_domain.is_empty())
                    && !keyfold_migration::can_save_unbound_endpoint(
                        import_write,
                        old_item.as_ref().is_some_and(|old| old.item_kind == input.item_kind),
                        old_item.as_ref().is_some_and(|old| !old.dev_meta.host.trim().is_empty()),
                    )
                {
                    return Err(if server { "请填写服务器主机地址或 IP" } else { "请填写数据库主机地址" }.to_string());
                }
            }
            VaultItemKind::SecureNote => {
                if input.notes.trim().is_empty() && resolved_password.is_empty() {
                    return Err("请填写加密笔记或密钥正文".to_string());
                }
            }
        }

        let mut rev_bytes = [0u8; 32];
        fill_random(&mut rev_bytes).map_err(|_| "随机数生成失败".to_string())?;
        let now = now_unix_ms();

        let mut sections = match input.sections {
            Some(secs) if !secs.is_empty() => secs,
            _ => {
                let mut fields = Vec::new();
                if !input.totp_secret.trim().is_empty() {
                    fields.push(ExtraField {
                        id: Uuid::new_v4().to_string(),
                        field_type: ExtraFieldType::Otp,
                        label: "动态验证码".to_string(),
                        value: input.totp_secret.trim().to_string(),
                        region: String::new(),
                        postal: String::new(),
                    });
                } else if let Some(ref old) = old_item {
                    // Preserve existing custom sections when called from Chrome quick-save without sections.
                    fields = old
                        .sections
                        .first()
                        .map(|s| s.fields.clone())
                        .unwrap_or_default();
                }
                vec![FieldSection {
                    id: Uuid::new_v4().to_string(),
                    name: String::new(),
                    fields,
                }]
            }
        };
        if !import_write && input.item_kind == VaultItemKind::Database
            && let Some(old) = old_item.as_ref()
        {
            sections.extend(displaced_address_section(old, &input.dev_meta.host));
        }
        // Normalize OTP fields while preserving non-default parameters and expanding multi-account
        // `otpauth-migration://` URIs losslessly (`F369`).
        let stored_otps = stored_otp_values(old_item.as_ref());
        for sec in &mut sections {
            expand_and_normalize_otp_fields(&mut sec.fields, &stored_otps);
        }

        let item = LoginItem {
            record_type: "item".to_string(),
            id: input
                .existing_id
                .clone()
                .unwrap_or_else(|| Uuid::new_v4().to_string()),
            vault_id: resolved_vault_id,
            is_deleted: false,
            deleted_at_ms: None,
            is_permanently_deleted: false,
            is_archived: false,
            archived_at_ms: None,
            item_kind: input.item_kind,
            title: clean_title,
            domains: clean_domains,
            username: clean_user,
            password: resolved_password,
            notes: input.notes.trim().to_string(),
            // A mixed login can carry imported API or SSH metadata. The login editor
            // has no controls for it, so subsequent edits keep the stored values.
            dev_meta: if input.item_kind == VaultItemKind::Login && !import_write {
                old_item.as_ref().filter(|old| old.item_kind == VaultItemKind::Login)
                    .map(|old| old.dev_meta.clone()).unwrap_or_default()
            } else {
                input.dev_meta
            },
            is_favorite: old_item
                .as_ref()
                .map(|o| o.is_favorite)
                .or(imported_favorite)
                .or_else(|| existing_site.first().map(|a| a.is_favorite))
                .unwrap_or(false),
            sections,
            passkeys: if input.item_kind == VaultItemKind::Login {
                passkeys_override.unwrap_or_else(|| {
                    old_item
                        .as_ref()
                        .map(|o| o.passkeys.clone())
                        .unwrap_or_default()
                })
            } else {
                Vec::new()
            },
            updated_at_ms: now,
            last_used_at_ms: now,
            revision_id_base64: Base64::encode_string(&rev_bytes),
            object_id_hex: String::new(),
            author_device_name: self.device_name.clone(),
            key_generation: profile.key_generation,
            dual_signature_verified: false,
            head_revision_ids: Vec::new(),
            resolved_endpoint: None,
        };

        let mut st = self.lock_state()?;
        self.persist_sealed_update_locked(
            &mut st,
            item,
            old_item.as_ref().and_then(LoginItem::revision_id_bytes),
            None,
            true,
            Some(effective_epoch),
        )
    }

    // MARK: - Synced WebAuthn / FIDO2 Passkey Operations (ES256 P-256)

    /// Returns lightweight public metadata for matching passkeys directly under `VaultState`'s
    /// lock without cloning full `LoginItem`s, passwords, or private keys (`F323`).
    pub fn matching_passkeys(
        &self,
        rp_id: &str,
        allowed_credential_ids: &[String],
    ) -> Result<Vec<MatchedPasskeyCandidate>, String> {
        let norm_rp = keyfold_crypto::normalize_rp_id(rp_id).map_err(|_| "invalid_rp_id".to_string())?;
        self.refresh_from_disk_if_changed_strict()?;
        let st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("vault_locked".to_string());
        }
        let mut results = Vec::new();
        for item in &st.items {
            if item.item_kind != VaultItemKind::Login || item.is_deleted || item.is_archived {
                continue;
            }
            for pk in &item.passkeys {
                if pk.rp_id.to_ascii_lowercase() != norm_rp {
                    continue;
                }
                if !allowed_credential_ids.is_empty()
                    && !allowed_credential_ids.iter().any(|c| c == &pk.credential_id)
                {
                    continue;
                }
                results.push(MatchedPasskeyCandidate {
                    item_id: item.id.clone(),
                    title: item.title.clone(),
                    is_favorite: item.is_favorite,
                    credential_id: pk.credential_id.clone(),
                    rp_id: pk.rp_id.clone(),
                    user_name: pk.user_name.clone(),
                    user_display_name: pk.user_display_name.clone(),
                    user_handle: pk.user_handle.clone(),
                    last_used_at_ms: pk.last_used_at_ms,
                });
            }
        }
        results.sort_by(|a, b| {
            b.is_favorite
                .cmp(&a.is_favorite)
                .then_with(|| b.last_used_at_ms.cmp(&a.last_used_at_ms))
        });
        Ok(results)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_passkey(
        &self,
        rp_id: &str,
        origin_host: &str,
        rp_name: &str,
        user_name: &str,
        user_display_name: &str,
        user_handle_b64url: &str,
        attach_to_item_id: Option<&str>,
    ) -> Result<(LoginItem, PasskeyRecord, keyfold_crypto::PasskeyCreateOutput), String> {
        self.register_passkey_with_exclusions(
            rp_id,
            origin_host,
            rp_name,
            user_name,
            user_display_name,
            user_handle_b64url,
            attach_to_item_id,
            &[],
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_passkey_with_exclusions(
        &self,
        rp_id: &str,
        origin_host: &str,
        rp_name: &str,
        user_name: &str,
        user_display_name: &str,
        user_handle_b64url: &str,
        attach_to_item_id: Option<&str>,
        exclude_credential_ids: &[String],
    ) -> Result<(LoginItem, PasskeyRecord, keyfold_crypto::PasskeyCreateOutput), String> {
        self.register_passkey_with_exclusions_for_session(
            rp_id,
            origin_host,
            rp_name,
            user_name,
            user_display_name,
            user_handle_b64url,
            attach_to_item_id,
            exclude_credential_ids,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_passkey_with_exclusions_for_session(
        &self,
        rp_id: &str,
        origin_host: &str,
        rp_name: &str,
        user_name: &str,
        user_display_name: &str,
        user_handle_b64url: &str,
        attach_to_item_id: Option<&str>,
        exclude_credential_ids: &[String],
        expected_session_epoch: Option<u64>,
    ) -> Result<(LoginItem, PasskeyRecord, keyfold_crypto::PasskeyCreateOutput), String> {
        self.register_passkey_with_origin_for_session(
            rp_id,
            origin_host,
            None,
            rp_name,
            user_name,
            user_display_name,
            user_handle_b64url,
            attach_to_item_id,
            exclude_credential_ids,
            expected_session_epoch,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_passkey_with_origin_for_session(
        &self,
        rp_id: &str,
        origin_host: &str,
        origin: Option<&str>,
        rp_name: &str,
        user_name: &str,
        user_display_name: &str,
        user_handle_b64url: &str,
        attach_to_item_id: Option<&str>,
        exclude_credential_ids: &[String],
        expected_session_epoch: Option<u64>,
    ) -> Result<(LoginItem, PasskeyRecord, keyfold_crypto::PasskeyCreateOutput), String> {
        let (validated_rp, canonical_origin) = match origin {
            Some(raw_origin) => {
                if rp_id.trim().is_empty() {
                    return Err("domain_mismatch_blocked".to_string());
                }
                keyfold_crypto::validate_passkey_web_origin(raw_origin, origin_host, rp_id)
                    .map_err(|_| "domain_mismatch_blocked".to_string())?
            }
            None => {
                let rp = keyfold_crypto::validate_rp_id_for_origin(rp_id, origin_host)
                    .map_err(|_| "domain_mismatch_blocked".to_string())?;
                let fallback = format!("https://{rp}");
                (rp, fallback)
            }
        };
        let trimmed_handle = user_handle_b64url.trim();
        let decoded_handle = keyfold_migration::base64url_decode_flexible(trimmed_handle)
            .ok_or_else(|| "invalid_user_handle".to_string())?;
        if decoded_handle.is_empty() || decoded_handle.len() > 64 {
            return Err("invalid_user_handle".to_string());
        }
        let normalized_excludes: Vec<String> = exclude_credential_ids
            .iter()
            .filter_map(|raw| {
                keyfold_migration::base64url_decode_flexible(raw.trim())
                    .filter(|b| !b.is_empty())
                    .map(|b| keyfold_migration::base64url_encode(&b))
            })
            .collect();

        // Ensure storage is complete & up-to-date and session epoch matches BEFORE key generation (`F379`).
        self.refresh_from_disk_if_changed_strict()?;
        let (initial_epoch, ensure_vault_id) = {
            let st = self.lock_state()?;
            if st.active_root_key.is_none() {
                return Err("vault_locked".to_string());
            }
            if let Some(exp) = expected_session_epoch
                && st.session_epoch != exp
            {
                return Err("vault_locked".to_string());
            }
            let vid = st
                .vaults
                .iter()
                .find(|v| v.is_default)
                .or_else(|| st.vaults.first())
                .map(|v| v.id.clone());
            (st.session_epoch, vid)
        };
        let fallback_vault_id = match ensure_vault_id {
            Some(id) => id,
            None => self
                .create_vault_for_session(
                    "个人",
                    VaultIcon::User,
                    VaultColor::Indigo,
                    "",
                    true,
                    Some(initial_epoch),
                )?
                .id,
        };

        let created = keyfold_crypto::create_passkey_credential(&validated_rp, true)
            .map_err(|e| format!("passkey_create_failed:{e}"))?;
        let now_u64 = now_unix_ms();
        let now = now_u64 as i64;
        let clean_user = user_name.trim().to_string();
        let clean_display = if user_display_name.trim().is_empty() {
            clean_user.clone()
        } else {
            user_display_name.trim().to_string()
        };
        let cred_id_b64 = keyfold_migration::base64url_encode(&created.credential_id);
        let pkcs8_b64 = keyfold_migration::base64url_encode(created.private_key_pkcs8.as_der());
        let record = PasskeyRecord {
            credential_id: cred_id_b64,
            rp_id: validated_rp.clone(),
            rp_name: rp_name.trim().to_string(),
            user_handle: trimmed_handle.to_string(),
            user_name: clean_user.clone(),
            user_display_name: clean_display,
            private_key_pkcs8: pkcs8_b64,
            cose_algorithm: keyfold_crypto::COSE_ALG_ES256,
            created_at_ms: now,
            last_used_at_ms: now,
            origin: canonical_origin,
            hmac_secret: String::new(),
        };

        let mut rev_bytes = [0u8; 32];
        fill_random(&mut rev_bytes).map_err(|_| "随机数生成失败".to_string())?;
        let fallback_title = if !rp_name.trim().is_empty() {
            rp_name.trim().to_string()
        } else {
            self.suggest_platform_name(std::slice::from_ref(&validated_rp), None, "zh-Hans")
                .unwrap_or_else(|| validated_rp.clone())
        };

        // Atomic read-modify-write under VaultState mutex so concurrent edits and newly synced
        // excluded credentials are ALWAYS checked against a complete, up-to-date persisted state (`F379`).
        self.refresh_from_disk_if_changed_strict()?;
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() || st.session_epoch != initial_epoch {
            return Err("vault_locked".to_string());
        }
        if !normalized_excludes.is_empty() {
            let excluded_hit = st.items.iter().any(|i| {
                i.item_kind == VaultItemKind::Login
                    && !i.is_deleted
                    && !i.is_archived
                    && i.passkeys.iter().any(|p| {
                        p.rp_id.eq_ignore_ascii_case(&validated_rp)
                            && normalized_excludes.iter().any(|ex| ex == &p.credential_id)
                    })
            });
            if excluded_hit {
                return Err("excluded_credential_exists".to_string());
            }
        }
        let profile = active_profile_from(&st)
            .cloned()
            .ok_or_else(|| "未选择身份".to_string())?;

        let existing = if let Some(target_id) = attach_to_item_id {
            st.items
                .iter()
                .find(|i| i.id == target_id && i.item_kind == VaultItemKind::Login && !i.is_deleted && !i.is_archived)
                .cloned()
        } else if !clean_user.is_empty() {
            let matches_rp = |i: &&LoginItem| -> bool {
                let ex_u = i.username.trim();
                i.item_kind == VaultItemKind::Login
                    && !i.is_deleted
                    && !i.is_archived
                    && (i.domains.iter().any(|d| {
                        d.eq_ignore_ascii_case(&validated_rp)
                            || keyfold_crypto::validate_rp_id_for_origin(&validated_rp, d).is_ok()
                            || keyfold_crypto::validate_rp_id_for_origin(d, &validated_rp).is_ok()
                    }) || i.passkeys.iter().any(|p| {
                        let ep_u = p.user_name.trim();
                        p.rp_id.eq_ignore_ascii_case(&validated_rp)
                            && (ex_u.is_empty() || ep_u.is_empty() || ex_u.eq_ignore_ascii_case(ep_u))
                    }))
            };
            // Prefer exact-case username match before case-insensitive fallback (`F301`) so
            // `"Alice"` never intercepts `"alice"` when both accounts coexist on the same RP.
            st.items
                .iter()
                .find(|i| matches_rp(i) && i.username.trim() == clean_user)
                .or_else(|| {
                    st.items
                        .iter()
                        .find(|i| matches_rp(i) && i.username.trim().eq_ignore_ascii_case(&clean_user))
                })
                .cloned()
        } else {
            None
        };

        let rp_domain = keyfold_migration::domain::passkey_autofill_domain(&validated_rp);
        let (item_to_persist, prev_rev) = if let Some(mut ex) = existing {
            let prev = ex.revision_id_bytes();
            ex.passkeys.retain(|p| {
                !(p.credential_id == record.credential_id
                    && p.rp_id.eq_ignore_ascii_case(&record.rp_id))
            });
            ex.passkeys.push(record.clone());
            // Never widen an existing password/TOTP-bearing Login's autofill `domains` when attaching
            // a new passkey (`F191`): pure passkey-only Logins track RP domains in `domains`, while
            // secret-bearing Logins keep their explicit password/TOTP scope intact.
            let ex_has_secret = !ex.password.is_empty()
                || ex.sections.iter().flat_map(|s| &s.fields).any(|f| {
                    f.field_type == ExtraFieldType::Otp && !f.value.trim().is_empty()
                });
            if let Some(domain) = rp_domain
                && !ex_has_secret && !ex.domains.iter().any(|d| d.eq_ignore_ascii_case(&domain))
            {
                ex.domains.push(domain);
            }
            if ex.username.trim().is_empty()
                && !ex.has_protected_primary_username()
                && !clean_user.is_empty()
            {
                ex.username = clean_user;
            }
            ex.updated_at_ms = now_u64;
            ex.last_used_at_ms = now_u64;
            ex.revision_id_base64 = Base64::encode_string(&rev_bytes);
            ex.object_id_hex = String::new();
            ex.author_device_name = self.device_name.clone();
            ex.key_generation = profile.key_generation;
            ex.dual_signature_verified = false;
            ex.head_revision_ids = Vec::new();
            (ex, prev)
        } else {
            let resolved_vid = st
                .vaults
                .iter()
                .find(|v| v.id == fallback_vault_id)
                .or_else(|| st.vaults.iter().find(|v| v.is_default))
                .or_else(|| st.vaults.first())
                .map(|v| v.id.clone())
                .unwrap_or(fallback_vault_id);
            let new_item = LoginItem {
                record_type: "item".to_string(),
                id: Uuid::new_v4().to_string(),
                vault_id: resolved_vid,
                is_deleted: false,
                deleted_at_ms: None,
                is_permanently_deleted: false,
                is_archived: false,
                archived_at_ms: None,
                item_kind: VaultItemKind::Login,
                title: fallback_title,
                domains: rp_domain.into_iter().collect(),
                username: clean_user,
                password: String::new(),
                notes: String::new(),
                dev_meta: DevCredentialMeta::default(),
                is_favorite: false,
                sections: vec![FieldSection {
                    id: Uuid::new_v4().to_string(),
                    name: String::new(),
                    fields: Vec::new(),
                }],
                passkeys: vec![record.clone()],
                updated_at_ms: now_u64,
                last_used_at_ms: now_u64,
                revision_id_base64: Base64::encode_string(&rev_bytes),
                object_id_hex: String::new(),
                author_device_name: self.device_name.clone(),
                key_generation: profile.key_generation,
                dual_signature_verified: false,
                head_revision_ids: Vec::new(),
                resolved_endpoint: None,
            };
            (new_item, None)
        };

        let saved = self.persist_sealed_update_locked(
            &mut st,
            item_to_persist,
            prev_rev,
            None,
            true,
            Some(initial_epoch),
        )?;
        Ok((saved, record, created))
    }

    /// Atomically appends non-duplicate passkeys onto the latest revision of an existing Login item
    /// under `VaultState` mutex so concurrent browser registrations in the same session are never lost.
    pub fn attach_passkeys_for_session(
        &self,
        item_id: &str,
        new_passkeys: Vec<PasskeyRecord>,
        fallback_username: &str,
        expected_session_epoch: Option<u64>,
    ) -> Result<(LoginItem, usize), String> {
        self.attach_passkeys_checked_for_session(
            item_id,
            new_passkeys,
            fallback_username,
            expected_session_epoch,
            |_| true,
        )
    }

    /// Atomically appends non-duplicate passkeys onto the latest revision of an existing Login item
    /// under `VaultState` mutex, verifying `verify_target(&latest)` inside the critical section so
    /// concurrent edits/syncs that changed the target account are never mutated (`F281`).
    pub fn attach_passkeys_checked_for_session<F>(
        &self,
        item_id: &str,
        new_passkeys: Vec<PasskeyRecord>,
        fallback_username: &str,
        expected_session_epoch: Option<u64>,
        verify_target: F,
    ) -> Result<(LoginItem, usize), String>
    where
        F: FnOnce(&LoginItem) -> bool,
    {
        let mut added = 0usize;
        let saved = self.rewrite_login_for_session(item_id, expected_session_epoch, |stored| {
            if !verify_target(stored) {
                return Err("目标条目已并发变更，已中止挂载".to_string());
            }
            let mut item = stored.clone();
            for pk in new_passkeys {
                let exists = item.passkeys.iter().any(|ep| {
                    ep.credential_id == pk.credential_id && ep.rp_id.eq_ignore_ascii_case(&pk.rp_id)
                });
                if !exists {
                    item.passkeys.push(pk);
                    added += 1;
                }
            }
            if added == 0 {
                return Ok(None);
            }
            if item.username.trim().is_empty()
                && !item.has_protected_primary_username()
                && !fallback_username.trim().is_empty()
            {
                item.username = fallback_username.trim().to_string();
            }
            Ok(Some(item))
        })?;
        Ok((saved, added))
    }

    /// Replaces the content of an active Login under the `VaultState` mutex. `rewrite` sees the
    /// latest stored revision and returns its replacement, `None` to leave it untouched, or an
    /// error to abort; nothing can change the item between that look and the write. Unlike an
    /// edit, this never re-checks the item's identity (title, domains, duplicate username):
    /// callers use it to add to a login, not to change which account it is.
    pub fn rewrite_login_for_session<F>(
        &self,
        item_id: &str,
        expected_session_epoch: Option<u64>,
        rewrite: F,
    ) -> Result<LoginItem, String>
    where
        F: FnOnce(&LoginItem) -> Result<Option<LoginItem>, String>,
    {
        let mut rev_bytes = [0u8; 32];
        fill_random(&mut rev_bytes).map_err(|_| "随机数生成失败".to_string())?;
        let now = now_unix_ms();

        self.refresh_from_disk_if_changed_strict()?;
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("保险库已锁定，请先解锁".to_string());
        }
        if let Some(exp) = expected_session_epoch
            && st.session_epoch != exp
        {
            return Err("会话已切换或重新锁定，已中止剩余迁移写入".to_string());
        }
        let profile = active_profile_from(&st)
            .cloned()
            .ok_or_else(|| "未选择身份".to_string())?;
        let stored = st
            .items
            .iter()
            .find(|i| i.id == item_id && i.item_kind == VaultItemKind::Login && !i.is_deleted && !i.is_archived)
            .cloned()
            .ok_or_else(|| "item_not_found".to_string())?;
        let Some(mut item) = rewrite(&stored)? else {
            return Ok(stored);
        };
        let prev_rev = stored.revision_id_bytes();
        item.id = stored.id.clone();
        item.vault_id = stored.vault_id.clone();
        item.item_kind = VaultItemKind::Login;
        let stored_otps = stored_otp_values(Some(&stored));
        for sec in &mut item.sections {
            expand_and_normalize_otp_fields(&mut sec.fields, &stored_otps);
        }
        item.updated_at_ms = now;
        item.last_used_at_ms = now;
        item.revision_id_base64 = Base64::encode_string(&rev_bytes);
        item.object_id_hex = String::new();
        item.author_device_name = self.device_name.clone();
        item.key_generation = profile.key_generation;
        item.dual_signature_verified = false;
        item.head_revision_ids = Vec::new();
        self.persist_sealed_update_locked(
            &mut st,
            item,
            prev_rev,
            None,
            true,
            expected_session_epoch,
        )
    }

    pub fn sign_passkey_assertion(
        &self,
        item_id: &str,
        credential_id: &str,
        rp_id: &str,
        origin_host: &str,
        client_data_hash: &[u8; 32],
    ) -> Result<(PasskeyRecord, keyfold_crypto::PasskeyAssertionOutput), String> {
        self.sign_passkey_assertion_for_session(
            item_id,
            credential_id,
            rp_id,
            origin_host,
            client_data_hash,
            None,
        )
    }

    pub fn sign_passkey_assertion_for_session(
        &self,
        item_id: &str,
        credential_id: &str,
        rp_id: &str,
        origin_host: &str,
        client_data_hash: &[u8; 32],
        expected_session_epoch: Option<u64>,
    ) -> Result<(PasskeyRecord, keyfold_crypto::PasskeyAssertionOutput), String> {
        let validated_rp = keyfold_crypto::validate_rp_id_for_origin(rp_id, origin_host)
            .map_err(|_| "domain_mismatch_blocked".to_string())?;
        self.refresh_from_disk_if_changed_strict()?;
        let snap = self.snapshot()?;
        if !snap.is_unlocked {
            return Err("vault_locked".to_string());
        }
        if let Some(exp) = expected_session_epoch
            && snap.session_epoch != exp
        {
            return Err("vault_locked".to_string());
        }
        let initial_epoch = snap.session_epoch;
        let item = snap
            .items
            .into_iter()
            .find(|i| i.id == item_id && i.item_kind == VaultItemKind::Login)
            .ok_or_else(|| "item_not_found".to_string())?;
        let pk = item
            .passkeys
            .into_iter()
            .find(|p| p.credential_id == credential_id && p.rp_id.eq_ignore_ascii_case(&validated_rp))
            .ok_or_else(|| "passkey_not_found".to_string())?;
        let der = keyfold_migration::base64url_decode_flexible(&pk.private_key_pkcs8)
            .ok_or_else(|| "invalid_private_key".to_string())?;
        let assertion =
            keyfold_crypto::sign_passkey_assertion(&der, &validated_rp, client_data_hash, true)
                .map_err(|e| format!("passkey_sign_failed:{e}"))?;
        // Re-verify unlocked session epoch AND active Login/Passkey liveness before releasing
        // assertion (`F559`) so concurrent removal/archive/replacement NEVER leaks a stale assertion!
        {
            let mut st = self.lock_state()?;
            if st.active_root_key.is_none() || st.session_epoch != initial_epoch {
                return Err("vault_locked".to_string());
            }
            let live_item = st
                .items
                .iter_mut()
                .find(|i| {
                    i.id == item.id
                        && !i.is_deleted
                        && !i.is_archived
                        && i.item_kind == VaultItemKind::Login
                })
                .ok_or_else(|| "passkey_not_found".to_string())?;
            let live_pk = live_item
                .passkeys
                .iter_mut()
                .find(|p| {
                    p.credential_id == credential_id
                        && p.rp_id.eq_ignore_ascii_case(&validated_rp)
                        && p.private_key_pkcs8 == pk.private_key_pkcs8
                })
                .ok_or_else(|| "passkey_not_found".to_string())?;
            let now = now_unix_ms();
            live_item.last_used_at_ms = now;
            live_pk.last_used_at_ms = now as i64;
        }
        Ok((pk, assertion))
    }

    pub fn remove_passkey(
        &self,
        item_id: &str,
        rp_id: Option<&str>,
        credential_id: &str,
    ) -> Result<LoginItem, String> {
        let mut rev_bytes = [0u8; 32];
        fill_random(&mut rev_bytes).map_err(|_| "随机数生成失败".to_string())?;
        let now = now_unix_ms();
        let norm_rp = rp_id.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());

        self.refresh_from_disk_if_changed_strict()?;
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("vault_locked".to_string());
        }
        let profile = active_profile_from(&st)
            .cloned()
            .ok_or_else(|| "未选择身份".to_string())?;
        let mut item = st
            .items
            .iter()
            .find(|i| i.id == item_id && i.item_kind == VaultItemKind::Login)
            .cloned()
            .ok_or_else(|| "item_not_found".to_string())?;
        let prev_rev = item.revision_id_bytes();
        let before = item.passkeys.len();
        item.passkeys.retain(|p| {
            if let Some(ref rp) = norm_rp {
                !(p.credential_id == credential_id && p.rp_id.eq_ignore_ascii_case(rp))
            } else {
                p.credential_id != credential_id
            }
        });
        if item.passkeys.len() == before {
            return Err("passkey_not_found".to_string());
        }
        item.updated_at_ms = now;
        item.last_used_at_ms = now;
        item.revision_id_base64 = Base64::encode_string(&rev_bytes);
        item.object_id_hex = String::new();
        item.author_device_name = self.device_name.clone();
        item.key_generation = profile.key_generation;
        item.dual_signature_verified = false;
        item.head_revision_ids = Vec::new();
        self.persist_sealed_update_locked(&mut st, item, prev_rev, None, true, None)
    }

    pub fn export_vault_as_cxf(&self) -> Result<String, String> {
        self.export_vault_as_cxf_for_session(None)
    }

    pub fn export_vault_as_cxf_for_session(
        &self,
        expected_session_epoch: Option<u64>,
    ) -> Result<String, String> {
        self.refresh_from_disk_if_changed_strict()?;
        let snap = self.snapshot()?;
        if !snap.is_unlocked {
            return Err("vault_locked".to_string());
        }
        if let Some(exp) = expected_session_epoch
            && snap.session_epoch != exp
        {
            return Err("会话已切换或重新锁定，已取消导出".to_string());
        }
        let locked_epoch = snap.session_epoch;
        let account_name = snap
            .selected_profile_id
            .as_deref()
            .and_then(|pid| snap.profiles.iter().find(|p| p.id == pid))
            .map(|p| p.display_name.clone())
            .unwrap_or_else(|| "Keyfold".to_string());
        let vault_names: std::collections::BTreeMap<&str, &str> = snap
            .vaults
            .iter()
            .map(|v| (v.id.as_str(), v.name.as_str()))
            .collect();
        let active_items: Vec<&_> = snap
            .items
            .iter()
            .filter(|i| !i.is_deleted && !i.is_archived)
            .collect();
        let item_vault_ids: Vec<Option<&str>> = active_items
            .iter()
            .map(|i| {
                let vid = i.vault_id.trim();
                (!vid.is_empty()).then_some(vid)
            })
            .collect();
        let migrated_items: Vec<keyfold_migration::MigratedVaultItem> = active_items
            .iter()
            .map(|i| keyfold_migration::MigratedVaultItem {
                source_id: i.id.clone(),
                source_vault: vault_names
                    .get(i.vault_id.as_str())
                    .copied()
                    .unwrap_or("Personal")
                    .to_string(),
                source_category: i.item_kind.as_str().to_string(),
                item_kind: i.item_kind.as_str().to_string(),
                title: i.title.clone(),
                domains: i.domains.clone(),
                username: i.username.clone(),
                password: i.password.clone(),
                totp_secret: i.primary_totp_secret().unwrap_or_default(),
                notes: i.notes.clone(),
                is_favorite: i.is_favorite,
                dev_meta: keyfold_migration::MigratedDevMeta {
                    provider: i.dev_meta.provider.clone(),
                    endpoint: i.dev_meta.endpoint.clone(),
                    env_prefix: i.dev_meta.env_prefix.clone(),
                    expires_at: i.dev_meta.expires_at.clone(),
                    scope: i.dev_meta.scope.clone(),
                    host: i.dev_meta.host.clone(),
                    port: i.dev_meta.port.clone(),
                    ssh_private_key: i.dev_meta.ssh_private_key.clone(),
                    ssh_public_key: i.dev_meta.ssh_public_key.clone(),
                    jump_host: i.dev_meta.jump_host.clone(),
                    db_engine: i.dev_meta.db_engine.clone(),
                    database_name: i.dev_meta.database_name.clone(),
                    ssl_mode: i.dev_meta.ssl_mode.clone(),
                    note_format: i.dev_meta.note_format.clone(),
                },
                sections: i
                    .sections
                    .iter()
                    .map(|s| keyfold_migration::MigratedFieldSection {
                        name: s.name.clone(),
                        fields: s
                            .fields
                            .iter()
                            .map(|f| keyfold_migration::MigratedExtraField {
                                field_type: f.field_type.as_str().to_string(),
                                label: f.label.clone(),
                                value: f.value.clone(),
                                region: f.region.clone(),
                                postal: f.postal.clone(),
                                retained_role: keyfold_migration::RetainedFieldRole::from_field_id(&f.id),
                                is_primary_username: f.id.eq_ignore_ascii_case(
                                    keyfold_migration::PRIMARY_PROTECTED_USERNAME_FIELD_ID,
                                ),
                            })
                            .collect(),
                    })
                    .collect(),
                passkeys: i
                    .passkeys
                    .iter()
                    .map(|pk| keyfold_migration::MigratedPasskey {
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
                    })
                    .collect(),
                source_had_passkeys: !i.passkeys.is_empty(),
                has_damaged_credentials: false,
                has_passkey_conflict: false,
                rejected_passkey_checks: Vec::new(),
            })
            .collect();
        // Group CXF collections by stable vault ID (`F523`) so two offline-synced vaults sharing
        // a display name preserve distinct collections and separate subtitles across export/import.
        let vaults_meta: Vec<keyfold_migration::providers::cxf::CxfExportVaultMeta> = snap
            .vaults
            .iter()
            .map(|v| keyfold_migration::providers::cxf::CxfExportVaultMeta {
                id: v.id.clone(),
                name: v.name.clone(),
                notes: v.notes.clone(),
            })
            .collect();
        let ts = (now_unix_ms() / 1000) as i64;
        let cxf_json = keyfold_migration::providers::cxf::export_items_to_cxf_json_with_vaults(
            &account_name,
            &migrated_items,
            &item_vault_ids,
            &vaults_meta,
            &std::collections::BTreeMap::new(),
            ts,
        );
        // Re-verify unlocked session epoch before returning plaintext export payload.
        {
            let st = self.lock_state()?;
            if st.active_root_key.is_none() || st.session_epoch != locked_epoch {
                return Err("会话已切换或重新锁定，已取消导出".to_string());
            }
        }
        Ok(cxf_json)
    }

    /// Writes a standards-compliant FIDO CXF v1 export directly from Rust to the user-chosen file path
    /// without ever exposing plaintext Passkey private keys to WebView JavaScript or HTTP responses.
    /// Strictly refuses writing inside the Keyfold vault storage directory or over symlinks.
    pub fn export_vault_as_cxf_to_file(
        &self,
        expected_session_epoch: u64,
        target_path: &std::path::Path,
    ) -> Result<PathBuf, String> {
        let abs_target = platform_win::absolutize_path(target_path)?;
        let ext = abs_target
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if ext != "cxf" && ext != "json" {
            return Err("导出目标文件扩展名必须为 .cxf 或 .json".to_string());
        }
        if let Ok(meta) = std::fs::symlink_metadata(&abs_target)
            && (meta.file_type().is_symlink() || meta.is_dir())
        {
            return Err("拒绝向符号链接或目录写出明文导出文件".to_string());
        }
        if platform_win::is_path_inside_dir(&abs_target, self.storage.root_dir()) {
            return Err("安全策略禁止将明文 .cxf 导出文件保存到 Keyfold 保险库目录内".to_string());
        }
        let cxf_json = zeroize::Zeroizing::new(
            self.export_vault_as_cxf_for_session(Some(expected_session_epoch))?,
        );
        // Final session & path check immediately before atomic disk write.
        if platform_win::is_path_inside_dir(&abs_target, self.storage.root_dir()) {
            return Err("安全策略禁止将明文 .cxf 导出文件保存到 Keyfold 保险库目录内".to_string());
        }
        {
            let st = self.lock_state()?;
            if st.active_root_key.is_none() || st.session_epoch != expected_session_epoch {
                return Err("会话已切换或重新锁定，已取消导出".to_string());
            }
        }
        write_plaintext_export_safely(&abs_target, cxf_json.as_bytes())?;
        Ok(abs_target)
    }

    fn persist_sealed_update_for_session(
        &self,
        input: LoginItem,
        previous_rev: Option<[u8; 32]>,
        additional_parent_rev: Option<[u8; 32]>,
        increment_sync_queue: bool,
        expected_session_epoch: Option<u64>,
    ) -> Result<LoginItem, String> {
        let mut st = self.lock_state()?;
        self.persist_sealed_update_locked(
            &mut st,
            input,
            previous_rev,
            additional_parent_rev,
            increment_sync_queue,
            expected_session_epoch,
        )
    }

    fn persist_sealed_update_locked(
        &self,
        st: &mut VaultState,
        mut input: LoginItem,
        previous_rev: Option<[u8; 32]>,
        additional_parent_rev: Option<[u8; 32]>,
        increment_sync_queue: bool,
        expected_session_epoch: Option<u64>,
    ) -> Result<LoginItem, String> {
        if let Some(exp) = expected_session_epoch
            && st.session_epoch != exp
        {
            return Err("会话已切换或重新锁定，已中止剩余迁移写入".to_string());
        }
        refuse_during_import(st)?;
        let profile = active_profile_from(st)
            .cloned()
            .ok_or_else(|| "未选择身份".to_string())?;
        let Some(ref root_key) = st.active_root_key else {
            return Err("保险库已锁定，请先解锁".to_string());
        };
        let vid = profile
            .vault_id_bytes()
            .ok_or_else(|| "VaultId 无效".to_string())?;
        let dev_id = profile
            .local_device_id_bytes()
            .ok_or_else(|| "DeviceId 无效".to_string())?;
        let rev_id = input
            .revision_id_bytes()
            .ok_or_else(|| "RevisionId 无效".to_string())?;

        let parents = match (previous_rev, additional_parent_rev) {
            (Some(a), Some(b)) if a != b => RecordParents::Merge(RevisionId(a), RevisionId(b)),
            (Some(a), _) => RecordParents::Edit(RevisionId(a)),
            (None, Some(b)) => RecordParents::Edit(RevisionId(b)),
            (None, None) => RecordParents::Genesis,
        };

        let header = RecordHeader {
            kind: RecordKind::ItemRevision,
            vault_id: VaultId(vid),
            key_generation: KeyGeneration::new(profile.key_generation)
                .map_err(|_| "密钥代次无效".to_string())?,
            revision_id: RevisionId(rev_id),
            parents,
            author: DeviceId(dev_id),
        };
        let payload =
            stored_bytes(&input).map_err(|e| format!("序列化条目失败：{e}"))?;
        let sealed = SealedRecord::seal(root_key, header, &payload)
            .map_err(|e| format!("加密封装条目失败：{e:?}"))?;
        let sealed_bytes = sealed
            .to_bytes()
            .map_err(|e| format!("无法保存加密记录（{e:?}）。"))?;
        let oid_hex = bytes_to_hex(
            sealed
                .object_id()
                .map_err(|_| "计算对象摘要失败".to_string())?
                .as_bytes(),
        );
        let space_id = profile.space_id();
        // Verify storage integrity BEFORE writing the new sealed object to disk (`F395`), so an
        // already-incomplete DAG or unreadable objects directory aborts cleanly without leaving
        // an unverified orphan object behind.
        let pre_digest = self.storage.objects_digest_strict(&space_id)?;
        if pre_digest != st.last_objects_digest {
            // Foreign objects appeared on disk before this write: bump `content_generation` an
            // extra time so `VaultMergeStore::saved` never fast-forwards `known_generation`
            // past an unverified disk change (`F845`).
            st.content_generation = st.content_generation.wrapping_add(1);
            let pre_rec = reconstruct_vault_state(
                root_key,
                &vid,
                profile.key_generation,
                &space_id,
                &self.storage,
            )?;
            if let Some(ref missing) = pre_rec.missing_parent_hex {
                st.last_objects_digest = [0u8; 32];
                return Err(format!("shared_storage_incomplete:{missing}"));
            }
            if pre_rec.objects_digest != pre_digest {
                st.last_objects_digest = [0u8; 32];
                return Err("shared_storage_changed_during_refresh".to_string());
            }
        }
        self.storage
            .save_sealed_object(&space_id, &oid_hex, &sealed_bytes)?;
        input.object_id_hex = oid_hex;

        self.finish_local_write_locked(st, &profile, usize::from(increment_sync_queue), false)?;
        Ok(input)
    }

    // MARK: - Stage 3: Dual-Channel Sync (LAN KFS1 + X-Wing Pairing + Synology Syncd)

    pub fn start_lan_server(self: &Arc<Self>, requested_port: u16) -> Result<u16, String> {
        {
            let st = self.lock_state()?;
            if let Some(ref srv) = st.lan_server {
                return Ok(srv.port);
            }
        }
        let delegate: Arc<dyn LanPeerDelegate> = self.clone();
        let handle = start_lan_peer_server(requested_port, delegate)?;
        let port = handle.port;
        let mut st = self.lock_state()?;
        st.lan_server = Some(handle);
        Ok(port)
    }

    pub fn stop_lan_server(&self) {
        if let Ok(mut st) = self.state.lock()
            && let Some(srv) = st.lan_server.take()
        {
            srv.stop();
        }
    }

    pub fn sync_with_transport<T, F>(
        &self,
        transport: &T,
        channel: SyncChannelKind,
        peer_id_hint: Option<String>,
        peer_name: Option<String>,
        checkpoint_verifier: Option<F>,
    ) -> Result<SyncRunSummary, String>
    where
        T: CiphertextTransport + ?Sized,
        F: FnOnce(&[String], &str) -> Result<CheckpointOutcome, String>,
    {
        let (profile, root_key_copy, vid, start_epoch) = {
            // A run that arrives during an import starts when the import has ended: what it
            // fetches is written to the object store, which the import reads on every write.
            let mut st = self.wait_out_import(self.lock_state()?)?;
            let profile = active_profile_from(&st)
                .cloned()
                .ok_or_else(|| "请先解锁身份".to_string())?;
            let rk_copy = match st.active_root_key {
                Some(ref rk) => VaultRootKey::from_bytes(*rk.as_bytes()),
                None => return Err("保险库已锁定，无法同步".to_string()),
            };
            let vid = profile
                .vault_id_bytes()
                .ok_or_else(|| "VaultId 无效".to_string())?;
            let start_epoch = st.session_epoch;
            st.is_syncing = true;
            st.sync_runs += 1;
            (profile, rk_copy, vid, start_epoch)
        };
        // Declared before the lock below is taken, so it is released after it.
        let _run = SyncRunGuard(self);

        let space_id = profile.space_id();
        let sync_res = run_sync(
            transport,
            channel,
            &root_key_copy,
            &vid,
            profile.key_generation,
            &space_id,
            &self.storage,
            checkpoint_verifier,
        );

        let mut st = self.lock_state()?;
        st.is_syncing = false;
        let (summary, mut reconstructed) = sync_res?;
        // Refuse to install decrypted items or passkey branch caches if the user locked or
        // switched identities while `run_sync` was in flight (`F362`).
        if st.active_root_key.is_none()
            || st.session_epoch != start_epoch
            || st.selected_profile_id.as_deref() != Some(profile.id.as_str())
        {
            return Ok(summary);
        }
        // Detect local concurrent writes (e.g. passkey deletion) committed during `run_sync`
        // checkpoint wait (`F363`), reload fresh from disk if needed, and ALWAYS bind
        // `st.last_objects_digest` to the EXACT object set represented by `reconstructed`.
        let live_digest = self.storage.objects_digest_strict(&space_id).ok();
        if live_digest != Some(reconstructed.objects_digest) {
            if let Some(ref rk) = st.active_root_key
                && let Ok(fresh) = reconstruct_vault_state(
                    rk,
                    &vid,
                    profile.key_generation,
                    &space_id,
                    &self.storage,
                )
                && fresh.missing_parent_hex.is_none()
            {
                reconstructed = fresh;
            } else {
                reconstructed.objects_digest = [0u8; 32];
            }
        }
        st.last_objects_digest = reconstructed.objects_digest;
        st.sync_activity_log = summary.log_lines.clone();
        let expired = reconstructed.expired_deleted_items.clone();
        apply_reconstructed_state(&mut st, &space_id, reconstructed, &self.storage);
        if !expired.is_empty()
            && let Some(p) = active_profile_from(&st).cloned()
        {
            let _ = self.purge_expired_items_locked(&mut st, &p, &expired, now_unix_ms());
        }

        if summary.missing_parent_hex.is_none()
            && let Some(p) = active_profile_mut(&mut st)
        {
            let now = now_unix_ms();
            match channel {
                SyncChannelKind::PeerDirect => {
                    let resolved_name = peer_name
                        .or_else(|| {
                            peer_id_hint
                                .as_deref()
                                .and_then(|pid| p.trusted_peers.iter().find(|tp| tp.device_id_hex == pid))
                                .map(|tp| tp.name.clone())
                        })
                        .or_else(|| p.trusted_peers.first().map(|tp| tp.name.clone()))
                        .unwrap_or_else(|| "局域网设备".to_string());
                    let target_idx = peer_id_hint
                        .as_deref()
                        .and_then(|pid| p.trusted_peers.iter().position(|tp| tp.device_id_hex == pid))
                        .or_else(|| p.trusted_peers.iter().position(|tp| tp.name == resolved_name));
                    if summary.checkpoint_verified {
                        if let Some(existing) = target_idx.and_then(|i| p.trusted_peers.get_mut(i)) {
                            existing.last_verified_at_ms = Some(now);
                            existing.pending_versions = 0;
                        }
                        p.last_peer_verified_at_ms = Some(now);
                        p.pending_peer_count =
                            p.trusted_peers.iter().map(|tp| tp.pending_versions).max().unwrap_or(0);
                    } else if summary.peer_locked_delivered {
                        if let Some(existing) = target_idx.and_then(|i| p.trusted_peers.get_mut(i)) {
                            existing.last_ciphertext_delivered_at_ms = Some(now);
                            existing.pending_versions = 0;
                        }
                        p.last_peer_delivered_at_ms = Some(now);
                        p.pending_peer_count =
                            p.trusted_peers.iter().map(|tp| tp.pending_versions).max().unwrap_or(0);
                    } else {
                        p.last_peer_verified_at_ms = None;
                    }
                }
                SyncChannelKind::SynologyHub => {
                    p.pending_hub_count = 0;
                    if let Some(ref mut hub) = p.synology_hub {
                        hub.last_synced_at_ms = Some(now);
                        hub.is_simulated_offline = false;
                    }
                }
            }
            let all = st.profiles.clone();
            self.storage.save_profiles(&all)?;
        }

        Ok(summary)
    }

    pub fn sync_with_lan_peer(
        &self,
        host: &str,
        port: u16,
        peer_display_name: Option<String>,
    ) -> Result<SyncRunSummary, String> {
        let identity = {
            let st = self.lock_state()?;
            if st.active_root_key.is_none() {
                return Err("请先解锁身份".to_string());
            }
            let profile = active_profile_from(&st)
                .ok_or_else(|| "请先解锁身份".to_string())?;
            let id = LanIdentity::from_profile(profile, false)
                .ok_or_else(|| "当前身份缺少局域网同步配置，请先完成面对面配对。".to_string())?;
            if id.contacts.is_empty() {
                return Err("请先完成面对面配对".to_string());
            }
            id
        };
        let transport = LanPeerTransport::new_authenticated(host.trim().to_string(), port, identity, None);
        let remote_name_slot: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let name_capture = Arc::clone(&remote_name_slot);
        let summary = self.sync_with_transport(
            &transport,
            SyncChannelKind::PeerDirect,
            None,
            peer_display_name.clone(),
            Some(|local_heads: &[String], local_digest: &str| {
                let res = transport.exchange_checkpoint(local_heads, false, Some(local_digest))?;
                if let Ok(mut guard) = name_capture.lock() {
                    *guard = Some(res.device_name);
                }
                if res.remote_locked {
                    if res.remote_object_digest.as_deref() == Some(local_digest) {
                        Ok(CheckpointOutcome::PeerLockedDelivered)
                    } else {
                        Ok(CheckpointOutcome::Mismatch)
                    }
                } else {
                    let lh: BTreeSet<&String> = local_heads.iter().collect();
                    let rh: BTreeSet<&String> = res.remote_heads.iter().collect();
                    if lh == rh {
                        Ok(CheckpointOutcome::Verified)
                    } else {
                        Ok(CheckpointOutcome::Mismatch)
                    }
                }
            }),
        )?;
        // Update peer timestamp under exact authenticated device ID if resolved during handshake.
        if let Some(pid) = transport.peer_id()
            && (summary.checkpoint_verified || summary.peer_locked_delivered)
            && let Ok(mut st) = self.state.lock()
            && let Some(p) = active_profile_mut(&mut st)
        {
            let now = now_unix_ms();
            let resolved_name = peer_display_name
                .or_else(|| remote_name_slot.lock().ok().and_then(|g| g.clone()));
            if let Some(tp) = p.trusted_peers.iter_mut().find(|tp| tp.device_id_hex == pid) {
                if let Some(n) = resolved_name
                    && !n.trim().is_empty()
                {
                    tp.name = n;
                }
                tp.pending_versions = 0;
                if summary.checkpoint_verified {
                    tp.last_verified_at_ms = Some(now);
                    p.last_peer_verified_at_ms = Some(now);
                } else {
                    tp.last_ciphertext_delivered_at_ms = Some(now);
                    p.last_peer_delivered_at_ms = Some(now);
                }
            }
            p.pending_peer_count =
                p.trusted_peers.iter().map(|tp| tp.pending_versions).max().unwrap_or(0);
            let all = st.profiles.clone();
            let _ = self.storage.save_profiles(&all);
        }
        Ok(summary)
    }

    // MARK: - X-Wing HPKE Face-to-Face Pairing

    pub fn start_receiving_pairing(
        self: &Arc<Self>,
        port: u16,
    ) -> Result<(u16, PairingOfferDTO, String, String), String> {
        let bound_port = self.start_lan_server(port)?;
        let dev_id_hex = {
            let st = self.lock_state()?;
            if let Some(id) = active_profile_from(&st).and_then(IdentityProfile::local_device_id_bytes)
            {
                bytes_to_hex(&id)
            } else {
                let mut r = [0u8; 16];
                let _ = fill_random(&mut r);
                bytes_to_hex(&r)
            }
        };
        let session = Arc::new(EphemeralPairingSession::start(
            self.device_name.clone(),
            dev_id_hex,
            180,
        )?);
        let offer = session.offer.clone();
        let fp = session.fingerprint.clone();
        let code = session.code.clone();
        {
            let mut st = self.lock_state()?;
            if let Some(old) = st.active_pairing.take() {
                old.cancel();
            }
            st.active_pairing = Some(session);
        }
        Ok((bound_port, offer, fp, code))
    }

    pub fn cancel_receiving_pairing(&self) {
        if let Ok(mut st) = self.state.lock()
            && let Some(old) = st.active_pairing.take()
        {
            old.cancel();
        }
    }

    pub fn fetch_peer_pairing_offer(
        &self,
        host: &str,
        port: u16,
    ) -> Result<(PairingOfferDTO, String), String> {
        let transport = LanPeerTransport::new_pairing(host.trim().to_string(), port, String::new());
        let offer = transport.fetch_pairing_offer()?;
        if offer.protocol_version != 2 {
            return Err("对端配对协议版本不兼容，请更新 Keyfold。".to_string());
        }
        let fp = compute_pairing_offer_fingerprint(&offer)?;
        Ok((offer, fp))
    }

    pub fn complete_xwing_pairing_as_sender(
        &self,
        offer: &PairingOfferDTO,
        code: &str,
        host: &str,
        port: u16,
    ) -> Result<String, String> {
        let (profile, discovery_key_b64) = {
            let mut st = self.lock_state()?;
            if st.active_root_key.is_none() {
                return Err("请先解锁要配对的身份".to_string());
            }
            let (dk, created_new, profile_snapshot) = {
                let p = active_profile_mut(&mut st)
                    .ok_or_else(|| "未选择身份".to_string())?;
                match p.lan_discovery_key.clone() {
                    Some(existing)
                        if Base64::decode_vec(&existing).map(|v| v.len()).unwrap_or(0) == 32 =>
                    {
                        (existing, false, p.clone())
                    }
                    _ => {
                        let mut raw = [0u8; 32];
                        fill_random(&mut raw).map_err(|_| "随机数生成失败".to_string())?;
                        let b64 = Base64::encode_string(&raw);
                        p.lan_discovery_key = Some(b64.clone());
                        (b64, true, p.clone())
                    }
                }
            };
            if created_new {
                let all = st.profiles.clone();
                self.storage.save_profiles(&all)?;
            }
            (profile_snapshot, dk)
        };
        let vid = profile
            .vault_id_bytes()
            .ok_or_else(|| "VaultId 无效".to_string())?;
        let dev_id = profile
            .local_device_id_bytes()
            .ok_or_else(|| "DeviceId 无效".to_string())?;
        let sender_dev_hex = bytes_to_hex(&dev_id);
        let sk = self.storage.load_secret_key(&vid)?;
        let wrapped = self.storage.load_wrapped_root_key(&profile.space_id())?;

        let mut link_secret = [0u8; 32];
        fill_random(&mut link_secret).map_err(|_| "随机数生成失败".to_string())?;
        let link_secret_b64 = Base64::encode_string(&link_secret);

        let payload = PairingSecretPayload {
            vault_id: Base64::encode_string(&vid),
            display_name: profile.display_name.clone(),
            glyph_raw: profile.glyph.as_str().to_string(),
            key_generation: profile.key_generation,
            secret_key: Base64::encode_string(sk.as_bytes()),
            wrapped_root_key: Base64::encode_string(&wrapped),
            link_secret: link_secret_b64.clone(),
            lan_discovery_key: discovery_key_b64,
            sender_device_name: self.device_name.clone(),
            sender_device_id_hex: sender_dev_hex.clone(),
        };
        let sealed = seal_pairing_payload(offer, &payload, code)?;
        let transport =
            LanPeerTransport::new_pairing(host.trim().to_string(), port, profile.space_id());
        let (remote_id, peer_name) = transport.submit_pairing_envelope(
            &sealed.encapsulated_key,
            &sealed.aad,
            &sealed.ciphertext,
            &link_secret,
            offer,
        )?;
        if remote_id == sender_dev_hex {
            return Err("无法与自身设备配对".to_string());
        }

        let mut st = self.lock_state()?;
        let item_count = st.items.len();
        if let Some(p) = active_profile_mut(&mut st) {
            p.lan_links.insert(remote_id.clone(), link_secret_b64);
            p.trusted_peers.retain(|tp| tp.device_id_hex != remote_id);
            p.trusted_peers.push(TrustedPeer {
                id: Uuid::new_v4().to_string(),
                name: peer_name.clone(),
                device_id_hex: remote_id,
                p256_fingerprint: "P256:xwing-paired".to_string(),
                mldsa65_fingerprint: "MLDSA65:xwing-paired".to_string(),
                last_verified_at_ms: None,
                last_ciphertext_delivered_at_ms: None,
                pending_versions: item_count,
            });
            p.pending_peer_count = p.pending_peer_count.max(item_count);
            p.last_peer_verified_at_ms = None;
            let all = st.profiles.clone();
            self.storage.save_profiles(&all)?;
        }
        Ok(peer_name)
    }

    fn import_paired_payload(&self, payload: PairingSecretPayload) -> Result<String, String> {
        let vid: [u8; 16] = Base64::decode_vec(&payload.vault_id)
            .map_err(|_| "无效 VaultId".to_string())?
            .try_into()
            .map_err(|_| "VaultId 长度必须为 16 字节".to_string())?;
        let sk_arr: [u8; 32] = Base64::decode_vec(&payload.secret_key)
            .map_err(|_| "配对信息有误，请重新配对。".to_string())?
            .try_into()
            .map_err(|_| "收到的配对信息不完整，请重新配对。".to_string())?;
        let link_secret_bytes = Base64::decode_vec(&payload.link_secret)
            .map_err(|_| "配对信道密钥无效".to_string())?;
        let discovery_bytes = Base64::decode_vec(&payload.lan_discovery_key)
            .map_err(|_| "配对发现密钥无效".to_string())?;
        if link_secret_bytes.len() != 32 || discovery_bytes.len() != 32 {
            return Err("配对密钥长度非法".to_string());
        }
        let wrapped = Base64::decode_vec(&payload.wrapped_root_key)
            .map_err(|_| "无法读取收到的解锁信息，请重新配对。".to_string())?;
        if wrapped.len() != 115 || wrapped.get(0..4) != Some(b"KFW1") {
            return Err("收到的 root-wrap 信封非法".to_string());
        }
        if !LanIdentity::valid_device_id(&payload.sender_device_id_hex) || payload.key_generation == 0 {
            return Err("配对发送方设备信息非法".to_string());
        }

        let sk = SecretKey::from_bytes(sk_arr);

        let mut local_dev = [0u8; 16];
        fill_random(&mut local_dev).map_err(|_| "随机数生成失败".to_string())?;

        let mut st = self.lock_state()?;
        let peer = TrustedPeer {
            id: Uuid::new_v4().to_string(),
            name: payload.sender_device_name.clone(),
            device_id_hex: payload.sender_device_id_hex.clone(),
            p256_fingerprint: "P256:xwing-paired".to_string(),
            mldsa65_fingerprint: "MLDSA65:xwing-paired".to_string(),
            last_verified_at_ms: None,
            last_ciphertext_delivered_at_ms: None,
            pending_versions: 0,
        };

        let existing_idx = st
            .profiles
            .iter()
            .position(|p| p.vault_id_bytes() == Some(vid));
        let profile = if let Some(idx) = existing_idx {
            let existing_sk = self.storage.load_secret_key(&vid)?;
            if existing_sk.as_bytes() != sk.as_bytes() {
                return Err("现有身份密钥不匹配，已拒绝覆写".to_string());
            }
            if let Some(p) = st.profiles.get_mut(idx) {
                if p.key_generation != payload.key_generation {
                    return Err("现有身份密钥代次不匹配".to_string());
                }
                if p.lan_discovery_key.is_none() {
                    p.lan_discovery_key = Some(payload.lan_discovery_key.clone());
                }
                p.lan_links
                    .insert(payload.sender_device_id_hex.clone(), payload.link_secret.clone());
                p.trusted_peers
                    .retain(|tp| tp.device_id_hex != payload.sender_device_id_hex);
                p.trusted_peers.push(peer);
                p.clone()
            } else {
                return Err("身份索引越界".to_string());
            }
        } else {
            self.storage.save_secret_key(&vid, &sk)?;
            let mut unique_name = payload.display_name.clone();
            if st.profiles.iter().any(|p| p.display_name == unique_name) {
                unique_name = format!("{} · 配对", payload.display_name);
            }
            let mut links = BTreeMap::new();
            links.insert(payload.sender_device_id_hex.clone(), payload.link_secret.clone());
            let created = IdentityProfile {
                id: Uuid::new_v4().to_string(),
                vault_id_base64: Base64::encode_string(&vid),
                display_name: unique_name,
                glyph: IdentityGlyph::from_raw(&payload.glyph_raw),
                key_generation: payload.key_generation.max(1),
                local_device_id_base64: Base64::encode_string(&local_dev),
                created_at_ms: now_unix_ms(),
                trusted_peers: vec![peer],
                synology_hub: None,
                last_peer_verified_at_ms: None,
                last_peer_delivered_at_ms: None,
                pending_peer_count: 0,
                pending_hub_count: 0,
                has_conflict: false,
                conflict_item_title: None,
                missing_parent_hex: None,
                sync_while_locked: true,
                unverified_locked_object_count: 0,
                default_account_ids: BTreeMap::new(),
                lan_discovery_key: Some(payload.lan_discovery_key.clone()),
                lan_links: links,
            };
            st.profiles.push(created.clone());
            created
        };

        let local_dev_hex = profile
            .local_device_id_bytes()
            .map(|b| bytes_to_hex(&b))
            .ok_or_else(|| "本机设备 ID 无效".to_string())?;
        if local_dev_hex == payload.sender_device_id_hex {
            return Err("无法与自身设备配对".to_string());
        }

        self.storage
            .save_wrapped_root_key(&profile.space_id(), &wrapped)?;
        self.storage.save_profiles(&st.profiles)?;
        st.browser_access.cancel();
        st.cli_access.invalidate_all();
        st.selected_profile_id = Some(profile.id);
        st.password_verified_at = 0;
        st.active_root_key = None;
        st.session_epoch = st.session_epoch.wrapping_add(1);
        st.reset_preview_session();
        st.vaults.clear();
        st.items.clear();
        st.archived_items.clear();
        st.deleted_items.clear();
        st.conflicts.clear();
        st.item_head_branches.clear();
        st.last_objects_digest = [0u8; 32];
        st.last_paired_notice = Some(format!(
            "已接收身份「{}」，请输入主密码解锁。",
            profile.display_name
        ));
        if let Some(old) = st.active_pairing.take() {
            old.cancel();
        }
        Ok(local_dev_hex)
    }

    // MARK: - Explicit 2-Parent Conflict Merge & Demo Conflict Generator

    pub fn trigger_concurrent_conflict_demo(&self) -> Result<(), String> {
        let (base, profile, rk_copy) = {
            let st = self.lock_state()?;
            let profile = active_profile_from(&st)
                .cloned()
                .ok_or_else(|| "请先解锁身份".to_string())?;
            let Some(ref rk) = st.active_root_key else {
                return Err("请先解锁身份".to_string());
            };
            let base = st
                .items
                .first()
                .cloned()
                .ok_or_else(|| "请先至少添加一条凭据再模拟并发冲突".to_string())?;
            (base, profile, VaultRootKey::from_bytes(*rk.as_bytes()))
        };
        let vid = profile
            .vault_id_bytes()
            .ok_or_else(|| "VaultId 无效".to_string())?;
        let local_dev = profile
            .local_device_id_bytes()
            .ok_or_else(|| "DeviceId 无效".to_string())?;
        let base_rev = base
            .revision_id_bytes()
            .ok_or_else(|| "基础修订号无效".to_string())?;

        let mut remote_dev = [0u8; 16];
        let mut local_rev = [0u8; 32];
        let mut remote_rev = [0u8; 32];
        fill_random(&mut remote_dev).map_err(|_| "随机数生成失败".to_string())?;
        fill_random(&mut local_rev).map_err(|_| "随机数生成失败".to_string())?;
        fill_random(&mut remote_rev).map_err(|_| "随机数生成失败".to_string())?;

        let now = now_unix_ms();
        let mut local_branch = base.clone();
        local_branch.revision_id_base64 = Base64::encode_string(&local_rev);
        local_branch.password = format!("{}_win", base.password);
        local_branch.notes = format!(
            "{}Windows 本机离线更新了凭据",
            if base.notes.is_empty() {
                String::new()
            } else {
                format!("{}\n", base.notes)
            }
        );
        local_branch.updated_at_ms = now;
        local_branch.author_device_name = self.device_name.clone();

        let mut remote_branch = base.clone();
        remote_branch.revision_id_base64 = Base64::encode_string(&remote_rev);
        remote_branch.password = format!("{}_mac", base.password);
        remote_branch.notes = format!(
            "{}MacBook Pro 离线更新了凭据",
            if base.notes.is_empty() {
                String::new()
            } else {
                format!("{}\n", base.notes)
            }
        );
        remote_branch.updated_at_ms = now.saturating_sub(30_000);
        remote_branch.author_device_name = "MacBook Pro".to_string();

        let kgen =
            KeyGeneration::new(profile.key_generation).map_err(|_| "密钥代次无效".to_string())?;
        let sealed_a = SealedRecord::seal(
            &rk_copy,
            RecordHeader {
                kind: RecordKind::ItemRevision,
                vault_id: VaultId(vid),
                key_generation: kgen,
                revision_id: RevisionId(local_rev),
                parents: RecordParents::Edit(RevisionId(base_rev)),
                author: DeviceId(local_dev),
            },
            &stored_bytes(&local_branch).map_err(|e| e.to_string())?,
        )
        .map_err(|e| format!("封装分支 A 失败：{e:?}"))?;
        let sealed_b = SealedRecord::seal(
            &rk_copy,
            RecordHeader {
                kind: RecordKind::ItemRevision,
                vault_id: VaultId(vid),
                key_generation: kgen,
                revision_id: RevisionId(remote_rev),
                parents: RecordParents::Edit(RevisionId(base_rev)),
                author: DeviceId(remote_dev),
            },
            &stored_bytes(&remote_branch).map_err(|e| e.to_string())?,
        )
        .map_err(|e| format!("封装分支 B 失败：{e:?}"))?;

        let space_id = profile.space_id();
        let oid_a = bytes_to_hex(
            sealed_a
                .object_id()
                .map_err(|_| "计算摘要失败".to_string())?
                .as_bytes(),
        );
        let oid_b = bytes_to_hex(
            sealed_b
                .object_id()
                .map_err(|_| "计算摘要失败".to_string())?
                .as_bytes(),
        );
        // Written under the state lock, so the two branches cannot land inside an import.
        let mut st = self.lock_state()?;
        refuse_during_import(&st)?;
        self.storage.save_sealed_object(
            &space_id,
            &oid_a,
            &sealed_a.to_bytes().map_err(|_| "编码失败".to_string())?,
        )?;
        self.storage.save_sealed_object(
            &space_id,
            &oid_b,
            &sealed_b.to_bytes().map_err(|_| "编码失败".to_string())?,
        )?;

        let reconstructed = reconstruct_vault_state(
            &rk_copy,
            &vid,
            profile.key_generation,
            &space_id,
            &self.storage,
        )?;
        st.last_objects_digest = reconstructed.objects_digest;
        apply_reconstructed_state(&mut st, &space_id, reconstructed, &self.storage);
        st.sync_activity_log = vec![
            format!(
                "MacBook Pro 上的版本 {} 与本机版本 {} 不同。",
                remote_branch.short_revision_hex(),
                local_branch.short_revision_hex()
            ),
            "两个版本都已保留，请选择要使用的版本。"
                .to_string(),
        ];
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn resolve_conflict(
        &self,
        item_id: &str,
        title: String,
        domain: String,
        username: String,
        password: String,
        notes: String,
        sections: Vec<FieldSection>,
        item_kind: Option<VaultItemKind>,
        dev_meta: Option<DevCredentialMeta>,
    ) -> Result<LoginItem, String> {
        self.resolve_conflict_from_revision(
            item_id, None, title, domain, username, password, notes, sections, item_kind, dev_meta,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn resolve_conflict_from_revision(
        &self,
        item_id: &str,
        selected_revision: Option<&str>,
        title: String,
        domain: String,
        username: String,
        password: String,
        notes: String,
        sections: Vec<FieldSection>,
        item_kind: Option<VaultItemKind>,
        dev_meta: Option<DevCredentialMeta>,
    ) -> Result<LoginItem, String> {
        let (conflict_epoch, profile, conflict) = {
            let st = self.lock_state()?;
            if st.active_root_key.is_none() {
                return Err("保险库已锁定".to_string());
            }
            let profile = active_profile_from(&st)
                .cloned()
                .ok_or_else(|| "未选择身份".to_string())?;
            let conflict = st
                .conflicts
                .iter()
                .find(|c| c.id == item_id)
                .cloned()
                .ok_or_else(|| "未找到待合并的冲突条目".to_string())?;
            (st.session_epoch, profile, conflict)
        };
        let branch_a = conflict.branches.iter()
            .find(|b| selected_revision.is_none_or(|id| b.revision_id_base64 == id))
            .ok_or_else(|| "未找到待合并的冲突条目".to_string())?;
        let branch_b = conflict.branches.iter()
            .find(|b| b.revision_id_base64 != branch_a.revision_id_base64)
            .ok_or_else(|| "冲突分支数量不足".to_string())?;
        let rev_a = branch_a
            .revision_id_bytes()
            .ok_or_else(|| "分支 A 修订号无效".to_string())?;
        let rev_b = branch_b
            .revision_id_bytes()
            .ok_or_else(|| "分支 B 修订号无效".to_string())?;

        let mut new_rev = [0u8; 32];
        fill_random(&mut new_rev).map_err(|_| "随机数生成失败".to_string())?;
        let now = now_unix_ms();

        let resolved_domains = if domain.trim().is_empty() {
            Vec::new()
        } else {
            keyfold_migration::domain::extract_domains_lossy(&[domain.as_str()])
        };
        // Lossless union of Passkeys across the merged DAG branches, combining complementary
        // UV/non-UV HMAC extensions whenever `(rpId, credentialId, privateKeyPkcs8)` match (`F219`).
        let merged_passkeys = union_passkey_records(&[], &[branch_a.clone(), branch_b.clone()]);
        let merged = LoginItem {
            record_type: "item".to_string(),
            id: item_id.to_string(),
            vault_id: branch_a.vault_id.clone(),
            is_deleted: false,
            deleted_at_ms: None,
            is_permanently_deleted: false,
            is_archived: false,
            archived_at_ms: None,
            item_kind: item_kind.unwrap_or(branch_a.item_kind),
            title: title.trim().to_string(),
            domains: resolved_domains,
            username: username.trim().to_string(),
            password,
            notes: notes.trim().to_string(),
            dev_meta: dev_meta.unwrap_or_else(|| branch_a.dev_meta.clone()),
            is_favorite: conflict.branches.iter().any(|b| b.is_favorite),
            sections: if sections.is_empty() {
                vec![FieldSection {
                    id: Uuid::new_v4().to_string(),
                    name: String::new(),
                    fields: Vec::new(),
                }]
            } else {
                sections
            },
            passkeys: merged_passkeys,
            updated_at_ms: now,
            last_used_at_ms: now,
            revision_id_base64: Base64::encode_string(&new_rev),
            object_id_hex: String::new(),
            author_device_name: self.device_name.clone(),
            key_generation: profile.key_generation,
            dual_signature_verified: false,
            head_revision_ids: Vec::new(),
            resolved_endpoint: None,
        };

        let saved = self.persist_sealed_update_for_session(
            merged,
            Some(rev_a),
            Some(rev_b),
            true,
            Some(conflict_epoch),
        )?;
        if let Ok(mut st) = self.state.lock() {
            st.sync_activity_log.push(format!(
                "已保存所选版本 {}，冲突已解决。",
                saved.short_revision_hex()
            ));
        }
        Ok(saved)
    }

    // MARK: - Offline Emergency Kit Recovery (`KF1-...`)

    #[allow(clippy::too_many_arguments)]
    pub fn recover_identity(
        &self,
        display_name: &str,
        glyph: IdentityGlyph,
        emergency_kit: &str,
        master_password: &str,
        wrapped_root_bytes: &[u8],
        synology_endpoint: Option<String>,
        synology_token: Option<String>,
    ) -> Result<IdentityProfile, String> {
        let trimmed = display_name.trim();
        if trimmed.is_empty() || master_password.is_empty() {
            return Err("请填写身份名称与主密码".to_string());
        }
        let sk = SecretKey::from_emergency_kit_string(emergency_kit)
            .map_err(|_| "应急卡内容有误，请核对全部 14 组字符。".to_string())?;
        let wrapped = WrappedRootKey::from_bytes(wrapped_root_bytes)
            .map_err(|_| "无法读取备份中的解锁信息，请检查备份文件。".to_string())?;
        let vid = wrapped.vault_id.0;
        let root_key = wrapped
            .open_with_password(master_password, &sk, VaultId(vid))
            .map_err(|_| "恢复失败，请确认主密码、应急卡和备份属于同一身份。".to_string())?;

        let hub = synology_endpoint
            .filter(|e| !e.trim().is_empty())
            .map(|ep| SynologyHubConfig {
                endpoint_url: ep.trim().to_string(),
                tls_fingerprint: "verified-on-connect".to_string(),
                device_auth_public_key_fingerprint: "P256:windows".to_string(),
                auth_token: synology_token
                    .filter(|t| !t.trim().is_empty())
                    .unwrap_or_else(|| "keyfold-dev-token".to_string()),
                is_approved_by_dsm: true,
                is_simulated_offline: false,
                last_synced_at_ms: None,
                request_code: None,
            });

        let mut st = self.lock_state()?;
        self.install_recovered(&mut st, Recovered {
            display_name: trimmed,
            glyph,
            secret_key: &sk,
            wrap: &wrapped,
            wrap_bytes: wrapped_root_bytes,
            root_key,
            hub,
            require_complete: false,
            master_password,
        })
    }

    /// Installs an identity whose root key was just opened, and unlocks it. The profile
    /// is published last, so a failure leaves no half-restored identity behind.
    fn install_recovered(&self, st: &mut VaultState, r: Recovered<'_>) -> Result<IdentityProfile, String> {
        let vid = r.wrap.vault_id.0;
        let space_id = r.wrap.vault_id.to_space_id_string();
        let generation = r.wrap.key_generation.get();
        let reconstructed = reconstruct_vault_state(&r.root_key, &vid, generation, &space_id, &self.storage)?;
        if r.require_complete && (reconstructed.missing_parent_hex.is_some() || reconstructed.vaults.is_empty()) {
            return Err("backup.damaged".to_string());
        }

        let mut profiles = st.profiles.clone();
        let profile = if let Some(existing) = profiles.iter().find(|p| p.vault_id_bytes() == Some(vid)) {
            existing.clone()
        } else {
            let mut dev_id = [0u8; 16];
            let mut discovery_key = [0u8; 32];
            fill_random(&mut dev_id).map_err(|_| "随机数生成失败".to_string())?;
            fill_random(&mut discovery_key).map_err(|_| "随机数生成失败".to_string())?;
            let created = IdentityProfile {
                id: Uuid::new_v4().to_string(),
                vault_id_base64: Base64::encode_string(&vid),
                display_name: r.display_name.to_string(),
                glyph: r.glyph,
                key_generation: generation,
                local_device_id_base64: Base64::encode_string(&dev_id),
                created_at_ms: now_unix_ms(),
                trusted_peers: Vec::new(),
                synology_hub: r.hub,
                last_peer_verified_at_ms: None,
                last_peer_delivered_at_ms: None,
                pending_peer_count: 0,
                pending_hub_count: 0,
                has_conflict: false,
                conflict_item_title: None,
                missing_parent_hex: None,
                sync_while_locked: true,
                unverified_locked_object_count: 0,
                default_account_ids: BTreeMap::new(),
                lan_discovery_key: Some(Base64::encode_string(&discovery_key)),
                lan_links: BTreeMap::new(),
            };
            profiles.push(created.clone());
            created
        };

        self.storage.save_secret_key(&vid, r.secret_key)?;
        self.storage.save_wrapped_root_key(&space_id, r.wrap_bytes)?;
        self.storage.save_profiles(&profiles)?;
        let _ = device_unlock::remove(self.storage.root_dir(), &vid);

        st.profiles = profiles;
        st.browser_access.cancel();
        st.cli_access.invalidate_all();
        st.active_root_key = Some(r.root_key);
        st.last_active = Instant::now();
        st.password_verified_at = device_unlock::now();
        st.weak_password = master_password::check(r.master_password, &profile.display_name).is_err();
        st.session_epoch = st.session_epoch.wrapping_add(1);
        st.reset_preview_session();
        st.item_head_branches.clear();
        st.selected_profile_id = Some(profile.id.clone());
        st.last_objects_digest = reconstructed.objects_digest;
        apply_reconstructed_state(st, &space_id, reconstructed, &self.storage);
        Ok(profile)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn recover_identity_from_hub(
        &self,
        display_name: &str,
        glyph: IdentityGlyph,
        emergency_kit: &str,
        master_password: &str,
        space_id: &str,
        endpoint_url: &str,
        auth_token: &str,
    ) -> Result<IdentityProfile, String> {
        let clean_space = space_id.trim();
        if !clean_space.starts_with("sp_") || clean_space.len() != 35 {
            return Err("匿名空间 ID 格式无效（应为 sp_ 开头的 35 位标识）".to_string());
        }
        let client = SynologyHubClient::new(endpoint_url, clean_space, auth_token)?;
        let wrapped = client.fetch_root_wrap()?;
        let profile = self.recover_identity(
            display_name,
            glyph,
            emergency_kit,
            master_password,
            &wrapped,
            Some(endpoint_url.trim().to_string()),
            Some(auth_token.to_string()),
        )?;
        let summary = self.sync_with_transport::<_, fn(&[String], &str) -> Result<CheckpointOutcome, String>>(
            &client,
            SyncChannelKind::SynologyHub,
            None,
            None,
            None,
        )?;
        if summary.missing_parent_hex.is_some() || self.snapshot()?.vaults.is_empty() {
            return Err("sync.restoreIncomplete".into());
        }
        Ok(profile)
    }

    // MARK: - Synology / Self-Hosted `keyfold-syncd` Hub Controls

    pub fn bind_synology_hub(
        &self,
        endpoint_url: &str,
        auth_token: &str,
        approve_immediately: bool,
    ) -> Result<IdentityProfile, String> {
        self.store_hub(endpoint_url, auth_token, approve_immediately, None)
    }

    fn store_hub(
        &self,
        endpoint_url: &str,
        auth_token: &str,
        approve_immediately: bool,
        request_code: Option<String>,
    ) -> Result<IdentityProfile, String> {
        let mut st = self.lock_state()?;
        let item_count = st.items.len();
        let Some(p) = active_profile_mut(&mut st) else {
            return Err("未选择身份".to_string());
        };
        let dev_short = p
            .local_device_id_bytes()
            .and_then(|b| b.get(..4).map(bytes_to_hex))
            .unwrap_or_else(|| "win0".to_string());
        p.synology_hub = Some(SynologyHubConfig {
            endpoint_url: endpoint_url.trim().to_string(),
            tls_fingerprint: "3E77 9BF1 81A4 5D28 700E 3AB2 1190 44FC".to_string(),
            device_auth_public_key_fingerprint: format!("P256:win-{dev_short}"),
            auth_token: if auth_token.trim().is_empty() {
                "keyfold-dev-token".to_string()
            } else {
                auth_token.trim().to_string()
            },
            is_approved_by_dsm: approve_immediately,
            is_simulated_offline: false,
            last_synced_at_ms: None,
            request_code,
        });
        if approve_immediately {
            p.pending_hub_count = item_count.max(1);
        }
        let updated = p.clone();
        let all = st.profiles.clone();
        self.storage.save_profiles(&all)?;
        Ok(updated)
    }

    /// Asks the sync center for access. An administrator approves it in the center's console.
    pub fn request_hub_access(&self, endpoint_url: &str) -> Result<(), String> {
        let endpoint = endpoint_url.trim();
        if evaluate_network_safety(endpoint) == SynologyNetworkSafety::InvalidUrl {
            return Err("sync.hubAddressInvalid".into());
        }
        let (profile, started_in) = {
            let st = self.lock_state()?;
            let p = active_profile_from(&st)
                .filter(|_| st.active_root_key.is_some())
                .cloned()
                .ok_or_else(|| "请先解锁身份".to_string())?;
            (p, st.session_epoch)
        };
        if profile.synology_hub.as_ref().is_some_and(|h| h.is_approved_by_dsm) {
            return Ok(());
        }
        let pending = SynologyHubClient::new(endpoint, &profile.space_id(), "")?.request_access(&self.device_name)?;
        // Locked or switched meanwhile. The unused request expires in the center.
        if self.lock_state()?.session_epoch != started_in {
            return Ok(());
        }
        self.store_hub(endpoint, &pending.token, false, Some(pending.code)).map(|_| ())
    }

    /// Checks a request that is still waiting. A rejection removes it from this device. The caller
    /// starts the first sync after an approval.
    pub fn check_hub_access(&self) -> Result<Answer, String> {
        let (space_id, hub, started_in) = {
            let st = self.lock_state()?;
            let waiting = active_profile_from(&st)
                .filter(|_| st.active_root_key.is_some())
                .and_then(|p| Some((p.space_id(), p.synology_hub.clone().filter(SynologyHubConfig::is_waiting_for_approval)?)));
            let Some((space_id, hub)) = waiting else {
                return Ok(Answer::Unknown);
            };
            (space_id, hub, st.session_epoch)
        };
        let answer = SynologyHubClient::new(&hub.endpoint_url, &space_id, &hub.auth_token)?.access_answer();
        {
            let st = self.lock_state()?;
            let current = active_profile_from(&st).and_then(|p| p.synology_hub.as_ref());
            if st.session_epoch != started_in || current != Some(&hub) {
                return Ok(Answer::Unknown);
            }
        }
        match answer {
            Answer::Approved => {
                self.bind_synology_hub(&hub.endpoint_url, &hub.auth_token, true)?;
            }
            Answer::Rejected => self.cancel_hub_request()?,
            Answer::Waiting | Answer::Unknown => {}
        }
        Ok(answer)
    }

    pub fn cancel_hub_request(&self) -> Result<(), String> {
        let mut st = self.lock_state()?;
        if let Some(p) = active_profile_mut(&mut st)
            && p.synology_hub.as_ref().is_some_and(SynologyHubConfig::is_waiting_for_approval)
        {
            p.synology_hub = None;
            let all = st.profiles.clone();
            self.storage.save_profiles(&all)?;
        }
        Ok(())
    }

    pub fn run_synology_async_sync(&self) -> Result<SyncRunSummary, String> {
        let (profile, hub, started_in) = {
            let st = self.lock_state()?;
            let p = active_profile_from(&st)
                .cloned()
                .ok_or_else(|| "请先解锁身份".to_string())?;
            let h = p
                .synology_hub
                .clone()
                .filter(|h| h.is_approved_by_dsm)
                .ok_or_else(|| "尚未绑定或批准自建同步中心".to_string())?;
            (p, h, st.session_epoch)
        };
        let client = SynologyHubClient::new(&hub.endpoint_url, &profile.space_id(), &hub.auth_token)?;
        self.storage.upload_wrap(&profile.space_id(), &client)?;
        match self.sync_with_transport::<_, fn(&[String], &str) -> Result<CheckpointOutcome, String>>(
            &client,
            SyncChannelKind::SynologyHub,
            None,
            None,
            None,
        ) {
            Ok(sum) => Ok(sum),
            Err(err) => {
                // A run that ended because its session did (lock, another identity) says
                // nothing about the hub, and the identity unlocked now is not the one it
                // ran for: its hub state and its log are left alone.
                if let Ok(mut st) = self.state.lock()
                    && st.session_epoch == started_in
                    && active_profile_from(&st).is_some_and(|p| p.id == profile.id)
                {
                    if let Some(p) = active_profile_mut(&mut st)
                        && let Some(ref mut h) = p.synology_hub
                    {
                        h.is_simulated_offline = true;
                    }
                    st.sync_activity_log = vec![
                        format!("[离线保护] 无法连接自建中心 {}：{err}", hub.host_display()),
                        "更改已保存在本机，网络恢复后可继续同步。".to_string(),
                    ];
                    let all = st.profiles.clone();
                    let _ = self.storage.save_profiles(&all);
                }
                Err(err)
            }
        }
    }

    /// Blind-ciphertext bidirectional Synology Hub sync while LOCKED (zero VaultRootKey, zero SecretKey).
    pub fn sync_synology_hub_while_locked(
        &self,
        identity_id: Option<&str>,
    ) -> Result<BlindSyncResult, String> {
        let (profile, hub, vid) = {
            let mut st = self.lock_state()?;
            if st.active_root_key.is_some() {
                return Err("保险库已解锁，请直接执行常规同步".to_string());
            }
            let p = match identity_id {
                Some(id) => st.profiles.iter().find(|p| p.id == id).cloned(),
                None => active_profile_from(&st).cloned(),
            }
            .ok_or_else(|| "未找到目标身份".to_string())?;
            if !p.sync_while_locked {
                return Err("该身份已关闭锁定同步".to_string());
            }
            let h = p
                .synology_hub
                .clone()
                .filter(|h| h.is_approved_by_dsm)
                .ok_or_else(|| "尚未绑定或批准自建同步中心".to_string())?;
            let vid = p
                .vault_id_bytes()
                .ok_or_else(|| "VaultId 无效".to_string())?;
            st.is_syncing = true;
            st.sync_runs += 1;
            (p, h, vid)
        };
        // It may still be storing objects after the identity is unlocked and an import asked for.
        let _run = SyncRunGuard(self);

        let space_id = profile.space_id();
        let client = SynologyHubClient::new(&hub.endpoint_url, &space_id, &hub.auth_token);
        let run_res: Result<BlindSyncResult, String> = (|| {
            let client = client?;
            let local_digest = self.storage.objects_digest_hex(&space_id);
            self.storage.upload_wrap(&space_id, &client)?;
            if let Ok(summary) = client.fetch_summary()
                && summary.object_digest == local_digest
                && summary.has_root_wrap
            {
                return Ok(BlindSyncResult {
                    uploaded: 0,
                    downloaded: 0,
                    skipped: summary.object_count,
                    object_digest: local_digest,
                });
            }
            run_blind_sync_while_locked(
                &client,
                SyncChannelKind::SynologyHub,
                &vid,
                profile.key_generation,
                &space_id,
                &self.storage,
            )
        })();

        let mut st = self.lock_state()?;
        st.is_syncing = false;
        match run_res {
            Ok(res) => {
                if st.active_root_key.is_none()
                    && let Some(p) = st.profiles.iter_mut().find(|p| p.id == profile.id)
                {
                    p.pending_hub_count = 0;
                    p.unverified_locked_object_count =
                        p.unverified_locked_object_count.saturating_add(res.downloaded);
                    if let Some(ref mut h) = p.synology_hub {
                        h.last_synced_at_ms = Some(now_unix_ms());
                        h.is_simulated_offline = false;
                    }
                    st.locked_sync_notice = Some(format!(
                        "已完成密文同步（上传 {} 项，接收 {} 项），解锁后自动校验生效。",
                        res.uploaded, res.downloaded
                    ));
                    let all = st.profiles.clone();
                    let _ = self.storage.save_profiles(&all);
                }
                Ok(res)
            }
            Err(err) => {
                if st.active_root_key.is_none()
                    && let Some(p) = st.profiles.iter_mut().find(|p| p.id == profile.id)
                    && let Some(ref mut h) = p.synology_hub
                {
                    h.is_simulated_offline = true;
                    let all = st.profiles.clone();
                    let _ = self.storage.save_profiles(&all);
                }
                Err(err)
            }
        }
    }

    pub fn unbind_synology_hub(&self) -> Result<(), String> {
        let mut st = self.lock_state()?;
        if let Some(p) = active_profile_mut(&mut st) {
            p.synology_hub = None;
            p.pending_hub_count = 0;
            p.missing_parent_hex = None;
            let all = st.profiles.clone();
            self.storage.save_profiles(&all)?;
        }
        Ok(())
    }

    // MARK: - Rust TOTP, Universal OTP Import (Text / Image QR / OS Clipboard) & CSPRNG Helpers

    pub fn compute_live_totp(secret: &str) -> Result<(String, String, u64), String> {
        let (digits, formatted, remaining_secs, _, _) = Self::compute_live_totp_precise(secret)?;
        Ok((digits, formatted, remaining_secs))
    }

    pub fn compute_live_totp_precise(
        secret: &str,
    ) -> Result<(String, String, u64, u64, u64), String> {
        Self::compute_live_totp_at_ms(secret, now_unix_ms())
    }

    pub fn compute_live_totp_at_ms(
        secret: &str,
        now_ms: u64,
    ) -> Result<(String, String, u64, u64, u64), String> {
        let live = Self::live_totp_response(secret, now_ms)?;
        Ok((live.digits, live.formatted, live.remaining_seconds, live.remaining_ms, live.expires_at_ms))
    }

    pub(crate) fn live_totp_response(secret: &str, now_ms: u64) -> Result<LiveTotp, String> {
        let now_secs = now_ms / 1000;
        let code = compute_totp(secret.trim(), now_secs, 30, TotpAlgorithm::Sha1)
            .map_err(|_| "验证码密钥或链接无效，请重新复制。".to_string())?;
        let formatted = match (code.digits.get(..3), code.digits.get(3..)) {
            (Some(a), Some(b)) if code.digits.len() == 6 => format!("{a} {b}"),
            _ => code.digits.clone(),
        };
        let remaining_secs = u64::from(code.remaining_seconds);
        let expires_at_ms = now_secs.saturating_add(remaining_secs).saturating_mul(1000);
        let remaining_ms = expires_at_ms.saturating_sub(now_ms);
        Ok(LiveTotp {
            digits: code.digits,
            formatted,
            period: code.period,
            remaining_seconds: remaining_secs,
            remaining_ms,
            expires_at_ms,
        })
    }

    pub fn import_otp_from_text(raw: &str, source: &str) -> Result<OtpImportResult, String> {
        let (parsed, stored) = prepare_single_otp_import(raw)
            .map_err(|_| "没有找到有效的验证码密钥或设置链接。".to_string())?;
        let code = compute_totp(&stored, now_unix_secs(), parsed.period, parsed.algorithm)
            .map_err(|_| "无法生成动态验证码。".to_string())?;
        let formatted = match (code.digits.get(..3), code.digits.get(3..)) {
            (Some(a), Some(b)) if code.digits.len() == 6 => format!("{a} {b}"),
            _ => code.digits.clone(),
        };
        Ok(OtpImportResult {
            secret: stored,
            issuer: parsed.issuer,
            account: parsed.account,
            period: parsed.period,
            digits: parsed.digits,
            source: source.to_string(),
            live_code: code.digits,
            live_formatted: formatted,
            remaining_seconds: u64::from(code.remaining_seconds),
        })
    }

    pub fn import_otp_from_rgba(
        rgba: &[u8],
        width: usize,
        height: usize,
        source: &str,
    ) -> Result<OtpImportResult, String> {
        let gray = crate::qr_decode::rgba_to_gray(rgba, width, height)?;
        let qr_text = crate::qr_decode::decode_qr_from_gray(&gray, width, height)?;
        Self::import_otp_from_text(&qr_text, source)
    }

    pub fn import_otp_from_dib_or_bmp(raw: &[u8], source: &str) -> Result<OtpImportResult, String> {
        let (width, height, gray) = crate::qr_decode::decode_dib_or_bmp_to_gray(raw)?;
        let qr_text = crate::qr_decode::decode_qr_from_gray(&gray, width, height)?;
        Self::import_otp_from_text(&qr_text, source)
    }

    pub fn import_otp_from_clipboard() -> Result<OtpImportResult, String> {
        match platform_win::read_clipboard_otp_payload()? {
            platform_win::ClipboardOtpPayload::Text(text) => {
                Self::import_otp_from_text(&text, "clipboard_text")
            }
            platform_win::ClipboardOtpPayload::ImageGray {
                width,
                height,
                gray,
            } => {
                let qr_text = crate::qr_decode::decode_qr_from_gray(&gray, width, height)?;
                Self::import_otp_from_text(&qr_text, "clipboard_image")
            }
            platform_win::ClipboardOtpPayload::Empty => {
                Err("剪贴板为空，请先复制 TOTP 密钥、otpauth:// 链接或二维码截图".to_string())
            }
        }
    }

    pub fn generate_password(mode: &str, length: usize, include_symbols: bool, word_count: usize) -> Result<String, String> {
        if mode == "passphrase" {
            generate_passphrase(word_count.clamp(4, 10))
                .map(|z| z.to_string())
                .map_err(|_| "生成词组失败".to_string())
        } else {
            generate_random_password(length.clamp(12, 64), include_symbols)
                .map(|z| z.to_string())
                .map_err(|_| "生成随机密码失败".to_string())
        }
    }
}

impl LanPeerDelegate for VaultController {
    fn identities(&self) -> Vec<LanIdentity> {
        let Ok(st) = self.state.lock() else {
            return Vec::new();
        };
        if st.active_root_key.is_some() {
            // Unlocked: strict single-identity isolation!
            return active_profile_from(&st)
                .and_then(|p| LanIdentity::from_profile(p, false))
                .filter(|id| !id.contacts.is_empty())
                .into_iter()
                .collect();
        }
        // Locked: blind-ciphertext mode for paired identities with `sync_while_locked == true`.
        st.profiles
            .iter()
            .filter(|p| p.sync_while_locked)
            .filter_map(|p| LanIdentity::from_profile(p, true))
            .filter(|id| !id.contacts.is_empty())
            .collect()
    }

    fn device_name(&self) -> String {
        self.device_name.clone()
    }

    fn list_objects(&self, space_id: &str, after: Option<&str>) -> ObjectPage {
        let all = self.storage.list_sealed_object_ids(space_id);
        let filtered: Vec<String> = match after {
            Some(cur) if !cur.is_empty() => all.into_iter().filter(|id| id.as_str() > cur).collect(),
            _ => all,
        };
        let page: Vec<String> = filtered.iter().take(100).cloned().collect();
        let next = if filtered.len() > 100 {
            page.last().cloned()
        } else {
            None
        };
        ObjectPage { ids: page, next }
    }

    fn fetch_object(&self, space_id: &str, object_id: &str) -> Option<Vec<u8>> {
        self.storage.load_sealed_object(space_id, object_id)
    }

    fn receive_object(&self, space_id: &str, peer_id: &str, object_id: &str, bytes: &[u8]) -> bool {
        let Ok(mut st) = self.state.lock() else {
            return false;
        };
        if let Some(ref rk) = st.active_root_key {
            let Some(p) = active_profile_from(&st) else {
                return false;
            };
            if p.space_id() != space_id || !p.lan_links.contains_key(peer_id) {
                return false;
            }
            let Some(vid) = p.vault_id_bytes() else {
                return false;
            };
            let Ok(kgen) = KeyGeneration::new(p.key_generation) else {
                return false;
            };
            let Ok(record) = SealedRecord::from_bytes(bytes) else {
                return false;
            };
            if record.open(rk, VaultId(vid), kgen).is_err() {
                return false;
            }
            if self.storage.load_sealed_object(space_id, object_id).is_some() {
                return true;
            }
            // Not stored while an import is being committed: the peer is told "rejected",
            // keeps the object and delivers it on its next sync run.
            if import_excludes_caller(&st) {
                return false;
            }
            if self.storage.save_sealed_object(space_id, object_id, bytes).is_err() {
                return false;
            }
            drop(st);
            self.refresh_from_disk_if_changed();
            return true;
        }
        // Locked blind-ciphertext mode: ZERO VaultRootKey touched!
        let Some(p_idx) = st.profiles.iter().position(|p| {
            p.space_id() == space_id && p.sync_while_locked && p.lan_links.contains_key(peer_id)
        }) else {
            return false;
        };
        let Some(p) = st.profiles.get(p_idx) else {
            return false;
        };
        let Some(vid) = p.vault_id_bytes() else {
            return false;
        };
        if !validate_blind_kfr1(bytes, &vid, p.key_generation, object_id) {
            return false;
        }
        if self.storage.load_sealed_object(space_id, object_id).is_some() {
            return true;
        }
        let current_count = self.storage.list_sealed_object_ids(space_id).len();
        let current_bytes = self.storage.total_objects_bytes(space_id);
        if current_count >= MAX_LOCKED_OBJECT_COUNT
            || current_bytes.saturating_add(bytes.len() as u64) > MAX_LOCKED_SPACE_BYTES
        {
            return false;
        }
        if self.storage.save_sealed_object(space_id, object_id, bytes).is_err() {
            return false;
        }
        if let Some(p_mut) = st.profiles.get_mut(p_idx) {
            p_mut.unverified_locked_object_count =
                p_mut.unverified_locked_object_count.saturating_add(1);
        }
        let all = st.profiles.clone();
        let _ = self.storage.save_profiles(&all);
        true
    }

    fn exchange_checkpoint(
        &self,
        space_id: &str,
        peer_id: &str,
        remote_heads: &[String],
        remote_locked: bool,
        _remote_digest: Option<&str>,
    ) -> PeerCheckpointReply {
        let ids = self.storage.list_sealed_object_ids(space_id);
        let object_digest = self.storage.objects_digest_hex(space_id);
        let Ok(mut st) = self.state.lock() else {
            return PeerCheckpointReply {
                heads: Vec::new(),
                locked: true,
                object_digest: String::new(),
                object_count: 0,
            };
        };
        if st.active_root_key.is_some() {
            let local = st
                .cached_heads_by_space
                .get(space_id)
                .cloned()
                .unwrap_or_default();
            if let Some(p) = active_profile_mut(&mut st)
                && p.space_id() == space_id
                && !remote_locked
                && p.missing_parent_hex.is_none()
            {
                let lh: BTreeSet<&String> = local.iter().collect();
                let rh: BTreeSet<&String> = remote_heads.iter().collect();
                if lh == rh {
                    let now = now_unix_ms();
                    if let Some(tp) = p.trusted_peers.iter_mut().find(|tp| tp.device_id_hex == peer_id) {
                        tp.last_verified_at_ms = Some(now);
                        tp.pending_versions = 0;
                    }
                    p.last_peer_verified_at_ms = Some(now);
                    p.pending_peer_count =
                        p.trusted_peers.iter().map(|tp| tp.pending_versions).max().unwrap_or(0);
                    let all = st.profiles.clone();
                    let _ = self.storage.save_profiles(&all);
                }
            }
            return PeerCheckpointReply {
                heads: local,
                locked: false,
                object_digest,
                object_count: ids.len(),
            };
        }
        let eligible = st.profiles.iter().any(|p| {
            p.space_id() == space_id && p.sync_while_locked && p.lan_links.contains_key(peer_id)
        });
        if eligible {
            PeerCheckpointReply {
                heads: Vec::new(),
                locked: true,
                object_digest,
                object_count: ids.len(),
            }
        } else {
            PeerCheckpointReply {
                heads: Vec::new(),
                locked: true,
                object_digest: String::new(),
                object_count: 0,
            }
        }
    }

    fn active_pairing_session(&self) -> Option<Arc<EphemeralPairingSession>> {
        self.state
            .lock()
            .ok()
            .and_then(|st| st.active_pairing.clone())
    }

    fn on_pairing_rejected(&self, session: &Arc<EphemeralPairingSession>) {
        if let Ok(mut st) = self.state.lock()
            && st
                .active_pairing
                .as_ref()
                .is_some_and(|cur| Arc::ptr_eq(cur, session))
            && let Some(old) = st.active_pairing.take()
        {
            old.cancel();
        }
    }

    fn on_pairing_received(
        &self,
        payload: PairingSecretPayload,
        session: &Arc<EphemeralPairingSession>,
    ) -> Result<String, String> {
        let matches = self
            .state
            .lock()
            .ok()
            .and_then(|st| {
                st.active_pairing
                    .as_ref()
                    .map(|cur| Arc::ptr_eq(cur, session))
            })
            .unwrap_or(false);
        if !matches {
            return Err("配对会话已失效".to_string());
        }
        self.import_paired_payload(payload)
    }
}

/// True while an import is being committed into the current session by another thread.
/// The owner is the thread that began the import, which runs it to the end; a hold left
/// from an earlier session counts for nothing.
fn import_excludes_caller(st: &VaultState) -> bool {
    st.current_import().is_some_and(|h| h.owner != std::thread::current().id())
}

/// The check every path that writes vault content goes through.
fn refuse_during_import(st: &VaultState) -> Result<(), String> {
    if import_excludes_caller(st) {
        return Err(IMPORT_BUSY.to_string());
    }
    Ok(())
}

fn active_profile_from(st: &VaultState) -> Option<&IdentityProfile> {
    if let Some(ref id) = st.selected_profile_id
        && let Some(p) = st.profiles.iter().find(|p| &p.id == id)
    {
        return Some(p);
    }
    st.profiles.first()
}

fn active_profile_mut(st: &mut VaultState) -> Option<&mut IdentityProfile> {
    let idx = if let Some(ref id) = st.selected_profile_id {
        st.profiles.iter().position(|p| &p.id == id).or(if st.profiles.is_empty() {
            None
        } else {
            Some(0)
        })
    } else if st.profiles.is_empty() {
        None
    } else {
        Some(0)
    };
    idx.and_then(|i| st.profiles.get_mut(i))
}

fn merge_parents_for_vault(vault: &VaultRecord) -> RecordParents {
    if let Some(primary) = vault.revision_id_bytes() {
        if let Some(other) = vault.head_revision_ids.iter().find(|h| **h != primary) {
            return RecordParents::Merge(RevisionId(primary), RevisionId(*other));
        }
        return RecordParents::Edit(RevisionId(primary));
    }
    match vault.head_revision_ids.as_slice() {
        [a, b, ..] if a != b => RecordParents::Merge(RevisionId(*a), RevisionId(*b)),
        [a, ..] => RecordParents::Edit(RevisionId(*a)),
        [] => RecordParents::Genesis,
    }
}

fn accounts_for_domain_locked(
    st: &VaultState,
    domain: &str,
    vault_id: Option<&str>,
) -> Vec<LoginItem> {
    let Ok(normalized) = keyfold_migration::domain::normalize_domain_input(domain) else {
        return Vec::new();
    };
    let reg = keyfold_migration::domain::registrable_domain(&normalized);
    let mut scored: Vec<(usize, u8, LoginItem)> = st
        .items
        .iter()
        .enumerate()
        .filter_map(|(idx, item)| {
            if item.item_kind != VaultItemKind::Login {
                return None;
            }
            if !vault_id.is_none_or(|vid| item.vault_id == vid) {
                return None;
            }
            let rank = item.match_rank(&normalized)?;
            Some((idx, rank, item.clone()))
        })
        .collect();
    if scored.is_empty() {
        return Vec::new();
    }
    let defaults = active_profile_from(st).map(|p| &p.default_account_ids);
    let preferred = defaults.and_then(|m| m.get(&normalized).or_else(|| m.get(&reg)));
    scored.sort_by(|a, b| {
        let a_pref = preferred.is_some_and(|id| id == &a.2.id)
            || (preferred.is_none()
                && defaults.is_some_and(|m| m.get(&a.2.group_key()).is_some_and(|id| id == &a.2.id)));
        let b_pref = preferred.is_some_and(|id| id == &b.2.id)
            || (preferred.is_none()
                && defaults.is_some_and(|m| m.get(&b.2.group_key()).is_some_and(|id| id == &b.2.id)));
        b_pref
            .cmp(&a_pref)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.0.cmp(&b.0))
    });
    scored.into_iter().map(|(_, _, item)| item).collect()
}

fn accounts_for_group_key_locked(
    st: &VaultState,
    group_key: &str,
    vault_id: Option<&str>,
) -> Vec<LoginItem> {
    if let Some(item_id) = group_key.strip_prefix("item:") {
        st.items
            .iter()
            .filter(|i| i.id == item_id && vault_id.is_none_or(|vid| i.vault_id == vid))
            .cloned()
            .collect()
    } else {
        let normalized = keyfold_migration::domain::extract_host_raw(group_key);
        if normalized.is_empty() {
            return Vec::new();
        }
        let mut matched: Vec<LoginItem> = st
            .items
            .iter()
            .filter(|i| {
                i.item_kind == VaultItemKind::Login
                    && i.group_key() == normalized
                    && vault_id.is_none_or(|vid| i.vault_id == vid)
            })
            .cloned()
            .collect();
        if let Some(default_id) = active_profile_from(st)
            .and_then(|p| p.default_account_ids.get(&normalized))
            && let Some(pos) = matched.iter().position(|a| &a.id == default_id)
            && pos > 0
        {
            let primary = matched.remove(pos);
            matched.insert(0, primary);
        }
        matched
    }
}

/// Keeps a database address that `new_host` replaces, if it says more than the fields show.
pub(crate) fn displaced_address_section(old: &LoginItem, new_host: &str) -> Option<FieldSection> {
    if old.item_kind != VaultItemKind::Database {
        return None;
    }
    let mut retained = keyfold_migration::displaced_database_address(old.dev_meta.database_fields(), new_host)?;
    let field = ExtraField {
        id: retained.retained_role.new_field_id(),
        field_type: if retained.field_type == "url" { ExtraFieldType::Url } else { ExtraFieldType::Password },
        label: std::mem::take(&mut retained.label),
        value: std::mem::take(&mut retained.value),
        region: String::new(),
        postal: String::new(),
    };
    Some(FieldSection { id: Uuid::new_v4().to_string(), name: String::new(), fields: vec![field] })
}

/// The item is no longer the version that the user has seen.
pub(crate) const ITEM_CHANGED: &str = "item_changed";

/// Finds an item, or fails with [`ITEM_CHANGED`] if it is not the version in `seen` any more.
/// Another head counts as well, because most of these changes merge all of them.
fn find_version<'a>(
    items: impl IntoIterator<Item = &'a LoginItem>, id: &str, seen: Option<&LoginItem>,
) -> Result<Option<LoginItem>, String> {
    let item = items.into_iter().find(|item| item.id == id);
    let version = |item: &LoginItem| (item.revision_id_base64.clone(), item.head_revision_ids.clone());
    if seen.is_some() && item.map(version) != seen.map(version) {
        return Err(ITEM_CHANGED.to_string());
    }
    Ok(item.cloned())
}

fn merge_parents_for_item(item: &LoginItem) -> RecordParents {
    let heads = &item.head_revision_ids;
    // Always keep the item's own chosen revision as parent #0 so 3+ head merges never omit
    // the primary branch from `parents` (`F358`).
    if let Some(primary) = item.revision_id_bytes() {
        if let Some(other) = heads.iter().find(|h| **h != primary) {
            return RecordParents::Merge(RevisionId(primary), RevisionId(*other));
        }
        return RecordParents::Edit(RevisionId(primary));
    }
    if let [first, second, ..] = heads.as_slice()
        && first != second
    {
        return RecordParents::Merge(RevisionId(*first), RevisionId(*second));
    }
    if let Some(h) = heads.first() {
        return RecordParents::Edit(RevisionId(*h));
    }
    RecordParents::Genesis
}


/// Losslessly unions passkeys across `primary` and `branches`, preserving primary precedence on
/// conflicts while merging complementary UV/non-UV HMAC halves when private keys match (`F214`/`F219`).
fn union_passkey_records(primary: &[PasskeyRecord], branches: &[LoginItem]) -> Vec<PasskeyRecord> {
    let mut merged: Vec<PasskeyRecord> = Vec::new();
    for pk in primary
        .iter()
        .chain(branches.iter().flat_map(|b| b.passkeys.iter()))
    {
        if let Some(ex) = merged.iter_mut().find(|existing| {
            existing.credential_id == pk.credential_id
                && existing.rp_id.eq_ignore_ascii_case(&pk.rp_id)
        }) {
            if ex.private_key_pkcs8.is_empty() && !pk.private_key_pkcs8.is_empty() {
                ex.private_key_pkcs8 = pk.private_key_pkcs8.clone();
            }
            if ex.private_key_pkcs8 == pk.private_key_pkcs8 {
                ex.hmac_secret = merge_compatible_hmac(&pk.hmac_secret, &ex.hmac_secret);
                if ex.user_handle.is_empty() && !pk.user_handle.is_empty() {
                    ex.user_handle = pk.user_handle.clone();
                }
                if ex.user_name.is_empty() && !pk.user_name.is_empty() {
                    ex.user_name = pk.user_name.clone();
                }
                if ex.user_display_name.is_empty() && !pk.user_display_name.is_empty() {
                    ex.user_display_name = pk.user_display_name.clone();
                }
                if ex.rp_name.is_empty() && !pk.rp_name.is_empty() {
                    ex.rp_name = pk.rp_name.clone();
                }
                if ex.origin.is_empty() && !pk.origin.is_empty() {
                    ex.origin = pk.origin.clone();
                }
                (ex.created_at_ms, ex.last_used_at_ms) = keyfold_migration::merge::completed_passkey_times(
                    ex.created_at_ms, ex.last_used_at_ms, pk.created_at_ms, pk.last_used_at_ms,
                );
            }
        } else {
            merged.push(pk.clone());
        }
    }
    merged
}

/// Whenever a lifecycle transition (`archive`, `delete`, `unarchive`, `restore`, `delete_vault`)
/// consumes two DAG heads via `RecordParents::Merge`, union passkeys from ALL non-permanently-deleted
/// parent branches (including concurrently deleted heads omitted from UI `conflicts`, `F214`/`F339`).
fn union_conflict_passkeys_for_merge_locked(
    st: &VaultState,
    item: &mut LoginItem,
    parents: &RecordParents,
) {
    let RecordParents::Merge(rev_a, rev_b) = parents else {
        return;
    };
    let candidate_branches: Vec<LoginItem> = st
        .item_head_branches
        .get(&item.id)
        .or_else(|| st.conflicts.iter().find(|c| c.id == item.id).map(|c| &c.branches))
        .map(|bs| {
            bs.iter()
                .filter(|b| !b.is_permanently_deleted)
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    if candidate_branches.is_empty() {
        return;
    }
    let merged_branches: Vec<LoginItem> = candidate_branches
        .iter()
        .filter(|b| {
            b.revision_id_bytes()
                .is_some_and(|r| r == rev_a.0 || r == rev_b.0)
        })
        .cloned()
        .collect();
    let branches_to_union: &[LoginItem] = if merged_branches.is_empty() {
        &candidate_branches
    } else {
        &merged_branches
    };
    item.passkeys = union_passkey_records(&item.passkeys, branches_to_union);
}

fn apply_reconstructed_state(
    st: &mut VaultState,
    space_id: &str,
    rec: ReconstructedVaultState,
    storage: &EncryptedVaultStorage,
) {
    // The one place decrypted vault content is installed in memory. During an import only
    // the importing thread does that; anyone else leaves memory as the import has it and
    // marks it as behind the disk, so the first refresh after the import reads everything
    // again and nothing received in the meantime is lost.
    if import_excludes_caller(st) {
        st.last_objects_digest = [0u8; 32];
        return;
    }
    st.cached_heads_by_space
        .insert(space_id.to_string(), rec.head_revision_hexes);
    let has_conflict = !rec.conflicts.is_empty();
    let conflict_title = rec.conflicts.first().map(|c| c.item_title.clone());
    let missing = rec.missing_parent_hex;
    st.vaults = rec.vaults;
    st.items = rec.items;
    st.archived_items = rec.archived_items;
    st.deleted_items = rec.deleted_items;
    st.conflicts = rec.conflicts;
    st.item_head_branches = rec.item_head_branches;
    st.content_generation = st.content_generation.wrapping_add(1);

    if let Some(p) = active_profile_mut(st) {
        p.has_conflict = has_conflict;
        p.conflict_item_title = conflict_title;
        p.missing_parent_hex = missing;
        let all = st.profiles.clone();
        let _ = storage.save_profiles(&all);
    }
}

/// Dedicated secure plaintext export writer (`F142`):
/// - Creates an exclusive (`create_new(true)`) random sibling temp file (`0600` on Unix) so it can
///   NEVER follow a pre-existing `.tmp` symlink or overwrite another file.
/// - Zeroes and deletes the temporary file via RAII `Drop` on ANY write/sync/rename failure so zero
///   plaintext passkey copies are ever left behind on disk.
/// - Re-checks `symlink_metadata(target_path)` before replacing the user-chosen destination.
fn write_plaintext_export_safely(target_path: &std::path::Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    if !parent.exists() {
        return Err("导出目标目录不存在".to_string());
    }
    if let Ok(meta) = std::fs::symlink_metadata(target_path)
        && (meta.file_type().is_symlink() || meta.is_dir())
    {
        return Err("拒绝向符号链接或目录写出明文导出文件".to_string());
    }

    let tmp_name = format!(".keyfold-export-{}.tmp", Uuid::new_v4().simple());
    let tmp_path = parent.join(tmp_name);

    struct TempExportGuard {
        path: PathBuf,
        len: usize,
        active: bool,
    }
    impl Drop for TempExportGuard {
        fn drop(&mut self) {
            if self.active {
                if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&self.path) {
                    let zeros = vec![0u8; self.len.min(64 * 1024)];
                    let mut rem = self.len;
                    while rem > 0 {
                        let chunk = rem.min(zeros.len());
                        let Some(slice) = zeros.get(..chunk) else {
                            break;
                        };
                        if f.write_all(slice).is_err() {
                            break;
                        }
                        rem -= chunk;
                    }
                    let _ = f.sync_all();
                }
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("无法创建安全导出临时文件：{e}"))?;
    let mut guard = TempExportGuard {
        path: tmp_path.clone(),
        len: data.len(),
        active: true,
    };

    file.write_all(data)
        .map_err(|e| format!("写入明文导出文件失败：{e}"))?;
    file.sync_all()
        .map_err(|e| format!("刷新导出文件落盘失败：{e}"))?;
    drop(file);

    if let Ok(meta) = std::fs::symlink_metadata(target_path)
        && (meta.file_type().is_symlink() || meta.is_dir())
    {
        return Err("拒绝向符号链接或目录写出明文导出文件".to_string());
    }
    #[cfg(windows)]
    {
        replace_export_with_backup_swap(parent, &tmp_path, target_path, &mut guard.active)?;
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(&tmp_path, target_path)
            .map_err(|e| format!("交付导出文件到目标路径失败：{e}"))?;
        guard.active = false;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(target_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Transactional backup-swap replacement used on Windows (where `rename` cannot atomically replace
/// an existing file), always compiled across platforms so clippy verifies both rollback and backup
/// cleanup error handling (`F189`/`F209`/`F223`).
/// Never zero-overwrites `bpath` in place because the user's pre-existing file may be an NTFS
/// hardlink to another backup; only unlinks the moved directory entry (matching POSIX `rename`).
#[allow(dead_code)]
fn replace_export_with_backup_swap(
    parent: &std::path::Path,
    tmp_path: &std::path::Path,
    target_path: &std::path::Path,
    guard_active: &mut bool,
) -> Result<(), String> {
    let mut backup_path: Option<PathBuf> = None;
    if let Ok(meta) = std::fs::symlink_metadata(target_path)
        && meta.is_file()
    {
        let bpath = parent.join(format!(".keyfold-export-backup-{}.tmp", Uuid::new_v4().simple()));
        std::fs::rename(target_path, &bpath)
            .map_err(|e| format!("无法暂存已有导出文件以安全替换：{e}"))?;
        backup_path = Some(bpath);
    }
    if let Err(e) = std::fs::rename(tmp_path, target_path) {
        if let Some(ref bpath) = backup_path
            && let Err(restore_err) = std::fs::rename(bpath, target_path)
        {
            return Err(format!(
                "交付导出文件失败（{e}），且恢复原文件失败（{restore_err}），原文件暂存于 {}",
                bpath.display()
            ));
        }
        return Err(format!("交付导出文件到目标路径失败：{e}"));
    }
    *guard_active = false;
    if let Some(ref bpath) = backup_path
        && let Err(rm_err) = std::fs::remove_file(bpath)
    {
        return Err(format!(
            "新导出文件已写入，但清理旧明文备份失败（{rm_err}），请手动删除 {}",
            bpath.display()
        ));
    }
    Ok(())
}

fn domains_overlap_bidirectional(lhs: &[String], rhs: &[String]) -> bool {
    lhs.iter().any(|ed| {
        rhs.iter().any(|d| {
            ed.eq_ignore_ascii_case(d)
                || keyfold_crypto::validate_rp_id_for_origin(ed, d).is_ok()
                || keyfold_crypto::validate_rp_id_for_origin(d, ed).is_ok()
        })
    })
}

fn same_domain_set_ci(a: &[String], b: &[String]) -> bool {
    let set_a: BTreeSet<String> = a
        .iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    let set_b: BTreeSet<String> = b
        .iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    set_a == set_b
}

fn has_overlapping_login_username_locked(
    st: &VaultState,
    vault_id: &str,
    username: &str,
    domains: &[String],
    exclude_item_id: Option<&str>,
) -> bool {
    st.items.iter().any(|a| {
        a.item_kind == VaultItemKind::Login
            && !a.is_deleted
            && !a.is_archived
            && a.vault_id == vault_id
            && Some(a.id.as_str()) != exclude_item_id
            && a.username.trim() == username
            && domains_overlap_bidirectional(&a.domains, domains)
    })
}


/// The one-time-code fields `item` holds, as stored: each field's id with its value.
fn stored_otp_values(item: Option<&LoginItem>) -> BTreeSet<(String, String)> {
    item.into_iter()
        .flat_map(|item| &item.sections)
        .flat_map(|section| &section.fields)
        .filter(|field| field.field_type == ExtraFieldType::Otp)
        .map(|field| (field.id.clone(), field.value.clone()))
        .collect()
}

/// Normalizes section OTP fields without truncating multi-account `otpauth-migration://` URIs:
/// expands all TOTP accounts into individual `Otp` fields, and preserves mixed TOTP+HOTP /
/// unconvertible `otpauth-migration://` URIs verbatim as concealed `Password` fields (`F369`).
///
/// `stored` are the one-time-code fields the item holds before this save. A field that is one
/// of them, the same field with the same value, was not changed by the save and is left
/// exactly as it is: reading it again under the stricter rules for new input could take a
/// working code away from an item whose title was all the user edited. The same value in
/// another field is new input, and is read as such.
fn expand_and_normalize_otp_fields(fields: &mut Vec<ExtraField>, stored: &BTreeSet<(String, String)>) {
    let original = std::mem::take(fields);
    for field in original {
        if field.field_type != ExtraFieldType::Otp || stored.contains(&(field.id.clone(), field.value.clone())) {
            fields.push(field);
            continue;
        }
        let input = crate::migration_bridge::core_field(&field);
        let prepared = keyfold_migration::merge::prepare_otp_field(input);
        fields.extend(prepared.iter().map(crate::migration_bridge::local_field));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyfold_crypto::{parse_otp_input, parse_otp_inputs_lossless};

    #[test]
    fn pending_previews_are_superseded_only_in_their_own_window() {
        let path = std::env::temp_dir().join(format!("kf-preview-order-{}", Uuid::new_v4()));
        let vault = VaultController::open(path.clone(), None, None).unwrap();
        vault.create_identity("Test", IdentityGlyph::User, "preview-local-sample!").unwrap();
        let epoch = vault.active_unlocked_session_epoch().unwrap();
        let begin = |id| vault.begin_replacing_migration_preview(Some(epoch), None, Some(id), None).unwrap();
        let publish = |seq| vault.store_migration_preview(
            vec![], BTreeMap::new(), epoch, Some(seq), None, None, None,
        );
        let a1 = begin("a");
        let b1 = begin("b");
        let a2 = begin("a");
        assert!(publish(a1.seq).is_err());
        drop(a1);
        drop(b1); // picker cancelled
        let b2 = begin("b");
        let (saved, _) = publish(a2.seq).unwrap();
        assert!(publish(a2.seq).is_err());
        vault.clear_preview_selection(None, Some("b"), None, Some(epoch));
        assert!(publish(b2.seq).is_err());
        assert!(vault.take_migration_preview(&saved, Some(epoch)).is_ok());
        let a3 = begin("a");
        let b3 = begin("b");
        assert!(publish(b3.seq).is_ok());
        assert!(publish(a3.seq).is_ok());
        let delayed = begin("a");
        let (undelivered, _) = publish(delayed.seq).unwrap();
        let pending = begin("a");
        let choose = |client_seq| vault.begin_replacing_migration_preview(
            Some(epoch), None, Some("c"), Some(client_seq),
        );
        let newer = choose(3).unwrap();
        assert!(choose(1).is_err());
        vault.clear_preview_selection(None, Some("c"), Some(2), Some(epoch));
        let (latest, _) = publish(newer.seq).unwrap();
        assert!(choose(2).is_err());
        assert!(vault.take_migration_preview(&latest, Some(epoch)).is_ok());
        drop(choose(5).unwrap()); // cancelled picker still supersedes an older in-flight request
        assert!(choose(4).is_err());
        vault.clear_preview_selection(None, Some("c"), Some(7), Some(epoch));
        assert!(choose(6).is_err());
        assert!(vault.take_migration_preview(&undelivered, Some(epoch)).is_err());
        let (cleared, _) = publish(begin("b").seq).unwrap();
        vault.clear_preview_selection(None, Some("b"), None, Some(epoch));
        assert!(vault.take_migration_preview(&cleared, Some(epoch)).is_err());
        vault.clear_migration_preview();
        assert!(publish(pending.seq).is_err());
        assert!(vault.lock_state().unwrap().preview_requests.is_empty());
        vault.lock_current_session();
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn idle_vault_locks_and_only_real_use_or_an_import_extends_it() {
        let path = std::env::temp_dir().join(format!("kf-idle-{}", Uuid::new_v4()));
        let vault = VaultController::open(path.clone(), None, None).unwrap();
        let master = "local-only-idle-fixture!";
        vault.create_identity("Test", IdentityGlyph::User, master).unwrap();
        let epoch = || vault.active_unlocked_session_epoch().unwrap();
        assert_eq!(vault.snapshot().unwrap().auto_lock_minutes, 5);

        // Polling neither locks early nor extends the session. Real use does.
        vault.set_idle_secs(290);
        assert!(vault.stay_unlocked(false));
        assert!(vault.idle_secs() >= 290);
        assert!(vault.stay_unlocked(true));
        assert!(vault.idle_secs() < 5);

        // Activity that arrives after the deadline cannot revive the session or its grants.
        vault.grant_cli_interactive_window(600, true);
        assert!(!vault.should_prompt_cli_interactive(crate::cli_access::CliTier::L0Metadata, "item_list"));
        let before = epoch();
        vault.set_idle_secs(300);
        assert!(!vault.stay_unlocked(true));
        assert!(!vault.is_unlocked());
        assert!(vault.take_idle_lock() && !vault.take_idle_lock());
        assert!(vault.set_auto_lock(15, before).is_err());
        vault.unlock_selected_identity(None, master).unwrap();
        assert!(vault.idle_secs() < 5);
        assert!(vault.should_prompt_cli_interactive(crate::cli_access::CliTier::L0Metadata, "item_list"));

        // A long import never loses its vault, and the idle period starts again after it.
        let import = vault.begin_import().unwrap();
        vault.set_idle_secs(3600);
        assert!(vault.stay_unlocked(false));
        drop(import);
        assert!(vault.idle_secs() < 5 && vault.stay_unlocked(false));

        assert!(vault.set_auto_lock(2, epoch()).is_err());
        assert!(vault.set_auto_lock(15, before).is_err());
        assert_eq!(vault.set_auto_lock(15, epoch()), Ok(15));
        vault.set_idle_secs(600);
        assert!(vault.stay_unlocked(false));
        drop(vault);
        let reopened = VaultController::open(path.clone(), None, None).unwrap();
        assert_eq!(reopened.snapshot().unwrap().auto_lock_minutes, 15);
        drop(reopened);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn locked_vault_shows_an_unlock_prompt_only_to_a_paired_browser() {
        use hmac::{Hmac, KeyInit, Mac};
        use keyfold_native_host::tunnel::{PendingClientHandshake, TunnelSession};
        use serde_json::{Value, json};
        let path = std::env::temp_dir().join(format!("kf-browser-unlock-{}", Uuid::new_v4()));
        let vault = VaultController::open(path.clone(), None, None).unwrap();
        let master = "local-only-browser-fixture!";
        vault.create_identity("Test", IdentityGlyph::User, master).unwrap();
        let hello = PendingClientHandshake::initiate().unwrap();
        let session = TunnelSession::accept_handshake(&hello.client_epk_b64, &hello.client_nonce_b64).unwrap().session;
        let client = "b".repeat(32);
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(session.pairing_key()).unwrap();
        mac.update(format!("keyfold/browser/v1/extension/{client}/Chrome/").as_bytes());
        mac.update(session.binding());
        let hello = |proof: String, extra: Value| {
            let mut req = json!({"op":"connect", "clientId":client, "browser":"Chrome", "proof":proof});
            for (key, value) in extra.as_object().unwrap() { req[key] = value.clone(); }
            req
        };
        let good = Base64::encode_string(&mac.finalize().into_bytes());
        let mut connection = crate::browser_access::Connection::default();
        let mut connect = |req: Value| vault.connect_browser(&mut connection, &session, &req).unwrap();

        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        vault.set_unlock_host(UnlockHost(Box::new(move |request| {
            let request = request?;
            seen.lock().unwrap().push((request.use_password, request.quick));
            Some(if request.use_password { "window" } else { "prompting" })
        })));

        // Not paired yet: a locked desktop shows nothing and starts no pairing.
        vault.lock_current_session();
        let unknown = json!({"state":"locked"});
        let locked = json!({"state":"locked", "unlock":null});
        assert_eq!(connect(hello(good.clone(), json!({"unlock":"device", "request":true}))), unknown);
        assert!(asked.lock().unwrap().is_empty());

        vault.unlock_selected_identity(None, master).unwrap();
        assert_eq!(connect(hello(good.clone(), json!({"request":true})))["state"], "pending");
        let request = vault.browser_connection_status().unwrap()["pending"]["request"].as_str().unwrap().to_string();
        vault.decide_browser(&request, true).unwrap();
        assert_eq!(connect(hello(good.clone(), json!({})))["state"], "ready");
        vault.lock_current_session();

        let forged = Base64::encode_string(&[0; 32]);
        assert_eq!(connect(hello(forged, json!({"unlock":"device"}))), unknown);
        assert_eq!(connect(hello(good.clone(), json!({}))), locked);
        assert_eq!(connect(hello(good.clone(), json!({"unlock":"other"}))), locked);
        assert!(asked.lock().unwrap().is_empty());
        assert_eq!(connect(hello(good.clone(), json!({"unlock":"device"})))["unlock"], "prompting");
        assert_eq!(connect(hello(good.clone(), json!({"unlock":"password"})))["unlock"], "window");
        let quick = vault.snapshot().unwrap().quick_unlock;
        let quick = quick.supported && quick.remaining > 0;
        assert_eq!(*asked.lock().unwrap(), [(false, quick), (true, quick)]);

        // Only a request marked as user activity restarts the idle period.
        vault.unlock_selected_identity(None, master).unwrap();
        assert_eq!(connect(hello(good, json!({})))["state"], "ready");
        assert_eq!(vault.browser_status().unwrap()["autoLockMinutes"], 5);
        vault.set_idle_secs(290);
        vault.check_browser(&connection, false).unwrap();
        assert!(vault.idle_secs() >= 290);
        vault.check_browser(&connection, true).unwrap();
        assert!(vault.idle_secs() < 5);
        vault.set_idle_secs(301);
        assert_eq!(vault.check_browser(&connection, true), Err("vault_locked".into()));
        assert!(!vault.is_unlocked());
        drop(vault);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn editor_paste_matches_the_scanner_and_preserves_existing_codes() {
        let uri = "otpauth://totp/Acme:account?secret=JBSWY3DPEHPK3PXP&issuer=Acme&digits=8&period=60";
        let expected = VaultController::import_otp_from_text(uri, "text").unwrap().secret;
        let field = |value: &str| ExtraField {
            id: "pasted".into(), label: "Work".into(), value: value.into(), field_type: ExtraFieldType::Otp,
            region: String::new(), postal: String::new(),
        };
        for value in [format!("<{uri}>"), format!("'{uri}'"), format!("({uri})")] {
            let mut fields = vec![field(&value)];
            expand_and_normalize_otp_fields(&mut fields, &BTreeSet::new());
            assert_eq!(fields[0].field_type, ExtraFieldType::Otp);
            assert_eq!(fields[0].value, expected);
        }
        let mut fields = vec![field("[JBSWY3DPEHPK3PXP]")];
        expand_and_normalize_otp_fields(&mut fields, &BTreeSet::new());
        assert_eq!(fields[0].value, "JBSWY3DPEHPK3PXP");
        let mut multi = vec![field(&format!("{uri}\nKRUGS4ZANFZSAYJA"))];
        expand_and_normalize_otp_fields(&mut multi, &BTreeSet::new());
        assert_eq!(multi.iter().filter(|f| f.field_type == ExtraFieldType::Otp).count(), 2);
        for malformed in [format!("Text: {uri}"), format!("<<{uri}>>"), format!("{uri}&issuer={}", "z".repeat(2100))] {
            let mut fields = vec![field(&malformed)];
            expand_and_normalize_otp_fields(&mut fields, &BTreeSet::new());
            assert_eq!(fields[0].field_type, ExtraFieldType::Password);
            assert_eq!(fields[0].value, malformed);
        }
    }

    #[test]
    fn import_counts_sealed_versions_even_when_the_following_read_fails() {
        use crate::migration_bridge::{commit_stored_preview, preview_from_bytes_with_request};
        use std::fs;
        let path = std::env::temp_dir().join(format!("kf-post-save-{}", Uuid::new_v4()));
        let vault = VaultController::open(path.clone(), None, None).unwrap();
        let master = "local-only-queue-fixture!";
        let receipt = vault.create_identity("Test", IdentityGlyph::User, master).unwrap();
        let dir = path.join("spaces").join(receipt.profile.space_id()).join("objects");
        let old = fs::read_dir(&dir).unwrap().flatten().map(|e| e.path())
            .find(|p| p.extension().is_some_and(|ext| ext == "kfobj")).unwrap();
        let original = path.join("held-object");
        {
            let mut st = vault.lock_state().unwrap();
            let p = active_profile_mut(&mut st).unwrap();
            p.synology_hub = Some(SynologyHubConfig {
                endpoint_url: "https://hub.invalid".into(), tls_fingerprint: String::new(),
                device_auth_public_key_fingerprint: String::new(), auth_token: String::new(),
                is_approved_by_dsm: true, is_simulated_offline: true, last_synced_at_ms: None,
                request_code: None,
            });
            p.trusted_peers.push(TrustedPeer {
                id: "local".into(), name: "Fixture".into(), device_id_hex: String::new(),
                p256_fingerprint: String::new(), mldsa65_fingerprint: String::new(),
                last_verified_at_ms: None, last_ciphertext_delivered_at_ms: None, pending_versions: 0,
            });
            vault.storage.save_profiles(&st.profiles).unwrap();
        }
        let source = path.join("test.cxf");
        let import = |name: &str, mode: &str, count: usize, fail_read: bool| {
            let epoch = vault.active_unlocked_session_epoch().unwrap();
            let rows = (1..=count).map(|i| format!(r#"{{"id":"{i}","title":"{name} {i}","credentials":[{{"type":"note","content":"example"}}]}}"#))
                .collect::<Vec<_>>().join(",");
            let doc = format!(r#"{{"accounts":[{{"fullName":"Work","items":[{rows}]}}]}}"#);
            fs::write(&source, &doc).unwrap();
            let (bytes, digest, identity) = keyfold_migration::read_verified_export_file(&source, 4096).unwrap();
            let preview = preview_from_bytes_with_request(&vault, "cxf", "test.cxf", &bytes,
                Some(epoch), None, Some(source.to_string_lossy().to_string()), Some(digest), identity).unwrap();
            let target = vault.snapshot().unwrap().default_vault_id;
            // Keep the object-name digest unchanged but make an old revision unreadable.
            if fail_read {
                fs::rename(&old, &original).unwrap();
                fs::create_dir(&old).unwrap();
            }
            let report = commit_stored_preview(&vault, preview["previewId"].as_str().unwrap(),
                Some(epoch), "skip", mode, target.as_deref());
            if fail_read {
                fs::remove_dir(&old).unwrap();
                fs::rename(&original, &old).unwrap();
            }
            let report = report.unwrap();
            assert_eq!(fs::read(&source).unwrap(), bytes);
            vault.lock_current_session();
            vault.unlock_selected_identity(None, master).unwrap();
            report
        };
        let counts = |n| {
            let p = vault.storage.load_profiles().unwrap().remove(0);
            assert_eq!((p.pending_hub_count, p.pending_peer_count), (n, n));
            assert_eq!(p.trusted_peers[0].pending_versions, n);
        };
        let report = import("One", "single", 1, true);
        assert!(vault.snapshot().unwrap().items.iter().any(|i| i.title == "One 1"));
        counts(1);
        assert_eq!((report.imported_count, report.failed_count), (1, 0));
        assert_eq!(serde_json::to_value(&report).unwrap()["refreshFailed"], true);
        assert!(!report.can_shred_source_file && report.shred_token.is_none());
        let report = import("Group", "preserve", 1, true);
        counts(2);
        assert!(vault.snapshot().unwrap().vaults.iter().any(|v| v.name == "Work"));
        assert_eq!((report.created_vaults_count, report.failed_count), (1, 1));
        assert!(report.shred_token.is_none());
        let report = import("Two", "single", 2, true);
        counts(3);
        assert_eq!((report.imported_count, report.failed_count), (1, 1));
        assert!(report.shred_token.is_none());
        let report = import("Normal", "preserve", 1, false);
        counts(4);
        assert_eq!((report.imported_count, report.failed_count), (1, 0));
        assert!(report.can_shred_source_file);
        vault.lock_current_session();
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn a_save_leaves_alone_the_one_time_codes_it_does_not_change() {
        // Two `data` parameters: everyday reading works a code out of the last one, while
        // the reading for new input refuses the value because it cannot keep both.
        let value = "otpauth-migration://offline?data=ChEKCjEyMzQ1Njc4OTASAWEwAg==&data=ChEKCkFCQ0RFRkdISUoSAWIwAg==";
        assert!(parse_otp_input(value).is_ok());
        assert!(parse_otp_inputs_lossless(value).is_err());
        let field = || ExtraField {
            id: "f1".to_string(),
            field_type: ExtraFieldType::Otp,
            label: "Code".to_string(),
            value: value.to_string(),
            region: String::new(),
            postal: String::new(),
        };

        // Already stored like this (saved earlier, or synced from another device): untouched.
        let mut fields = vec![field()];
        let stored = BTreeSet::from([("f1".to_string(), value.to_string())]);
        expand_and_normalize_otp_fields(&mut fields, &stored);
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].field_type, ExtraFieldType::Otp);
        assert_eq!(fields[0].value, value);

        // The same value pasted into a field that was just added is new input: the stored
        // field stays as it is, the new one is put away protected.
        let mut pasted = field();
        pasted.id = "f2".to_string();
        let mut fields = vec![field(), pasted];
        expand_and_normalize_otp_fields(&mut fields, &stored);
        assert_eq!(
            fields.iter().map(|f| (f.id.as_str(), f.field_type)).collect::<Vec<_>>(),
            [("f1", ExtraFieldType::Otp), ("f2", ExtraFieldType::Password)]
        );

        // Entered now: put away as a protected field, whole.
        let mut fields = vec![field()];
        expand_and_normalize_otp_fields(&mut fields, &BTreeSet::new());
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].field_type, ExtraFieldType::Password);
        assert_eq!(fields[0].value, value);

        // The same for an ordinary link that names two different seeds: everyday reading
        // would work a code out of the last one and say nothing about the other.
        let two_seeds = "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&secret=KRUGS4ZANFZSAYJA";
        assert!(parse_otp_inputs_lossless(two_seeds).is_err());
        let mut entered = field();
        entered.value = two_seeds.to_string();
        let mut fields = vec![entered];
        expand_and_normalize_otp_fields(&mut fields, &BTreeSet::new());
        assert_eq!((fields[0].field_type, fields[0].value.as_str()), (ExtraFieldType::Password, two_seeds));

        // `F812`: An ambiguous link preceded by explanatory text (manual paste in editor)
        // MUST also be stored as a protected field instead of staying `Otp`!
        let worded_two_seeds = format!("2FA: {two_seeds}");
        let mut entered_worded = field();
        entered_worded.value = worded_two_seeds.clone();
        let mut fields = vec![entered_worded];
        expand_and_normalize_otp_fields(&mut fields, &BTreeSet::new());
        assert_eq!(
            (fields[0].field_type, fields[0].value.as_str()),
            (ExtraFieldType::Password, worded_two_seeds.as_str())
        );

        // A seed that is simply mistyped is not a link and stays a code field to correct.
        let mut typo = field();
        typo.value = "not a seed!".to_string();
        let mut fields = vec![typo];
        expand_and_normalize_otp_fields(&mut fields, &BTreeSet::new());
        assert_eq!(fields[0].field_type, ExtraFieldType::Otp);
    }

    #[test]
    fn a_scanned_code_is_confirmed_with_the_settings_it_is_saved_with() {
        let long = format!("otpauth://totp/bob?secret=JBSWY3DPEHPK3PXP&digits=8&issuer={}", "x".repeat(2100));
        assert!(VaultController::import_otp_from_text(&long, "browser").is_err());
        let scanned = "otpauth://totp/Acme:bob?secret=JBSWY3DPEHPK3PXP&issuer=Acme&digits=8&period=60";
        let result = VaultController::import_otp_from_text(scanned, "qr").unwrap();
        assert_eq!(result.live_code.len(), 8);
        assert_eq!((result.digits, result.period), (8, 60));

        // The editor saves what it was handed: the field then gives the code that was shown.
        let mut fields = vec![ExtraField {
            id: "f1".to_string(),
            field_type: ExtraFieldType::Otp,
            label: "Code".to_string(),
            value: result.secret.clone(),
            region: String::new(),
            postal: String::new(),
        }];
        expand_and_normalize_otp_fields(&mut fields, &BTreeSet::new());
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].field_type, ExtraFieldType::Otp);
        let saved = parse_otp_input(&fields[0].value).unwrap();
        assert_eq!((saved.digits, saved.period), (8, 60));
        assert_eq!(saved.secret.as_str(), "JBSWY3DPEHPK3PXP");

        // A plain seed is handed on as the plain seed.
        let plain = VaultController::import_otp_from_text(" JBSWY3DPEHPK3PXP ", "text").unwrap();
        assert_eq!((plain.secret.as_str(), plain.live_code.len()), ("JBSWY3DPEHPK3PXP", 6));

        // A bracketed standalone URI is unwrapped cleanly; freeform surrounding prose is refused.
        let bracketed = VaultController::import_otp_from_text(&format!("<{scanned}>"), "text").unwrap();
        assert_eq!(bracketed.secret, result.secret);
        assert!(bracketed.secret.starts_with("otpauth://totp/"));
        assert!(VaultController::import_otp_from_text(&format!("2FA link: {scanned}"), "text").is_err());

        // Ambiguous repeated parameters MUST be rejected rather than silently normalizing onto one secret!
        let conflicting = "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&secret=KRUGS4ZANFZSAYJA";
        assert!(VaultController::import_otp_from_text(conflicting, "qr").is_err());
        let conflicting_mig = "otpauth-migration://offline?data=ChEKCjEyMzQ1Njc4OTASAWEwAg==&data=ChEKCkFCQ0RFRkdISUoSAWIwAg==";
        assert!(VaultController::import_otp_from_text(conflicting_mig, "qr").is_err());
    }
}
