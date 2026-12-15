//! Multi-identity thread-safe VaultController for Keyfold for Windows.
//!
//! Shares a single `Arc<VaultController>` across:
//! 1. The Indigo 21 Desktop UI server
//! 2. The LAN direct `KFS1` TCP sync & X-Wing HPKE pairing server
//! 3. The Windows Named Pipe / Unix Socket `KFNM1` Chrome Native Host encrypted bridge

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use base64ct::{Base64, Encoding};
use keyfold_crypto::{
    Argon2Params, DeviceId, KeyGeneration, RecordHeader, RecordKind, RecordParents, RevisionId,
    SealedRecord, SecretKey, TotpAlgorithm, VaultId, VaultRootKey, WrappedRootKey, compute_totp,
    fill_random, generate_passphrase, generate_random_password, parse_otp_input,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::lan_peer::{
    LanIdentity, LanPeerDelegate, LanPeerServerHandle, LanPeerTransport, PeerCheckpointReply,
    start_lan_peer_server,
};
use crate::models::{
    ChromeBridgeStatus, ChromeBrowserRegistration, ConflictBranch, CreatedIdentityReceipt,
    DevCredentialMeta, ExtraField, ExtraFieldType, FieldSection, HonestSyncState, IdentityGlyph,
    IdentityProfile, LoginItem, PairingOfferDTO, PairingSecretPayload, PlatformGroup,
    SyncChannelKind, SyncRunSummary, SynologyHubConfig, TrustedPeer, VaultColor,
    VaultDeleteStrategy, VaultIcon, VaultItemKind, VaultRecord, bytes_to_hex, now_unix_ms,
    now_unix_secs,
};
use crate::pairing::{
    EphemeralPairingSession, compute_pairing_offer_fingerprint, seal_pairing_payload,
};
use crate::platform_win;
use crate::storage::EncryptedVaultStorage;
use crate::sync::{
    BlindSyncResult, CheckpointOutcome, CiphertextTransport, MAX_LOCKED_OBJECT_COUNT,
    MAX_LOCKED_SPACE_BYTES, ObjectPage, ReconstructedVaultState, reconstruct_vault_state,
    reconstruct_vault_state_at,
    run_blind_sync_while_locked, run_sync, validate_blind_kfr1,
};
use crate::synology::SynologyHubClient;

#[derive(Clone, Debug, Serialize, Deserialize)]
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

#[derive(Clone, Debug, Serialize)]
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

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultSnapshot {
    pub profiles: Vec<IdentityProfile>,
    pub selected_profile_id: Option<String>,
    pub active_profile: Option<IdentityProfile>,
    pub honest_sync_state: HonestSyncState,
    pub is_unlocked: bool,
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

#[derive(Debug)]
struct VaultState {
    profiles: Vec<IdentityProfile>,
    selected_profile_id: Option<String>,
    active_root_key: Option<VaultRootKey>,
    vaults: Vec<VaultRecord>,
    items: Vec<LoginItem>,
    archived_items: Vec<LoginItem>,
    deleted_items: Vec<LoginItem>,
    conflicts: Vec<ConflictBranch>,
    cached_heads_by_space: BTreeMap<String, Vec<String>>,
    sync_activity_log: Vec<String>,
    is_syncing: bool,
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

#[derive(Debug)]
pub struct VaultController {
    storage: EncryptedVaultStorage,
    device_name: String,
    ipc_endpoint: String,
    cli_ipc_endpoint: String,
    state: Mutex<VaultState>,
}

impl VaultController {
    pub fn open(
        vault_dir: PathBuf,
        device_name_override: Option<String>,
        ipc_endpoint_override: Option<String>,
    ) -> Result<Arc<Self>, String> {
        let storage = EncryptedVaultStorage::open(vault_dir.clone())?;
        let profiles = storage.load_profiles().unwrap_or_default();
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
                vaults: Vec::new(),
                items: Vec::new(),
                archived_items: Vec::new(),
                deleted_items: Vec::new(),
                conflicts: Vec::new(),
                cached_heads_by_space: BTreeMap::new(),
                sync_activity_log: Vec::new(),
                is_syncing: false,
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
            profiles: st.profiles.clone(),
            selected_profile_id: st.selected_profile_id.clone(),
            active_profile: active,
            honest_sync_state: honest,
            is_unlocked: st.active_root_key.is_some(),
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
            "identityName": active_profile_from(&st).map(|p| &p.display_name),
            "itemCount": st.items.len(), "desktopBridge": true,
            "desktopDeviceName": self.device_name,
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
        if st.active_root_key.is_none() { return Ok(serde_json::json!({"state":"locked"})); }
        st.browser_access.connect(self.storage.root_dir(), connection, session, req)
    }

    pub(crate) fn check_browser(&self, connection: &crate::browser_access::Connection) -> Result<(), String> {
        let st = self.lock_state()?;
        if !st.share_session_with_browser || !st.browser_access.allows(connection) {
            return Err("approval_required".into());
        }
        if st.active_root_key.is_none() { return Err("vault_locked".into()); }
        Ok(())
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
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        let Some(profile) = active_profile_from(&st).cloned() else {
            return;
        };
        let Some(vid) = profile.vault_id_bytes() else {
            return;
        };
        let space_id = profile.space_id();
        let digest = self.storage.objects_digest(&space_id);
        if st.active_root_key.is_some()
            && digest != st.last_objects_digest
            && let Some(ref rk) = st.active_root_key
            && let Ok(rec) = reconstruct_vault_state(
                rk,
                &vid,
                profile.key_generation,
                &space_id,
                &self.storage,
            )
        {
            st.last_objects_digest = digest;
            apply_reconstructed_state(&mut st, &space_id, rec, &self.storage);
        }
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

        {
            let mut st = self.lock_state()?;
            st.profiles.push(profile.clone());
            self.storage.save_profiles(&st.profiles)?;
            st.selected_profile_id = Some(profile.id.clone());
            st.active_root_key = Some(root_key);
            st.vaults.clear();
            st.items.clear();
            st.archived_items.clear();
            st.deleted_items.clear();
            st.conflicts.clear();
            st.last_paired_notice = None;
            st.last_objects_digest = self.storage.objects_digest(&profile.space_id());
        }

        // Seed the account's default vault ("个人") as an encrypted KFR1 genesis record.
        let _ = self.create_vault("个人", VaultIcon::User, VaultColor::Indigo, "", true)?;

        let groups: Vec<String> = kit_str.split('-').skip(1).map(String::from).collect();
        Ok(CreatedIdentityReceipt {
            profile,
            emergency_kit_string: kit_str,
            emergency_kit_groups: groups,
        })
    }

    pub fn unlock_selected_identity(
        &self,
        identity_id: Option<&str>,
        master_password: &str,
    ) -> Result<IdentityProfile, String> {
        if master_password.is_empty() {
            return Err("请输入主密码".to_string());
        }
        let profile = {
            let mut st = self.lock_state()?;
            if let Some(id) = identity_id
                && st.profiles.iter().any(|p| p.id == id)
            {
                st.selected_profile_id = Some(id.to_string());
            }
            active_profile_from(&st)
                .cloned()
                .ok_or_else(|| "未找到可解锁的身份".to_string())?
        };
        let vid = profile
            .vault_id_bytes()
            .ok_or_else(|| "身份 VaultId 损坏".to_string())?;
        let space_id = profile.space_id();

        let secret_key = self.storage.load_secret_key(&vid)?;
        let wrapped_bytes = self.storage.load_wrapped_root_key(&space_id)?;
        let wrapped =
            WrappedRootKey::from_bytes(&wrapped_bytes).map_err(|_| "解锁信息已损坏，请使用备份和应急卡恢复。".to_string())?;
        let root_key = wrapped
            .open_with_password(master_password, &secret_key, VaultId(vid))
            .map_err(|_| "无法解锁，请检查所选身份和主密码。".to_string())?;

        let reconstructed = reconstruct_vault_state(
            &root_key,
            &vid,
            wrapped.key_generation.get(),
            &space_id,
            &self.storage,
        )?;
        let digest = self.storage.objects_digest(&space_id);

        let mut st = self.lock_state()?;
        st.active_root_key = Some(root_key);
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
        st.active_root_key = None;
        st.vaults.clear();
        st.items.clear();
        st.archived_items.clear();
        st.deleted_items.clear();
        st.conflicts.clear();
        st.selected_profile_id = Some(profile_id.to_string());
        Ok(())
    }

    pub fn lock_current_session(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.browser_access.cancel();
            st.cli_access.invalidate_all();
            st.active_root_key = None; // Zeroized on drop by VaultRootKey!
            st.vaults.clear();
            st.items.clear();
            st.archived_items.clear();
            st.deleted_items.clear();
            st.conflicts.clear();
            st.last_objects_digest = [0u8; 32];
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
        let profile = {
            let st = self.lock_state()?;
            if st.active_root_key.is_none() {
                return Err("保险库已锁定，请先解锁".to_string());
            }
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
        self.storage.save_wrapped_root_key(&space_id, &out_bytes)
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
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err("请填写保险库名称".to_string());
        }
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("保险库已锁定，请先解锁".to_string());
        }
        if st
            .vaults
            .iter()
            .any(|v| v.name.eq_ignore_ascii_case(trimmed))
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
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("保险库已锁定，请先解锁".to_string());
        }
        let old = st
            .items
            .iter()
            .find(|i| i.id == item_id)
            .cloned()
            .ok_or_else(|| "未找到目标条目".to_string())?;
        let profile = active_profile_from(&st)
            .cloned()
            .ok_or_else(|| "未选择身份".to_string())?;
        let parents = merge_parents_for_item(&old);
        let mut rev = [0u8; 32];
        fill_random(&mut rev).map_err(|_| "随机数生成失败".to_string())?;
        let mut archived = old;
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
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("保险库已锁定，请先解锁".to_string());
        }
        let old = st
            .archived_items
            .iter()
            .find(|i| i.id == item_id)
            .cloned()
            .ok_or_else(|| "未找到目标存档条目".to_string())?;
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
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("保险库已锁定，请先解锁".to_string());
        }
        let Some(old) = st
            .items
            .iter()
            .chain(st.archived_items.iter())
            .find(|i| i.id == item_id)
            .cloned()
        else {
            return Ok(());
        };
        let profile = active_profile_from(&st)
            .cloned()
            .ok_or_else(|| "未选择身份".to_string())?;
        let parents = merge_parents_for_item(&old);
        let mut rev = [0u8; 32];
        fill_random(&mut rev).map_err(|_| "随机数生成失败".to_string())?;
        let mut tombstone = old;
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
        let mut st = self.lock_state()?;
        if st.active_root_key.is_none() {
            return Err("保险库已锁定，请先解锁".to_string());
        }
        let old = st
            .deleted_items
            .iter()
            .find(|i| i.id == item_id)
            .cloned()
            .ok_or_else(|| "未找到最近删除中的条目".to_string())?;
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
        st.last_objects_digest = self.storage.objects_digest(&space_id);
        apply_reconstructed_state(st, &space_id, rec, &self.storage);
        if let Some(p) = active_profile_mut(st) {
            if !p.trusted_peers.is_empty() {
                p.pending_peer_count = p.pending_peer_count.saturating_add(count);
            }
            if p.synology_hub.as_ref().is_some_and(|h| h.is_approved_by_dsm) {
                p.pending_hub_count = p.pending_hub_count.saturating_add(count);
            }
            let all = st.profiles.clone();
            let _ = self.storage.save_profiles(&all);
        }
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
            updated_at_ms: now_ms,
            last_used_at_ms: old.last_used_at_ms,
            revision_id_base64: Base64::encode_string(&rev),
            object_id_hex: String::new(),
            author_device_name: self.device_name.clone(),
            key_generation: profile.key_generation,
            dual_signature_verified: true,
            head_revision_ids: Vec::new(),
        })
    }

    fn seal_and_write_vault_locked(
        &self,
        st: &VaultState,
        profile: &IdentityProfile,
        record: &VaultRecord,
        parents: RecordParents,
    ) -> Result<String, String> {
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
        let payload = serde_json::to_vec(record).map_err(|e| format!("序列化保险库失败：{e}"))?;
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
        let payload = serde_json::to_vec(item).map_err(|e| format!("序列化条目失败：{e}"))?;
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

    fn refresh_state_locked(
        &self,
        st: &mut VaultState,
        profile: &IdentityProfile,
        new_versions: usize,
    ) -> Result<(), String> {
        let Some(ref root_key) = st.active_root_key else {
            return Ok(());
        };
        let vid = profile.vault_id_bytes().ok_or_else(|| "VaultId 无效".to_string())?;
        let space_id = profile.space_id();
        let reconstructed = reconstruct_vault_state(
            root_key,
            &vid,
            profile.key_generation,
            &space_id,
            &self.storage,
        )?;
        st.last_objects_digest = self.storage.objects_digest(&space_id);
        let expired = reconstructed.expired_deleted_items.clone();
        apply_reconstructed_state(st, &space_id, reconstructed, &self.storage);
        if !expired.is_empty() {
            let _ = self.purge_expired_items_locked(st, profile, &expired, now_unix_ms());
        }
        if new_versions > 0
            && let Some(p) = active_profile_mut(st)
        {
            if !p.trusted_peers.is_empty() {
                p.pending_peer_count = p.pending_peer_count.saturating_add(new_versions);
            }
            if p.synology_hub.as_ref().is_some_and(|h| h.is_approved_by_dsm) {
                p.pending_hub_count = p.pending_hub_count.saturating_add(new_versions);
            }
            let all = st.profiles.clone();
            self.storage.save_profiles(&all)?;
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
        let accounts = {
            let st = self.lock_state()?;
            if st.active_root_key.is_none() {
                return Err("保险库已锁定，请先解锁".to_string());
            }
            accounts_for_group_key_locked(&st, group_key.trim(), None)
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
            self.persist_sealed_update(acc, prev, None, false)?;
        }
        Ok(new_fav)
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
        let default_or_created_vault_id = {
            let st = self.lock_state()?;
            if st.active_root_key.is_none() {
                return Err("保险库已锁定，请先解锁".to_string());
            }
            st.vaults
                .iter()
                .find(|v| v.is_default)
                .or_else(|| st.vaults.first())
                .map(|v| v.id.clone())
        };
        let fallback_vault_id = match default_or_created_vault_id {
            Some(id) => id,
            None => self.create_vault("个人", VaultIcon::User, VaultColor::Indigo, "", true)?.id,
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
        let target_group_key = if input.item_kind == VaultItemKind::Login && !primary_domain.is_empty() {
            Some(keyfold_migration::domain::registrable_domain(&primary_domain))
        } else {
            None
        };

        let (profile, resolved_vault_id, existing_site, old_item) = {
            let st = self.lock_state()?;
            if st.active_root_key.is_none() {
                return Err("保险库已锁定，请先解锁".to_string());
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

        let clean_user = input.username.trim().to_string();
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
            VaultItemKind::Login => {
                if clean_user.is_empty() || input.password.is_empty() {
                    return Err("请填写平台名称、用户名和密码".to_string());
                }
                if !clean_domains.is_empty()
                    && existing_site
                        .iter()
                        .any(|a| a.username == clean_user && Some(a.id.as_str()) != input.existing_id.as_deref())
                {
                    return Err("这个用户名在当前站点下已存在，请打开原账号编辑".to_string());
                }
            }
            VaultItemKind::ApiCredential => {
                if clean_user.is_empty() && input.password.is_empty() {
                    return Err("请填写 Access Key (AK) 或 Secret Key / Token".to_string());
                }
            }
            VaultItemKind::Server => {
                if input.dev_meta.host.trim().is_empty() && primary_domain.is_empty() {
                    return Err("请填写服务器主机地址或 IP".to_string());
                }
                if clean_user.is_empty()
                    && input.password.is_empty()
                    && input.dev_meta.ssh_private_key.trim().is_empty()
                {
                    return Err("请填写 SSH 用户名、密码或私钥 PEM".to_string());
                }
            }
            VaultItemKind::Database => {
                if input.dev_meta.host.trim().is_empty() {
                    return Err("请填写数据库主机地址".to_string());
                }
            }
            VaultItemKind::SecureNote => {
                if input.notes.trim().is_empty() && input.password.is_empty() {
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
                    let normalized_otp = parse_otp_input(&input.totp_secret)
                        .map(|p| p.secret.to_string())
                        .unwrap_or_else(|_| input.totp_secret.trim().to_string());
                    fields.push(ExtraField {
                        id: Uuid::new_v4().to_string(),
                        field_type: ExtraFieldType::Otp,
                        label: "动态验证码".to_string(),
                        value: normalized_otp,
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
        // Normalize any OTP field that holds a full `otpauth://` or `otpauth-migration://` URI.
        for sec in &mut sections {
            for field in &mut sec.fields {
                if field.field_type == ExtraFieldType::Otp
                    && !field.value.trim().is_empty()
                    && let Ok(parsed) = parse_otp_input(&field.value)
                {
                    field.value = parsed.secret.to_string();
                }
            }
        }

        let item = LoginItem {
            record_type: "item".to_string(),
            id: input
                .existing_id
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
            password: input.password,
            notes: input.notes.trim().to_string(),
            dev_meta: if input.item_kind == VaultItemKind::Login {
                DevCredentialMeta::default()
            } else {
                input.dev_meta
            },
            is_favorite: old_item
                .as_ref()
                .map(|o| o.is_favorite)
                .or_else(|| existing_site.first().map(|a| a.is_favorite))
                .unwrap_or(false),
            sections,
            updated_at_ms: now,
            last_used_at_ms: now,
            revision_id_base64: Base64::encode_string(&rev_bytes),
            object_id_hex: String::new(),
            author_device_name: self.device_name.clone(),
            key_generation: profile.key_generation,
            dual_signature_verified: true,
            head_revision_ids: Vec::new(),
        };

        self.persist_sealed_update(
            item,
            old_item.as_ref().and_then(LoginItem::revision_id_bytes),
            None,
            true,
        )
    }

    fn persist_sealed_update(
        &self,
        mut input: LoginItem,
        previous_rev: Option<[u8; 32]>,
        additional_parent_rev: Option<[u8; 32]>,
        increment_sync_queue: bool,
    ) -> Result<LoginItem, String> {
        let mut st = self.lock_state()?;
        let profile = active_profile_from(&st)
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
            serde_json::to_vec(&input).map_err(|e| format!("序列化条目失败：{e}"))?;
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
        self.storage
            .save_sealed_object(&space_id, &oid_hex, &sealed_bytes)?;
        input.object_id_hex = oid_hex;

        let reconstructed = reconstruct_vault_state(
            root_key,
            &vid,
            profile.key_generation,
            &space_id,
            &self.storage,
        )?;
        st.last_objects_digest = self.storage.objects_digest(&space_id);
        apply_reconstructed_state(&mut st, &space_id, reconstructed, &self.storage);

        if increment_sync_queue && let Some(p) = active_profile_mut(&mut st) {
            if !p.trusted_peers.is_empty() {
                p.pending_peer_count = p.pending_peer_count.saturating_add(1);
            }
            if p.synology_hub.as_ref().is_some_and(|h| h.is_approved_by_dsm) {
                p.pending_hub_count = p.pending_hub_count.saturating_add(1);
            }
            let all = st.profiles.clone();
            self.storage.save_profiles(&all)?;
        }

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
        let (profile, root_key_copy, vid) = {
            let mut st = self.lock_state()?;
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
            st.is_syncing = true;
            (profile, rk_copy, vid)
        };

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
        let (summary, reconstructed) = sync_res?;
        st.last_objects_digest = self.storage.objects_digest(&space_id);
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
        st.selected_profile_id = Some(profile.id);
        st.active_root_key = None;
        st.vaults.clear();
        st.items.clear();
        st.archived_items.clear();
        st.deleted_items.clear();
        st.conflicts.clear();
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
            &serde_json::to_vec(&local_branch).map_err(|e| e.to_string())?,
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
            &serde_json::to_vec(&remote_branch).map_err(|e| e.to_string())?,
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
        let mut st = self.lock_state()?;
        st.last_objects_digest = self.storage.objects_digest(&space_id);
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
        let (profile, conflict) = {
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
            (profile, conflict)
        };
        let (Some(branch_a), Some(branch_b)) = (conflict.branches.first(), conflict.branches.get(1))
        else {
            return Err("冲突分支数量不足".to_string());
        };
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
            updated_at_ms: now,
            last_used_at_ms: now,
            revision_id_base64: Base64::encode_string(&new_rev),
            object_id_hex: String::new(),
            author_device_name: self.device_name.clone(),
            key_generation: profile.key_generation,
            dual_signature_verified: true,
            head_revision_ids: Vec::new(),
        };

        let saved = self.persist_sealed_update(merged, Some(rev_a), Some(rev_b), true)?;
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

        self.storage.save_secret_key(&vid, &sk)?;
        let mut dev_id = [0u8; 16];
        fill_random(&mut dev_id).map_err(|_| "随机数生成失败".to_string())?;

        let hub_cfg = synology_endpoint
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
            });

        let mut st = self.lock_state()?;
        let existing_idx = st
            .profiles
            .iter()
            .position(|p| p.vault_id_bytes() == Some(vid));
        let profile = if let Some(idx) = existing_idx {
            st.profiles
                .get(idx)
                .cloned()
                .ok_or_else(|| "身份索引无效".to_string())?
        } else {
            let mut discovery_key = [0u8; 32];
            fill_random(&mut discovery_key).map_err(|_| "随机数生成失败".to_string())?;
            let created = IdentityProfile {
                id: Uuid::new_v4().to_string(),
                vault_id_base64: Base64::encode_string(&vid),
                display_name: trimmed.to_string(),
                glyph,
                key_generation: wrapped.key_generation.get(),
                local_device_id_base64: Base64::encode_string(&dev_id),
                created_at_ms: now_unix_ms(),
                trusted_peers: Vec::new(),
                synology_hub: hub_cfg,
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
            st.profiles.push(created.clone());
            created
        };

        let space_id = profile.space_id();
        self.storage
            .save_wrapped_root_key(&space_id, wrapped_root_bytes)?;
        self.storage.save_profiles(&st.profiles)?;

        let reconstructed = reconstruct_vault_state(
            &root_key,
            &vid,
            wrapped.key_generation.get(),
            &space_id,
            &self.storage,
        )?;
        st.active_root_key = Some(root_key);
        st.selected_profile_id = Some(profile.id.clone());
        st.last_objects_digest = self.storage.objects_digest(&space_id);
        apply_reconstructed_state(&mut st, &space_id, reconstructed, &self.storage);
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
        let _ = self.sync_with_transport::<_, fn(&[String], &str) -> Result<CheckpointOutcome, String>>(
            &client,
            SyncChannelKind::SynologyHub,
            None,
            None,
            None,
        );
        Ok(profile)
    }

    // MARK: - Synology / Self-Hosted `keyfold-syncd` Hub Controls

    pub fn bind_synology_hub(
        &self,
        endpoint_url: &str,
        auth_token: &str,
        approve_immediately: bool,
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
        });
        if approve_immediately {
            p.pending_hub_count = item_count.max(1);
        }
        let updated = p.clone();
        let all = st.profiles.clone();
        self.storage.save_profiles(&all)?;
        Ok(updated)
    }

    pub fn run_synology_async_sync(&self) -> Result<SyncRunSummary, String> {
        let (profile, hub) = {
            let st = self.lock_state()?;
            let p = active_profile_from(&st)
                .cloned()
                .ok_or_else(|| "请先解锁身份".to_string())?;
            let h = p
                .synology_hub
                .clone()
                .filter(|h| h.is_approved_by_dsm)
                .ok_or_else(|| "尚未绑定或批准自建同步中心".to_string())?;
            (p, h)
        };
        let client = SynologyHubClient::new(&hub.endpoint_url, &profile.space_id(), &hub.auth_token)?;
        if let Ok(wrap) = self.storage.load_wrapped_root_key(&profile.space_id()) {
            let _ = client.put_root_wrap(&wrap);
        }
        match self.sync_with_transport::<_, fn(&[String], &str) -> Result<CheckpointOutcome, String>>(
            &client,
            SyncChannelKind::SynologyHub,
            None,
            None,
            None,
        ) {
            Ok(sum) => Ok(sum),
            Err(err) => {
                if let Ok(mut st) = self.state.lock() {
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
            (p, h, vid)
        };

        let space_id = profile.space_id();
        let client = SynologyHubClient::new(&hub.endpoint_url, &space_id, &hub.auth_token);
        let run_res: Result<BlindSyncResult, String> = (|| {
            let client = client?;
            let local_digest = self.storage.objects_digest_hex(&space_id);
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
            if let Ok(wrap) = self.storage.load_wrapped_root_key(&space_id) {
                let _ = client.put_root_wrap(&wrap);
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
        let code = compute_totp(secret.trim(), now_unix_secs(), 30, TotpAlgorithm::Sha1)
            .map_err(|_| "验证码密钥或链接无效，请重新复制。".to_string())?;
        let formatted = match (code.digits.get(..3), code.digits.get(3..)) {
            (Some(a), Some(b)) if code.digits.len() == 6 => format!("{a} {b}"),
            _ => code.digits.clone(),
        };
        Ok((code.digits, formatted, u64::from(code.remaining_seconds)))
    }

    pub fn import_otp_from_text(raw: &str, source: &str) -> Result<OtpImportResult, String> {
        let parsed = parse_otp_input(raw)
            .map_err(|_| "没有找到有效的验证码密钥或设置链接。".to_string())?;
        let code = compute_totp(&parsed.secret, now_unix_secs(), parsed.period, parsed.algorithm)
            .map_err(|_| "无法生成动态验证码。".to_string())?;
        let formatted = match (code.digits.get(..3), code.digits.get(3..)) {
            (Some(a), Some(b)) if code.digits.len() == 6 => format!("{a} {b}"),
            _ => code.digits.clone(),
        };
        Ok(OtpImportResult {
            secret: parsed.secret.to_string(),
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
    match vault.head_revision_ids.as_slice() {
        [a, b, ..] if a != b => RecordParents::Merge(RevisionId(*a), RevisionId(*b)),
        [a, ..] => RecordParents::Edit(RevisionId(*a)),
        [] => vault
            .revision_id_bytes()
            .map(|r| RecordParents::Edit(RevisionId(r)))
            .unwrap_or(RecordParents::Genesis),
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

fn merge_parents_for_item(item: &LoginItem) -> RecordParents {
    let heads = &item.head_revision_ids;
    if heads.len() >= 2 && heads[0] != heads[1] {
        return RecordParents::Merge(RevisionId(heads[0]), RevisionId(heads[1]));
    }
    if let Some(h) = heads.first() {
        return RecordParents::Edit(RevisionId(*h));
    }
    item.revision_id_bytes()
        .map(|p| RecordParents::Edit(RevisionId(p)))
        .unwrap_or(RecordParents::Genesis)
}

fn apply_reconstructed_state(
    st: &mut VaultState,
    space_id: &str,
    rec: ReconstructedVaultState,
    storage: &EncryptedVaultStorage,
) {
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

    if let Some(p) = active_profile_mut(st) {
        p.has_conflict = has_conflict;
        p.conflict_item_title = conflict_title;
        p.missing_parent_hex = missing;
        let all = st.profiles.clone();
        let _ = storage.save_profiles(&all);
    }
}
