//! CLI & Agent authorization state machine for Keyfold for Windows (`KFCLI1`).
//!
//! Strictly isolated from `browser_access.rs`:
//! - Default disabled (opt-in via desktop UI).
//! - On-demand human approval (Master Password / unlock-and-approve if locked) with
//!   short-lived in-memory interactive grant window.
//! - Scoped Agent leases (`kfs_<64-hex>`) strictly in RAM, wiped on lock / identity switch / revoke.
//! - 15s denial cooldown, 20-calls/60s secret rate limit, and zero-plaintext local audit log.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::storage::atomic_write;

pub const CLI_APPROVAL_TIMEOUT_SECS: u64 = 60;
const DENIAL_COOLDOWN_SECS: u64 = 15;
const MAX_SECRET_CALLS_PER_MIN: usize = 20;
const MAX_AUDIT_ENTRIES: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CliTier {
    L0Metadata,
    L1RunInject,
    L2SecretRead,
    L3Write,
}

impl CliTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L0Metadata => "L0",
            Self::L1RunInject => "L1",
            Self::L2SecretRead => "L2",
            Self::L3Write => "L3",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub restrict_vaults: bool,
    #[serde(default)]
    pub allowed_vault_ids: Vec<String>,
    #[serde(default = "default_auth_window_secs")]
    pub auth_window_secs: u64,
    #[serde(default = "default_true")]
    pub always_confirm_secret_read: bool,
}

fn default_auth_window_secs() -> u64 {
    600
}

fn default_true() -> bool {
    true
}

impl Default for CliSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            restrict_vaults: false,
            allowed_vault_ids: Vec::new(),
            auth_window_secs: default_auth_window_secs(),
            always_confirm_secret_read: true,
        }
    }
}

impl CliSettings {
    pub fn load(root: &Path) -> Self {
        let path = root.join("cli-settings.json");
        fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, root: &Path) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        atomic_write(&root.join("cli-settings.json"), &bytes)
    }
}

#[derive(Clone, Debug)]
pub struct ApprovalOutcome {
    pub approved: bool,
    pub grant_window: bool,
    pub window_secs: u64,
    pub allow_plain_read: bool,
}

#[derive(Clone, Debug)]
pub struct PendingPromptView {
    pub id: String,
    pub tier: CliTier,
    pub op: String,
    /// Names the interface text that says what is asked for.
    pub title_key: &'static str,
    pub target_vaults: Vec<String>,
    pub target_items: Vec<String>,
    /// The fields that an edit changes, as `field`, `before`, `after`, `secret` and `cleared`.
    pub changes: Vec<Value>,
    /// The Agent lease that the request came with.
    pub agent_name: Option<String>,
    pub command_preview: Option<String>,
    pub client_cwd: String,
    pub terminal_hint: String,
    pub client_pid: Option<u32>,
    pub is_vault_locked: bool,
    pub allow_window_option: bool,
    pub default_window_secs: u64,
    pub proposed_session_name: Option<String>,
    pub proposed_capabilities: Vec<String>,
    pub proposed_ttl_secs: Option<u64>,
}

impl PendingPromptView {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "tier": self.tier.as_str(),
            "op": self.op,
            "titleKey": self.title_key,
            "targetVaults": self.target_vaults,
            "targetItems": self.target_items,
            "changes": self.changes,
            "agentName": self.agent_name,
            "commandPreview": self.command_preview,
            "clientCwd": self.client_cwd,
            "terminalHint": self.terminal_hint,
            "clientPid": self.client_pid,
            "isVaultLocked": self.is_vault_locked,
            "allowWindowOption": self.allow_window_option,
            "defaultWindowSecs": self.default_window_secs,
            "proposedSessionName": self.proposed_session_name,
            "proposedCapabilities": self.proposed_capabilities,
            "proposedTtlSecs": self.proposed_ttl_secs,
        })
    }
}

struct PendingApproval {
    view: PendingPromptView,
    expires: Instant,
    responder: mpsc::SyncSender<ApprovalOutcome>,
}

#[derive(Clone, Debug)]
struct InteractiveGrant {
    id: String,
    created_at_ms: i64,
    last_used: Instant,
    max_expires: Instant,
    idle_timeout: Duration,
    allows_plain_read: bool,
    use_count: u64,
}

#[derive(Clone, Debug)]
pub struct ScopedAgentLease {
    pub id: String,
    token_hash: [u8; 32],
    pub name: String,
    pub vault_ids: Option<BTreeSet<String>>,
    pub item_ids: Option<BTreeSet<String>>,
    pub capabilities: BTreeSet<String>,
    pub allowed_commands: BTreeSet<String>,
    pub created_at_ms: i64,
    pub expires_at: Instant,
    pub expires_at_ms: i64,
    pub use_count: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CliAuditEntry {
    pub id: String,
    pub timestamp_ms: i64,
    pub actor: String,
    pub operation: String,
    pub target_summary: String,
    pub outcome: String,
}

#[derive(Clone, Debug)]
pub struct CliScope {
    pub allowed_vault_ids: Option<BTreeSet<String>>,
    pub allowed_item_ids: Option<BTreeSet<String>>,
}

impl CliScope {
    pub fn allows_vault(&self, vault_id: &str) -> bool {
        self.allowed_vault_ids
            .as_ref()
            .is_none_or(|set| set.contains(vault_id))
    }

    pub fn allows_item(&self, vault_id: &str, item_id: &str) -> bool {
        if !self.allows_vault(vault_id) {
            return false;
        }
        self.allowed_item_ids
            .as_ref()
            .is_none_or(|set| set.contains(item_id))
    }
}

pub struct CliAccess {
    pub settings: CliSettings,
    interactive: Option<InteractiveGrant>,
    leases: BTreeMap<String, ScopedAgentLease>,
    pending: Option<PendingApproval>,
    denial_cooldown_until: Option<Instant>,
    secret_timestamps: VecDeque<Instant>,
    audit_log: VecDeque<CliAuditEntry>,
}

impl std::fmt::Debug for CliAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CliAccess")
            .field("enabled", &self.settings.enabled)
            .field("lease_count", &self.leases.len())
            .field("has_pending", &self.pending.is_some())
            .finish()
    }
}

impl CliAccess {
    pub fn load(root: &Path) -> Self {
        Self {
            settings: CliSettings::load(root),
            interactive: None,
            leases: BTreeMap::new(),
            pending: None,
            denial_cooldown_until: None,
            secret_timestamps: VecDeque::new(),
            audit_log: VecDeque::new(),
        }
    }

    pub fn invalidate_all(&mut self) {
        self.interactive = None;
        self.leases.clear();
        self.cancel_pending();
    }

    /// Withdraws the prompt without an answer. The request that waits for one notices.
    pub fn cancel_pending(&mut self) {
        self.pending = None;
    }

    pub fn cancel_pending_by_id(&mut self, request_id: &str) {
        if self.pending.as_ref().is_some_and(|p| p.view.id == request_id) {
            self.cancel_pending();
        }
    }

    pub fn prune_expired(&mut self) {
        let now = Instant::now();
        if let Some(g) = &self.interactive
            && (now >= g.max_expires || now.duration_since(g.last_used) >= g.idle_timeout)
        {
            self.interactive = None;
        }
        self.leases.retain(|_, l| l.expires_at > now);
        if self.pending.as_ref().is_some_and(|p| p.expires <= now) {
            // Without an answer, the request that waits reports a timeout and not a refusal.
            self.pending = None;
        }
    }

    pub fn pending_prompt_json(&mut self) -> Option<Value> {
        self.prune_expired();
        self.pending.as_ref().map(|p| p.view.to_json())
    }

    pub fn begin_approval(
        &mut self,
        view: PendingPromptView,
    ) -> Result<mpsc::Receiver<ApprovalOutcome>, &'static str> {
        self.prune_expired();
        if self
            .denial_cooldown_until
            .is_some_and(|until| until > Instant::now())
        {
            return Err("approval_cooldown");
        }
        if self.pending.is_some() {
            return Err("approval_busy");
        }
        let (tx, rx) = mpsc::sync_channel(1);
        self.pending = Some(PendingApproval {
            view,
            expires: Instant::now() + Duration::from_secs(CLI_APPROVAL_TIMEOUT_SECS),
            responder: tx,
        });
        Ok(rx)
    }

    pub fn decide_pending(
        &mut self,
        request_id: &str,
        allow: bool,
        grant_window: bool,
        window_secs: Option<u64>,
        allow_plain_read: bool,
    ) -> Result<(), String> {
        self.prune_expired();
        if !self.pending.as_ref().is_some_and(|p| p.view.id == request_id) {
            return Err("approval_expired".to_string());
        }
        let Some(pending) = self.pending.take() else {
            return Err("approval_expired".to_string());
        };
        if !allow {
            self.denial_cooldown_until = Some(Instant::now() + Duration::from_secs(DENIAL_COOLDOWN_SECS));
        }
        let chosen_window = window_secs.unwrap_or(pending.view.default_window_secs);
        let _ = pending.responder.try_send(ApprovalOutcome {
            approved: allow,
            grant_window: allow && grant_window && pending.view.allow_window_option,
            window_secs: chosen_window,
            allow_plain_read: allow && allow_plain_read,
        });
        Ok(())
    }

    pub fn grant_interactive_window(&mut self, window_secs: u64, allow_plain_read: bool) {
        if window_secs == 0 {
            return;
        }
        let now = Instant::now();
        let idle = Duration::from_secs(window_secs);
        let max_ttl = Duration::from_secs(window_secs.max(3600));
        self.interactive = Some(InteractiveGrant {
            id: format!("int_{}", &Uuid::new_v4().simple().to_string()[..8]),
            created_at_ms: now_ms(),
            last_used: now,
            max_expires: now + max_ttl,
            idle_timeout: idle,
            allows_plain_read: allow_plain_read,
            use_count: 0,
        });
    }

    pub fn should_prompt_interactive(&mut self, tier: CliTier, op: &str, is_unlocked: bool) -> bool {
        self.prune_expired();
        if !is_unlocked {
            return true;
        }
        if op == "create_session" || tier == CliTier::L3Write {
            return true;
        }
        let Some(grant) = &self.interactive else {
            return true;
        };
        tier == CliTier::L2SecretRead
            && self.settings.always_confirm_secret_read
            && !grant.allows_plain_read
    }

    pub fn touch_interactive(&mut self) {
        if let Some(g) = &mut self.interactive {
            g.last_used = Instant::now();
            g.use_count = g.use_count.saturating_add(1);
        }
    }

    pub fn lookup_lease(&mut self, token: &str) -> Option<ScopedAgentLease> {
        self.prune_expired();
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        for lease in self.leases.values() {
            if ct_eq_32(&lease.token_hash, &digest) {
                return Some(lease.clone());
            }
        }
        None
    }

    pub fn increment_lease_usage(&mut self, lease_id: &str) {
        if let Some(l) = self.leases.get_mut(lease_id) {
            l.use_count = l.use_count.saturating_add(1);
        }
    }

    pub fn create_lease(
        &mut self,
        name: String,
        vault_ids: Option<BTreeSet<String>>,
        item_ids: Option<BTreeSet<String>>,
        capabilities: BTreeSet<String>,
        allowed_commands: BTreeSet<String>,
        ttl_secs: u64,
    ) -> Result<(String, ScopedAgentLease), String> {
        let mut raw = [0u8; 32];
        keyfold_crypto::fill_random(&mut raw).map_err(|_| "csprng_failed".to_string())?;
        let mut token = String::with_capacity(68);
        token.push_str("kfs_");
        for b in raw {
            token.push_str(&format!("{b:02x}"));
        }
        let token_hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let id = format!("agt_{}", &Uuid::new_v4().simple().to_string()[..8]);
        let created_ms = now_ms();
        let ttl = ttl_secs.clamp(60, 86_400);
        let expires_at = Instant::now() + Duration::from_secs(ttl);
        let expires_at_ms = created_ms.saturating_add(i64::try_from(ttl.saturating_mul(1000)).unwrap_or(1_800_000));
        let lease = ScopedAgentLease {
            id: id.clone(),
            token_hash,
            name,
            vault_ids,
            item_ids,
            capabilities,
            allowed_commands,
            created_at_ms: created_ms,
            expires_at,
            expires_at_ms,
            use_count: 0,
        };
        self.leases.insert(id, lease.clone());
        Ok((token, lease))
    }

    pub fn revoke_session(&mut self, session_id: &str) {
        if self.interactive.as_ref().is_some_and(|g| g.id == session_id) {
            self.interactive = None;
        } else {
            self.leases.remove(session_id);
        }
    }

    pub fn effective_scope(&self, lease: Option<&ScopedAgentLease>) -> CliScope {
        let base_vaults = if self.settings.restrict_vaults {
            Some(self.settings.allowed_vault_ids.iter().cloned().collect::<BTreeSet<_>>())
        } else {
            None
        };
        match lease {
            None => CliScope {
                allowed_vault_ids: base_vaults,
                allowed_item_ids: None,
            },
            Some(l) => {
                let merged = match (base_vaults, &l.vault_ids) {
                    (None, None) => None,
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b.clone()),
                    (Some(a), Some(b)) => Some(a.intersection(b).cloned().collect()),
                };
                CliScope {
                    allowed_vault_ids: merged,
                    allowed_item_ids: l.item_ids.clone(),
                }
            }
        }
    }

    pub fn enforce_rate_limit(&mut self, tier: CliTier, actor: &str, op: &str) -> Result<(), &'static str> {
        if !matches!(tier, CliTier::L1RunInject | CliTier::L2SecretRead) {
            return Ok(());
        }
        let now = Instant::now();
        let cutoff = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);
        while self.secret_timestamps.front().is_some_and(|t| *t < cutoff) {
            self.secret_timestamps.pop_front();
        }
        if self.secret_timestamps.len() >= MAX_SECRET_CALLS_PER_MIN {
            self.append_audit(actor, op, "rate_limit", "rate_limited");
            return Err("rate_limited");
        }
        self.secret_timestamps.push_back(now);
        Ok(())
    }

    pub fn append_audit(&mut self, actor: &str, op: &str, target: &str, outcome: &str) {
        let target_trunc: String = target.chars().take(120).collect();
        self.audit_log.push_front(CliAuditEntry {
            id: Uuid::new_v4().to_string(),
            timestamp_ms: now_ms(),
            actor: actor.to_string(),
            operation: op.to_string(),
            target_summary: target_trunc,
            outcome: outcome.to_string(),
        });
        while self.audit_log.len() > MAX_AUDIT_ENTRIES {
            self.audit_log.pop_back();
        }
    }

    pub fn sessions_json(&mut self) -> Vec<Value> {
        self.prune_expired();
        let mut out = Vec::new();
        if let Some(g) = &self.interactive {
            let remaining = g
                .max_expires
                .min(g.last_used + g.idle_timeout)
                .saturating_duration_since(Instant::now());
            let exp_ms = now_ms().saturating_add(i64::try_from(remaining.as_millis()).unwrap_or(0));
            out.push(json!({
                "id": g.id,
                "name": "Interactive CLI",
                "kind": "interactive",
                "capabilities": if g.allows_plain_read { vec!["list", "run", "read"] } else { vec!["list", "run"] },
                "useCount": g.use_count,
                "createdAtMs": g.created_at_ms,
                "expiresAtMs": exp_ms,
            }));
        }
        let mut leases: Vec<&ScopedAgentLease> = self.leases.values().collect();
        leases.sort_by_key(|l| std::cmp::Reverse(l.created_at_ms));
        for l in leases {
            let caps: Vec<&String> = l.capabilities.iter().collect();
            let cmds: Vec<&String> = l.allowed_commands.iter().collect();
            out.push(json!({
                "id": l.id,
                "name": l.name,
                "kind": "agent",
                "capabilities": caps,
                "allowCommands": cmds,
                "useCount": l.use_count,
                "createdAtMs": l.created_at_ms,
                "expiresAtMs": l.expires_at_ms,
            }));
        }
        out
    }

    pub fn status_json(&mut self, endpoint: &str, is_unlocked: bool) -> Value {
        let sessions = self.sessions_json();
        let pending = self.pending_prompt_json();
        let audit: Vec<&CliAuditEntry> = self.audit_log.iter().take(25).collect();
        json!({
            "settings": self.settings,
            "endpoint": endpoint,
            "locked": !is_unlocked,
            "pending": pending,
            "sessions": sessions,
            "auditLog": audit,
        })
    }
}

/// Parsed `kfold://<vault>/<item>/[<section>/]<field>` URI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliSecretRef {
    pub raw: String,
    pub vault: String,
    pub item: String,
    pub section: Option<String>,
    pub field: String,
}

impl CliSecretRef {
    pub fn parse(input: &str) -> Result<Self, &'static str> {
        let trimmed = input.trim();
        let Some(rest) = trimmed.strip_prefix("kfold://") else {
            return Err("invalid_reference");
        };
        if rest.is_empty() || rest.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("invalid_reference");
        }
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() != 3 && parts.len() != 4 {
            return Err("invalid_reference");
        }
        let vault = pct_decode(parts.first().copied().unwrap_or(""))?;
        let item = pct_decode(parts.get(1).copied().unwrap_or(""))?;
        let (section, field) = if parts.len() == 3 {
            (None, pct_decode(parts.get(2).copied().unwrap_or(""))?)
        } else {
            let s = pct_decode(parts.get(2).copied().unwrap_or(""))?;
            let f = pct_decode(parts.get(3).copied().unwrap_or(""))?;
            if s.is_empty() {
                return Err("invalid_reference");
            }
            (Some(s), f)
        };
        if vault.is_empty() || item.is_empty() || field.is_empty() {
            return Err("invalid_reference");
        }
        Ok(Self {
            raw: trimmed.to_string(),
            vault,
            item,
            section,
            field,
        })
    }
}

fn pct_decode(seg: &str) -> Result<String, &'static str> {
    let bytes = seg.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = *bytes.get(i).ok_or("invalid_reference")?;
        if b == b'%' {
            let hi = bytes.get(i + 1).copied().ok_or("invalid_reference")?;
            let lo = bytes.get(i + 2).copied().ok_or("invalid_reference")?;
            let val = (hex_val(hi)? << 4) | hex_val(lo)?;
            if val < 0x20 || val == 0x7f {
                return Err("invalid_reference");
            }
            out.push(val);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    let s = String::from_utf8(out).map_err(|_| "invalid_reference")?;
    Ok(s.trim().to_string())
}

fn hex_val(b: u8) -> Result<u8, &'static str> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid_reference"),
    }
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(id: &str) -> PendingPromptView {
        PendingPromptView {
            id: id.into(),
            tier: CliTier::L3Write,
            op: "delete_item".into(),
            title_key: "cli.promptDeleteTitle",
            target_vaults: Vec::new(),
            target_items: Vec::new(),
            changes: Vec::new(),
            agent_name: None,
            command_preview: None,
            client_cwd: String::new(),
            terminal_hint: String::new(),
            client_pid: None,
            is_vault_locked: false,
            allow_window_option: false,
            default_window_secs: 0,
            proposed_session_name: None,
            proposed_capabilities: Vec::new(),
            proposed_ttl_secs: None,
        }
    }

    #[test]
    fn an_unanswered_prompt_is_not_a_refusal() {
        let mut access = CliAccess::load(&std::env::temp_dir().join("keyfold-no-such-folder"));
        let request = access.begin_approval(view("late")).unwrap();
        access.pending.as_mut().unwrap().expires = Instant::now();
        assert!(access.pending_prompt_json().is_none());
        assert_eq!(request.try_recv().unwrap_err(), mpsc::TryRecvError::Disconnected);
        assert!(access.decide_pending("late", true, false, None, false).is_err());

        let request = access.begin_approval(view("refused")).unwrap();
        access.decide_pending("refused", false, false, None, false).unwrap();
        assert!(!request.try_recv().unwrap().approved);
        assert_eq!(access.begin_approval(view("next")).err(), Some("approval_cooldown"));
    }
}
