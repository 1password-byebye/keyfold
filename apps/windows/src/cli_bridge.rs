//! Dedicated `KFCLI1` Encrypted Local IPC Bridge Server for the `kfold` CLI.
//!
//! Strictly isolated from `chrome_bridge.rs`:
//! - Separate OS endpoint (`\\.\pipe\keyfold-cli-v1-<user>-<tag>` on Windows,
//!   `chmod 0600` Unix domain socket on Unix).
//! - Separate cryptographic protocol domain (`KFCLI1`, rejecting `KFNM1` browser frames).
//! - Supports two-phase `awaiting_approval` notifications and clean cancellation when
//!   the client disconnects (`Ctrl+C`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use keyfold_native_host::MAX_NATIVE_MESSAGE_BYTES;
use keyfold_native_host::tunnel::TunnelSession;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::cli_access::{
    CLI_APPROVAL_TIMEOUT_SECS, CliScope, CliSecretRef, CliTier, PendingPromptView, ScopedAgentLease,
};
use crate::models::{
    DevCredentialMeta, ExtraField, ExtraFieldType, LoginItem, VaultItemKind, VaultRecord,
};
use crate::vault::{SaveItemInput, VaultController};

pub struct CliBridgeServerHandle {
    pub endpoint: String,
    running: Arc<AtomicBool>,
}

impl std::fmt::Debug for CliBridgeServerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CliBridgeServerHandle")
            .field("endpoint", &self.endpoint)
            .finish()
    }
}

impl CliBridgeServerHandle {
    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
        #[cfg(unix)]
        {
            let _ = std::os::unix::net::UnixStream::connect(&self.endpoint);
        }
        #[cfg(windows)]
        {
            let _ = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.endpoint);
        }
    }
}

impl Drop for CliBridgeServerHandle {
    fn drop(&mut self) {
        self.stop();
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&self.endpoint);
        }
    }
}

pub fn start_cli_bridge_server(
    vault: Arc<VaultController>,
) -> Result<CliBridgeServerHandle, String> {
    let endpoint = vault.cli_ipc_endpoint().to_string();
    let running = Arc::new(AtomicBool::new(true));

    #[cfg(windows)]
    {
        start_windows_cli_pipe_loop(endpoint.clone(), vault, Arc::clone(&running))?;
    }

    #[cfg(unix)]
    {
        start_unix_cli_socket_loop(endpoint.clone(), vault, Arc::clone(&running))?;
    }

    Ok(CliBridgeServerHandle { endpoint, running })
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn start_windows_cli_pipe_loop(
    pipe_name: String,
    vault: Arc<VaultController>,
    running: Arc<AtomicBool>,
) -> Result<(), String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_PIPE_CONNECTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    fn wide_nul(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    let wide_name = wide_nul(&pipe_name);
    let create_pipe = move || unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            65_536,
            65_536,
            0,
            ptr::null(),
        )
    };

    let first_handle = create_pipe();
    if first_handle == INVALID_HANDLE_VALUE {
        return Err(format!("无法创建 Windows CLI 命名管道 ({pipe_name})"));
    }
    let first_addr = first_handle as usize;
    let wide_loop = wide_nul(&pipe_name);

    thread::spawn(move || {
        let mut handle: HANDLE = first_addr as HANDLE;
        while running.load(Ordering::SeqCst) {
            let connected = unsafe {
                let r = ConnectNamedPipe(handle, ptr::null_mut());
                r != 0 || GetLastError() == ERROR_PIPE_CONNECTED
            };
            if !running.load(Ordering::SeqCst) {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                break;
            }
            if connected {
                let mut pid: u32 = 0;
                let client_pid = unsafe {
                    if GetNamedPipeClientProcessId(handle, &mut pid) != 0 && pid != 0 {
                        Some(pid)
                    } else {
                        None
                    }
                };
                let file = unsafe { std::fs::File::from_raw_handle(handle as *mut _) };
                let v = Arc::clone(&vault);
                thread::spawn(move || {
                    let _ = serve_kfcli1_stream(file, v, client_pid);
                });
            } else {
                unsafe {
                    let _ = CloseHandle(handle);
                }
            }

            handle = unsafe {
                CreateNamedPipeW(
                    wide_loop.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    65_536,
                    65_536,
                    0,
                    ptr::null(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                break;
            }
        }
    });
    Ok(())
}

#[cfg(unix)]
fn start_unix_cli_socket_loop(
    sock_path: String,
    vault: Arc<VaultController>,
    running: Arc<AtomicBool>,
) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let _ = std::fs::remove_file(&sock_path);
    if let Some(parent) = std::path::Path::new(&sock_path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let listener = UnixListener::bind(&sock_path)
        .map_err(|e| format!("无法监听 CLI 加密套接字 ({sock_path})：{e}"))?;
    let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));

    thread::spawn(move || {
        for incoming in listener.incoming() {
            if !running.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = incoming else { continue };
            let v = Arc::clone(&vault);
            thread::spawn(move || {
                let _ = serve_kfcli1_stream(stream, v, None);
            });
        }
        let _ = std::fs::remove_file(&sock_path);
    });
    Ok(())
}

fn serve_kfcli1_stream<S: Read + Write>(
    mut stream: S,
    vault: Arc<VaultController>,
    client_pid: Option<u32>,
) -> Result<(), String> {
    let mut session: Option<TunnelSession> = None;

    while let Ok(Some(raw)) = read_le_frame(&mut stream) {
        let Ok(msg) = serde_json::from_slice::<Value>(&raw) else {
            let _ = write_le_frame(&mut stream, &error_frame("malformed_json"));
            break;
        };
        let msg_type = msg.get("type").and_then(Value::as_str).unwrap_or("");
        match msg_type {
            "hello" if session.is_none() => {
                if msg.get("protocol").and_then(Value::as_str) != Some("KFCLI1") {
                    let _ = write_le_frame(&mut stream, &error_frame("protocol_mismatch"));
                    break;
                }
                let Some(client_epk) = msg.get("client_epk_b64").and_then(Value::as_str) else {
                    let _ = write_le_frame(&mut stream, &error_frame("missing_client_epk"));
                    break;
                };
                let Some(client_nonce) = msg.get("client_nonce_b64").and_then(Value::as_str) else {
                    let _ = write_le_frame(&mut stream, &error_frame("missing_client_nonce"));
                    break;
                };
                match TunnelSession::accept_cli_handshake(client_epk, client_nonce) {
                    Ok(hs) => {
                        let resp = json!({
                            "v": 1,
                            "type": "hello_ok",
                            "protocol": "KFCLI1",
                            "host_epk_b64": hs.host_epk_b64,
                            "host_nonce_b64": hs.host_nonce_b64,
                            "sas_code": hs.sas_code,
                        });
                        session = Some(hs.session);
                        if write_le_frame(&mut stream, &resp).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = write_le_frame(&mut stream, &error_frame(e));
                        break;
                    }
                }
            }
            "enc" => {
                let (Some(seq), Some(iv_b64), Some(ct_b64)) = (
                    msg.get("seq").and_then(Value::as_u64),
                    msg.get("iv_b64").and_then(Value::as_str),
                    msg.get("ct_b64").and_then(Value::as_str),
                ) else {
                    let _ = write_le_frame(&mut stream, &error_frame("missing_enc_fields"));
                    break;
                };
                let Some(sess) = session.as_mut() else {
                    let _ = write_le_frame(&mut stream, &error_frame("handshake_required"));
                    break;
                };
                let pt = match sess.open_from_extension(seq, iv_b64, ct_b64) {
                    Ok(pt) => pt,
                    Err(e) => {
                        let _ = write_le_frame(&mut stream, &error_frame(e));
                        break;
                    }
                };
                let inner_reply = match serde_json::from_slice::<Value>(&pt) {
                    Ok(req) => handle_cli_rpc(&vault, &req, sess, &mut stream, client_pid),
                    Err(_) => json!({ "ok": false, "error": "invalid_inner_json" }),
                };
                if send_encrypted(&mut stream, sess, &inner_reply).is_err() {
                    break;
                }
            }
            _ => {
                let _ = write_le_frame(&mut stream, &error_frame("unsupported_frame_type"));
                break;
            }
        }
    }
    Ok(())
}

struct CliRpcErr {
    code: String,
    detail: Option<String>,
    candidates: Vec<Value>,
}

impl CliRpcErr {
    fn simple(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            detail: Some(detail.into()),
            candidates: Vec::new(),
        }
    }

    fn code(code: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            detail: None,
            candidates: Vec::new(),
        }
    }

    fn ambiguous(detail: impl Into<String>, candidates: Vec<Value>) -> Self {
        Self {
            code: "ambiguous_reference".to_string(),
            detail: Some(detail.into()),
            candidates,
        }
    }
}

fn handle_cli_rpc<W: Write>(
    vault: &VaultController,
    req: &Value,
    sess: &mut TunnelSession,
    writer: &mut W,
    client_pid: Option<u32>,
) -> Value {
    let req_id = req.get("id").and_then(Value::as_str).unwrap_or("");
    let op = req.get("op").and_then(Value::as_str).unwrap_or("");

    match dispatch_cli_rpc(vault, req, req_id, op, sess, writer, client_pid) {
        Ok(data) => json!({ "id": req_id, "ok": true, "data": data }),
        Err(err) => {
            let mut out = json!({ "id": req_id, "ok": false, "error": err.code });
            if let Some(obj) = out.as_object_mut() {
                if let Some(d) = err.detail {
                    obj.insert("detail".into(), json!(d));
                }
                if !err.candidates.is_empty() {
                    obj.insert("candidates".into(), json!(err.candidates));
                }
            }
            out
        }
    }
}

fn dispatch_cli_rpc<W: Write>(
    vault: &VaultController,
    req: &Value,
    req_id: &str,
    op: &str,
    sess: &mut TunnelSession,
    writer: &mut W,
    client_pid: Option<u32>,
) -> Result<Value, CliRpcErr> {
    if !vault.is_cli_enabled() {
        return Err(CliRpcErr::code("cli_disabled"));
    }

    let token = req
        .get("sessionToken")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let active_lease: Option<ScopedAgentLease> = if let Some(tok) = token {
        match vault.lookup_cli_lease(tok) {
            Some(lease) => Some(lease),
            None => {
                vault.record_cli_audit("Unknown Session", op, "-", "session_invalid");
                return Err(CliRpcErr::code("session_invalid"));
            }
        }
    } else {
        None
    };

    let actor = active_lease
        .as_ref()
        .map_or_else(|| "CLI".to_string(), |l| format!("Agent:{}", l.name));

    if op == "status" {
        let snap = vault
            .snapshot()
            .map_err(|e| CliRpcErr::simple("internal_error", e))?;
        let scope = vault.effective_cli_scope(active_lease.as_ref());
        let vaults_json: Vec<Value> = if snap.is_unlocked {
            snap.vaults
                .iter()
                .filter(|v| scope.allows_vault(&v.id))
                .map(|v| {
                    let count = snap.items.iter().filter(|i| i.vault_id == v.id).count();
                    json!({
                        "id": v.id,
                        "name": v.name,
                        "isDefault": v.is_default,
                        "itemCount": count,
                    })
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut resp = json!({
            "cliEnabled": true,
            "unlocked": snap.is_unlocked,
            "identityId": snap.selected_profile_id.unwrap_or_default(),
            "identityName": snap.active_profile.map(|p| p.display_name).unwrap_or_default(),
            "authWindowSec": vault.cli_auth_window_secs(),
            "vaults": vaults_json,
        });
        if let Some(lease) = &active_lease
            && let Some(obj) = resp.as_object_mut()
        {
            let caps: Vec<&String> = lease.capabilities.iter().collect();
            obj.insert(
                "activeSession".into(),
                json!({
                    "id": lease.id,
                    "name": lease.name,
                    "capabilities": caps,
                    "expiresAtMs": lease.expires_at_ms,
                }),
            );
        }
        return Ok(resp);
    }

    if op == "lock" {
        vault.lock_current_session();
        vault.record_cli_audit(&actor, "lock", "vault", "ok");
        return Ok(json!({ "locked": true }));
    }

    if op == "generate_password" {
        let mode = req.get("mode").and_then(Value::as_str).unwrap_or("random");
        let length = req.get("length").and_then(Value::as_u64).unwrap_or(24) as usize;
        let include_symbols = req
            .get("includeSymbols")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let word_count = req.get("wordCount").and_then(Value::as_u64).unwrap_or(4) as usize;
        let pw = VaultController::generate_password(mode, length, include_symbols, word_count)
            .map_err(|e| CliRpcErr::simple("save_failed", e))?;
        return Ok(json!({ "password": pw }));
    }

    if op == "list_sessions" {
        return Ok(json!({ "sessions": vault.cli_sessions_json() }));
    }

    if op == "revoke_session" {
        let all = req.get("all").and_then(Value::as_bool).unwrap_or(false);
        if all {
            if let Some(lease) = &active_lease {
                vault.revoke_cli_session(&lease.id);
            } else {
                vault.revoke_all_cli_sessions();
            }
        } else {
            let target = req.get("sessionId").and_then(Value::as_str).unwrap_or("");
            if let Some(lease) = &active_lease
                && lease.id != target
            {
                return Err(CliRpcErr::simple(
                    "scope_denied",
                    "Agent session can only revoke itself",
                ));
            }
            vault.revoke_cli_session(target);
        }
        vault.record_cli_audit(&actor, "revoke_session", if all { "all" } else { "single" }, "ok");
        return Ok(json!({ "revoked": true }));
    }

    if op == "create_session" && active_lease.is_some() {
        vault.record_cli_audit(&actor, "create_session", "-", "scope_denied");
        return Err(CliRpcErr::simple(
            "scope_denied",
            "Cannot mint a new session from inside KEYFOLD_SESSION",
        ));
    }

    let (tier, req_cap) = classify_op(op, req);

    if let Some(lease) = &active_lease {
        if !vault.is_unlocked() {
            return Err(CliRpcErr::code("vault_locked"));
        }
        if !lease.capabilities.contains(req_cap) {
            vault.record_cli_audit(&actor, op, "-", "scope_denied");
            return Err(CliRpcErr::simple(
                "scope_denied",
                format!("Agent session does not allow '{req_cap}'"),
            ));
        }
        if op == "resolve_refs"
            && req.get("purpose").and_then(Value::as_str) == Some("run")
            && !lease.allowed_commands.is_empty()
        {
            let cmd = req.get("command").and_then(Value::as_str).unwrap_or("").trim();
            let exe = cmd.split_whitespace().next().unwrap_or("");
            let base = std::path::Path::new(exe)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(exe);
            if !lease.allowed_commands.contains(exe) && !lease.allowed_commands.contains(base) {
                vault.record_cli_audit(&actor, op, cmd, "scope_denied");
                return Err(CliRpcErr::simple(
                    "scope_denied",
                    format!("Command '{base}' is not in session --allow-cmd list"),
                ));
            }
        }
        vault
            .enforce_cli_rate_limit(tier, &actor, op)
            .map_err(CliRpcErr::code)?;
        vault.increment_cli_lease_usage(&lease.id);
    } else {
        if vault.should_prompt_cli_interactive(tier, op) {
            let view = build_prompt_view(vault, req, op, tier, client_pid);
            let prompt_id = view.id.clone();
            let rx = vault.begin_cli_approval(view).map_err(CliRpcErr::code)?;

            // Two-phase notification frame while waiting for desktop user approval.
            let pending_msg = json!({
                "id": req_id,
                "pending": true,
                "state": "awaiting_approval",
                "timeoutSec": CLI_APPROVAL_TIMEOUT_SECS,
                "reason": "master_password",
            });
            if send_encrypted(writer, sess, &pending_msg).is_err() {
                vault.cancel_cli_pending(&prompt_id);
                return Err(CliRpcErr::code("approval_denied"));
            }

            let outcome = match rx.recv_timeout(Duration::from_secs(CLI_APPROVAL_TIMEOUT_SECS)) {
                Ok(o) => o,
                Err(_) => {
                    vault.cancel_cli_pending(&prompt_id);
                    vault.record_cli_audit("CLI", op, "-", "timeout");
                    return Err(CliRpcErr::code("approval_timeout"));
                }
            };
            if !outcome.approved {
                vault.record_cli_audit("CLI", op, "-", "denied");
                return Err(CliRpcErr::code("approval_denied"));
            }
            if outcome.grant_window && outcome.window_secs > 0 {
                vault.grant_cli_interactive_window(outcome.window_secs, outcome.allow_plain_read);
            }
        }
        vault
            .enforce_cli_rate_limit(tier, &actor, op)
            .map_err(CliRpcErr::code)?;
        vault.touch_cli_interactive();
    }

    if !vault.stay_unlocked(false) {
        return Err(CliRpcErr::code("vault_locked"));
    }

    let scope = vault.effective_cli_scope(active_lease.as_ref());
    let data = execute_vault_op(vault, op, req, &scope, &actor)?;
    // An approved command or agent is at work, so its successful reads count as use.
    vault.stay_unlocked(true);
    Ok(data)
}

fn classify_op(op: &str, req: &Value) -> (CliTier, &'static str) {
    match op {
        "vault_list" | "item_list" => (CliTier::L0Metadata, "list"),
        "item_get" => {
            if req.get("reveal").and_then(Value::as_bool) == Some(true) {
                (CliTier::L2SecretRead, "read")
            } else {
                (CliTier::L0Metadata, "list")
            }
        }
        "resolve_refs" => match req.get("purpose").and_then(Value::as_str) {
            Some("run") => (CliTier::L1RunInject, "run"),
            Some("inject") => (CliTier::L2SecretRead, "inject"),
            _ => (CliTier::L2SecretRead, "read"),
        },
        "totp" => (CliTier::L2SecretRead, "totp"),
        "create_session" => (CliTier::L2SecretRead, "admin"),
        "save_item" => (CliTier::L3Write, "write"),
        _ => (CliTier::L2SecretRead, "unknown"),
    }
}

fn build_prompt_view(
    vault: &VaultController,
    req: &Value,
    op: &str,
    tier: CliTier,
    client_pid: Option<u32>,
) -> PendingPromptView {
    let ctx = req.get("clientContext");
    let cwd = ctx
        .and_then(|c| c.get("cwd"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let hint = ctx
        .and_then(|c| c.get("terminalHint"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("CLI")
        .to_string();
    let command_preview = req
        .get("command")
        .and_then(Value::as_str)
        .or_else(|| ctx.and_then(|c| c.get("command")).and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .map(String::from);

    let mut target_vaults = Vec::new();
    let mut target_items = Vec::new();

    if op == "resolve_refs" {
        if let Some(arr) = req.get("refs").and_then(Value::as_array) {
            for r in arr {
                if let Some(raw) = r.as_str()
                    && let Ok(parsed) = CliSecretRef::parse(raw)
                {
                    if !target_vaults.contains(&parsed.vault) {
                        target_vaults.push(parsed.vault);
                    }
                    let label = format!("{} · {}", parsed.item, parsed.field);
                    if !target_items.contains(&label) {
                        target_items.push(label);
                    }
                }
            }
        }
        if let Some(arr) = req.get("itemEnvs").and_then(Value::as_array) {
            for ie in arr {
                if let Some(v) = ie.get("vault").and_then(Value::as_str).filter(|s| !s.is_empty())
                    && !target_vaults.iter().any(|x| x == v)
                {
                    target_vaults.push(v.to_string());
                }
                if let Some(it) = ie.get("item").and_then(Value::as_str).filter(|s| !s.is_empty())
                    && !target_items.iter().any(|x| x == it)
                {
                    target_items.push(it.to_string());
                }
            }
        }
    } else if op == "create_session" {
        if let Some(arr) = req.get("vaults").and_then(Value::as_array) {
            target_vaults = arr
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect();
        }
        if let Some(arr) = req.get("items").and_then(Value::as_array) {
            target_items = arr
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect();
        }
    } else {
        if let Some(v) = req.get("vault").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            target_vaults.push(v.to_string());
        }
        if let Some(it) = req
            .get("item")
            .or_else(|| req.get("title"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            target_items.push(it.to_string());
        }
    }

    let default_window = vault.cli_auth_window_secs();
    let allow_window_option = op != "create_session" && tier != CliTier::L3Write && default_window > 0;

    PendingPromptView {
        id: Uuid::new_v4().to_string(),
        tier,
        op: op.to_string(),
        target_vaults,
        target_items,
        command_preview,
        client_cwd: cwd,
        terminal_hint: hint,
        client_pid,
        is_vault_locked: !vault.is_unlocked(),
        allow_window_option,
        default_window_secs: default_window,
        proposed_session_name: if op == "create_session" {
            req.get("name").and_then(Value::as_str).map(String::from)
        } else {
            None
        },
        proposed_capabilities: req
            .get("allow")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect())
            .unwrap_or_default(),
        proposed_ttl_secs: req.get("ttlSec").and_then(Value::as_u64),
    }
}

fn execute_vault_op(
    vault: &VaultController,
    op: &str,
    req: &Value,
    scope: &CliScope,
    actor: &str,
) -> Result<Value, CliRpcErr> {
    let snap = vault
        .snapshot()
        .map_err(|e| CliRpcErr::simple("internal_error", e))?;
    if !snap.is_unlocked {
        return Err(CliRpcErr::code("vault_locked"));
    }

    let vault_names: BTreeMap<&str, &str> = snap
        .vaults
        .iter()
        .map(|v| (v.id.as_str(), v.name.as_str()))
        .collect();

    match op {
        "vault_list" => {
            let list: Vec<Value> = snap
                .vaults
                .iter()
                .filter(|v| scope.allows_vault(&v.id))
                .map(|v| {
                    let count = snap.items.iter().filter(|i| i.vault_id == v.id).count();
                    json!({
                        "id": v.id,
                        "name": v.name,
                        "icon": v.icon.as_str(),
                        "color": v.color.as_str(),
                        "isDefault": v.is_default,
                        "itemCount": count,
                    })
                })
                .collect();
            vault.record_cli_audit(actor, op, &format!("{} vaults", list.len()), "ok");
            Ok(json!({ "vaults": list }))
        }
        "item_list" => {
            let vault_filter = match req.get("vault").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                Some(ident) => Some(resolve_vault(&snap.vaults, ident, scope)?.id.clone()),
                None => None,
            };
            let kind_filter = req
                .get("itemKind")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "all")
                .map(|s| VaultItemKind::from_raw(Some(s)));
            let query = req
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();

            let matched: Vec<Value> = snap
                .items
                .iter()
                .filter(|item| scope.allows_item(&item.vault_id, &item.id))
                .filter(|item| vault_filter.as_deref().is_none_or(|vf| item.vault_id == vf))
                .filter(|item| kind_filter.is_none_or(|kf| item.item_kind == kf))
                .filter(|item| {
                    if query.is_empty() {
                        return true;
                    }
                    let hay = format!(
                        "{} {} {} {}",
                        item.title,
                        item.domains.join(" "),
                        item.username,
                        item.subtitle_text()
                    )
                    .to_ascii_lowercase();
                    hay.contains(&query)
                })
                .map(|item| item_summary_json(item, &vault_names))
                .collect();
            vault.record_cli_audit(actor, op, &format!("{} items", matched.len()), "ok");
            Ok(json!({ "items": matched }))
        }
        "item_get" => {
            let reveal = req.get("reveal").and_then(Value::as_bool).unwrap_or(false);
            let ident = req.get("item").and_then(Value::as_str).unwrap_or("");
            let v_ident = req.get("vault").and_then(Value::as_str);
            let item = resolve_item(&snap.vaults, &snap.items, ident, v_ident, scope)?;
            if reveal {
                vault.mark_account_used(&item.id);
            }
            vault.record_cli_audit(
                actor,
                if reveal { "item_get(reveal)" } else { "item_get" },
                &item.title,
                "ok",
            );
            Ok(item_detail_json(item, &vault_names, reveal))
        }
        "totp" => {
            let ident = req.get("item").and_then(Value::as_str).unwrap_or("");
            let v_ident = req.get("vault").and_then(Value::as_str);
            let item = resolve_item(&snap.vaults, &snap.items, ident, v_ident, scope)?;
            let secret = item
                .primary_totp_secret()
                .ok_or_else(|| CliRpcErr::simple("field_not_found", "Item has no TOTP configured"))?;
            let (digits, _formatted, remaining) = VaultController::compute_live_totp(&secret)
                .map_err(|e| CliRpcErr::simple("field_not_found", e))?;
            vault.record_cli_audit(actor, "totp", &item.title, "ok");
            Ok(json!({
                "itemId": item.id,
                "title": item.title,
                "digits": digits,
                "remainingSeconds": remaining,
            }))
        }
        "resolve_refs" => {
            let raw_refs = req
                .get("refs")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let raw_item_envs = req
                .get("itemEnvs")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if raw_refs.is_empty() && raw_item_envs.is_empty() {
                return Err(CliRpcErr::simple("invalid_request", "No references supplied"));
            }

            let mut values_out = serde_json::Map::new();
            let mut env_out = serde_json::Map::new();
            let mut touched: Vec<String> = Vec::new();

            for r in &raw_refs {
                let raw = r
                    .as_str()
                    .ok_or_else(|| CliRpcErr::code("invalid_reference"))?;
                let parsed = CliSecretRef::parse(raw).map_err(CliRpcErr::code)?;
                let target_vault = resolve_vault(&snap.vaults, &parsed.vault, scope)?;
                let item = resolve_item(
                    &snap.vaults,
                    &snap.items,
                    &parsed.item,
                    Some(&target_vault.id),
                    scope,
                )?;
                let val = resolve_field_value(&parsed, item)?;
                values_out.insert(parsed.raw.clone(), json!(val));
                if !matches!(parsed.field.to_ascii_lowercase().as_str(), "totp" | "otp") {
                    vault.mark_account_used(&item.id);
                }
                if !touched.contains(&item.title) {
                    touched.push(item.title.clone());
                }
            }

            for spec in &raw_item_envs {
                let ident = spec.get("item").and_then(Value::as_str).unwrap_or("");
                let v_ident = spec.get("vault").and_then(Value::as_str);
                let item = resolve_item(&snap.vaults, &snap.items, ident, v_ident, scope)?;
                for (k, v) in build_item_env_map(item) {
                    env_out.insert(k, json!(v));
                }
                vault.mark_account_used(&item.id);
                if !touched.contains(&item.title) {
                    touched.push(item.title.clone());
                }
            }

            let purpose = req.get("purpose").and_then(Value::as_str).unwrap_or("read");
            vault.record_cli_audit(
                actor,
                &format!("resolve({purpose})"),
                &touched.join(", "),
                "ok",
            );
            Ok(json!({
                "values": Value::Object(values_out),
                "env": Value::Object(env_out),
                "itemCount": touched.len(),
            }))
        }
        "save_item" => {
            let target_vault_id = match req
                .get("vault")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(ident) => Some(resolve_vault(&snap.vaults, ident, scope)?.id.clone()),
                None => snap
                    .vaults
                    .iter()
                    .filter(|v| scope.allows_vault(&v.id))
                    .find(|v| v.is_default)
                    .or_else(|| snap.vaults.iter().find(|v| scope.allows_vault(&v.id)))
                    .map(|v| v.id.clone()),
            };
            let mut dm_map = BTreeMap::new();
            if let Some(obj) = req.get("devMeta").and_then(Value::as_object) {
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        dm_map.insert(k.clone(), s.to_string());
                    }
                }
            }
            let req_domains: Option<Vec<String>> = req
                .get("domains")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect()
                });
            let item_kind = VaultItemKind::from_raw(req.get("itemKind").and_then(Value::as_str));
            let dev_meta = DevCredentialMeta::from_string_map(&dm_map);
            let input = SaveItemInput {
                vault_id: target_vault_id,
                existing_id: None,
                item_kind,
                title: req.get("title").and_then(Value::as_str).unwrap_or("").to_string(),
                domain: req.get("domain").and_then(Value::as_str).unwrap_or("").to_string(),
                domains: req_domains,
                username: req.get("username").and_then(Value::as_str).unwrap_or("").to_string(),
                password: req.get("password").and_then(Value::as_str).unwrap_or("").to_string(),
                totp_secret: String::new(),
                notes: req.get("notes").and_then(Value::as_str).unwrap_or("").to_string(),
                dev_meta,
                sections: None,
            };
            let saved = vault
                .save_item(input)
                .map_err(|e| CliRpcErr::simple("save_failed", e))?;
            vault.record_cli_audit(actor, "save_item", &saved.title, "ok");
            Ok(json!({
                "saved": true,
                "item": item_summary_json(&saved, &vault_names),
            }))
        }
        "create_session" => {
            let name = req
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Agent Session")
                .to_string();

            let raw_vaults = req
                .get("vaults")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let scoped_vaults = if !raw_vaults.is_empty() {
                let mut set = BTreeSet::new();
                for v in &raw_vaults {
                    if let Some(ident) = v.as_str() {
                        set.insert(resolve_vault(&snap.vaults, ident, scope)?.id.clone());
                    }
                }
                Some(set)
            } else {
                scope.allowed_vault_ids.clone()
            };

            let raw_items = req
                .get("items")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let scoped_items = if !raw_items.is_empty() {
                let item_scope = CliScope {
                    allowed_vault_ids: scoped_vaults.clone(),
                    allowed_item_ids: None,
                };
                let mut set = BTreeSet::new();
                for it in &raw_items {
                    if let Some(ident) = it.as_str() {
                        set.insert(
                            resolve_item(&snap.vaults, &snap.items, ident, None, &item_scope)?
                                .id
                                .clone(),
                        );
                    }
                }
                Some(set)
            } else {
                None
            };

            let valid_caps = ["list", "run", "read", "inject", "totp", "write"];
            let caps: BTreeSet<String> = req
                .get("allow")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| valid_caps.contains(&s.as_str()))
                        .collect()
                })
                .unwrap_or_else(|| {
                    ["list".to_string(), "run".to_string()]
                        .into_iter()
                        .collect()
                });
            if caps.is_empty() {
                return Err(CliRpcErr::simple(
                    "invalid_request",
                    "No valid capabilities specified",
                ));
            }
            let cmds: BTreeSet<String> = req
                .get("allowCommands")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            let ttl = req
                .get("ttlSec")
                .and_then(Value::as_u64)
                .unwrap_or(1800)
                .clamp(60, 86_400);

            let (token, lease) = vault
                .create_cli_lease(name.clone(), scoped_vaults, scoped_items, caps, cmds, ttl)
                .map_err(|e| CliRpcErr::simple("save_failed", e))?;
            vault.record_cli_audit("CLI", "create_session", &format!("{name} ({ttl}s)"), "ok");
            let cap_list: Vec<&String> = lease.capabilities.iter().collect();
            let cmd_list: Vec<&String> = lease.allowed_commands.iter().collect();
            Ok(json!({
                "id": lease.id,
                "name": lease.name,
                "token": token,
                "capabilities": cap_list,
                "allowCommands": cmd_list,
                "expiresAtMs": lease.expires_at_ms,
            }))
        }
        _ => Err(CliRpcErr::simple("unknown_op", format!("Unknown CLI op '{op}'"))),
    }
}

fn resolve_vault<'a>(
    vaults: &'a [VaultRecord],
    ident: &str,
    scope: &CliScope,
) -> Result<&'a VaultRecord, CliRpcErr> {
    let needle = ident.trim();
    if needle.is_empty() {
        return Err(CliRpcErr::simple("vault_not_found", "Empty vault identifier"));
    }
    let visible: Vec<&VaultRecord> = vaults
        .iter()
        .filter(|v| scope.allows_vault(&v.id))
        .collect();
    if let Some(exact) = visible.iter().find(|v| v.id.eq_ignore_ascii_case(needle)) {
        return Ok(exact);
    }
    if vaults.iter().any(|v| v.id.eq_ignore_ascii_case(needle)) {
        return Err(CliRpcErr::simple(
            "scope_denied",
            "Vault is outside allowed CLI scope",
        ));
    }
    let matches: Vec<&VaultRecord> = visible
        .into_iter()
        .filter(|v| v.name.eq_ignore_ascii_case(needle))
        .collect();
    if matches.len() == 1
        && let Some(only) = matches.first()
    {
        return Ok(only);
    }
    if matches.len() > 1 {
        let cands = matches
            .iter()
            .map(|v| json!({ "id": v.id, "title": v.name, "vaultName": v.name }))
            .collect();
        return Err(CliRpcErr::ambiguous(
            format!("Multiple vaults match '{needle}'"),
            cands,
        ));
    }
    if vaults.iter().any(|v| v.name.eq_ignore_ascii_case(needle)) {
        return Err(CliRpcErr::simple(
            "scope_denied",
            format!("Vault '{needle}' is outside allowed CLI scope"),
        ));
    }
    Err(CliRpcErr::simple(
        "vault_not_found",
        format!("Vault '{needle}' not found"),
    ))
}

fn resolve_item<'a>(
    vaults: &[VaultRecord],
    items: &'a [LoginItem],
    ident: &str,
    vault_ident: Option<&str>,
    scope: &CliScope,
) -> Result<&'a LoginItem, CliRpcErr> {
    let needle = ident.trim();
    if needle.is_empty() {
        return Err(CliRpcErr::simple("item_not_found", "Empty item identifier"));
    }
    let target_vault_id = match vault_ident.map(str::trim).filter(|s| !s.is_empty()) {
        Some(vi) => Some(resolve_vault(vaults, vi, scope)?.id.clone()),
        None => None,
    };
    let visible: Vec<&LoginItem> = items
        .iter()
        .filter(|i| scope.allows_item(&i.vault_id, &i.id))
        .filter(|i| target_vault_id.as_deref().is_none_or(|tv| i.vault_id == tv))
        .collect();

    if let Some(exact) = visible.iter().find(|i| i.id.eq_ignore_ascii_case(needle)) {
        return Ok(exact);
    }
    if items.iter().any(|i| i.id.eq_ignore_ascii_case(needle)) {
        return Err(CliRpcErr::simple(
            "scope_denied",
            "Item is outside allowed CLI scope",
        ));
    }
    let matches: Vec<&LoginItem> = visible
        .into_iter()
        .filter(|i| i.title.eq_ignore_ascii_case(needle))
        .collect();
    if matches.len() == 1
        && let Some(only) = matches.first()
    {
        return Ok(only);
    }
    if matches.len() > 1 {
        let cands = matches
            .iter()
            .map(|i| {
                let vn = vaults
                    .iter()
                    .find(|v| v.id == i.vault_id)
                    .map(|v| v.name.as_str())
                    .unwrap_or("");
                json!({ "id": i.id, "title": i.title, "vaultName": vn })
            })
            .collect();
        return Err(CliRpcErr::ambiguous(
            format!("Multiple items match '{needle}'; specify --vault or item UUID"),
            cands,
        ));
    }
    if items.iter().any(|i| i.title.eq_ignore_ascii_case(needle)) {
        return Err(CliRpcErr::simple(
            "scope_denied",
            format!("Item '{needle}' is outside allowed CLI scope"),
        ));
    }
    Err(CliRpcErr::simple(
        "item_not_found",
        format!("Item '{needle}' not found"),
    ))
}

fn resolve_field_value(parsed: &CliSecretRef, item: &LoginItem) -> Result<String, CliRpcErr> {
    if let Some(sec_name) = &parsed.section {
        let matches: Vec<&ExtraField> = item
            .sections
            .iter()
            .filter(|s| s.name.eq_ignore_ascii_case(sec_name))
            .flat_map(|s| &s.fields)
            .filter(|f| f.label.eq_ignore_ascii_case(&parsed.field))
            .collect();
        if matches.len() > 1 {
            return Err(CliRpcErr::ambiguous(
                format!("Multiple fields match '{sec_name}/{}'", parsed.field),
                Vec::new(),
            ));
        }
        if let Some(f) = matches.first() {
            return format_extra_field(f);
        }
        return Err(CliRpcErr::simple(
            "field_not_found",
            format!("Field '{sec_name}/{}' not found", parsed.field),
        ));
    }

    match parsed.field.to_ascii_lowercase().as_str() {
        "username" | "access_key" | "access_key_id" | "user" => Ok(item.username.clone()),
        "password" | "secret_key" | "secret_access_key" | "api_key" | "token" | "secret" => {
            Ok(item.password.clone())
        }
        "domain" => Ok(item.primary_domain().to_string()),
        "domains" => Ok(item.domains.join(",")),
        "notes" | "note" => Ok(item.notes.clone()),
        "totp" | "otp" => {
            let sec = item
                .primary_totp_secret()
                .ok_or_else(|| CliRpcErr::simple("field_not_found", "Item has no TOTP"))?;
            let (digits, _, _) = VaultController::compute_live_totp(&sec)
                .map_err(|e| CliRpcErr::simple("field_not_found", e))?;
            Ok(digits)
        }
        "provider" => Ok(item.dev_meta.provider.clone()),
        "endpoint" | "region" => Ok(item.dev_meta.endpoint.clone()),
        "env_prefix" | "envprefix" => Ok(item.dev_meta.env_prefix.clone()),
        "expires_at" | "expiresat" => Ok(item.dev_meta.expires_at.clone()),
        "scope" => Ok(item.dev_meta.scope.clone()),
        "host" | "hostname" if item.item_kind == VaultItemKind::Database => Ok(item.display_connection().0.host),
        "port" if item.item_kind == VaultItemKind::Database => Ok(item.display_connection().0.port),
        "host" | "hostname" => Ok(if item.dev_meta.host.is_empty() {
            item.primary_domain().to_string()
        } else {
            item.dev_meta.host.clone()
        }),
        "port" => Ok(item.dev_meta.port.clone()),
        "ssh_private_key" | "sshprivatekey" | "private_key" => {
            Ok(item.dev_meta.ssh_private_key.clone())
        }
        "ssh_public_key" | "sshpublickey" | "public_key" => {
            Ok(item.dev_meta.ssh_public_key.clone())
        }
        "jump_host" | "jumphost" => Ok(item.dev_meta.jump_host.clone()),
        "engine" | "db_engine" | "dbengine" if item.item_kind == VaultItemKind::Database => Ok(item.display_connection().1.db_engine),
        "database" | "database_name" | "databasename" if item.item_kind == VaultItemKind::Database => Ok(item.display_connection().1.database_name),
        "engine" | "db_engine" | "dbengine" => Ok(item.dev_meta.db_engine.clone()),
        "database" | "database_name" | "databasename" => Ok(item.dev_meta.database_name.clone()),
        "ssl_mode" | "sslmode" => Ok(item.dev_meta.ssl_mode.clone()),
        "dsn" | "connection_string" => build_database_dsn(item),
        _ => {
            let custom: Vec<&ExtraField> = item
                .sections
                .iter()
                .flat_map(|s| &s.fields)
                .filter(|f| f.label.eq_ignore_ascii_case(&parsed.field))
                .collect();
            if custom.len() == 1
                && let Some(only) = custom.first()
            {
                return format_extra_field(only);
            }
            if custom.len() > 1 {
                return Err(CliRpcErr::ambiguous(
                    format!("Multiple custom fields match '{}'; specify section", parsed.field),
                    Vec::new(),
                ));
            }
            Err(CliRpcErr::simple(
                "field_not_found",
                format!("Field '{}' not found on '{}'", parsed.field, item.title),
            ))
        }
    }
}

fn format_extra_field(field: &ExtraField) -> Result<String, CliRpcErr> {
    if field.field_type == ExtraFieldType::Otp {
        let (digits, _, _) = VaultController::compute_live_totp(&field.value)
            .map_err(|e| CliRpcErr::simple("field_not_found", e))?;
        return Ok(digits);
    }
    if field.field_type == ExtraFieldType::Address {
        let parts: Vec<&str> = [field.region.as_str(), field.value.as_str(), field.postal.as_str()]
            .into_iter()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        return Ok(parts.join(" "));
    }
    Ok(field.value.clone())
}

fn database_environment(item: &LoginItem) -> BTreeMap<String, String> {
    let fields = item.sections.iter().flat_map(|s| &s.fields).map(|f| (f.id.as_str(), f.value.as_str()));
    keyfold_migration::database_cli_environment(
        item.dev_meta.database_fields(), fields, &item.username, &item.password, &item.dev_meta.ssl_mode,
    )
}

fn build_database_dsn(item: &LoginItem) -> Result<String, CliRpcErr> {
    let missing = || CliRpcErr::simple("field_not_found", "Database item has no usable connection. Check the host and connection settings.");
    if item.item_kind != VaultItemKind::Database {
        return Err(missing());
    }
    database_environment(item).remove("DATABASE_URL").ok_or_else(missing)
}

fn build_item_env_map(item: &LoginItem) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    match item.item_kind {
        VaultItemKind::ApiCredential => {
            let raw = item.dev_meta.env_prefix.trim().to_ascii_uppercase();
            let clean: String = raw
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let p = if clean.is_empty() { "API" } else { clean.as_str() };
            if !item.username.is_empty() {
                env.insert(format!("{p}_ACCESS_KEY_ID"), item.username.clone());
                if !item.password.is_empty() {
                    env.insert(format!("{p}_SECRET_ACCESS_KEY"), item.password.clone());
                }
            } else if !item.password.is_empty() {
                env.insert(format!("{p}_API_KEY"), item.password.clone());
            }
            if !item.dev_meta.endpoint.is_empty() {
                env.insert(format!("{p}_ENDPOINT"), item.dev_meta.endpoint.clone());
            }
        }
        VaultItemKind::Database => return database_environment(item),
        VaultItemKind::Server => {
            let raw_host = if item.dev_meta.host.is_empty() {
                item.primary_domain()
            } else {
                item.dev_meta.host.as_str()
            };
            let ep = item.ssh_connection(raw_host);
            if !ep.host.is_empty() {
                env.insert("SSH_HOST".into(), ep.host);
            }
            if !ep.port.is_empty() {
                env.insert("SSH_PORT".into(), ep.port);
            }
            if !item.username.is_empty() {
                env.insert("SSH_USER".into(), item.username.clone());
            }
            if !item.password.is_empty() {
                env.insert("SSH_PASSWORD".into(), item.password.clone());
            }
            if !item.dev_meta.ssh_private_key.is_empty() {
                env.insert(
                    "SSH_PRIVATE_KEY".into(),
                    item.dev_meta.ssh_private_key.clone(),
                );
            }
        }
        VaultItemKind::Login => {
            if !item.username.is_empty() {
                env.insert("KEYFOLD_USERNAME".into(), item.username.clone());
            }
            if !item.password.is_empty() {
                env.insert("KEYFOLD_PASSWORD".into(), item.password.clone());
            }
        }
        VaultItemKind::SecureNote => {
            if !item.notes.is_empty() {
                env.insert("KEYFOLD_NOTE".into(), item.notes.clone());
            }
        }
    }
    env
}

fn item_summary_json(item: &LoginItem, vault_names: &BTreeMap<&str, &str>) -> Value {
    json!({
        "id": item.id,
        "vaultId": item.vault_id,
        "vaultName": vault_names.get(item.vault_id.as_str()).copied().unwrap_or(""),
        "itemKind": item.item_kind.as_str(),
        "title": item.title,
        "domain": item.primary_domain(),
        "domains": item.domains,
        "username": item.username,
        "subtitle": item.subtitle_text(),
        "hasTotp": item.primary_totp_secret().is_some(),
        "updatedAtMs": item.updated_at_ms,
    })
}

fn item_detail_json(item: &LoginItem, vault_names: &BTreeMap<&str, &str>, reveal: bool) -> Value {
    let vname = vault_names
        .get(item.vault_id.as_str())
        .copied()
        .unwrap_or(&item.vault_id);
    let make_ref = |field: &str, section: Option<&str>| -> Value {
        let uri = match section {
            Some(s) if !s.is_empty() => format!("kfold://{vname}/{}/{s}/{field}", item.title),
            _ => format!("kfold://{vname}/{}/{field}", item.title),
        };
        json!({ "field": field, "uri": uri })
    };

    let mut refs = Vec::new();
    if !item.username.is_empty() {
        refs.push(make_ref(
            if item.item_kind == VaultItemKind::ApiCredential {
                "access_key"
            } else {
                "username"
            },
            None,
        ));
    }
    if !item.password.is_empty() {
        refs.push(make_ref(
            if item.item_kind == VaultItemKind::ApiCredential {
                "secret_key"
            } else {
                "password"
            },
            None,
        ));
    }
    if item.primary_totp_secret().is_some() {
        refs.push(make_ref("totp", None));
    }
    if item.item_kind == VaultItemKind::Database && !item.dev_meta.host.is_empty() {
        refs.push(make_ref("dsn", None));
    }
    if item.item_kind == VaultItemKind::Server && !item.dev_meta.ssh_private_key.is_empty() {
        refs.push(make_ref("ssh_private_key", None));
    }

    let mut sections_out = Vec::new();
    for sec in &item.sections {
        let mut fields_out = Vec::new();
        for f in &sec.fields {
            if !f.label.is_empty() && f.field_type != ExtraFieldType::Otp {
                refs.push(make_ref(
                    &f.label,
                    if sec.name.trim().is_empty() {
                        None
                    } else {
                        Some(&sec.name)
                    },
                ));
            }
            let secret = matches!(
                f.field_type,
                ExtraFieldType::Password | ExtraFieldType::Question | ExtraFieldType::Otp
            );
            let val = if f.field_type == ExtraFieldType::Otp {
                "[OTP]"
            } else if secret && !reveal {
                "[REDACTED]"
            } else {
                f.value.as_str()
            };
            fields_out.push(json!({
                "type": f.field_type,
                "label": f.label,
                "value": val,
                "secret": secret,
            }));
        }
        sections_out.push(json!({ "name": sec.name, "fields": fields_out }));
    }

    let connection = (item.item_kind == VaultItemKind::Database)
        .then(|| item.display_connection());
    let mut dev_meta_val = json!({
        "provider": item.dev_meta.provider,
        "endpoint": item.dev_meta.endpoint,
        "envPrefix": item.dev_meta.env_prefix,
        "expiresAt": item.dev_meta.expires_at,
        "scope": item.dev_meta.scope,
        "host": connection.as_ref().map_or(&item.dev_meta.host, |(ep, _)| &ep.host),
        "port": connection.as_ref().map_or(&item.dev_meta.port, |(ep, _)| &ep.port),
        "sshPublicKey": item.dev_meta.ssh_public_key,
        "jumpHost": item.dev_meta.jump_host,
        "dbEngine": connection.as_ref().map_or(&item.dev_meta.db_engine, |(_, db)| &db.db_engine),
        "databaseName": connection.as_ref().map_or(&item.dev_meta.database_name, |(_, db)| &db.database_name),
        "sslMode": item.dev_meta.ssl_mode,
        "noteFormat": item.dev_meta.note_format,
        "hasSshPrivateKey": !item.dev_meta.ssh_private_key.is_empty(),
    });
    if let Some(obj) = dev_meta_val.as_object_mut() {
        if let Some((_, db)) = connection {
            obj.insert("dbScheme".into(), json!(db.scheme));
        }
        if reveal && !item.dev_meta.ssh_private_key.is_empty() {
            obj.insert("sshPrivateKey".into(), json!(item.dev_meta.ssh_private_key));
        }
    }

    let pw = if item.password.is_empty() {
        ""
    } else if reveal {
        item.password.as_str()
    } else {
        "[REDACTED]"
    };
    let notes = if item.item_kind == VaultItemKind::SecureNote && !reveal && !item.notes.is_empty() {
        "[REDACTED]"
    } else {
        item.notes.as_str()
    };

    json!({
        "id": item.id,
        "vaultId": item.vault_id,
        "vaultName": vname,
        "itemKind": item.item_kind.as_str(),
        "title": item.title,
        "domain": item.primary_domain(),
        "domains": item.domains,
        "username": item.username,
        "password": pw,
        "notes": notes,
        "subtitle": item.subtitle_text(),
        "hasTotp": item.primary_totp_secret().is_some(),
        "devMeta": dev_meta_val,
        "sections": sections_out,
        "references": refs,
        "revealed": reveal,
    })
}

fn send_encrypted<W: Write>(
    writer: &mut W,
    sess: &mut TunnelSession,
    inner: &Value,
) -> Result<(), String> {
    let reply_bytes = serde_json::to_vec(inner).map_err(|e| e.to_string())?;
    let env = sess
        .seal_to_extension(&reply_bytes)
        .map_err(|e| e.to_string())?;
    let wire = json!({
        "v": 1,
        "type": "enc",
        "seq": env.seq,
        "iv_b64": env.iv_b64,
        "ct_b64": env.ct_b64,
    });
    write_le_frame(writer, &wire)
}

fn error_frame(code: &str) -> Value {
    json!({ "v": 1, "type": "error", "error": code })
}

fn read_le_frame<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, String> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.to_string()),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_NATIVE_MESSAGE_BYTES {
        return Err("length_out_of_bounds".to_string());
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).map_err(|e| e.to_string())?;
    Ok(Some(body))
}

fn write_le_frame<W: Write>(writer: &mut W, value: &Value) -> Result<(), String> {
    let body = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    let len = u32::try_from(body.len()).map_err(|_| "frame_too_large".to_string())?;
    writer
        .write_all(&len.to_le_bytes())
        .map_err(|e| e.to_string())?;
    writer.write_all(&body).map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::DevCredentialMeta;

    #[test]
    fn cli_create_preserves_literal_database_name_in_detail_and_environment() {
        let dir = std::env::temp_dir().join(format!("kf-cli-db-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vc = VaultController::open(dir.clone(), Some("WinCLI".into()), None).unwrap();
        vc.create_identity("CLI", crate::models::IdentityGlyph::User, "win-cli-test-pw-2026!").unwrap();
        let scope = CliScope { allowed_vault_ids: None, allowed_item_ids: None };
        let request = json!({
            "itemKind": "database", "title": "LiteralDB", "username": "dbuser",
            "devMeta": { "host": "db.example", "databaseName": "Sales%20Europe" }
        });
        execute_vault_op(&vc, "save_item", &request, &scope, "test").unwrap_or_else(|e| panic!("{}", e.code));
        let detail = execute_vault_op(&vc, "item_get", &json!({"item": "LiteralDB"}), &scope, "test")
            .unwrap_or_else(|e| panic!("{}", e.code));
        let snapshot = vc.snapshot().unwrap();
        let env = build_item_env_map(snapshot.items.iter().find(|item| item.title == "LiteralDB").unwrap());
        drop(vc);
        std::fs::remove_dir_all(dir).unwrap();
        assert_eq!(env["DB_NAME"], "Sales%20Europe");
        assert!(env["DATABASE_URL"].ends_with("/Sales%2520Europe"));
        assert_eq!(detail["devMeta"]["databaseName"], env["DB_NAME"]);
    }

    #[test]
    fn approved_commands_restart_the_idle_period_and_status_does_not() {
        let dir = std::env::temp_dir().join(format!("kf-cli-idle-{}", uuid::Uuid::new_v4()));
        let vault = VaultController::open(dir.clone(), None, None).unwrap();
        vault.create_identity("CLI", crate::models::IdentityGlyph::User, "win-cli-idle-pw-2026!").unwrap();
        vault.update_cli_settings(crate::cli_access::CliSettings { enabled: true, ..Default::default() }).unwrap();
        let hello = keyfold_native_host::tunnel::PendingClientHandshake::initiate_cli().unwrap();
        let mut session = TunnelSession::accept_cli_handshake(&hello.client_epk_b64, &hello.client_nonce_b64)
            .unwrap().session;
        let mut call = |op: &str, extra: Value| {
            let mut req = json!({"op": op});
            for (key, value) in extra.as_object().unwrap() { req[key] = value.clone(); }
            dispatch_cli_rpc(&vault, &req, "1", op, &mut session, &mut Vec::new(), None).map_err(|e| e.code)
        };
        vault.grant_cli_interactive_window(600, true);

        vault.set_idle_secs(200);
        call("status", json!({})).unwrap();
        call("item_get", json!({"item": "missing"})).unwrap_err();
        assert!(vault.idle_secs() >= 200);
        call("item_list", json!({})).unwrap();
        assert!(vault.idle_secs() < 5);

        // The same holds for an agent lease, which ends with the session once it is idle.
        let (token, _) = vault.create_cli_lease("agent".into(), None, None,
            ["list".to_string()].into(), std::collections::BTreeSet::new(), 3600).unwrap();
        vault.set_idle_secs(200);
        call("item_list", json!({"sessionToken": token})).unwrap();
        assert!(vault.idle_secs() < 5);
        vault.set_idle_secs(300);
        assert_eq!(call("item_list", json!({"sessionToken": token})).unwrap_err(), "vault_locked");
        assert_eq!(call("item_list", json!({"sessionToken": token})).unwrap_err(), "session_invalid");
        assert!(!vault.is_unlocked());
        drop(vault);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cli_build_item_env_map_uses_core_resolved_db_and_ssh_endpoints() {
        let mut db_meta = DevCredentialMeta::default();
        db_meta.db_engine = "PostgreSQL".into();
        db_meta.host = "db.example:6432".into();
        db_meta.database_name = "orders".into();
        let db = LoginItem {
            record_type: "item".into(),
            id: "db-cli-1272".into(),
            vault_id: "v1".into(),
            is_archived: false,
            is_deleted: false,
            is_permanently_deleted: false,
            deleted_at_ms: None,
            archived_at_ms: None,
            is_favorite: false,
            item_kind: VaultItemKind::Database,
            title: "Orders".into(),
            domains: Vec::new(),
            username: "dba".into(),
            password: "secret".into(),
            notes: String::new(),
            dev_meta: db_meta,
            sections: Vec::new(),
            passkeys: Vec::new(),
            updated_at_ms: 0,
            last_used_at_ms: 0,
            revision_id_base64: String::new(),
            object_id_hex: String::new(),
            author_device_name: "Windows".into(),
            key_generation: 1,
            dual_signature_verified: false,
            head_revision_ids: Vec::new(),
            resolved_endpoint: None,
        };
        let db_env = build_item_env_map(&db);
        assert_eq!(db_env.get("DATABASE_URL").map(String::as_str), Some("postgresql://dba:secret@db.example:6432/orders"));
        assert_eq!(db_env.get("DB_HOST").map(String::as_str), Some("db.example"), "DB_HOST must use core-resolved host (`F1272`)");
        assert_eq!(db_env.get("DB_PORT").map(String::as_str), Some("6432"), "DB_PORT must use core-resolved inline port (`F1272`)");

        let mut hidden = db.clone();
        hidden.dev_meta.host = "db.example".into();
        hidden.dev_meta.database_name.clear();
        hidden.sections = serde_json::from_value(json!([{"fields": [
            {"id":"6b667572-6c13-4000-8000-000000000001", "type":"password", "value":"6432"},
            {"id":"6b667572-6c15-4000-8000-000000000002", "type":"password", "value":"Orders"}
        ]}])).unwrap();
        let detail = item_detail_json(&hidden, &BTreeMap::new(), false);
        assert_eq!(detail["devMeta"]["port"], "");
        assert_eq!(detail["devMeta"]["databaseName"], "");
        let expected = "postgresql://dba:secret@db.example:6432/Orders";
        assert_eq!(build_database_dsn(&hidden).ok().as_deref(), Some(expected));
        let env = build_item_env_map(&hidden);
        assert_eq!(env["DATABASE_URL"], expected);
        assert_eq!(env["DB_PORT"], "6432");
        assert_eq!(env["DB_NAME"], "Orders");

        hidden.dev_meta.host = "postgresql://a.example,b.example".into();
        hidden.dev_meta.db_engine.clear();
        hidden.sections[0].fields.push(serde_json::from_value(json!({
            "id":"6b667572-6c14-4000-8000-000000000003", "type":"password", "value":"PostgreSQL"
        })).unwrap());
        let detail = item_detail_json(&hidden, &BTreeMap::new(), false);
        assert_eq!(detail["devMeta"]["dbEngine"], "");
        assert_eq!(detail["devMeta"]["dbScheme"], "postgresql");
        assert_eq!(build_item_env_map(&hidden)["DATABASE_URL"], "postgresql://dba:secret@a.example,b.example/Orders");

        hidden.dev_meta.host = "mssql://new.example".into();
        hidden.dev_meta.port = "1433".into();
        let detail = item_detail_json(&hidden, &BTreeMap::new(), false);
        assert_eq!(detail["devMeta"]["dbScheme"], "mssql");
        assert_eq!(detail["devMeta"]["dbEngine"], "");
        let expected = "mssql://dba:secret@new.example:1433/Orders";
        assert_eq!(build_item_env_map(&hidden)["DATABASE_URL"], expected);
        assert_eq!(build_database_dsn(&hidden).ok().as_deref(), Some(expected));

        let mut srv_meta = DevCredentialMeta::default();
        srv_meta.host = "srv.example:2222".into();
        let srv = LoginItem {
            item_kind: VaultItemKind::Server,
            title: "AppSrv".into(),
            username: "ops".into(),
            dev_meta: srv_meta,
            ..db
        };
        let srv_env = build_item_env_map(&srv);
        assert_eq!(srv_env.get("SSH_HOST").map(String::as_str), Some("srv.example"), "SSH_HOST must use core-resolved host (`F1272`)");
        assert_eq!(srv_env.get("SSH_PORT").map(String::as_str), Some("2222"), "SSH_PORT must use core-resolved inline port (`F1272`)");

        let mut concealed = srv.clone();
        concealed.dev_meta.host = "srv.example".into();
        concealed.sections = serde_json::from_value(json!([{"fields": [
            {"id":"6b667572-6c12-4000-8000-000000000001", "type":"password", "value":"2222"}
        ]}])).unwrap();
        let snippet = concealed.quick_copy_snippet().unwrap();
        assert_eq!(snippet.value, "ssh ops@srv.example -p 2222");
        assert!(!snippet.masked_hint.contains("2222"));
        assert_eq!(build_item_env_map(&concealed)["SSH_PORT"], "2222");
        let display = concealed.redacted_for_ui().resolved_endpoint.unwrap();
        assert!(display.port.is_empty() && display.ssh_display_port.is_empty());

        // F1291: DSN host without explicit dbEngine/databaseName/port must use MySQL 3306 + orders.
        let mut dsn_meta = DevCredentialMeta::default();
        dsn_meta.host = "mysql://db.example/orders".into();
        let dsn_db = LoginItem {
            item_kind: VaultItemKind::Database,
            title: "MySQLOrders".into(),
            username: "dba".into(),
            password: "secret".into(),
            dev_meta: dsn_meta,
            ..srv
        };
        let dsn_env = build_item_env_map(&dsn_db);
        assert_eq!(
            dsn_env.get("DATABASE_URL").map(String::as_str),
            Some("mysql://dba:secret@db.example:3306/orders"),
            "CLI DATABASE_URL must derive MySQL engine, port 3306, and DB name from DSN (`F1291`)"
        );
        assert_eq!(dsn_env.get("DB_HOST").map(String::as_str), Some("db.example"));
        assert_eq!(dsn_env.get("DB_PORT").map(String::as_str), Some("3306"));
        assert_eq!(dsn_env.get("DB_NAME").map(String::as_str), Some("orders"));

        let mut special = dsn_db;
        special.dev_meta.host = "db.example".into();
        special.dev_meta.db_engine = "Oracle".into();
        special.dev_meta.port = "1521".into();
        let detail = item_detail_json(&special, &BTreeMap::new(), false);
        assert_eq!(detail["devMeta"]["dbEngine"], "Oracle");
        assert_eq!(detail["devMeta"]["dbScheme"], "");
        assert_eq!(build_database_dsn(&special).ok().as_deref(), Some("postgresql://dba:secret@db.example:1521/"));
        special.dev_meta.host = "postgresql://db1.example:5432,db2.example:5433/Orders".into();
        special.dev_meta.db_engine = "MySQL".into();
        special.dev_meta.port.clear();
        assert!(build_database_dsn(&special).is_err());
        let conflicted = build_item_env_map(&special);
        assert!(!conflicted.contains_key("DATABASE_URL") && !conflicted.contains_key("DB_HOST"));
        special.dev_meta.db_engine.clear();
        special.dev_meta.host = "mongodb+srv://cluster.example/Analytics".into();
        special.dev_meta.port = "27018".into();
        let srv_env = build_item_env_map(&special);
        assert_eq!(srv_env["DATABASE_URL"], "mongodb+srv://dba:secret@cluster.example/Analytics");
        assert!(!srv_env.contains_key("DB_PORT"));
        let detail = item_detail_json(&special, &BTreeMap::new(), false);
        assert_eq!(detail["devMeta"]["host"], srv_env["DB_HOST"]);
        assert_eq!(detail["devMeta"]["port"], "");
        assert_eq!(detail["devMeta"]["dbScheme"], "mongodb+srv");
        let host_ref = CliSecretRef::parse("kfold://test/item/host").unwrap();
        assert_eq!(resolve_field_value(&host_ref, &special).ok().as_deref(), Some("cluster.example"));
        let name_ref = CliSecretRef::parse("kfold://test/item/database").unwrap();
        let engine_ref = CliSecretRef::parse("kfold://test/item/engine").unwrap();
        assert_eq!(resolve_field_value(&name_ref, &special).ok().as_deref(), Some("Analytics"));
        assert_eq!(resolve_field_value(&engine_ref, &special).ok().as_deref(), Some("MongoDB"));
        special.dev_meta.host = "rediss://cache.example/2".into();
        special.dev_meta.port.clear();
        let redis_env = build_item_env_map(&special);
        assert_eq!(redis_env["DATABASE_URL"], "rediss://:secret@cache.example:6379/2");
        assert_eq!(redis_env["DB_PORT"], "6379");
        assert_eq!(resolve_field_value(&host_ref, &special).ok().as_deref(), Some("cache.example"));
        special.dev_meta.host = "rediss://cache.example:6380/2".into();
        let detail = item_detail_json(&special, &BTreeMap::new(), false);
        assert_eq!(detail["devMeta"]["host"], "cache.example");
        assert_eq!(detail["devMeta"]["port"], "6380");
        assert_eq!(detail["devMeta"]["dbScheme"], "rediss");
        special.dev_meta.db_engine = "PostgreSQL".into();
        special.dev_meta.host = "mongodb+srv://cluster.example/Orders".into();
        special.dev_meta.port = "6432".into();
        assert_eq!(build_item_env_map(&special)["DB_PORT"], "6432");
    }
}
