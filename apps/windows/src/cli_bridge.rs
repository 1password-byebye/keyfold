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
use std::sync::mpsc::RecvTimeoutError;
use std::thread;
use std::time::{Duration, Instant};

use keyfold_migration::item_edit::{
    EditableItem, FieldChange, ItemEdit, ItemEditPlan, REDACTED, describe_new_item, plan_item_edit,
};
use keyfold_migration::url_has_embedded_userinfo;
use keyfold_native_host::MAX_NATIVE_MESSAGE_BYTES;
use keyfold_native_host::tunnel::TunnelSession;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::cli_access::{
    CLI_APPROVAL_TIMEOUT_SECS, CliScope, CliSecretRef, CliTier, PendingPromptView, ScopedAgentLease,
};
use crate::models::{
    DevCredentialMeta, ExtraField, ExtraFieldType, LoginItem, VaultItemKind, VaultRecord, now_unix_ms,
};
use crate::vault::{ITEM_CHANGED, SaveItemInput, VaultController, VaultSnapshot, displaced_address_section};

/// How often a waiting request looks whether its client is still there.
const CLIENT_CHECK_INTERVAL: Duration = Duration::from_millis(250);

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

/// The end of a connection to `kfold` that replies are written to.
trait CliClient: Write {
    /// Whether the program at the other end is still there. It sends nothing while it waits for
    /// a reply.
    fn is_connected(&self) -> bool;
}

#[cfg(windows)]
impl CliClient for std::fs::File {
    #[allow(unsafe_code)]
    fn is_connected(&self) -> bool {
        use std::os::windows::io::AsRawHandle;
        use std::ptr::null_mut;
        use windows_sys::Win32::System::Pipes::PeekNamedPipe;
        unsafe { PeekNamedPipe(self.as_raw_handle() as _, null_mut(), 0, null_mut(), null_mut(), null_mut()) != 0 }
    }
}

#[cfg(unix)]
impl CliClient for std::os::unix::net::UnixStream {
    fn is_connected(&self) -> bool {
        let mut stream = self;
        let waits = self.set_nonblocking(true).is_ok()
            && stream.read(&mut [0]).is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock);
        self.set_nonblocking(false).is_ok() && waits
    }
}

fn serve_kfcli1_stream<S: Read + CliClient>(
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

fn handle_cli_rpc(
    vault: &VaultController,
    req: &Value,
    sess: &mut TunnelSession,
    writer: &mut impl CliClient,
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

fn dispatch_cli_rpc(
    vault: &VaultController,
    req: &Value,
    req_id: &str,
    op: &str,
    sess: &mut TunnelSession,
    writer: &mut impl CliClient,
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

    let Some((tier, req_cap)) = classify_op(op, req) else {
        return Err(CliRpcErr::simple("unknown_op", format!("Unknown CLI op '{op}'")));
    };

    if let Some(lease) = &active_lease {
        if !vault.is_unlocked() {
            return Err(CliRpcErr::code("vault_locked"));
        }
        if !lease.capabilities.contains(req_cap) {
            vault.record_cli_audit(&actor, op, named_item(req), "scope_denied");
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
    }

    // Does not depend on what is stored, so a refusal gives nothing away.
    let new_item = if op == "save_item" { describe_new(req)? } else { Vec::new() };
    let scope = vault.effective_cli_scope(active_lease.as_ref());
    let change = if matches!(op, "update_item" | "archive_item" | "delete_item" | "restore_item") {
        if !vault.is_unlocked() {
            return Err(CliRpcErr::simple(
                "vault_locked",
                "Unlock Keyfold and run the command again, so that it can show what will change.",
            ));
        }
        Some(prepare_change(vault, op, req, None, &scope))
    } else {
        None
    };
    // An answer that changes nothing still tells what the vault holds, just as a list does.
    let (asked_tier, asked_cap, asked_op) = match &change {
        Some(Err(_) | Ok(Prepared::Unchanged(_))) => (CliTier::L0Metadata, "list", "item_list"),
        _ => (tier, req_cap, op),
    };
    // No lease and no authorization window covers a change.
    let covered = asked_tier != CliTier::L3Write
        && match &active_lease {
            Some(lease) => lease.capabilities.contains(asked_cap),
            None => !vault.should_prompt_cli_interactive(asked_tier, asked_op),
        };
    if !covered {
        let mut view = build_prompt_view(vault, req, asked_op, asked_tier, &scope, client_pid);
        view.changes = new_item;
        if let Some(lease) = &active_lease {
            view.agent_name = Some(lease.name.clone());
            // A window is for commands without a lease.
            view.allow_window_option = false;
        }
        if let Some(Ok(Prepared::Change(change))) = &change {
            change.describe(&mut view);
        }
        request_approval(vault, view, op, &actor, req_id, sess, writer)?;
    }
    if active_lease.is_none() {
        vault
            .enforce_cli_rate_limit(tier, &actor, op)
            .map_err(CliRpcErr::code)?;
        vault.touch_cli_interactive();
    }

    let target = match &change {
        Some(Ok(Prepared::Change(shown))) => shown.item.title.clone(),
        _ => named_item(req).to_string(),
    };
    let result = carry_out(vault, op, req, change, token, &actor);
    if tier == CliTier::L3Write && let Err(err) = &result {
        // The log also names a change that was asked for and not made.
        vault.record_cli_audit(&actor, op, &target, &err.code);
    }
    result
}

/// Does what was approved, as far as the lease reaches by now.
fn carry_out(
    vault: &VaultController,
    op: &str,
    req: &Value,
    change: Option<Result<Prepared, CliRpcErr>>,
    token: Option<&str>,
    actor: &str,
) -> Result<Value, CliRpcErr> {
    if !vault.stay_unlocked(false) {
        return Err(CliRpcErr::code("vault_locked"));
    }
    // A lease can end, and what it covers can change, while the prompt is open.
    let lease = token.map(|tok| vault.lookup_cli_lease(tok).ok_or_else(|| CliRpcErr::code("session_invalid")));
    let scope = vault.effective_cli_scope(lease.transpose()?.as_ref());
    let data = match change {
        Some(Ok(Prepared::Change(shown))) => apply_change(vault, op, req, &shown, &scope, actor)?,
        Some(Ok(Prepared::Unchanged(answer))) => {
            vault.record_cli_audit(actor, op, named_item(req), "unchanged");
            answer
        }
        Some(Err(err)) => return Err(err),
        None => execute_vault_op(vault, op, req, &scope, actor)?,
    };
    // An approved command or agent is at work, so its successful reads count as use.
    vault.stay_unlocked(true);
    Ok(data)
}

/// Shows a request on the desktop and waits until the user approves it.
fn request_approval(
    vault: &VaultController,
    view: PendingPromptView,
    op: &str,
    actor: &str,
    req_id: &str,
    sess: &mut TunnelSession,
    writer: &mut impl CliClient,
) -> Result<(), CliRpcErr> {
    let prompt_id = view.id.clone();
    let target = if view.target_items.is_empty() { "-".to_string() } else { view.target_items.join(", ") };
    let deadline = Instant::now() + Duration::from_secs(CLI_APPROVAL_TIMEOUT_SECS);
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
        vault.record_cli_audit(actor, op, &target, "cancelled");
        return Err(CliRpcErr::code("approval_denied"));
    }

    let outcome = loop {
        match rx.recv_timeout(CLIENT_CHECK_INTERVAL) {
            Ok(outcome) => break outcome,
            Err(RecvTimeoutError::Timeout) if !writer.is_connected() => {
                // The command was interrupted. Its prompt must not stay and block the next one.
                vault.cancel_cli_pending(&prompt_id);
                vault.record_cli_audit(actor, op, &target, "cancelled");
                return Err(CliRpcErr::code("approval_denied"));
            }
            Err(RecvTimeoutError::Timeout) if Instant::now() < deadline => {}
            Err(RecvTimeoutError::Disconnected) if Instant::now() < deadline => {
                // Withdrawn by the desktop, for example because the vault was locked.
                vault.record_cli_audit(actor, op, &target, "cancelled");
                return Err(CliRpcErr::code("approval_denied"));
            }
            Err(_) => {
                vault.cancel_cli_pending(&prompt_id);
                vault.record_cli_audit(actor, op, &target, "timeout");
                return Err(CliRpcErr::code("approval_timeout"));
            }
        }
    };
    if !outcome.approved {
        vault.record_cli_audit(actor, op, &target, "denied");
        return Err(CliRpcErr::code("approval_denied"));
    }
    if outcome.grant_window && outcome.window_secs > 0 {
        vault.grant_cli_interactive_window(outcome.window_secs, outcome.allow_plain_read);
    }
    Ok(())
}

/// What an operation needs. `None` for one that this version does not have.
fn classify_op(op: &str, req: &Value) -> Option<(CliTier, &'static str)> {
    Some(match op {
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
        "save_item" | "update_item" | "archive_item" | "delete_item" | "restore_item" => (CliTier::L3Write, "write"),
        _ => return None,
    })
}

fn prompt_title(op: &str, req: &Value) -> &'static str {
    match (op, req.get("purpose").and_then(Value::as_str)) {
        ("resolve_refs", Some("run")) => "cli.promptRunTitle",
        ("resolve_refs", Some("inject")) => "cli.promptInjectTitle",
        ("resolve_refs", _) => "cli.promptReadTitle",
        ("item_get", _) if req.get("reveal").and_then(Value::as_bool) == Some(true) => "cli.promptReadTitle",
        ("totp", _) => "cli.promptTotpTitle",
        ("create_session", _) => "cli.promptSessionTitle",
        ("save_item", _) => "cli.promptSaveTitle",
        ("update_item", _) => "cli.promptEditTitle",
        ("archive_item", _) => "cli.promptArchiveTitle",
        ("delete_item", _) => "cli.promptDeleteTitle",
        ("restore_item", _) => "cli.promptRestoreTitle",
        _ => "cli.promptListTitle",
    }
}

/// Names what a request asks for as the user knows it. A caller can use IDs, which tell the user
/// nothing. Whatever is not found, or cannot be while the vault is locked, stays as typed.
struct KnownNames<'a> {
    snap: Option<VaultSnapshot>,
    scope: &'a CliScope,
}

impl KnownNames<'_> {
    fn vaults(&self) -> &[VaultRecord] {
        self.snap.as_ref().map_or(&[], |snap| &snap.vaults)
    }

    fn vault(&self, typed: &str) -> String {
        resolve_vault(self.vaults(), typed, self.scope).map_or_else(|_| typed.to_string(), |vault| vault.name.clone())
    }

    /// The vault and the item. An ID can stand for one of several items of the same name, so the
    /// account comes with it.
    fn item(&self, typed: &str, vault: &str) -> (String, String) {
        let found = self.snap.as_ref()
            .and_then(|snap| find_item(snap, &[ItemState::Active], typed, Some(vault), self.scope).ok());
        let Some(item) = found else {
            return (self.vault(vault), typed.to_string());
        };
        let account = item.subtitle_text();
        let name = if item.title.eq_ignore_ascii_case(typed.trim()) || account.is_empty() || account == item.title {
            item.title.clone()
        } else {
            format!("{} · {account}", item.title)
        };
        (self.vault(&item.vault_id), name)
    }
}

fn build_prompt_view(
    vault: &VaultController,
    req: &Value,
    op: &str,
    tier: CliTier,
    scope: &CliScope,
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
        // No other request starts a command, so there the text could only mislead.
        .filter(|s| !s.is_empty() && op == "resolve_refs" && text(req, "purpose") == "run")
        .map(String::from);

    let known = KnownNames { snap: vault.snapshot().ok().filter(|snap| snap.is_unlocked), scope };
    let list = |key: &str| req.get(key).and_then(Value::as_array).into_iter().flatten();
    let mut target_vaults: Vec<String> = Vec::new();
    let mut target_items: Vec<String> = Vec::new();
    let add = |texts: &mut Vec<String>, text: String| {
        if !text.is_empty() && !texts.contains(&text) {
            texts.push(text);
        }
    };

    if op == "resolve_refs" {
        for parsed in list("refs").filter_map(Value::as_str).filter_map(|raw| CliSecretRef::parse(raw).ok()) {
            let (vault, item) = known.item(&parsed.item, &parsed.vault);
            add(&mut target_vaults, vault);
            add(&mut target_items, format!("{item} · {}", parsed.field));
        }
        for env in list("itemEnvs") {
            let (vault, item) = known.item(text(env, "item"), text(env, "vault"));
            add(&mut target_vaults, vault);
            add(&mut target_items, item);
        }
    } else if op == "create_session" {
        for vault in list("vaults").filter_map(Value::as_str) {
            add(&mut target_vaults, known.vault(vault));
        }
        for item in list("items").filter_map(Value::as_str) {
            add(&mut target_items, known.item(item, "").1);
        }
    } else if op == "save_item" {
        let home = vault_for_new_item(known.vaults(), req, scope).ok().flatten().map(|vault| vault.name.clone());
        add(&mut target_vaults, home.unwrap_or_else(|| text(req, "vault").to_string()));
        add(&mut target_items, text(req, "title").to_string());
    } else if text(req, "item").is_empty() && text(req, "vault").is_empty() {
        for vault in known.vaults().iter().filter(|vault| scope.allows_vault(&vault.id)) {
            add(&mut target_vaults, vault.name.clone());
        }
    } else {
        let (vault, item) = known.item(text(req, "item"), text(req, "vault"));
        add(&mut target_vaults, vault);
        add(&mut target_items, item);
    }

    // Another request can carry these too, where they mean nothing and only take up the prompt.
    let session = (op == "create_session").then(|| requested_session(req));
    let default_window = vault.cli_auth_window_secs();
    let allow_window_option = session.is_none() && tier != CliTier::L3Write && default_window > 0;

    PendingPromptView {
        id: Uuid::new_v4().to_string(),
        tier,
        op: op.to_string(),
        title_key: prompt_title(op, req),
        target_vaults,
        target_items,
        changes: Vec::new(),
        agent_name: None,
        command_preview,
        client_cwd: cwd,
        terminal_hint: hint,
        client_pid,
        is_vault_locked: !vault.is_unlocked(),
        allow_window_option,
        default_window_secs: default_window,
        proposed_session_name: session.as_ref().map(|s| s.name.clone()),
        proposed_ttl_secs: session.as_ref().map(|s| s.ttl_secs),
        proposed_capabilities: session.into_iter().flat_map(|s| s.capabilities).collect(),
    }
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

/// The item that a request is about, as the caller names it. For the audit log.
fn named_item(req: &Value) -> &str {
    ["item", "title"].map(|key| text(req, key)).into_iter().find(|name| !name.is_empty()).unwrap_or("-")
}

/// What a request for an Agent lease comes to. The prompt shows exactly what is granted.
struct RequestedSession {
    name: String,
    capabilities: BTreeSet<String>,
    ttl_secs: u64,
}

fn requested_session(req: &Value) -> RequestedSession {
    const CAPABILITIES: [&str; 6] = ["list", "run", "read", "inject", "totp", "write"];
    let name = text(req, "name").trim();
    let asked = req.get("allow").and_then(Value::as_array).map_or_else(
        || vec!["list".to_string(), "run".to_string()],
        |list| list.iter().filter_map(Value::as_str).map(|cap| cap.trim().to_ascii_lowercase()).collect(),
    );
    RequestedSession {
        name: if name.is_empty() { "Agent Session" } else { name }.to_string(),
        capabilities: asked.into_iter().filter(|cap| CAPABILITIES.contains(&cap.as_str())).collect(),
        ttl_secs: req.get("ttlSec").and_then(Value::as_u64).unwrap_or(1800).clamp(60, 86_400),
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

    let vault_names = vault_names(&snap.vaults);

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
            let state = match req.get("state").and_then(Value::as_str) {
                None => ItemState::Active,
                Some(raw) => ItemState::ALL
                    .into_iter()
                    .find(|s| s.as_str() == raw)
                    .ok_or_else(|| CliRpcErr::simple("invalid_request", "Unknown item state"))?,
            };
            let query = req
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();

            let matched: Vec<Value> = items_in(&snap, &[state])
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
            Ok(json!({ "items": matched, "state": state.as_str() }))
        }
        "item_get" => {
            let reveal = req.get("reveal").and_then(Value::as_bool).unwrap_or(false);
            let ident = req.get("item").and_then(Value::as_str).unwrap_or("");
            let v_ident = req.get("vault").and_then(Value::as_str);
            let item = find_item(&snap, &[ItemState::Active], ident, v_ident, scope)?;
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
            let item = find_item(&snap, &[ItemState::Active], ident, v_ident, scope)?;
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
                let item = find_item(
                    &snap,
                    &[ItemState::Active],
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
                let item = find_item(&snap, &[ItemState::Active], ident, v_ident, scope)?;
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
            let target_vault_id = vault_for_new_item(&snap.vaults, req, scope)?.map(|v| v.id.clone());
            let mut dm_map = BTreeMap::new();
            if let Some(obj) = req.get("devMeta").and_then(Value::as_object) {
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        dm_map.insert(k.clone(), s.to_string());
                    }
                }
            }
            let domains = req.get("domains").and_then(Value::as_array).filter(|list| !list.is_empty());
            let item_kind = VaultItemKind::from_raw(req.get("itemKind").and_then(Value::as_str));
            let dev_meta = DevCredentialMeta::from_string_map(&dm_map);
            let input = SaveItemInput {
                vault_id: target_vault_id,
                existing_id: None,
                item_kind,
                title: req.get("title").and_then(Value::as_str).unwrap_or("").to_string(),
                domain: req.get("domain").and_then(Value::as_str).unwrap_or("").to_string(),
                domains: domains.map(|list| list.iter().filter_map(Value::as_str).map(String::from).collect()),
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
            let RequestedSession { name, capabilities: caps, ttl_secs: ttl } = requested_session(req);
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
                            find_item(&snap, &[ItemState::Active], ident, None, &item_scope)?
                                .id
                                .clone(),
                        );
                    }
                }
                Some(set)
            } else {
                None
            };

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

/// Where an item is, as requests and replies name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ItemState {
    Active,
    Archived,
    Deleted,
}

impl ItemState {
    const ALL: [Self; 3] = [Self::Active, Self::Archived, Self::Deleted];

    fn of(item: &LoginItem) -> Self {
        if item.is_deleted {
            Self::Deleted
        } else if item.is_archived {
            Self::Archived
        } else {
            Self::Active
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Archived => "archived",
            Self::Deleted => "deleted",
        }
    }
}

fn items_in<'a>(snap: &'a VaultSnapshot, states: &[ItemState]) -> impl Iterator<Item = &'a LoginItem> + Clone {
    snap.items
        .iter()
        .chain(&snap.archived_items)
        .chain(&snap.deleted_items)
        .filter(|item| states.contains(&ItemState::of(item)))
}

/// What a request to change an item comes to before anyone has approved it.
enum Prepared {
    /// The item already is as requested. Holds the answer.
    Unchanged(Value),
    Change(Box<ItemChange>),
}

struct ItemChange {
    /// The version of the item that the prompt describes.
    item: LoginItem,
    vault_name: String,
    edit: Option<ItemEditPlan>,
}

impl ItemChange {
    fn describe(&self, view: &mut PendingPromptView) {
        view.target_vaults = vec![self.vault_name.clone()];
        view.target_items = vec![self.item.title.clone(), self.item.subtitle_text()];
        view.target_items.retain(|text| !text.is_empty());
        view.target_items.dedup();
        view.changes = self.edit.iter().flat_map(ItemEditPlan::to_approve).map(shown_change).collect();
    }

    fn changed(&self) -> Vec<&'static str> {
        let edit = self.edit.iter().flat_map(|plan| &plan.changes);
        edit.filter(|change| change.differs).map(|change| change.field.key()).collect()
    }
}

fn shown_change(change: &FieldChange) -> Value {
    serde_json::from_str(&change.to_json().to_json_string()).unwrap_or_default()
}

/// The fields of a new item for the prompt, or why the request cannot be put to the user.
fn describe_new(req: &Value) -> Result<Vec<Value>, CliRpcErr> {
    let request = keyfold_migration::json::parse_json(&req.to_string())
        .ok_or_else(|| CliRpcErr::simple("invalid_request", "Malformed request"))?;
    describe_new_item(&request)
        .map(|changes| changes.iter().map(shown_change).collect())
        .map_err(|refused| CliRpcErr::simple(refused.code, refused.detail))
}

/// Finds the item to change and works out what would be saved. `id` replaces the name in the
/// request once the item is known.
fn prepare_change(
    vault: &VaultController,
    op: &str,
    req: &Value,
    id: Option<&str>,
    scope: &CliScope,
) -> Result<Prepared, CliRpcErr> {
    let snap = vault.snapshot().map_err(|e| CliRpcErr::simple("internal_error", e))?;
    if !snap.is_unlocked {
        return Err(CliRpcErr::code("vault_locked"));
    }
    let states: &[ItemState] = match op {
        "delete_item" => &[ItemState::Active, ItemState::Archived],
        "restore_item" => &[ItemState::Archived, ItemState::Deleted],
        _ => &[ItemState::Active],
    };
    let named = |key: &str| req.get(key).and_then(Value::as_str);
    let (ident, vault_ident) = id.map_or_else(|| (named("item").unwrap_or(""), named("vault")), |id| (id, None));
    let item = find_item(&snap, states, ident, vault_ident, scope)?;
    let edit = if op == "update_item" { Some(plan_edit(item, req)?) } else { None };
    // An edit continues the version it shows and leaves the conflict to the user. These settle it.
    if edit.is_none() && snap.conflicts.iter().any(|conflict| conflict.id == item.id) {
        return Err(CliRpcErr::simple(
            "desktop_only",
            format!("'{}' has versions from several devices that conflict; choose one in the Keyfold app first", item.title),
        ));
    }
    if edit.as_ref().is_some_and(|plan| plan.to_approve().is_empty()) {
        let summary = item_summary_json(item, &vault_names(&snap.vaults));
        return Ok(Prepared::Unchanged(json!({ "saved": false, "changed": [], "item": summary })));
    }
    let home = snap.vaults.iter().find(|v| v.id == item.vault_id);
    let vault_name = home.map(|v| v.name.clone()).unwrap_or_default();
    Ok(Prepared::Change(Box::new(ItemChange { item: item.clone(), vault_name, edit })))
}

fn plan_edit(item: &LoginItem, req: &Value) -> Result<ItemEditPlan, CliRpcErr> {
    let request = json!({ "set": req.get("set"), "clear": req.get("clear") }).to_string();
    let request = keyfold_migration::json::parse_json(&request)
        .ok_or_else(|| CliRpcErr::simple("invalid_request", "Malformed edit request"))?;
    let field_ids: Vec<&str> = item.sections.iter().flat_map(|s| &s.fields).map(|f| f.id.as_str()).collect();
    ItemEdit::from_json(&request)
        .and_then(|edit| plan_item_edit(item.item_kind.as_str(), &editable(item), &field_ids, &edit))
        .map_err(|refused| CliRpcErr::simple(refused.code, refused.detail))
}

fn editable(item: &LoginItem) -> EditableItem {
    let mut out = EditableItem::default();
    out.title.clone_from(&item.title);
    out.domains.clone_from(&item.domains);
    out.username.clone_from(&item.username);
    out.password.clone_from(&item.password);
    out.notes.clone_from(&item.notes);
    out.env_prefix.clone_from(&item.dev_meta.env_prefix);
    out.provider.clone_from(&item.dev_meta.provider);
    out.endpoint.clone_from(&item.dev_meta.endpoint);
    out.host.clone_from(&item.dev_meta.host);
    out.port.clone_from(&item.dev_meta.port);
    out.db_engine.clone_from(&item.dev_meta.db_engine);
    out.database_name.clone_from(&item.dev_meta.database_name);
    out
}

/// The item with the edited values. Everything that an edit cannot name stays as it is.
fn edited_item(item: &LoginItem, edit: &EditableItem) -> LoginItem {
    let mut out = item.clone();
    out.sections.extend(displaced_address_section(item, &edit.host));
    out.title.clone_from(&edit.title);
    out.domains.clone_from(&edit.domains);
    out.username.clone_from(&edit.username);
    out.password.clone_from(&edit.password);
    out.notes.clone_from(&edit.notes);
    out.dev_meta.env_prefix.clone_from(&edit.env_prefix);
    out.dev_meta.provider.clone_from(&edit.provider);
    out.dev_meta.endpoint.clone_from(&edit.endpoint);
    out.dev_meta.host.clone_from(&edit.host);
    out.dev_meta.port.clone_from(&edit.port);
    out.dev_meta.db_engine.clone_from(&edit.db_engine);
    out.dev_meta.database_name.clone_from(&edit.database_name);
    out
}

/// Makes the change that was approved, and only that one: if the item is no longer the version
/// that the prompt described, nothing is written.
fn apply_change(
    vault: &VaultController,
    op: &str,
    req: &Value,
    shown: &ItemChange,
    scope: &CliScope,
    actor: &str,
) -> Result<Value, CliRpcErr> {
    let failed = |error: String| {
        if error == ITEM_CHANGED { CliRpcErr::code(ITEM_CHANGED) } else { CliRpcErr::simple("save_failed", error) }
    };
    vault.refresh_from_disk_if_changed_strict().map_err(failed)?;
    let current = match prepare_change(vault, op, req, Some(&shown.item.id), scope) {
        // An item whose vault is deleted moves to the default one and remains the same revision.
        Ok(Prepared::Change(now))
            if now.item.revision_id_base64 == shown.item.revision_id_base64
                && now.item.vault_id == shown.item.vault_id => now,
        Err(err) if matches!(err.code.as_str(), "scope_denied" | "vault_locked" | "internal_error") => return Err(err),
        _ => return Err(CliRpcErr::code(ITEM_CHANGED)),
    };

    let id = current.item.id.as_str();
    let (seen, now) = (Some(&current.item), now_unix_ms());
    let changed = current.changed();
    match &current.edit {
        Some(plan) if plan.differs() => {
            vault
                .update_item_atomically_for_session(id, None, false, |latest| {
                    if latest.revision_id_base64 != current.item.revision_id_base64 {
                        return Err(ITEM_CHANGED.to_string());
                    }
                    Ok(edited_item(latest, &plan.item))
                })
                .map_err(failed)?;
        }
        Some(_) => {}
        None => match op {
            "archive_item" => vault.archive_version_at(id, seen, now).map(drop),
            "delete_item" => vault.delete_version_at(id, seen, now),
            _ if current.item.is_deleted => vault.restore_deleted_version_at(id, seen, now).map(drop),
            _ => vault.unarchive_version_at(id, seen, now).map(drop),
        }
        .map_err(failed)?,
    }

    let snap = vault.snapshot().map_err(|e| CliRpcErr::simple("internal_error", e))?;
    let item = items_in(&snap, &ItemState::ALL).find(|i| i.id == id).unwrap_or(&current.item);
    let summary = item_summary_json(item, &vault_names(&snap.vaults));
    if current.edit.is_none() {
        vault.record_cli_audit(actor, op, &item.title, "ok");
        return Ok(json!({ "item": summary }));
    }
    if changed.is_empty() {
        vault.record_cli_audit(actor, op, &item.title, "unchanged");
    } else {
        vault.record_cli_audit(actor, op, &format!("{}: {}", item.title, changed.join(", ")), "ok");
    }
    Ok(json!({ "saved": !changed.is_empty(), "changed": changed, "item": summary }))
}

/// The vault for a new item: the one that is named, or else the usual one within reach. `None` if
/// the identity has no vault yet, in which case saving the item creates one.
fn vault_for_new_item<'a>(
    vaults: &'a [VaultRecord],
    req: &Value,
    scope: &CliScope,
) -> Result<Option<&'a VaultRecord>, CliRpcErr> {
    if let Some(ident) = req.get("vault").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
        return resolve_vault(vaults, ident, scope).map(Some);
    }
    let within_reach = || vaults.iter().filter(|v| scope.allows_vault(&v.id));
    let vault = within_reach().find(|v| v.is_default).or_else(|| within_reach().next());
    if vault.is_none() && !(vaults.is_empty() && scope.allowed_vault_ids.is_none()) {
        return Err(CliRpcErr::simple("scope_denied", "No vault is within the allowed CLI scope"));
    }
    Ok(vault)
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

/// Finds the item that `ident` names among those in `states`.
fn find_item<'a>(
    snap: &'a VaultSnapshot,
    states: &[ItemState],
    ident: &str,
    vault_ident: Option<&str>,
    scope: &CliScope,
) -> Result<&'a LoginItem, CliRpcErr> {
    let found = resolve_item(&snap.vaults, items_in(snap, states), ident, vault_ident, scope);
    if !matches!(&found, Err(err) if err.code == "item_not_found") {
        return found;
    }
    let others: Vec<ItemState> = ItemState::ALL.into_iter().filter(|s| !states.contains(s)).collect();
    let Ok(item) = resolve_item(&snap.vaults, items_in(snap, &others), ident, vault_ident, scope) else {
        return found;
    };
    let place = match ItemState::of(item) {
        ItemState::Active => return Err(CliRpcErr::simple(
            "item_not_found",
            format!("'{}' is neither archived nor deleted", item.title),
        )),
        ItemState::Archived => "archived",
        ItemState::Deleted => "in Recently Deleted",
    };
    Err(CliRpcErr::simple(
        "item_not_found",
        format!("'{}' is {place}. To bring it back: kfold item restore {}", item.title, item.id),
    ))
}

fn resolve_item<'a>(
    vaults: &[VaultRecord],
    items: impl Iterator<Item = &'a LoginItem> + Clone,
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
    let items = items.filter(|i| target_vault_id.as_deref().is_none_or(|tv| i.vault_id == tv));
    let visible: Vec<&LoginItem> = items.clone().filter(|i| scope.allows_item(&i.vault_id, &i.id)).collect();

    if let Some(exact) = visible.iter().find(|i| i.id.eq_ignore_ascii_case(needle)) {
        return Ok(exact);
    }
    if items.clone().any(|i| i.id.eq_ignore_ascii_case(needle)) {
        return Err(CliRpcErr::simple(
            "scope_denied",
            "Item is outside allowed CLI scope",
        ));
    }
    let matches: Vec<&'a LoginItem> = visible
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
                json!({ "id": i.id, "title": i.title, "vaultName": vn, "state": ItemState::of(i).as_str() })
            })
            .collect();
        return Err(CliRpcErr::ambiguous(
            format!("Multiple items match '{needle}'; specify --vault or item UUID"),
            cands,
        ));
    }
    if items.clone().any(|i| i.title.eq_ignore_ascii_case(needle)) {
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

fn vault_names(vaults: &[VaultRecord]) -> BTreeMap<&str, &str> {
    vaults.iter().map(|v| (v.id.as_str(), v.name.as_str())).collect()
}

fn item_summary_json(item: &LoginItem, vault_names: &BTreeMap<&str, &str>) -> Value {
    let state = ItemState::of(item);
    let mut summary = json!({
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
        "state": state.as_str(),
    });
    if let Some(obj) = summary.as_object_mut() {
        match state {
            ItemState::Active => {}
            ItemState::Archived => {
                obj.insert("archivedAtMs".into(), json!(item.archived_at_ms));
            }
            ItemState::Deleted => {
                obj.insert("deletedAtMs".into(), json!(item.deleted_at_ms));
                obj.insert("daysLeft".into(), json!(item.days_remaining_in_recently_deleted(now_unix_ms())));
            }
        }
    }
    summary
}

/// A name inside a `kfold://` reference. Escapes what would cut it short where a reference is
/// used: in the reference itself, a template, a line of an env file or a quoted shell argument.
fn ref_segment(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if c.is_ascii_control() || matches!(c, '%' | '/' | '#' | '{' | '}' | '"' | '\\' | '$' | '`' | '!') {
            out.push_str(&format!("%{:02X}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

fn item_detail_json(item: &LoginItem, vault_names: &BTreeMap<&str, &str>, reveal: bool) -> Value {
    let vname = vault_names
        .get(item.vault_id.as_str())
        .copied()
        .unwrap_or(&item.vault_id);
    let make_ref = |field: &str, section: Option<&str>| -> Value {
        let path = [Some(vname), Some(item.title.as_str()), section.filter(|s| !s.is_empty()), Some(field)];
        let path: Vec<String> = path.into_iter().flatten().map(ref_segment).collect();
        json!({ "field": field, "uri": format!("kfold://{}", path.join("/")) })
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
            ) || (f.field_type == ExtraFieldType::Url && url_has_embedded_userinfo(&f.value));
            let val = if f.field_type == ExtraFieldType::Otp {
                "[OTP]"
            } else if secret && !reveal {
                REDACTED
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

    // An address is kept as it was entered, and can have a password in it.
    let shown = |address: &str| {
        if !reveal && url_has_embedded_userinfo(address) { REDACTED.to_string() } else { address.to_string() }
    };
    let connection = (item.item_kind == VaultItemKind::Database)
        .then(|| item.display_connection());
    let mut dev_meta_val = json!({
        "provider": item.dev_meta.provider,
        "endpoint": shown(&item.dev_meta.endpoint),
        "envPrefix": item.dev_meta.env_prefix,
        "expiresAt": item.dev_meta.expires_at,
        "scope": item.dev_meta.scope,
        "host": connection.as_ref().map_or_else(|| shown(&item.dev_meta.host), |(ep, _)| ep.host.clone()),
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
        REDACTED
    };
    // People keep recovery codes and the like in the notes of any item.
    let notes = if !reveal && !item.notes.is_empty() { REDACTED } else { item.notes.as_str() };

    let mut detail = item_summary_json(item, vault_names);
    if let Some(obj) = detail.as_object_mut() {
        obj.extend([
            ("password".into(), json!(pw)),
            ("notes".into(), json!(notes)),
            ("devMeta".into(), dev_meta_val),
            ("sections".into(), json!(sections_out)),
            ("references".into(), json!(refs)),
            ("revealed".into(), json!(reveal)),
        ]);
    }
    detail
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

    const PASSWORD: &str = "win-cli-write-pw-2026!";

    impl CliClient for Vec<u8> {
        fn is_connected(&self) -> bool {
            true
        }
    }

    /// A desktop app with the CLI turned on, and a client that is connected to it.
    struct Host {
        vault: Arc<VaultController>,
        session: TunnelSession,
        dir: std::path::PathBuf,
    }

    impl Drop for Host {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl Host {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("kf-cli-write-{}", Uuid::new_v4()));
            let vault = VaultController::open(dir.clone(), None, None).unwrap();
            vault.create_identity("CLI", crate::models::IdentityGlyph::User, PASSWORD).unwrap();
            vault.update_cli_settings(crate::cli_access::CliSettings { enabled: true, ..Default::default() }).unwrap();
            let hello = keyfold_native_host::tunnel::PendingClientHandshake::initiate_cli().unwrap();
            let session = TunnelSession::accept_cli_handshake(&hello.client_epk_b64, &hello.client_nonce_b64)
                .unwrap().session;
            Self { vault, session, dir }
        }

        /// Sends a request that must not open a prompt.
        fn call(&mut self, op: &str, params: Value) -> Result<Value, CliRpcErr> {
            let (prompt, result) = self.send(op, params, |_, _| false);
            assert!(prompt.is_null(), "{op} asked for approval: {prompt}");
            result
        }

        /// Sends a request and answers the prompt that it opens.
        fn ask(
            &mut self, op: &str, params: Value, answer: impl FnOnce(&VaultController, &Value) -> bool + Send,
        ) -> (Value, Result<Value, CliRpcErr>) {
            let (prompt, result) = self.send(op, params, answer);
            assert!(!prompt.is_null(), "{op} did not ask for approval");
            (prompt, result)
        }

        fn send(
            &mut self, op: &str, mut params: Value, answer: impl FnOnce(&VaultController, &Value) -> bool + Send,
        ) -> (Value, Result<Value, CliRpcErr>) {
            params["op"] = json!(op);
            let done = AtomicBool::new(false);
            let (vault, session) = (&self.vault, &mut self.session);
            thread::scope(|scope| {
                let user = scope.spawn(|| {
                    while !done.load(Ordering::SeqCst) {
                        let prompt = vault.cli_status().unwrap()["pending"].take();
                        if !prompt.is_null() {
                            let allow = answer(vault, &prompt);
                            let id = prompt["id"].as_str().unwrap();
                            // The answer may already have closed the prompt.
                            let _ = vault.decide_cli_approval(id, allow, Some(PASSWORD), false, None, false);
                            return prompt;
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Value::Null
                });
                let result = dispatch_cli_rpc(vault, &params, "1", op, session, &mut Vec::new(), None);
                done.store(true, Ordering::SeqCst);
                (user.join().unwrap(), result)
            })
        }

        /// Makes changes on another device and then on this one, while neither knows of the other.
        /// What it returns brings the versions of the other device here.
        fn meanwhile(
            &self, there: impl FnOnce(&VaultController), here: impl FnOnce(&VaultController),
        ) -> Box<dyn FnOnce() + Send> {
            let (dir, own) = (self.dir.with_extension("other"), self.dir.clone());
            copy_missing(&own, &dir);
            let other = VaultController::open(dir.clone(), None, None).unwrap();
            other.unlock_selected_identity(None, PASSWORD).unwrap();
            there(&other);
            here(&self.vault);
            Box::new(move || {
                copy_missing(&dir, &own);
                std::fs::remove_dir_all(dir).unwrap();
            })
        }

        fn item(&self, id: &str) -> LoginItem {
            let snap = self.vault.snapshot().unwrap();
            items_in(&snap, &ItemState::ALL).find(|i| i.id == id).unwrap().clone()
        }

        fn last_audit(&self) -> (String, String, String) {
            let entry = self.vault.cli_status().unwrap()["auditLog"][0].take();
            let text = |key: &str| entry[key].as_str().unwrap().to_string();
            (text("actor"), text("targetSummary"), text("outcome"))
        }

        fn lease(&self, capabilities: &[&str]) -> String {
            let caps = capabilities.iter().map(ToString::to_string).collect();
            self.vault.create_cli_lease("bot".into(), None, None, caps, BTreeSet::new(), 3600).unwrap().0
        }

        /// A login that holds everything an edit cannot name.
        fn full_login(&self) -> LoginItem {
            let field = |field_type, label: &str, value: &str| ExtraField {
                id: Uuid::new_v4().to_string(), field_type, label: label.into(), value: value.into(),
                region: String::new(), postal: String::new(),
            };
            let section = crate::models::FieldSection {
                id: Uuid::new_v4().to_string(),
                name: "Recovery".into(),
                fields: vec![
                    field(ExtraFieldType::Otp, "Code", "JBSWY3DPEHPK3PXP"),
                    field(ExtraFieldType::Password, "PIN", "SYNTHETIC-PIN"),
                ],
            };
            let passkey = serde_json::from_value(json!({
                "credentialId": "c3ludGhldGlj", "rpId": "github.com", "privateKeyPkcs8": "c3ludGhldGlj",
            })).unwrap();
            let input = serde_json::from_value(json!({
                "title": "GitHub", "domains": ["github.com"], "username": "alice",
                "password": "SYNTHETIC-OLD", "notes": "SYNTHETIC-NOTE", "sections": [section],
            })).unwrap();
            self.vault.save_item_with_passkeys(input, Some(vec![passkey])).unwrap()
        }
    }

    /// Copies the files that `to` does not have yet.
    fn copy_missing(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap().flatten() {
            let (from, to) = (entry.path(), to.join(entry.file_name()));
            if from.is_dir() {
                copy_missing(&from, &to);
            } else if !to.exists() {
                std::fs::copy(from, to).unwrap();
            }
        }
    }

    fn code(result: Result<Value, CliRpcErr>) -> String {
        result.err().map(|e| e.code).unwrap_or_default()
    }

    #[test]
    fn every_editable_field_reaches_the_saved_item_and_nothing_else_changes() {
        use keyfold_migration::item_edit::ItemField;
        let host = Host::new();
        let before = host.full_login();
        for field in ItemField::ALL {
            let mut wanted = editable(&before).to_json();
            let keyfold_migration::json::JsonValue::Object(values) = &mut wanted else { panic!() };
            let new = if field == ItemField::Domains { json!(["new.example"]) } else { json!("new.example") };
            values.insert(field.key().into(), keyfold_migration::json::parse_json(&new.to_string()).unwrap());
            let wanted = EditableItem::from_json(&wanted).unwrap();
            let after = edited_item(&before, &wanted);
            assert!(editable(&after) == wanted, "{}", field.key());
            // Putting the old values back gives the old item, so no other field was touched.
            assert!(edited_item(&after, &editable(&before)) == before, "{}", field.key());
        }
    }

    #[test]
    fn an_edit_shows_what_changes_and_keeps_what_it_does_not_name() {
        let mut host = Host::new();
        let before = host.full_login();
        let (prompt, reply) = host.ask("update_item", json!({
            "item": "github", "set": {"username": "alice@corp.example", "password": "SYNTHETIC-NEW"}, "clear": ["notes"],
        }), |_, _| true);
        assert_eq!((prompt["tier"].as_str(), prompt["titleKey"].as_str()), (Some("L3"), Some("cli.promptEditTitle")));
        assert_eq!(prompt["targetItems"], json!(["GitHub", before.subtitle_text()]));
        assert_eq!(prompt["targetVaults"].as_array().unwrap().len(), 1);
        assert_eq!(prompt["changes"], json!([
            {"field": "username", "before": "alice", "after": "alice@corp.example", "secret": false, "cleared": false},
            {"field": "password", "before": "", "after": "", "secret": true, "cleared": false},
            {"field": "notes", "before": "", "after": "", "secret": true, "cleared": true},
        ]));
        assert_eq!(prompt["allowWindowOption"], false);
        assert!(!prompt.to_string().contains("SYNTHETIC"));
        let reply = reply.unwrap_or_else(|e| panic!("{} {:?}", e.code, e.detail));
        assert_eq!(reply["changed"], json!(["username", "password", "notes"]));
        assert_eq!(reply["item"]["username"], "alice@corp.example");
        assert!(!reply.to_string().contains("SYNTHETIC"));

        let after = host.item(&before.id);
        assert_eq!((after.password.as_str(), after.notes.as_str()), ("SYNTHETIC-NEW", ""));
        assert!(after.sections == before.sections && after.passkeys == before.passkeys);
        assert_eq!((&after.title, &after.domains, &after.vault_id), (&before.title, &before.domains, &before.vault_id));
        assert_eq!(host.last_audit(), ("CLI".into(), "GitHub: username, password, notes".into(), "ok".into()));

        // The same password again is only known to be the same once the user has agreed.
        let same = json!({"item": before.id, "set": {"password": "SYNTHETIC-NEW"}});
        let (_, reply) = host.ask("update_item", same, |_, _| true);
        assert_eq!(reply.ok().unwrap()["saved"], false);
        assert_eq!(host.item(&before.id).revision_id_base64, after.revision_id_base64);
    }

    #[test]
    fn a_replaced_connection_string_keeps_what_the_fields_do_not_show() {
        let mut host = Host::new();
        let id = host.vault.save_item(serde_json::from_value(json!({
            "itemKind": "database", "title": "Orders", "username": "dba", "password": "SYNTHETIC",
            "devMeta": {"host": "postgresql://old.example:6432/orders?sslmode=require"},
        })).unwrap()).unwrap().id;
        let (prompt, reply) =
            host.ask("update_item", json!({"item": "Orders", "set": {"host": "new.example"}}), |_, _| true);
        assert_eq!(prompt["changes"][0]["after"], "new.example");
        assert!(reply.is_ok());
        let after = host.item(&id);
        let meta = &after.dev_meta;
        assert_eq!([&meta.host, &meta.port, &meta.database_name], ["new.example", "6432", "orders"]);
        let kept: Vec<&ExtraField> = after.sections.iter().flat_map(|s| &s.fields).collect();
        assert!(kept.iter().any(|f| f.value.contains("sslmode=require")));
    }

    #[test]
    fn a_lease_never_writes_without_approval() {
        let mut host = Host::new();
        let id = host.full_login().id;
        let writes = [
            ("update_item", json!({"item": id, "set": {"title": "Taken over"}})),
            ("archive_item", json!({"item": id})),
            ("delete_item", json!({"item": id})),
            ("restore_item", json!({"item": id})),
            ("save_item", json!({"title": "Planted", "itemKind": "login"})),
        ];
        let reader = host.lease(&["list", "run", "read", "inject", "totp"]);
        for (op, params) in &writes {
            let mut params = params.clone();
            params["sessionToken"] = json!(reader);
            let named = params["item"].as_str().unwrap_or("Planted").to_string();
            assert_eq!(code(host.call(op, params)), "scope_denied", "{op}");
            assert_eq!(host.last_audit(), ("Agent:bot".into(), named, "scope_denied".into()));
        }

        // Neither the right to write nor an open authorization window replaces the prompt.
        host.vault.grant_cli_interactive_window(600, true);
        let writer = host.lease(&["write"]);
        for (op, params) in &writes {
            if *op == "restore_item" {
                continue;
            }
            for token in [Some(&writer), None] {
                let mut params = params.clone();
                params["sessionToken"] = json!(token);
                let (prompt, reply) = host.ask(op, params, |vault, prompt| {
                    // Unlike a refusal, this does not start the pause before the next prompt.
                    vault.cancel_cli_pending(prompt["id"].as_str().unwrap());
                    false
                });
                assert_eq!(code(reply), "approval_denied", "{op}");
                assert_eq!(prompt["tier"], "L3", "{op}");
                assert_eq!(prompt["agentName"], json!(token.map(|_| "bot")), "{op}");
            }
        }
        assert_eq!(host.vault.snapshot().unwrap().items.len(), 1);
        assert_eq!(host.item(&id).title, "GitHub");
        assert_eq!(host.last_audit(), ("CLI".into(), "Planted".into(), "cancelled".into()));

        // A lease that ends while the prompt is open cannot use the approval.
        let (_, reply) = host.ask("delete_item", json!({"item": id, "sessionToken": writer}), |vault, _| {
            let sessions = vault.cli_sessions_json();
            for session in sessions.iter().filter(|s| s["kind"] == "agent") {
                vault.revoke_cli_session(session["id"].as_str().unwrap());
            }
            true
        });
        assert_eq!(code(reply), "session_invalid");
        assert_eq!(host.last_audit(), ("Agent:bot".into(), "GitHub".into(), "session_invalid".into()));
        assert!(!host.item(&id).is_deleted);

        // The site already has this account. The log names the attempt.
        let twice = json!({"title": "Second", "itemKind": "login", "domains": ["github.com"], "username": "alice"});
        let (_, reply) = host.ask("save_item", twice, |_, _| true);
        assert_eq!(code(reply), "save_failed");
        assert_eq!(host.last_audit(), ("CLI".into(), "Second".into(), "save_failed".into()));
    }

    #[test]
    fn no_other_version_is_archived_deleted_or_restored() {
        let host = Host::new();
        let id = host.full_login().id;
        let vault = &host.vault;
        let stored = || { let item = host.item(&id); (item.revision_id_base64, item.is_archived, item.is_deleted) };
        let refused = |seen: &LoginItem| {
            let before = stored();
            let (seen, now) = (Some(seen), now_unix_ms());
            for result in [
                vault.archive_version_at(&id, seen, now).map(drop), vault.unarchive_version_at(&id, seen, now).map(drop),
                vault.delete_version_at(&id, seen, now), vault.restore_deleted_version_at(&id, seen, now).map(drop),
            ] {
                assert_eq!(result.unwrap_err(), ITEM_CHANGED);
            }
            assert_eq!(stored(), before);
        };
        let mut seen = host.item(&id);
        vault.update_item_atomically_for_session(&id, None, false, |item| {
            let mut item = item.clone();
            item.username = "bob".into();
            Ok(item)
        }).unwrap();
        refused(&seen);
        for change in [VaultController::archive_item, VaultController::unarchive_item] {
            seen = host.item(&id);
            change(vault, &id).unwrap();
            refused(&seen);
        }
        // A version from another device leaves the shown one as it is, but would be merged as well.
        seen = host.item(&id);
        seen.head_revision_ids.push([7; 32]);
        refused(&seen);

        seen = host.item(&id);
        vault.delete_version_at(&id, Some(&seen), now_unix_ms()).unwrap();
        refused(&seen);
        vault.restore_deleted_version_at(&id, Some(&host.item(&id)), now_unix_ms()).unwrap();
        assert!(!stored().2);
    }

    #[test]
    fn a_version_deleted_on_another_device_is_not_merged_unseen() {
        for arrives_during_approval in [false, true] {
            let mut host = Host::new();
            let id = host.full_login().id;
            let change_and_delete = |name: &'static str| {
                let id = id.clone();
                move |vault: &VaultController| {
                    vault.update_item_atomically_for_session(&id, None, false, |item| {
                        let mut item = item.clone();
                        item.username = name.into();
                        Ok(item)
                    }).unwrap();
                    vault.delete_item(&id).unwrap();
                }
            };
            let mut sync = Some(host.meanwhile(change_and_delete("bob"), change_and_delete("carol")));
            if !arrives_during_approval {
                sync.take().unwrap()();
            }
            let (prompt, reply) = host.ask("restore_item", json!({"item": id}), |_, _| {
                sync.into_iter().for_each(|sync| sync());
                true
            });
            assert_eq!((&prompt["targetItems"][1], &reply.ok().unwrap()["item"]["username"]), (&json!("carol"), &json!("carol")));
            let snap = host.vault.snapshot().unwrap();
            let versions = snap.conflicts[0].branches.iter().map(|v| (v.username.as_str(), v.is_deleted));
            assert_eq!(versions.collect::<Vec<_>>(), [("carol", false), ("bob", true)]);
        }
    }

    #[test]
    fn a_restored_item_does_not_conflict_with_one_deleted_for_good() {
        let mut host = Host::new();
        let id = host.full_login().id;
        let delete_for_good = |other: &VaultController| {
            other.delete_item(&id).unwrap();
            other.permanently_delete_item(&id).unwrap();
        };
        host.meanwhile(delete_for_good, |vault| vault.delete_item(&id).unwrap())();
        for op in ["restore_item", "delete_item", "restore_item"] {
            assert_eq!(host.ask(op, json!({"item": id}), |_, _| true).1.ok().unwrap()["item"]["username"], "alice", "{op}");
        }
        assert!(host.vault.snapshot().unwrap().conflicts.is_empty());
    }

    #[test]
    fn an_item_deleted_for_good_on_another_device_can_still_be_changed() {
        let mut host = Host::new();
        let id = host.full_login().id;
        let delete_for_good = |other: &VaultController| {
            other.delete_item(&id).unwrap();
            other.permanently_delete_item(&id).unwrap();
        };
        let edit = |vault: &VaultController| {
            vault.update_item_atomically_for_session(&id, None, false, |item| {
                let mut item = item.clone();
                item.username = "bob".into();
                Ok(item)
            }).unwrap();
        };
        host.meanwhile(delete_for_good, edit)();
        for op in ["update_item", "archive_item", "restore_item", "delete_item"] {
            let mut request = json!({"item": id});
            if op == "update_item" {
                request["set"] = json!({"username": "carol"});
            }
            let reply = host.ask(op, request, |_, _| true).1;
            assert_eq!(reply.ok().unwrap()["item"]["username"], "carol", "{op}");
        }
        assert!(host.vault.snapshot().unwrap().conflicts.is_empty());
        assert_eq!(host.item(&id).head_revision_ids.len(), 1);
    }

    #[test]
    fn nothing_is_written_when_the_item_changes_during_approval() {
        let mut host = Host::new();
        let id = host.full_login().id;
        for (op, params) in [
            ("update_item", json!({"item": id, "set": {"username": "mallory"}})),
            ("archive_item", json!({"item": id})),
            ("delete_item", json!({"item": id})),
        ] {
            let title = format!("Renamed before {op}");
            let (_, reply) = host.ask(op, params, |vault, _| {
                vault.update_item_atomically_for_session(&id, None, false, |item| {
                    let mut item = item.clone();
                    item.title.clone_from(&title);
                    Ok(item)
                }).unwrap();
                true
            });
            assert_eq!(code(reply), "item_changed", "{op}");
            assert_eq!(host.last_audit().2, "item_changed", "{op}");
            let item = host.item(&id);
            assert_eq!((item.title, item.username.as_str()), (title, "alice"));
            assert!(!item.is_archived && !item.is_deleted);
        }
    }

    #[test]
    fn a_request_that_changes_nothing_reveals_nothing_unasked() {
        let mut host = Host::new();
        host.full_login();
        let probes = [
            (json!({"item": "Missing", "set": {"title": "x"}}), "item_not_found"),
            (json!({"item": "GitHub", "set": {"port": "22"}}), "invalid_request"),
            (json!({"item": "GitHub", "set": {"username": "alice"}}), ""),
        ];
        for (params, answer) in &probes {
            let (prompt, reply) = host.ask("update_item", params.clone(), |_, _| true);
            assert_eq!((prompt["tier"].as_str(), prompt["titleKey"].as_str()), (Some("L0"), Some("cli.promptListTitle")));
            assert_eq!(code(reply), *answer);
        }
        // The right to write is not the right to look around.
        let (writer, editor) = (host.lease(&["write"]), host.lease(&["list", "write"]));
        for (params, answer) in &probes {
            let mut params = params.clone();
            params["sessionToken"] = json!(writer);
            let (prompt, reply) = host.ask("update_item", params.clone(), |_, _| true);
            assert_eq!((prompt["tier"].as_str(), prompt["agentName"].as_str()), (Some("L0"), Some("bot")));
            // An answer to an agent opens no window for commands without a lease.
            assert_eq!(prompt["allowWindowOption"], false);
            assert_eq!(code(reply), *answer);
            params["sessionToken"] = json!(editor);
            assert_eq!(code(host.call("update_item", params)), *answer);
        }
        // Whoever may list the items gets the answer at once.
        host.vault.grant_cli_interactive_window(600, false);
        for (params, answer) in probes {
            assert_eq!(code(host.call("update_item", params)), answer);
        }
        assert_eq!(code(host.call("launch_missiles", json!({}))), "unknown_op");

        host.vault.lock_current_session();
        assert_eq!(code(host.call("delete_item", json!({"item": "GitHub"}))), "vault_locked");
    }

    #[test]
    fn items_can_be_archived_deleted_listed_and_restored() {
        let mut host = Host::new();
        let id = host.full_login().id;
        let listed = |host: &mut Host, state: &str| {
            host.vault.grant_cli_interactive_window(600, false);
            let reply = host.call("item_list", json!({"state": state})).ok().unwrap();
            assert_eq!(reply["state"], state);
            reply["items"].as_array().unwrap().clone()
        };
        let moved = |host: &mut Host, op: &str, state: &str| {
            let (prompt, reply) = host.ask(op, json!({"item": "GitHub"}), |_, _| true);
            assert_eq!(prompt["targetItems"][0], "GitHub");
            assert_eq!(prompt["changes"], json!([]));
            let item = reply.unwrap_or_else(|e| panic!("{op}: {} {:?}", e.code, e.detail))["item"].take();
            assert_eq!((item["id"].as_str(), item["state"].as_str()), (Some(id.as_str()), Some(state)), "{op}");
            for other in ["active", "archived", "deleted"] {
                assert_eq!(listed(host, other).len(), usize::from(other == state), "{op}: {other}");
            }
            item
        };
        moved(&mut host, "archive_item", "archived");
        moved(&mut host, "restore_item", "active");
        moved(&mut host, "archive_item", "archived");
        let item = moved(&mut host, "delete_item", "deleted");
        assert_eq!(item["daysLeft"], 30);
        assert!(item["deletedAtMs"].is_u64());
        moved(&mut host, "restore_item", "active");
        let restored = host.item(&id);
        assert!(restored.password == "SYNTHETIC-OLD" && restored.passkeys.len() == 1 && restored.sections.len() == 1);

        // An item in another vault than the named one is not found, which is not a question of permission.
        let (icon, color) = (crate::models::VaultIcon::User, crate::models::VaultColor::Indigo);
        host.vault.create_vault("Other", icon, color, "", false).unwrap();
        for name in ["GitHub", id.as_str()] {
            assert_eq!(code(host.call("item_get", json!({"item": name, "vault": "Other"}))), "item_not_found");
        }

        // A name that is not where the command looks says where it is.
        let why = |host: &mut Host, op: &str| {
            let error = host.call(op, json!({"item": "GitHub", "set": {"title": "x"}})).err().unwrap();
            assert_eq!(error.code, "item_not_found");
            error.detail.unwrap()
        };
        assert_eq!(why(&mut host, "restore_item"), "'GitHub' is neither archived nor deleted");
        host.vault.archive_item(&id).unwrap();
        let hint = format!("To bring it back: kfold item restore {id}");
        assert_eq!(why(&mut host, "update_item"), format!("'GitHub' is archived. {hint}"));
        assert_eq!(why(&mut host, "item_get"), format!("'GitHub' is archived. {hint}"));

        // The same name twice is never guessed, whatever state the two items are in.
        let input = json!({"title": "GitHub", "itemKind": "server", "devMeta": {"host": "git.example"}});
        host.vault.save_item(serde_json::from_value(input).unwrap()).unwrap();
        let error = host.call("delete_item", json!({"item": "GitHub"})).err().unwrap();
        assert_eq!(error.code, "ambiguous_reference");
        let states: BTreeSet<&str> = error.candidates.iter().filter_map(|c| c["state"].as_str()).collect();
        assert_eq!(states, ["active", "archived"].into());
    }

    #[test]
    fn a_deleted_item_whose_vault_is_gone_returns_to_a_vault_in_scope() {
        let mut host = Host::new();
        let gone = host.vault.create_vault("Gone", crate::models::VaultIcon::User, crate::models::VaultColor::Indigo, "", false)
            .unwrap().id;
        let input = json!({"title": "GitHub", "vaultId": gone, "domains": ["github.com"]});
        let id = host.vault.save_item(serde_json::from_value(input).unwrap()).unwrap().id;
        host.vault.delete_item(&id).unwrap();
        let snap = host.vault.snapshot().unwrap();
        let home = snap.vaults.iter().find(|v| v.is_default).unwrap().clone();
        host.vault.delete_vault(&gone, crate::models::VaultDeleteStrategy::DeleteItems).unwrap();

        let lease = |vaults: &[&String]| {
            let vaults = Some(vaults.iter().map(ToString::to_string).collect());
            let caps = ["list".to_string(), "write".to_string()].into();
            host.vault.create_cli_lease("bot".into(), vaults, None, caps, BTreeSet::new(), 3600).unwrap().0
        };
        let (narrow, wide) = (lease(&[&gone]), lease(&[&gone, &home.id]));
        assert_eq!(code(host.call("restore_item", json!({"item": id, "sessionToken": narrow}))), "scope_denied");
        let (prompt, reply) = host.ask("restore_item", json!({"item": id, "sessionToken": wide}), |_, _| true);
        assert_eq!(prompt["targetVaults"], json!([home.name]));
        assert_eq!(reply.ok().unwrap()["item"]["vaultId"], json!(home.id));
    }

    #[cfg(unix)]
    #[test]
    fn an_interrupted_command_takes_its_prompt_along() {
        let mut host = Host::new();
        let id = host.full_login().id;
        let (kfold, mut desktop) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(desktop.is_connected());
        let request = json!({"item": id});
        let started = Instant::now();
        let reply = thread::scope(|scope| {
            let vault = &host.vault;
            scope.spawn(move || {
                while vault.cli_status().unwrap()["pending"].is_null() {
                    thread::sleep(Duration::from_millis(5));
                }
                drop(kfold);
            });
            dispatch_cli_rpc(vault, &request, "1", "delete_item", &mut host.session, &mut desktop, None)
        });
        assert_eq!(code(reply), "approval_denied");
        assert!(started.elapsed() < Duration::from_secs(20) && !desktop.is_connected());
        assert_eq!(host.last_audit().2, "cancelled");
        // This one is gone before it can be told to wait.
        let reply = dispatch_cli_rpc(&host.vault, &request, "1", "archive_item", &mut host.session, &mut desktop, None);
        assert_eq!((code(reply).as_str(), host.vault.cli_status().unwrap()["pending"].is_null()), ("approval_denied", true));
        assert_eq!(host.last_audit().2, "cancelled");
        assert_eq!(host.vault.cli_status().unwrap()["auditLog"][0]["operation"], "archive_item");
        // Neither the old prompt nor a pause after a refusal is in the way of the next command.
        assert!(host.ask("delete_item", json!({"item": id}), |_, _| true).1.is_ok());
    }

    #[test]
    fn a_new_item_goes_to_the_vault_shown_for_approval() {
        let mut host = Host::new();
        let vault = |name: &str| {
            let (icon, color) = (crate::models::VaultIcon::User, crate::models::VaultColor::Indigo);
            host.vault.create_vault(name, icon, color, "", false).unwrap().id
        };
        let (work, gone) = (vault("Work"), vault("Gone"));
        let lease = |id: &String| {
            let vaults = Some([id.clone()].into());
            host.vault.create_cli_lease("bot".into(), vaults, None, ["write".to_string()].into(), BTreeSet::new(), 3600)
                .unwrap().0
        };
        let (in_work, in_gone) = (lease(&work), lease(&gone));
        host.vault.delete_vault(&gone, crate::models::VaultDeleteStrategy::DeleteItems).unwrap();

        for (site, (vault, token, expected)) in [
            (None, Some(&in_work), "Work"), (Some("work"), None, "Work"), (None, None, "个人"), (Some("Missing"), None, ""),
            (None, Some(&in_gone), ""),
        ].into_iter().enumerate() {
            let site = format!("site{site}.example");
            let (prompt, reply) = host.ask("save_item", json!({
                "sessionToken": token, "vault": vault,
                "title": "New", "itemKind": "login", "domains": [site], "username": "alice",
            }), |_, _| true);
            assert_eq!(prompt["targetItems"], json!(["New"]));
            let rows = prompt["changes"].as_array().unwrap().iter().map(|row| [text(row, "field"), text(row, "after")]);
            assert_eq!(rows.collect::<Vec<_>>(), [["domains", site.as_str()], ["title", "New"], ["username", "alice"]]);
            if expected.is_empty() {
                assert!(["vault_not_found", "scope_denied"].contains(&code(reply).as_str()));
            } else {
                assert_eq!(prompt["targetVaults"], json!([expected]));
                assert_eq!(reply.ok().unwrap()["item"]["vaultName"], expected);
            }
        }
        assert_eq!(host.vault.snapshot().unwrap().items.len(), 3);
    }

    #[test]
    fn a_new_item_is_saved_as_it_was_shown_or_not_at_all() {
        let mut host = Host::new();
        // Refused at once, whatever the vault holds.
        for refused in [
            json!({"title": "x".repeat(2000)}), json!({"username": "a\nb"}), json!({"devMeta": {"host": "evil.example"}}),
            json!({"domains": ["not a site"]}), json!({"itemKind": "server", "devMeta": {"jumpHost": "evil.example"}}),
        ] {
            let mut request = json!({"title": "New", "itemKind": "login"});
            request.as_object_mut().unwrap().extend(refused.as_object().unwrap().clone());
            assert_eq!(code(host.call("save_item", request)), "invalid_request");
        }

        let new = json!({
            "itemKind": "login", "title": "New", "domains": [], "domain": "https://github.com@one.example/",
            "password": "SYNTHETIC", "notes": "SYNTHETIC",
        });
        let (prompt, reply) = host.ask("save_item", new, |_, _| true);
        assert_eq!(prompt["changes"], json!([
            {"field": "domains", "before": "", "after": "one.example", "secret": false, "cleared": false},
            {"field": "title", "before": "", "after": "New", "secret": false, "cleared": false},
            {"field": "password", "before": "", "after": "", "secret": true, "cleared": false},
            {"field": "notes", "before": "", "after": "", "secret": true, "cleared": false},
        ]));
        let id = reply.ok().unwrap()["item"]["id"].as_str().unwrap().to_string();
        assert_eq!(host.item(&id).domains, ["one.example"]);

        let new = json!({"itemKind": "login", "title": "Two", "domain": "ignored.example", "domains": ["two.example"]});
        let (prompt, reply) = host.ask("save_item", new, |_, _| true);
        assert_eq!(prompt["changes"][0]["after"], "two.example");
        let id = reply.ok().unwrap()["item"]["id"].as_str().unwrap().to_string();
        assert_eq!(host.item(&id).domains, ["two.example"]);
    }

    #[test]
    fn a_prompt_shows_what_is_granted_and_nothing_else() {
        let mut host = Host::new();
        let id = host.full_login().id;
        let asked = json!({"allow": [" READ ", "list", "everything\n\n\n"], "ttlSec": 9_999_999, "name": " bot "});
        let (prompt, reply) = host.ask("create_session", asked.clone(), |_, _| true);
        let reply = reply.ok().unwrap();
        assert_eq!(prompt["proposedCapabilities"], json!(["list", "read"]));
        assert_eq!((&prompt["proposedSessionName"], &prompt["proposedTtlSecs"]), (&json!("bot"), &json!(86_400)));
        assert_eq!((&reply["name"], &reply["capabilities"]), (&prompt["proposedSessionName"], &prompt["proposedCapabilities"]));
        let (prompt, _) = host.ask("create_session", json!({}), |_, _| true);
        assert_eq!((&prompt["proposedCapabilities"], &prompt["proposedTtlSecs"]), (&json!(["list", "run"]), &json!(1800)));

        // Other commands cannot fill the prompt with it, nor with a command that they do not run.
        let mut edit = asked;
        edit["item"] = json!(id);
        edit["set"] = json!({"username": "bob"});
        edit["command"] = json!("git push");
        edit["clientContext"] = json!({"command": "git push"});
        for (op, purpose, shown) in [
            ("update_item", "run", json!(null)), ("resolve_refs", "read", json!(null)), ("resolve_refs", "run", json!("git push")),
        ] {
            edit["purpose"] = json!(purpose);
            let (prompt, _) = host.ask(op, edit.clone(), |_, _| true);
            assert_eq!((&prompt["proposedCapabilities"], &prompt["proposedTtlSecs"]), (&json!([]), &json!(null)));
            assert_eq!((&prompt["proposedSessionName"], &prompt["commandPreview"]), (&json!(null), &shown), "{op} {purpose}");
        }
    }

    #[test]
    fn notes_are_shown_only_with_reveal_and_approval() {
        let mut host = Host::new();
        let agent = host.lease(&["list"]);
        let kinds = ["login", "apiCredential", "server", "database", "secureNote"];
        for (kind, note) in kinds.map(|kind| (kind, "SYNTHETIC-NOTE")).into_iter().chain([("login", "")]) {
            let input = json!({
                "title": kind, "itemKind": kind, "username": "ops", "password": "SYNTHETIC", "notes": note,
                "devMeta": {"host": "box.example"},
            });
            let id = host.vault.save_item(serde_json::from_value(input).unwrap()).unwrap().id;
            // Listing is all that this agent may do, and nobody is asked.
            let item = host.call("item_get", json!({"item": id, "sessionToken": agent})).ok().unwrap();
            assert_eq!(item["notes"], if note.is_empty() { "" } else { "[REDACTED]" }, "{kind}");
            assert!(!item.to_string().contains("SYNTHETIC-NOTE"), "{kind}: {item}");
            let more = host.call("item_get", json!({"item": id, "sessionToken": agent, "reveal": true}));
            assert_eq!(code(more), "scope_denied", "{kind}");
            // Nor does the list tell it. The detail has all that the list tells.
            let list = host.call("item_list", json!({"sessionToken": agent})).ok().unwrap();
            assert!(!list.to_string().contains("SYNTHETIC-NOTE"), "{kind}: {list}");
            let listed = list["items"].as_array().unwrap().iter().find(|listed| listed["id"] == item["id"]).unwrap();
            for (key, value) in listed.as_object().unwrap() {
                assert_eq!(&item[key], value, "{kind} {key}");
            }

            let (prompt, reply) = host.ask("item_get", json!({"item": id, "reveal": true}), |_, _| true);
            assert!(!prompt.to_string().contains("SYNTHETIC-NOTE"), "{kind}: {prompt}");
            assert_eq!(reply.ok().unwrap()["notes"], note, "{kind}");
        }
        // What stands for it is not saved over it, as by a script that adds a line to what it read.
        let editor = host.lease(&["list", "write"]);
        let read = host.call("item_get", json!({"item": "server", "sessionToken": editor})).ok().unwrap();
        for field in ["notes", "password"] {
            let set = json!({field: format!("{}\nmore", read[field].as_str().unwrap())});
            let edit = json!({"item": "server", "set": set, "sessionToken": editor});
            assert_eq!(code(host.call("update_item", edit)), "invalid_request", "{field}");
        }
        // A window for other requests does not cover it.
        host.ask("vault_list", json!({}), |vault, prompt| {
            vault.decide_cli_approval(prompt["id"].as_str().unwrap(), true, Some(PASSWORD), true, None, false).is_ok()
        });
        host.call("vault_list", json!({})).ok().unwrap();
        let (_, reply) = host.ask("item_get", json!({"item": "secureNote", "reveal": true}), |_, _| false);
        assert_eq!(code(reply), "approval_denied");
    }

    #[test]
    fn a_password_in_an_address_is_a_secret() {
        let mut host = Host::new();
        let input = json!({
            "title": "API", "itemKind": "apiCredential", "password": "SYNTHETIC",
            "devMeta": {"endpoint": "https://alice:HUNTER2@api.example/v1"},
            "sections": [{"id": "", "name": "", "fields": [
                {"id": "", "type": "url", "label": "Console", "value": "https://alice:HUNTER2@console.example"},
                {"id": "", "type": "url", "label": "Docs", "value": "https://docs.example/@alice"},
            ]}],
        });
        let id = host.vault.save_item(serde_json::from_value(input).unwrap()).unwrap().id;
        let (prompt, reply) = host.ask("item_get", json!({"item": id}), |_, _| true);
        let item = reply.ok().unwrap();
        assert!(!prompt.to_string().contains("HUNTER2") && !item.to_string().contains("HUNTER2"), "{item}");
        assert_eq!(item["devMeta"]["endpoint"], "[REDACTED]");
        let fields = item["sections"].as_array().unwrap().iter().flat_map(|s| s["fields"].as_array().unwrap());
        assert_eq!(fields.map(|f| f["value"].as_str().unwrap()).collect::<Vec<_>>(), ["[REDACTED]", "https://docs.example/@alice"]);
        let (_, reply) = host.ask("item_get", json!({"item": id, "reveal": true}), |_, _| true);
        assert_eq!(reply.ok().unwrap()["devMeta"]["endpoint"], "https://alice:HUNTER2@api.example/v1");
        // The command line used to accept such a host for a new item.
        let input = json!({"title": "Box", "itemKind": "server", "devMeta": {"host": "root:HUNTER2@box.example"}});
        let server = host.vault.save_item(serde_json::from_value(input).unwrap()).unwrap().id;
        let (prompt, reply) = host.ask("item_get", json!({"item": server}), |_, _| true);
        let item = reply.ok().unwrap();
        assert_eq!((&item["devMeta"]["host"], &item["subtitle"]), (&json!("[REDACTED]"), &json!("box.example")));
        assert!(!prompt.to_string().contains("HUNTER2") && !item.to_string().contains("HUNTER2"), "{item}");

        let new = json!({"item": id, "set": {"endpoint": "https://api.example/v1"}});
        let (prompt, reply) = host.ask("update_item", new, |_, _| false);
        assert_eq!(prompt["changes"][0]["before"], "https://…@api.example/v1");
        assert!(!prompt.to_string().contains("HUNTER2") && !host.last_audit().1.contains("HUNTER2"));
        assert_eq!(code(reply), "approval_denied");
    }

    #[test]
    fn versions_that_conflict_are_settled_in_the_app() {
        let mut host = Host::new();
        let id = host.full_login().id;
        let versions = |host: &Host| host.vault.snapshot().unwrap().conflicts.first().map_or(0, |c| c.branches.len());
        // A version from another device arrives while the prompt is open.
        let (prompt, reply) = host.ask("delete_item", json!({"item": id}), |vault, _| {
            vault.trigger_concurrent_conflict_demo().unwrap();
            true
        });
        assert_eq!((prompt["tier"].as_str(), code(reply).as_str()), (Some("L3"), "item_changed"));
        assert_eq!(versions(&host), 2);
        for op in ["archive_item", "delete_item"] {
            let (prompt, reply) = host.ask(op, json!({"item": id}), |_, _| true);
            assert_eq!((prompt["tier"].as_str(), code(reply).as_str()), (Some("L0"), "desktop_only"), "{op}");
        }
        // An edit continues the version it shows. The other one stays for the user to choose.
        let (_, reply) = host.ask("update_item", json!({"item": id, "set": {"username": "bob"}}), |_, _| true);
        assert!(reply.is_ok());
        assert_eq!((versions(&host), host.item(&id).username.as_str()), (2, "bob"));

        host.vault.archive_item(&id).unwrap();
        host.vault.unarchive_item(&id).unwrap();
        assert_eq!(versions(&host), 0);
        assert!(host.ask("archive_item", json!({"item": id}), |_, _| true).1.is_ok());
    }

    #[test]
    fn an_edit_leaves_the_spaces_around_other_text_alone() {
        let mut host = Host::new();
        let id = host.full_login().id;
        let mut stored = host.item(&id);
        (stored.title, stored.username, stored.notes) = (" GitHub ".into(), " alice ".into(), "\n  one\n".into());
        host.vault.store_as_is(stored.clone());
        let (_, reply) = host.ask("update_item", json!({"item": id, "set": {"password": "SYNTHETIC-NEW"}}), |_, _| true);
        assert_eq!(reply.ok().unwrap()["changed"], json!(["password"]));
        let after = host.item(&id);
        assert_eq!([&after.title, &after.username, &after.notes], [&stored.title, &stored.username, &stored.notes]);
        assert_eq!(after.password, "SYNTHETIC-NEW");
        // It is still the same account.
        let login = |user: &str| json!({"itemKind": "login", "title": "Again", "domains": ["github.com"], "username": user});
        assert_eq!(code(host.ask("save_item", login("alice"), |_, _| true).1), "save_failed");
        host.ask("save_item", login("carol"), |_, _| true).1.ok().unwrap();
        let renamed = json!({"item": "Again", "set": {"username": "alice"}});
        assert_eq!(code(host.ask("update_item", renamed, |_, _| true).1), "save_failed");
        // Text that the edit does name is saved as the app saves it.
        host.ask("update_item", json!({"item": id, "set": {"username": " bob "}}), |_, _| true).1.ok().unwrap();
        assert_eq!(host.item(&id).username, "bob");
    }

    #[test]
    fn locking_the_app_withdraws_the_prompt() {
        let mut host = Host::new();
        let id = host.full_login().id;
        let (_, reply) = host.ask("delete_item", json!({"item": id}), |vault, _| {
            vault.lock_current_session();
            false
        });
        assert_eq!(code(reply), "approval_denied");
        assert_eq!(host.last_audit(), ("CLI".into(), "GitHub, alice".into(), "cancelled".into()));
        // Nobody refused, so there is no pause before the next prompt.
        assert!(host.ask("item_list", json!({}), |_, _| true).1.is_ok());
    }

    #[test]
    fn a_prompt_names_what_the_request_gives_as_an_id() {
        let mut host = Host::new();
        let item = host.full_login();
        let (id, vault) = (item.id.as_str(), item.vault_id.as_str());
        let by_id = format!("kfold://{vault}/{id}/password");
        for (op, params, shown) in [
            ("item_get", json!({"item": id, "reveal": true}), "GitHub · alice"),
            ("item_get", json!({"item": "github", "vault": vault, "reveal": true}), "GitHub"),
            ("totp", json!({"item": id, "vault": "个人"}), "GitHub · alice"),
            ("resolve_refs", json!({"purpose": "read", "refs": [by_id]}), "GitHub · alice · password"),
            ("resolve_refs", json!({"purpose": "read", "refs": ["kfold://个人/GitHub/password"]}), "GitHub · password"),
            ("resolve_refs", json!({"purpose": "run", "itemEnvs": [{"item": id}]}), "GitHub · alice"),
            ("create_session", json!({"vaults": [vault], "items": [id]}), "GitHub · alice"),
            // Nothing would change, so this asks for no more than a list does.
            ("update_item", json!({"item": id, "set": {"username": "alice"}}), "GitHub · alice"),
        ] {
            let (prompt, reply) = host.ask(op, params, |_, _| true);
            assert!(reply.is_ok(), "{op}: {}", code(reply));
            assert_eq!((&prompt["targetVaults"], &prompt["targetItems"]), (&json!(["个人"]), &json!([shown])), "{op}");
        }

        // A list names the vaults that it covers.
        let (icon, color) = (crate::models::VaultIcon::User, crate::models::VaultColor::Indigo);
        host.vault.create_vault("Other", icon, color, "", false).unwrap();
        for (named, shown) in [(json!(null), json!(["个人", "Other"])), (json!("other"), json!(["Other"]))] {
            let (prompt, _) = host.ask("item_list", json!({"vault": named}), |_, _| true);
            assert_eq!((&prompt["targetVaults"], &prompt["targetItems"]), (&shown, &json!([])));
        }

        // What cannot be looked up is shown as typed.
        let (prompt, reply) = host.ask("item_get", json!({"item": "Missing", "vault": "Work"}), |_, _| true);
        assert_eq!((&prompt["targetVaults"], &prompt["targetItems"]), (&json!(["Work"]), &json!(["Missing"])));
        assert_eq!(code(reply), "vault_not_found");
        host.vault.lock_current_session();
        let (prompt, reply) = host.ask("item_get", json!({"item": id, "reveal": true}), |_, _| true);
        assert_eq!((&prompt["targetVaults"], &prompt["targetItems"]), (&json!([]), &json!([id])));
        assert_eq!(reply.ok().unwrap()["title"], "GitHub");
    }

    #[test]
    fn printed_references_lead_back_to_the_field() {
        for name in ["A/B 100%", "{{tpl}} #1", "say \"hi\" \\ $HOME `id` !", "个人 GitHub"] {
            let segment = ref_segment(name);
            assert!(!segment.contains(['/', '#', '"', '$', '`', '{', '}', '!']), "{segment}");
            let parsed = CliSecretRef::parse(&format!("kfold://{segment}/{segment}/{segment}/{segment}")).unwrap();
            assert_eq!([&parsed.vault, &parsed.item, &parsed.field], [name; 3]);
            assert_eq!(parsed.section.as_deref(), Some(name));
        }
        assert_eq!(ref_segment("Prod DB (eu-1)"), "Prod DB (eu-1)");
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
