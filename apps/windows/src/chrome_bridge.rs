//! Per-user local IPC `KFNM1` Encrypted Bridge Server (Windows Named Pipe / Unix Domain Socket).
//!
//! Connects `keyfold-native-host.exe` (launched by Chrome/Edge/Brave) directly to the running
//! Keyfold for Windows Desktop App over an ephemeral ECDH P-256 + HKDF-SHA-256 + AES-256-GCM
//! tunnel — ZERO localhost TCP/HTTP ports exposed!

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use keyfold_native_host::MAX_NATIVE_MESSAGE_BYTES;
use keyfold_native_host::tunnel::TunnelSession;
use serde_json::{Value, json};

use crate::models::{
    DevCredentialMeta, ExtraField, ExtraFieldType, FieldSection, VaultColor, VaultIcon,
    VaultItemKind,
};
use crate::vault::{SaveItemInput, VaultController};

pub struct ChromeBridgeServerHandle {
    pub endpoint: String,
    running: Arc<AtomicBool>,
}

impl std::fmt::Debug for ChromeBridgeServerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChromeBridgeServerHandle")
            .field("endpoint", &self.endpoint)
            .finish()
    }
}

impl ChromeBridgeServerHandle {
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

impl Drop for ChromeBridgeServerHandle {
    fn drop(&mut self) {
        self.stop();
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&self.endpoint);
        }
    }
}

/// Starts the per-user encrypted IPC bridge listener:
/// - Windows: Win32 Named Pipe `\\.\pipe\keyfold-desktop-v1-<user>` with `PIPE_REJECT_REMOTE_CLIENTS`
/// - Unix: `chmod 0600` Unix domain socket `<vault_dir>/keyfold-desktop.sock`
pub fn start_chrome_bridge_server(
    vault: Arc<VaultController>,
) -> Result<ChromeBridgeServerHandle, String> {
    let endpoint = vault.ipc_endpoint().to_string();
    let running = Arc::new(AtomicBool::new(true));

    #[cfg(windows)]
    {
        start_windows_pipe_loop(endpoint.clone(), vault, Arc::clone(&running))?;
    }

    #[cfg(unix)]
    {
        start_unix_socket_loop(endpoint.clone(), vault, Arc::clone(&running))?;
    }

    Ok(ChromeBridgeServerHandle { endpoint, running })
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn start_windows_pipe_loop(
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
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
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

    // Pre-create initial instance synchronously so callers know the pipe is live immediately.
    let first_handle = create_pipe();
    if first_handle == INVALID_HANDLE_VALUE {
        return Err(format!("无法创建 Windows Named Pipe ({pipe_name})"));
    }
    // Pass raw handle address as usize across thread boundary (HANDLE is `*mut c_void`, which is !Send).
    let first_handle_addr = first_handle as usize;

    let wide_loop = wide_nul(&pipe_name);
    thread::spawn(move || {
        let mut handle: HANDLE = first_handle_addr as HANDLE;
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
                let file = unsafe { std::fs::File::from_raw_handle(handle as *mut _) };
                let v = Arc::clone(&vault);
                thread::spawn(move || {
                    let _ = serve_kfnm1_stream(file, v);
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
fn start_unix_socket_loop(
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
        .map_err(|e| format!("无法监听本地加密套接字 ({sock_path})：{e}"))?;
    let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));

    thread::spawn(move || {
        for incoming in listener.incoming() {
            if !running.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = incoming else { continue };
            let v = Arc::clone(&vault);
            thread::spawn(move || {
                let _ = serve_kfnm1_stream(stream, v);
            });
        }
        let _ = std::fs::remove_file(&sock_path);
    });
    Ok(())
}

fn serve_kfnm1_stream<S: Read + Write>(
    mut stream: S,
    vault: Arc<VaultController>,
) -> Result<(), String> {
    let mut session: Option<TunnelSession> = None;
    let mut counted = false;
    let mut connection = crate::browser_access::Connection::default();

    while let Ok(Some(raw)) = read_le_frame(&mut stream) {
        let Ok(msg) = serde_json::from_slice::<Value>(&raw) else {
            let _ = write_le_frame(&mut stream, &error_frame("malformed_json"));
            break;
        };
        let msg_type = msg.get("type").and_then(Value::as_str).unwrap_or("");
        match msg_type {
            "hello" if session.is_none() => {
                let Some(client_epk) = msg.get("client_epk_b64").and_then(Value::as_str) else {
                    let _ = write_le_frame(&mut stream, &error_frame("missing_client_epk"));
                    break;
                };
                let Some(client_nonce) = msg.get("client_nonce_b64").and_then(Value::as_str) else {
                    let _ = write_le_frame(&mut stream, &error_frame("missing_client_nonce"));
                    break;
                };
                match TunnelSession::accept_handshake(client_epk, client_nonce) {
                    Ok(hs) => {
                        let resp = json!({
                            "v": 1,
                            "type": "hello_ok",
                            "protocol": "KFNM1",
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
                    Ok(req) => {
                        let reply = dispatch_bridge_rpc(&vault, &req, sess, &mut connection);
                        let ready =
                            reply.pointer("/data/state").and_then(Value::as_str) == Some("ready");
                        if !counted && ready {
                            vault.note_chrome_bridge_connected(sess.sas_code());
                            counted = true;
                        } else if counted
                            && req.get("op").and_then(Value::as_str) == Some("connect")
                            && !ready
                        {
                            vault.note_chrome_bridge_disconnected();
                            counted = false;
                        }
                        reply
                    }
                    Err(_) => json!({ "ok": false, "error": "invalid_inner_json" }),
                };
                let Ok(reply_bytes) = serde_json::to_vec(&inner_reply) else {
                    break;
                };
                let Ok(env) = sess.seal_to_extension(&reply_bytes) else {
                    break;
                };
                let wire = json!({
                    "v": 1,
                    "type": "enc",
                    "seq": env.seq,
                    "iv_b64": env.iv_b64,
                    "ct_b64": env.ct_b64,
                });
                if write_le_frame(&mut stream, &wire).is_err() {
                    break;
                }
            }
            _ => {
                let _ = write_le_frame(&mut stream, &error_frame("unsupported_frame_type"));
                break;
            }
        }
    }

    vault.disconnect_browser(&connection);
    if counted {
        vault.note_chrome_bridge_disconnected();
    }
    Ok(())
}

fn dispatch_bridge_rpc(
    vault: &VaultController,
    req: &Value,
    session: &TunnelSession,
    connection: &mut crate::browser_access::Connection,
) -> Value {
    let req_id = req.get("id").and_then(Value::as_str).unwrap_or("");
    let op = req.get("op").and_then(Value::as_str).unwrap_or("");
    let res = if op == "connect" {
        vault.connect_browser(connection, session, req)
    } else {
        vault
            .check_browser(connection)
            .and_then(|_| dispatch_authorized(vault, req, op))
    };
    match res {
        Ok(data) => json!({ "id": req_id, "ok": true, "data": data }),
        Err(err) => json!({ "id": req_id, "ok": false, "error": err }),
    }
}

fn dispatch_authorized(vault: &VaultController, req: &Value, op: &str) -> Result<Value, String> {
    match op {
        "status" => vault.browser_status(),
        "create_vault" => {
            let name = req.get("name").and_then(Value::as_str).unwrap_or("");
            let icon = VaultIcon::from_raw(req.get("icon").and_then(Value::as_str).unwrap_or(""));
            let color = VaultColor::from_raw(req.get("color").and_then(Value::as_str).unwrap_or(""));
            let notes = req.get("notes").and_then(Value::as_str).unwrap_or("");
            let is_default = req.get("isDefault").and_then(Value::as_bool).unwrap_or(false);
            let created = vault.create_vault(name, icon, color, notes, is_default)?;
            Ok(json!({
                "created": true,
                "vault": {
                    "id": created.id,
                    "name": created.name,
                    "icon": created.icon.as_str(),
                    "color": created.color.as_str(),
                    "isDefault": created.is_default,
                    "itemCount": 0,
                }
            }))
        }
        "lock" => {
            vault.lock_current_session();
            Ok(json!({ "locked": true }))
        }
        "query_domain" => match vault.snapshot() {
            Ok(s) if !s.is_unlocked => Err("vault_locked".to_string()),
            Ok(s) => {
                let dom = req
                    .get("domain")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if !VaultController::is_valid_exact_domain(&dom) && dom != "localhost" {
                    Err("invalid_domain".to_string())
                } else {
                    let vault_meta: BTreeMap<&str, (&str, &str)> = s
                        .vaults
                        .iter()
                        .map(|v| (v.id.as_str(), (v.name.as_str(), v.color.as_str())))
                        .collect();
                    let accounts: Vec<Value> = vault
                        .accounts_for_domain(&dom)
                        .into_iter()
                        .enumerate()
                        .map(|(idx, acc)| {
                            let (vname, vcolor) = vault_meta
                                .get(acc.vault_id.as_str())
                                .copied()
                                .unwrap_or(("", "indigo"));
                            json!({
                                "id": acc.id,
                                "vaultId": acc.vault_id,
                                "vaultName": vname,
                                "vaultColor": vcolor,
                                "itemKind": "login",
                                "title": acc.title,
                                "domain": acc.primary_domain(),
                                "domains": acc.domains,
                                "username": acc.username,
                                "subtitle": acc.subtitle_text(),
                                "devMeta": {},
                                "hasTotp": acc.primary_totp_secret().is_some(),
                                "isDefault": idx == 0,
                                "updatedAtMs": acc.updated_at_ms,
                            })
                        })
                        .collect();
                    Ok(json!({ "domain": dom, "accounts": accounts }))
                }
            }
            Err(e) => Err(e),
        },
        "list_items" => match vault.snapshot() {
            Ok(s) if !s.is_unlocked => Err("vault_locked".to_string()),
            Ok(s) => {
                let query = req.get("query").and_then(Value::as_str).unwrap_or("");
                let kf_raw = req
                    .get("itemKind")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let kf = if kf_raw.is_empty() || kf_raw == "all" {
                    None
                } else {
                    Some(VaultItemKind::from_raw(Some(kf_raw)))
                };
                let vf = req
                    .get("vaultId")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|v| !v.is_empty() && *v != "all");
                let vault_meta: BTreeMap<&str, (&str, &str)> = s
                    .vaults
                    .iter()
                    .map(|v| (v.id.as_str(), (v.name.as_str(), v.color.as_str())))
                    .collect();
                let groups = vault.platform_groups_in_vault(query, false, kf, vf);
                let mut out = Vec::new();
                for g in groups {
                    for acc in g.accounts {
                        let (vname, vcolor) = vault_meta
                            .get(acc.vault_id.as_str())
                            .copied()
                            .unwrap_or(("", "indigo"));
                        out.push(json!({
                            "id": acc.id,
                            "vaultId": acc.vault_id,
                            "vaultName": vname,
                            "vaultColor": vcolor,
                            "itemKind": acc.item_kind.as_str(),
                            "title": acc.title,
                            "domain": acc.primary_domain(),
                            "domains": acc.domains,
                            "username": acc.username,
                            "subtitle": acc.subtitle_text(),
                            "hasTotp": acc.primary_totp_secret().is_some(),
                            "isDefault": false,
                            "updatedAtMs": acc.updated_at_ms,
                        }));
                    }
                }
                Ok(json!({ "items": out }))
            }
            Err(e) => Err(e),
        },
        "get_credentials" => {
            let snap = vault.snapshot()?;
            let item = snap
                .items
                .into_iter()
                .find(|i| i.id == req["itemId"])
                .ok_or("item_not_found")?;
            let item_vault = snap.vaults.iter().find(|v| v.id == item.vault_id);
            let expected = req["expectedDomain"].as_str();
            if let Some(domain) = expected
                && (domain.is_empty() || !item.matches_domain(domain))
            {
                return Err("domain_mismatch_blocked".into());
            }
            let detail = expected.is_none() && req["purpose"] == "detail";
            let otp_only = expected.is_none() && req["purpose"] == "otp";
            if expected.is_none() && !detail && !otp_only {
                return Err("missing_purpose".into());
            }
            let wants = |name: &str| {
                req["fields"]
                    .as_array()
                    .is_some_and(|fields| fields.iter().any(|f| f == name))
            };
            let mut result = if detail {
                json!({
                    "id": item.id,
                    "vaultId": item.vault_id,
                    "vaultName": item_vault.map(|v| v.name.as_str()).unwrap_or(""),
                    "vaultColor": item_vault.map(|v| v.color.as_str()).unwrap_or("indigo"),
                    "itemKind": item.item_kind.as_str(),
                    "title": item.title,
                    "domain": item.primary_domain(),
                    "domains": item.domains,
                    "notes": item.notes,
                    "devMeta": item.dev_meta.to_string_map(true),
                    "hasTotp": item.primary_totp_secret().is_some()
                })
            } else {
                json!({})
            };
            let fields = result.as_object_mut().ok_or("invalid_fields")?;
            if detail || (!otp_only && wants("username")) {
                fields.insert("username".into(), json!(item.username));
            }
            if detail || (!otp_only && wants("password")) {
                fields.insert("password".into(), json!(item.password));
            }
            if detail || otp_only || wants("totpCode") {
                let code = item
                    .primary_totp_secret()
                    .and_then(|secret| VaultController::compute_live_totp(&secret).ok());
                fields.insert("totpCode".into(), json!(code.as_ref().map(|c| &c.0)));
                if expected.is_none() {
                    fields.insert("totpRemaining".into(), json!(code.map(|c| c.2)));
                }
            }
            if fields.is_empty() {
                return Err("missing_fields".into());
            }
            if !otp_only {
                vault.mark_account_used(&item.id);
            }
            Ok(result)
        }
        "check_capture" => match vault.snapshot() {
            Ok(s) if !s.is_unlocked => Err("vault_locked".to_string()),
            Ok(_) => {
                let dom = req
                    .get("domain")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                let user = req
                    .get("username")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let pw = req.get("password").and_then(Value::as_str).unwrap_or("");
                if user.is_empty() || pw.is_empty() {
                    Ok(json!({ "action": "ignore" }))
                } else if let Some(ex) = vault
                    .accounts_for_domain(&dom)
                    .into_iter()
                    .find(|a| a.username == user)
                {
                    if ex.password == pw {
                        Ok(json!({ "action": "unchanged" }))
                    } else {
                        Ok(json!({
                            "action": "update",
                            "existingId": ex.id,
                            "title": ex.title,
                            "domain": dom,
                        }))
                    }
                } else {
                    Ok(json!({ "action": "new", "domain": dom }))
                }
            }
            Err(e) => Err(e),
        },
        "save_item" => {
            let mut dm_map = BTreeMap::new();
            if let Some(obj) = req.get("devMeta").and_then(Value::as_object) {
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        dm_map.insert(k.clone(), s.to_string());
                    }
                }
            }
            let snap = vault.snapshot()?;
            let mut req_domains: Vec<String> = req
                .get("domains")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            if req_domains.is_empty()
                && let Some(d) = req.get("domain").and_then(Value::as_str)
                && !d.trim().is_empty()
            {
                req_domains.push(d.trim().to_string());
            }
            let primary_req_dom = req_domains.first().map(String::as_str).unwrap_or("");
            if let Some(target) = req["migrationTarget"].as_str() {
                if snap.selected_profile_id.as_deref() != Some(target)
                    || !req["existingId"].is_null()
                {
                    return Err("identity_changed".into());
                }
                if snap.items.iter().any(|item| {
                    item.item_kind.as_str() == req["itemKind"]
                        && item.primary_domain() == primary_req_dom
                        && item.username == req["username"]
                        && (item.item_kind == VaultItemKind::Login || item.title == req["title"])
                }) {
                    return Err("duplicate".into());
                }
            }
            let old = req["existingId"]
                .as_str()
                .map(|id| {
                    snap.items
                        .iter()
                        .find(|i| i.id == id)
                        .ok_or("item_not_found")
                })
                .transpose()?;
            if req["capture"] == true
                && let Some(prev) = old
            {
                let cap_dom = req.get("domain").and_then(Value::as_str).unwrap_or("");
                if prev.item_kind != VaultItemKind::Login
                    || !prev.matches_domain(cap_dom)
                    || prev.username != req["username"]
                {
                    return Err("domain_mismatch_blocked".into());
                }
                req_domains = prev.domains.clone();
            }
            let mut sections = old.map(|i| i.sections.clone()).unwrap_or_default();
            if let Some(otp) = req["totpSecret"].as_str().filter(|s| !s.is_empty()) {
                if let Some(field) = sections
                    .iter_mut()
                    .flat_map(|s| &mut s.fields)
                    .find(|f| f.field_type == ExtraFieldType::Otp)
                {
                    field.value = otp.into();
                } else {
                    let id = || uuid::Uuid::new_v4().to_string();
                    sections.push(FieldSection {
                        id: id(),
                        name: String::new(),
                        fields: vec![ExtraField {
                            id: id(),
                            field_type: ExtraFieldType::Otp,
                            label: "OTP".into(),
                            value: otp.into(),
                            region: String::new(),
                            postal: String::new(),
                        }],
                    });
                }
            }
            let input = SaveItemInput {
                vault_id: req
                    .get("vaultId")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from),
                existing_id: req
                    .get("existingId")
                    .and_then(Value::as_str)
                    .map(String::from),
                item_kind: VaultItemKind::from_raw(req.get("itemKind").and_then(Value::as_str)),
                title: req
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                domain: req_domains.first().cloned().unwrap_or_default(),
                domains: Some(req_domains),
                username: req
                    .get("username")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                password: req
                    .get("password")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                totp_secret: req
                    .get("totpSecret")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                notes: req["notes"]
                    .as_str()
                    .or_else(|| old.map(|i| i.notes.as_str()))
                    .unwrap_or_default()
                    .to_string(),
                dev_meta: DevCredentialMeta::from_string_map(&dm_map),
                sections: Some(sections),
            };
            vault.save_item(input).map(|saved| {
                json!({
                    "saved": true,
                    "item": {
                        "id": saved.id,
                        "vaultId": saved.vault_id,
                        "itemKind": saved.item_kind.as_str(),
                        "title": saved.title,
                        "domain": saved.primary_domain(),
                        "domains": saved.domains,
                        "username": saved.username,
                        "subtitle": saved.subtitle_text(),
                        "hasTotp": saved.primary_totp_secret().is_some(),
                        "updatedAtMs": saved.updated_at_ms,
                    }
                })
            })
        }
        "generate_password" => {
            let mode = req.get("mode").and_then(Value::as_str).unwrap_or("random");
            let length = req.get("length").and_then(Value::as_u64).unwrap_or(22) as usize;
            let include_symbols = req
                .get("includeSymbols")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let word_count = req.get("wordCount").and_then(Value::as_u64).unwrap_or(4) as usize;
            VaultController::generate_password(mode, length, include_symbols, word_count)
                .map(|pw| json!({ "password": pw }))
        }
        _ => Err("unknown_op".to_string()),
    }
}

fn error_frame(code: &str) -> Value {
    json!({
        "v": 1,
        "type": "error",
        "error": code,
    })
}

fn read_le_frame<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, String> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(_) => {}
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
