//! Admin control plane (`/admin/api/*`). Every handler except login requires a session, and every
//! change also requires its CSRF token.
//!
//! The console can add or repair data (restore) but offers no way to delete, clear or overwrite
//! intact ciphertext.

use super::*;

use crate::security::random_hex;
use crate::settings::{is_valid_public_url, parse_port, parse_quota_bytes, update_env_file, write_private};
use crate::status::{DiskSpace, disk_space};
use crate::archive::{IntegrityReport, export_offline, restore_live, scrub_ciphertext_integrity};
use crate::console::AdminSession;
use crate::nas_backup::{self, Plan};
use crate::security::ct_eq_32;

const EXPORT_TTL_SECS: u64 = 10 * 60;
const DISK_CACHE_SECS: u64 = 60;
const MIN_ADMIN_PASSWORD_CHARS: usize = 12;
const MAX_ADMIN_PASSWORD_CHARS: usize = 128;

/// Set by the release workflow, together with `KEYFOLD_BUILD_NUMBER`. The console only looks for
/// newer releases in a build that has a number.
const VERSION: &str = match option_env!("KEYFOLD_VERSION") {
    Some(version) => version,
    None => concat!(env!("CARGO_PKG_VERSION"), "-dev"),
};
/// Which DSM package this is. Empty when it runs without Package Center.
const PACKAGE: &str = match option_env!("KEYFOLD_SPK_VERSION") {
    Some(_) if cfg!(target_arch = "aarch64") => "armv8",
    Some(_) => "x86_64",
    None => "",
};

/// A finished archive waiting for the browser. Its file is already unlinked, so the disk space
/// returns when this is dropped, even after a crash.
#[derive(Debug)]
pub(super) struct PendingExport {
    id: String,
    file: File,
    len: u64,
    created_at_unix: u64,
}

fn ok_json(body: String) -> HttpResponse {
    HttpResponse::json(200, "OK", body)
}

fn fail(status: u16, reason: &'static str, code: &str) -> HttpResponse {
    HttpResponse::json(status, reason, format!(r#"{{"error":"{}"}}"#, json_escape(code)))
}

fn bad_request(code: &str) -> HttpResponse {
    fail(400, "Bad Request", code)
}

fn io_failure(err: &io::Error, fallback: &str) -> HttpResponse {
    match err.kind() {
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => fail(507, "Insufficient Storage", "disk_full"),
        _ => fail(500, "Internal Server Error", fallback),
    }
}

fn audit_admin(state: &StoreState, req: &HttpRequest, action: &str, status: u16, detail: &str) {
    state.audit.record(&req.client_ip.to_string(), &req.method, action, status, "admin", detail);
}

pub(super) fn is_configured(state: &StoreState) -> bool {
    state.admin_secret_sha256.lock().is_ok_and(|secret| secret.is_some())
}

pub(super) fn refuse_plane(req: &HttpRequest, state: &StoreState, role: ListenerRole) -> Option<HttpResponse> {
    if role == ListenerRole::SyncOnly {
        return Some(fail(403, "Forbidden", "admin_plane_disabled_on_sync_port"));
    }
    if state.config.admin_loopback_only && !req.client_ip.is_loopback() {
        return Some(fail(403, "Forbidden", "admin_loopback_only"));
    }
    if !is_configured(state) {
        return Some(fail(403, "Forbidden", "admin_not_configured"));
    }
    None
}

fn authorize(req: &HttpRequest, state: &StoreState) -> Result<AdminSession, HttpResponse> {
    let cookie = req.headers.get("cookie").map(String::as_str);
    let csrf = req.headers.get("x-keyfold-csrf").map(String::as_str);
    state
        .sessions
        .validate(cookie, csrf, req.method != "GET")
        .ok_or_else(|| fail(401, "Unauthorized", "admin_session_required"))
}

/// Shared by login and password changes, so guesses through either count towards one limit.
fn check_password(req: &HttpRequest, state: &StoreState, action: &str, provided: &str) -> Result<(), HttpResponse> {
    if state.rate_limiter.is_auth_blocked(req.client_ip) {
        return Err(fail(429, "Too Many Requests", "rate_limited"));
    }
    let expected = state.admin_secret_sha256.lock().ok().and_then(|s| *s);
    let digest = sha256_bytes(provided.as_bytes());
    if provided.is_empty() || !expected.is_some_and(|e| ct_eq_32(&digest, &e)) {
        state.rate_limiter.record_auth_failure(req.client_ip);
        audit_admin(state, req, action, 401, "invalid_secret");
        return Err(fail(403, "Forbidden", "invalid_admin_secret"));
    }
    state.rate_limiter.clear_auth_failures(req.client_ip);
    Ok(())
}

pub(super) fn route(req: &HttpRequest, path: &str, query: Option<&str>, state: &Arc<StoreState>) -> HttpResponse {
    if req.method == "POST" && path == "/admin/api/login" {
        return login(req, state);
    }
    let session = match authorize(req, state) {
        Ok(session) => session,
        Err(resp) => return resp,
    };

    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).skip(2).collect();
    match (req.method.as_str(), segments.as_slice()) {
        ("GET", ["session"]) => ok_json(format!(
            r#"{{"authenticated":true,"csrf_token":"{}"}}"#,
            json_escape(&session.csrf_token)
        )),
        ("POST", ["logout"]) => {
            state.sessions.revoke(req.headers.get("cookie").map(String::as_str));
            ok_json(r#"{"ok":true}"#.to_string()).with_header(
                "Set-Cookie",
                "kf_admin_sid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0".to_string(),
            )
        }
        ("GET", ["overview"]) => overview(state),
        ("GET", ["devices"]) => list_devices(state),
        ("POST", ["devices", "issue"]) => issue_device(req, state),
        ("POST", ["devices", "reject-all"]) => {
            let count = state.devices.reject_all_pending();
            audit_admin(state, req, path, 200, &format!("rejected={count}"));
            ok_json(format!(r#"{{"rejected":{count}}}"#))
        }
        ("POST", ["devices", id, "rename"]) => {
            let name = parse_flat_json_object(&req.body).and_then(|mut m| m.remove("name")).unwrap_or_default();
            if security::sanitize_label(&name, 64).is_empty() {
                return bad_request("invalid_device_name");
            }
            device_change(req, state, path, "renamed", state.devices.rename(id, &name))
        }
        ("POST", ["devices", id, "token"]) => match state.devices.replace_token(id) {
            Ok(token) => {
                audit_admin(state, req, path, 200, "token_replaced");
                ok_json(format!(r#"{{"token":"{}"}}"#, json_escape(&token)))
            }
            Err("not_found") => fail(404, "Not Found", "not_found"),
            Err(code) => fail(500, "Internal Server Error", code),
        },
        ("POST", ["devices", id, "approve"]) => {
            device_change(req, state, path, "approved", state.devices.approve(id))
        }
        ("POST", ["devices", id, "reject"]) => {
            device_change(req, state, path, "rejected", state.devices.reject_pending(id))
        }
        ("POST", ["devices", id, "revoke"]) => {
            device_change(req, state, path, "hub_access_revoked", state.devices.revoke(id))
        }
        ("POST", ["devices", id, "forget"]) => {
            device_change(req, state, path, "record_removed", state.devices.forget_revoked(id))
        }
        ("POST", ["verify"]) => ok_json(run_scrub(state, "admin", &req.client_ip.to_string()).to_json()),
        ("GET", ["audit"]) => {
            let entries: Vec<String> = state.audit.recent().iter().map(audit::AuditEntry::to_json).collect();
            ok_json(format!(r#"{{"entries":[{}]}}"#, entries.join(",")))
        }
        ("GET", ["audit.log"]) => HttpResponse::binary(200, "OK", state.audit.full_log()).with_header(
            "Content-Disposition",
            "attachment; filename=\"keyfold-sync-audit.tsv\"".to_string(),
        ),
        ("POST", ["backup"]) => prepare_backup(req, state),
        ("GET", ["backup.tar"]) => download_backup(req, query, state),
        ("GET", ["backups"]) => list_nas_backups(state),
        ("POST", ["backups"]) => match run_nas_backup(state, "admin", &req.client_ip.to_string()) {
            Ok(()) => ok_json(r#"{"ok":true}"#.to_string()),
            Err(code) => fail(409, "Conflict", &code),
        },
        ("POST", ["backups", name, "restore"]) => restore_nas_backup(req, name, state),
        ("POST", ["backup-plan"]) => change_backup_plan(req, state),
        ("POST", ["alert-test"]) => match state.config.hook.as_deref() {
            Some(hook) if alerts::run_hook(hook, &["notify", "test"]) => {
                audit_admin(state, req, "/admin/api/alert", 200, "test");
                ok_json(r#"{"ok":true}"#.to_string())
            }
            Some(_) => {
                audit_admin(state, req, "/admin/api/alert", 502, "test");
                fail(502, "Bad Gateway", "alert_failed")
            }
            None => fail(404, "Not Found", "not_found"),
        },
        ("POST", ["settings"]) => change_settings(req, state),
        ("POST", ["password"]) => change_password(req, state),
        _ => fail(404, "Not Found", "not_found"),
    }
}

fn device_change(req: &HttpRequest, state: &StoreState, path: &str, detail: &str, changed: bool) -> HttpResponse {
    audit_admin(state, req, path, if changed { 200 } else { 404 }, if changed { detail } else { "not_found" });
    if changed {
        ok_json(r#"{"ok":true}"#.to_string())
    } else {
        fail(404, "Not Found", "not_found")
    }
}

fn login(req: &HttpRequest, state: &StoreState) -> HttpResponse {
    let provided = parse_flat_json_object(&req.body).and_then(|mut m| m.remove("secret")).unwrap_or_default();
    if let Err(mut resp) = check_password(req, state, "/admin/api/login", &provided) {
        if resp.status == 403 {
            (resp.status, resp.reason) = (401, "Unauthorized");
        }
        return resp;
    }
    let Some((sid, csrf)) = state.sessions.create() else {
        return HttpResponse::empty(500, "Internal Server Error");
    };
    audit_admin(state, req, "/admin/api/login", 200, "session_started");
    ok_json(format!(r#"{{"ok":true,"csrf_token":"{}"}}"#, json_escape(&csrf))).with_header(
        "Set-Cookie",
        format!("kf_admin_sid={sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age=14400"),
    )
}

// MARK: - Overview

fn json_or_null<T: std::fmt::Display>(value: Option<T>) -> String {
    value.map_or_else(|| "null".to_string(), |v| v.to_string())
}

pub(super) fn cached_disk_space(state: &StoreState) -> Option<DiskSpace> {
    let now = now_unix_secs();
    let mut cache = state.disk_cache.lock().ok()?;
    if let Some((at, space)) = *cache
        && now.saturating_sub(at) < DISK_CACHE_SECS
    {
        return Some(space);
    }
    let space = disk_space(&state.config.data_dir)?;
    *cache = Some((now, space));
    Some(space)
}

struct SpaceUsage {
    objects: usize,
    bytes: u64,
    last_write_unix: u64,
}

fn space_usage(dir: &Path) -> SpaceUsage {
    let mut usage = SpaceUsage { objects: 0, bytes: 0, last_write_unix: 0 };
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_file() {
            continue;
        }
        usage.bytes = usage.bytes.saturating_add(meta.len());
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "kfobj")
            && path.file_stem().and_then(|s| s.to_str()).is_some_and(is_valid_object_id)
        {
            usage.objects += 1;
            let modified = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs());
            usage.last_write_unix = usage.last_write_unix.max(modified);
        }
    }
    usage
}

fn overview(state: &StoreState) -> HttpResponse {
    let mut names: Vec<String> = fs::read_dir(state.config.data_dir.join("spaces"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(String::from))
        .filter(|n| is_valid_space_id(n))
        .collect();
    names.sort();

    let (mut total_objects, mut total_bytes) = (0usize, 0u64);
    let spaces: Vec<String> = names
        .iter()
        .map(|sp| {
            let usage = space_usage(&space_objects_dir(&state.config.data_dir, sp));
            total_objects += usage.objects;
            total_bytes = total_bytes.saturating_add(usage.bytes);
            format!(
                r#"{{"space_id":"{}","object_count":{},"bytes":{},"last_write_unix":{},"has_root_wrap":{}}}"#,
                json_escape(sp),
                usage.objects,
                usage.bytes,
                usage.last_write_unix,
                space_root_wrap_path(&state.config.data_dir, sp).exists()
            )
        })
        .collect();

    let sync_addr = state.sync_listener.lock().ok().and_then(|slot| slot.as_ref().map(|l| l.addr));
    let public_url = state.public_url.lock().map(|u| u.clone()).unwrap_or_default();
    let disk = cached_disk_space(state);
    let (active_devices, pending_devices, _) = state.devices.counts();
    ok_json(format!(
        concat!(
            r#"{{"version":"{}","build":{},"package":"{}","started_at_unix":{},"now_unix":{},"total_objects":{},"total_bytes":{},"#,
            r#""max_space_bytes":{},"active_devices":{},"pending_devices":{},"last_backup_unix":{},"#,
            r#""last_scrub":{},"disk_free_bytes":{},"disk_total_bytes":{},"sync_addr":"{}","admin_port":{},"#,
            r#""public_url":"{}","nas_backup":{},"alerts":{},"settings_editable":{},"address_editable":{},"password_editable":{},"spaces":[{}]}}"#
        ),
        json_escape(VERSION),
        option_env!("KEYFOLD_BUILD_NUMBER").and_then(|build| build.parse::<u32>().ok()).unwrap_or(0),
        PACKAGE,
        state.started_at_unix,
        now_unix_secs(),
        total_objects,
        total_bytes,
        state.max_space_bytes.load(Ordering::Relaxed),
        active_devices,
        pending_devices,
        json_or_null(state.console_state.last_backup_unix()),
        json_or_null(state.console_state.last_scrub().map(|r| r.to_json())),
        json_or_null(disk.map(|d| d.free_bytes)),
        json_or_null(disk.map(|d| d.total_bytes)),
        sync_addr.map_or_else(String::new, |a| a.to_string()),
        json_or_null(state.admin_addr.map(|a| a.port())),
        json_escape(&public_url),
        nas_backup_json(state),
        alerts::json(state),
        settings_editable(state),
        !state.config.fixed_address,
        state.config.admin_secret_file.is_some(),
        spaces.join(",")
    ))
}

// MARK: - Devices

fn list_devices(state: &StoreState) -> HttpResponse {
    let devices: Vec<String> = state.devices.list().iter().map(devices::DeviceRecord::to_public_json).collect();
    ok_json(format!(r#"{{"devices":[{}]}}"#, devices.join(",")))
}

fn issue_device(req: &HttpRequest, state: &StoreState) -> HttpResponse {
    let Some(map) = parse_flat_json_object(&req.body) else {
        return bad_request("invalid_json");
    };
    let name = map.get("name").map(String::as_str).unwrap_or("");
    let scope = map.get("space_scope").map(String::as_str).unwrap_or("*");
    match state.devices.issue_active_device(name, scope, "dsm-admin-issued", &req.client_ip.to_string()) {
        Ok((rec, raw_token)) => {
            audit_admin(
                state,
                req,
                "/admin/api/devices/issue",
                201,
                &format!("issued={} scope={}", rec.id, short_id(&rec.space_scope)),
            );
            HttpResponse::json(
                201,
                "Created",
                format!(r#"{{"device":{},"token":"{}"}}"#, rec.to_public_json(), json_escape(&raw_token)),
            )
        }
        Err(code) => bad_request(code),
    }
}

// MARK: - Disk check, backup and restore

pub(super) fn run_scrub(state: &StoreState, actor: &str, client_ip: &str) -> IntegrityReport {
    // A poisoned lock means a writer panicked. Reading is still the right thing to do.
    let guard = state.write_lock.lock();
    let report = scrub_ciphertext_integrity(&state.config.data_dir);
    drop(guard);
    state.console_state.record_scrub(&report);
    state.audit.record(
        client_ip,
        "POST",
        "/admin/api/verify",
        200,
        actor,
        &format!("healthy={} objects={}", report.is_healthy(), report.objects_checked),
    );
    report
}

pub(super) fn drop_stale_export(state: &StoreState) {
    if let Ok(mut slot) = state.pending_export.lock()
        && slot.as_ref().is_some_and(|p| now_unix_secs().saturating_sub(p.created_at_unix) >= EXPORT_TTL_SECS)
    {
        *slot = None;
    }
}

/// Builds and checks the whole archive before the download starts, so an error is shown in the
/// console instead of leaving a truncated file.
fn prepare_backup(req: &HttpRequest, state: &StoreState) -> HttpResponse {
    let Ok(_transfer) = state.transfer_lock.try_lock() else {
        return fail(409, "Conflict", "transfer_busy");
    };
    if let Ok(mut slot) = state.pending_export.lock() {
        *slot = None;
    }
    let Ok(id) = random_hex::<16>() else {
        return HttpResponse::empty(500, "Internal Server Error");
    };
    let path = state.config.data_dir.join(format!("{}{id}", archive::EXPORT_PREFIX));
    let built = (|| {
        {
            let _snapshot = state.write_lock.lock().map_err(|_| io::Error::other("lock_poisoned"))?;
            export_offline(&state.config.data_dir, &path)?;
        }
        let file = File::open(&path)?;
        let len = file.metadata()?.len();
        Ok::<_, io::Error>((file, len))
    })();
    let _ = fs::remove_file(&path);
    match built {
        Ok((file, len)) => {
            audit_admin(state, req, "/admin/api/backup", 200, &format!("bytes={len}"));
            if let Ok(mut slot) = state.pending_export.lock() {
                *slot = Some(PendingExport { id: id.clone(), file, len, created_at_unix: now_unix_secs() });
            }
            ok_json(format!(r#"{{"id":"{id}","bytes":{len}}}"#))
        }
        Err(err) => {
            let resp = match err.kind() {
                // Damaged content, or a key package or folder that is not there.
                io::ErrorKind::InvalidData | io::ErrorKind::NotFound => fail(409, "Conflict", "backup_incomplete"),
                _ => io_failure(&err, "backup_export_failed"),
            };
            audit_admin(state, req, "/admin/api/backup", resp.status, "failed");
            resp
        }
    }
}

fn download_backup(req: &HttpRequest, query: Option<&str>, state: &StoreState) -> HttpResponse {
    let wanted = query.and_then(|q| q.strip_prefix("id=")).unwrap_or("");
    let taken = state.pending_export.lock().ok().and_then(|mut slot| slot.take_if(|p| p.id == wanted));
    let Some(export) = taken else {
        return fail(404, "Not Found", "backup_expired");
    };
    audit_admin(state, req, "/admin/api/backup.tar", 200, &format!("bytes={}", export.len));
    let mut resp = HttpResponse::empty(200, "OK").with_header(
        "Content-Disposition",
        "attachment; filename=\"keyfold-blind-ciphertext-backup.tar\"".to_string(),
    );
    resp.content_type = "application/x-tar";
    resp.backup = Some((export.file, export.len));
    resp
}

pub(super) fn backup_plan(state: &StoreState) -> Plan {
    let off = Plan { every_days: 0, ..Plan::default() };
    if state.config.backup_folder.is_none() {
        return off;
    }
    state.backup_plan.lock().map_or(off, |plan| *plan)
}

/// Saves a copy in the shared folder. The result is remembered, so a failure at night is visible
/// in the console the next day.
pub(super) fn run_nas_backup(state: &StoreState, actor: &str, client_ip: &str) -> Result<(), String> {
    let folder = state.config.backup_folder.as_deref().ok_or("backup_folder_missing")?;
    let _transfer = state.transfer_lock.try_lock().map_err(|_| "transfer_busy")?;
    let last = state.console_state.nas_backup();
    let run = {
        let _snapshot = state.write_lock.lock().map_err(|_| "backup_export_failed")?;
        nas_backup::run(&state.config.data_dir, folder, backup_plan(state).keep, &last, now_unix_secs())
    };
    state.console_state.record_nas_backup(run.clone());
    let (status, detail) = match &run.error {
        Some(code) => (500, code.clone()),
        None if run.file.is_empty() => (200, "nothing_to_back_up".to_string()),
        None if run.file == last.file => (200, "unchanged".to_string()),
        None => (200, run.file.clone()),
    };
    state.audit.record(client_ip, "POST", "/admin/api/backups", status, actor, &detail);
    run.error.map_or(Ok(()), Err)
}

fn list_nas_backups(state: &StoreState) -> HttpResponse {
    let files: Vec<String> = state
        .config
        .backup_folder
        .as_deref()
        .map(nas_backup::list)
        .unwrap_or_default()
        .iter()
        .map(|b| format!(r#"{{"name":"{}","bytes":{},"created_unix":{}}}"#, b.name, b.bytes, b.created_unix))
        .collect();
    ok_json(format!(r#"{{"files":[{}]}}"#, files.join(",")))
}

fn restore_nas_backup(req: &HttpRequest, name: &str, state: &StoreState) -> HttpResponse {
    let Some(file) = state.config.backup_folder.as_deref().and_then(|dir| nas_backup::find(dir, name)) else {
        return fail(404, "Not Found", "not_found");
    };
    let Ok(_transfer) = state.transfer_lock.try_lock() else {
        return fail(409, "Conflict", "transfer_busy");
    };
    restore_result(req, state, restore_live(&file, &state.config.data_dir, &state.write_lock))
}

fn change_backup_plan(req: &HttpRequest, state: &StoreState) -> HttpResponse {
    let (Some(env_file), Some(_)) = (state.config.env_file.as_deref(), &state.config.backup_folder) else {
        return fail(409, "Conflict", "settings_managed_externally");
    };
    let Some(map) = parse_flat_json_object(&req.body) else {
        return bad_request("invalid_json");
    };
    let value = |key: &str| map.get(key).map(|v| v.trim()).unwrap_or("");
    let Some(plan) = Plan::parse(value("every_days"), value("keep")) else {
        return bad_request("invalid_backup_plan");
    };
    let saved = update_env_file(
        env_file,
        &[
            ("KEYFOLD_BACKUP_EVERY_DAYS", plan.every_days.to_string()),
            ("KEYFOLD_BACKUP_KEEP", plan.keep.to_string()),
        ],
    );
    if let Err(err) = saved {
        return io_failure(&err, "settings_not_saved");
    }
    if let Ok(mut current) = state.backup_plan.lock() {
        *current = plan;
    }
    let detail = format!("every_days={} keep={}", plan.every_days, plan.keep);
    audit_admin(state, req, "/admin/api/backup-plan", 200, &detail);
    ok_json(r#"{"ok":true}"#.to_string())
}

fn nas_backup_json(state: &StoreState) -> String {
    let Some(folder) = state.config.backup_folder.as_deref() else {
        return "null".to_string();
    };
    let (plan, last) = (backup_plan(state), state.console_state.nas_backup());
    format!(
        r#"{{"folder":"{}","every_days":{},"keep":{},"editable":{},"last_run_unix":{},"last_ok_unix":{},"error":{}}}"#,
        json_escape(&folder.file_name().unwrap_or_default().to_string_lossy()),
        plan.every_days,
        plan.keep,
        state.config.env_file.is_some(),
        last.at_unix,
        last.ok_unix,
        json_or_null(last.error.map(|e| format!("\"{}\"", json_escape(&e))))
    )
}

/// Adds spaces that this NAS does not have and repairs damaged ones. Healthy ones stay untouched.
pub(super) fn handle_restore(
    req: &HttpRequest,
    len: u64,
    body: &mut impl Read,
    state: &StoreState,
) -> HttpResponse {
    if let Err(resp) = authorize(req, state) {
        return resp;
    }
    let Ok(_transfer) = state.transfer_lock.try_lock() else {
        return fail(409, "Conflict", "transfer_busy");
    };
    if len == 0 || len > MAX_RESTORE_BYTES {
        return fail(413, "Payload Too Large", "payload_too_large");
    }
    // The archive and its unpacked copy exist side by side for a moment.
    if disk_space(&state.config.data_dir).is_some_and(|d| d.free_bytes / 2 < len) {
        return fail(507, "Insufficient Storage", "disk_full");
    }
    let Ok(id) = random_hex::<16>() else {
        return HttpResponse::empty(500, "Internal Server Error");
    };
    let upload = state.config.data_dir.join(format!("{}{id}", archive::UPLOAD_PREFIX));
    let result = (|| {
        let mut file = archive::private_file(&upload)?;
        if io::copy(&mut body.take(len), &mut file)? != len {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        drop(file);
        restore_live(&upload, &state.config.data_dir, &state.write_lock)
    })();
    let _ = fs::remove_file(&upload);
    restore_result(req, state, result)
}

fn restore_result(req: &HttpRequest, state: &StoreState, result: io::Result<archive::RestoreOutcome>) -> HttpResponse {
    match result {
        Ok(outcome) => {
            audit_admin(
                state,
                req,
                "/admin/api/restore",
                200,
                &format!(
                    "restored={} repaired={} incomplete={} skipped={}",
                    outcome.restored.len(),
                    outcome.repaired.len(),
                    outcome.incomplete.len(),
                    outcome.skipped.len()
                ),
            );
            if !outcome.repaired.is_empty() || !outcome.incomplete.is_empty() {
                run_scrub(state, "admin", &req.client_ip.to_string());
            }
            let list = |ids: &[String]| ids.iter().map(|id| format!("\"{id}\"")).collect::<Vec<_>>().join(",");
            ok_json(format!(
                r#"{{"restored":[{}],"repaired":[{}],"incomplete":[{}],"skipped":[{}]}}"#,
                list(&outcome.restored),
                list(&outcome.repaired),
                list(&outcome.incomplete),
                list(&outcome.skipped)
            ))
        }
        Err(err) => {
            let resp = match err.kind() {
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => bad_request("backup_file_invalid"),
                _ => io_failure(&err, "restore_failed"),
            };
            audit_admin(state, req, "/admin/api/restore", resp.status, "failed");
            resp
        }
    }
}

// MARK: - Settings

/// Without a separate admin port, moving the sync port would cut off the console itself.
fn settings_editable(state: &StoreState) -> bool {
    state.config.env_file.is_some() && (state.admin_addr.is_some() || state.config.fixed_address)
}

/// The requested sync address, or the code of the first invalid field.
fn requested_address(state: &StoreState, port: &str, listen: &str) -> Result<SocketAddr, &'static str> {
    let port = parse_port(port).ok_or("invalid_port")?;
    if state.admin_addr.is_some_and(|a| a.port() == port) {
        return Err("port_used_by_console");
    }
    let ip = match listen {
        "loopback" => IpAddr::V4(Ipv4Addr::LOCALHOST),
        "lan" => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        _ => return Err("invalid_listen"),
    };
    Ok(SocketAddr::new(ip, port))
}

fn change_settings(req: &HttpRequest, state: &Arc<StoreState>) -> HttpResponse {
    let Some(env_file) = state.config.env_file.as_deref().filter(|_| settings_editable(state)) else {
        return fail(409, "Conflict", "settings_managed_externally");
    };
    let Some(map) = parse_flat_json_object(&req.body) else {
        return bad_request("invalid_json");
    };
    let value = |key: &str| map.get(key).map(|v| v.trim()).unwrap_or("");
    let bind = if state.config.fixed_address {
        None
    } else {
        match requested_address(state, value("sync_port"), value("listen")) {
            Ok(bind) => Some(bind),
            Err(code) => return bad_request(code),
        }
    };
    let Some(quota) = parse_quota_bytes(value("quota_mib")) else {
        return bad_request("invalid_quota");
    };
    let public_url = value("public_url").trim_end_matches('/');
    if !public_url.is_empty() && !is_valid_public_url(public_url) {
        return bad_request("invalid_public_url");
    }

    let previous = state.sync_listener.lock().ok().and_then(|slot| slot.as_ref().map(|l| l.addr));
    if bind.is_some_and(|bind| rebind_sync(state, bind).is_err()) {
        audit_admin(state, req, "/admin/api/settings", 409, "port_unavailable");
        return fail(409, "Conflict", "port_unavailable");
    }
    let mut changes = vec![
        ("KEYFOLD_MAX_SPACE_BYTES", quota.to_string()),
        ("KEYFOLD_PUBLIC_URL", public_url.to_string()),
    ];
    if let Some(bind) = bind {
        changes.insert(0, ("KEYFOLD_BIND", bind.to_string()));
    }
    if let Err(err) = update_env_file(env_file, &changes) {
        // Never run with settings that a restart would silently undo.
        if let Some(previous) = previous {
            let _ = rebind_sync(state, previous);
        }
        return io_failure(&err, "settings_not_saved");
    }
    state.max_space_bytes.store(quota, Ordering::Relaxed);
    if let Ok(mut url) = state.public_url.lock() {
        *url = public_url.to_string();
    }
    let address = bind.map_or_else(String::new, |b| format!("bind={b} "));
    audit_admin(state, req, "/admin/api/settings", 200, &format!("{address}quota_bytes={quota}"));
    // DSM lists the port under its firewall rules. Failing to update that must not undo the change.
    let moved = bind.filter(|b| previous.is_some_and(|p| p.port() != b.port()));
    let firewall_updated = match (state.config.hook.as_deref(), moved) {
        (Some(hook), Some(bind)) => Some(alerts::run_hook(hook, &["port", &bind.port().to_string()])),
        _ => None,
    };
    ok_json(format!(r#"{{"ok":true,"firewall_updated":{}}}"#, json_or_null(firewall_updated)))
}

fn change_password(req: &HttpRequest, state: &StoreState) -> HttpResponse {
    const ACTION: &str = "/admin/api/password";
    let Some(file) = state.config.admin_secret_file.as_deref() else {
        return fail(409, "Conflict", "password_managed_externally");
    };
    let Some(map) = parse_flat_json_object(&req.body) else {
        return bad_request("invalid_json");
    };
    let chosen = map.get("new").map(String::as_str).unwrap_or("");
    let length = chosen.chars().count();
    if !chosen.is_empty()
        && (!(MIN_ADMIN_PASSWORD_CHARS..=MAX_ADMIN_PASSWORD_CHARS).contains(&length)
            || chosen.chars().any(|c| c.is_whitespace() || c.is_control()))
    {
        return bad_request("weak_admin_password");
    }
    if let Err(resp) = check_password(req, state, ACTION, map.get("current").map(String::as_str).unwrap_or("")) {
        return resp;
    }
    // A generated secret stays readable on the NAS as a way back in. A password that somebody
    // chose may be used elsewhere, so only its digest is stored.
    let (secret, stored) = if chosen.is_empty() {
        let Ok(hex) = random_hex::<32>() else {
            return HttpResponse::empty(500, "Internal Server Error");
        };
        let generated = format!("kfa_{hex}");
        (generated.clone(), generated)
    } else {
        (chosen.to_string(), format!("sha256:{}", sha256_hex(chosen.as_bytes())))
    };
    let Ok(mut current) = state.admin_secret_sha256.lock() else {
        return HttpResponse::empty(500, "Internal Server Error");
    };
    if let Err(err) = write_private(file, format!("{stored}\n").as_bytes()) {
        return io_failure(&err, "settings_not_saved");
    }
    *current = Some(sha256_bytes(secret.as_bytes()));
    drop(current);
    state.sessions.revoke_others(req.headers.get("cookie").map(String::as_str));
    audit_admin(state, req, ACTION, 200, "password_changed");
    if chosen.is_empty() {
        ok_json(format!(r#"{{"ok":true,"generated":"{}"}}"#, json_escape(&secret)))
    } else {
        ok_json(r#"{"ok":true}"#.to_string())
    }
}
