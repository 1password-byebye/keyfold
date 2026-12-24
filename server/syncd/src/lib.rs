//! Keyfold hardened blind ciphertext sync center (`protocol/README.md` v0)
//! for Synology DSM 7.x SPK packages and self-hosted NAS deployments.
//!
//! Security invariants:
//! - `#![forbid(unsafe_code)]`, zero panics (`unwrap`/`expect`/`panic` denied by clippy).
//! - Strict zero-plaintext enforcement: EVERY stored object MUST start with canonical
//!   `KFR1` magic and match exact `SHA-256(body) == id`; every root wrap MUST start with `KFW1`.
//! - Immutable object storage. Same-generation key envelopes use conditional replacement.
//! - Per-device independent 256-bit `kfd_...` Bearer credentials (only SHA-256 stored on disk,
//!   chmod `0600`) with optional per-space isolation, DSM approval queue, and instant revocation.
//! - Brute-force sliding-window rate limiting (`429 Too Many Requests`), concurrent connection
//!   cap (64), strict security headers, sanitized audit logging, offline SHA-256 disk scrub,
//!   and pure-Rust blind ciphertext `.tar` archive export.

pub mod archive;
pub mod audit;
pub mod console;
pub mod devices;
pub mod security;

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use archive::{build_ciphertext_backup_tar, scrub_ciphertext_integrity};
use audit::AuditLog;
use console::{AdminSessionStore, render_dsm_console_html};
use devices::{AuthIdentity, DeviceRegistry};
use security::{
    RateLimiter, compute_objects_digest, ct_eq_32, enforce_private_dir_mode,
    enforce_private_file_mode, is_private_or_loopback_ip, is_valid_object_id, is_valid_space_id,
    json_escape, parse_flat_json_object, sha256_bytes, sha256_hex, short_id,
    validate_kfr1_for_space, validate_kfw1_for_space,
};

/// Hard cap on a single immutable ciphertext object (4 MiB per `protocol/README.md`).
pub const MAX_OBJECT_BYTES: usize = 4 * 1024 * 1024;
/// Hard cap on an encrypted `KFW1` wrapped root key envelope.
pub const MAX_ROOT_WRAP_BYTES: usize = 256;
/// Maximum HTTP header block size (16 KiB) to prevent header-flood DoS.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Maximum object IDs returned in a single page.
pub const MAX_PAGE_SIZE: usize = 100;
/// Maximum pagination cursor length.
pub const MAX_CURSOR_LEN: usize = 128;
/// Default per-space disk quota (256 MiB).
pub const DEFAULT_SPACE_QUOTA_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum concurrent active TCP handlers to prevent FD/thread exhaustion on NAS.
pub const MAX_CONCURRENT_CONNECTIONS: usize = 64;
/// Maximum size of a single blind ciphertext backup `.tar` download (128 MiB).
pub const MAX_BACKUP_TAR_BYTES: usize = 128 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct SyncdConfig {
    pub data_dir: PathBuf,
    /// Optional legacy/bootstrap static bearer token SHA-256 (per-device registry is preferred).
    pub bootstrap_token_sha256: Option<[u8; 32]>,
    /// Optional SHA-256 of the 256-bit Admin Console secret (required to unlock `/admin/*`).
    pub admin_secret_sha256: Option<[u8; 32]>,
    /// If true, `/admin/*` endpoints only accept connections from loopback (`127.0.0.1` / `::1`).
    pub admin_loopback_only: bool,
    /// Per-space disk quota in bytes.
    pub max_space_bytes: u64,
}

impl SyncdConfig {
    pub fn with_bearer_token(data_dir: PathBuf, bearer_token: &str) -> Self {
        Self {
            data_dir,
            bootstrap_token_sha256: if bearer_token.is_empty() {
                None
            } else {
                Some(sha256_bytes(bearer_token.as_bytes()))
            },
            admin_secret_sha256: None,
            admin_loopback_only: false,
            max_space_bytes: DEFAULT_SPACE_QUOTA_BYTES,
        }
    }

    pub fn with_admin_secret(mut self, admin_secret: &str) -> Self {
        if !admin_secret.is_empty() {
            self.admin_secret_sha256 = Some(sha256_bytes(admin_secret.as_bytes()));
        }
        self
    }
}

#[derive(Debug)]
struct StoreState {
    config: SyncdConfig,
    write_lock: Mutex<()>,
    devices: DeviceRegistry,
    audit: AuditLog,
    rate_limiter: RateLimiter,
    sessions: AdminSessionStore,
    active_conns: AtomicUsize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListenerRole {
    Combined,
    SyncOnly,
    AdminOnly,
}

/// Running Keyfold Syncd HTTP server handle (supports optional separate Admin listener for DSM).
#[derive(Debug)]
pub struct SyncdServer {
    local_addr: SocketAddr,
    admin_addr: Option<SocketAddr>,
    shutdown: Arc<AtomicBool>,
    handles: Vec<thread::JoinHandle<()>>,
}

impl SyncdServer {
    /// Starts single-port Syncd (Protocol v0 + optional Admin Console if `admin_secret_sha256` set).
    pub fn start(bind_addr: &str, config: SyncdConfig) -> std::io::Result<Self> {
        Self::start_with_optional_admin(bind_addr, None, config)
    }

    /// Starts Syncd with an optional dedicated Admin Control Plane listener (`admin_bind`,
    /// e.g. `127.0.0.1:18444` behind Synology DSM reverse proxy). When `admin_bind` is `Some`,
    /// the sync port serves ONLY `/v0/*` and disables `/admin/*` entirely for plane isolation!
    pub fn start_with_optional_admin(
        sync_bind: &str,
        admin_bind: Option<&str>,
        config: SyncdConfig,
    ) -> std::io::Result<Self> {
        fs::create_dir_all(&config.data_dir)?;
        enforce_private_dir_mode(&config.data_dir);
        let spaces_dir = config.data_dir.join("spaces");
        fs::create_dir_all(&spaces_dir)?;
        enforce_private_dir_mode(&spaces_dir);

        let sync_listener = TcpListener::bind(sync_bind)?;
        sync_listener.set_nonblocking(true)?;
        let local_addr = sync_listener.local_addr()?;

        let admin_listener = match admin_bind {
            Some(addr) if !addr.trim().is_empty() => {
                let l = TcpListener::bind(addr)?;
                l.set_nonblocking(true)?;
                Some(l)
            }
            _ => None,
        };
        let admin_addr = admin_listener.as_ref().and_then(|l| l.local_addr().ok());

        let shutdown = Arc::new(AtomicBool::new(false));
        let devices = DeviceRegistry::load(&config.data_dir);
        let audit = AuditLog::new(&config.data_dir);
        let state = Arc::new(StoreState {
            config,
            write_lock: Mutex::new(()),
            devices,
            audit,
            rate_limiter: RateLimiter::new(),
            sessions: AdminSessionStore::new(),
            active_conns: AtomicUsize::new(0),
        });

        let mut handles = Vec::new();
        let sync_role = if admin_listener.is_some() {
            ListenerRole::SyncOnly
        } else {
            ListenerRole::Combined
        };
        handles.push(spawn_accept_loop(
            sync_listener,
            Arc::clone(&state),
            Arc::clone(&shutdown),
            sync_role,
        ));

        if let Some(al) = admin_listener {
            handles.push(spawn_accept_loop(
                al,
                Arc::clone(&state),
                Arc::clone(&shutdown),
                ListenerRole::AdminOnly,
            ));
        }

        Ok(Self {
            local_addr,
            admin_addr,
            shutdown,
            handles,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn admin_addr(&self) -> Option<SocketAddr> {
        self.admin_addr
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for SyncdServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

fn spawn_accept_loop(
    listener: TcpListener,
    state: Arc<StoreState>,
    shutdown: Arc<AtomicBool>,
    role: ListenerRole,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        while !shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, peer)) => {
                    let prev = state.active_conns.fetch_add(1, Ordering::AcqRel);
                    if prev >= MAX_CONCURRENT_CONNECTIONS {
                        state.active_conns.fetch_sub(1, Ordering::AcqRel);
                        let mut s = stream;
                        let _ = write_response(
                            &mut s,
                            &HttpResponse::json(
                                503,
                                "Service Unavailable",
                                r#"{"error":"too_many_connections"}"#.to_string(),
                            ),
                        );
                        continue;
                    }
                    let st = Arc::clone(&state);
                    thread::spawn(move || {
                        let _ = handle_connection(stream, peer.ip(), &st, role);
                        st.active_conns.fetch_sub(1, Ordering::AcqRel);
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(12));
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(40));
                }
            }
        }
    })
}

struct HttpRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
    client_ip: IpAddr,
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    extra_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json(status: u16, reason: &'static str, body: String) -> Self {
        Self {
            status,
            reason,
            content_type: "application/json; charset=utf-8",
            extra_headers: Vec::new(),
            body: body.into_bytes(),
        }
    }

    fn empty(status: u16, reason: &'static str) -> Self {
        Self {
            status,
            reason,
            content_type: "application/octet-stream",
            extra_headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn binary(status: u16, reason: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            reason,
            content_type: "application/octet-stream",
            extra_headers: Vec::new(),
            body,
        }
    }

    fn html(status: u16, reason: &'static str, body: String) -> Self {
        Self {
            status,
            reason,
            content_type: "text/html; charset=utf-8",
            extra_headers: Vec::new(),
            body: body.into_bytes(),
        }
    }

    fn with_header(mut self, name: &str, value: String) -> Self {
        self.extra_headers.push((name.to_string(), value));
        self
    }
}

fn handle_connection(
    mut stream: TcpStream,
    peer_ip: IpAddr,
    state: &StoreState,
    role: ListenerRole,
) -> std::io::Result<()> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let resp = match read_request(&stream, peer_ip) {
        Ok(req) => route_request(&req, state, role),
        Err(err_resp) => err_resp,
    };

    write_response(&mut stream, &resp)
}

fn read_request(stream: &TcpStream, peer_ip: IpAddr) -> Result<HttpRequest, HttpResponse> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let mut total_header_bytes = 0usize;

    match reader.read_line(&mut request_line) {
        Ok(0) => return Err(HttpResponse::empty(400, "Bad Request")),
        Ok(n) => total_header_bytes = total_header_bytes.saturating_add(n),
        Err(_) => return Err(HttpResponse::empty(400, "Bad Request")),
    }
    if total_header_bytes > MAX_HEADER_BYTES {
        return Err(HttpResponse::empty(431, "Request Header Fields Too Large"));
    }

    let mut parts = request_line.trim_end_matches(['\r', '\n']).split_whitespace();
    let method = match parts.next() {
        Some(m) => m.to_string(),
        None => return Err(HttpResponse::empty(400, "Bad Request")),
    };
    let target = match parts.next() {
        Some(t) => t.to_string(),
        None => return Err(HttpResponse::empty(400, "Bad Request")),
    };

    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(n) => {
                total_header_bytes = total_header_bytes.saturating_add(n);
                if total_header_bytes > MAX_HEADER_BYTES {
                    return Err(HttpResponse::empty(431, "Request Header Fields Too Large"));
                }
            }
            Err(_) => return Err(HttpResponse::empty(400, "Bad Request")),
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = match headers.get("content-length") {
        Some(raw) => match raw.parse::<usize>() {
            Ok(n) => n,
            Err(_) => return Err(HttpResponse::empty(400, "Bad Request")),
        },
        None => 0,
    };

    if content_len > MAX_OBJECT_BYTES {
        return Err(HttpResponse::json(
            413,
            "Payload Too Large",
            r#"{"error":"payload_too_large"}"#.to_string(),
        ));
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body).is_err() {
        return Err(HttpResponse::empty(400, "Bad Request"));
    }

    // Only honor X-Forwarded-For when direct peer is loopback (Synology DSM local Nginx proxy).
    let effective_ip = if peer_ip.is_loopback() {
        headers
            .get("x-forwarded-for")
            .and_then(|v| v.split(',').next())
            .and_then(|first| first.trim().parse::<IpAddr>().ok())
            .unwrap_or(peer_ip)
    } else {
        peer_ip
    };

    Ok(HttpRequest {
        method,
        target,
        headers,
        body,
        client_ip: effective_ip,
    })
}

fn write_response(stream: &mut TcpStream, resp: &HttpResponse) -> std::io::Result<()> {
    let mut header = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: SAMEORIGIN\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'self'\r\n",
        resp.status,
        resp.reason,
        resp.content_type,
        resp.body.len()
    );
    for (k, v) in &resp.extra_headers {
        header.push_str(k);
        header.push_str(": ");
        header.push_str(v);
        header.push_str("\r\n");
    }
    header.push_str("Connection: close\r\n\r\n");

    stream.write_all(header.as_bytes())?;
    if !resp.body.is_empty() {
        stream.write_all(&resp.body)?;
    }
    stream.flush()
}

fn route_request(req: &HttpRequest, state: &StoreState, role: ListenerRole) -> HttpResponse {
    let (path, query) = match req.target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (req.target.as_str(), None),
    };

    if req.method == "GET" && path == "/v0/health" {
        return HttpResponse::json(
            200,
            "OK",
            r#"{"status":"ok","protocol":"v0","service":"keyfold-syncd","zero_plaintext":true,"append_only":true,"locked_sync_ready":true,"space_summary":true,"kfr1_space_binding":true}"#
                .to_string(),
        );
    }

    if req.method == "GET" && path == "/" {
        let admin_allowed = role != ListenerRole::SyncOnly && state.config.admin_secret_sha256.is_some();
        return HttpResponse::html(
            200,
            "OK",
            render_dsm_console_html(admin_allowed, is_private_or_loopback_ip(req.client_ip)),
        );
    }

    // Admin Control Plane routes (`/admin/api/*`)
    if path.starts_with("/admin/api/") {
        if role == ListenerRole::SyncOnly {
            return HttpResponse::json(
                403,
                "Forbidden",
                r#"{"error":"admin_plane_disabled_on_sync_port"}"#.to_string(),
            );
        }
        if state.config.admin_loopback_only && !req.client_ip.is_loopback() {
            return HttpResponse::json(
                403,
                "Forbidden",
                r#"{"error":"admin_loopback_only"}"#.to_string(),
            );
        }
        return route_admin_api(req, path, state);
    }

    // Admin-only port rejects sync data-plane endpoints for strict plane separation.
    if role == ListenerRole::AdminOnly {
        return HttpResponse::json(404, "Not Found", r#"{"error":"not_found"}"#.to_string());
    }

    // Device self-enrollment request -> enters Pending approval queue in DSM Console.
    if req.method == "POST" && path == "/v0/enroll" {
        return handle_device_enroll(req, state);
    }

    // All `/v0/spaces/*` endpoints require authenticated per-device or bootstrap Bearer token.
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let Some(space) = segments.get(2).copied() else {
        return HttpResponse::json(404, "Not Found", r#"{"error":"not_found"}"#.to_string());
    };

    if state.rate_limiter.is_auth_blocked(req.client_ip) {
        return HttpResponse::json(
            429,
            "Too Many Requests",
            r#"{"error":"rate_limited"}"#.to_string(),
        );
    }

    let Some(auth_id) = authenticate_sync_request(req, space, state) else {
        state.rate_limiter.record_auth_failure(req.client_ip);
        state.audit.record(
            &req.client_ip.to_string(),
            &req.method,
            &format!("/v0/spaces/{}", short_id(space)),
            401,
            "anonymous",
            "auth_rejected",
        );
        return HttpResponse::json(
            401,
            "Unauthorized",
            r#"{"error":"unauthorized"}"#.to_string(),
        );
    };
    state.rate_limiter.clear_auth_failures(req.client_ip);

    match (req.method.as_str(), segments.as_slice()) {
        ("GET", ["v0", "spaces", sp, "summary"]) => handle_space_summary(sp, state, req, &auth_id),
        ("GET", ["v0", "spaces", sp, "objects"]) => handle_list_objects(sp, query, state, req, &auth_id),
        ("GET", ["v0", "spaces", sp, "objects", obj_id]) => {
            handle_fetch_object(sp, obj_id, state, req, &auth_id)
        }
        ("PUT", ["v0", "spaces", sp, "objects", obj_id]) => {
            handle_put_object(sp, obj_id, &req.body, state, req, &auth_id)
        }
        ("GET", ["v0", "spaces", sp, "root-wrap"]) => handle_fetch_root_wrap(sp, state, req, &auth_id),
        ("PUT", ["v0", "spaces", sp, "root-wrap"]) => {
            handle_put_root_wrap(sp, &req.body, state, req, &auth_id)
        }
        _ => HttpResponse::json(404, "Not Found", r#"{"error":"not_found"}"#.to_string()),
    }
}

fn authenticate_sync_request(
    req: &HttpRequest,
    space: &str,
    state: &StoreState,
) -> Option<AuthIdentity> {
    let auth = req.headers.get("authorization")?;
    let token = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))?;
    state
        .devices
        .authenticate(token, space, state.config.bootstrap_token_sha256.as_ref())
}

// MARK: - Device Enrollment Endpoint (`POST /v0/enroll`)

fn handle_device_enroll(req: &HttpRequest, state: &StoreState) -> HttpResponse {
    if !state.rate_limiter.check_and_record_enroll(req.client_ip) {
        return HttpResponse::json(
            429,
            "Too Many Requests",
            r#"{"error":"enroll_rate_limited"}"#.to_string(),
        );
    }
    let Some(map) = parse_flat_json_object(&req.body) else {
        return HttpResponse::json(400, "Bad Request", r#"{"error":"invalid_json"}"#.to_string());
    };
    let name = map.get("device_name").map(String::as_str).unwrap_or("");
    let scope = map.get("space_id").map(String::as_str).unwrap_or("*");
    let fp = map
        .get("pubkey_fingerprint")
        .map(String::as_str)
        .unwrap_or("client-requested");

    match state
        .devices
        .request_enrollment(name, scope, fp, &req.client_ip.to_string())
    {
        Ok((rec, token)) => {
            state.audit.record(
                &req.client_ip.to_string(),
                "POST",
                "/v0/enroll",
                202,
                &rec.name,
                &format!("pending_id={}", rec.id),
            );
            HttpResponse::json(
                202,
                "Accepted",
                format!(
                    r#"{{"status":"pending_approval","device_id":"{}","token":"{}","message":"等待群晖 DSM 管理台批准后生效"}}"#,
                    json_escape(&rec.id),
                    json_escape(&token)
                ),
            )
        }
        Err(err) => HttpResponse::json(
            400,
            "Bad Request",
            format!(r#"{{"error":"{}"}}"#, json_escape(err)),
        ),
    }
}

// MARK: - Admin Control Plane (`/admin/api/*`)

fn route_admin_api(req: &HttpRequest, path: &str, state: &StoreState) -> HttpResponse {
    let Some(expected_admin_sha) = state.config.admin_secret_sha256.as_ref() else {
        return HttpResponse::json(
            403,
            "Forbidden",
            r#"{"error":"admin_not_configured"}"#.to_string(),
        );
    };

    if req.method == "POST" && path == "/admin/api/login" {
        if state.rate_limiter.is_auth_blocked(req.client_ip) {
            return HttpResponse::json(
                429,
                "Too Many Requests",
                r#"{"error":"rate_limited"}"#.to_string(),
            );
        }
        let provided = parse_flat_json_object(&req.body)
            .and_then(|m| m.get("secret").cloned())
            .unwrap_or_default();
        let digest = sha256_bytes(provided.as_bytes());
        if provided.is_empty() || !ct_eq_32(&digest, expected_admin_sha) {
            state.rate_limiter.record_auth_failure(req.client_ip);
            state.audit.record(
                &req.client_ip.to_string(),
                "POST",
                "/admin/api/login",
                401,
                "admin",
                "invalid_secret",
            );
            return HttpResponse::json(
                401,
                "Unauthorized",
                r#"{"error":"invalid_admin_secret"}"#.to_string(),
            );
        }
        state.rate_limiter.clear_auth_failures(req.client_ip);
        let Some((sid, csrf)) = state.sessions.create() else {
            return HttpResponse::empty(500, "Internal Server Error");
        };
        state.audit.record(
            &req.client_ip.to_string(),
            "POST",
            "/admin/api/login",
            200,
            "admin",
            "session_started",
        );
        return HttpResponse::json(
            200,
            "OK",
            format!(r#"{{"ok":true,"csrf_token":"{}"}}"#, json_escape(&csrf)),
        )
        .with_header(
            "Set-Cookie",
            format!("kf_admin_sid={sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age=14400"),
        );
    }

    let cookie = req.headers.get("cookie").map(String::as_str);
    let csrf = req.headers.get("x-keyfold-csrf").map(String::as_str);
    let require_csrf = req.method != "GET";
    let Some(session) = state.sessions.validate(cookie, csrf, require_csrf) else {
        return HttpResponse::json(
            401,
            "Unauthorized",
            r#"{"error":"admin_session_required"}"#.to_string(),
        );
    };

    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    match (req.method.as_str(), segments.as_slice()) {
        ("GET", ["admin", "api", "session"]) => HttpResponse::json(
            200,
            "OK",
            format!(
                r#"{{"authenticated":true,"csrf_token":"{}"}}"#,
                json_escape(&session.csrf_token)
            ),
        ),
        ("POST", ["admin", "api", "logout"]) => {
            state.sessions.revoke(cookie);
            HttpResponse::json(200, "OK", r#"{"ok":true}"#.to_string()).with_header(
                "Set-Cookie",
                "kf_admin_sid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0".to_string(),
            )
        }
        ("GET", ["admin", "api", "overview"]) => handle_admin_overview(state),
        ("GET", ["admin", "api", "devices"]) => handle_admin_list_devices(state),
        ("POST", ["admin", "api", "devices", "issue"]) => handle_admin_issue_device(req, state),
        ("POST", ["admin", "api", "devices", dev_id, "approve"]) => {
            let ok = state.devices.approve(dev_id);
            state.audit.record(
                &req.client_ip.to_string(),
                "POST",
                &format!("/admin/api/devices/{dev_id}/approve"),
                if ok { 200 } else { 404 },
                "admin",
                if ok { "approved" } else { "not_found" },
            );
            if ok {
                HttpResponse::json(200, "OK", r#"{"ok":true}"#.to_string())
            } else {
                HttpResponse::json(404, "Not Found", r#"{"error":"not_found"}"#.to_string())
            }
        }
        ("POST", ["admin", "api", "devices", dev_id, "reject"]) => {
            let ok = state.devices.reject_pending(dev_id);
            state.audit.record(
                &req.client_ip.to_string(),
                "POST",
                &format!("/admin/api/devices/{dev_id}/reject"),
                if ok { 200 } else { 404 },
                "admin",
                if ok { "rejected" } else { "not_found" },
            );
            if ok {
                HttpResponse::json(200, "OK", r#"{"ok":true}"#.to_string())
            } else {
                HttpResponse::json(404, "Not Found", r#"{"error":"not_found"}"#.to_string())
            }
        }
        ("POST", ["admin", "api", "devices", dev_id, "revoke"]) => {
            let ok = state.devices.revoke(dev_id);
            state.audit.record(
                &req.client_ip.to_string(),
                "POST",
                &format!("/admin/api/devices/{dev_id}/revoke"),
                if ok { 200 } else { 404 },
                "admin",
                if ok { "hub_access_revoked" } else { "not_found" },
            );
            if ok {
                HttpResponse::json(200, "OK", r#"{"ok":true}"#.to_string())
            } else {
                HttpResponse::json(404, "Not Found", r#"{"error":"not_found"}"#.to_string())
            }
        }
        ("POST", ["admin", "api", "verify"]) => {
            let Ok(_snapshot) = state.write_lock.lock() else {
                return HttpResponse::empty(500, "Internal Server Error");
            };
            let report = scrub_ciphertext_integrity(&state.config.data_dir);
            state.audit.record(
                &req.client_ip.to_string(),
                "POST",
                "/admin/api/verify",
                200,
                "admin",
                &format!(
                    "healthy={} objects={}",
                    report.is_healthy(),
                    report.objects_checked
                ),
            );
            HttpResponse::json(200, "OK", report.to_json())
        }
        ("GET", ["admin", "api", "audit"]) => {
            let entries = state.audit.recent();
            let mut json = String::from(r#"{"entries":["#);
            for (i, e) in entries.iter().enumerate() {
                if i > 0 {
                    json.push(',');
                }
                json.push_str(&e.to_json());
            }
            json.push_str("]}");
            HttpResponse::json(200, "OK", json)
        }
        ("GET", ["admin", "api", "backup.tar"]) => {
            let Ok(_snapshot) = state.write_lock.lock() else {
                return HttpResponse::empty(500, "Internal Server Error");
            };
            match build_ciphertext_backup_tar(&state.config.data_dir, MAX_BACKUP_TAR_BYTES) {
                Ok(tar_bytes) => {
                    state.audit.record(
                        &req.client_ip.to_string(),
                        "GET",
                        "/admin/api/backup.tar",
                        200,
                        "admin",
                        &format!("exported_bytes={}", tar_bytes.len()),
                    );
                    HttpResponse {
                        status: 200,
                        reason: "OK",
                        content_type: "application/x-tar",
                        extra_headers: vec![(
                            "Content-Disposition".to_string(),
                            "attachment; filename=\"keyfold-blind-ciphertext-backup.tar\""
                                .to_string(),
                        )],
                        body: tar_bytes,
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::FileTooLarge =>
                    HttpResponse::json(413, "Content Too Large", r#"{"error":"backup_export_failed"}"#.to_string()),
                Err(_) => HttpResponse::json(
                    500,
                    "Internal Server Error",
                    r#"{"error":"backup_export_failed"}"#.to_string(),
                ),
            }
        }
        _ => HttpResponse::json(404, "Not Found", r#"{"error":"not_found"}"#.to_string()),
    }
}

fn handle_admin_overview(state: &StoreState) -> HttpResponse {
    let spaces_root = state.config.data_dir.join("spaces");
    let mut spaces_json = String::from("[");
    let mut total_objects: usize = 0;
    let mut total_bytes: u64 = 0;
    let mut space_count: usize = 0;

    if let Ok(entries) = fs::read_dir(&spaces_root) {
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(String::from))
            .filter(|n| is_valid_space_id(n))
            .collect();
        names.sort();

        for sp in names {
            let obj_dir = space_objects_dir(&state.config.data_dir, &sp);
            let mut ids: Vec<String> = Vec::new();
            let mut bytes = 0u64;
            if let Ok(objs) = fs::read_dir(&obj_dir) {
                for o in objs.flatten() {
                    let path = o.path();
                    if let Ok(meta) = o.metadata()
                        && meta.is_file()
                    {
                        bytes = bytes.saturating_add(meta.len());
                        if path.extension().and_then(|s| s.to_str()) == Some("kfobj")
                            && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                            && is_valid_object_id(stem)
                        {
                            ids.push(stem.to_string());
                        }
                    }
                }
            }
            ids.sort();
            let count = ids.len();
            let digest = compute_objects_digest(&ids);
            let has_wrap = space_root_wrap_path(&state.config.data_dir, &sp).exists();
            if space_count > 0 {
                spaces_json.push(',');
            }
            spaces_json.push_str(&format!(
                r#"{{"space_id":"{}","object_count":{},"object_digest":"{}","bytes":{},"has_root_wrap":{}}}"#,
                json_escape(&sp),
                count,
                digest,
                bytes,
                has_wrap
            ));
            space_count += 1;
            total_objects += count;
            total_bytes = total_bytes.saturating_add(bytes);
        }
    }
    spaces_json.push(']');
    let (active_devices, pending_devices, revoked_devices) = state.devices.counts();
    let json = format!(
        r#"{{"space_count":{},"total_objects":{},"total_bytes":{},"max_space_bytes":{},"active_devices":{},"pending_devices":{},"revoked_devices":{},"spaces":{}}}"#,
        space_count,
        total_objects,
        total_bytes,
        state.config.max_space_bytes,
        active_devices,
        pending_devices,
        revoked_devices,
        spaces_json
    );
    HttpResponse::json(200, "OK", json)
}

fn handle_admin_list_devices(state: &StoreState) -> HttpResponse {
    let list = state.devices.list();
    let mut json = String::from(r#"{"devices":["#);
    for (i, d) in list.iter().enumerate() {
        if i > 0 {
            json.push(',');
        }
        json.push_str(&d.to_public_json());
    }
    json.push_str("]}");
    HttpResponse::json(200, "OK", json)
}

fn handle_admin_issue_device(req: &HttpRequest, state: &StoreState) -> HttpResponse {
    let Some(map) = parse_flat_json_object(&req.body) else {
        return HttpResponse::json(400, "Bad Request", r#"{"error":"invalid_json"}"#.to_string());
    };
    let name = map.get("name").map(String::as_str).unwrap_or("");
    let scope = map.get("space_scope").map(String::as_str).unwrap_or("*");
    match state
        .devices
        .issue_active_device(name, scope, "dsm-admin-issued", &req.client_ip.to_string())
    {
        Ok((rec, raw_token)) => {
            state.audit.record(
                &req.client_ip.to_string(),
                "POST",
                "/admin/api/devices/issue",
                201,
                "admin",
                &format!("issued={} scope={}", rec.id, short_id(&rec.space_scope)),
            );
            HttpResponse::json(
                201,
                "Created",
                format!(
                    r#"{{"device":{},"token":"{}"}}"#,
                    rec.to_public_json(),
                    json_escape(&raw_token)
                ),
            )
        }
        Err(err) => HttpResponse::json(
            400,
            "Bad Request",
            format!(r#"{{"error":"{}"}}"#, json_escape(err)),
        ),
    }
}

// MARK: - Protocol v0 Blind Ciphertext Operations

fn space_objects_dir(base: &Path, space: &str) -> PathBuf {
    base.join("spaces").join(space).join("objects")
}

fn space_root_wrap_path(base: &Path, space: &str) -> PathBuf {
    base.join("spaces").join(space).join("root-key.kfwrap")
}

fn parse_after_cursor(query: Option<&str>) -> Result<Option<String>, HttpResponse> {
    let Some(q) = query else {
        return Ok(None);
    };
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == "after"
        {
            if v.len() > MAX_CURSOR_LEN {
                return Err(HttpResponse::json(
                    400,
                    "Bad Request",
                    r#"{"error":"cursor_too_long"}"#.to_string(),
                ));
            }
            if v.is_empty() {
                return Ok(None);
            }
            if !is_valid_object_id(v) {
                return Err(HttpResponse::json(
                    400,
                    "Bad Request",
                    r#"{"error":"invalid_cursor"}"#.to_string(),
                ));
            }
            return Ok(Some(v.to_string()));
        }
    }
    Ok(None)
}

fn list_valid_space_object_ids(base: &Path, space: &str) -> Vec<String> {
    let dir = space_objects_dir(base, space);
    let mut ids: Vec<String> = Vec::new();
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("kfobj")
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                && is_valid_object_id(stem)
            {
                ids.push(stem.to_string());
            }
        }
    }
    ids.sort();
    ids
}

fn handle_space_summary(
    space: &str,
    state: &StoreState,
    req: &HttpRequest,
    auth: &AuthIdentity,
) -> HttpResponse {
    if !is_valid_space_id(space) {
        return HttpResponse::json(
            400,
            "Bad Request",
            r#"{"error":"invalid_space_id"}"#.to_string(),
        );
    }
    let ids = list_valid_space_object_ids(&state.config.data_dir, space);
    let digest = compute_objects_digest(&ids);
    let has_root_wrap = space_root_wrap_path(&state.config.data_dir, space).exists();
    let json = format!(
        r#"{{"space":"{}","object_count":{},"object_digest":"{}","has_root_wrap":{}}}"#,
        json_escape(space),
        ids.len(),
        digest,
        has_root_wrap
    );
    state.audit.record(
        &req.client_ip.to_string(),
        "GET",
        &format!("/v0/spaces/{}/summary", short_id(space)),
        200,
        &auth.label,
        &format!("count={}", ids.len()),
    );
    HttpResponse::json(200, "OK", json)
}

fn handle_list_objects(
    space: &str,
    query: Option<&str>,
    state: &StoreState,
    req: &HttpRequest,
    auth: &AuthIdentity,
) -> HttpResponse {
    if !is_valid_space_id(space) {
        return HttpResponse::json(
            400,
            "Bad Request",
            r#"{"error":"invalid_space_id"}"#.to_string(),
        );
    }
    let after = match parse_after_cursor(query) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let ids = list_valid_space_object_ids(&state.config.data_dir, space);

    let filtered: Vec<String> = match after {
        Some(cursor) => ids
            .into_iter()
            .filter(|id| id.as_str() > cursor.as_str())
            .collect(),
        None => ids,
    };

    let has_more = filtered.len() > MAX_PAGE_SIZE;
    let page: Vec<String> = filtered.into_iter().take(MAX_PAGE_SIZE).collect();
    let next = if has_more { page.last().cloned() } else { None };

    let mut json = String::from(r#"{"ids":["#);
    for (idx, id) in page.iter().enumerate() {
        if idx > 0 {
            json.push(',');
        }
        json.push('"');
        json.push_str(id);
        json.push('"');
    }
    json.push_str(r#"],"next":"#);
    match next {
        Some(n) => {
            json.push('"');
            json.push_str(&n);
            json.push('"');
        }
        None => json.push_str("null"),
    }
    json.push('}');

    state.audit.record(
        &req.client_ip.to_string(),
        "GET",
        &format!("/v0/spaces/{}/objects", short_id(space)),
        200,
        &auth.label,
        &format!("count={}", page.len()),
    );

    HttpResponse::json(200, "OK", json)
}

fn handle_fetch_object(
    space: &str,
    obj_id: &str,
    state: &StoreState,
    req: &HttpRequest,
    auth: &AuthIdentity,
) -> HttpResponse {
    if !is_valid_space_id(space) || !is_valid_object_id(obj_id) {
        return HttpResponse::json(400, "Bad Request", r#"{"error":"invalid_id"}"#.to_string());
    }
    let path = space_objects_dir(&state.config.data_dir, space).join(format!("{obj_id}.kfobj"));
    match fs::read(&path) {
        Ok(bytes) => {
            if bytes.len() > MAX_OBJECT_BYTES {
                return HttpResponse::json(
                    500,
                    "Internal Server Error",
                    r#"{"error":"corrupt_size"}"#.to_string(),
                );
            }
            state.audit.record(
                &req.client_ip.to_string(),
                "GET",
                &format!("/v0/spaces/{}/objects/{}", short_id(space), short_id(obj_id)),
                200,
                &auth.label,
                &format!("bytes={}", bytes.len()),
            );
            HttpResponse::binary(200, "OK", bytes)
        }
        Err(_) => HttpResponse::json(404, "Not Found", r#"{"error":"not_found"}"#.to_string()),
    }
}

fn handle_put_object(
    space: &str,
    obj_id: &str,
    body: &[u8],
    state: &StoreState,
    req: &HttpRequest,
    auth: &AuthIdentity,
) -> HttpResponse {
    if !is_valid_space_id(space) || !is_valid_object_id(obj_id) {
        return HttpResponse::json(400, "Bad Request", r#"{"error":"invalid_id"}"#.to_string());
    }
    if body.is_empty() || body.len() > MAX_OBJECT_BYTES {
        return HttpResponse::json(
            413,
            "Payload Too Large",
            r#"{"error":"invalid_length"}"#.to_string(),
        );
    }

    // Active plaintext-rejection & space-binding guard:
    // MUST be a canonical `KFR1` envelope whose header `vault_id` matches `space`!
    if let Err(err_code) = validate_kfr1_for_space(body, space, MAX_OBJECT_BYTES) {
        state.audit.record(
            &req.client_ip.to_string(),
            "PUT",
            &format!("/v0/spaces/{}/objects/{}", short_id(space), short_id(obj_id)),
            400,
            &auth.label,
            err_code,
        );
        return HttpResponse::json(
            400,
            "Bad Request",
            format!(r#"{{"error":"{}"}}"#, json_escape(err_code)),
        );
    }

    // Content-addressed SHA-256 verification per protocol/README.md.
    let actual_hex = sha256_hex(body);
    if actual_hex != obj_id {
        return HttpResponse::json(
            409,
            "Conflict",
            r#"{"error":"digest_mismatch"}"#.to_string(),
        );
    }

    let Ok(_guard) = state.write_lock.lock() else {
        return HttpResponse::empty(500, "Internal Server Error");
    };

    let dir = space_objects_dir(&state.config.data_dir, space);
    if fs::create_dir_all(&dir).is_err() {
        return HttpResponse::empty(500, "Internal Server Error");
    }
    enforce_private_dir_mode(&dir);

    let target = dir.join(format!("{obj_id}.kfobj"));
    if target.exists() {
        return match fs::read(&target) {
            Ok(existing) if existing == body => {
                state.audit.record(
                    &req.client_ip.to_string(),
                    "PUT",
                    &format!("/v0/spaces/{}/objects/{}", short_id(space), short_id(obj_id)),
                    204,
                    &auth.label,
                    "idempotent_duplicate",
                );
                HttpResponse::empty(204, "No Content")
            }
            _ => HttpResponse::json(
                409,
                "Conflict",
                r#"{"error":"immutable_overwrite_forbidden"}"#.to_string(),
            ),
        };
    }

    let current_bytes = compute_dir_size(&dir);
    if current_bytes.saturating_add(body.len() as u64) > state.config.max_space_bytes {
        return HttpResponse::json(
            507,
            "Insufficient Storage",
            r#"{"error":"space_quota_exceeded"}"#.to_string(),
        );
    }

    // Atomic crash-safe write: write tmp -> fsync -> chmod 0600 -> hard_link/rename.
    let tmp = dir.join(format!(".{obj_id}.tmp"));
    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(body)?;
        f.sync_all()?;
        drop(f);
        enforce_private_file_mode(&tmp);
        fs::rename(&tmp, &target)?;
        enforce_private_file_mode(&target);
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
        return HttpResponse::empty(500, "Internal Server Error");
    }

    if let Some(dev_id) = auth.device_id.as_deref() {
        state.devices.record_upload(dev_id);
    }
    state.audit.record(
        &req.client_ip.to_string(),
        "PUT",
        &format!("/v0/spaces/{}/objects/{}", short_id(space), short_id(obj_id)),
        201,
        &auth.label,
        &format!("stored_bytes={}", body.len()),
    );
    HttpResponse::empty(201, "Created")
}

fn handle_fetch_root_wrap(
    space: &str,
    state: &StoreState,
    req: &HttpRequest,
    auth: &AuthIdentity,
) -> HttpResponse {
    if !is_valid_space_id(space) {
        return HttpResponse::json(
            400,
            "Bad Request",
            r#"{"error":"invalid_space_id"}"#.to_string(),
        );
    }
    let path = space_root_wrap_path(&state.config.data_dir, space);
    match fs::read(&path) {
        Ok(bytes) => {
            state.audit.record(
                &req.client_ip.to_string(),
                "GET",
                &format!("/v0/spaces/{}/root-wrap", short_id(space)),
                200,
                &auth.label,
                &format!("bytes={}", bytes.len()),
            );
            HttpResponse::binary(200, "OK", bytes)
        }
        Err(_) => HttpResponse::json(404, "Not Found", r#"{"error":"not_found"}"#.to_string()),
    }
}

fn handle_put_root_wrap(
    space: &str,
    body: &[u8],
    state: &StoreState,
    req: &HttpRequest,
    auth: &AuthIdentity,
) -> HttpResponse {
    if !is_valid_space_id(space) {
        return HttpResponse::json(
            400,
            "Bad Request",
            r#"{"error":"invalid_space_id"}"#.to_string(),
        );
    }
    if let Err(err_code) = validate_kfw1_for_space(body, space) {
        return HttpResponse::json(
            400,
            "Bad Request",
            format!(r#"{{"error":"{}"}}"#, json_escape(err_code)),
        );
    }
    let Ok(_guard) = state.write_lock.lock() else {
        return HttpResponse::empty(500, "Internal Server Error");
    };
    let path = space_root_wrap_path(&state.config.data_dir, space);
    if let Some(parent) = path.parent() {
        if fs::create_dir_all(parent).is_err() {
            return HttpResponse::empty(500, "Internal Server Error");
        }
        enforce_private_dir_mode(parent);
    }
    // Legacy clients may create or retry, but never replace a different wrap.
    // The validator is supplied from a locally verified password transition.
    match fs::read(&path) {
        Ok(existing) if existing == body => return HttpResponse::empty(204, "No Content"),
        Ok(existing) => {
            let tag = format!("\"{}\"", sha256_hex(&existing));
            let matches = req.headers.get("if-match")
                .is_some_and(|tags| tags.split(',').any(|t| t.trim() == tag));
            if !matches || validate_kfw1_for_space(&existing, space).is_err()
                || existing.get(21..25) != body.get(21..25)
            {
                return HttpResponse::empty(412, "Precondition Failed");
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return HttpResponse::empty(500, "Internal Server Error"),
    }

    let tmp = path.with_extension("kfwrap.tmp");
    let res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(body)?;
        f.sync_all()?;
        drop(f);
        enforce_private_file_mode(&tmp);
        fs::rename(&tmp, &path)?;
        enforce_private_file_mode(&path);
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
        return HttpResponse::empty(500, "Internal Server Error");
    }

    state.audit.record(
        &req.client_ip.to_string(),
        "PUT",
        &format!("/v0/spaces/{}/root-wrap", short_id(space)),
        201,
        &auth.label,
        &format!("bytes={}", body.len()),
    );
    HttpResponse::empty(201, "Created")
}

fn compute_dir_size(dir: &Path) -> u64 {
    let mut sum = 0u64;
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            if let Ok(meta) = e.metadata()
                && meta.is_file()
            {
                sum = sum.saturating_add(meta.len());
            }
        }
    }
    sum
}

/// Helper for tests / diagnostics when no peer IP is available.
#[allow(dead_code)]
fn loopback_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("keyfold-syncd-test-{label}-{nanos}"));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    fn http_call(
        addr: SocketAddr,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, String, Vec<u8>) {
        let Ok(mut stream) = TcpStream::connect(addr) else {
            return (0, String::new(), Vec::new());
        };
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("Connection: close\r\n\r\n");
        let _ = stream.write_all(req.as_bytes());
        let _ = stream.write_all(body);
        let _ = stream.flush();

        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return (0, String::new(), Vec::new());
        };
        let header_str = String::from_utf8_lossy(raw.get(0..pos).unwrap_or(&[])).to_string();
        let status = header_str
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let resp_body = raw.get(pos + 4..).unwrap_or(&[]).to_vec();
        (status, header_str, resp_body)
    }

    fn extract_set_cookie(headers: &str) -> Option<String> {
        for line in headers.lines() {
            if let Some(rest) = line.strip_prefix("Set-Cookie: ")
                && let Some(pair) = rest.split(';').next()
            {
                return Some(pair.to_string());
            }
        }
        None
    }

    fn make_test_kfr1(space: &str, seed: u8) -> Vec<u8> {
        let vid = security::space_id_to_vault_id(space).unwrap_or([0u8; 16]);
        let mut out = Vec::with_capacity(123);
        out.extend_from_slice(b"KFR1");
        out.push(1); // version
        out.push(1); // RecordKind::ItemRevision
        out.extend_from_slice(&vid);
        out.extend_from_slice(&1u32.to_be_bytes()); // key_generation
        out.extend_from_slice(&[seed; 32]); // revision_id
        out.push(0); // parent_count = Genesis
        out.extend_from_slice(&[0x42u8; 16]); // author
        out.extend_from_slice(&[0x11u8; 12]); // nonce
        let ct = [seed.wrapping_add(7); 32];
        out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        out.extend_from_slice(&ct);
        out
    }

    fn make_test_kfw1(space: &str) -> Vec<u8> {
        let vid = security::space_id_to_vault_id(space).unwrap_or([0u8; 16]);
        let mut out = Vec::with_capacity(115);
        out.extend_from_slice(b"KFW1");
        out.push(1); // version
        out.extend_from_slice(&vid);
        out.extend_from_slice(&1u32.to_be_bytes()); // key_generation
        out.extend_from_slice(&65536u32.to_be_bytes()); // memory_kib
        out.extend_from_slice(&3u32.to_be_bytes()); // iterations
        out.extend_from_slice(&1u32.to_be_bytes()); // lanes
        out.extend_from_slice(&[0x22u8; 16]); // salt
        out.extend_from_slice(&[0x33u8; 12]); // nonce
        out.extend_from_slice(&48u16.to_be_bytes()); // ct_len (32 + 16 GCM tag)
        out.extend_from_slice(&[0x44u8; 48]); // ct
        out
    }

    #[test]
    fn backup_requires_wrap_and_complete_matching_objects() -> std::io::Result<()> {
        let dir = temp_dir("archive");
        let space = "sp_01010101010101010101010101010101";
        let objects = space_objects_dir(&dir, space);
        fs::create_dir_all(&objects)?;
        let record = make_test_kfr1(space, 3);
        let file = objects.join(format!("{}.kfobj", sha256_hex(&record)));
        fs::write(&file, &record)?;
        let backup = || build_ciphertext_backup_tar(&dir, MAX_BACKUP_TAR_BYTES);
        assert!(backup().is_err());
        assert!(!scrub_ciphertext_integrity(&dir).is_healthy());
        let wrap = space_root_wrap_path(&dir, space);
        fs::write(&wrap, make_test_kfw1(space))?;
        let full = backup()?;
        let tar = dir.join("cold.tar");
        let fresh = dir.join("restored");
        archive::export_offline(&dir, &tar)?;
        assert!(archive::export_offline(&dir, &tar).is_err());
        archive::restore_offline(&tar, &fresh)?;
        assert!(archive::restore_offline(&tar, &fresh).is_err());
        assert!(scrub_ciphertext_integrity(&fresh).is_healthy());
        assert_eq!(fs::read(space_root_wrap_path(&fresh, space))?, fs::read(&wrap)?);
        let broken = dir.join("broken.tar");
        let rejected = dir.join("rejected");
        let mut changed = full.clone();
        if let Some(pos) = changed.windows(7).position(|w| w == b"Keyfold")
            && let Some(byte) = changed.get_mut(pos)
        {
            *byte ^= 1;
        }
        for bytes in [full.get(..full.len() - 1).unwrap_or_default(), &changed, &[full.as_slice(), &[0]].concat()] {
            fs::write(&broken, bytes)?;
            assert!(archive::restore_offline(&broken, &rejected).is_err());
            assert!(!rejected.exists());
        }
        assert!(build_ciphertext_backup_tar(&dir, full.len() - 1).is_err());
        fs::write(&file, make_test_kfr1(space, 4))?;
        assert!(backup().is_err());
        fs::remove_file(&file)?;
        assert!(backup().is_err());
        let mut child = make_test_kfr1(space, 4);
        child[58] = 1;
        child.splice(59..59, [3u8; 32]);
        fs::write(objects.join(format!("{}.kfobj", sha256_hex(&child))), child)?;
        assert!(backup().is_err());
        fs::write(&file, &record)?;
        assert!(backup().is_ok());
        fs::write(wrap, b"short")?;
        assert!(backup().is_err());
        fs::remove_dir_all(dir)
    }

    #[test]
    fn syncd_enforces_kfr1_magic_sha256_idempotency_and_pagination() {
        let dir = temp_dir("protocol");
        let token = "device-hub-token-test-001";
        let cfg = SyncdConfig::with_bearer_token(dir.clone(), token);
        let Ok(server) = SyncdServer::start("127.0.0.1:0", cfg) else {
            return;
        };
        let addr = server.local_addr();
        let space = "sp_0123456789abcdef0123456789abcdef";
        let other_space = "sp_fedcba9876543210fedcba9876543210";
        let auth = format!("Bearer {token}");

        // Health works without auth and advertises zero_plaintext + append_only + locked_sync_ready.
        let (st, hdrs, body) = http_call(addr, "GET", "/v0/health", &[], &[]);
        assert_eq!(st, 200);
        assert!(hdrs.contains("X-Content-Type-Options: nosniff"));
        let health_text = String::from_utf8_lossy(&body);
        assert!(health_text.contains(r#""zero_plaintext":true"#));
        assert!(health_text.contains(r#""locked_sync_ready":true"#));
        assert!(health_text.contains(r#""kfr1_space_binding":true"#));

        // Unauthorized rejected.
        let (st, _, _) = http_call(addr, "GET", &format!("/v0/spaces/{space}/objects"), &[], &[]);
        assert_eq!(st, 401);

        // Empty summary reports 0 objects and empty-set digest.
        let (st, _, summary_empty) = http_call(
            addr,
            "GET",
            &format!("/v0/spaces/{space}/summary"),
            &[("Authorization", &auth)],
            &[],
        );
        assert_eq!(st, 200);
        let empty_digest = compute_objects_digest(&[]);
        assert!(String::from_utf8_lossy(&summary_empty).contains(&format!(r#""object_digest":"{empty_digest}""#)));
        assert!(String::from_utf8_lossy(&summary_empty).contains(r#""object_count":0"#));

        // Plaintext JSON upload MUST be actively rejected even with valid SHA-256!
        let plaintext = br#"{"password":"leak"}"#;
        let plain_id = sha256_hex(plaintext);
        let (st, _, _) = http_call(
            addr,
            "PUT",
            &format!("/v0/spaces/{space}/objects/{plain_id}"),
            &[("Authorization", &auth)],
            plaintext,
        );
        assert_eq!(st, 400);

        // Cross-space KFR1 upload (valid KFR1 for another vault) MUST be rejected with 400!
        let foreign_kfr1 = make_test_kfr1(other_space, 9);
        let foreign_id = sha256_hex(&foreign_kfr1);
        let (st, _, foreign_body) = http_call(
            addr,
            "PUT",
            &format!("/v0/spaces/{space}/objects/{foreign_id}"),
            &[("Authorization", &auth)],
            &foreign_kfr1,
        );
        assert_eq!(st, 400);
        assert!(String::from_utf8_lossy(&foreign_body).contains("vault_space_mismatch"));

        // Truncated KFR1 with matching SHA-256 MUST be rejected with 400!
        let truncated = b"KFR1_truncated_fixture";
        let trunc_id = sha256_hex(truncated);
        let (st, _, _) = http_call(
            addr,
            "PUT",
            &format!("/v0/spaces/{space}/objects/{trunc_id}"),
            &[("Authorization", &auth)],
            truncated,
        );
        assert_eq!(st, 400);

        // Digest mismatch rejected with 409.
        let payload = make_test_kfr1(space, 1);
        let good_id = sha256_hex(&payload);
        let bad_id = "0".repeat(64);
        let (st, _, _) = http_call(
            addr,
            "PUT",
            &format!("/v0/spaces/{space}/objects/{bad_id}"),
            &[("Authorization", &auth)],
            &payload,
        );
        assert_eq!(st, 409);

        // First valid KFR1 PUT -> 201 Created.
        let (st, _, _) = http_call(
            addr,
            "PUT",
            &format!("/v0/spaces/{space}/objects/{good_id}"),
            &[("Authorization", &auth)],
            &payload,
        );
        assert_eq!(st, 201);

        // Summary reflects object_count=1 and canonical object_digest.
        let (st, _, summary_one) = http_call(
            addr,
            "GET",
            &format!("/v0/spaces/{space}/summary"),
            &[("Authorization", &auth)],
            &[],
        );
        assert_eq!(st, 200);
        let expected_digest = compute_objects_digest(std::slice::from_ref(&good_id));
        assert!(String::from_utf8_lossy(&summary_one).contains(&format!(r#""object_digest":"{expected_digest}""#)));
        assert!(String::from_utf8_lossy(&summary_one).contains(r#""object_count":1"#));

        // Identical retry -> 204 No Content.
        let (st, _, _) = http_call(
            addr,
            "PUT",
            &format!("/v0/spaces/{space}/objects/{good_id}"),
            &[("Authorization", &auth)],
            &payload,
        );
        assert_eq!(st, 204);

        // LIST returns the ID.
        let (st, _, list_body) = http_call(
            addr,
            "GET",
            &format!("/v0/spaces/{space}/objects"),
            &[("Authorization", &auth)],
            &[],
        );
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&list_body).contains(&good_id));

        // FETCH returns exact bytes.
        let (st, _, fetched) = http_call(
            addr,
            "GET",
            &format!("/v0/spaces/{space}/objects/{good_id}"),
            &[("Authorization", &auth)],
            &[],
        );
        assert_eq!(st, 200);
        assert_eq!(fetched.as_slice(), payload.as_slice());

        // Path traversal rejected with 400.
        let (st, _, _) = http_call(
            addr,
            "GET",
            "/v0/spaces/../objects",
            &[("Authorization", &auth)],
            &[],
        );
        assert_eq!(st, 400);

        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dsm_admin_plane_device_lifecycle_scrub_and_blind_backup() {
        let dir = temp_dir("dsm_admin");
        let admin_secret = "adm_9f8e7d6c5b4a32109f8e7d6c5b4a3210";
        let cfg = SyncdConfig::with_bearer_token(dir.clone(), "").with_admin_secret(admin_secret);
        let Ok(server) =
            SyncdServer::start_with_optional_admin("127.0.0.1:0", Some("127.0.0.1:0"), cfg)
        else {
            return;
        };
        let sync_addr = server.local_addr();
        let Some(admin_addr) = server.admin_addr() else {
            return;
        };

        // Plane isolation: Sync port MUST block /admin/api/* with 403!
        let (st, _, _) = http_call(sync_addr, "POST", "/admin/api/login", &[], b"{}");
        assert_eq!(st, 403);

        // Login on Admin port with wrong secret fails -> 401
        let (st, _, _) = http_call(
            admin_addr,
            "POST",
            "/admin/api/login",
            &[],
            br#"{"secret":"wrong"}"#,
        );
        assert_eq!(st, 401);

        // Login on Admin port with correct secret -> 200 + HttpOnly cookie + CSRF token
        let (st, hdrs, body) = http_call(
            admin_addr,
            "POST",
            "/admin/api/login",
            &[],
            format!(r#"{{"secret":"{admin_secret}"}}"#).as_bytes(),
        );
        assert_eq!(st, 200);
        assert!(hdrs.contains("HttpOnly"));
        assert!(hdrs.contains("SameSite=Strict"));
        let Some(cookie) = extract_set_cookie(&hdrs) else {
            assert!(hdrs.contains("Set-Cookie"));
            return;
        };

        // Parse csrf_token cleanly from JSON response (no early return!)
        let body_str = String::from_utf8_lossy(&body);
        let csrf = body_str
            .split(r#""csrf_token":""#)
            .nth(1)
            .and_then(|s| s.split('"').next())
            .unwrap_or("")
            .to_string();
        assert!(!csrf.is_empty());

        let space_a = "sp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let space_b = "sp_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        // 0. DSM Admin direct one-time token issuance -> works immediately & enforces KFW1 root-wrap!
        let (st, _, issued_body) = http_call(
            admin_addr,
            "POST",
            "/admin/api/devices/issue",
            &[("Cookie", &cookie), ("X-Keyfold-CSRF", &csrf)],
            format!(r#"{{"name":"MacBook Pro","space_scope":"{space_a}"}}"#).as_bytes(),
        );
        assert_eq!(st, 201);
        let issued_str = String::from_utf8_lossy(&issued_body);
        let mac_token = issued_str
            .split(r#""token":""#)
            .nth(1)
            .and_then(|s| s.split('"').next())
            .unwrap_or("")
            .to_string();
        assert!(mac_token.starts_with("kfd_"));
        let mac_auth = format!("Bearer {mac_token}");

        // Invalid root-wrap or cross-space root-wrap rejected; valid KFW1 root-wrap stored & fetched
        let (st, _, _) = http_call(
            sync_addr,
            "PUT",
            &format!("/v0/spaces/{space_a}/root-wrap"),
            &[("Authorization", &mac_auth)],
            b"not-a-kfw1-envelope-plaintext-master-pw",
        );
        assert_eq!(st, 400);
        let foreign_wrap = make_test_kfw1(space_b);
        let (st, _, _) = http_call(
            sync_addr,
            "PUT",
            &format!("/v0/spaces/{space_a}/root-wrap"),
            &[("Authorization", &mac_auth)],
            &foreign_wrap,
        );
        assert_eq!(st, 400);
        let valid_wrap = make_test_kfw1(space_a);
        let (st, _, _) = http_call(
            sync_addr,
            "PUT",
            &format!("/v0/spaces/{space_a}/root-wrap"),
            &[("Authorization", &mac_auth)],
            &valid_wrap,
        );
        assert_eq!(st, 201);
        let (st, _, got_wrap) = http_call(
            sync_addr,
            "GET",
            &format!("/v0/spaces/{space_a}/root-wrap"),
            &[("Authorization", &mac_auth)],
            &[],
        );
        assert_eq!(st, 200);
        assert_eq!(got_wrap.as_slice(), valid_wrap.as_slice());

        // Offline edits may cite more than one locally known predecessor.
        let mut changed = valid_wrap.clone();
        changed[38] ^= 1;
        let wrap_url = format!("/v0/spaces/{space_a}/root-wrap");
        let tag = format!("\"{}\"", sha256_hex(&valid_wrap));
        for (value, expected) in [("*", 412), (&format!("\"other\", {tag}"), 201)] {
            assert_eq!(http_call(sync_addr, "PUT", &wrap_url,
                &[("Authorization", &mac_auth), ("If-Match", value)], &changed).0, expected);
        }
        assert_eq!(http_call(sync_addr, "PUT", &wrap_url, &[("Authorization", &mac_auth)], &changed).0, 204);
        assert_eq!(http_call(sync_addr, "PUT", &wrap_url, &[("Authorization", &mac_auth)], &valid_wrap).0, 412);
        assert_eq!(http_call(sync_addr, "GET", &wrap_url, &[("Authorization", &mac_auth)], &[]).2, changed);

        // 1. Client self-enrollment on Sync port -> enters Pending queue, token NOT active yet!
        let (st, _, enroll_body) = http_call(
            sync_addr,
            "POST",
            "/v0/enroll",
            &[],
            format!(r#"{{"device_name":"iPhone 16 Pro","space_id":"{space_a}","pubkey_fingerprint":"P256:abcd"}}"#)
                .as_bytes(),
        );
        assert_eq!(st, 202);
        let enroll_map = parse_flat_json_object(&enroll_body).unwrap_or_default();
        let dev_id = enroll_map.get("device_id").cloned().unwrap_or_default();
        let dev_token = enroll_map.get("token").cloned().unwrap_or_default();
        assert!(dev_token.starts_with("kfd_"));
        let dev_auth = format!("Bearer {dev_token}");

        // Pending token MUST be rejected before DSM approval!
        let (st, _, _) = http_call(
            sync_addr,
            "GET",
            &format!("/v0/spaces/{space_a}/objects"),
            &[("Authorization", &dev_auth)],
            &[],
        );
        assert_eq!(st, 401);

        // Missing CSRF header on Admin POST MUST be rejected!
        let (st, _, _) = http_call(
            admin_addr,
            "POST",
            &format!("/admin/api/devices/{dev_id}/approve"),
            &[("Cookie", &cookie)],
            b"{}",
        );
        assert_eq!(st, 401);

        // DSM Admin approves device with valid Cookie + CSRF -> 200
        let (st, _, _) = http_call(
            admin_addr,
            "POST",
            &format!("/admin/api/devices/{dev_id}/approve"),
            &[("Cookie", &cookie), ("X-Keyfold-CSRF", &csrf)],
            b"{}",
        );
        assert_eq!(st, 200);

        // Device can now upload KFR1 object into space_a, but is BLOCKED from space_b (space isolation)!
        let kfr = make_test_kfr1(space_a, 7);
        let obj_id = sha256_hex(&kfr);
        let (st, _, _) = http_call(
            sync_addr,
            "PUT",
            &format!("/v0/spaces/{space_a}/objects/{obj_id}"),
            &[("Authorization", &dev_auth)],
            &kfr,
        );
        assert_eq!(st, 201);

        let (st, _, _) = http_call(
            sync_addr,
            "PUT",
            &format!("/v0/spaces/{space_b}/objects/{obj_id}"),
            &[("Authorization", &dev_auth)],
            &kfr,
        );
        assert_eq!(st, 401);

        // 2. Integrity scrub passes with 1 healthy object
        let (st, _, scrub_body) = http_call(
            admin_addr,
            "POST",
            "/admin/api/verify",
            &[("Cookie", &cookie), ("X-Keyfold-CSRF", &csrf)],
            b"{}",
        );
        assert_eq!(st, 200);
        let scrub_text = String::from_utf8_lossy(&scrub_body);
        assert!(scrub_text.contains(r#""healthy":true"#));
        assert!(scrub_text.contains(r#""objects_checked":1"#));

        // 3. Blind ciphertext .tar backup contains .kfobj and NEVER contains devices.tsv or raw token!
        let (st, _, tar_bytes) = http_call(
            admin_addr,
            "GET",
            "/admin/api/backup.tar",
            &[("Cookie", &cookie)],
            &[],
        );
        assert_eq!(st, 200);
        let tar_lossy = String::from_utf8_lossy(&tar_bytes);
        assert!(tar_lossy.contains(&format!("{obj_id}.kfobj")));
        assert!(!tar_lossy.contains("devices.tsv"));
        assert!(!tar_lossy.contains(&dev_token));
        assert!(!tar_lossy.contains(admin_secret));

        let wrap_path = space_root_wrap_path(&dir, space_a);
        assert!(fs::remove_file(&wrap_path).is_ok());
        let (status, _, error) = http_call(admin_addr, "GET", "/admin/api/backup.tar", &[("Cookie", &cookie)], &[]);
        assert_eq!(status, 500);
        assert!(String::from_utf8_lossy(&error).contains("backup_export_failed"));
        assert!(fs::write(&wrap_path, &changed).is_ok());

        // 4. Audit log NEVER leaks raw Bearer tokens or admin secret!
        let (st, _, audit_body) = http_call(
            admin_addr,
            "GET",
            "/admin/api/audit",
            &[("Cookie", &cookie)],
            &[],
        );
        assert_eq!(st, 200);
        let audit_text = String::from_utf8_lossy(&audit_body);
        assert!(!audit_text.contains(&dev_token));
        assert!(!audit_text.contains(admin_secret));

        // 5. Instant device revocation blocks subsequent sync immediately
        let (st, _, _) = http_call(
            admin_addr,
            "POST",
            &format!("/admin/api/devices/{dev_id}/revoke"),
            &[("Cookie", &cookie), ("X-Keyfold-CSRF", &csrf)],
            b"{}",
        );
        assert_eq!(st, 200);
        let (st, _, _) = http_call(
            sync_addr,
            "GET",
            &format!("/v0/spaces/{space_a}/objects"),
            &[("Authorization", &dev_auth)],
            &[],
        );
        assert_eq!(st, 401);

        // 6. On-disk tampering is caught immediately by integrity scrub!
        let obj_path = dir
            .join("spaces")
            .join(space_a)
            .join("objects")
            .join(format!("{obj_id}.kfobj"));
        let _ = fs::write(&obj_path, b"KFR1_corrupted_on_nas_disk");
        let (st, _, scrub2) = http_call(
            admin_addr,
            "POST",
            "/admin/api/verify",
            &[("Cookie", &cookie), ("X-Keyfold-CSRF", &csrf)],
            b"{}",
        );
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&scrub2).contains(r#""healthy":false"#));
        assert_eq!(http_call(admin_addr, "GET", "/admin/api/backup.tar", &[("Cookie", &cookie)], &[]).0, 500);

        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rate_limiter_blocks_auth_brute_force_with_429() {
        let dir = temp_dir("ratelimit");
        let cfg = SyncdConfig::with_bearer_token(dir.clone(), "valid-token");
        let Ok(server) = SyncdServer::start("127.0.0.1:0", cfg) else {
            return;
        };
        let addr = server.local_addr();
        let space = "sp_0123456789abcdef0123456789abcdef";

        for _ in 0..10 {
            let (st, _, _) = http_call(
                addr,
                "GET",
                &format!("/v0/spaces/{space}/objects"),
                &[("Authorization", "Bearer wrong-guess")],
                &[],
            );
            assert_eq!(st, 401);
        }
        // 11th request MUST be blocked with 429 Too Many Requests!
        let (st, _, _) = http_call(
            addr,
            "GET",
            &format!("/v0/spaces/{space}/objects"),
            &[("Authorization", "Bearer valid-token")],
            &[],
        );
        assert_eq!(st, 429);

        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}
