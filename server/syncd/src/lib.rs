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
//!   cap (64), strict security headers, sanitized audit logging, scheduled SHA-256 disk scrub,
//!   and pure-Rust blind ciphertext `.tar` archive export and add-only restore.

mod admin;
mod alerts;
pub mod archive;
pub mod audit;
pub mod console;
pub mod devices;
pub mod nas_backup;
pub mod security;
pub mod settings;
pub mod status;

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use audit::AuditLog;
use console::{AdminSessionStore, console_asset, render_console_html};
use devices::{AuthIdentity, DeviceRegistry};
use security::{
    RateLimiter, admin_secret_digest, compute_objects_digest, enforce_private_dir_mode,
    enforce_private_file_mode, is_private_or_loopback_ip, is_valid_object_id, is_valid_space_id,
    json_escape, now_unix_secs, parse_flat_json_object, sha256_bytes, sha256_hex, short_id,
    validate_kfr1_for_space, validate_kfw1_for_space,
};
use status::ConsoleState;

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
/// Largest backup archive accepted by the console. It is streamed to disk, never buffered.
pub const MAX_RESTORE_BYTES: u64 = 64 * 1024 * 1024 * 1024;
/// The service re-checks every stored object on this schedule.
const SCRUB_INTERVAL_SECS: u64 = 7 * 24 * 3600;
/// Leave room for DSM to finish booting before reading the whole store.
const SCRUB_START_DELAY_SECS: u64 = 10 * 60;
/// Ten minutes in steps of 100 ms.
const ALERT_TICKS: u32 = 6000;
/// After the first check, so both do not read the whole store at the same time.
const BACKUP_START_DELAY_SECS: u64 = 15 * 60;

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
    /// Where the console may store a new admin password. `None` when the environment owns it.
    pub admin_secret_file: Option<PathBuf>,
    /// The package's `syncd.env`. `None` makes the connection settings read-only.
    pub env_file: Option<PathBuf>,
    /// HTTPS address that clients should enter. Display only.
    pub public_url: String,
    /// Shared folder for scheduled backups. `None` hides the feature.
    pub backup_folder: Option<PathBuf>,
    pub backup_plan: nas_backup::Plan,
    /// Reverse proxies besides this machine that report the real address of a device. A container
    /// sees every device as its gateway otherwise, and one wrong token would lock out all of them.
    pub trusted_proxies: Vec<IpAddr>,
    /// The port is published from outside, so the console must not move it.
    pub fixed_address: bool,
    /// Program that sends notifications and updates the DSM firewall entry.
    pub hook: Option<PathBuf>,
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
            admin_secret_file: None,
            env_file: None,
            public_url: String::new(),
            backup_folder: None,
            backup_plan: nas_backup::Plan::default(),
            trusted_proxies: Vec::new(),
            fixed_address: false,
            hook: None,
        }
    }

    pub fn with_admin_secret(mut self, admin_secret: &str) -> Self {
        if !admin_secret.is_empty() {
            self.admin_secret_sha256 = admin_secret_digest(admin_secret);
        }
        self
    }
}

#[derive(Debug)]
struct StoreState {
    config: SyncdConfig,
    /// Live values. The console can change these without a restart.
    admin_secret_sha256: Mutex<Option<[u8; 32]>>,
    max_space_bytes: AtomicU64,
    public_url: Mutex<String>,
    backup_plan: Mutex<nas_backup::Plan>,
    sync_listener: Mutex<Option<RunningListener>>,
    admin_addr: Option<SocketAddr>,
    started_at_unix: u64,
    write_lock: Mutex<()>,
    /// Held while a backup or restore runs, so only one uses the disk at a time.
    transfer_lock: Mutex<()>,
    pending_export: Mutex<Option<admin::PendingExport>>,
    disk_cache: Mutex<Option<(u64, status::DiskSpace)>>,
    /// Set after a notification could not be sent.
    alert_retry_at: AtomicU64,
    console_state: ConsoleState,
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

#[derive(Debug)]
struct RunningListener {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: thread::JoinHandle<()>,
}

impl RunningListener {
    fn spawn(listener: TcpListener, state: &Arc<StoreState>, role: ListenerRole) -> io::Result<Self> {
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread = spawn_accept_loop(listener, Arc::clone(state), Arc::clone(&stop), role);
        Ok(Self { addr, stop, thread })
    }

    /// Returns after the socket is closed, so the port can be reused.
    fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.thread.join();
    }
}

/// Moves the sync port without a restart. The previous address keeps serving if the new one
/// cannot be opened.
fn rebind_sync(state: &Arc<StoreState>, bind: SocketAddr) -> io::Result<()> {
    let Ok(mut slot) = state.sync_listener.lock() else {
        return Err(io::Error::other("listener_lock_poisoned"));
    };
    let start = || RunningListener::spawn(TcpListener::bind(bind)?, state, ListenerRole::SyncOnly);
    let Some(current) = slot.as_ref().map(|l| l.addr) else {
        *slot = Some(start()?);
        return Ok(());
    };
    if current == bind {
        return Ok(());
    }
    if current.port() != bind.port() {
        let next = start()?;
        if let Some(old) = slot.replace(next) {
            old.stop();
        }
        return Ok(());
    }
    // The same port on another interface has to be released first.
    if let Some(old) = slot.take() {
        old.stop();
    }
    match start() {
        Ok(next) => {
            *slot = Some(next);
            Ok(())
        }
        Err(err) => {
            *slot = TcpListener::bind(current)
                .and_then(|l| RunningListener::spawn(l, state, ListenerRole::SyncOnly))
                .ok();
            Err(err)
        }
    }
}

/// Running Keyfold Syncd HTTP server handle (supports optional separate Admin listener for DSM).
#[derive(Debug)]
pub struct SyncdServer {
    local_addr: SocketAddr,
    state: Arc<StoreState>,
    admin: Option<RunningListener>,
    shutdown: Arc<AtomicBool>,
    maintenance: Option<thread::JoinHandle<()>>,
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
        archive::remove_leftovers(&config.data_dir);

        let sync_listener = TcpListener::bind(sync_bind)?;
        let admin_listener = match admin_bind {
            Some(addr) if !addr.trim().is_empty() => Some(TcpListener::bind(addr)?),
            _ => None,
        };
        let admin_addr = admin_listener.as_ref().and_then(|l| l.local_addr().ok());

        let state = Arc::new(StoreState {
            admin_secret_sha256: Mutex::new(config.admin_secret_sha256),
            max_space_bytes: AtomicU64::new(config.max_space_bytes),
            public_url: Mutex::new(config.public_url.clone()),
            backup_plan: Mutex::new(config.backup_plan),
            sync_listener: Mutex::new(None),
            admin_addr,
            started_at_unix: now_unix_secs(),
            write_lock: Mutex::new(()),
            transfer_lock: Mutex::new(()),
            pending_export: Mutex::new(None),
            disk_cache: Mutex::new(None),
            alert_retry_at: AtomicU64::new(0),
            console_state: ConsoleState::load(&config.data_dir),
            devices: DeviceRegistry::load(&config.data_dir),
            audit: AuditLog::new(&config.data_dir),
            rate_limiter: RateLimiter::new(),
            sessions: AdminSessionStore::new(),
            active_conns: AtomicUsize::new(0),
            config,
        });

        let sync_role = if admin_listener.is_some() {
            ListenerRole::SyncOnly
        } else {
            ListenerRole::Combined
        };
        let sync = RunningListener::spawn(sync_listener, &state, sync_role)?;
        let local_addr = sync.addr;
        if let Ok(mut slot) = state.sync_listener.lock() {
            *slot = Some(sync);
        }
        let admin = match admin_listener {
            Some(l) => Some(RunningListener::spawn(l, &state, ListenerRole::AdminOnly)?),
            None => None,
        };

        let shutdown = Arc::new(AtomicBool::new(false));
        let maintenance = {
            let (state, shutdown) = (Arc::clone(&state), Arc::clone(&shutdown));
            thread::spawn(move || maintenance_loop(&state, &shutdown))
        };

        Ok(Self {
            local_addr,
            state,
            admin,
            shutdown,
            maintenance: Some(maintenance),
        })
    }

    /// The current sync address. It follows changes made in the console.
    pub fn local_addr(&self) -> SocketAddr {
        self.state
            .sync_listener
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().map(|l| l.addr))
            .unwrap_or(self.local_addr)
    }

    pub fn admin_addr(&self) -> Option<SocketAddr> {
        self.admin.as_ref().map(|l| l.addr)
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.local_addr())
    }

    pub fn stop(mut self) {
        self.shut_down();
    }

    fn shut_down(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        // The admin plane can start a new sync listener, so it goes first.
        if let Some(admin) = self.admin.take() {
            admin.stop();
        }
        let sync = self.state.sync_listener.lock().ok().and_then(|mut slot| slot.take());
        if let Some(sync) = sync {
            sync.stop();
        }
        if let Some(maintenance) = self.maintenance.take() {
            let _ = maintenance.join();
        }
    }
}

impl Drop for SyncdServer {
    fn drop(&mut self) {
        self.shut_down();
    }
}

fn maintenance_loop(state: &StoreState, shutdown: &AtomicBool) {
    let mut ticks = 0u32;
    while !shutdown.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(100));
        ticks = ticks.wrapping_add(1);
        if !ticks.is_multiple_of(600) {
            continue;
        }
        admin::drop_stale_export(state);
        if scrub_due(now_unix_secs(), state.started_at_unix, state.console_state.last_scrub_unix()) {
            admin::run_scrub(state, "schedule", "-");
        }
        let now = now_unix_secs();
        if now.saturating_sub(state.started_at_unix) >= BACKUP_START_DELAY_SECS
            && admin::backup_plan(state).is_due(now, &state.console_state.nas_backup())
        {
            let _ = admin::run_nas_backup(state, "schedule", "-");
        }
        if ticks.is_multiple_of(ALERT_TICKS) {
            alerts::check(state, now);
        }
    }
}

fn scrub_due(now: u64, started_at: u64, last: Option<u64>) -> bool {
    now.saturating_sub(started_at) >= SCRUB_START_DELAY_SECS
        && last.is_none_or(|at| now.saturating_sub(at) >= SCRUB_INTERVAL_SECS)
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
                        let _ = write_response(
                            &stream,
                            HttpResponse::json(
                                503,
                                "Service Unavailable",
                                r#"{"error":"too_many_connections"}"#.to_string(),
                            ),
                        );
                        continue;
                    }
                    let st = Arc::clone(&state);
                    thread::spawn(move || {
                        let _ = handle_connection(&stream, peer.ip(), &st, role);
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
    /// Streamed instead of `body`. Only backups use this.
    backup: Option<(File, u64)>,
}

impl HttpResponse {
    fn json(status: u16, reason: &'static str, body: String) -> Self {
        Self {
            status,
            reason,
            content_type: "application/json; charset=utf-8",
            extra_headers: Vec::new(),
            body: body.into_bytes(),
            backup: None,
        }
    }

    fn empty(status: u16, reason: &'static str) -> Self {
        Self {
            status,
            reason,
            content_type: "application/octet-stream",
            extra_headers: Vec::new(),
            body: Vec::new(),
            backup: None,
        }
    }

    fn binary(status: u16, reason: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            reason,
            content_type: "application/octet-stream",
            extra_headers: Vec::new(),
            body,
            backup: None,
        }
    }

    fn html(status: u16, reason: &'static str, body: String) -> Self {
        Self {
            status,
            reason,
            content_type: "text/html; charset=utf-8",
            extra_headers: Vec::new(),
            body: body.into_bytes(),
            backup: None,
        }
    }

    fn with_header(mut self, name: &str, value: String) -> Self {
        self.extra_headers.push((name.to_string(), value));
        self
    }
}

fn handle_connection(
    stream: &TcpStream,
    peer_ip: IpAddr,
    state: &Arc<StoreState>,
    role: ListenerRole,
) -> std::io::Result<()> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let mut reader = BufReader::new(stream);
    let resp = match read_head(&mut reader, peer_ip, &state.config.trusted_proxies) {
        // Backups can be larger than memory. Check the session before accepting the upload.
        Ok((req, len)) if req.method == "POST" && req.target == "/admin/api/restore" => {
            match admin::refuse_plane(&req, state, role) {
                Some(refused) => refused,
                None => admin::handle_restore(&req, len, &mut reader, state),
            }
        }
        Ok((mut req, len)) => match read_body(&mut reader, len) {
            Ok(body) => {
                req.body = body;
                route_request(&req, state, role)
            }
            Err(err_resp) => err_resp,
        },
        Err(err_resp) => err_resp,
    };

    let is_backup = resp.backup.is_some();
    write_response(stream, resp)?;
    if is_backup {
        // Only a complete download counts as a backup.
        state.console_state.record_backup(now_unix_secs());
    }
    Ok(())
}

fn read_head(
    reader: &mut impl BufRead,
    peer_ip: IpAddr,
    trusted_proxies: &[IpAddr],
) -> Result<(HttpRequest, u64), HttpResponse> {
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

    let content_len: u64 = match headers.get("content-length") {
        Some(raw) => match raw.parse::<u64>() {
            Ok(n) => n,
            Err(_) => return Err(HttpResponse::empty(400, "Bad Request")),
        },
        None => 0,
    };

    // Only honor X-Forwarded-For from this machine (DSM's own Nginx) or a configured proxy.
    // The proxy appends the address it saw. Earlier entries come from the client, which could
    // otherwise pick a new address for every guess and never reach the rate limit.
    let effective_ip = if peer_ip.is_loopback() || trusted_proxies.contains(&peer_ip) {
        headers
            .get("x-forwarded-for")
            .and_then(|v| v.rsplit(',').next())
            .and_then(|last| last.trim().parse::<IpAddr>().ok())
            .unwrap_or(peer_ip)
    } else {
        peer_ip
    };

    let request = HttpRequest {
        method,
        target,
        headers,
        body: Vec::new(),
        client_ip: effective_ip,
    };
    Ok((request, content_len))
}

fn read_body(reader: &mut impl Read, len: u64) -> Result<Vec<u8>, HttpResponse> {
    let len = usize::try_from(len).ok().filter(|n| *n <= MAX_OBJECT_BYTES).ok_or_else(|| {
        HttpResponse::json(413, "Payload Too Large", r#"{"error":"payload_too_large"}"#.to_string())
    })?;
    let mut body = vec![0u8; len];
    if len > 0 && reader.read_exact(&mut body).is_err() {
        return Err(HttpResponse::empty(400, "Bad Request"));
    }
    Ok(body)
}

fn write_response(mut stream: &TcpStream, resp: HttpResponse) -> std::io::Result<()> {
    let mut header = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: SAMEORIGIN\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' https://1password-byebye.github.io/keyfold/update/; worker-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'\r\n",
        resp.status,
        resp.reason,
        resp.content_type,
        resp.backup.as_ref().map_or(resp.body.len() as u64, |(_, len)| *len)
    );
    for (k, v) in &resp.extra_headers {
        header.push_str(k);
        header.push_str(": ");
        header.push_str(v);
        header.push_str("\r\n");
    }
    header.push_str("Connection: close\r\n\r\n");

    stream.write_all(header.as_bytes())?;
    if let Some((file, len)) = resp.backup {
        if io::copy(&mut file.take(len), &mut stream)? != len {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    } else if !resp.body.is_empty() {
        stream.write_all(&resp.body)?;
    }
    stream.flush()
}

fn route_request(req: &HttpRequest, state: &Arc<StoreState>, role: ListenerRole) -> HttpResponse {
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
        let admin_allowed = role != ListenerRole::SyncOnly && admin::is_configured(state);
        return HttpResponse::html(
            200,
            "OK",
            render_console_html(admin_allowed, is_private_or_loopback_ip(req.client_ip)),
        );
    }
    if req.method == "GET"
        && let Some((content_type, body)) = console_asset(path)
    {
        return HttpResponse { content_type, ..HttpResponse::html(200, "OK", body) };
    }

    // Admin Control Plane routes (`/admin/api/*`)
    if path.starts_with("/admin/api/") {
        if let Some(refused) = admin::refuse_plane(req, state, role) {
            return refused;
        }
        return admin::route(req, path, query, state);
    }

    // Admin-only port rejects sync data-plane endpoints for strict plane separation.
    if role == ListenerRole::AdminOnly {
        return HttpResponse::json(404, "Not Found", r#"{"error":"not_found"}"#.to_string());
    }

    // Device self-enrollment request -> enters Pending approval queue in DSM Console.
    if req.method == "POST" && path == "/v0/enroll" {
        return handle_device_enroll(req, state);
    }
    if req.method == "GET" && path == "/v0/enroll" {
        return handle_enroll_status(req, state);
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
    state
        .devices
        .authenticate(bearer_token(req)?, space, state.config.bootstrap_token_sha256.as_ref())
}

// MARK: - Device Enrollment Endpoint (`/v0/enroll`)

fn bearer_token(req: &HttpRequest) -> Option<&str> {
    let auth = req.headers.get("authorization")?;
    auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer "))
}

/// A device polls its own request with the token it received. An unanswered request is not a
/// failed login, so waiting never locks the device out.
fn handle_enroll_status(req: &HttpRequest, state: &StoreState) -> HttpResponse {
    if state.rate_limiter.is_auth_blocked(req.client_ip) {
        return HttpResponse::json(429, "Too Many Requests", r#"{"error":"rate_limited"}"#.to_string());
    }
    match bearer_token(req).and_then(|token| state.devices.enrollment_status(token)) {
        Some(devices::DeviceStatus::Active) => HttpResponse::json(200, "OK", r#"{"status":"approved"}"#.to_string()),
        Some(_) => HttpResponse::json(200, "OK", r#"{"status":"pending_approval"}"#.to_string()),
        None => {
            state.rate_limiter.record_auth_failure(req.client_ip);
            HttpResponse::json(404, "Not Found", r#"{"error":"enroll_not_found"}"#.to_string())
        }
    }
}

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
                    r#"{{"status":"pending_approval","device_id":"{}","code":"{}","token":"{}"}}"#,
                    json_escape(&rec.id),
                    json_escape(&rec.code()),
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
    if current_bytes.saturating_add(body.len() as u64) > state.max_space_bytes.load(Ordering::Relaxed) {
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
    use crate::archive::scrub_ciphertext_integrity;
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

    /// First string value of `key` in a JSON response.
    fn json_field(body: &[u8], key: &str) -> String {
        String::from_utf8_lossy(body)
            .split(&format!(r#""{key}":""#))
            .nth(1)
            .and_then(|s| s.split('"').next())
            .unwrap_or("")
            .to_string()
    }

    fn no_leftovers(dir: &Path) -> bool {
        fs::read_dir(dir).into_iter().flatten().flatten().all(|e| !e.file_name().to_string_lossy().starts_with('.'))
    }

    struct Admin {
        addr: SocketAddr,
        cookie: String,
        csrf: String,
    }

    impl Admin {
        fn login(addr: SocketAddr, secret: &str) -> Option<Self> {
            let body = format!(r#"{{"secret":"{secret}"}}"#);
            let (st, hdrs, body) = http_call(addr, "POST", "/admin/api/login", &[], body.as_bytes());
            (st == 200).then_some(())?;
            Some(Self { addr, cookie: extract_set_cookie(&hdrs)?, csrf: json_field(&body, "csrf_token") })
        }

        fn call(&self, method: &str, path: &str, body: &[u8]) -> (u16, String) {
            let headers = [("Cookie", self.cookie.as_str()), ("X-Keyfold-CSRF", self.csrf.as_str())];
            let (st, _, body) = http_call(self.addr, method, &format!("/admin/api/{path}"), &headers, body);
            (st, String::from_utf8_lossy(&body).to_string())
        }
    }

    /// A server set up the way the DSM package starts it.
    fn package_server(dir: &Path, secret: &str) -> std::io::Result<(SyncdServer, Admin)> {
        let secret_file = dir.join("admin.secret");
        fs::write(&secret_file, format!("{secret}\n"))?;
        let mut cfg = SyncdConfig::with_bearer_token(dir.join("data"), "").with_admin_secret(secret);
        cfg.admin_secret_file = Some(secret_file);
        cfg.env_file = Some(dir.join("syncd.env"));
        let server = SyncdServer::start_with_optional_admin("127.0.0.1:0", Some("127.0.0.1:0"), cfg)?;
        let admin = server
            .admin_addr()
            .and_then(|addr| Admin::login(addr, secret))
            .ok_or_else(|| std::io::Error::other("login"))?;
        Ok((server, admin))
    }

    fn free_port() -> std::io::Result<u16> {
        Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
    }

    fn store_space(data_dir: &Path, space: &str, seed: u8) -> std::io::Result<()> {
        let objects = space_objects_dir(data_dir, space);
        fs::create_dir_all(&objects)?;
        let record = make_test_kfr1(space, seed);
        fs::write(objects.join(format!("{}.kfobj", sha256_hex(&record))), &record)?;
        fs::write(space_root_wrap_path(data_dir, space), make_test_kfw1(space))
    }

    #[test]
    fn nas_backups_rotate_skip_unchanged_data_and_restore() -> std::io::Result<()> {
        let dir = temp_dir("nas-backup");
        let folder = dir.join("share");
        let secret_file = dir.join("admin.secret");
        let config = |folder: Option<&Path>| {
            let mut cfg = SyncdConfig::with_bearer_token(dir.join("data"), "").with_admin_secret("kfa_nas");
            cfg.admin_secret_file = Some(secret_file.clone());
            cfg.env_file = Some(dir.join("syncd.env"));
            cfg.backup_folder = folder.map(Path::to_path_buf);
            cfg
        };
        let start = |folder: Option<&Path>| -> std::io::Result<(SyncdServer, Admin)> {
            let server = SyncdServer::start_with_optional_admin("127.0.0.1:0", Some("127.0.0.1:0"), config(folder))?;
            let admin = server.admin_addr().and_then(|a| Admin::login(a, "kfa_nas")).ok_or(std::io::ErrorKind::Other)?;
            Ok((server, admin))
        };

        // Without a folder there is nothing to configure.
        let (server, admin) = start(None)?;
        assert!(admin.call("GET", "overview", b"").1.contains(r#""nas_backup":null"#));
        assert_eq!(admin.call("POST", "backup-plan", br#"{"every_days":"1","keep":"2"}"#).0, 409);
        server.stop();

        let (server, admin) = start(Some(&folder))?;
        assert!(admin.call("GET", "overview", b"").1.contains(r#""every_days":1,"keep":7"#));
        for bad in ["{}", r#"{"every_days":"2","keep":"2"}"#, r#"{"every_days":"1","keep":"0"}"#] {
            assert_eq!(admin.call("POST", "backup-plan", bad.as_bytes()).0, 400, "{bad}");
        }
        assert_eq!(admin.call("POST", "backup-plan", br#"{"every_days":"7","keep":"2"}"#).0, 200);
        assert_eq!(fs::read_to_string(dir.join("syncd.env"))?, "KEYFOLD_BACKUP_EVERY_DAYS=7\nKEYFOLD_BACKUP_KEEP=2\n");

        // A missing share is reported and never created.
        let (st, text) = admin.call("POST", "backups", b"{}");
        assert!(st == 409 && text.contains("backup_folder_missing"), "{text}");
        assert!(!folder.exists());
        assert!(admin.call("GET", "overview", b"").1.contains(r#""error":"backup_folder_missing""#));

        fs::create_dir(&folder)?;
        assert_eq!(admin.call("POST", "backups", b"{}").0, 200);
        assert!(nas_backup::list(&folder).is_empty(), "no data yet");

        // Other files in the shared folder stay, including look-alikes.
        let old = ["keyfold-backup-20200101-000000Z.tar", "keyfold-backup-20200102-000000Z.tar"];
        for name in old.iter().chain(&["photo.tar", "keyfold-backup-20200101-000000Z.tar.bak", ".export-notes"]) {
            fs::write(folder.join(name), b"x")?;
        }
        let partial = folder.join(format!("{}{}", archive::EXPORT_PREFIX, "a".repeat(32)));
        fs::write(&partial, b"x")?;
        let (first, second) = (format!("sp_{}", "1".repeat(32)), format!("sp_{}", "2".repeat(32)));
        store_space(&dir.join("data"), &first, 1)?;
        assert_eq!(admin.call("POST", "backups", b"{}").0, 200);
        let files = nas_backup::list(&folder);
        assert_eq!(files.len(), 2);
        assert_eq!(files.get(1).map(|f| f.name.as_str()), Some("keyfold-backup-20200102-000000Z.tar"));
        assert!(!partial.exists());
        for name in ["photo.tar", "keyfold-backup-20200101-000000Z.tar.bak", ".export-notes"] {
            assert!(folder.join(name).exists(), "{name}");
        }

        // Unchanged data keeps the older versions.
        assert_eq!(admin.call("POST", "backups", b"{}").0, 200);
        assert_eq!(nas_backup::list(&folder).len(), 2);
        let newest = files.first().map(|f| f.name.clone()).unwrap_or_default();
        assert_eq!(nas_backup::list(&folder).first().map(|f| f.name.clone()), Some(newest.clone()));

        // Damaged data must not replace a good backup.
        thread::sleep(Duration::from_millis(1100));
        fs::create_dir_all(space_objects_dir(&dir.join("data"), &second))?;
        let (st, text) = admin.call("POST", "backups", b"{}");
        assert!(st == 409 && text.contains("backup_incomplete"), "{text}");
        assert_eq!(nas_backup::list(&folder).len(), 2);
        fs::remove_dir_all(dir.join("data/spaces").join(&second))?;

        fs::remove_dir_all(dir.join("data/spaces").join(&first))?;
        assert!(admin.call("GET", "backups", b"").1.contains(&newest));
        for name in ["photo.tar", "..", "keyfold-backup-20990101-000000Z.tar"] {
            assert_eq!(admin.call("POST", &format!("backups/{name}/restore"), b"{}").0, 404, "{name}");
        }
        assert_eq!(admin.call("POST", "backups/keyfold-backup-20200102-000000Z.tar/restore", b"{}").0, 400);
        let (st, text) = admin.call("POST", &format!("backups/{newest}/restore"), b"{}");
        assert!(st == 200 && text.contains(&first), "{text}");
        assert!(space_root_wrap_path(&dir.join("data"), &first).exists());
        assert!(no_leftovers(&dir.join("data")));
        server.stop();
        fs::remove_dir_all(dir)
    }

    #[test]
    fn a_device_can_wait_for_approval_without_being_locked_out() -> std::io::Result<()> {
        let dir = temp_dir("enroll-wait");
        let (server, admin) = package_server(&dir, "kfa_enroll")?;
        let sync = server.local_addr();
        let space = format!("sp_{}", "3".repeat(32));
        let ask = |name: &str| {
            let body = format!(r#"{{"device_name":"{name}","space_id":"{space}"}}"#);
            let (st, _, body) = http_call(sync, "POST", "/v0/enroll", &[], body.as_bytes());
            assert_eq!(st, 202);
            (json_field(&body, "device_id"), json_field(&body, "code"), format!("Bearer {}", json_field(&body, "token")))
        };
        let status = |auth: &str| {
            let (st, _, body) = http_call(sync, "GET", "/v0/enroll", &[("Authorization", auth)], &[]);
            (st, json_field(&body, "status"))
        };
        let pending = (200, "pending_approval".to_string());

        let (id, code, auth) = ask("Phone");
        assert_eq!(code.len(), 6);
        assert!(admin.call("GET", "devices", b"").1.contains(&format!(r#""code":"{code}""#)));
        for _ in 0..30 {
            assert_eq!(status(&auth), pending);
        }
        let summary = format!("/v0/spaces/{space}/summary");
        assert_eq!(http_call(sync, "GET", &summary, &[("Authorization", &auth)], &[]).0, 401);
        assert_eq!(admin.call("POST", &format!("devices/{id}/approve"), b"{}").0, 200);
        assert_eq!(status(&auth), (200, "approved".to_string()));
        assert_eq!(http_call(sync, "GET", &summary, &[("Authorization", &auth)], &[]).0, 200);
        // Approval covers the requested vault only.
        let other = format!("/v0/spaces/sp_{}/summary", "4".repeat(32));
        assert_eq!(http_call(sync, "GET", &other, &[("Authorization", &auth)], &[]).0, 401);

        let (id, _, rejected) = ask("Stranger");
        assert_eq!(admin.call("POST", &format!("devices/{id}/reject"), b"{}").0, 200);
        assert_eq!(status(&rejected).0, 404);
        assert_eq!(status("Bearer ").0, 404);
        assert_eq!(http_call(sync, "GET", "/v0/enroll", &[], &[]).0, 404);
        // Guessing tokens is limited like any other failed login.
        assert!((0..10).any(|_| status(&rejected).0 == 429));
        server.stop();
        fs::remove_dir_all(dir)
    }

    #[test]
    fn settings_apply_immediately_and_survive_a_restart() -> std::io::Result<()> {
        let dir = temp_dir("settings");
        let (server, admin) = package_server(&dir, "kfa_settings")?;
        let first = server.local_addr();
        let port = free_port()?;
        let body = |port: &str, listen: &str, quota: &str, url: &str| {
            format!(r#"{{"sync_port":"{port}","listen":"{listen}","quota_mib":"{quota}","public_url":"{url}"}}"#)
        };
        let healthy = |addr: SocketAddr| http_call(addr, "GET", "/v0/health", &[], &[]).0 == 200;

        let save = |b: String| admin.call("POST", "settings", b.as_bytes());
        for (bad, code) in [
            (body("80", "loopback", "512", ""), "invalid_port"),
            (body(&admin.addr.port().to_string(), "loopback", "512", ""), "port_used_by_console"),
            (body("8443", "everyone", "512", ""), "invalid_listen"),
            (body("8443", "lan", "5", ""), "invalid_quota"),
            (body("8443", "lan", "512", "http://nas.local"), "invalid_public_url"),
            (body("8443", "lan", "512", "https://nas$(id)"), "invalid_public_url"),
        ] {
            let (st, text) = save(bad);
            assert_eq!(st, 400);
            assert!(text.contains(code), "{text}");
        }
        assert!(!dir.join("syncd.env").exists());
        assert!(healthy(first));

        // A port that is taken leaves the running service and the file alone.
        let taken = TcpListener::bind("127.0.0.1:0")?;
        let (st, text) = save(body(&taken.local_addr()?.port().to_string(), "loopback", "512", ""));
        assert_eq!(st, 409);
        assert!(text.contains("port_unavailable"));
        assert!(healthy(first) && !dir.join("syncd.env").exists());

        assert_eq!(save(body(&port.to_string(), "loopback", "64", "https://nas.home.arpa:8444/")).0, 200);
        assert_eq!(server.local_addr().port(), port);
        assert!(healthy(server.local_addr()));
        assert!(TcpStream::connect(first).is_err());

        // Same port on every interface: the old socket has to go first.
        assert_eq!(save(body(&port.to_string(), "lan", "64", "https://nas.home.arpa:8444")).0, 200);
        assert_eq!(server.local_addr().to_string(), format!("0.0.0.0:{port}"));
        assert!(healthy(SocketAddr::from(([127, 0, 0, 1], port))));
        assert_eq!(
            fs::read_to_string(dir.join("syncd.env"))?,
            format!(
                "KEYFOLD_BIND=0.0.0.0:{port}\nKEYFOLD_MAX_SPACE_BYTES={}\nKEYFOLD_PUBLIC_URL=https://nas.home.arpa:8444\n",
                64 * 1024 * 1024
            )
        );
        let overview = admin.call("GET", "overview", b"").1;
        assert!(overview.contains(&format!(r#""max_space_bytes":{}"#, 64 * 1024 * 1024)));
        assert!(overview.contains(r#""public_url":"https://nas.home.arpa:8444""#));
        server.stop();

        // Without a settings file the console must not pretend to save.
        let cfg = SyncdConfig::with_bearer_token(dir.join("data"), "").with_admin_secret("kfa_x");
        let server = SyncdServer::start_with_optional_admin("127.0.0.1:0", Some("127.0.0.1:0"), cfg)?;
        let admin = server.admin_addr().and_then(|a| Admin::login(a, "kfa_x")).ok_or(std::io::ErrorKind::Other)?;
        assert_eq!(admin.call("POST", "settings", body("9000", "lan", "64", "").as_bytes()).0, 409);
        assert_eq!(admin.call("POST", "password", br#"{"current":"kfa_x","new":""}"#).0, 409);
        server.stop();

        // A container keeps its port, because moving it would only break the published one.
        let mut cfg = SyncdConfig::with_bearer_token(dir.join("data"), "").with_admin_secret("kfa_x");
        cfg.env_file = Some(dir.join("container.env"));
        cfg.fixed_address = true;
        let server = SyncdServer::start_with_optional_admin("127.0.0.1:0", Some("127.0.0.1:0"), cfg)?;
        let admin = server.admin_addr().and_then(|a| Admin::login(a, "kfa_x")).ok_or(std::io::ErrorKind::Other)?;
        let before = server.local_addr();
        assert_eq!(admin.call("POST", "settings", body("9000", "lan", "64", "https://nas:1").as_bytes()).0, 200);
        assert_eq!(server.local_addr(), before);
        assert_eq!(
            fs::read_to_string(dir.join("container.env"))?,
            format!("KEYFOLD_MAX_SPACE_BYTES={}\nKEYFOLD_PUBLIC_URL=https://nas:1\n", 64 * 1024 * 1024)
        );
        assert!(admin.call("GET", "overview", b"").1.contains(r#""settings_editable":true,"address_editable":false"#));
        server.stop();
        fs::remove_dir_all(dir)
    }

    #[test]
    fn password_change_requires_the_old_one_and_signs_out_others() -> std::io::Result<()> {
        let dir = temp_dir("password");
        let (server, admin) = package_server(&dir, "kfa_original")?;
        let other = Admin::login(admin.addr, "kfa_original").ok_or(std::io::ErrorKind::Other)?;
        let change = |current: &str, new: &str| {
            admin.call("POST", "password", format!(r#"{{"current":"{current}","new":"{new}"}}"#).as_bytes())
        };
        assert_eq!(change("wrong", "a-long-enough-password").0, 403);
        for weak in ["short", "has a space inside", "elevenchars"] {
            assert_eq!(change("kfa_original", weak).0, 400, "{weak}");
        }
        assert_eq!(other.call("GET", "overview", b"").0, 200);

        assert_eq!(change("kfa_original", "correct-horse-电池").0, 200);
        assert_eq!(admin.call("GET", "overview", b"").0, 200);
        assert_eq!(other.call("GET", "overview", b"").0, 401);
        assert!(Admin::login(admin.addr, "kfa_original").is_none());
        assert!(Admin::login(admin.addr, "correct-horse-电池").is_some());
        // Only a digest of a chosen password reaches the disk, and it still works after a restart.
        let stored = fs::read_to_string(dir.join("admin.secret"))?;
        assert!(stored.starts_with("sha256:") && !stored.contains("horse"));
        assert_eq!(admin_secret_digest(stored.trim()), Some(sha256_bytes("correct-horse-电池".as_bytes())));

        let (st, text) = change("correct-horse-电池", "");
        assert_eq!(st, 200);
        let generated = json_field(text.as_bytes(), "generated");
        assert!(generated.starts_with("kfa_") && generated.len() == 68);
        assert_eq!(fs::read_to_string(dir.join("admin.secret"))?.trim(), generated);
        assert!(Admin::login(admin.addr, &generated).is_some());
        let audit = admin.call("GET", "audit", b"").1;
        assert!(!audit.contains(&generated) && !audit.contains("horse"));

        // Guessing through this form counts towards the same limit as signing in.
        for _ in 0..10 {
            change("wrong", "");
        }
        assert_eq!(change(&generated, "").0, 429);
        server.stop();
        fs::remove_dir_all(dir)
    }

    #[test]
    fn restore_adds_missing_spaces_and_keeps_healthy_ones() -> std::io::Result<()> {
        let dir = temp_dir("restore");
        let (kept, lost) = ("sp_01010101010101010101010101010101", "sp_02020202020202020202020202020202");
        let source = dir.join("source");
        store_space(&source, kept, 1)?;
        store_space(&source, lost, 2)?;
        let tar = dir.join("backup.tar");
        archive::export_offline(&source, &tar)?;
        let tar = fs::read(tar)?;

        let (server, admin) = package_server(&dir, "kfa_restore")?;
        let data = dir.join("data");
        // This NAS already has newer content for one of the two.
        store_space(&data, kept, 9)?;
        let before = list_valid_space_object_ids(&data, kept);

        assert_eq!(http_call(admin.addr, "POST", "/admin/api/restore", &[], &tar).0, 401);
        for broken in [&tar[..tar.len() - 1], b"not a backup".as_slice()] {
            let (st, text) = admin.call("POST", "restore", broken);
            assert_eq!(st, 400);
            assert!(text.contains("backup_file_invalid"));
            assert!(!data.join("spaces").join(lost).exists() && no_leftovers(&data));
        }
        assert_eq!(admin.call("POST", "restore", b"").0, 413);

        let (st, text) = admin.call("POST", "restore", &tar);
        assert_eq!(st, 200);
        assert_eq!(text, format!(r#"{{"restored":["{lost}"],"repaired":[],"incomplete":[],"skipped":["{kept}"]}}"#));
        assert_eq!(list_valid_space_object_ids(&data, kept), before);
        assert_eq!(list_valid_space_object_ids(&data, lost), list_valid_space_object_ids(&source, lost));
        assert!(scrub_ciphertext_integrity(&data).is_healthy() && no_leftovers(&data));
        assert_eq!(
            admin.call("POST", "restore", &tar).1,
            format!(r#"{{"restored":[],"repaired":[],"incomplete":[],"skipped":["{kept}","{lost}"]}}"#)
        );
        server.stop();

        // A crash can leave temporary files. The next start removes them.
        fs::write(data.join(".upload-x"), b"x")?;
        fs::create_dir_all(data.join(".restore-x/spaces"))?;
        let cfg = SyncdConfig::with_bearer_token(data.clone(), "");
        SyncdServer::start("127.0.0.1:0", cfg)?.stop();
        assert!(no_leftovers(&data));
        fs::remove_dir_all(dir)
    }

    #[test]
    fn restore_repairs_damage_without_losing_newer_records() -> std::io::Result<()> {
        let dir = temp_dir("repair");
        let space = "sp_01010101010101010101010101010101";
        let record = |seed: u8, generation: u8| {
            let mut bytes = make_test_kfr1(space, seed);
            bytes[25] = generation;
            (sha256_hex(&bytes), bytes)
        };
        let source = dir.join("source");
        store_space(&source, space, 1)?;
        let (second, second_bytes) = record(2, 1);
        fs::write(space_objects_dir(&source, space).join(format!("{second}.kfobj")), &second_bytes)?;
        let tar = dir.join("backup.tar");
        archive::export_offline(&source, &tar)?;
        let tar = fs::read(tar)?;

        let (server, admin) = package_server(&dir, "kfa_repair")?;
        let data = dir.join("data");
        let objects = space_objects_dir(&data, space);
        let wrap = space_root_wrap_path(&data, space);
        let restore = || admin.call("POST", "restore", &tar);
        let listed = |kind: &str| format!(r#""{kind}":["{space}"]"#);
        let (newer, newer_bytes) = record(9, 1);
        let everything = {
            let mut ids = vec![record(1, 1).0, second.clone(), newer.clone()];
            ids.sort();
            ids
        };

        // One record damaged, one lost, the key package unreadable and one record newer than the backup.
        fs::create_dir_all(&objects)?;
        fs::write(objects.join(format!("{}.kfobj", record(1, 1).0)), b"bit rot")?;
        fs::write(objects.join(format!("{newer}.kfobj")), &newer_bytes)?;
        fs::write(&wrap, b"bit rot")?;
        admin.call("POST", "verify", b"{}");
        assert!(admin.call("GET", "overview", b"").1.contains(r#""healthy":false"#));
        assert!(restore().1.contains(&listed("repaired")));
        assert_eq!(list_valid_space_object_ids(&data, space), everything);
        assert_eq!(fs::read(objects.join(format!("{newer}.kfobj")))?, newer_bytes);
        assert!(admin.call("GET", "overview", b"").1.contains(r#""healthy":true"#));
        // The damaged bytes are kept, outside the live data.
        assert_eq!(fs::read_dir(data.join("damaged").join(space))?.count(), 2);
        assert!(restore().1.contains(&listed("skipped")));

        // The newest record leaves no visible gap when it is lost, but the damaged file still names it.
        fs::write(objects.join(format!("{newer}.kfobj")), b"bit rot")?;
        assert!(restore().1.contains(&listed("incomplete")));
        assert!(!list_valid_space_object_ids(&data, space).contains(&newer));
        fs::write(objects.join(format!("{newer}.kfobj")), &newer_bytes)?;

        // A damaged record the backup does not have leaves a gap. A device can upload it again.
        let (child, child_bytes) = {
            let mut bytes = make_test_kfr1(space, 5);
            bytes[58] = 1;
            bytes.splice(59..59, [9u8; 32]);
            (sha256_hex(&bytes), bytes)
        };
        fs::write(objects.join(format!("{child}.kfobj")), child_bytes)?;
        fs::write(objects.join(format!("{newer}.kfobj")), b"bit rot")?;
        assert!(restore().1.contains(&listed("incomplete")));
        assert!(!list_valid_space_object_ids(&data, space).contains(&newer));
        fs::write(objects.join(format!("{newer}.kfobj")), &newer_bytes)?;
        assert!(scrub_ciphertext_integrity(&data).is_healthy());

        // After a key change the old key package would not open these records, so nothing changes.
        fs::remove_dir_all(&objects)?;
        fs::create_dir_all(&objects)?;
        let (rotated, rotated_bytes) = record(7, 2);
        fs::write(objects.join(format!("{rotated}.kfobj")), &rotated_bytes)?;
        fs::write(&wrap, b"bit rot")?;
        assert!(restore().1.contains(&listed("incomplete")));
        assert_eq!(list_valid_space_object_ids(&data, space), [rotated]);
        assert_eq!(fs::read(&wrap)?, b"bit rot");
        assert!(no_leftovers(&data));
        server.stop();
        fs::remove_dir_all(dir)
    }

    #[cfg(unix)]
    #[test]
    fn problems_are_reported_once_until_they_are_solved() -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("alerts");
        let (hook, sent) = (dir.join("hook"), dir.join("sent"));
        let set_hook = |body: String| {
            fs::write(&hook, format!("#!/bin/sh\n{body}\n"))?;
            fs::set_permissions(&hook, fs::Permissions::from_mode(0o700))
        };
        let works = format!("echo \"$@\" >> '{}'", sent.display());
        let log = || fs::read_to_string(&sent).unwrap_or_default();
        let mut cfg = SyncdConfig::with_bearer_token(dir.join("data"), "").with_admin_secret("kfa_alerts");
        cfg.backup_folder = Some(dir.join("missing"));
        cfg.env_file = Some(dir.join("syncd.env"));
        cfg.hook = Some(hook.clone());
        let server = SyncdServer::start_with_optional_admin("127.0.0.1:0", Some("127.0.0.1:0"), cfg)?;
        let admin = server.admin_addr().and_then(|a| Admin::login(a, "kfa_alerts")).ok_or(std::io::ErrorKind::Other)?;
        // The disk of the test machine may be nearly full.
        if let Ok(mut cache) = server.state.disk_cache.lock() {
            *cache = Some((u64::MAX, status::DiskSpace { free_bytes: 1 << 40, total_bytes: 1 << 40 }));
        }

        set_hook("exit 1".into())?;
        assert_eq!(admin.call("POST", "alert-test", b"{}").0, 502);
        set_hook(works.clone())?;
        assert_eq!(admin.call("POST", "alert-test", b"{}").0, 200);
        assert_eq!(log(), "notify test\n");

        let now = now_unix_secs();
        alerts::check(&server.state, now);
        assert_eq!(log(), "notify test\n");
        assert_eq!(admin.call("POST", "backups", b"{}").0, 409);
        // An unreachable channel is tried again an hour later and shown until then.
        set_hook("exit 1".into())?;
        alerts::check(&server.state, now);
        assert!(admin.call("GET", "overview", b"").1.contains(r#""alerts":{"failed":true}"#));
        set_hook(works)?;
        alerts::check(&server.state, now + 60);
        assert_eq!(log(), "notify test\n");
        for later in [3600, 7200, 10_800] {
            alerts::check(&server.state, now + later);
            assert_eq!(log(), "notify test\nnotify backup\n");
        }
        assert!(admin.call("GET", "overview", b"").1.contains(r#""alerts":{"failed":false}"#));

        fs::create_dir_all(dir.join("missing"))?;
        assert_eq!(admin.call("POST", "backups", b"{}").0, 200);
        alerts::check(&server.state, now + 11_000);
        fs::remove_dir_all(dir.join("missing"))?;
        assert_eq!(admin.call("POST", "backups", b"{}").0, 409);
        alerts::check(&server.state, now + 11_600);
        assert_eq!(log(), "notify test\nnotify backup\nnotify backup\n");

        // A new sync port is passed on, and a failure there does not undo it.
        let port = free_port()?;
        let body = format!(r#"{{"sync_port":"{port}","listen":"loopback","quota_mib":"64","public_url":""}}"#);
        assert!(admin.call("POST", "settings", body.as_bytes()).1.contains(r#""firewall_updated":true"#));
        assert!(log().ends_with(&format!("port {port}\n")));
        assert!(admin.call("POST", "settings", body.as_bytes()).1.contains(r#""firewall_updated":null"#));
        server.stop();
        fs::remove_dir_all(dir)
    }

    #[test]
    fn devices_can_be_renamed_rekeyed_and_forgotten() -> std::io::Result<()> {
        let dir = temp_dir("devices");
        let (server, admin) = package_server(&dir, "kfa_devices")?;
        let sync = server.local_addr();
        let space = "sp_0123456789abcdef0123456789abcdef";
        let can_sync = |token: &str| {
            let auth = format!("Bearer {token}");
            http_call(sync, "GET", &format!("/v0/spaces/{space}/summary"), &[("Authorization", &auth)], &[]).0 == 200
        };
        let (_, issued) = admin.call("POST", "devices/issue", br#"{"name":"Tom's iPhone","space_scope":"*"}"#);
        let (id, old) = (json_field(issued.as_bytes(), "id"), json_field(issued.as_bytes(), "token"));
        assert!(issued.contains("Tom's iPhone") && can_sync(&old));

        let act = |action: &str, body: &str| admin.call("POST", &format!("devices/{id}/{action}"), body.as_bytes());
        assert_eq!(act("rename", r#"{"name":" "}"#).0, 400);
        assert_eq!(act("rename", r#"{"name":"客厅 iPad"}"#).0, 200);
        assert!(admin.call("GET", "devices", b"").1.contains("客厅 iPad"));

        let new = json_field(act("token", "{}").1.as_bytes(), "token");
        assert!(new.starts_with("kfd_") && can_sync(&new) && !can_sync(&old));
        assert!(DeviceRegistry::load(&dir.join("data")).authenticate(&new, space, None).is_some());

        assert_eq!(act("forget", "{}").0, 404); // Still active.
        assert_eq!(act("revoke", "{}").0, 200);
        assert!(!can_sync(&new));
        assert_eq!(act("token", "{}").0, 404); // Access cannot come back this way.
        assert_eq!(act("forget", "{}").0, 200);
        assert_eq!(admin.call("GET", "devices", b"").1, r#"{"devices":[]}"#);

        // Strangers cannot fill the device list.
        let registry = DeviceRegistry::load(&dir.join("other"));
        for _ in 0..32 {
            assert!(registry.request_enrollment("x", "*", "", "10.0.0.9").is_ok());
        }
        assert!(registry.request_enrollment("x", "*", "", "10.0.0.9").is_err());
        assert!(registry.issue_active_device("mine", "*", "", "10.0.0.2").is_ok());
        assert_eq!(registry.reject_all_pending(), 32);
        assert_eq!(registry.counts(), (1, 0, 0));
        server.stop();
        fs::remove_dir_all(dir)
    }

    #[test]
    fn forwarded_addresses_cannot_evade_the_rate_limit() -> std::io::Result<()> {
        let dir = temp_dir("forwarded");
        let (server, admin) = package_server(&dir, "kfa_forwarded")?;
        for i in 0..11 {
            // The client controls everything before the entry that the local proxy appends.
            let forged = format!("10.9.8.{i}, 203.0.113.7");
            let (st, _, _) =
                http_call(admin.addr, "POST", "/admin/api/login", &[("X-Forwarded-For", &forged)], br#"{"secret":"no"}"#);
            assert_eq!(st, if i < 10 { 401 } else { 429 });
        }
        assert!(Admin::login(admin.addr, "kfa_forwarded").is_some()); // Another address still can.
        server.stop();

        // Other machines may only speak for a device when they are configured as its proxy.
        let head = |peer: &str, trusted: &[IpAddr]| {
            let raw = b"GET / HTTP/1.1\r\nX-Forwarded-For: 10.0.0.5\r\n\r\n";
            let peer: IpAddr = peer.parse().ok()?;
            read_head(&mut raw.as_slice(), peer, trusted).ok().map(|(req, _)| req.client_ip.to_string())
        };
        let gateway = [IpAddr::from([172, 18, 0, 1])];
        assert_eq!(head("172.18.0.1", &gateway).as_deref(), Some("10.0.0.5"));
        assert_eq!(head("172.18.0.1", &[]).as_deref(), Some("172.18.0.1"));
        assert_eq!(head("192.168.1.9", &gateway).as_deref(), Some("192.168.1.9"));
        fs::remove_dir_all(dir)
    }

    #[test]
    fn scheduled_check_waits_for_startup_then_runs_weekly() {
        let start = 1_000_000;
        assert!(!scrub_due(start + 60, start, None));
        assert!(scrub_due(start + SCRUB_START_DELAY_SECS, start, None));
        let last = start + SCRUB_START_DELAY_SECS;
        assert!(!scrub_due(last + SCRUB_INTERVAL_SECS - 1, start, Some(last)));
        assert!(scrub_due(last + SCRUB_INTERVAL_SECS, start, Some(last)));
        assert!(!scrub_due(last, start, Some(last + 99))); // Clock moved back.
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
        let backup = || -> std::io::Result<Vec<u8>> {
            let out = dir.join(format!("out-{}.tar", security::random_hex::<8>()?));
            archive::export_offline(&dir, &out)?;
            fs::read(out)
        };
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
        let admin = [("Cookie", cookie.as_str()), ("X-Keyfold-CSRF", csrf.as_str())];
        let (st, _, prepared) = http_call(admin_addr, "POST", "/admin/api/backup", &admin, b"{}");
        assert_eq!(st, 200);
        let url = format!("/admin/api/backup.tar?id={}", json_field(&prepared, "id"));
        assert_eq!(http_call(admin_addr, "GET", "/admin/api/backup.tar?id=other", &admin, &[]).0, 404);
        assert_eq!(http_call(admin_addr, "GET", &url, &[], &[]).0, 401);
        // Preparing is not enough. Only a finished download counts as a backup.
        let never_backed_up = || {
            let overview = http_call(admin_addr, "GET", "/admin/api/overview", &admin, &[]).2;
            String::from_utf8_lossy(&overview).contains(r#""last_backup_unix":null"#)
        };
        assert!(never_backed_up());
        let (st, _, tar_bytes) = http_call(admin_addr, "GET", &url, &admin, &[]);
        assert_eq!(st, 200);
        assert!(!never_backed_up());
        // One download per archive.
        assert_eq!(http_call(admin_addr, "GET", &url, &admin, &[]).0, 404);
        assert!(no_leftovers(&dir));
        let tar_lossy = String::from_utf8_lossy(&tar_bytes);
        assert!(tar_lossy.contains(&format!("{obj_id}.kfobj")));
        assert!(!tar_lossy.contains("devices.tsv"));
        assert!(!tar_lossy.contains(&dev_token));
        assert!(!tar_lossy.contains(admin_secret));

        let wrap_path = space_root_wrap_path(&dir, space_a);
        assert!(fs::remove_file(&wrap_path).is_ok());
        let (status, _, error) = http_call(admin_addr, "POST", "/admin/api/backup", &admin, b"{}");
        assert_eq!(status, 409);
        assert!(String::from_utf8_lossy(&error).contains("backup_incomplete"));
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
        assert_eq!(http_call(admin_addr, "POST", "/admin/api/backup", &admin, b"{}").0, 409);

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
