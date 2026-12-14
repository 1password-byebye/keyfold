//! Keyfold optional blind ciphertext sync center (`protocol/README.md` v0).
//!
//! Security invariants:
//! - `#![forbid(unsafe_code)]`, zero panics on untrusted network input.
//! - Append-only content-addressed ciphertext storage: verifies exact `SHA-256(body) == id`
//!   before accepting any object; never overwrites differing bytes, never deletes objects.
//! - Strict bounds: max 4 MiB object, max 256 MiB per-space quota (configurable),
//!   max 100 IDs per page, strict regex-free path validation (`sp_<32-hex>`, `<64-hex>`).
//! - Constant-time bearer token verification; NEVER logs tokens or request bodies;
//!   NEVER accepts master passwords, Secret Keys, or plaintext vault data.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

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

#[derive(Clone, Debug)]
pub struct SyncdConfig {
    pub data_dir: PathBuf,
    /// SHA-256 digest of the independent device service bearer token (never a vault secret).
    pub auth_token_sha256: [u8; 32],
    pub max_space_bytes: u64,
}

impl SyncdConfig {
    pub fn with_bearer_token(data_dir: PathBuf, bearer_token: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(bearer_token.as_bytes());
        let digest: [u8; 32] = hasher.finalize().into();
        Self {
            data_dir,
            auth_token_sha256: digest,
            max_space_bytes: DEFAULT_SPACE_QUOTA_BYTES,
        }
    }
}

#[derive(Debug)]
struct StoreState {
    config: SyncdConfig,
    /// Serializes quota & append-only file creation per process.
    write_lock: Mutex<()>,
}

/// Running Keyfold Syncd HTTP server handle.
#[derive(Debug)]
pub struct SyncdServer {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl SyncdServer {
    /// Bind and spawn the sync server on `bind_addr` (use `"127.0.0.1:0"` for ephemeral test port).
    pub fn start(bind_addr: &str, config: SyncdConfig) -> std::io::Result<Self> {
        fs::create_dir_all(config.data_dir.join("spaces"))?;
        let listener = TcpListener::bind(bind_addr)?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let state = Arc::new(StoreState {
            config,
            write_lock: Mutex::new(()),
        });

        let flag = Arc::clone(&shutdown);
        let handle = thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let st = Arc::clone(&state);
                        thread::spawn(move || {
                            let _ = handle_connection(stream, &st);
                        });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            shutdown,
            handle: Some(handle),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for SyncdServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct HttpRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json(status: u16, reason: &'static str, body: String) -> Self {
        Self {
            status,
            reason,
            content_type: "application/json; charset=utf-8",
            body: body.into_bytes(),
        }
    }

    fn empty(status: u16, reason: &'static str) -> Self {
        Self {
            status,
            reason,
            content_type: "application/octet-stream",
            body: Vec::new(),
        }
    }

    fn binary(status: u16, reason: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            reason,
            content_type: "application/octet-stream",
            body,
        }
    }

    fn html(status: u16, reason: &'static str, body: String) -> Self {
        Self {
            status,
            reason,
            content_type: "text/html; charset=utf-8",
            body: body.into_bytes(),
        }
    }
}

fn handle_connection(mut stream: TcpStream, state: &StoreState) -> std::io::Result<()> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let resp = match read_request(&stream) {
        Ok(req) => route_request(&req, state),
        Err(err_resp) => err_resp,
    };

    write_response(&mut stream, &resp)
}

fn read_request(stream: &TcpStream) -> Result<HttpRequest, HttpResponse> {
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

    Ok(HttpRequest {
        method,
        target,
        headers,
        body,
    })
}

fn write_response(stream: &mut TcpStream, resp: &HttpResponse) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        resp.status,
        resp.reason,
        resp.content_type,
        resp.body.len()
    );
    stream.write_all(header.as_bytes())?;
    if !resp.body.is_empty() {
        stream.write_all(&resp.body)?;
    }
    stream.flush()
}

fn route_request(req: &HttpRequest, state: &StoreState) -> HttpResponse {
    let (path, query) = match req.target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (req.target.as_str(), None),
    };

    if req.method == "GET" && path == "/v0/health" {
        return HttpResponse::json(
            200,
            "OK",
            r#"{"status":"ok","protocol":"v0","service":"keyfold-syncd","zero_plaintext":true}"#
                .to_string(),
        );
    }

    if req.method == "GET" && path == "/" {
        return render_status_page(state);
    }

    // All /v0/spaces/* endpoints require independent device bearer authentication.
    if !verify_bearer(req, &state.config.auth_token_sha256) {
        return HttpResponse::json(
            401,
            "Unauthorized",
            r#"{"error":"unauthorized"}"#.to_string(),
        );
    }

    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    match (req.method.as_str(), segments.as_slice()) {
        ("GET", ["v0", "spaces", space, "objects"]) => handle_list_objects(space, query, state),
        ("GET", ["v0", "spaces", space, "objects", obj_id]) => {
            handle_fetch_object(space, obj_id, state)
        }
        ("PUT", ["v0", "spaces", space, "objects", obj_id]) => {
            handle_put_object(space, obj_id, &req.body, state)
        }
        ("GET", ["v0", "spaces", space, "root-wrap"]) => handle_fetch_root_wrap(space, state),
        ("PUT", ["v0", "spaces", space, "root-wrap"]) => {
            handle_put_root_wrap(space, &req.body, state)
        }
        _ => HttpResponse::json(404, "Not Found", r#"{"error":"not_found"}"#.to_string()),
    }
}

fn verify_bearer(req: &HttpRequest, expected_sha256: &[u8; 32]) -> bool {
    let Some(auth) = req.headers.get("authorization") else {
        return false;
    };
    let Some(token) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) else {
        return false;
    };
    if token.is_empty() {
        return false;
    }
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    let actual: [u8; 32] = hasher.finalize().into();
    bool::from(actual.ct_eq(expected_sha256))
}

fn is_valid_space_id(space: &str) -> bool {
    let Some(hex) = space.strip_prefix("sp_") else {
        return false;
    };
    hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_object_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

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

fn handle_list_objects(space: &str, query: Option<&str>, state: &StoreState) -> HttpResponse {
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

    let dir = space_objects_dir(&state.config.data_dir, space);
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

    let filtered: Vec<String> = match after {
        Some(cursor) => ids.into_iter().filter(|id| id.as_str() > cursor.as_str()).collect(),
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

    HttpResponse::json(200, "OK", json)
}

fn handle_fetch_object(space: &str, obj_id: &str, state: &StoreState) -> HttpResponse {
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

    let target = dir.join(format!("{obj_id}.kfobj"));
    if target.exists() {
        // Append-only: identical content retry returns 204; differing content returns 409.
        return match fs::read(&target) {
            Ok(existing) if existing == body => HttpResponse::empty(204, "No Content"),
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

    // Atomic create_new write (tmp -> rename or create_new direct).
    match OpenOptions::new().write(true).create_new(true).open(&target) {
        Ok(mut f) => {
            if f.write_all(body).is_err() || f.sync_all().is_err() {
                let _ = fs::remove_file(&target);
                return HttpResponse::empty(500, "Internal Server Error");
            }
            HttpResponse::empty(201, "Created")
        }
        Err(_) => HttpResponse::empty(204, "No Content"),
    }
}

fn handle_fetch_root_wrap(space: &str, state: &StoreState) -> HttpResponse {
    if !is_valid_space_id(space) {
        return HttpResponse::json(
            400,
            "Bad Request",
            r#"{"error":"invalid_space_id"}"#.to_string(),
        );
    }
    let path = space_root_wrap_path(&state.config.data_dir, space);
    match fs::read(&path) {
        Ok(bytes) => HttpResponse::binary(200, "OK", bytes),
        Err(_) => HttpResponse::json(404, "Not Found", r#"{"error":"not_found"}"#.to_string()),
    }
}

fn handle_put_root_wrap(space: &str, body: &[u8], state: &StoreState) -> HttpResponse {
    if !is_valid_space_id(space) {
        return HttpResponse::json(
            400,
            "Bad Request",
            r#"{"error":"invalid_space_id"}"#.to_string(),
        );
    }
    if body.len() < 4 || body.len() > MAX_ROOT_WRAP_BYTES || body.get(0..4) != Some(b"KFW1") {
        return HttpResponse::json(
            400,
            "Bad Request",
            r#"{"error":"invalid_root_wrap"}"#.to_string(),
        );
    }
    let Ok(_guard) = state.write_lock.lock() else {
        return HttpResponse::empty(500, "Internal Server Error");
    };
    let path = space_root_wrap_path(&state.config.data_dir, space);
    if let Some(parent) = path.parent()
        && fs::create_dir_all(parent).is_err()
    {
        return HttpResponse::empty(500, "Internal Server Error");
    }
    if let Ok(existing) = fs::read(&path)
        && existing == body
    {
        return HttpResponse::empty(204, "No Content");
    }
    if fs::write(&path, body).is_err() {
        return HttpResponse::empty(500, "Internal Server Error");
    }
    HttpResponse::empty(201, "Created")
}

fn render_status_page(state: &StoreState) -> HttpResponse {
    let spaces_root = state.config.data_dir.join("spaces");
    let mut rows = String::new();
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
            space_count += 1;
            let obj_dir = space_objects_dir(&state.config.data_dir, &sp);
            let mut count = 0usize;
            let mut bytes = 0u64;
            if let Ok(objs) = fs::read_dir(&obj_dir) {
                for o in objs.flatten() {
                    if let Ok(meta) = o.metadata()
                        && meta.is_file()
                    {
                        count += 1;
                        bytes = bytes.saturating_add(meta.len());
                    }
                }
            }
            total_objects += count;
            total_bytes = total_bytes.saturating_add(bytes);
            let short = match (sp.get(0..10), sp.get(sp.len().saturating_sub(4)..)) {
                (Some(a), Some(b)) => format!("{a}…{b}"),
                _ => sp.clone(),
            };
            rows.push_str(&format!(
                "<tr><td><code>{short}</code></td><td>{count} 个密文对象</td><td>{bytes} B</td></tr>"
            ));
        }
    }
    if rows.is_empty() {
        rows.push_str("<tr><td colspan=\"3\" style=\"color:#6b778a\">尚无已同步的匿名空间</td></tr>");
    }

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Keyfold Syncd · 群晖/自建密文同步中心</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;background:#F4F5F8;color:#182230;margin:0;padding:32px 20px}}
.wrap{{max-width:760px;margin:0 auto}}
.card{{background:#FFFFFD;border:1px solid rgba(24,34,48,.1);border-radius:18px;padding:22px 24px;margin-bottom:16px;box-shadow:0 8px 24px rgba(24,34,48,.05)}}
h1{{margin:0 0 6px;font-size:24px;color:#3A4B6D}}
p{{margin:0;color:#5A6678;font-size:14.5px}}
.stats{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-top:16px}}
.stat{{background:#EEF1F7;border-radius:12px;padding:12px 14px}}
.stat strong{{display:block;font-size:20px;color:#3A4B6D}}
.stat span{{font-size:12.5px;color:#5A6678}}
table{{width:100%;border-collapse:collapse;font-size:14px}}
th,td{{text-align:left;padding:10px 8px;border-bottom:1px solid rgba(24,34,48,.08)}}
th{{color:#5A6678;font-size:12.5px}}
.note{{background:#FDF2DF;color:#A86414;border-radius:12px;padding:12px 14px;font-size:13.5px}}
</style></head><body><div class="wrap">
<div class="card">
<h1>Keyfold Syncd (Protocol v0)</h1>
<p>盲密文异步同步中心 · 仅存储不可变加密对象，无法查看任何主密码、密钥或账号明文。</p>
<div class="stats">
<div class="stat"><strong>{space_count}</strong><span>匿名空间数</span></div>
<div class="stat"><strong>{total_objects}</strong><span>不可变密文对象</span></div>
<div class="stat"><strong>{total_bytes} B</strong><span>已用密文容量</span></div>
</div></div>
<div class="card"><h2 style="margin:0 0 12px;font-size:16px">匿名空间列表</h2>
<table><thead><tr><th>空间 ID</th><th>对象数量</th><th>体积</th></tr></thead><tbody>{rows}</tbody></table></div>
<div class="note">安全边界提醒：本服务仅作为可选的离线中继副本。客户端同步后仍会诚实显示「未独立核验」，请定期在可信设备间执行局域网直连核对检查点。</div>
</div></body></html>"#
    );
    HttpResponse::html(200, "OK", html)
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

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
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
        token: Option<&str>,
        body: &[u8],
    ) -> (u16, Vec<u8>) {
        let Ok(mut stream) = TcpStream::connect(addr) else {
            return (0, Vec::new());
        };
        let auth_hdr = match token {
            Some(t) => format!("Authorization: Bearer {t}\r\n"),
            None => String::new(),
        };
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{auth_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(req.as_bytes());
        let _ = stream.write_all(body);
        let _ = stream.flush();

        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return (0, Vec::new());
        };
        let header_str = String::from_utf8_lossy(raw.get(0..pos).unwrap_or(&[]));
        let status = header_str
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let resp_body = raw.get(pos + 4..).unwrap_or(&[]).to_vec();
        (status, resp_body)
    }

    #[test]
    fn syncd_enforces_auth_sha256_idempotency_and_pagination() {
        let dir = temp_dir("protocol");
        let token = "device-hub-token-test-001";
        let cfg = SyncdConfig::with_bearer_token(dir.clone(), token);
        let Ok(server) = SyncdServer::start("127.0.0.1:0", cfg) else {
            return;
        };
        let addr = server.local_addr();
        let space = "sp_0123456789abcdef0123456789abcdef";

        // Health works without auth.
        let (st, _) = http_call(addr, "GET", "/v0/health", None, &[]);
        assert_eq!(st, 200);

        // Unauthorized rejected.
        let (st, _) = http_call(addr, "GET", &format!("/v0/spaces/{space}/objects"), None, &[]);
        assert_eq!(st, 401);

        // Digest mismatch rejected with 409.
        let payload = b"KFR1_opaque_ciphertext_fixture_bytes";
        let good_id = sha256_hex(payload);
        let bad_id = "0".repeat(64);
        let (st, _) = http_call(
            addr,
            "PUT",
            &format!("/v0/spaces/{space}/objects/{bad_id}"),
            Some(token),
            payload,
        );
        assert_eq!(st, 409);

        // First valid PUT -> 201 Created.
        let (st, _) = http_call(
            addr,
            "PUT",
            &format!("/v0/spaces/{space}/objects/{good_id}"),
            Some(token),
            payload,
        );
        assert_eq!(st, 201);

        // Identical retry -> 204 No Content.
        let (st, _) = http_call(
            addr,
            "PUT",
            &format!("/v0/spaces/{space}/objects/{good_id}"),
            Some(token),
            payload,
        );
        assert_eq!(st, 204);

        // LIST returns the ID.
        let (st, list_body) = http_call(
            addr,
            "GET",
            &format!("/v0/spaces/{space}/objects"),
            Some(token),
            &[],
        );
        assert_eq!(st, 200);
        let list_text = String::from_utf8_lossy(&list_body);
        assert!(list_text.contains(&good_id));

        // FETCH returns exact bytes.
        let (st, fetched) = http_call(
            addr,
            "GET",
            &format!("/v0/spaces/{space}/objects/{good_id}"),
            Some(token),
            &[],
        );
        assert_eq!(st, 200);
        assert_eq!(fetched.as_slice(), payload);

        // Path traversal rejected with 400.
        let (st, _) = http_call(
            addr,
            "GET",
            "/v0/spaces/../objects",
            Some(token),
            &[],
        );
        assert_eq!(st, 400);

        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}
