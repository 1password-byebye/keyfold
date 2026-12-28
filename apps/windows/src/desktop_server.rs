//! Hardened local Indigo 21 Desktop UI server for Keyfold for Windows.
//!
//! Pure-std HTTP/1.1 server (`std::net::TcpListener`, zero third-party web framework bloat)
//! enforcing strict desktop security boundaries:
//! - Binds strictly to `127.0.0.1:0` (ephemeral loopback port).
//! - Single-use 256-bit CSPRNG bootstrap nonce exchanged on initial window open for an
//!   `HttpOnly; SameSite=Strict` session cookie + `X-Keyfold-CSRF` header token.
//! - Rejects ANY request with mismatched `Host` (blocks DNS rebinding).
//! - Rejects ANY `/api/*` request with missing/wrong `kf_sid` cookie OR `X-Keyfold-CSRF` header.
//! - Note: Chrome Extension communication NEVER touches this HTTP server — it uses Chrome
//!   Native Messaging stdio + Windows Named Pipe `KFNM1` (`chrome_bridge.rs`).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use base64ct::{Base64, Encoding};
use keyfold_crypto::{fill_random, master_password};
use keyfold_sync::hub_join::Answer;
use serde::{Deserialize, Serialize};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::migration_bridge::{self, CommitMigratedItemInput};
use crate::models::{
    DevCredentialMeta, FieldSection, IdentityGlyph, PairingOfferDTO, VaultColor,
    VaultDeleteStrategy, VaultIcon, VaultItemKind, bytes_to_hex, now_unix_ms,
};
use crate::platform_win;
use crate::synology::evaluate_network_safety;
use crate::update::Updater;
use crate::vault::{MigrationPreviewRequest, SaveItemInput, VaultController};

/// Cookies ignore the port, so a debug window must not overwrite the session of a release window.
pub const SESSION_COOKIE: &str =
    if keyfold_native_host::DEBUG_BUILD { "kf_sid_debug" } else { "kf_sid" };

const INDEX_HTML: &str = include_str!("../ui/index.html");
const STYLES_CSS: &str = include_str!("../ui/styles.css");
const I18N_JS: &str = include_str!("../ui/i18n.js");
const ICONS_JS: &str = include_str!("../ui/icons.js");
const APP_JS: &str = include_str!("../ui/app.js");
const BRAND_ICON: &str = include_str!("../../../brand/keyfold.svg");
const BRAND_MARK: &str = include_str!("../../../brand/keyfold-mark.svg");
const SMALL_ICON: &str = include_str!("../../../brand/keyfold-small.svg");

const LOCALE_ZH_HANS: &str = include_str!("../ui/locales/zh-Hans.json");
const LOCALE_ZH_HANT: &str = include_str!("../ui/locales/zh-Hant.json");
const LOCALE_EN: &str = include_str!("../ui/locales/en.json");
const LOCALE_JA: &str = include_str!("../ui/locales/ja.json");
const LOCALE_RU: &str = include_str!("../ui/locales/ru.json");

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_BODY_BYTES: usize = 48 * 1024 * 1024;

const CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

struct UiServerState {
    vault: Arc<VaultController>,
    updates: Arc<Updater>,
    shortcuts: crate::shortcuts::Shortcuts,
    preferences: Mutex<Option<UiPreferences>>,
    expected_host: String,
    bootstrap_token: String,
    bootstrap_consumed: AtomicBool,
    session_cookie: String,
    csrf_token: String,
}

// Each launch uses a new loopback origin. Keep only these two display choices outside
// browser storage so they survive a restart and are available on the welcome screen.
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct UiPreferences {
    language: UiLanguage,
    appearance: UiAppearance,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum UiLanguage {
    System,
    #[serde(rename = "zh-Hans")]
    ZhHans,
    #[serde(rename = "zh-Hant")]
    ZhHant,
    En,
    Ja,
    Ru,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum UiAppearance {
    System,
    Light,
    Dark,
}

const UI_PREFERENCES: &str = "ui-preferences.json";

impl UiServerState {
    fn preferences(&self, update: Option<UiPreferences>) -> Result<Option<UiPreferences>, String> {
        let mut current = self.preferences.lock().map_err(|_| "settings.failed")?;
        if let Some(next) = update {
            let path = self.vault.storage().root_dir().join(UI_PREFERENCES);
            let bytes = serde_json::to_vec(&next).map_err(|_| "settings.failed")?;
            crate::storage::atomic_write(&path, &bytes).map_err(|_| "settings.failed")?;
            *current = Some(next);
        }
        Ok(*current)
    }
}

pub struct DesktopUiServerHandle {
    pub port: u16,
    pub bootstrap_url: String,
    pub session_cookie: String,
    pub csrf_token: String,
    running: Arc<AtomicBool>,
}

impl std::fmt::Debug for DesktopUiServerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DesktopUiServerHandle")
            .field("port", &self.port)
            .finish()
    }
}

impl DesktopUiServerHandle {
    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

impl Drop for DesktopUiServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

struct HttpRequest {
    method: String,
    path: String,
    query: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    extra_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn text(status: u16, reason: &'static str, content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            reason,
            content_type,
            extra_headers: Vec::new(),
            body: body.into(),
        }
    }

    fn json_val(status: u16, reason: &'static str, val: &Value) -> Self {
        let bytes = serde_json::to_vec(val).unwrap_or_else(|_| b"{\"ok\":false,\"error\":\"encode\"}".to_vec());
        Self::text(status, reason, "application/json; charset=utf-8", bytes)
    }

    fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.into(), value.into()));
        self
    }
}

fn random_hex_32() -> Result<String, String> {
    let mut buf = [0u8; 32];
    fill_random(&mut buf).map_err(|_| "CSPRNG 生成会话令牌失败".to_string())?;
    Ok(bytes_to_hex(&buf))
}

pub fn start_desktop_ui_server(
    vault: Arc<VaultController>,
) -> Result<DesktopUiServerHandle, String> {
    start_ui_server(vault, false)
}

pub fn start_ui_server(vault: Arc<VaultController>, desktop: bool) -> Result<DesktopUiServerHandle, String> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| format!("无法绑定本机 UI 端口：{e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("无法读取 UI 端口：{e}"))?
        .port();

    let bootstrap_token = random_hex_32()?;
    let session_cookie = random_hex_32()?;
    let csrf_token = random_hex_32()?;
    let expected_host = format!("127.0.0.1:{port}");
    let bootstrap_url = format!("http://{expected_host}/?bootstrap={bootstrap_token}");

    let state = Arc::new(UiServerState {
        shortcuts: crate::shortcuts::Shortcuts::new(vault.clone(), port, desktop),
        preferences: Mutex::new(std::fs::read(vault.storage().root_dir().join(UI_PREFERENCES))
            .ok().and_then(|data| serde_json::from_slice(&data).ok())),
        updates: Updater::new(vault.storage().root_dir()),
        vault,
        expected_host,
        bootstrap_token,
        bootstrap_consumed: AtomicBool::new(false),
        session_cookie: session_cookie.clone(),
        csrf_token: csrf_token.clone(),
    });
    let running = Arc::new(AtomicBool::new(true));
    let running_bg = Arc::clone(&running);

    // Lives in this process, so the vault locks on time with every window closed or asleep.
    let idle = Arc::downgrade(&state);
    let running_idle = Arc::clone(&running);
    thread::spawn(move || {
        while running_idle.load(Ordering::SeqCst) {
            let Some(state) = idle.upgrade() else { break };
            state.shortcuts.lock_if_idle();
            state.updates.check_if_due();
            drop(state);
            thread::sleep(Duration::from_secs(1));
        }
    });

    thread::spawn(move || {
        while running_bg.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    if !running_bg.load(Ordering::SeqCst) {
                        break;
                    }
                    let st = Arc::clone(&state);
                    thread::spawn(move || {
                        handle_connection(stream, st);
                    });
                }
                Err(_) => break,
            }
        }
    });

    Ok(DesktopUiServerHandle {
        port,
        bootstrap_url,
        session_cookie,
        csrf_token,
        running,
    })
}

fn handle_connection(mut stream: TcpStream, state: Arc<UiServerState>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_nodelay(true);

    let resp = match read_http_request(&mut stream) {
        Ok(req) => route_request(&req, &state),
        Err((status, reason, msg)) => HttpResponse::json_val(
            status,
            reason,
            &json!({ "ok": false, "error": msg }),
        ),
    };
    let _ = write_http_response(&mut stream, &resp);
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, (u16, &'static str, String)> {
    let mut raw = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
        if raw.len() >= MAX_HEADER_BYTES {
            return Err((431, "Request Header Fields Too Large", "headers_too_large".into()));
        }
        let n = stream
            .read(&mut chunk)
            .map_err(|_| (400, "Bad Request", "read_failed".into()))?;
        if n == 0 {
            return Err((400, "Bad Request", "empty_request".into()));
        }
        if let Some(slice) = chunk.get(..n) {
            raw.extend_from_slice(slice);
        }
    };

    let header_bytes = raw
        .get(..header_end)
        .ok_or_else(|| (400, "Bad Request", "invalid_header_bounds".into()))?;
    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| (400, "Bad Request", "invalid_utf8_headers".into()))?;

    let mut lines = header_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| (400, "Bad Request", "missing_request_line".into()))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| (400, "Bad Request", "missing_method".into()))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| (400, "Bad Request", "missing_target".into()))?;
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            headers
                .entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push_str("; ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        }
    }

    if headers.contains_key("transfer-encoding") {
        return Err((400, "Bad Request", "chunked_not_supported".into()));
    }

    let content_length: usize = match headers.get("content-length") {
        Some(v) => v
            .parse::<usize>()
            .map_err(|_| (400, "Bad Request", "invalid_content_length".into()))?,
        None => 0,
    };
    if content_length > MAX_BODY_BYTES {
        return Err((413, "Payload Too Large", "body_too_large".into()));
    }

    let body_start = header_end.saturating_add(4);
    let mut body = raw
        .get(body_start..)
        .map(|s| s.to_vec())
        .unwrap_or_default();
    if body.len() > content_length {
        body.truncate(content_length);
    }
    while body.len() < content_length {
        let remaining = content_length.saturating_sub(body.len());
        let to_read = remaining.min(chunk.len());
        let Some(dst) = chunk.get_mut(..to_read) else {
            break;
        };
        let n = stream
            .read(dst)
            .map_err(|_| (400, "Bad Request", "incomplete_body".into()))?;
        if n == 0 {
            return Err((400, "Bad Request", "unexpected_eof".into()));
        }
        if let Some(slice) = chunk.get(..n) {
            body.extend_from_slice(slice);
        }
    }

    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\n",
        resp.status,
        resp.reason,
        resp.content_type,
        resp.body.len()
    );
    for (k, v) in &resp.extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(&resp.body)?;
    stream.flush()
}

fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_cookie(headers: &BTreeMap<String, String>, name: &str) -> Option<String> {
    let raw = headers.get("cookie")?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=')
            && k.trim() == name
        {
            return Some(v.trim().to_string());
        }
    }
    None
}

fn extract_query_param<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == name
        {
            return Some(v);
        }
    }
    None
}

fn verify_host(headers: &BTreeMap<String, String>, state: &UiServerState) -> bool {
    headers
        .get("host")
        .is_some_and(|h| h == &state.expected_host)
}

fn verify_api_auth(req: &HttpRequest, state: &UiServerState) -> Result<(), HttpResponse> {
    if !verify_host(&req.headers, state) {
        return Err(HttpResponse::json_val(
            403,
            "Forbidden",
            &json!({ "ok": false, "error": "invalid_host" }),
        ));
    }
    let cookie_ok = extract_cookie(&req.headers, SESSION_COOKIE)
        .is_some_and(|c| ct_eq(&c, &state.session_cookie));
    let csrf_ok = req
        .headers
        .get("x-keyfold-csrf")
        .is_some_and(|t| ct_eq(t, &state.csrf_token));
    if !cookie_ok || !csrf_ok {
        return Err(HttpResponse::json_val(
            401,
            "Unauthorized",
            &json!({ "ok": false, "error": "unauthorized_ui_session" }),
        ));
    }
    Ok(())
}

fn parse_json<T: DeserializeOwned>(req: &HttpRequest) -> Result<T, HttpResponse> {
    serde_json::from_slice(&req.body).map_err(|e| {
        HttpResponse::json_val(
            400,
            "Bad Request",
            &json!({ "ok": false, "error": format!("请求 JSON 解析失败：{e}") }),
        )
    })
}

fn api_result<T: serde::Serialize>(res: Result<T, String>) -> HttpResponse {
    match res {
        Ok(data) => HttpResponse::json_val(200, "OK", &json!({ "ok": true, "data": data })),
        Err(err) if err.starts_with("sync.") || err.starts_with("backup.") || err.starts_with("masterPassword.") || err.starts_with("shortcut.") || err.starts_with("update.") || err == "extension.locked" || err == "settings.failed"
            || matches!(err.as_str(), crate::device_unlock::FAILED | crate::device_unlock::SETUP
                | crate::device_unlock::EXPIRED | "quick.passwordFirst")
            || err == crate::vault::INVALID_DATABASE_ADDRESS || err == crate::vault::INVALID_SERVER_ADDRESS => HttpResponse::json_val(
            400,
            "Bad Request",
            &json!({ "ok": false, "error": err, "errorKey": err }),
        ),
        Err(err) if err == crate::vault::IMPORT_BUSY => HttpResponse::json_val(
            400,
            "Bad Request",
            &json!({ "ok": false, "error": err, "errorKey": "migrate.busy" }),
        ),
        Err(err) => HttpResponse::json_val(400, "Bad Request", &json!({ "ok": false, "error": err })),
    }
}

fn serve_index(req: &HttpRequest, state: &UiServerState) -> HttpResponse {
    if !verify_host(&req.headers, state) {
        return HttpResponse::text(403, "Forbidden", "text/plain; charset=utf-8", "Invalid Host");
    }

    let has_valid_cookie = extract_cookie(&req.headers, SESSION_COOKIE)
        .is_some_and(|c| ct_eq(&c, &state.session_cookie));

    let mut set_cookie_header: Option<String> = None;
    if !has_valid_cookie {
        let Some(provided) = extract_query_param(&req.query, "bootstrap") else {
            return HttpResponse::text(
                401,
                "Unauthorized",
                "text/plain; charset=utf-8",
                "Keyfold Desktop UI requires single-use bootstrap capability token.",
            );
        };
        if !ct_eq(provided, &state.bootstrap_token)
            || state.bootstrap_consumed.swap(true, Ordering::SeqCst)
        {
            return HttpResponse::text(
                401,
                "Unauthorized",
                "text/plain; charset=utf-8",
                "Bootstrap token invalid or already consumed.",
            );
        }
        set_cookie_header = Some(format!(
            "{SESSION_COOKIE}={}; HttpOnly; SameSite=Strict; Path=/",
            state.session_cookie
        ));
    }

    let html = INDEX_HTML
        .replace("Keyfold for Windows", crate::platform_win::WINDOW_TITLE)
        .replace("__KEYFOLD_CSRF__", &state.csrf_token);
    let mut resp = HttpResponse::text(200, "OK", "text/html; charset=utf-8", html)
        .with_header("Content-Security-Policy", CSP_HEADER);
    if let Some(cookie) = set_cookie_header {
        resp = resp.with_header("Set-Cookie", cookie);
    }
    resp
}

fn route_request(req: &HttpRequest, state: &UiServerState) -> HttpResponse {
    // Static UI assets (still guarded by strict Host verification!)
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => return serve_index(req, state),
        ("GET", path @ ("/keyfold.svg" | "/keyfold-small.svg" | "/keyfold-mark.svg")) => {
            if !verify_host(&req.headers, state) {
                return HttpResponse::text(403, "Forbidden", "text/plain; charset=utf-8", "Invalid Host");
            }
            let icon = match path {
                "/keyfold.svg" => BRAND_ICON,
                "/keyfold-mark.svg" => BRAND_MARK,
                _ => SMALL_ICON,
            };
            return HttpResponse::text(200, "OK", "image/svg+xml", icon);
        }
        ("GET", "/styles.css") => {
            if !verify_host(&req.headers, state) {
                return HttpResponse::text(403, "Forbidden", "text/plain; charset=utf-8", "Invalid Host");
            }
            return HttpResponse::text(200, "OK", "text/css; charset=utf-8", STYLES_CSS);
        }
        ("GET", "/i18n.js") => {
            if !verify_host(&req.headers, state) {
                return HttpResponse::text(403, "Forbidden", "text/plain; charset=utf-8", "Invalid Host");
            }
            return HttpResponse::text(200, "OK", "application/javascript; charset=utf-8", I18N_JS);
        }
        ("GET", "/icons.js") => {
            if !verify_host(&req.headers, state) {
                return HttpResponse::text(403, "Forbidden", "text/plain; charset=utf-8", "Invalid Host");
            }
            return HttpResponse::text(200, "OK", "application/javascript; charset=utf-8", ICONS_JS);
        }
        ("GET", "/app.js") => {
            if !verify_host(&req.headers, state) {
                return HttpResponse::text(403, "Forbidden", "text/plain; charset=utf-8", "Invalid Host");
            }
            return HttpResponse::text(200, "OK", "application/javascript; charset=utf-8", APP_JS);
        }
        ("GET", p) if p.starts_with("/locales/") => {
            if !verify_host(&req.headers, state) {
                return HttpResponse::text(403, "Forbidden", "text/plain; charset=utf-8", "Invalid Host");
            }
            let payload = match p {
                "/locales/zh-Hans.json" => Some(LOCALE_ZH_HANS),
                "/locales/zh-Hant.json" => Some(LOCALE_ZH_HANT),
                "/locales/en.json" => Some(LOCALE_EN),
                "/locales/ja.json" => Some(LOCALE_JA),
                "/locales/ru.json" => Some(LOCALE_RU),
                _ => None,
            };
            return match payload {
                Some(json_str) => HttpResponse::text(200, "OK", "application/json; charset=utf-8", json_str),
                None => HttpResponse::text(404, "Not Found", "text/plain; charset=utf-8", "Unknown locale"),
            };
        }
        _ => {}
    }

    // All /api/* endpoints strictly require Host + HttpOnly Cookie + X-Keyfold-CSRF
    if let Err(err_resp) = verify_api_auth(req, state) {
        return err_resp;
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/state") => api_result(state.vault.snapshot().map(|s| s.redacted_for_ui())),
        ("GET", "/api/preferences") => api_result(state.preferences(None)),
        ("POST", "/api/preferences") => match parse_json(req) {
            Ok(update) => api_result(state.preferences(Some(update))),
            Err(r) => r,
        },
        ("GET", "/api/update") => api_result(Ok(state.updates.status())),
        ("POST", "/api/update/auto") => match parse_json::<bool>(req) {
            Ok(on) => api_result(state.updates.set_auto(on)),
            Err(r) => r,
        },
        ("POST", "/api/update/check") => api_result(Ok(state.updates.check_now())),
        ("POST", "/api/update/download") => api_result(Ok(state.updates.download())),
        ("POST", "/api/update/restart") => api_result(restart_for_update(state)),
        ("GET", "/api/shortcuts") => {
            let after = extract_query_param(&req.query, "after").and_then(|s| s.parse().ok());
            api_result(state.shortcuts.current(after))
        }
        ("POST", "/api/shortcuts") => match parse_json(req) {
            Ok(change) => api_result(state.shortcuts.update(change)),
            Err(r) => r,
        },
        ("POST", "/api/shortcuts/focus") => match parse_json::<bool>(req) {
            Ok(recording) => {
                state.shortcuts.focus(recording);
                api_result(Ok(true))
            }
            Err(r) => r,
        },
        // The page reports keys, clicks and scrolling. Its own polling never keeps the vault open.
        ("POST", "/api/activity") => api_result(Ok(state.vault.stay_unlocked(true))),
        ("POST", "/api/auto-lock") => match parse_json::<AutoLockReq>(req) {
            Ok(body) => api_result(state.vault.set_auto_lock(body.minutes, body.session_epoch)),
            Err(r) => r,
        },
        ("POST", "/api/identities/create") => match parse_json::<CreateIdentityReq>(req) {
            Ok(body) => {
                let glyph = IdentityGlyph::from_raw(&body.glyph);
                api_result(
                    state
                        .vault
                        .create_identity(&body.display_name, glyph, &body.master_password),
                )
            }
            Err(r) => r,
        },
        ("POST", "/api/identities/quick-unlock") => match parse_json::<QuickSettingsReq>(req) {
            Ok(body) => api_result(state.vault.configure_device_unlock(
                &body.session.identity_id, body.session.session_epoch, body.enabled, body.hours,
            )),
            Err(r) => r,
        },
        ("POST", "/api/identities/device-unlock") => match parse_json::<DeviceSessionReq>(req) {
            Ok(body) => api_result(state.shortcuts.unlock(true, ||
                state.vault.unlock_with_device(&body.identity_id, body.session_epoch))),
            Err(r) => r,
        },
        ("POST", "/api/identities/unlock") => match parse_json::<UnlockReq>(req) {
            Ok(body) => api_result(state.shortcuts.unlock(false, ||
                state.vault.unlock_selected_identity(body.identity_id.as_deref(), &body.master_password))),
            Err(r) => r,
        },
        ("POST", "/api/identities/switch") => match parse_json::<SwitchReq>(req) {
            Ok(body) => api_result(state.vault.switch_identity(&body.profile_id)),
            Err(r) => r,
        },
        ("POST", "/api/identities/lock") => {
            state.vault.lock_current_session();
            api_result::<Value>(Ok(json!({ "locked": true })))
        }
        ("POST", "/api/identities/change-password") => match parse_json::<ChangePwReq>(req) {
            Ok(body) => api_result(
                state
                    .vault
                    .change_master_password(&body.current_password, &body.new_password)
                    .map(|()| json!({ "rotated": true })),
            ),
            Err(r) => r,
        },
        ("GET", "/api/identities/emergency-kit") => {
            let snap = state.vault.snapshot();
            api_result(state.vault.load_emergency_kit().map(|(full, groups)| {
                let (profile_name, space_id, created_at_ms) = snap
                    .ok()
                    .and_then(|s| s.active_profile)
                    .map(|p| (p.display_name.clone(), p.space_id(), p.created_at_ms))
                    .unwrap_or_default();
                json!({
                    "emergencyKitString": full,
                    "groups": groups,
                    "profileName": profile_name,
                    "spaceId": space_id,
                    "createdAtMs": created_at_ms,
                    "storedInVault": state.vault.has_emergency_kit_in_vault(),
                })
            }))
        }
        ("POST", "/api/identities/emergency-kit/save-to-vault") => {
            match parse_json::<SaveEmergencyKitReq>(req) {
                Ok(body) => api_result(
                    state
                        .vault
                        .save_emergency_kit_to_default_vault(
                            body.title.as_deref(),
                            body.section_name.as_deref(),
                            body.key_label.as_deref(),
                            body.space_label.as_deref(),
                            body.identity_label.as_deref(),
                            body.notes.as_deref(),
                        )
                        .map(|i| i.redacted_for_ui()),
                ),
                Err(r) => r,
            }
        }
        ("POST", "/api/identities/recover") => match parse_json::<RecoverReq>(req) {
            Ok(body) => handle_recover_identity(body, state),
            Err(r) => r,
        },
        ("POST", "/api/backup/export") => match parse_json::<BackupExportReq>(req) {
            Ok(body) => api_result(export_backup(body, state)),
            Err(r) => r,
        },
        ("POST", "/api/backup/choose") => api_result(choose_backup()),
        ("POST", "/api/backup/restore") => match parse_json::<BackupRestoreReq>(req) {
            Ok(body) => api_result(state.vault.restore_backup(
                Path::new(&body.path), &body.emergency_kit, &body.master_password,
            )),
            Err(r) => r,
        },
        ("POST", "/api/vaults/create") => match parse_json::<CreateVaultReq>(req) {
            Ok(body) => api_result(state.vault.create_vault(
                &body.name,
                VaultIcon::from_raw(&body.icon),
                VaultColor::from_raw(&body.color),
                &body.notes,
                body.is_default,
            )),
            Err(r) => r,
        },
        ("POST", "/api/vaults/update") => match parse_json::<UpdateVaultReq>(req) {
            Ok(body) => api_result(state.vault.update_vault(
                &body.id,
                &body.name,
                VaultIcon::from_raw(&body.icon),
                VaultColor::from_raw(&body.color),
                &body.notes,
                body.is_default,
            )),
            Err(r) => r,
        },
        ("POST", "/api/vaults/delete") => match parse_json::<DeleteVaultReq>(req) {
            Ok(body) => {
                let strategy = if body.mode == "delete" {
                    VaultDeleteStrategy::DeleteItems
                } else {
                    VaultDeleteStrategy::MoveItems(body.target_vault_id.unwrap_or_default())
                };
                api_result(
                    state
                        .vault
                        .delete_vault(&body.id, strategy)
                        .map(|()| json!({ "deleted": true })),
                )
            }
            Err(r) => r,
        },
        ("POST", "/api/items/groups") => match parse_json::<GroupQueryReq>(req) {
            Ok(body) => {
                let kf = body
                    .kind_filter
                    .as_deref()
                    .filter(|s| !s.trim().is_empty() && *s != "all")
                    .map(|s| VaultItemKind::from_raw(Some(s)));
                let vf = body
                    .vault_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let groups: Vec<_> = state
                    .vault
                    .platform_groups_in_vault(&body.query, body.sort_alphabetical, kf, vf)
                    .into_iter()
                    .map(|g| g.redacted_for_ui())
                    .collect();
                api_result(Ok(groups))
            }
            Err(r) => r,
        },
        ("POST", "/api/items/save") => match parse_json::<Value>(req) {
            Ok(raw) => {
                match SaveItemInput::deserialize(&raw) {
                    Ok(input) => api_result(
                        state.vault.save_item_from_editor(input, &raw).map(|i| i.redacted_for_ui()),
                    ),
                    Err(e) => HttpResponse::json_val(
                        400,
                        "Bad Request",
                        &json!({ "ok": false, "error": format!("请求 JSON 解析失败：{e}") }),
                    ),
                }
            }
            Err(r) => r,
        },
        ("POST", "/api/items/move") => match parse_json::<MoveItemReq>(req) {
            Ok(body) => api_result(
                state
                    .vault
                    .move_item(&body.item_id, &body.target_vault_id)
                    .map(|i| i.redacted_for_ui()),
            ),
            Err(r) => r,
        },
        ("POST", "/api/items/archive") => match parse_json::<DeleteItemReq>(req) {
            Ok(body) => api_result(
                state
                    .vault
                    .archive_item(&body.item_id)
                    .map(|i| i.redacted_for_ui()),
            ),
            Err(r) => r,
        },
        ("POST", "/api/items/unarchive") => match parse_json::<DeleteItemReq>(req) {
            Ok(body) => api_result(
                state
                    .vault
                    .unarchive_item(&body.item_id)
                    .map(|i| i.redacted_for_ui()),
            ),
            Err(r) => r,
        },
        ("POST", "/api/items/delete") => match parse_json::<DeleteItemReq>(req) {
            Ok(body) => api_result(
                state
                    .vault
                    .delete_item(&body.item_id)
                    .map(|()| json!({ "deleted": true })),
            ),
            Err(r) => r,
        },
        ("POST", "/api/items/restore") => match parse_json::<DeleteItemReq>(req) {
            Ok(body) => api_result(
                state
                    .vault
                    .restore_deleted_item(&body.item_id)
                    .map(|i| i.redacted_for_ui()),
            ),
            Err(r) => r,
        },
        ("POST", "/api/items/permanent-delete") => match parse_json::<DeleteItemReq>(req) {
            Ok(body) => api_result(
                state
                    .vault
                    .permanently_delete_item(&body.item_id)
                    .map(|()| json!({ "permanentlyDeleted": true })),
            ),
            Err(r) => r,
        },
        ("POST", "/api/items/empty-trash") => api_result(
            state
                .vault
                .empty_recently_deleted()
                .map(|count| json!({ "emptied": count })),
        ),
        ("POST", "/api/items/favorite") => match parse_json::<FavReq>(req) {
            Ok(body) => api_result(
                state
                    .vault
                    .toggle_platform_favorite(&body.group_key)
                    .map(|fav| json!({ "isFavorite": fav })),
            ),
            Err(r) => r,
        },
        ("POST", "/api/items/default-account") => match parse_json::<DefaultAccountReq>(req) {
            Ok(body) => api_result(
                state
                    .vault
                    .set_default_account(&body.account_id, &body.domain)
                    .map(|()| json!({ "updated": true })),
            ),
            Err(r) => r,
        },
        ("POST", "/api/items/totp") => match parse_json::<TotpReq>(req) {
            Ok(body) => api_result(VaultController::live_totp_response(&body.secret, now_unix_ms())),
            Err(r) => r,
        },
        ("POST", "/api/items/totp/batch") => match parse_json::<TotpBatchReq>(req) {
            Ok(body) => {
                // Take one timestamp for all entries. A malformed field occupies its own null slot.
                let now_ms = now_unix_ms();
                let results: Vec<_> = body.secrets.iter().take(256)
                    .map(|secret| VaultController::live_totp_response(secret, now_ms).ok())
                    .collect();
                api_result::<Value>(Ok(json!({ "results": results })))
            }
            Err(r) => r,
        },
        ("POST", "/api/otp/parse") => match parse_json::<OtpParseReq>(req) {
            Ok(body) => api_result(VaultController::import_otp_from_text(&body.text, "text")),
            Err(r) => r,
        },
        ("POST", "/api/otp/from-clipboard") => api_result(VaultController::import_otp_from_clipboard()),
        ("POST", "/api/otp/decode-image") => match parse_json::<OtpDecodeImageReq>(req) {
            Ok(body) => handle_otp_decode_image(body),
            Err(r) => r,
        },
        ("POST", "/api/clipboard/copy") => match parse_json::<CopyReq>(req) {
            Ok(body) => api_result(state.vault.with_clipboard_copy(
                body.session_epoch,
                body.copy_sequence,
                body.account_id.as_deref(),
                |selected| {
                    let command = if body.ssh_command {
                        let item = selected.filter(|i| i.item_kind == VaultItemKind::Server).ok_or("item_not_found")?;
                        Some(item.quick_copy_snippet().ok_or("missing_fields")?.value)
                    } else { None };
                    let outcome = platform_win::copy_sensitive_ephemeral(
                        command.as_deref().unwrap_or(&body.secret), body.ttl_seconds, body.otp_window.as_ref(),
                    )?;
                    // Only the local non-Windows preview needs a browser fallback.
                    let fallback = if cfg!(windows) { None } else { command };
                    Ok(json!({
                        "copied": outcome == platform_win::ClipboardWrite::Native,
                        "expired": outcome == platform_win::ClipboardWrite::Expired,
                        "superseded": false,
                        "ttlSeconds": body.ttl_seconds,
                        "sshCommand": fallback,
                    }))
                },
            ).map(|outcome| outcome.unwrap_or_else(|| json!({ "superseded": true })))),
            Err(r) => r,
        },
        ("POST", "/api/generator") => match parse_json::<GenReq>(req) {
            Ok(body) => api_result(
                VaultController::generate_password(
                    &body.mode,
                    body.length,
                    body.include_symbols,
                    body.word_count,
                )
                .map(|pw| json!({ "password": pw })),
            ),
            Err(r) => r,
        },
        ("POST", "/api/master-password/assess") => match parse_json::<AssessPasswordReq>(req) {
            Ok(body) => {
                let found = master_password::assess(&body.password, &body.identity_name);
                api_result(Ok(json!({ "level": found.level, "missing": found.missing, "accepted": found.accepted() })))
            }
            Err(r) => r,
        },
        ("POST", "/api/master-password/suggest") => api_result(
            master_password::suggest().map(|pw| json!({ "password": pw.as_str() })).map_err(|e| e.to_string()),
        ),
        ("POST", "/api/domains/suggest") => match parse_json::<DomainSuggestReq>(req) {
            Ok(body) => {
                let suggested = state.vault.suggest_platform_name(
                    &body.domains,
                    body.vault_id.as_deref(),
                    &body.locale,
                );
                let refs: Vec<&str> = body.domains.iter().map(String::as_str).collect();
                let normalized = keyfold_migration::domain::extract_domains_lossy(&refs);
                api_result::<Value>(Ok(json!({
                    "suggestedTitle": suggested.unwrap_or_default(),
                    "normalizedDomains": normalized,
                })))
            }
            Err(r) => r,
        },
        ("POST", "/api/conflicts/demo") => api_result(
            state
                .vault
                .trigger_concurrent_conflict_demo()
                .map(|()| json!({ "created": true })),
        ),
        ("POST", "/api/conflicts/resolve") => match parse_json::<ResolveConflictReq>(req) {
            Ok(body) => {
                let resolved_domain = if !body.domains.is_empty() {
                    body.domains.join(",")
                } else {
                    body.domain
                };
                api_result(
                    state
                        .vault
                        .resolve_conflict_from_revision(
                            &body.item_id,
                            body.selected_revision.as_deref(),
                            body.title,
                            resolved_domain,
                            body.username,
                            body.password,
                            body.notes,
                            body.sections,
                            body.item_kind,
                            body.dev_meta,
                        )
                        .map(|i| i.redacted_for_ui()),
                )
            }
            Err(r) => r,
        },
        ("POST", "/api/sync/locked-mode") => match parse_json::<LockedModeReq>(req) {
            Ok(body) => api_result(state.vault.set_sync_while_locked(body.enabled)),
            Err(r) => r,
        },
        ("POST", "/api/sync/lan/sync") => match parse_json::<LanSyncReq>(req) {
            Ok(body) => api_result(
                state
                    .vault
                    .sync_with_lan_peer(&body.host, body.port, body.peer_name),
            ),
            Err(r) => r,
        },
        ("POST", "/api/sync/pairing/start") => api_result(
            state
                .vault
                .start_receiving_pairing(0)
                .map(|(port, offer, fp, code)| {
                    json!({ "port": port, "offer": offer, "fingerprint": fp, "code": code })
                }),
        ),
        ("POST", "/api/sync/pairing/cancel") => {
            state.vault.cancel_receiving_pairing();
            api_result::<Value>(Ok(json!({ "cancelled": true })))
        }
        ("POST", "/api/sync/pairing/fetch-offer") => match parse_json::<PairHostReq>(req) {
            Ok(body) => api_result(
                state
                    .vault
                    .fetch_peer_pairing_offer(&body.host, body.port)
                    .map(|(offer, fp)| json!({ "offer": offer, "fingerprint": fp })),
            ),
            Err(r) => r,
        },
        ("POST", "/api/sync/pairing/send") => match parse_json::<PairSendReq>(req) {
            Ok(body) => api_result(
                state
                    .vault
                    .complete_xwing_pairing_as_sender(&body.offer, &body.code, &body.host, body.port)
                    .map(|peer| json!({ "peerName": peer })),
            ),
            Err(r) => r,
        },
        ("POST", "/api/sync/synology/safety") => match parse_json::<SafetyReq>(req) {
            Ok(body) => api_result(Ok(json!({
                "safety": evaluate_network_safety(&body.endpoint_url),
            }))),
            Err(r) => r,
        },
        ("POST", "/api/sync/synology/bind") => match parse_json::<SynologyBindReq>(req) {
            Ok(body) => api_result(state.vault.bind_synology_hub(
                &body.endpoint_url,
                &body.auth_token,
                body.approve_immediately,
            )),
            Err(r) => r,
        },
        ("POST", "/api/sync/synology/request") => match parse_json::<SafetyReq>(req) {
            Ok(body) => api_result(state.vault.request_hub_access(&body.endpoint_url).map(|()| json!({}))),
            Err(r) => r,
        },
        ("POST", "/api/sync/synology/request/check") => api_result(state.vault.check_hub_access().map(|answer| {
            json!({ "answer": match answer {
                Answer::Waiting => "waiting",
                Answer::Approved => "approved",
                Answer::Rejected => "rejected",
                Answer::Unknown => "unknown",
            }})
        })),
        ("POST", "/api/sync/synology/request/cancel") => {
            api_result(state.vault.cancel_hub_request().map(|()| json!({})))
        }
        ("POST", "/api/sync/synology/sync") => api_result(state.vault.run_synology_async_sync()),
        ("POST", "/api/sync/synology/sync-locked") => match parse_json::<LockedSyncHubReq>(req) {
            Ok(body) => api_result(
                state
                    .vault
                    .sync_synology_hub_while_locked(body.identity_id.as_deref())
                    .map(|res| {
                        json!({
                            "uploaded": res.uploaded,
                            "downloaded": res.downloaded,
                            "skipped": res.skipped,
                            "objectDigest": res.object_digest,
                        })
                    }),
            ),
            Err(r) => r,
        },
        ("POST", "/api/sync/synology/unbind") => api_result(
            state
                .vault
                .unbind_synology_hub()
                .map(|()| json!({ "unbound": true })),
        ),
        ("GET", "/api/chrome/installer") => api_result(crate::extension::options()),
        ("GET", "/api/chrome/connections") => api_result(state.vault.browser_connection_status()),
        ("POST", "/api/chrome/decide") => match parse_json::<BrowserDecision>(req) {
            Ok(body) => api_result(state.vault.decide_browser(&body.request, body.allow)),
            Err(r) => r,
        },
        ("POST", "/api/chrome/forget") => api_result(state.vault.forget_browsers()),
        ("POST", "/api/chrome/install") => match parse_json::<ChromeInstallReq>(req) {
            Ok(body) => api_result(state.vault.install_extension(body.browser)),
            Err(r) => r,
        },
        ("POST", "/api/chrome/share-session") => match parse_json::<ShareSessionReq>(req) {
            Ok(body) => api_result(state.vault.set_share_session_with_browser(body.enabled)),
            Err(r) => r,
        },
        ("POST", "/api/chrome/register") => match parse_json::<ChromeRegisterReq>(req) {
            Ok(body) => {
                let bin = body
                    .custom_binary
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from);
                api_result(state.vault.register_chrome_host(&body.extension_id, bin))
            }
            Err(r) => r,
        },
        ("POST", "/api/chrome/unregister") => api_result(state.vault.unregister_chrome_host()),
        ("GET", "/api/cli/status") => api_result(state.vault.cli_status()),
        ("POST", "/api/cli/install") => api_result(state.vault.install_cli()),
        ("POST", "/api/cli/settings") => match parse_json::<crate::cli_access::CliSettings>(req) {
            Ok(body) => api_result(state.vault.update_cli_settings(body)),
            Err(r) => r,
        },
        ("POST", "/api/cli/decide") => match parse_json::<CliDecisionReq>(req) {
            Ok(body) => api_result(
                state
                    .vault
                    .decide_cli_approval(
                        &body.request_id,
                        body.allow,
                        body.master_password.as_deref(),
                        body.grant_window,
                        body.window_secs,
                        body.allow_plain_read,
                    )
                    .map(|()| json!({ "ok": true })),
            ),
            Err(r) => r,
        },
        ("POST", "/api/cli/revoke") => match parse_json::<CliRevokeReq>(req) {
            Ok(body) => {
                if body.all {
                    state.vault.revoke_all_cli_sessions();
                } else if let Some(id) = body.session_id.as_deref() {
                    state.vault.revoke_cli_session(id);
                }
                api_result(state.vault.cli_status())
            }
            Err(r) => r,
        },
        ("POST", "/api/items/remove-passkey") => match parse_json::<RemovePasskeyReq>(req) {
            Ok(body) => api_result(
                state
                    .vault
                    .remove_passkey(&body.item_id, body.rp_id.as_deref(), &body.credential_id)
                    .map(|i| i.redacted_for_ui()),
            ),
            Err(r) => r,
        },
        ("GET", "/api/migration/providers") => api_result::<Value>(Ok(migration_bridge::providers_payload())),
        ("POST", "/api/migration/export-cxf") => match parse_json::<ExportCxfReq>(req) {
            Ok(body) => {
                if !body.confirmed {
                    return api_result::<Value>(Err("请先确认明文导出风险提示".to_string()));
                }
                let Some(epoch) = body.session_epoch else {
                    return api_result::<Value>(Err("缺少有效解锁会话标识，已拒绝导出".to_string()));
                };
                if state.vault.active_unlocked_session_epoch().ok() != Some(epoch) {
                    return api_result::<Value>(Err("会话已切换或重新锁定，已取消导出".to_string()));
                }
                let chosen = match body.target_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(p) => Some(PathBuf::from(p)),
                    None => match platform_win::pick_cxf_save_path() {
                        Ok(opt) => opt,
                        Err(e) => return api_result::<Value>(Err(e)),
                    },
                };
                let Some(path) = chosen else {
                    return api_result::<Value>(Ok(json!({ "exported": false, "cancelled": true })));
                };
                api_result(
                    state
                        .vault
                        .export_vault_as_cxf_to_file(epoch, &path)
                        .map(|saved| {
                            let fname = saved
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or("keyfold-export.cxf")
                                .to_string();
                            json!({
                                "exported": true,
                                "cancelled": false,
                                "path": saved.to_string_lossy(),
                                "filename": fname,
                            })
                        }),
                )
            }
            Err(r) => r,
        },
        ("POST", "/api/migration/pick-and-preview-file") => {
            match parse_json::<MigrationPickFileReq>(req) {
                Ok(body) => handle_migration_pick_and_preview(body, state),
                Err(r) => r,
            }
        }
        ("POST", "/api/migration/preview-file") => match parse_json::<MigrationPreviewFileReq>(req) {
            Ok(body) => handle_migration_preview_file(body, state),
            Err(r) => r,
        },
        ("POST", "/api/migration/preview-op-cli") => match parse_json::<MigrationSelection>(req) {
            Ok(selection) => api_result(selection.begin(&state.vault).and_then(|request| {
                migration_bridge::preview_from_1password_cli_for_request(
                    &state.vault, request, selection.default_item_title.as_deref(),
                )
            })),
            Err(r) => r,
        },
        ("POST", "/api/migration/duplicate-flags") => match parse_json::<MigrationTargetReq>(req) {
            Ok(body) => api_result(migration_bridge::duplicate_flags_for_target(
                &state.vault, &body.preview_id, body.session_epoch, body.target_vault_id.as_deref(),
            )),
            Err(r) => r,
        },
        ("POST", "/api/migration/clear-preview") => {
            let selection = serde_json::from_slice::<MigrationClearPreviewReq>(&req.body).unwrap_or_default();
            state.vault.clear_preview_selection(
                selection.preview_id.as_deref(), selection.selection_id.as_deref(),
                selection.selection_seq, selection.session_epoch,
            );
            api_result::<Value>(Ok(json!({ "cleared": true })))
        }
        ("POST", "/api/migration/commit") => match parse_json::<MigrationCommitReq>(req) {
            Ok(body) => {
                if let Some(preview_id) = body.preview_id.as_deref().filter(|s| !s.trim().is_empty()) {
                    api_result(migration_bridge::commit_stored_preview(
                        &state.vault,
                        preview_id,
                        body.session_epoch,
                        &body.dedup_policy,
                        &body.vault_mode,
                        body.target_vault_id.as_deref(),
                    ))
                } else {
                    // Security boundary: legacy direct commit without a server-verified previewId
                    // MUST NEVER write unvalidated/redacted passkeys (`F197`).
                    let raw_items = body.items.unwrap_or_default();
                    if raw_items.iter().any(|i| !i.passkeys.is_empty()) {
                        return api_result::<Value>(Err(
                            "包含通行密钥的迁移提交必须绑定服务端预览 previewId，禁止直接提交未验证凭据".to_string(),
                        ));
                    }
                    api_result(migration_bridge::commit_migrated_items_with_guard(
                        &state.vault,
                        raw_items,
                        &body.dedup_policy,
                        &body.vault_mode,
                        body.target_vault_id.as_deref(),
                        body.session_epoch,
                    ))
                }
            }
            Err(r) => r,
        },
        ("POST", "/api/migration/shred-source") => match parse_json::<MigrationShredSourceReq>(req) {
            Ok(body) => {
                if !body.confirmed {
                    return api_result::<Value>(Err("请先确认后再安全粉碎源文件".to_string()));
                }
                api_result(
                    migration_bridge::shred_last_committed_source(
                        &state.vault,
                        body.session_epoch,
                        &body.shred_token,
                    )
                    .map(|shredded| json!({ "shredded": shredded })),
                )
            }
            Err(r) => r,
        },
        _ => HttpResponse::json_val(
            404,
            "Not Found",
            &json!({ "ok": false, "error": "not_found" }),
        ),
    }
}

/// Ends this process once the new version is in place and running.
fn restart_for_update(state: &UiServerState) -> Result<bool, String> {
    // Refused during an import. The claim also waits for a sync run that is under way, and keeps
    // new writes out until the process ends.
    let claim = state.vault.begin_import()?;
    state.updates.restart()?;
    std::mem::forget(claim);
    let vault = state.vault.clone();
    thread::spawn(move || {
        // The page gets its answer first.
        thread::sleep(Duration::from_millis(300));
        vault.lock_current_session();
        platform_win::clear_copied_secret();
        std::process::exit(0);
    });
    Ok(true)
}

/// `null` when the user closed the dialog.
fn export_backup(body: BackupExportReq, state: &UiServerState) -> Result<Option<String>, String> {
    let path = match body.target_path.map(PathBuf::from) {
        Some(path) => Some(path),
        None => platform_win::pick_backup_path(Some(&state.vault.backup_file_name(&body.date)?))?,
    };
    let Some(path) = path else { return Ok(None) };
    let saved = state.vault.export_backup(body.session_epoch, &path)?;
    Ok(Some(saved.file_name().unwrap_or_default().to_string_lossy().into_owned()))
}

/// `null` when the user closed the dialog.
fn choose_backup() -> Result<Option<String>, String> {
    let path = platform_win::pick_backup_path(None)?;
    if let Some(path) = &path {
        crate::vault::backup::check_file(path)?;
    }
    Ok(path.map(|p| p.to_string_lossy().into_owned()))
}

fn handle_recover_identity(body: RecoverReq, state: &UiServerState) -> HttpResponse {
    let glyph = IdentityGlyph::from_raw(&body.glyph);
    if let Some(ep) = body.endpoint_url.filter(|s| !s.trim().is_empty()) {
        let space = body.space_id.unwrap_or_default();
        let tok = body.auth_token.unwrap_or_default();
        return api_result(state.vault.recover_identity_from_hub(
            &body.display_name,
            glyph,
            &body.emergency_kit,
            &body.master_password,
            &space,
            &ep,
            &tok,
        ));
    }

    let Some(b64) = body.wrapped_root_base64 else {
        return api_result::<Value>(Err(
            "请粘贴备份文件的内容，或填写同步中心地址和空间 ID。".to_string(),
        ));
    };
    let Ok(bytes) = Base64::decode_vec(b64.trim()) else {
        return api_result::<Value>(Err("备份格式有误，请粘贴 root-key.kfwrap 的 Base64 内容。".to_string()));
    };
    api_result(state.vault.recover_identity(
        &body.display_name,
        glyph,
        &body.emergency_kit,
        &body.master_password,
        &bytes,
        None,
        None,
    ))
}

fn handle_otp_decode_image(body: OtpDecodeImageReq) -> HttpResponse {
    if let Some(bmp_b64) = body.bmp_base64.filter(|s| !s.trim().is_empty()) {
        let Ok(bytes) = Base64::decode_vec(bmp_b64.trim()) else {
            return api_result::<Value>(Err("BMP/DIB Base64 格式无效".to_string()));
        };
        return api_result(VaultController::import_otp_from_dib_or_bmp(&bytes, "image"));
    }
    let Some(rgba_b64) = body.rgba_base64.filter(|s| !s.trim().is_empty()) else {
        return api_result::<Value>(Err("请提供图像像素数据".to_string()));
    };
    let (Some(w), Some(h)) = (body.width, body.height) else {
        return api_result::<Value>(Err("缺少图像宽高参数".to_string()));
    };
    let Ok(bytes) = Base64::decode_vec(rgba_b64.trim()) else {
        return api_result::<Value>(Err("图像像素 Base64 格式无效".to_string()));
    };
    api_result(VaultController::import_otp_from_rgba(
        &bytes,
        w,
        h,
        body.source.as_deref().unwrap_or("clipboard_image"),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OtpParseReq {
    text: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OtpDecodeImageReq {
    width: Option<usize>,
    height: Option<usize>,
    rgba_base64: Option<String>,
    bmp_base64: Option<String>,
    source: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateIdentityReq {
    display_name: String,
    #[serde(default)]
    glyph: String,
    master_password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeviceSessionReq {
    identity_id: String,
    session_epoch: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AutoLockReq {
    minutes: i32,
    session_epoch: u64,
}

#[derive(Deserialize)]
struct QuickSettingsReq {
    #[serde(flatten)]
    session: DeviceSessionReq,
    enabled: bool,
    hours: i32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UnlockReq {
    identity_id: Option<String>,
    master_password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SwitchReq {
    profile_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AssessPasswordReq {
    password: String,
    identity_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangePwReq {
    current_password: String,
    new_password: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SaveEmergencyKitReq {
    title: Option<String>,
    section_name: Option<String>,
    key_label: Option<String>,
    space_label: Option<String>,
    identity_label: Option<String>,
    notes: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupExportReq {
    session_epoch: u64,
    #[serde(default)]
    date: String,
    target_path: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupRestoreReq {
    path: String,
    emergency_kit: String,
    master_password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecoverReq {
    display_name: String,
    #[serde(default)]
    glyph: String,
    emergency_kit: String,
    master_password: String,
    wrapped_root_base64: Option<String>,
    space_id: Option<String>,
    endpoint_url: Option<String>,
    auth_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateVaultReq {
    name: String,
    #[serde(default)]
    icon: String,
    #[serde(default)]
    color: String,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    is_default: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateVaultReq {
    id: String,
    name: String,
    #[serde(default)]
    icon: String,
    #[serde(default)]
    color: String,
    #[serde(default)]
    notes: String,
    is_default: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteVaultReq {
    id: String,
    #[serde(default)]
    mode: String,
    target_vault_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MoveItemReq {
    item_id: String,
    target_vault_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteItemReq {
    item_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupQueryReq {
    #[serde(default)]
    query: String,
    #[serde(default)]
    sort_alphabetical: bool,
    kind_filter: Option<String>,
    vault_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FavReq {
    group_key: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DefaultAccountReq {
    account_id: String,
    domain: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TotpReq {
    secret: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TotpBatchReq {
    #[serde(default)]
    secrets: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CopyReq {
    #[serde(default)]
    ssh_command: bool,
    secret: String,
    session_epoch: u64,
    copy_sequence: u64,
    #[serde(default = "default_ttl")]
    ttl_seconds: u64,
    account_id: Option<String>,
    otp_window: Option<std::ops::Range<u64>>,
}

fn default_ttl() -> u64 {
    45
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GenReq {
    #[serde(default = "default_gen_mode")]
    mode: String,
    #[serde(default = "default_gen_len")]
    length: usize,
    #[serde(default = "default_true")]
    include_symbols: bool,
    #[serde(default = "default_words")]
    word_count: usize,
}

fn default_gen_mode() -> String {
    "random".to_string()
}
fn default_gen_len() -> usize {
    22
}
fn default_true() -> bool {
    true
}
fn default_words() -> usize {
    4
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DomainSuggestReq {
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    vault_id: Option<String>,
    #[serde(default)]
    locale: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolveConflictReq {
    item_id: String,
    selected_revision: Option<String>,
    title: String,
    #[serde(default)]
    domain: String,
    #[serde(default)]
    domains: Vec<String>,
    username: String,
    password: String,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    sections: Vec<FieldSection>,
    item_kind: Option<VaultItemKind>,
    dev_meta: Option<DevCredentialMeta>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LanSyncReq {
    host: String,
    port: u16,
    peer_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PairHostReq {
    host: String,
    port: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LockedModeReq {
    enabled: bool,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct LockedSyncHubReq {
    #[serde(default)]
    identity_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PairSendReq {
    host: String,
    port: u16,
    offer: PairingOfferDTO,
    code: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SafetyReq {
    endpoint_url: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SynologyBindReq {
    endpoint_url: String,
    #[serde(default)]
    auth_token: String,
    #[serde(default = "default_true")]
    approve_immediately: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShareSessionReq {
    enabled: bool,
}

fn handle_migration_pick_and_preview(
    body: MigrationPickFileReq,
    state: &UiServerState,
) -> HttpResponse {
    let request = match body.selection.begin(&state.vault) {
        Ok(request) => request,
        Err(err) => return api_result::<Value>(Err(err)),
    };
    let (initial_epoch, req_seq) = (request.epoch, request.seq);
    let chosen = match platform_win::pick_migration_open_path(&body.provider_id) {
        Ok(opt) => opt,
        Err(e) => return api_result::<Value>(Err(e)),
    };
    let Some(path) = chosen else {
        return api_result::<Value>(Ok(json!({ "cancelled": true })));
    };
    // Re-verify unlocked session after native modal file dialog closes.
    if state.vault.active_unlocked_session_epoch().ok() != Some(initial_epoch) {
        return api_result::<Value>(Err("会话已切换或重新锁定，已取消导入预览".to_string()));
    }
    let path_str = path.to_string_lossy().to_string();
    let (bytes, file_sha256, file_identity) = match migration_bridge::read_bounded_verified_migration_file(
        &path,
        migration_bridge::MAX_MIGRATION_FILE_BYTES,
    ) {
        Ok(triple) => triple,
        Err(e) => return api_result::<Value>(Err(e)),
    };
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("export.cxf");
    let (shred_path, shred_sha, shred_id) = match file_identity {
        Some(id) => (Some(path_str.clone()), Some(file_sha256), Some(id)),
        None => (None, None, None),
    };
    api_result(
        migration_bridge::preview_from_bytes_localized(
            &state.vault,
            &body.provider_id,
            fname,
            &bytes,
            Some(initial_epoch),
            Some(req_seq),
            shred_path,
            shred_sha,
            shred_id,
            body.selection.default_item_title.as_deref(),
        )
        .map(|mut val| {
            if let Some(map) = val.as_object_mut() {
                map.insert("cancelled".to_string(), json!(false));
                map.insert("localPath".to_string(), json!(path_str));
            }
            val
        }),
    )
}

fn handle_migration_preview_file(
    body: MigrationPreviewFileReq,
    state: &UiServerState,
) -> HttpResponse {
    let request = match body.selection.begin(&state.vault) {
        Ok(request) => request,
        Err(err) => return api_result::<Value>(Err(err)),
    };
    let (initial_epoch, req_seq) = (request.epoch, request.seq);
    if body
        .content_base64
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
    {
        return api_result::<Value>(Err(
            "安全策略禁止经 WebView 内存上传明文迁移文件，请使用系统文件选择或本地路径直接读取".to_string(),
        ));
    }

    let Some(local_path) = body.local_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return api_result::<Value>(Err("请使用系统文件选择对话框或提供本地文件路径".to_string()));
    };
    let path = PathBuf::from(local_path);
    let (bytes, file_sha256, file_identity) = match migration_bridge::read_bounded_verified_migration_file(
        &path,
        migration_bridge::MAX_MIGRATION_FILE_BYTES,
    ) {
        Ok(triple) => triple,
        Err(e) => return api_result::<Value>(Err(e)),
    };
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("export.1pux");
    let (shred_path, shred_sha, shred_id) = match file_identity {
        Some(id) => (Some(local_path.to_string()), Some(file_sha256), Some(id)),
        None => (None, None, None),
    };
    api_result(migration_bridge::preview_from_bytes_localized(
        &state.vault,
        &body.provider_id,
        fname,
        &bytes,
        Some(initial_epoch),
        Some(req_seq),
        shred_path,
        shred_sha,
        shred_id,
        body.selection.default_item_title.as_deref(),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MigrationSelection {
    default_item_title: Option<String>,
    session_epoch: Option<u64>,
    replaces_preview_id: Option<String>,
    selection_id: Option<String>,
    selection_seq: Option<u64>,
}

impl MigrationSelection {
    fn begin<'a>(&self, vault: &'a VaultController) -> Result<MigrationPreviewRequest<'a>, String> {
        vault.begin_replacing_migration_preview(
            self.session_epoch, self.replaces_preview_id.as_deref(), self.selection_id.as_deref(), self.selection_seq,
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MigrationPickFileReq {
    #[serde(default = "default_onepassword_id")]
    provider_id: String,
    #[serde(flatten)]
    selection: MigrationSelection,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemovePasskeyReq {
    item_id: String,
    #[serde(default)]
    rp_id: Option<String>,
    credential_id: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ExportCxfReq {
    #[serde(default)]
    session_epoch: Option<u64>,
    #[serde(default)]
    confirmed: bool,
    #[serde(default)]
    target_path: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct MigrationClearPreviewReq {
    session_epoch: Option<u64>,
    selection_id: Option<String>,
    selection_seq: Option<u64>,
    #[serde(default)]
    preview_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MigrationPreviewFileReq {
    #[serde(default = "default_onepassword_id")]
    provider_id: String,
    #[serde(default)]
    content_base64: Option<String>,
    local_path: Option<String>,
    #[serde(flatten)]
    selection: MigrationSelection,
}

fn default_onepassword_id() -> String {
    "onepassword".to_string()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MigrationTargetReq {
    preview_id: String,
    session_epoch: u64,
    target_vault_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MigrationCommitReq {
    preview_id: Option<String>,
    session_epoch: Option<u64>,
    items: Option<Vec<CommitMigratedItemInput>>,
    #[serde(default = "default_dedup_skip")]
    dedup_policy: String,
    #[serde(default = "default_vault_mode_preserve")]
    vault_mode: String,
    target_vault_id: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct MigrationShredSourceReq {
    #[serde(default)]
    session_epoch: Option<u64>,
    #[serde(default)]
    confirmed: bool,
    #[serde(default)]
    shred_token: String,
}

fn default_vault_mode_preserve() -> String {
    "preserve".to_string()
}

fn default_dedup_skip() -> String {
    "skip".to_string()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChromeInstallReq {
    browser: crate::extension::Browser,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChromeRegisterReq {
    extension_id: String,
    custom_binary: Option<String>,
}

#[derive(serde::Deserialize)]
struct BrowserDecision {
    request: String,
    allow: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CliDecisionReq {
    request_id: String,
    allow: bool,
    master_password: Option<String>,
    #[serde(default)]
    grant_window: bool,
    window_secs: Option<u64>,
    #[serde(default)]
    allow_plain_read: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CliRevokeReq {
    session_id: Option<String>,
    #[serde(default)]
    all: bool,
}
