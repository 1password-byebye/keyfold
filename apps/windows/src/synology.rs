//! Optional store-and-forward Synology DSM / self-hosted `keyfold-syncd` HTTP/HTTPS client
//! backed directly by `std::net::TcpStream` + `rustls` (TLS 1.3/1.2 + ring + webpki-roots).
//!
//! Security invariants:
//! - Never transmits master password, Secret Key, or plaintext vault data.
//! - Authenticates solely with per-device independent Bearer credentials.
//! - Enforces response size limits BEFORE buffering full payloads.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::{Deserialize, Serialize};
use url::Url;

use keyfold_sync::hub_join;

use crate::models::hex_to_bytes;
use crate::sync::{CiphertextTransport, ObjectPage, VerifiedSealedObject};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum SynologyNetworkSafety {
    PrivateOrVpn,
    PublicExposureWarning,
    InvalidUrl,
}

pub fn evaluate_network_safety(url_str: &str) -> SynologyNetworkSafety {
    let Ok(url) = Url::parse(url_str.trim()) else {
        return SynologyNetworkSafety::InvalidUrl;
    };
    let scheme = url.scheme();
    let Some(host_raw) = url.host_str() else {
        return SynologyNetworkSafety::InvalidUrl;
    };
    let host = host_raw.to_ascii_lowercase();
    if host.is_empty() {
        return SynologyNetworkSafety::InvalidUrl;
    }

    let is_loopback = host == "localhost" || host == "127.0.0.1" || host == "[::1]" || host == "::1";
    if scheme == "http" {
        return if is_loopback {
            SynologyNetworkSafety::PrivateOrVpn
        } else {
            SynologyNetworkSafety::InvalidUrl
        };
    }
    if scheme != "https" {
        return SynologyNetworkSafety::InvalidUrl;
    }

    let is_private = is_loopback
        || host.ends_with(".local")
        || host.ends_with(".arpa")
        || host.ends_with(".internal")
        || host.ends_with(".ts.net")
        || host.starts_with("192.168.")
        || host.starts_with("10.")
        || host.starts_with("100.")
        || host.starts_with("172.16.")
        || host.starts_with("fc")
        || host.starts_with("fd");

    if is_private {
        SynologyNetworkSafety::PrivateOrVpn
    } else {
        SynologyNetworkSafety::PublicExposureWarning
    }
}

impl std::fmt::Debug for SynologyHubClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SynologyHubClient").finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct SynologyHubClient {
    base_url: Url,
    space_id: String,
    auth_token: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SpaceSummary {
    #[serde(default)]
    pub space: String,
    #[serde(default)]
    pub object_count: usize,
    #[serde(default)]
    pub object_digest: String,
    #[serde(default)]
    pub has_root_wrap: bool,
}

#[derive(Deserialize)]
struct PageResponse {
    #[serde(default)]
    ids: Vec<String>,
    #[serde(default)]
    next: Option<String>,
}

impl SynologyHubClient {
    pub fn new(base_url: &str, space_id: &str, auth_token: &str) -> Result<Self, String> {
        let parsed = Url::parse(base_url.trim().trim_end_matches('/'))
            .map_err(|_| "同步中心 URL 格式无效".to_string())?;
        Ok(Self {
            base_url: parsed,
            space_id: space_id.trim().to_string(),
            auth_token: if auth_token.trim().is_empty() {
                "keyfold-dev-token".to_string()
            } else {
                auth_token.trim().to_string()
            },
        })
    }

    fn http_request(
        &self,
        method: &str,
        path_and_query: &str,
        body: &[u8],
        max_resp_bytes: usize,
    ) -> Result<(u16, Vec<u8>), String> {
        self.request_with_validator(method, path_and_query, body, max_resp_bytes, "")
    }

    fn request_with_validator(&self, method: &str, path_and_query: &str, body: &[u8],
        max_resp_bytes: usize, validator: &str) -> Result<(u16, Vec<u8>), String> {
        let scheme = self.base_url.scheme();
        let host = self
            .base_url
            .host_str()
            .ok_or_else(|| "同步中心缺少主机名".to_string())?;
        let port = self
            .base_url
            .port_or_known_default()
            .ok_or_else(|| "同步中心缺少端口".to_string())?;
        let base_path = self.base_url.path().trim_end_matches('/');
        let full_path = format!("{base_path}{path_and_query}");

        let host_header = match self.base_url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        };

        let mut req_head = format!(
            "{method} {full_path} HTTP/1.1\r\nHost: {host_header}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n",
            self.auth_token
        );
        if !validator.is_empty() {
            req_head.push_str(&format!("If-Match: {validator}\r\n"));
        }
        if !body.is_empty() || method == "PUT" {
            req_head.push_str(&format!(
                "Content-Type: application/octet-stream\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        req_head.push_str("\r\n");

        let addr_str = format!("{host}:{port}");
        let sock_addr = addr_str
            .to_socket_addrs()
            .map_err(|e| format!("解析同步中心地址失败：{e}"))?
            .next()
            .ok_or_else(|| "未解析出同步中心地址".to_string())?;
        let tcp = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(8))
            .map_err(|e| format!("连接同步中心失败：{e}"))?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(15)));

        let raw_resp = if scheme == "https" {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let cfg = ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let server_name = ServerName::try_from(host.to_string())
                .map_err(|_| "无效 TLS 服务器名称".to_string())?;
            let conn = ClientConnection::new(Arc::new(cfg), server_name)
                .map_err(|e| format!("初始化 TLS 失败：{e}"))?;
            let mut tls = StreamOwned::new(conn, tcp);
            tls.write_all(req_head.as_bytes())
                .map_err(|e| format!("发送请求头失败：{e}"))?;
            if !body.is_empty() {
                tls.write_all(body)
                    .map_err(|e| format!("发送请求体失败：{e}"))?;
            }
            tls.flush().map_err(|e| format!("刷新 TLS 失败：{e}"))?;
            read_capped(&mut tls, max_resp_bytes + 16_384)?
        } else {
            let mut stream = tcp;
            stream
                .write_all(req_head.as_bytes())
                .map_err(|e| format!("发送请求头失败：{e}"))?;
            if !body.is_empty() {
                stream
                    .write_all(body)
                    .map_err(|e| format!("发送请求体失败：{e}"))?;
            }
            stream.flush().map_err(|e| format!("刷新连接失败：{e}"))?;
            read_capped(&mut stream, max_resp_bytes + 16_384)?
        };

        parse_http_response(&raw_resp, max_resp_bytes)
    }

    pub fn check_health(&self) -> bool {
        self.http_request("GET", "/v0/health", &[], 4096)
            .map(|(code, _)| (200..300).contains(&code))
            .unwrap_or(false)
    }

    /// Asks an administrator for access to this space. An error may be a locale key.
    pub fn request_access(&self, device_name: &str) -> Result<hub_join::Pending, String> {
        let body = hub_join::request_body(device_name, &self.space_id);
        let (code, reply) = self
            .http_request("POST", "/v0/enroll", body.as_bytes(), 4096)
            .map_err(|_| "sync.hubAskOffline".to_string())?;
        hub_join::requested(code, &reply).map_err(str::to_string)
    }

    /// Asks whether the request was approved. Waiting does not count as a failed login.
    pub fn access_answer(&self) -> hub_join::Answer {
        self.http_request("GET", "/v0/enroll", &[], 4096)
            .map_or(hub_join::Answer::Unknown, |(code, reply)| hub_join::answer(code, &reply))
    }

    pub fn fetch_summary(&self) -> Result<SpaceSummary, String> {
        let (code, body) = self.http_request(
            "GET",
            &format!("/v0/spaces/{}/summary", self.space_id),
            &[],
            4096,
        )?;
        validate_status(code)?;
        serde_json::from_slice(&body).map_err(|e| format!("解析同步中心摘要失败：{e}"))
    }

    pub fn put_root_wrap(&self, envelope: &[u8]) -> Result<(), String> {
        self.put_root_wrap_if_match(envelope, "")
    }

    pub(crate) fn put_root_wrap_if_match(&self, envelope: &[u8], tags: &str) -> Result<(), String> {
        let (code, _) = self.request_with_validator(
            "PUT",
            &format!("/v0/spaces/{}/root-wrap", self.space_id),
            envelope,
            4096, tags,
        )?;
        match code {
            200 | 201 | 204 => Ok(()),
            412 => Err("sync.wrapConflict".into()),
            401 | 403 => Err(format!("自建中心设备凭证未授权 ({code})")),
            _ => Err(format!("上传加密根密钥封装失败 (HTTP {code})")),
        }
    }

    pub fn fetch_root_wrap(&self) -> Result<Vec<u8>, String> {
        let (code, body) = self.http_request(
            "GET",
            &format!("/v0/spaces/{}/root-wrap", self.space_id),
            &[],
            512,
        )?;
        if code == 404 {
            return Err("自建中心尚无该身份的 root-wrap".to_string());
        }
        validate_status(code)?;
        if !keyfold_crypto::wrap_history::matches_space(&body, &self.space_id) {
            return Err("sync.invalidHistory".to_owned());
        }
        Ok(body)
    }
}

fn read_capped<R: Read>(reader: &mut R, limit: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > limit {
                    return Err("同步中心响应体积超过安全上限".to_string());
                }
                if let Some(slice) = buf.get(..n) {
                    out.extend_from_slice(slice);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !out.is_empty() => break,
            Err(e) => return Err(format!("读取同步中心响应失败：{e}")),
        }
    }
    Ok(out)
}

fn parse_http_response(raw: &[u8], max_body: usize) -> Result<(u16, Vec<u8>), String> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "同步中心返回了无效 HTTP 响应".to_string())?;
    let head_text = std::str::from_utf8(raw.get(..sep).ok_or("响应头越界")?)
        .map_err(|_| "同步中心响应头编码无效".to_string())?;
    let first_line = head_text.lines().next().unwrap_or("");
    let status: u16 = first_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "无法解析同步中心 HTTP 状态码".to_string())?;

    let is_chunked = head_text
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
    let body_raw = raw.get(sep + 4..).ok_or("响应体越界")?;
    let body = if is_chunked {
        decode_chunked(body_raw, max_body)?
    } else {
        if body_raw.len() > max_body {
            return Err("响应体超出安全限制".to_string());
        }
        body_raw.to_vec()
    };
    Ok((status, body))
}

fn decode_chunked(mut src: &[u8], max_body: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(pos) = src.windows(2).position(|w| w == b"\r\n") {
        let len_str = std::str::from_utf8(src.get(..pos).ok_or("chunk 长度越界")?)
            .map_err(|_| "无效 chunk 编码".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(len_str, 16)
            .map_err(|_| "无效十六进制 chunk 长度".to_string())?;
        src = src.get(pos + 2..).ok_or("chunk 截断")?;
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > max_body {
            return Err("chunk 响应超过安全限制".to_string());
        }
        let chunk = src.get(..chunk_len).ok_or("chunk 数据不完整")?;
        out.extend_from_slice(chunk);
        src = src.get(chunk_len + 2..).unwrap_or(&[]);
    }
    Ok(out)
}

fn validate_status(code: u16) -> Result<(), String> {
    match code {
        200..=299 => Ok(()),
        401 | 403 => Err(format!("自建中心设备凭证未授权 ({code})")),
        429 => Err("自建中心限流，请稍后再试 (429)".to_string()),
        _ => Err(format!("自建中心返回错误状态 (HTTP {code})")),
    }
}

impl CiphertextTransport for SynologyHubClient {
    fn list(&self, after_cursor: Option<&str>) -> Result<ObjectPage, String> {
        let mut path = format!("/v0/spaces/{}/objects", self.space_id);
        if let Some(cur) = after_cursor
            && !cur.is_empty()
        {
            path.push_str("?after=");
            path.push_str(cur);
        }
        let (code, body) = self.http_request("GET", &path, &[], 1024 * 1024)?;
        validate_status(code)?;
        let page: PageResponse = serde_json::from_slice(&body)
            .map_err(|e| format!("解析同步中心分页响应失败：{e}"))?;
        let mut validated = Vec::with_capacity(page.ids.len());
        for id in page.ids {
            if id.len() != 64 || hex_to_bytes(&id).is_none() {
                return Err("自建中心返回了无效的对象摘要".to_string());
            }
            validated.push(id.to_ascii_lowercase());
        }
        Ok(ObjectPage {
            ids: validated,
            next: page.next,
        })
    }

    fn put(&self, obj: &VerifiedSealedObject) -> Result<(), String> {
        let (code, _) = self.http_request(
            "PUT",
            &format!("/v0/spaces/{}/objects/{}", self.space_id, obj.id_hex),
            &obj.bytes,
            4096,
        )?;
        match code {
            200 | 201 | 204 => Ok(()),
            401 | 403 => Err(format!("自建中心设备凭证未授权 ({code})")),
            409 => Err("不可变对象冲突 (409)".to_string()),
            _ => Err(format!("上传密文对象失败 (HTTP {code})")),
        }
    }

    fn fetch(&self, object_id_hex: &str, limit: usize) -> Result<Vec<u8>, String> {
        let (code, body) = self.http_request(
            "GET",
            &format!("/v0/spaces/{}/objects/{}", self.space_id, object_id_hex),
            &[],
            limit,
        )?;
        validate_status(code)?;
        Ok(body)
    }
}
