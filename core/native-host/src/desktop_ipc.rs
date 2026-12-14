//! Per-user local IPC client (`KFNM1` ECDH P-256 + HKDF-SHA-256 + AES-256-GCM) connecting
//! `keyfold-native-host` to a running Keyfold Desktop App (Windows Named Pipe on Windows;
//! chmod-0600 Unix domain socket on macOS/Linux).
//!
//! Security properties:
//! - ZERO localhost TCP/HTTP ports opened or contacted.
//! - Mutual ephemeral ECDH P-256 handshake + monotonic sequence counters on every frame.
//! - Fail-closed: if the desktop app closes, rejects sharing, or auth fails, tears down
//!   cleanly and allows `NativeHostServer` to fall back to standalone `%LOCALAPPDATA%\Keyfold`.

use std::env;
use std::io::{Read, Write};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::MAX_NATIVE_MESSAGE_BYTES;
use crate::json::{JsonValue, jstr, obj, parse_json};
use crate::tunnel::{PendingClientHandshake, TunnelClient};

fn vault_dir_short_hash(vault_dir: &Path) -> String {
    let digest = Sha256::digest(vault_dir.to_string_lossy().as_bytes());
    let mut hex = String::with_capacity(16);
    for b in digest.iter().take(8) {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

/// Resolves the OS-isolated per-user local IPC endpoint shared with Keyfold Desktop.
pub fn default_desktop_ipc_endpoint(vault_dir: &Path) -> String {
    if let Ok(explicit) = env::var("KEYFOLD_DESKTOP_IPC")
        && !explicit.trim().is_empty()
    {
        return explicit.trim().to_string();
    }

    #[cfg(windows)]
    {
        let user = env::var("USERNAME").unwrap_or_else(|_| "default".to_string());
        let clean: String = user
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .take(24)
            .collect();
        let suffix = if clean.is_empty() { "default" } else { &clean };
        let tag = vault_dir_short_hash(vault_dir);
        format!(r"\\.\pipe\keyfold-desktop-v1-{suffix}-{tag}")
    }

    #[cfg(not(windows))]
    {
        let direct = vault_dir.join("keyfold-desktop.sock");
        let direct_str = direct.to_string_lossy().to_string();
        // macOS SUN_LEN is 104 bytes; keep a safe margin for long vault paths.
        if direct_str.len() <= 96 {
            return direct_str;
        }
        let runtime_base = env::var("XDG_RUNTIME_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(env::temp_dir);
        let tag = vault_dir_short_hash(vault_dir);
        runtime_base
            .join(format!("kf-{tag}.sock"))
            .to_string_lossy()
            .to_string()
    }
}

pub fn ipc_transport_label() -> &'static str {
    #[cfg(windows)]
    {
        "windows_named_pipe_kfnm1"
    }
    #[cfg(not(windows))]
    {
        "unix_socket_kfnm1"
    }
}

enum IpcStream {
    #[cfg(windows)]
    Pipe(std::fs::File),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
}

impl std::fmt::Debug for IpcStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IpcStream(..)")
    }
}

impl Read for IpcStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            #[cfg(windows)]
            IpcStream::Pipe(file) => file.read(buf),
            #[cfg(unix)]
            IpcStream::Unix(sock) => sock.read(buf),
        }
    }
}

impl Write for IpcStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            #[cfg(windows)]
            IpcStream::Pipe(file) => file.write(buf),
            #[cfg(unix)]
            IpcStream::Unix(sock) => sock.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            #[cfg(windows)]
            IpcStream::Pipe(file) => file.flush(),
            #[cfg(unix)]
            IpcStream::Unix(sock) => sock.flush(),
        }
    }
}

#[derive(Debug)]
pub struct DesktopBridgeClient {
    stream: IpcStream,
    tunnel: TunnelClient,
}

impl DesktopBridgeClient {
    /// Attempts to connect to the local Keyfold Desktop App IPC pipe and establish `KFNM1`.
    pub fn connect(endpoint: &str) -> Result<Self, &'static str> {
        let mut stream = open_stream(endpoint)?;
        let pending = PendingClientHandshake::initiate()?;

        let hello = obj(vec![
            ("v", JsonValue::Number(1)),
            ("type", jstr("hello")),
            ("client_epk_b64", jstr(pending.client_epk_b64.clone())),
            ("client_nonce_b64", jstr(pending.client_nonce_b64.clone())),
        ]);
        write_frame(&mut stream, hello.to_json_string().as_bytes())?;

        let raw_reply = read_frame(&mut stream)?;
        let reply_text = std::str::from_utf8(&raw_reply).map_err(|_| "invalid_utf8")?;
        let reply = parse_json(reply_text).ok_or("malformed_hello_reply")?;
        if reply.get_str("type") != Some("hello_ok") {
            return Err("desktop_bridge_rejected");
        }
        let host_epk = reply.get_str("host_epk_b64").ok_or("missing_host_epk")?;
        let host_nonce = reply.get_str("host_nonce_b64").ok_or("missing_host_nonce")?;
        let tunnel = pending.finish(host_epk, host_nonce)?;

        Ok(Self { stream, tunnel })
    }

    pub fn sas_code(&self) -> &str {
        self.tunnel.sas_code()
    }

    /// Sends one encrypted RPC JSON request over the `KFNM1` pipe and decrypts the response.
    pub fn call_rpc(&mut self, req: &JsonValue) -> Result<JsonValue, &'static str> {
        let env = self.tunnel.seal_to_host(req.to_json_string().as_bytes())?;
        let wire = obj(vec![
            ("v", JsonValue::Number(1)),
            ("type", jstr("enc")),
            ("seq", JsonValue::Number(env.seq as i64)),
            ("iv_b64", jstr(env.iv_b64)),
            ("ct_b64", jstr(env.ct_b64)),
        ]);
        write_frame(&mut self.stream, wire.to_json_string().as_bytes())?;

        let raw = read_frame(&mut self.stream)?;
        let text = std::str::from_utf8(&raw).map_err(|_| "invalid_utf8")?;
        let frame = parse_json(text).ok_or("malformed_enc_reply")?;
        if frame.get_str("type") != Some("enc") {
            return Err("desktop_bridge_error_frame");
        }
        let seq = frame.get_u64("seq").ok_or("missing_seq")?;
        let iv_b64 = frame.get_str("iv_b64").ok_or("missing_iv")?;
        let ct_b64 = frame.get_str("ct_b64").ok_or("missing_ct")?;
        let pt = self.tunnel.open_from_host(seq, iv_b64, ct_b64)?;
        let inner_text = std::str::from_utf8(&pt).map_err(|_| "invalid_inner_utf8")?;
        parse_json(inner_text).ok_or("invalid_inner_json")
    }
}

fn open_stream(endpoint: &str) -> Result<IpcStream, &'static str> {
    #[cfg(windows)]
    {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(endpoint)
            .map_err(|_| "desktop_pipe_unavailable")?;
        Ok(IpcStream::Pipe(file))
    }

    #[cfg(unix)]
    {
        use std::time::Duration;
        let sock =
            std::os::unix::net::UnixStream::connect(endpoint).map_err(|_| "desktop_pipe_unavailable")?;
        let _ = sock.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = sock.set_write_timeout(Some(Duration::from_secs(10)));
        Ok(IpcStream::Unix(sock))
    }
}

fn write_frame<W: Write>(writer: &mut W, body: &[u8]) -> Result<(), &'static str> {
    if body.is_empty() || body.len() > MAX_NATIVE_MESSAGE_BYTES {
        return Err("frame_too_large");
    }
    let len = u32::try_from(body.len()).map_err(|_| "frame_too_large")?;
    writer
        .write_all(&len.to_le_bytes())
        .map_err(|_| "ipc_write_failed")?;
    writer.write_all(body).map_err(|_| "ipc_write_failed")?;
    writer.flush().map_err(|_| "ipc_flush_failed")?;
    Ok(())
}

fn read_frame<R: Read>(reader: &mut R) -> Result<Vec<u8>, &'static str> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|_| "ipc_read_failed")?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_NATIVE_MESSAGE_BYTES {
        return Err("ipc_length_out_of_bounds");
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).map_err(|_| "ipc_read_failed")?;
    Ok(body)
}
