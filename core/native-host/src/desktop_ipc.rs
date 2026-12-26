//! Opaque local transport. Only the desktop and the extension see the plaintext.
use std::env;
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::MAX_NATIVE_MESSAGE_BYTES;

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

/// Resolves the OS-isolated per-user local IPC endpoint dedicated to the `kfold` CLI (`KFCLI1`).
/// Strictly separate from the browser extension endpoint (`default_desktop_ipc_endpoint`).
pub fn default_cli_ipc_endpoint(vault_dir: &Path) -> String {
    if let Ok(explicit) = env::var("KEYFOLD_CLI_IPC")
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
        format!(r"\\.\pipe\keyfold-cli-v1-{suffix}-{tag}")
    }

    #[cfg(not(windows))]
    {
        let direct = vault_dir.join("keyfold-cli.sock");
        let direct_str = direct.to_string_lossy().to_string();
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
            .join(format!("kf-cli-{tag}.sock"))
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
pub struct DesktopRelay(IpcStream);

impl DesktopRelay {
    pub fn connect(endpoint: &str) -> Result<Self, &'static str> {
        Self::connect_with_timeout(endpoint, Some(Duration::from_secs(10)))
    }

    pub fn connect_with_timeout(
        endpoint: &str,
        timeout: Option<Duration>,
    ) -> Result<Self, &'static str> {
        Ok(Self(open_stream(endpoint, timeout)?))
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) {
        #[cfg(unix)]
        {
            let IpcStream::Unix(sock) = &self.0;
            let _ = sock.set_read_timeout(timeout);
        }
        #[cfg(windows)]
        {
            let _ = timeout;
        }
    }

    pub fn send_frame(&mut self, frame: &str) -> Result<(), &'static str> {
        write_frame(&mut self.0, frame.as_bytes())
    }

    pub fn recv_frame(&mut self) -> Result<String, &'static str> {
        String::from_utf8(read_frame(&mut self.0)?).map_err(|_| "invalid_utf8")
    }

    pub fn forward(&mut self, frame: &str) -> Result<String, &'static str> {
        self.send_frame(frame)?;
        self.recv_frame()
    }
}

fn open_stream(endpoint: &str, timeout: Option<Duration>) -> Result<IpcStream, &'static str> {
    #[cfg(windows)]
    {
        let _ = timeout;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(endpoint)
            .map_err(|_| "desktop_pipe_unavailable")?;
        Ok(IpcStream::Pipe(file))
    }

    #[cfg(unix)]
    {
        let sock =
            std::os::unix::net::UnixStream::connect(endpoint).map_err(|_| "desktop_pipe_unavailable")?;
        let _ = sock.set_read_timeout(timeout);
        let _ = sock.set_write_timeout(timeout);
        Ok(IpcStream::Unix(sock))
    }
}

pub fn write_frame<W: Write>(writer: &mut W, body: &[u8]) -> Result<(), &'static str> {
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

pub fn read_frame<R: Read>(reader: &mut R) -> Result<Vec<u8>, &'static str> {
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
