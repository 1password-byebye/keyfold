//! Keyfold Chrome Native Messaging Host (`KFNM1` E2E Encrypted Bridge).
//!
//! Relays length-prefixed frames without opening a vault or terminating the
//! extension-to-desktop tunnel. The old local backend is a test fixture only.

pub mod desktop_ipc;
pub mod dpapi;
pub mod json;
pub mod tunnel;
pub mod vault;

use std::env;
use std::io::{self, Read, Write};
use std::path::PathBuf;

use desktop_ipc::{DesktopRelay, default_desktop_ipc_endpoint};
use json::{JsonValue, jstr, obj};

/// Chrome Native Messaging specification hard cap (1 MiB).
pub const MAX_NATIVE_MESSAGE_BYTES: usize = 1024 * 1024;

/// A debug build runs next to an installed release and never opens its vaults. The desktop,
/// this host and `kfold` find each other through these names, so build all three alike.
pub const DEBUG_BUILD: bool = cfg!(debug_assertions);
pub const APP_NAME: &str = if DEBUG_BUILD { "Keyfold Debug" } else { "Keyfold" };

/// The release this build belongs to, set by the release workflow. Every other build gets a
/// `-dev` version, which `keyfold-update` never offers an update for.
pub const VERSION: &str = match option_env!("KEYFOLD_VERSION") {
    Some(version) if !DEBUG_BUILD => version,
    _ => concat!(env!("CARGO_PKG_VERSION"), "-dev"),
};

/// Resolves the canonical cross-platform vault directory shared by Desktop App and Native Host:
/// - Windows: `%LOCALAPPDATA%\Keyfold`
/// - macOS:   `~/Library/Application Support/Keyfold`
/// - Linux:   `~/.local/share/keyfold`
///
/// Debug builds use `Keyfold Debug` (`keyfold-debug` on Linux).
pub fn default_vault_dir() -> PathBuf {
    if let Ok(explicit) = env::var("KEYFOLD_VAULT_DIR")
        && !explicit.trim().is_empty()
    {
        return PathBuf::from(explicit);
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(local_app_data) = env::var("LOCALAPPDATA")
            && !local_app_data.trim().is_empty()
        {
            return PathBuf::from(local_app_data).join(APP_NAME);
        }
        if let Ok(profile) = env::var("USERPROFILE")
            && !profile.trim().is_empty()
        {
            return PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join(APP_NAME);
        }
    }
    if let Ok(home) = env::var("HOME") {
        #[cfg(target_os = "macos")]
        {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join(APP_NAME);
        }
        #[cfg(not(target_os = "macos"))]
        {
            return PathBuf::from(home).join(".local").join("share").join(if DEBUG_BUILD { "keyfold-debug" } else { "keyfold" });
        }
    }
    PathBuf::from("./keyfold-vault")
}

/// Frame relay only. The desktop holds the other end of the extension's tunnel.
/// Never open a vault or retry an operation on a different connection.
#[derive(Debug)]
pub struct NativeHostServer {
    relay: Option<DesktopRelay>,
}

impl NativeHostServer {
    pub fn new(vault_dir: PathBuf) -> Self {
        let endpoint = default_desktop_ipc_endpoint(&vault_dir);
        Self { relay: DesktopRelay::connect(&endpoint).ok() }
    }

    pub fn handle_raw_message(&mut self, raw_json: &str) -> String {
        if let Some(relay) = &mut self.relay
            && let Ok(reply) = relay.forward(raw_json)
        {
            return reply;
        }
        self.relay = None;
        error_frame("desktop_offline")
    }

    /// Runs the Chrome Native Messaging stdin/stdout length-prefixed framing loop until EOF.
    pub fn run_stdio_loop<R: Read, W: Write>(&mut self, mut reader: R, mut writer: W) -> io::Result<()> {
        let mut len_buf = [0u8; 4];
        loop {
            match reader.read_exact(&mut len_buf) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    return Ok(());
                }
                Err(e) => {
                    return Err(e);
                }
            }
            let msg_len = u32::from_le_bytes(len_buf) as usize;
            if msg_len == 0 || msg_len > MAX_NATIVE_MESSAGE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "native_message_length_out_of_bounds",
                ));
            }
            let mut body = vec![0u8; msg_len];
            reader.read_exact(&mut body)?;

            let reply = match std::str::from_utf8(&body) {
                Ok(text) => self.handle_raw_message(text),
                Err(_) => error_frame("invalid_utf8"),
            };

            let reply_bytes = reply.as_bytes();
            let out_len = u32::try_from(reply_bytes.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply_too_large"))?;
            writer.write_all(&out_len.to_le_bytes())?;
            writer.write_all(reply_bytes)?;
            writer.flush()?;
        }
    }
}

fn error_frame(code: &str) -> String {
    obj(vec![
        ("v", JsonValue::Number(1)),
        ("type", jstr("error")),
        ("error", jstr(code)),
    ])
    .to_json_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_build_has_its_own_vault_directory() {
        if env::var_os("KEYFOLD_VAULT_DIR").is_some() {
            return;
        }
        let dir = default_vault_dir();
        let name = dir.file_name().unwrap_or_default().to_string_lossy().to_lowercase().replace('-', " ");
        assert_eq!(name, if cfg!(debug_assertions) { "keyfold debug" } else { "keyfold" });
    }

    #[test]
    fn no_desktop_never_opens_a_vault() {
        let dir = env::temp_dir().join(format!("missing-keyfold-{}", std::process::id()));
        let mut host = NativeHostServer::new(dir.clone());
        assert!(host.handle_raw_message(r#"{"type":"hello"}"#).contains("desktop_offline"));
        assert!(!dir.exists());
    }
}
