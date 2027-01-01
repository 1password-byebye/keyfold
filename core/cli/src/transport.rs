//! `KFCLI1` Encrypted Local IPC Client & Two-Phase Approval Transport.
//!
//! Connects `kfold` to the running Keyfold Desktop Host without ever touching vault files
//! or opening a localhost TCP/HTTP port:
//! - Explicit `--endpoint` / `KEYFOLD_CLI_IPC`: direct Unix Socket / Windows Named Pipe.
//! - macOS default: spawns `Keyfold.app/Contents/MacOS/KeyfoldMac --cli-relay` as a blind
//!   stdio relay into Keyfold's App Sandbox container (`kf-cli.sock`), avoiding TCC prompts
//!   and keeping `kfold` unsandboxed so `kfold run -- <cmd>` works in any project directory.
//! - Windows default: connects directly to per-user Named Pipe `\\.\pipe\keyfold-cli-v1-...`.

use std::env;
use std::io::{IsTerminal, Write};
use std::path::Path;
#[cfg(target_os = "macos")]
use std::path::PathBuf;
#[cfg(target_os = "macos")]
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Duration;

use keyfold_native_host::default_vault_dir;
#[cfg(target_os = "macos")]
use keyfold_native_host::DEBUG_BUILD;
use keyfold_native_host::desktop_ipc::{DesktopRelay, default_cli_ipc_endpoint};
#[cfg(target_os = "macos")]
use keyfold_native_host::desktop_ipc::{read_frame, write_frame};
use keyfold_native_host::json::{JsonValue, jstr, obj, parse_json};
use keyfold_native_host::tunnel::{PendingClientHandshake, TunnelClient, TunnelDomain};

const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_APPROVAL_GRACE_SECS: u64 = 15;

#[derive(Clone, Debug, Default)]
pub struct ConnectionConfig {
    pub endpoint: Option<String>,
    pub app_path: Option<String>,
    pub session_token: Option<String>,
    pub quiet_waiting: bool,
}

#[derive(Clone, Debug)]
pub struct CliRpcError {
    pub code: String,
    pub detail: Option<String>,
    pub candidates: Option<JsonValue>,
}

impl CliRpcError {
    pub fn simple(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            detail: Some(detail.into()),
            candidates: None,
        }
    }

    /// The running app is older than this `kfold` and does not know what it was asked for.
    pub fn unsupported() -> Self {
        Self::simple("unknown_op", friendly_error_hint("unknown_op"))
    }

    pub fn code_only(code: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            detail: None,
            candidates: None,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut fields = vec![
            ("ok", JsonValue::Bool(false)),
            ("error", jstr(self.code.as_str())),
        ];
        if let Some(detail) = &self.detail {
            fields.push(("detail", jstr(detail.as_str())));
        }
        if let Some(cands) = &self.candidates {
            fields.push(("candidates", cands.clone()));
        }
        obj(fields)
    }
}

impl std::fmt::Display for CliRpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(detail) = &self.detail {
            write!(f, "{}: {detail}", self.code)
        } else {
            write!(f, "{}", self.code)
        }
    }
}

enum TransportStream {
    Direct(DesktopRelay),
    #[cfg(target_os = "macos")]
    RelayChild {
        child: Child,
        stdin: ChildStdin,
        stdout: ChildStdout,
    },
}

#[cfg(target_os = "macos")]
impl Drop for TransportStream {
    fn drop(&mut self) {
        if let Self::RelayChild { child, .. } = self {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl TransportStream {
    fn send_frame(&mut self, frame: &str) -> Result<(), &'static str> {
        match self {
            Self::Direct(relay) => relay.send_frame(frame),
            #[cfg(target_os = "macos")]
            Self::RelayChild { stdin, .. } => write_frame(stdin, frame.as_bytes()),
        }
    }

    fn recv_frame(&mut self) -> Result<String, &'static str> {
        match self {
            Self::Direct(relay) => relay.recv_frame(),
            #[cfg(target_os = "macos")]
            Self::RelayChild { stdout, .. } => {
                String::from_utf8(read_frame(stdout)?).map_err(|_| "invalid_utf8")
            }
        }
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) {
        match self {
            Self::Direct(relay) => relay.set_read_timeout(timeout),
            #[cfg(target_os = "macos")]
            Self::RelayChild { .. } => {}
        }
    }
}

pub struct CliClient {
    transport: TransportStream,
    tunnel: TunnelClient,
    next_req_num: u64,
    session_token: Option<String>,
    quiet_waiting: bool,
}

impl std::fmt::Debug for CliClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CliClient")
            .field("domain", &self.tunnel.domain())
            .field("has_session_token", &self.session_token.is_some())
            .finish()
    }
}

impl CliClient {
    pub fn connect(config: &ConnectionConfig) -> Result<Self, CliRpcError> {
        let mut transport = open_transport(config)?;
        let pending = PendingClientHandshake::initiate_cli()
            .map_err(|e| CliRpcError::simple("handshake_init_failed", e))?;

        let hello = obj(vec![
            ("v", JsonValue::Number(1)),
            ("type", jstr("hello")),
            ("protocol", jstr(TunnelDomain::CliKfcli1.protocol_name())),
            ("client_epk_b64", jstr(pending.client_epk_b64.as_str())),
            ("client_nonce_b64", jstr(pending.client_nonce_b64.as_str())),
        ]);

        transport.send_frame(&hello.to_json_string()).map_err(|_| {
            CliRpcError::simple(
                "desktop_offline",
                "Unable to reach Keyfold desktop app. Make sure Keyfold is running and CLI integration is enabled.",
            )
        })?;

        let raw_reply = transport.recv_frame().map_err(|_| {
            CliRpcError::simple(
                "desktop_offline",
                "Keyfold desktop app closed the connection before handshake completed.",
            )
        })?;
        let reply = parse_json(&raw_reply)
            .ok_or_else(|| CliRpcError::simple("protocol_error", "Malformed hello_ok JSON"))?;

        if reply.get_str("type") == Some("error") {
            let code = reply.get_str("error").unwrap_or("desktop_offline");
            return Err(CliRpcError::simple(
                code,
                friendly_error_hint(code),
            ));
        }

        if reply.get_str("type") != Some("hello_ok")
            || reply.get_str("protocol") != Some(TunnelDomain::CliKfcli1.protocol_name())
        {
            return Err(CliRpcError::simple(
                "protocol_mismatch",
                "Host did not negotiate KFCLI1 protocol.",
            ));
        }

        let host_epk = reply
            .get_str("host_epk_b64")
            .ok_or_else(|| CliRpcError::simple("protocol_error", "Missing host_epk_b64"))?;
        let host_nonce = reply
            .get_str("host_nonce_b64")
            .ok_or_else(|| CliRpcError::simple("protocol_error", "Missing host_nonce_b64"))?;
        let host_sas = reply
            .get_str("sas_code")
            .ok_or_else(|| CliRpcError::simple("protocol_error", "Missing sas_code"))?;

        let tunnel = pending
            .finish(host_epk, host_nonce)
            .map_err(|e| CliRpcError::simple("handshake_failed", e))?;

        if tunnel.sas_code() != host_sas {
            return Err(CliRpcError::simple(
                "sas_code_mismatch",
                "Encrypted tunnel verification failed.",
            ));
        }

        let session_token = config
            .session_token
            .clone()
            .or_else(|| {
                env::var("KEYFOLD_SESSION")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });

        Ok(Self {
            transport,
            tunnel,
            next_req_num: 1,
            session_token,
            quiet_waiting: config.quiet_waiting,
        })
    }

    pub fn call(
        &mut self,
        op: &str,
        mut params: Vec<(&str, JsonValue)>,
        command_summary: Option<&str>,
    ) -> Result<JsonValue, CliRpcError> {
        let req_id = format!("r_{}", self.next_req_num);
        self.next_req_num = self.next_req_num.saturating_add(1);

        params.push(("id", jstr(req_id.as_str())));
        params.push(("op", jstr(op)));
        if let Some(tok) = &self.session_token {
            params.push(("sessionToken", jstr(tok.as_str())));
        }
        params.push(("clientContext", collect_client_context(command_summary)));

        let payload = obj(params).to_json_string();
        let sealed = self
            .tunnel
            .seal_to_host(payload.as_bytes())
            .map_err(|e| CliRpcError::simple("tunnel_encrypt_failed", e))?;

        let wire = obj(vec![
            ("v", JsonValue::Number(1)),
            ("type", jstr("enc")),
            (
                "seq",
                JsonValue::Number(i64::try_from(sealed.seq).unwrap_or(i64::MAX)),
            ),
            ("iv_b64", jstr(sealed.iv_b64.as_str())),
            ("ct_b64", jstr(sealed.ct_b64.as_str())),
        ]);

        self.transport
            .send_frame(&wire.to_json_string())
            .map_err(|e| CliRpcError::simple("ipc_write_failed", e))?;

        // Two-phase receive loop: host may first emit an `awaiting_approval` status frame
        // while prompting the user with Touch ID / Windows Hello / Master Password.
        let mut saw_pending = false;
        loop {
            let raw_resp = self.transport.recv_frame().map_err(|_| {
                if saw_pending {
                    CliRpcError::simple(
                        "approval_timeout",
                        "Timed out waiting for approval in Keyfold desktop app.",
                    )
                } else {
                    CliRpcError::simple(
                        "desktop_offline",
                        "Lost connection to Keyfold desktop app.",
                    )
                }
            })?;

            let resp_frame = parse_json(&raw_resp)
                .ok_or_else(|| CliRpcError::simple("protocol_error", "Malformed response frame"))?;

            if resp_frame.get_str("type") == Some("error") {
                let code = resp_frame.get_str("error").unwrap_or("rpc_failed");
                return Err(CliRpcError::simple(code, friendly_error_hint(code)));
            }
            if resp_frame.get_str("type") != Some("enc") {
                return Err(CliRpcError::simple(
                    "protocol_error",
                    "Unexpected unencrypted frame from host.",
                ));
            }
            let seq = resp_frame
                .get_u64("seq")
                .ok_or_else(|| CliRpcError::simple("protocol_error", "Missing response seq"))?;
            let iv_b64 = resp_frame
                .get_str("iv_b64")
                .ok_or_else(|| CliRpcError::simple("protocol_error", "Missing response iv_b64"))?;
            let ct_b64 = resp_frame
                .get_str("ct_b64")
                .ok_or_else(|| CliRpcError::simple("protocol_error", "Missing response ct_b64"))?;

            let opened = self
                .tunnel
                .open_from_host(seq, iv_b64, ct_b64)
                .map_err(|e| CliRpcError::simple("tunnel_auth_failed", e))?;

            let plain_str = std::str::from_utf8(opened.as_slice())
                .map_err(|_| CliRpcError::simple("protocol_error", "Invalid UTF-8 RPC payload"))?;
            let decoded = parse_json(plain_str)
                .ok_or_else(|| CliRpcError::simple("protocol_error", "Invalid inner RPC JSON"))?;

            if decoded.get_str("id") != Some(req_id.as_str()) {
                return Err(CliRpcError::simple(
                    "protocol_error",
                    "Mismatched RPC correlation id.",
                ));
            }

            if decoded.get_bool("pending") == Some(true) {
                if saw_pending {
                    return Err(CliRpcError::simple(
                        "protocol_error",
                        "Duplicate pending frame from host.",
                    ));
                }
                saw_pending = true;
                let wait_secs = decoded.get_u64("timeoutSec").unwrap_or(60).min(180);
                self.transport.set_read_timeout(Some(Duration::from_secs(
                    wait_secs.saturating_add(DEFAULT_APPROVAL_GRACE_SECS),
                )));
                if !self.quiet_waiting {
                    let mut stderr = std::io::stderr();
                    let _ = writeln!(
                        stderr,
                        "[keyfold] Waiting for Touch ID / password approval in Keyfold desktop app (timeout {wait_secs}s)..."
                    );
                }
                continue;
            }

            // Restore standard timeout for any subsequent calls on the same connection.
            self.transport.set_read_timeout(Some(DEFAULT_RPC_TIMEOUT));

            if decoded.get_bool("ok") == Some(true) {
                return Ok(decoded.get("data").cloned().unwrap_or(JsonValue::Null));
            }

            let code = decoded
                .get_str("error")
                .unwrap_or("rpc_failed")
                .to_string();
            if code == "unknown_op" {
                return Err(CliRpcError::unsupported());
            }
            let detail = decoded
                .get_str("detail")
                .map(String::from)
                .or_else(|| Some(friendly_error_hint(&code).to_string()));
            let candidates = decoded.get("candidates").cloned();
            return Err(CliRpcError {
                code,
                detail,
                candidates,
            });
        }
    }
}

fn collect_client_context(command_summary: Option<&str>) -> JsonValue {
    let cwd = env::current_dir()
        .ok()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let is_tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let terminal_hint = detect_terminal_hint();

    let mut fields = vec![
        ("cliVersion", jstr(keyfold_native_host::VERSION)),
        ("cwd", jstr(cwd)),
        ("isTty", JsonValue::Bool(is_tty)),
        ("terminalHint", jstr(terminal_hint)),
    ];
    if let Some(cmd) = command_summary {
        let truncated: String = cmd.chars().take(240).collect();
        fields.push(("command", jstr(truncated)));
    }
    obj(fields)
}

fn detect_terminal_hint() -> String {
    if let Ok(prog) = env::var("TERM_PROGRAM")
        && !prog.trim().is_empty()
    {
        return prog.trim().to_string();
    }
    if env::var_os("CLAUDECODE").is_some() || env::var_os("CLAUDE_CODE").is_some() {
        return "Claude Code".to_string();
    }
    if env::var_os("CODEX_CLI").is_some() || env::var_os("CODEX_SANDBOX").is_some() {
        return "Codex".to_string();
    }
    if env::var_os("CURSOR_TRACE_ID").is_some() {
        return "Cursor".to_string();
    }
    if let Ok(shell) = env::var("SHELL")
        && let Some(name) = Path::new(&shell).file_name()
    {
        return name.to_string_lossy().to_string();
    }
    "CLI".to_string()
}

fn open_transport(config: &ConnectionConfig) -> Result<TransportStream, CliRpcError> {
    // 1. Explicit endpoint override (used by Windows/Linux custom endpoints & automated E2E tests).
    if let Some(ep) = config
        .endpoint
        .clone()
        .or_else(|| {
            env::var("KEYFOLD_CLI_IPC")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
    {
        let relay = DesktopRelay::connect_with_timeout(&ep, Some(DEFAULT_RPC_TIMEOUT))
            .map_err(|_| {
                CliRpcError::simple(
                    "desktop_offline",
                    format!("Could not connect to Keyfold CLI endpoint: {ep}"),
                )
            })?;
        return Ok(TransportStream::Direct(relay));
    }

    // 2. macOS sandboxed desktop host relay (`KeyfoldMac --cli-relay`).
    #[cfg(target_os = "macos")]
    {
        if let Some(mac_bin) = locate_macos_keyfold_binary(config.app_path.as_deref()) {
            match spawn_macos_relay(&mac_bin) {
                Ok(stream) => return Ok(stream),
                Err(err) => {
                    // Fall through to direct socket fallback if a dev build is listening there.
                    let default_ep = default_cli_ipc_endpoint(&default_vault_dir());
                    if let Ok(relay) =
                        DesktopRelay::connect_with_timeout(&default_ep, Some(DEFAULT_RPC_TIMEOUT))
                    {
                        return Ok(TransportStream::Direct(relay));
                    }
                    return Err(err);
                }
            }
        }
    }

    // 3. Direct default per-user endpoint (Windows Named Pipe / Unix Socket).
    let default_ep = default_cli_ipc_endpoint(&default_vault_dir());
    let relay = DesktopRelay::connect_with_timeout(&default_ep, Some(DEFAULT_RPC_TIMEOUT))
        .map_err(|_| {
            CliRpcError::simple(
                "desktop_offline",
                "Keyfold desktop app is not running or CLI integration is disabled. Open Keyfold -> CLI & Agent settings to enable it.",
            )
        })?;
    Ok(TransportStream::Direct(relay))
}

#[cfg(target_os = "macos")]
fn locate_macos_keyfold_binary(explicit_app: Option<&str>) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(raw) = explicit_app
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env::var("KEYFOLD_APP")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        })
    {
        if raw.is_file() {
            candidates.push(raw);
        } else {
            candidates.push(raw.join("Contents/MacOS/KeyfoldMac"));
        }
    }
    // If `kfold` is bundled inside `<Keyfold>.app/Contents/Resources/bin/kfold` (even via symlink),
    // resolve the sibling `Contents/MacOS/KeyfoldMac` inside the exact same app bundle first!
    if let Ok(exe) = env::current_exe() {
        let resolved = exe.canonicalize().unwrap_or(exe);
        if let Some(contents_dir) = resolved
            .parent() // bin
            .and_then(Path::parent) // Resources
            .and_then(Path::parent) // Contents
        {
            candidates.push(contents_dir.join("MacOS/KeyfoldMac"));
        }
    }
    // The paths below belong to an installed release. A debug `kfold` needs `--app` instead.
    if DEBUG_BUILD {
        return candidates.into_iter().find(|p| p.is_file());
    }
    candidates.push(PathBuf::from("/Applications/Keyfold.app/Contents/MacOS/KeyfoldMac"));
    candidates.push(PathBuf::from("/Applications/KeyfoldMac.app/Contents/MacOS/KeyfoldMac"));
    if let Ok(home) = env::var("HOME") {
        let home_dir = PathBuf::from(home);
        candidates.push(home_dir.join("Applications/Keyfold.app/Contents/MacOS/KeyfoldMac"));
        candidates.push(home_dir.join("Applications/KeyfoldMac.app/Contents/MacOS/KeyfoldMac"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

#[cfg(target_os = "macos")]
fn spawn_macos_relay(binary: &Path) -> Result<TransportStream, CliRpcError> {
    let mut child = Command::new(binary)
        .arg("--cli-relay")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            CliRpcError::simple(
                "relay_spawn_failed",
                format!("Failed to launch Keyfold macOS relay ({}): {e}", binary.display()),
            )
        })?;
    let Some(stdin) = child.stdin.take() else {
        let _ = child.kill();
        return Err(CliRpcError::simple("relay_spawn_failed", "Relay stdin unavailable"));
    };
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        return Err(CliRpcError::simple("relay_spawn_failed", "Relay stdout unavailable"));
    };
    Ok(TransportStream::RelayChild {
        child,
        stdin,
        stdout,
    })
}

fn friendly_error_hint(code: &str) -> &'static str {
    match code {
        "cli_disabled" => "CLI integration is disabled in Keyfold settings. Enable it in Keyfold -> CLI & Agent.",
        "desktop_offline" => "Keyfold desktop app is offline. Please open Keyfold.",
        "vault_locked" => "Keyfold vault is locked.",
        "approval_denied" => "Request was denied in Keyfold desktop app.",
        "approval_timeout" => "Timed out waiting for approval in Keyfold desktop app.",
        "approval_cooldown" => "Too many denied requests; wait briefly before retrying.",
        "approval_busy" => "Another approval prompt is already open in Keyfold.",
        "scope_denied" => "Current CLI/session policy does not permit this vault or operation.",
        "session_invalid" => "KEYFOLD_SESSION token is invalid, expired, or revoked.",
        "vault_not_found" => "Specified vault was not found or is not accessible to CLI.",
        "item_not_found" => "Specified item was not found.",
        "field_not_found" => "Specified field was not found on the item.",
        "ambiguous_reference" => "Reference matched multiple vaults or items; use a UUID or specify --vault.",
        "rate_limited" => "Secret access rate limit exceeded; try again shortly.",
        "item_changed" => "The item changed while waiting for approval, so nothing was saved. Run the command again.",
        "desktop_only" => "This change can only be made in the Keyfold app.",
        "unknown_op" => "This version of the Keyfold app does not know the command. Update Keyfold and try again.",
        _ => "Keyfold host rejected the request.",
    }
}

#[cfg(all(test, target_os = "macos", debug_assertions))]
mod tests {
    use super::*;

    #[test]
    fn debug_kf_ignores_an_installed_release() {
        if env::var_os("KEYFOLD_APP").is_none() {
            assert_eq!(locate_macos_keyfold_binary(None), None);
        }
    }
}
