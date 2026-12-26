//! `kfold` — Keyfold CLI entrypoint.

use std::env;
use std::io::{self, Read, Write};
use std::process::ExitCode;

use keyfold_cli::args::{CliCommand, ParsedCli, help_text, parse_args};
use keyfold_cli::inject::execute_inject;
use keyfold_cli::run::execute_run;
use keyfold_cli::transport::{CliClient, CliRpcError};
use keyfold_cli::uri::SecretRef;
use keyfold_native_host::json::{JsonValue, jstr, obj};
use zeroize::Zeroizing;

fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let parsed = match parse_args(&raw_args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "error: {msg}");
            return ExitCode::from(2);
        }
    };

    match dispatch(&parsed) {
        Ok(code) => ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1)),
        Err(err) => {
            if parsed.json {
                let _ = writeln!(io::stdout(), "{}", err.to_json().to_json_string());
            } else {
                let _ = writeln!(io::stderr(), "error [{}]: {}", err.code, err.detail.as_deref().unwrap_or(&err.code));
                if let Some(cands) = err.candidates.as_ref().and_then(JsonValue::as_array) {
                    let _ = writeln!(io::stderr(), "matching candidates:");
                    for c in cands {
                        let id = c.get_str("id").unwrap_or("");
                        let title = c.get_str("title").unwrap_or("");
                        let vault = c.get_str("vaultName").unwrap_or("");
                        let _ = writeln!(io::stderr(), "  - {title} (vault: {vault}, id: {id})");
                    }
                }
            }
            ExitCode::from(1)
        }
    }
}

fn dispatch(parsed: &ParsedCli) -> Result<i32, CliRpcError> {
    match &parsed.command {
        CliCommand::Help => {
            let _ = write!(io::stdout(), "{}", help_text());
            return Ok(0);
        }
        CliCommand::Version => {
            if parsed.json {
                let v = obj(vec![
                    ("name", jstr("kfold")),
                    ("version", jstr(env!("CARGO_PKG_VERSION"))),
                    ("protocol", jstr("KFCLI1")),
                ]);
                let _ = writeln!(io::stdout(), "{}", v.to_json_string());
            } else {
                let _ = writeln!(io::stdout(), "kfold {} (KFCLI1)", env!("CARGO_PKG_VERSION"));
            }
            return Ok(0);
        }
        _ => {}
    }

    let mut client = CliClient::connect(&parsed.connection)?;

    match &parsed.command {
        CliCommand::Help | CliCommand::Version => Ok(0),
        CliCommand::Status => {
            let data = client.call("status", Vec::new(), None)?;
            if parsed.json {
                let _ = writeln!(io::stdout(), "{}", data.to_json_string());
            } else {
                let unlocked = data.get_bool("unlocked").unwrap_or(false);
                let identity = data.get_str("identityName").unwrap_or("(none)");
                let cli_enabled = data.get_bool("cliEnabled").unwrap_or(true);
                let _ = writeln!(io::stdout(), "Host:      Keyfold Desktop (KFCLI1)");
                let _ = writeln!(io::stdout(), "CLI:       {}", if cli_enabled { "enabled" } else { "disabled" });
                let _ = writeln!(io::stdout(), "State:     {}", if unlocked { "unlocked" } else { "locked" });
                let _ = writeln!(io::stdout(), "Identity:  {identity}");
                if let Some(sess) = data.get("activeSession").and_then(JsonValue::as_object) {
                    let sname = sess.get("name").and_then(JsonValue::as_str).unwrap_or("");
                    let _ = writeln!(io::stdout(), "Session:   {sname}");
                }
            }
            Ok(0)
        }
        CliCommand::Lock => {
            let data = client.call("lock", Vec::new(), None)?;
            if parsed.json {
                let _ = writeln!(io::stdout(), "{}", data.to_json_string());
            } else {
                let _ = writeln!(io::stdout(), "Keyfold vault locked and all CLI sessions cleared.");
            }
            Ok(0)
        }
        CliCommand::VaultList => {
            let data = client.call("vault_list", Vec::new(), None)?;
            if parsed.json {
                let _ = writeln!(io::stdout(), "{}", data.to_json_string());
            } else if let Some(vaults) = data.get("vaults").and_then(JsonValue::as_array) {
                for v in vaults {
                    let id = v.get_str("id").unwrap_or("");
                    let name = v.get_str("name").unwrap_or("");
                    let count = v.get_u64("itemCount").unwrap_or(0);
                    let _ = writeln!(io::stdout(), "{id}\t{name}\t({count} items)");
                }
            }
            Ok(0)
        }
        CliCommand::ItemList { vault, kind, query } => {
            let mut params = Vec::new();
            if let Some(v) = vault {
                params.push(("vault", jstr(v.as_str())));
            }
            if let Some(k) = kind {
                params.push(("itemKind", jstr(k.as_str())));
            }
            if let Some(q) = query {
                params.push(("query", jstr(q.as_str())));
            }
            let data = client.call("item_list", params, None)?;
            if parsed.json {
                let _ = writeln!(io::stdout(), "{}", data.to_json_string());
            } else if let Some(items) = data.get("items").and_then(JsonValue::as_array) {
                for item in items {
                    let id = item.get_str("id").unwrap_or("");
                    let title = item.get_str("title").unwrap_or("");
                    let k = item.get_str("itemKind").unwrap_or("");
                    let vname = item.get_str("vaultName").unwrap_or("");
                    let sub = item.get_str("subtitle").unwrap_or("");
                    let _ = writeln!(io::stdout(), "{id}\t[{k}]\t{vname}\t{title}\t{sub}");
                }
            }
            Ok(0)
        }
        CliCommand::ItemGet {
            item,
            vault,
            reveal,
        } => {
            let mut params = vec![
                ("item", jstr(item.as_str())),
                ("reveal", JsonValue::Bool(*reveal)),
            ];
            if let Some(v) = vault {
                params.push(("vault", jstr(v.as_str())));
            }
            let data = client.call("item_get", params, None)?;
            if parsed.json {
                let _ = writeln!(io::stdout(), "{}", data.to_json_string());
            } else {
                let title = data.get_str("title").unwrap_or("");
                let id = data.get_str("id").unwrap_or("");
                let vname = data.get_str("vaultName").unwrap_or("");
                let kind = data.get_str("itemKind").unwrap_or("");
                let _ = writeln!(io::stdout(), "Title:    {title}");
                let _ = writeln!(io::stdout(), "ID:       {id}");
                let _ = writeln!(io::stdout(), "Vault:    {vname}");
                let _ = writeln!(io::stdout(), "Kind:     {kind}");
                if let Some(u) = data.get_str("username")
                    && !u.is_empty()
                {
                    let _ = writeln!(io::stdout(), "Username: {u}");
                }
                if let Some(arr) = data.get("domains").and_then(JsonValue::as_array) {
                    let list: Vec<&str> = arr
                        .iter()
                        .filter_map(JsonValue::as_str)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if list.len() > 1 {
                        let _ = writeln!(io::stdout(), "Domains:  {}", list.join(", "));
                    } else if let Some(d) = list.first() {
                        let _ = writeln!(io::stdout(), "Domain:   {d}");
                    }
                } else if let Some(d) = data.get_str("domain")
                    && !d.is_empty()
                {
                    let _ = writeln!(io::stdout(), "Domain:   {d}");
                }
                if let Some(p) = data.get_str("password")
                    && !p.is_empty()
                {
                    let _ = writeln!(io::stdout(), "Password: {p}");
                }
                if let Some(refs) = data.get("references").and_then(JsonValue::as_array)
                    && !refs.is_empty()
                {
                    let _ = writeln!(io::stdout(), "References:");
                    for r in refs {
                        let label = r.get_str("field").unwrap_or("");
                        let uri = r.get_str("uri").unwrap_or("");
                        let _ = writeln!(io::stdout(), "  {label}: {uri}");
                    }
                }
            }
            Ok(0)
        }
        CliCommand::ItemCreate {
            vault,
            kind,
            title,
            domains,
            username,
            password_stdin,
            notes_stdin,
            env_prefix,
            provider,
            endpoint,
            host,
            port,
            db_engine,
            database_name,
        } => {
            let mut secret_pw = Zeroizing::new(String::new());
            let mut secret_notes = Zeroizing::new(String::new());
            if *password_stdin {
                let mut buf = Zeroizing::new(String::new());
                io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| CliRpcError::simple("io_error", format!("Failed reading password from stdin: {e}")))?;
                *secret_pw = buf.trim_end_matches(&['\r', '\n'][..]).to_string();
            } else if *notes_stdin {
                let mut buf = Zeroizing::new(String::new());
                io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| CliRpcError::simple("io_error", format!("Failed reading notes from stdin: {e}")))?;
                *secret_notes = buf.to_string();
            }

            let mut dev_meta_fields = Vec::new();
            if !env_prefix.is_empty() {
                dev_meta_fields.push(("envPrefix", jstr(env_prefix.as_str())));
            }
            if !provider.is_empty() {
                dev_meta_fields.push(("provider", jstr(provider.as_str())));
            }
            if !endpoint.is_empty() {
                dev_meta_fields.push(("endpoint", jstr(endpoint.as_str())));
            }
            if !host.is_empty() {
                dev_meta_fields.push(("host", jstr(host.as_str())));
            }
            if !port.is_empty() {
                dev_meta_fields.push(("port", jstr(port.as_str())));
            }
            if !db_engine.is_empty() {
                dev_meta_fields.push(("dbEngine", jstr(db_engine.as_str())));
            }
            if !database_name.is_empty() {
                dev_meta_fields.push(("databaseName", jstr(database_name.as_str())));
            }

            let primary_domain = domains.first().map(String::as_str).unwrap_or("");
            let mut params = vec![
                ("itemKind", jstr(kind.as_str())),
                ("title", jstr(title.as_str())),
                ("domain", jstr(primary_domain)),
                (
                    "domains",
                    JsonValue::Array(domains.iter().map(|d| jstr(d.as_str())).collect()),
                ),
                ("username", jstr(username.as_str())),
                ("password", jstr(secret_pw.as_str())),
                ("notes", jstr(secret_notes.as_str())),
                ("devMeta", obj(dev_meta_fields)),
            ];
            if let Some(v) = vault {
                params.push(("vault", jstr(v.as_str())));
            }
            let data = client.call("save_item", params, None)?;
            if parsed.json {
                let _ = writeln!(io::stdout(), "{}", data.to_json_string());
            } else {
                let id = data
                    .get("item")
                    .and_then(|i| i.get_str("id"))
                    .unwrap_or("");
                let _ = writeln!(io::stdout(), "Saved item '{title}' ({id})");
            }
            Ok(0)
        }
        CliCommand::Read { reference } => {
            let parsed_ref = SecretRef::parse(reference)
                .map_err(|e| CliRpcError::simple("invalid_reference", e))?;
            let data = client.call(
                "resolve_refs",
                vec![
                    ("purpose", jstr("read")),
                    ("refs", JsonValue::Array(vec![jstr(parsed_ref.raw.as_str())])),
                ],
                None,
            )?;
            let val = data
                .get("values")
                .and_then(|m| m.get_str(&parsed_ref.raw))
                .ok_or_else(|| CliRpcError::simple("field_not_found", "Field value missing from host reply"))?;
            let zval = Zeroizing::new(val.to_string());
            if parsed.json {
                let out = obj(vec![
                    ("ref", jstr(parsed_ref.raw.as_str())),
                    ("value", jstr(zval.as_str())),
                ]);
                let _ = writeln!(io::stdout(), "{}", out.to_json_string());
            } else {
                let _ = writeln!(io::stdout(), "{}", zval.as_str());
            }
            Ok(0)
        }
        CliCommand::Totp { item, vault } => {
            let mut params = vec![("item", jstr(item.as_str()))];
            if let Some(v) = vault {
                params.push(("vault", jstr(v.as_str())));
            }
            let data = client.call("totp", params, None)?;
            if parsed.json {
                let _ = writeln!(io::stdout(), "{}", data.to_json_string());
            } else {
                let digits = data.get_str("digits").unwrap_or("");
                let _ = writeln!(io::stdout(), "{digits}");
            }
            Ok(0)
        }
        CliCommand::Run(opts) => execute_run(&mut client, opts),
        CliCommand::Inject(opts) => {
            execute_inject(&mut client, opts)?;
            Ok(0)
        }
        CliCommand::AuthCreate {
            name,
            vaults,
            items,
            allow,
            allow_commands,
            ttl_sec,
            shell,
        } => {
            let data = client.call(
                "create_session",
                vec![
                    ("name", jstr(name.as_str())),
                    (
                        "vaults",
                        JsonValue::Array(vaults.iter().map(|s| jstr(s.as_str())).collect()),
                    ),
                    (
                        "items",
                        JsonValue::Array(items.iter().map(|s| jstr(s.as_str())).collect()),
                    ),
                    (
                        "allow",
                        JsonValue::Array(allow.iter().map(|s| jstr(s.as_str())).collect()),
                    ),
                    (
                        "allowCommands",
                        JsonValue::Array(
                            allow_commands.iter().map(|s| jstr(s.as_str())).collect(),
                        ),
                    ),
                    (
                        "ttlSec",
                        JsonValue::Number(i64::try_from(*ttl_sec).unwrap_or(1800)),
                    ),
                ],
                None,
            )?;
            if parsed.json {
                let _ = writeln!(io::stdout(), "{}", data.to_json_string());
            } else {
                let token = data.get_str("token").unwrap_or("");
                if *shell {
                    // Single-quote safe export for `eval $(kfold auth ...)`
                    let escaped = token.replace('\'', "'\\''");
                    let _ = writeln!(io::stdout(), "export KEYFOLD_SESSION='{escaped}'");
                } else {
                    let _ = writeln!(io::stdout(), "{token}");
                }
            }
            Ok(0)
        }
        CliCommand::SessionList => {
            let data = client.call("list_sessions", Vec::new(), None)?;
            if parsed.json {
                let _ = writeln!(io::stdout(), "{}", data.to_json_string());
            } else if let Some(list) = data.get("sessions").and_then(JsonValue::as_array) {
                if list.is_empty() {
                    let _ = writeln!(io::stdout(), "No active CLI sessions.");
                } else {
                    for s in list {
                        let id = s.get_str("id").unwrap_or("");
                        let name = s.get_str("name").unwrap_or("");
                        let kind = s.get_str("kind").unwrap_or("");
                        let uses = s.get_u64("useCount").unwrap_or(0);
                        let _ = writeln!(io::stdout(), "{id}\t[{kind}]\t{name}\t({uses} calls)");
                    }
                }
            }
            Ok(0)
        }
        CliCommand::SessionRevoke { session_id, all } => {
            let mut params = vec![("all", JsonValue::Bool(*all))];
            if let Some(id) = session_id {
                params.push(("sessionId", jstr(id.as_str())));
            }
            let data = client.call("revoke_session", params, None)?;
            if parsed.json {
                let _ = writeln!(io::stdout(), "{}", data.to_json_string());
            } else {
                let _ = writeln!(io::stdout(), "Session revoked.");
            }
            Ok(0)
        }
        CliCommand::PasswordGenerate {
            mode,
            length,
            include_symbols,
            word_count,
        } => {
            let data = client.call(
                "generate_password",
                vec![
                    ("mode", jstr(mode.as_str())),
                    (
                        "length",
                        JsonValue::Number(i64::try_from(*length).unwrap_or(24)),
                    ),
                    ("includeSymbols", JsonValue::Bool(*include_symbols)),
                    (
                        "wordCount",
                        JsonValue::Number(i64::try_from(*word_count).unwrap_or(4)),
                    ),
                ],
                None,
            )?;
            if parsed.json {
                let _ = writeln!(io::stdout(), "{}", data.to_json_string());
            } else {
                let pw = data.get_str("password").unwrap_or("");
                let _ = writeln!(io::stdout(), "{pw}");
            }
            Ok(0)
        }
    }
}
