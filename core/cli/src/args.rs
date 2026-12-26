//! Zero-dependency `op`-style command line parser for `kfold`.

use std::path::PathBuf;

use crate::inject::InjectOptions;
use crate::run::RunOptions;
use crate::transport::ConnectionConfig;

#[derive(Clone, Debug)]
pub struct ParsedCli {
    pub json: bool,
    pub connection: ConnectionConfig,
    pub command: CliCommand,
}

#[derive(Clone, Debug)]
pub enum CliCommand {
    Help,
    Version,
    Status,
    Lock,
    VaultList,
    ItemList {
        vault: Option<String>,
        kind: Option<String>,
        query: Option<String>,
    },
    ItemGet {
        item: String,
        vault: Option<String>,
        reveal: bool,
    },
    ItemCreate {
        vault: Option<String>,
        kind: String,
        title: String,
        domains: Vec<String>,
        username: String,
        password_stdin: bool,
        notes_stdin: bool,
        env_prefix: String,
        provider: String,
        endpoint: String,
        host: String,
        port: String,
        db_engine: String,
        database_name: String,
    },
    Read {
        reference: String,
    },
    Totp {
        item: String,
        vault: Option<String>,
    },
    Run(RunOptions),
    Inject(InjectOptions),
    AuthCreate {
        name: String,
        vaults: Vec<String>,
        items: Vec<String>,
        allow: Vec<String>,
        allow_commands: Vec<String>,
        ttl_sec: u64,
        shell: bool,
    },
    SessionList,
    SessionRevoke {
        session_id: Option<String>,
        all: bool,
    },
    PasswordGenerate {
        mode: String,
        length: u64,
        include_symbols: bool,
        word_count: u64,
    },
}

pub fn parse_args(raw_args: &[String]) -> Result<ParsedCli, String> {
    let mut json = false;
    let mut connection = ConnectionConfig::default();

    // Extract global flags appearing before the subcommand or before `--`.
    let mut positional: Vec<String> = Vec::new();
    let mut idx = 0usize;
    let mut passthrough = false;

    while idx < raw_args.len() {
        let arg = raw_args.get(idx).map(String::as_str).unwrap_or("");
        if passthrough {
            positional.push(arg.to_string());
            idx += 1;
            continue;
        }
        if arg == "--" {
            passthrough = true;
            positional.push("--".to_string());
            idx += 1;
            continue;
        }
        match arg {
            "--json" => {
                json = true;
                idx += 1;
            }
            "--format" => {
                let val = next_val(raw_args, &mut idx, "--format")?;
                match val.as_str() {
                    "json" => json = true,
                    "human" | "text" => json = false,
                    other => return Err(format!("Unsupported --format '{other}' (expected json or human)")),
                }
            }
            "--endpoint" => {
                connection.endpoint = Some(next_val(raw_args, &mut idx, "--endpoint")?);
            }
            "--app" => {
                connection.app_path = Some(next_val(raw_args, &mut idx, "--app")?);
            }
            "--session" => {
                connection.session_token = Some(next_val(raw_args, &mut idx, "--session")?);
            }
            "--quiet" | "-q" => {
                connection.quiet_waiting = true;
                idx += 1;
            }
            _ => {
                positional.push(arg.to_string());
                idx += 1;
            }
        }
    }

    let Some(first) = positional.first().map(String::as_str) else {
        return Ok(ParsedCli {
            json,
            connection,
            command: CliCommand::Help,
        });
    };

    let rest = positional.get(1..).unwrap_or(&[]);
    let command = match first {
        "-h" | "--help" | "help" => CliCommand::Help,
        "-V" | "--version" | "version" => CliCommand::Version,
        "status" | "whoami" => CliCommand::Status,
        "lock" => CliCommand::Lock,
        "vault" => parse_vault(rest)?,
        "item" => parse_item(rest)?,
        "read" => parse_read(rest)?,
        "totp" => parse_totp(rest)?,
        "run" => parse_run(rest)?,
        "inject" => parse_inject(rest)?,
        "auth" => parse_auth(rest)?,
        "session" => parse_session(rest)?,
        "password" => parse_password(rest)?,
        other => return Err(format!("Unknown command '{other}'. Run 'kfold --help' for usage.")),
    };

    Ok(ParsedCli {
        json,
        connection,
        command,
    })
}

fn parse_vault(args: &[String]) -> Result<CliCommand, String> {
    match args.first().map(String::as_str) {
        Some("list" | "ls") => Ok(CliCommand::VaultList),
        _ => Err("Usage: kfold vault list [--json]".to_string()),
    }
}

fn parse_item(args: &[String]) -> Result<CliCommand, String> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let rest = args.get(1..).unwrap_or(&[]);
    match sub {
        "list" | "ls" => {
            let mut vault = None;
            let mut kind = None;
            let mut query = None;
            let mut i = 0;
            while i < rest.len() {
                match rest.get(i).map(String::as_str).unwrap_or("") {
                    "--vault" | "-v" => vault = Some(next_val(rest, &mut i, "--vault")?),
                    "--kind" | "--category" | "-k" => {
                        kind = Some(normalize_kind(&next_val(rest, &mut i, "--kind")?)?)
                    }
                    "--query" | "-q" => query = Some(next_val(rest, &mut i, "--query")?),
                    other if !other.starts_with('-') && query.is_none() => {
                        query = Some(other.to_string());
                        i += 1;
                    }
                    other => return Err(format!("Unknown flag for 'kfold item list': {other}")),
                }
            }
            Ok(CliCommand::ItemList { vault, kind, query })
        }
        "get" => {
            let mut item = None;
            let mut vault = None;
            let mut reveal = false;
            let mut i = 0;
            while i < rest.len() {
                match rest.get(i).map(String::as_str).unwrap_or("") {
                    "--vault" | "-v" => vault = Some(next_val(rest, &mut i, "--vault")?),
                    "--reveal" => {
                        reveal = true;
                        i += 1;
                    }
                    other if !other.starts_with('-') && item.is_none() => {
                        item = Some(other.to_string());
                        i += 1;
                    }
                    other => return Err(format!("Unknown argument for 'kfold item get': {other}")),
                }
            }
            let item = item.ok_or_else(|| "Usage: kfold item get <item> [--vault <vault>] [--reveal]".to_string())?;
            Ok(CliCommand::ItemGet {
                item,
                vault,
                reveal,
            })
        }
        "create" => {
            let mut vault = None;
            let mut kind = "apiCredential".to_string();
            let mut title = String::new();
            let mut domains: Vec<String> = Vec::new();
            let mut username = String::new();
            let mut password_stdin = false;
            let mut notes_stdin = false;
            let mut env_prefix = String::new();
            let mut provider = String::new();
            let mut endpoint = String::new();
            let mut host = String::new();
            let mut port = String::new();
            let mut db_engine = String::new();
            let mut database_name = String::new();
            let mut i = 0;
            while i < rest.len() {
                match rest.get(i).map(String::as_str).unwrap_or("") {
                    "--vault" | "-v" => vault = Some(next_val(rest, &mut i, "--vault")?),
                    "--kind" | "--category" | "-k" => {
                        kind = normalize_kind(&next_val(rest, &mut i, "--kind")?)?;
                    }
                    "--title" => title = next_val(rest, &mut i, "--title")?,
                    "--domain" => domains.push(next_val(rest, &mut i, "--domain")?),
                    "--username" => username = next_val(rest, &mut i, "--username")?,
                    "--password" => {
                        return Err(
                            "Refusing plaintext --password CLI flag (leaks into ps/history). Pipe secret via stdin with --password-stdin."
                                .to_string(),
                        );
                    }
                    "--password-stdin" => {
                        password_stdin = true;
                        i += 1;
                    }
                    "--notes-stdin" => {
                        notes_stdin = true;
                        i += 1;
                    }
                    "--env-prefix" => env_prefix = next_val(rest, &mut i, "--env-prefix")?,
                    "--provider" => provider = next_val(rest, &mut i, "--provider")?,
                    "--api-endpoint" => endpoint = next_val(rest, &mut i, "--api-endpoint")?,
                    "--host" => host = next_val(rest, &mut i, "--host")?,
                    "--port" => port = next_val(rest, &mut i, "--port")?,
                    "--db-engine" => db_engine = next_val(rest, &mut i, "--db-engine")?,
                    "--database" => database_name = next_val(rest, &mut i, "--database")?,
                    other => return Err(format!("Unknown flag for 'kfold item create': {other}")),
                }
            }
            if title.trim().is_empty() && domains.is_empty() {
                return Err("Usage: kfold item create --title <title> [--domain <domain>...] [--kind api|login|server|db|note] [--password-stdin]".to_string());
            }
            if password_stdin && notes_stdin {
                return Err("Cannot combine --password-stdin and --notes-stdin.".to_string());
            }
            Ok(CliCommand::ItemCreate {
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
            })
        }
        _ => Err("Usage: kfold item <list|get|create> ...".to_string()),
    }
}

fn parse_read(args: &[String]) -> Result<CliCommand, String> {
    let reference = args
        .first()
        .cloned()
        .filter(|s| !s.starts_with('-'))
        .ok_or_else(|| "Usage: kfold read kfold://<vault>/<item>/<field>".to_string())?;
    if args.len() > 1 {
        return Err("Unexpected extra arguments for 'kfold read'.".to_string());
    }
    Ok(CliCommand::Read { reference })
}

fn parse_totp(args: &[String]) -> Result<CliCommand, String> {
    let mut item = None;
    let mut vault = None;
    let mut i = 0;
    while i < args.len() {
        match args.get(i).map(String::as_str).unwrap_or("") {
            "--vault" | "-v" => vault = Some(next_val(args, &mut i, "--vault")?),
            other if !other.starts_with('-') && item.is_none() => {
                item = Some(other.to_string());
                i += 1;
            }
            other => return Err(format!("Unknown argument for 'kfold totp': {other}")),
        }
    }
    let item = item.ok_or_else(|| "Usage: kfold totp <item> [--vault <vault>]".to_string())?;
    Ok(CliCommand::Totp { item, vault })
}

fn parse_run(args: &[String]) -> Result<CliCommand, String> {
    let mut env_files = Vec::new();
    let mut items = Vec::new();
    let mut vault = None;
    let mut no_masking = false;
    let mut pass_session = false;
    let mut i = 0;
    while i < args.len() {
        let cur = args.get(i).map(String::as_str).unwrap_or("");
        if cur == "--" {
            i += 1;
            break;
        }
        match cur {
            "--env-file" | "-e" => {
                env_files.push(PathBuf::from(next_val(args, &mut i, "--env-file")?));
            }
            "--item" | "-i" => {
                items.push(next_val(args, &mut i, "--item")?);
            }
            "--vault" | "-v" => {
                vault = Some(next_val(args, &mut i, "--vault")?);
            }
            "--no-masking" => {
                no_masking = true;
                i += 1;
            }
            "--pass-session" => {
                pass_session = true;
                i += 1;
            }
            other if !other.starts_with('-') => {
                break;
            }
            other => return Err(format!("Unknown flag for 'kfold run': {other}")),
        }
    }
    let Some(program) = args.get(i).cloned() else {
        return Err("Usage: kfold run [--env-file .env.kfold] [--item Vault/Item] -- <command> [args...]".to_string());
    };
    let cmd_args = args.get(i + 1..).unwrap_or(&[]).to_vec();
    Ok(CliCommand::Run(RunOptions {
        env_files,
        items,
        vault,
        no_masking,
        pass_session,
        program,
        args: cmd_args,
    }))
}

fn parse_inject(args: &[String]) -> Result<CliCommand, String> {
    let mut opts = InjectOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args.get(i).map(String::as_str).unwrap_or("") {
            "-i" | "--in-file" => {
                opts.input_file = Some(PathBuf::from(next_val(args, &mut i, "--in-file")?));
            }
            "-o" | "--out-file" => {
                opts.output_file = Some(PathBuf::from(next_val(args, &mut i, "--out-file")?));
            }
            "-f" | "--force" => {
                opts.force = true;
                i += 1;
            }
            other => return Err(format!("Unknown flag for 'kfold inject': {other}")),
        }
    }
    Ok(CliCommand::Inject(opts))
}

fn parse_auth(args: &[String]) -> Result<CliCommand, String> {
    let mut name = "Agent Session".to_string();
    let mut vaults = Vec::new();
    let mut items = Vec::new();
    let mut allow = vec!["list".to_string(), "run".to_string()];
    let mut allow_commands = Vec::new();
    let mut ttl_sec: u64 = 1800;
    let mut shell = true;

    let mut i = 0;
    while i < args.len() {
        match args.get(i).map(String::as_str).unwrap_or("") {
            "--name" | "-n" => name = next_val(args, &mut i, "--name")?,
            "--vault" | "-v" => {
                for part in next_val(args, &mut i, "--vault")?.split(',') {
                    let t = part.trim();
                    if !t.is_empty() {
                        vaults.push(t.to_string());
                    }
                }
            }
            "--item" => {
                for part in next_val(args, &mut i, "--item")?.split(',') {
                    let t = part.trim();
                    if !t.is_empty() {
                        items.push(t.to_string());
                    }
                }
            }
            "--allow" => {
                allow.clear();
                for cap in next_val(args, &mut i, "--allow")?.split(',') {
                    let c = cap.trim().to_ascii_lowercase();
                    if !c.is_empty() {
                        allow.push(c);
                    }
                }
            }
            "--allow-cmd" => {
                for c in next_val(args, &mut i, "--allow-cmd")?.split(',') {
                    let t = c.trim();
                    if !t.is_empty() {
                        allow_commands.push(t.to_string());
                    }
                }
            }
            "--ttl" => {
                ttl_sec = parse_duration_secs(&next_val(args, &mut i, "--ttl")?)?;
            }
            "--shell" => {
                shell = true;
                i += 1;
            }
            "--raw" => {
                shell = false;
                i += 1;
            }
            other => return Err(format!("Unknown flag for 'kfold auth': {other}")),
        }
    }

    if allow.is_empty() {
        return Err("--allow must include at least one capability (list, run, read, inject, totp)".to_string());
    }

    Ok(CliCommand::AuthCreate {
        name,
        vaults,
        items,
        allow,
        allow_commands,
        ttl_sec,
        shell,
    })
}

fn parse_session(args: &[String]) -> Result<CliCommand, String> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let rest = args.get(1..).unwrap_or(&[]);
    match sub {
        "list" | "ls" => Ok(CliCommand::SessionList),
        "revoke" | "rm" => {
            let mut all = false;
            let mut id = None;
            for a in rest {
                if a == "--all" {
                    all = true;
                } else if !a.starts_with('-') && id.is_none() {
                    id = Some(a.clone());
                } else {
                    return Err(format!("Unknown argument for 'kfold session revoke': {a}"));
                }
            }
            if !all && id.is_none() {
                return Err("Usage: kfold session revoke <session-id | --all>".to_string());
            }
            Ok(CliCommand::SessionRevoke {
                session_id: id,
                all,
            })
        }
        "create" => parse_auth(rest),
        _ => Err("Usage: kfold session <create|list|revoke> ...".to_string()),
    }
}

fn parse_password(args: &[String]) -> Result<CliCommand, String> {
    let sub = args.first().map(String::as_str).unwrap_or("generate");
    let rest = if matches!(sub, "generate" | "gen") {
        args.get(1..).unwrap_or(&[])
    } else {
        args
    };
    let mut mode = "random".to_string();
    let mut length: u64 = 24;
    let mut include_symbols = true;
    let mut word_count: u64 = 4;
    let mut i = 0;
    while i < rest.len() {
        match rest.get(i).map(String::as_str).unwrap_or("") {
            "--passphrase" => {
                mode = "passphrase".to_string();
                i += 1;
            }
            "--length" | "-l" => {
                let raw = next_val(rest, &mut i, "--length")?;
                length = raw
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid --length: {raw}"))?;
            }
            "--words" | "-w" => {
                let raw = next_val(rest, &mut i, "--words")?;
                word_count = raw
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid --words: {raw}"))?;
                mode = "passphrase".to_string();
            }
            "--no-symbols" => {
                include_symbols = false;
                i += 1;
            }
            other => return Err(format!("Unknown flag for 'kfold password generate': {other}")),
        }
    }
    Ok(CliCommand::PasswordGenerate {
        mode,
        length,
        include_symbols,
        word_count,
    })
}

fn normalize_kind(raw: &str) -> Result<String, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "login" | "web" => Ok("login".to_string()),
        "api" | "apicredential" | "api_credential" | "aksk" => Ok("apiCredential".to_string()),
        "server" | "ssh" => Ok("server".to_string()),
        "db" | "database" => Ok("database".to_string()),
        "note" | "securenote" | "secure_note" => Ok("secureNote".to_string()),
        other => Err(format!(
            "Unknown item kind '{other}' (expected: login, api, server, db, note)"
        )),
    }
}

pub fn parse_duration_secs(raw: &str) -> Result<u64, String> {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(num) = s.strip_suffix('s') {
        let v = num.parse::<u64>().map_err(|_| format!("Invalid duration: {raw}"))?;
        return clamp_ttl(v);
    }
    if let Some(num) = s.strip_suffix('m') {
        let v = num.parse::<u64>().map_err(|_| format!("Invalid duration: {raw}"))?;
        return clamp_ttl(v.saturating_mul(60));
    }
    if let Some(num) = s.strip_suffix('h') {
        let v = num.parse::<u64>().map_err(|_| format!("Invalid duration: {raw}"))?;
        return clamp_ttl(v.saturating_mul(3600));
    }
    let v = s.parse::<u64>().map_err(|_| format!("Invalid duration '{raw}' (use e.g. 15m, 1h, 600s)"))?;
    clamp_ttl(v)
}

fn clamp_ttl(secs: u64) -> Result<u64, String> {
    if !(60..=86_400).contains(&secs) {
        return Err("TTL must be between 60s (1m) and 86400s (24h).".to_string());
    }
    Ok(secs)
}

fn next_val(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    let Some(val) = args.get(*idx + 1) else {
        return Err(format!("Missing value for {flag}"));
    };
    *idx += 2;
    Ok(val.clone())
}

pub fn help_text() -> &'static str {
    r#"Keyfold CLI (kfold) — Agent-safe local host client over KFCLI1 encrypted IPC

USAGE:
  kfold [GLOBAL OPTIONS] <COMMAND> [ARGS...]

COMMANDS:
  status                       Show desktop host, unlock state, identity, and allowed vaults
  vault list                   List vaults accessible to CLI
  item list [--vault V] [--kind K] [--query Q]
                               List items (metadata only, never exposes secrets)
  item get <item> [--vault V] [--reveal]
                               Show item fields & kfold:// references (secrets redacted unless --reveal)
  item create --title T [--vault V] [--kind api|login|server|db|note] [--password-stdin]
                               Create a new encrypted item via host approval
  read kfold://<vault>/<item>/[section/]<field>
                               Read a single secret field (subject to host approval)
  totp <item> [--vault V]      Compute live 6-digit TOTP code without exposing seed
  run [--env-file F]... [--item V/I]... [--no-masking] -- <cmd> [args...]
                               Inject kfold:// secrets into child env with live stdout/stderr masking
  inject [-i FILE] [-o FILE] [-f]
                               Render {{ kfold://... }} template (output file written 0600)
  auth [--name N] [--vault V] [--allow list,run] [--allow-cmd CMD] [--ttl 30m]
                               Mint a scoped in-memory Agent lease (use: eval $(kfold auth ...))
  session list | revoke <ID|--all>
                               Inspect or revoke active Agent leases
  password generate [--length N] [--no-symbols] [--passphrase] [--words N]
                               Generate a strong password or passphrase
  lock                         Immediately lock Keyfold desktop vault and wipe active sessions

GLOBAL OPTIONS:
  --json / --format json       Emit machine-readable JSON output (recommended for agents)
  --session <token>            Use a scoped Agent lease token (or set KEYFOLD_SESSION)
  --endpoint <path>            Override local IPC socket / named pipe (or set KEYFOLD_CLI_IPC)
  --app <path>                 Override Keyfold.app path on macOS (or set KEYFOLD_APP)
  -q, --quiet                  Suppress waiting-for-approval status line on stderr
  -h, --help                   Show this help message
  -V, --version                Show CLI version
"#
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_run_and_rejects_plaintext_password_flag() {
        let parsed = parse_args(&vec_s(&[
            "--json",
            "run",
            "--env-file",
            ".env.kfold",
            "--",
            "pytest",
            "-q",
        ]));
        assert!(parsed.is_ok());
        if let Ok(cli) = parsed {
            assert!(cli.json);
            assert!(matches!(cli.command, CliCommand::Run(_)));
            if let CliCommand::Run(r) = cli.command {
                assert_eq!(r.program, "pytest");
                assert_eq!(r.args, vec!["-q"]);
                assert!(!r.no_masking);
                assert!(!r.pass_session);
            }
        }

        let bad = parse_args(&vec_s(&[
            "item",
            "create",
            "--title",
            "API",
            "--password",
            "leaked",
        ]));
        assert!(bad.is_err());
    }

    #[test]
    fn parses_duration_bounds() {
        assert_eq!(parse_duration_secs("30m"), Ok(1800));
        assert_eq!(parse_duration_secs("2h"), Ok(7200));
        assert!(parse_duration_secs("10s").is_err());
        assert!(parse_duration_secs("48h").is_err());
    }
}
