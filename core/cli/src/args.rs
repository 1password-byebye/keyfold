//! Zero-dependency `op`-style command line parser for `kfold`.

use std::path::PathBuf;

use keyfold_migration::item_edit::ItemField;

use crate::inject::InjectOptions;
use crate::run::RunOptions;
use crate::transport::ConnectionConfig;

#[derive(Clone, Debug)]
pub struct ParsedCli {
    pub json: bool,
    pub connection: ConnectionConfig,
    pub command: CliCommand,
}

/// Fields named for an item. A secret one is only ever read from standard input.
#[derive(Clone, Debug, Default)]
pub struct ItemFields {
    pub set: Vec<(ItemField, String)>,
    pub stdin: Option<ItemField>,
}

#[derive(Clone, Debug)]
pub enum CliCommand {
    /// The text to print.
    Help(String),
    Version,
    Status,
    Lock,
    VaultList,
    ItemList {
        vault: Option<String>,
        kind: Option<String>,
        query: Option<String>,
        /// `archived` or `deleted` instead of the items in use.
        state: Option<&'static str>,
    },
    ItemGet {
        item: String,
        vault: Option<String>,
        reveal: bool,
    },
    ItemCreate {
        vault: Option<String>,
        kind: String,
        fields: ItemFields,
    },
    ItemEdit {
        item: String,
        vault: Option<String>,
        fields: ItemFields,
        clear: Vec<ItemField>,
    },
    /// Archives, deletes or restores an item, whichever the host request in `op` does.
    ItemMove {
        op: &'static str,
        item: String,
        vault: Option<String>,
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
            command: CliCommand::Help(help_text(&[])?),
        });
    };

    let rest = positional.get(1..).unwrap_or(&[]);
    let command = match first {
        "-h" | "--help" | "help" => CliCommand::Help(help_text(rest)?),
        // `run` looks for the option itself, because it can belong to the program that it starts.
        _ if first != "run" && rest.iter().any(|a| is_help(a)) => CliCommand::Help(help_text(&positional)?),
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
            let mut state = None;
            let mut i = 0;
            while i < rest.len() {
                match rest.get(i).map(String::as_str).unwrap_or("") {
                    "--vault" | "-v" => vault = Some(next_val(rest, &mut i, "--vault")?),
                    "--kind" | "--category" | "-k" => {
                        kind = Some(normalize_kind(&next_val(rest, &mut i, "--kind")?)?)
                    }
                    "--query" | "-q" => query = Some(next_val(rest, &mut i, "--query")?),
                    flag @ ("--archived" | "--deleted") => {
                        let wanted = if flag == "--archived" { "archived" } else { "deleted" };
                        if state.replace(wanted).is_some_and(|other| other != wanted) {
                            return Err("Cannot combine --archived and --deleted.".to_string());
                        }
                        i += 1;
                    }
                    other if !other.starts_with('-') && query.is_none() => {
                        query = Some(other.to_string());
                        i += 1;
                    }
                    other => return Err(format!("Unknown flag for 'kfold item list': {other}")),
                }
            }
            Ok(CliCommand::ItemList { vault, kind, query, state })
        }
        "get" => {
            let mut reveal = false;
            let (item, vault) = parse_target("item get", rest, |args, i| {
                let found = args.get(*i).is_some_and(|a| a == "--reveal");
                if found {
                    reveal = true;
                    *i += 1;
                }
                Ok(found)
            })?;
            Ok(CliCommand::ItemGet { item, vault, reveal })
        }
        "create" => {
            let mut vault = None;
            let mut kind = "apiCredential".to_string();
            let mut fields = ItemFields::default();
            let mut i = 0;
            while i < rest.len() {
                if fields.take(rest, &mut i)? {
                    continue;
                }
                match rest.get(i).map(String::as_str).unwrap_or("") {
                    "--vault" | "-v" => vault = Some(next_val(rest, &mut i, "--vault")?),
                    "--kind" | "--category" | "-k" => {
                        kind = normalize_kind(&next_val(rest, &mut i, "--kind")?)?;
                    }
                    other => return Err(format!("Unknown flag for 'kfold item create': {other}")),
                }
            }
            let named = |(field, value): &(ItemField, String)| match field {
                ItemField::Title => !value.trim().is_empty(),
                field => *field == ItemField::Domains,
            };
            if !fields.set.iter().any(named) {
                return Err(usage("item create"));
            }
            // The app would keep a field that does not belong to the kind out of sight.
            for field in fields.names() {
                field.check_kind(&kind).map_err(|e| e.detail)?;
            }
            for (field, value) in &fields.set {
                field.check_address(value).map_err(|e| e.detail)?;
            }
            Ok(CliCommand::ItemCreate { vault, kind, fields })
        }
        "edit" => {
            let mut fields = ItemFields::default();
            let mut clear = Vec::new();
            let (item, vault) = parse_target("item edit", rest, |args, i| {
                if args.get(*i).is_none_or(|a| a != "--clear") {
                    return fields.take(args, i);
                }
                for name in next_val(args, i, "--clear")?.split(',').map(str::trim) {
                    clear.push(ItemField::from_option(name).filter(|f| f.is_optional()).ok_or_else(|| {
                        let known = ItemField::ALL.into_iter().filter(|f| f.is_optional()).map(ItemField::option);
                        format!("Cannot clear '{name}'. --clear takes: {}", known.collect::<Vec<_>>().join(", "))
                    })?);
                }
                Ok(true)
            })?;
            if let Some((field, _)) = fields.set.iter().find(|(_, value)| value.trim().is_empty()) {
                let name = field.option();
                let remove = if field.is_optional() { format!(" To remove it, use --clear {name}.") } else { String::new() };
                return Err(format!("--{name} is empty.{remove}"));
            }
            if let Some(field) = fields.names().find(|f| clear.contains(f)) {
                return Err(format!("'{}' is both set and cleared.", field.option()));
            }
            if fields.names().next().is_none() && clear.is_empty() {
                return Err(usage("item edit"));
            }
            Ok(CliCommand::ItemEdit { item, vault, fields, clear })
        }
        "archive" | "delete" | "rm" | "restore" => {
            let (name, op) = match sub {
                "archive" => ("item archive", "archive_item"),
                "restore" => ("item restore", "restore_item"),
                _ => ("item delete", "delete_item"),
            };
            let (item, vault) = parse_target(name, rest, |_, _| Ok(false))?;
            Ok(CliCommand::ItemMove { op, item, vault })
        }
        _ => Err("Usage: kfold item <list|get|create|edit|archive|delete|restore> ...".to_string()),
    }
}

impl ItemFields {
    pub fn names(&self) -> impl Iterator<Item = ItemField> {
        self.set.iter().map(|(field, _)| *field).chain(self.stdin)
    }

    /// Takes the option at `i` if it names a field.
    fn take(&mut self, args: &[String], i: &mut usize) -> Result<bool, String> {
        let flag = args.get(*i).map(String::as_str).unwrap_or("");
        let name = flag.strip_prefix("--").unwrap_or("");
        if let Some(field) = name.strip_suffix("-stdin").and_then(ItemField::from_option)
            && field.is_secret()
        {
            if self.stdin.replace(field).is_some_and(|other| other != field) {
                return Err("Cannot combine --password-stdin and --notes-stdin.".to_string());
            }
            *i += 1;
            return Ok(true);
        }
        let Some(field) = ItemField::from_option(name) else {
            return Ok(false);
        };
        if field.is_secret() {
            return Err(format!(
                "Refusing plaintext {flag} CLI flag (leaks into ps/history). Pipe secret via stdin with {flag}-stdin."
            ));
        }
        let value = next_val(args, i, flag)?;
        if field != ItemField::Domains {
            self.set.retain(|(other, _)| *other != field);
        }
        self.set.push((field, value));
        Ok(true)
    }
}

/// Reads `<item> [--vault V]`. `take` sees every argument first and says whether it took it.
fn parse_target(
    command: &str,
    args: &[String],
    mut take: impl FnMut(&[String], &mut usize) -> Result<bool, String>,
) -> Result<(String, Option<String>), String> {
    let mut item = None;
    let mut vault = None;
    let mut i = 0;
    while i < args.len() {
        if take(args, &mut i)? {
            continue;
        }
        match args.get(i).map(String::as_str).unwrap_or("") {
            "--vault" | "-v" => vault = Some(next_val(args, &mut i, "--vault")?),
            other if !other.starts_with('-') && item.is_none() => {
                item = Some(other.to_string());
                i += 1;
            }
            other => return Err(format!("Unknown argument for 'kfold {command}': {other}")),
        }
    }
    Ok((item.ok_or_else(|| usage(command))?, vault))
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
    let (item, vault) = parse_target("totp", args, |_, _| Ok(false))?;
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
            other if is_help(other) => return Ok(CliCommand::Help(help_text(&["run".to_string()])?)),
            other if !other.starts_with('-') => {
                break;
            }
            other => return Err(format!("Unknown flag for 'kfold run': {other}")),
        }
    }
    let Some(program) = args.get(i).cloned() else {
        return Err(usage("run"));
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
        return Err("--allow must include at least one capability (list, run, read, inject, totp, write)".to_string());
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
    // The next option is not a value: `--username --password-stdin` leaves the user name out.
    let Some(val) = args.get(*idx + 1).filter(|v| !v.starts_with("--")) else {
        return Err(format!("Missing value for {flag}"));
    };
    *idx += 2;
    Ok(val.clone())
}

struct Topic {
    command: &'static str,
    args: &'static str,
    about: &'static str,
    /// Only `kfold <command> --help` shows these.
    details: &'static [&'static str],
}

const FIELD_OPTIONS: &str = "FIELDS:
  --title T                Name of the item
  --domain D               Website, repeat the option for several (login, api)
  --username U             User name or access key ID (login, api, server, db)
  --password-stdin         Password or secret key (login, api, server, db)
  --notes-stdin            Notes, or the text of a secure note
  --env-prefix P           Prefix of the variables that 'kfold run --item' sets (api)
  --provider P             Service the key belongs to (api)
  --api-endpoint E         Address or region of the API (api)
  --host H                 Host name or IP address, optionally with a port (server, db)
  --port N                 Port (server, db)
  --db-engine E            Such as PostgreSQL or MySQL (db)
  --database D             Database name (db)
";

const STDIN_ONLY: &str = "
One password or note is read from standard input, never from the command line:
other programs and the shell history can see what is typed there.
";

const TOPICS: &[Topic] = &[
    Topic {
        command: "status",
        args: "",
        about: "Show desktop host, unlock state, identity, and allowed vaults",
        details: &[],
    },
    Topic {
        command: "vault list",
        args: "",
        about: "List vaults accessible to CLI",
        details: &[],
    },
    Topic {
        command: "item list",
        args: "[--vault V] [--kind K] [--query Q] [--archived | --deleted]",
        about: "List items (metadata only, never exposes secrets)",
        details: &["  --vault V                Only this vault, by name or ID
  --kind K                 Only this kind: login, api, server, db or note
  --query Q                Only items whose name, website, user name or address contains Q
  --archived               Archived items instead of the ones in use
  --deleted                Recently deleted items and the days left to restore them
"],
    },
    Topic {
        command: "item get",
        args: "<item> [--vault V] [--reveal]",
        about: "Show item fields & kfold:// references (secrets and notes redacted unless --reveal)",
        details: &[],
    },
    Topic {
        command: "item create",
        args: "--title T [--vault V] [--kind api|login|server|db|note] [FIELDS]",
        about: "Create a new encrypted item via host approval",
        details: &[FIELD_OPTIONS, STDIN_ONLY],
    },
    Topic {
        command: "item edit",
        args: "<item> [--vault V] [FIELDS] [--clear FIELD,...]",
        about: "Change the named fields of an item after host approval, keep all others",
        details: &[
            FIELD_OPTIONS,
            "  --clear FIELD,...        Empty these fields, named as above: --clear notes,port

The websites given replace all websites of the item.
",
            STDIN_ONLY,
        ],
    },
    Topic {
        command: "item archive",
        args: "<item> [--vault V]",
        about: "Hide an item from lists and autofill after host approval",
        details: &[],
    },
    Topic {
        command: "item delete",
        args: "<item> [--vault V]",
        about: "Move an item to Recently Deleted after host approval",
        details: &["The item can be restored for 30 days. Deleting it for good is only possible in
the Keyfold app.
"],
    },
    Topic {
        command: "item restore",
        args: "<item> [--vault V]",
        about: "Bring back an archived or recently deleted item after host approval",
        details: &[],
    },
    Topic {
        command: "read",
        args: "kfold://<vault>/<item>/[section/]<field>",
        about: "Read a single secret field (subject to host approval)",
        details: &[],
    },
    Topic {
        command: "totp",
        args: "<item> [--vault V]",
        about: "Compute live 6-digit TOTP code without exposing seed",
        details: &[],
    },
    Topic {
        command: "run",
        args: "[--env-file F]... [--item V/I]... [--no-masking] -- <cmd> [args...]",
        about: "Inject kfold:// secrets into child env with live stdout/stderr masking",
        details: &["  --env-file F             Read NAME=kfold://... lines from a file
  --item V/I               Set the variables of an item, such as DATABASE_URL
  --vault V                Vault for items named without one
  --no-masking             Leave secrets readable in the output of the command
  --pass-session           Hand KEYFOLD_SESSION on to the command
"],
    },
    Topic {
        command: "inject",
        args: "[-i FILE] [-o FILE] [-f]",
        about: "Render {{ kfold://... }} template (output file written 0600)",
        details: &[],
    },
    Topic {
        command: "auth",
        args: "[--name N] [--vault V] [--item I] [--allow list,run] [--allow-cmd CMD] [--ttl 30m]",
        about: "Mint a scoped in-memory Agent lease (use: eval $(kfold auth ...))",
        details: &["  --allow A,...            What the lease may do: list, run, read, inject, totp, write.
                           Every change still needs approval in the Keyfold app.
  --allow-cmd CMD,...      The only programs that 'kfold run' may start
  --ttl T                  Lifetime from 1m to 24h
  --raw                    Print the token instead of an export line
"],
    },
    Topic {
        command: "session list",
        args: "",
        about: "List active Agent leases",
        details: &[],
    },
    Topic {
        command: "session revoke",
        args: "<ID | --all>",
        about: "Revoke active Agent leases",
        details: &[],
    },
    Topic {
        command: "password generate",
        args: "[--length N] [--no-symbols] [--passphrase] [--words N]",
        about: "Generate a strong password or passphrase",
        details: &[],
    },
    Topic {
        command: "lock",
        args: "",
        about: "Immediately lock Keyfold desktop vault and wipe active sessions",
        details: &[],
    },
];

const GLOBAL_OPTIONS: &str = "GLOBAL OPTIONS:
  --json / --format json   Emit machine-readable JSON output (recommended for agents)
  --session <token>        Use a scoped Agent lease token (or set KEYFOLD_SESSION)
  --endpoint <path>        Override local IPC socket / named pipe (or set KEYFOLD_CLI_IPC)
  --app <path>             Override Keyfold.app path on macOS (or set KEYFOLD_APP)
  -q, --quiet              Suppress waiting-for-approval status line on stderr
  -h, --help               Show this help, or the help of a command that comes before it
  -V, --version            Show CLI version
";

impl Topic {
    fn synopsis(&self) -> String {
        format!("kfold {} {}", self.command, self.args).trim_end().to_string()
    }
}

fn is_help(arg: &str) -> bool {
    matches!(arg, "-h" | "--help")
}

fn usage(command: &str) -> String {
    let synopsis = TOPICS.iter().find(|t| t.command == command).map(Topic::synopsis).unwrap_or_default();
    format!("Usage: {synopsis}\nRun 'kfold {command} --help' for details.")
}

/// Other ways to write a command.
const ALIASES: &[(&str, &str)] = &[
    ("whoami", "status"),
    ("vault ls", "vault list"),
    ("item ls", "item list"),
    ("item rm", "item delete"),
    ("session ls", "session list"),
    ("session rm", "session revoke"),
    ("session create", "auth"),
    ("password gen", "password generate"),
    // The help for all commands has these among the global options.
    ("help", ""),
    ("version", ""),
];

/// Whether `text` begins with the words of `start`.
fn begins_with(text: &str, start: &str) -> bool {
    start.is_empty() || text.strip_prefix(start).is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
}

/// Help for the command at the start of `words`, or for all commands.
pub fn help_text(words: &[String]) -> Result<String, String> {
    let words: Vec<&str> = words.iter().map(String::as_str).take_while(|w| !w.starts_with('-')).collect();
    let typed = words.join(" ");
    let wanted = ALIASES.iter().find(|(alias, _)| begins_with(&typed, alias)).map_or(typed.as_str(), |(_, command)| command);
    let topics: Vec<&Topic> =
        TOPICS.iter().filter(|t| begins_with(t.command, wanted) || begins_with(wanted, t.command)).collect();
    if let [topic] = topics.as_slice() {
        let details = topic.details.concat();
        let gap = if details.is_empty() { "" } else { "\n" };
        return Ok(format!("{}\n\n  {}\n{gap}{details}", topic.about, topic.synopsis()));
    }
    if topics.is_empty() {
        return Err(format!("Unknown command '{typed}'. Run 'kfold --help' for usage."));
    }
    let list: String = topics.iter().map(|t| format!("  {}\n      {}\n", t.synopsis(), t.about)).collect();
    if !wanted.is_empty() {
        return Ok(list);
    }
    Ok(format!(
        "Keyfold CLI (kfold) \u{2014} Agent-safe local host client over KFCLI1 encrypted IPC

USAGE:
  kfold [GLOBAL OPTIONS] <COMMAND> [ARGS...]

COMMANDS:
{list}
Run 'kfold <command> --help' for the options of a command.

{GLOBAL_OPTIONS}"
    ))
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

    fn command(line: &str) -> Result<CliCommand, String> {
        let args: Vec<String> = line.split(' ').map(String::from).collect();
        parse_args(&args).map(|parsed| parsed.command)
    }

    fn help(line: &str) -> String {
        match command(line) {
            Ok(CliCommand::Help(text)) => text,
            other => format!("no help: {other:?}"),
        }
    }

    #[test]
    fn every_item_field_can_be_set_and_cleared_and_is_documented() {
        for field in ItemField::ALL {
            let name = field.option();
            let option = if field.is_secret() { format!("--{name}-stdin") } else { format!("--{name} value") };
            let edited = command(&format!("item edit X {option}"));
            assert!(
                matches!(&edited, Ok(CliCommand::ItemEdit { item, fields, clear, .. })
                    if item == "X" && fields.names().eq([field]) && clear.is_empty()),
                "{name}: {edited:?}"
            );
            let cleared = command(&format!("item edit X --clear {name}"));
            let accepted = matches!(&cleared, Ok(CliCommand::ItemEdit { fields, clear, .. })
                if fields.names().next().is_none() && *clear == [field]);
            // Every kind that has a title or a host needs it.
            assert_eq!(accepted, !matches!(field, ItemField::Title | ItemField::Host), "{name}: {cleared:?}");
            let flag = option.split(' ').next().unwrap_or_default();
            for page in ["item create --help", "item edit --help"] {
                assert!(help(page).contains(&format!("  {flag} ")), "{page} lacks {flag}");
            }
        }
    }

    #[test]
    fn item_options_that_would_be_lost_or_leaked_are_refused() {
        for line in [
            "item edit", "item edit X", "item edit --title T", "item edit X Y --title T", "item edit X --title",
            "item edit X --username --password-stdin", "item edit X --password hunter2", "item edit X --notes hunter2",
            "item edit X --password-stdin --notes-stdin", "item edit X --clear", "item edit X --clear colour",
            "item edit X --username u --clear username", "item edit X --kind login", "item delete", "item delete X Y",
            "item archive X --title T", "item list --archived --deleted", "item create --username u",
            "item create --title T --password hunter2", "item create --title T --kind login --host h",
            "item create --title T --kind note --password-stdin",
            "item create --title T --kind db --host postgresql://u:p@h", "item create --title T --api-endpoint https://u:p@h",
        ] {
            let error = command(line).err().unwrap_or_default();
            assert!(!error.is_empty() && !error.contains("hunter2"), "{line}: {error}");
        }
        for (flag, hint) in [("--username", " To remove it, use --clear username."), ("--title", "")] {
            let blank = parse_args(&vec_s(&["item", "edit", "X", flag, " "]));
            assert_eq!(blank.err(), Some(format!("{flag} is empty.{hint}")));
        }
    }

    #[test]
    fn items_are_listed_by_state_and_moved_between_states() {
        for (line, wanted) in [("item list", None), ("item ls --archived q", Some("archived")), ("item list --deleted", Some("deleted"))] {
            assert!(matches!(command(line), Ok(CliCommand::ItemList { state, .. }) if state == wanted), "{line}");
        }
        for (line, wanted) in [
            ("item archive X --vault V", "archive_item"),
            ("item delete --vault V X", "delete_item"),
            ("item rm X -v V", "delete_item"),
            ("item restore X --vault V", "restore_item"),
        ] {
            assert!(
                matches!(command(line), Ok(CliCommand::ItemMove { op, item, vault: Some(vault) })
                    if op == wanted && item == "X" && vault == "V"),
                "{line}"
            );
        }
    }

    #[test]
    fn every_command_and_alias_has_help() {
        let all = help("--help");
        for topic in TOPICS {
            assert!(help(&format!("{} --help", topic.command)).contains(&topic.synopsis()), "{}", topic.command);
            assert!(help(&format!("help {}", topic.command)).contains(topic.about), "{}", topic.command);
            assert!(all.contains(&topic.synopsis()), "{}", topic.command);
        }
        for (alias, target) in ALIASES {
            assert_eq!(help(&format!("{alias} -h")), help(&format!("{target} -h")), "{alias}");
        }
        assert_eq!(help("item edit GitHub --help"), help("item edit --help"));
        assert!(help("item --help").contains("kfold item restore"));
        for line in ["version --help", "help version", "help help", "help"] {
            assert_eq!(help(line), all, "{line}");
        }
        assert!(command("help nothing").is_err());
        // After its name, the program that `run` starts gets its own options.
        for line in ["run pytest --help", "run -- pytest --help"] {
            assert!(matches!(command(line), Ok(CliCommand::Run(run)) if run.args == ["--help"]), "{line}");
        }
    }

    #[test]
    fn parses_duration_bounds() {
        assert_eq!(parse_duration_secs("30m"), Ok(1800));
        assert_eq!(parse_duration_secs("2h"), Ok(7200));
        assert!(parse_duration_secs("10s").is_err());
        assert!(parse_duration_secs("48h").is_err());
    }
}
