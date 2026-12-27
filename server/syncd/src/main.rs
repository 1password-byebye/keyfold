use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use keyfold_syncd::nas_backup::Plan;
use keyfold_syncd::security::{enforce_private_dir_mode, enforce_private_file_mode, random_hex};
use keyfold_syncd::settings::{is_valid_public_url, parse_trusted_proxies, read_env_file};
use keyfold_syncd::{DEFAULT_SPACE_QUOTA_BYTES, SyncdConfig, SyncdServer};

fn run_healthcheck(bind: &str) -> bool {
    let target = if let Some(port) = bind.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{port}")
    } else if let Some(port) = bind.strip_prefix("[::]:") {
        format!("[::1]:{port}")
    } else {
        bind.to_string()
    };
    let Ok(mut stream) = TcpStream::connect(&target) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    if stream
        .write_all(b"GET /v0/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut buf = [0u8; 512];
    let Ok(n) = stream.read(&mut buf) else {
        return false;
    };
    let head = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
    head.starts_with("HTTP/1.1 200") && head.contains(r#""status":"ok""#)
}

fn path_var(key: &str) -> Option<PathBuf> {
    env::var_os(key).filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// Returns the secret and, unless the environment provides it, the file that keeps it.
fn load_or_generate_admin_secret(data_dir: &Path) -> Option<(String, Option<PathBuf>)> {
    if let Ok(raw) = env::var("KEYFOLD_ADMIN_SECRET") {
        let trimmed = raw.trim().to_string();
        if !trimmed.is_empty() {
            return Some((trimmed, None));
        }
    }
    let secret_path = env::var("KEYFOLD_ADMIN_SECRET_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| data_dir.join("admin.secret"));

    if let Ok(existing) = fs::read_to_string(&secret_path) {
        let trimmed = existing.trim().to_string();
        if !trimmed.is_empty() {
            enforce_private_file_mode(&secret_path);
            return Some((trimmed, Some(secret_path)));
        }
    }

    if let Some(parent) = secret_path.parent() {
        let _ = fs::create_dir_all(parent);
        enforce_private_dir_mode(parent);
    }
    if let Ok(hex) = random_hex::<32>() {
        let generated = format!("kfa_{hex}");
        if fs::write(&secret_path, format!("{generated}\n")).is_ok() {
            enforce_private_file_mode(&secret_path);
            println!(
                "Generated 256-bit Admin Console secret at {} (chmod 0600; never logged).",
                secret_path.display()
            );
            return Some((generated, Some(secret_path)));
        }
    }
    None
}

fn main() {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    if let Some(flag) = args.first()
        && (flag == "--export-backup" || flag == "--restore-backup")
    {
        let [_, from, to] = args.as_slice() else {
            eprintln!("Usage: keyfold-syncd --export-backup OFFLINE_DIR NEW.tar | --restore-backup BACKUP.tar NEW_DIR");
            std::process::exit(2);
        };
        let action = if flag == "--export-backup" {
            keyfold_syncd::archive::export_offline
        } else {
            keyfold_syncd::archive::restore_offline
        };
        if let Err(err) = action(Path::new(from), Path::new(to)) {
            eprintln!("Backup operation failed ({})", err.kind());
            std::process::exit(1);
        }
        println!("Ciphertext inventory verified. Check freshness and decrypt on a trusted device.");
        return;
    }
    let bind = env::var("KEYFOLD_BIND").unwrap_or_else(|_| "127.0.0.1:8443".to_string());
    if env::args().any(|a| a == "--healthcheck") {
        if run_healthcheck(&bind) {
            std::process::exit(0);
        } else {
            std::process::exit(1);
        }
    }
    let admin_bind = env::var("KEYFOLD_ADMIN_BIND")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let data_dir = env::var("KEYFOLD_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./keyfold-syncd-data"));
    // A container cannot change its own environment, so the console keeps its settings in a file
    // that takes precedence. DSM's start script loads `KEYFOLD_ENV_FILE` itself.
    let settings_file = path_var("KEYFOLD_SETTINGS_FILE");
    let saved = settings_file.as_deref().map(read_env_file).unwrap_or_default();
    let setting = |key: &str| saved.get(key).cloned().or_else(|| env::var(key).ok());
    let bootstrap_token = env::var("KEYFOLD_AUTH_TOKEN").unwrap_or_default();
    let admin_loopback_only = env::var("KEYFOLD_ADMIN_LOOPBACK_ONLY")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let quota = setting("KEYFOLD_MAX_SPACE_BYTES")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_SPACE_QUOTA_BYTES);

    if let Err(err) = fs::create_dir_all(data_dir.join("spaces")) {
        eprintln!("Cannot write to the data directory {}: {err}", data_dir.display());
        std::process::exit(1);
    }
    enforce_private_dir_mode(&data_dir);

    let mut cfg = SyncdConfig::with_bearer_token(data_dir.clone(), &bootstrap_token);
    cfg.max_space_bytes = quota;
    cfg.admin_loopback_only = admin_loopback_only;
    cfg.fixed_address = settings_file.is_some();
    cfg.env_file = settings_file.or_else(|| path_var("KEYFOLD_ENV_FILE"));
    cfg.public_url = setting("KEYFOLD_PUBLIC_URL").filter(|u| is_valid_public_url(u)).unwrap_or_default();
    cfg.backup_folder = path_var("KEYFOLD_BACKUP_DIR");
    cfg.hook = path_var("KEYFOLD_HOOK");
    cfg.trusted_proxies = parse_trusted_proxies(
        &env::var("KEYFOLD_TRUSTED_PROXY").unwrap_or_default(),
        &fs::read_to_string("/proc/net/route").unwrap_or_default(),
    );
    let defaults = Plan::default();
    cfg.backup_plan = Plan::parse(
        &setting("KEYFOLD_BACKUP_EVERY_DAYS").unwrap_or_else(|| defaults.every_days.to_string()),
        &setting("KEYFOLD_BACKUP_KEEP").unwrap_or_else(|| defaults.keep.to_string()),
    )
    .unwrap_or(defaults);
    if let Some((admin_secret, file)) = load_or_generate_admin_secret(&data_dir) {
        cfg = cfg.with_admin_secret(&admin_secret);
        cfg.admin_secret_file = file;
    }

    match SyncdServer::start_with_optional_admin(&bind, admin_bind.as_deref(), cfg) {
        Ok(server) => {
            println!("Keyfold Syncd listening on {}", server.base_url());
            if let Some(adm) = server.admin_addr() {
                println!("Keyfold DSM Admin Console listening on http://{adm} (isolated plane)");
            }
            println!("Data directory: {}", data_dir.display());
            println!("Mode: blind append-only ciphertext sync center (Protocol v0, KFR1/KFW1 enforced)");
            loop {
                thread::sleep(Duration::from_secs(3600));
            }
        }
        Err(err) => {
            eprintln!("Failed to start keyfold-syncd on {bind}: {err}");
            std::process::exit(1);
        }
    }
}
