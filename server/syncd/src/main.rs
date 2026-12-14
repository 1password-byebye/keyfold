use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use keyfold_syncd::security::{enforce_private_dir_mode, enforce_private_file_mode, random_hex};
use keyfold_syncd::{DEFAULT_SPACE_QUOTA_BYTES, SyncdConfig, SyncdServer};

fn load_or_generate_admin_secret(data_dir: &Path) -> Option<String> {
    if let Ok(raw) = env::var("KEYFOLD_ADMIN_SECRET") {
        let trimmed = raw.trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    let secret_path = env::var("KEYFOLD_ADMIN_SECRET_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| data_dir.join("admin.secret"));

    if let Ok(existing) = fs::read_to_string(&secret_path) {
        let trimmed = existing.trim().to_string();
        if !trimmed.is_empty() {
            enforce_private_file_mode(&secret_path);
            return Some(trimmed);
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
            return Some(generated);
        }
    }
    None
}

fn main() {
    let bind = env::var("KEYFOLD_BIND").unwrap_or_else(|_| "127.0.0.1:8443".to_string());
    let admin_bind = env::var("KEYFOLD_ADMIN_BIND")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let data_dir = env::var("KEYFOLD_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./keyfold-syncd-data"));
    let bootstrap_token = env::var("KEYFOLD_AUTH_TOKEN").unwrap_or_default();
    let admin_loopback_only = env::var("KEYFOLD_ADMIN_LOOPBACK_ONLY")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let quota = env::var("KEYFOLD_MAX_SPACE_BYTES")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_SPACE_QUOTA_BYTES);

    let _ = fs::create_dir_all(&data_dir);
    enforce_private_dir_mode(&data_dir);

    let mut cfg = SyncdConfig::with_bearer_token(data_dir.clone(), &bootstrap_token);
    cfg.max_space_bytes = quota;
    cfg.admin_loopback_only = admin_loopback_only;
    if let Some(admin_secret) = load_or_generate_admin_secret(&data_dir) {
        cfg = cfg.with_admin_secret(&admin_secret);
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
