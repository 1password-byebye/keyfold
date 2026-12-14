use std::env;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use keyfold_syncd::{DEFAULT_SPACE_QUOTA_BYTES, SyncdConfig, SyncdServer};

fn main() {
    let bind = env::var("KEYFOLD_BIND").unwrap_or_else(|_| "127.0.0.1:8443".to_string());
    let data_dir = env::var("KEYFOLD_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./keyfold-syncd-data"));
    let token = env::var("KEYFOLD_AUTH_TOKEN").unwrap_or_else(|_| {
        eprintln!("WARNING: KEYFOLD_AUTH_TOKEN not set; using local dev token.");
        "keyfold-dev-token".to_string()
    });
    let quota = env::var("KEYFOLD_MAX_SPACE_BYTES")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_SPACE_QUOTA_BYTES);

    let mut cfg = SyncdConfig::with_bearer_token(data_dir.clone(), &token);
    cfg.max_space_bytes = quota;

    match SyncdServer::start(&bind, cfg) {
        Ok(server) => {
            println!("Keyfold Syncd listening on {}", server.base_url());
            println!("Data directory: {}", data_dir.display());
            println!("Mode: blind append-only ciphertext relay (Protocol v0)");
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
