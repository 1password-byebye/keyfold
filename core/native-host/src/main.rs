use std::env;
use std::io;
use std::path::PathBuf;

use keyfold_native_host::NativeHostServer;

fn default_vault_dir() -> PathBuf {
    if let Ok(explicit) = env::var("KEYFOLD_VAULT_DIR")
        && !explicit.trim().is_empty()
    {
        return PathBuf::from(explicit);
    }
    if let Ok(home) = env::var("HOME") {
        #[cfg(target_os = "macos")]
        {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("Keyfold");
        }
        #[cfg(not(target_os = "macos"))]
        {
            return PathBuf::from(home).join(".local").join("share").join("keyfold");
        }
    }
    PathBuf::from("./keyfold-vault")
}

fn main() {
    let vault_dir = default_vault_dir();
    let mut host = NativeHostServer::new(vault_dir);
    let stdin = io::stdin();
    let stdout = io::stdout();
    if let Err(err) = host.run_stdio_loop(stdin.lock(), stdout.lock()) {
        eprintln!("keyfold-native-host terminated: {err}");
        std::process::exit(1);
    }
}
