use std::io;

use keyfold_native_host::{NativeHostServer, default_vault_dir};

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
