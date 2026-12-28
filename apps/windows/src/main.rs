use std::env;
use std::thread;
use std::time::Duration;

use keyfold_windows::chrome_bridge::start_chrome_bridge_server;
use keyfold_windows::cli_bridge::start_cli_bridge_server;
use keyfold_windows::desktop_server::start_ui_server;
use keyfold_windows::platform_win;
use keyfold_windows::update;
use keyfold_windows::vault::VaultController;

fn main() {
    let args: Vec<String> = env::args().collect();
    let headless = args.iter().any(|a| a == "--headless" || a == "--no-open");

    update::finish_update();
    let vault_dir = platform_win::default_vault_dir();
    update::refresh_installed_parts(&vault_dir);
    let vault = match VaultController::open(vault_dir.clone(), None, None) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Keyfold for Windows 初始化失败：{e}");
            std::process::exit(1);
        }
    };

    // 1. Start LAN direct KFS1 peer listener for cross-device sync (Windows <-> macOS/iOS/Android).
    let lan_port = match vault.start_lan_server(0) {
        Ok(p) => Some(p),
        Err(e) => {
            eprintln!("警告：局域网直连监听未启动 ({e})");
            None
        }
    };

    // 2. Start per-user Windows Named Pipe / Unix Socket KFNM1 encrypted bridge for Chrome/Edge/Brave.
    let _chrome_bridge = match start_chrome_bridge_server(vault.clone()) {
        Ok(handle) => {
            eprintln!("✓ Chrome 加密桥接管道已就绪: {}", handle.endpoint);
            Some(handle)
        }
        Err(e) => {
            eprintln!("警告：Chrome 桌面加密桥接管道启动失败 ({e})");
            None
        }
    };

    // 2b. Start isolated KFCLI1 encrypted IPC bridge for `kfold` CLI & AI Agents (opt-in disabled by default).
    let _cli_bridge = match start_cli_bridge_server(vault.clone()) {
        Ok(handle) => {
            eprintln!("✓ kfold CLI 加密桥接管道已就绪: {}", handle.endpoint);
            Some(handle)
        }
        Err(e) => {
            eprintln!("警告：kfold CLI 加密桥接管道启动失败 ({e})");
            None
        }
    };

    #[cfg(windows)]
    if !headless && _chrome_bridge.is_some()
        && let Err(err) = keyfold_windows::prepare_browser_connections(&vault_dir)
    {
        eprintln!("无法自动配置浏览器连接：{err}");
    }

    // 3. Start hardened local Indigo 21 Desktop UI host (ephemeral 127.0.0.1 + one-time 256-bit capability token).
    let ui_server = match start_ui_server(vault.clone(), !headless) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("桌面界面服务启动失败：{e}");
            std::process::exit(1);
        }
    };

    eprintln!("Keyfold for Windows 已启动");
    eprintln!("  Vault 目录 : {}", vault_dir.display());
    if let Some(p) = lan_port {
        eprintln!("  LAN KFS1   : 0.0.0.0:{p}");
    }
    eprintln!("  桌面窗口   : {}", ui_server.bootstrap_url);

    if !headless {
        platform_win::launch_desktop_window(&ui_server.bootstrap_url);
    }

    loop {
        thread::sleep(Duration::from_secs(60));
    }
}
