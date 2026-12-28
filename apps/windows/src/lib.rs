//! Keyfold for Windows — Local-first post-quantum password manager library & desktop shell.

mod browser_access;
pub mod chrome_bridge;
pub mod cli_access;
pub mod cli_bridge;
pub mod desktop_server;
mod extension;
#[cfg(windows)]
pub use extension::prepare_browser_connections;
mod https;
pub mod lan_peer;
pub mod migration_bridge;
pub mod models;
pub mod pairing;
pub mod platform_win;
mod device_unlock;
pub mod qr_decode;
mod shortcuts;
pub mod storage;
pub mod sync;
pub mod synology;
pub mod update;
pub mod vault;
