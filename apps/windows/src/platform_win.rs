//! Windows-native OS security primitives with clean cross-platform fallbacks so the
//! entire Windows engine compiles and runs end-to-end tests on both Windows and macOS/Linux.
//!
//! Includes:
//! 1. Windows DPAPI Secret Key wrapping (`KFDP1`, via `keyfold_native_host::dpapi`)
//! 2. Windows Secure Clipboard (`ExcludeClipboardContentFromMonitorProcessing` +
//!    `CanIncludeInClipboardHistory = 0` + `CanUploadToCloudClipboard = 0` + 45s auto-clear)
//! 3. Windows HKCU Registry & Manifest registration for Chrome / Edge / Brave / Chromium
//!    Native Messaging (`app.keyfold.native_host`)

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::sync::atomic::{AtomicU32, Ordering};
#[cfg(windows)]
use std::time::Duration;

use keyfold_native_host::DEBUG_BUILD;
use zeroize::Zeroizing;

use crate::extension::Browser;
use crate::models::ChromeBrowserRegistration;

pub const NATIVE_HOST_NAME: &str =
    if DEBUG_BUILD { "app.keyfold.debug.native_host" } else { "app.keyfold.native_host" };
/// The hotkey thread finds its own window by this title.
pub const WINDOW_TITLE: &str =
    if DEBUG_BUILD { "Keyfold Debug for Windows" } else { "Keyfold for Windows" };
const BUNDLED_HOST: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/native-host.bin"));
const BUNDLED_CLI: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cli.bin"));

pub fn default_vault_dir() -> PathBuf {
    keyfold_native_host::default_vault_dir()
}

pub fn default_device_name() -> String {
    if let Ok(name) = env::var("COMPUTERNAME")
        && !name.trim().is_empty()
    {
        return format!("{} (Windows)", name.trim());
    }
    if let Ok(name) = env::var("HOSTNAME")
        && !name.trim().is_empty()
    {
        return name.trim().to_string();
    }
    "Windows PC".to_string()
}

pub fn platform_label() -> &'static str {
    #[cfg(windows)]
    {
        "windows"
    }
    #[cfg(target_os = "macos")]
    {
        "macos"
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        "linux"
    }
}

pub fn protect_secret_key(secret: &[u8; 32]) -> Result<Vec<u8>, String> {
    keyfold_native_host::dpapi::protect_secret_key(secret).map_err(String::from)
}

pub fn unprotect_secret_key(stored: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    keyfold_native_host::dpapi::unprotect_secret_key(stored).map_err(String::from)
}

/// Locates the `keyfold-native-host` executable next to `keyfold-windows.exe`, or in standard install paths.
pub fn resolve_native_host_binary(vault_dir: &Path) -> PathBuf {
    let exe_name = if cfg!(windows) {
        "keyfold-native-host.exe"
    } else {
        "keyfold-native-host"
    };

    if !BUNDLED_HOST.is_empty() {
        return vault_dir.join("native-host").join("bundled").join(exe_name);
    }
    if let Ok(current_exe) = env::current_exe()
        && let Some(dir) = current_exe.parent()
    {
        let sibling = dir.join(exe_name);
        if sibling.exists() {
            return sibling;
        }
    }

    let managed = vault_dir.join("native-host").join(exe_name);
    if managed.exists() {
        return managed;
    }

    #[cfg(windows)]
    {
        managed
    }
    #[cfg(not(windows))]
    {
        if let Ok(home) = env::var("HOME") {
            let local_bin = PathBuf::from(home).join(".local").join("bin").join(exe_name);
            if local_bin.exists() {
                return local_bin;
            }
        }
        managed
    }
}

/// Reusing the same bytes on startup and during manual setup
/// avoids replacing a helper that another browser currently has open.
pub(crate) fn prepare_native_host(vault_dir: &Path) -> Result<PathBuf, String> {
    let path = resolve_native_host_binary(vault_dir);
    if !BUNDLED_HOST.is_empty() {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        crate::storage::replace_program(&path, BUNDLED_HOST)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
        }
    }
    if !path.is_file() {
        return Err("extension.missingHost".into());
    }
    Ok(path)
}

pub fn cli_install_dir(vault_dir: &Path) -> PathBuf {
    vault_dir.join("bin")
}

pub fn cli_binary_path(vault_dir: &Path) -> PathBuf {
    // Both builds may be on PATH, so a debug install must not answer to `kfold`.
    let name = if DEBUG_BUILD { "kfold-debug" } else { "kfold" };
    cli_install_dir(vault_dir).join(format!("{name}{}", env::consts::EXE_SUFFIX))
}

fn find_sibling_cli_binary() -> Option<PathBuf> {
    let exe_name = if cfg!(windows) { "kfold.exe" } else { "kfold" };
    if let Ok(current_exe) = env::current_exe()
        && let Some(dir) = current_exe.parent()
    {
        let sibling = dir.join(exe_name);
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    None
}

pub fn inspect_cli_install(vault_dir: &Path) -> serde_json::Value {
    let installed_path = cli_binary_path(vault_dir);
    let installed = installed_path.is_file();
    let bundled_available = !BUNDLED_CLI.is_empty() || find_sibling_cli_binary().is_some();
    let dir_str = cli_install_dir(vault_dir).to_string_lossy().to_string();
    let in_path = is_dir_in_user_path(&dir_str);
    serde_json::json!({
        "bundledAvailable": bundled_available,
        "installed": installed,
        "installedPath": installed_path.to_string_lossy(),
        "installDir": dir_str,
        "inPath": in_path,
    })
}

/// Installs the bundled `kfold` CLI into `<vault_dir>/bin/kfold[.exe]` and (on Windows)
/// adds that directory to the current user's `HKCU\Environment\Path` without admin rights.
pub fn install_cli_binary(vault_dir: &Path) -> Result<serde_json::Value, String> {
    let target = cli_binary_path(vault_dir);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("无法创建 CLI 目录：{e}"))?;
    }

    if !BUNDLED_CLI.is_empty() {
        crate::storage::replace_program(&target, BUNDLED_CLI)?;
    } else if let Some(sibling) = find_sibling_cli_binary() {
        let bytes = fs::read(&sibling).map_err(|e| format!("读取随附 kfold 失败：{e}"))?;
        crate::storage::replace_program(&target, &bytes)?;
    } else {
        return Err("当前开发构建未内嵌 kfold，请使用 build-windows.ps1 打包或先编译 core/cli".into());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("设置 kfold 执行权限失败：{e}"))?;
    }

    #[cfg(windows)]
    {
        let dir = cli_install_dir(vault_dir);
        let dir_str = dir.to_string_lossy().to_string();
        add_dir_to_windows_user_path(&dir_str)?;
    }

    Ok(inspect_cli_install(vault_dir))
}

/// Brings a `kfold` that was installed from an earlier version up to the one in this program.
pub(crate) fn refresh_cli_binary(vault_dir: &Path) -> Result<(), String> {
    if !BUNDLED_CLI.is_empty() && cli_binary_path(vault_dir).is_file() {
        install_cli_binary(vault_dir)?;
    }
    Ok(())
}

fn is_dir_in_user_path(dir: &str) -> bool {
    #[cfg(windows)]
    {
        if let Ok(env_key) = windows_registry::CURRENT_USER.open("Environment")
            && let Ok(current) = env_key.get_string("Path")
        {
            return current
                .split(';')
                .any(|p| p.trim().eq_ignore_ascii_case(dir));
        }
    }
    env::var_os("PATH")
        .map(|p| env::split_paths(&p).any(|entry| entry.to_string_lossy().eq_ignore_ascii_case(dir)))
        .unwrap_or(false)
}

#[cfg(windows)]
fn add_dir_to_windows_user_path(dir: &str) -> Result<(), String> {
    let env_key = windows_registry::CURRENT_USER
        .create("Environment")
        .map_err(|e| format!("无法打开用户环境变量注册表：{e}"))?;
    let current = env_key.get_string("Path").unwrap_or_default();
    if current
        .split(';')
        .any(|p| p.trim().eq_ignore_ascii_case(dir))
    {
        return Ok(());
    }
    let updated = if current.trim().is_empty() {
        dir.to_string()
    } else if current.ends_with(';') {
        format!("{current}{dir}")
    } else {
        format!("{current};{dir}")
    };
    env_key
        .set_expand_string("Path", &updated)
        .or_else(|_| env_key.set_string("Path", &updated))
        .map_err(|e| format!("更新用户 PATH 失败：{e}"))?;
    Ok(())
}

pub fn native_host_manifest_path(vault_dir: &Path) -> PathBuf {
    vault_dir
        .join("native-host")
        .join(format!("{NATIVE_HOST_NAME}.json"))
}

// A store may assign a different ID per browser. Keep each approval scoped
// to the selected browser and leave other browsers' registrations intact.
#[cfg(windows)]
fn browser_manifest_path(vault_dir: &Path, browser: Browser) -> PathBuf {
    vault_dir.join("native-host").join(browser.name()).join(format!("{NATIVE_HOST_NAME}.json"))
}

/// Leave a working, manually selected host (including custom builds) alone.
#[cfg(windows)]
pub(crate) fn has_custom_host(root: &Path, browser: Browser) -> bool {
    win_host_keys()
        .find(|(name, _)| *name == browser.name())
        .and_then(|(_, key)| windows_registry::CURRENT_USER.open(key).ok())
        .and_then(|entry| entry.get_string("").ok())
        .is_some_and(|value| {
            let path = Path::new(&value);
            path != browser_manifest_path(root, browser) && path.is_file()
        })
}

pub(crate) fn register_browser_host(
    vault_dir: &Path,
    browser: Browser,
    binary: &Path,
    extension_id: &str,
) -> Result<(), String> {
    let manifest = build_native_host_manifest(binary, extension_id)?;
    #[cfg(windows)]
    let path = browser_manifest_path(vault_dir, browser);
    #[cfg(not(windows))]
    let path = {
        let _ = vault_dir;
        unix_browser_manifest_targets().into_iter()
            .find(|(name, _)| *name == browser.name())
            .map(|(_, path)| path)
            .ok_or("extension.registerFailed")?
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    if fs::read(&path).as_deref().ok() != Some(manifest.as_bytes()) {
        crate::storage::atomic_write(&path, manifest.as_bytes())?;
    }
    #[cfg(windows)]
    {
        let (_, key) = win_host_keys()
            .find(|(name, _)| *name == browser.name())
            .ok_or("extension.registerFailed")?;
        if windows_registry::CURRENT_USER.open(&key)
            .and_then(|entry| entry.get_string(""))
            .is_ok_and(|value| Path::new(&value) == path)
        {
            return Ok(());
        }
        windows_registry::CURRENT_USER.create(&key)
            .and_then(|entry| entry.set_string("", path.to_string_lossy().as_ref()))
            .map_err(|_| "extension.registerFailed")?;
    }
    Ok(())
}

pub fn is_valid_chrome_extension_id(ext_id: &str) -> bool {
    let trimmed = ext_id.trim();
    trimmed.len() == 32 && trimmed.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

/// Builds the official Chrome/Edge/Brave Native Messaging Host JSON manifest.
pub fn build_native_host_manifest(binary_path: &Path, extension_id: &str) -> Result<String, String> {
    let ext = extension_id.trim();
    if !is_valid_chrome_extension_id(ext) {
        return Err("Chrome 扩展 ID 无效（需为 32 位小写字母 a-p，可在 chrome://extensions 查看）".to_string());
    }
    let manifest = serde_json::json!({
        "name": NATIVE_HOST_NAME,
        "description": "Keyfold E2E Encrypted Native Messaging Host (ECDH P-256 + HKDF-SHA-256 + AES-256-GCM)",
        "path": binary_path.to_string_lossy(),
        "type": "stdio",
        "allowed_origins": [
            format!("chrome-extension://{ext}/")
        ]
    });
    serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())
}

/// Registers `app.keyfold.native_host` for Chrome, Edge, Brave, and Chromium.
/// - On Windows: writes `%LOCALAPPDATA%\Keyfold\native-host\app.keyfold.native_host.json`
///   and writes `HKCU\Software\...\NativeMessagingHosts\app.keyfold.native_host` registry keys.
/// - On macOS/Linux: writes manifests into each browser's `NativeMessagingHosts/` directory.
pub fn register_chrome_native_host(
    vault_dir: &Path,
    extension_id: &str,
    custom_binary: Option<&Path>,
) -> Result<Vec<ChromeBrowserRegistration>, String> {
    let binary = match custom_binary {
        Some(path) => path.to_owned(),
        None => prepare_native_host(vault_dir)?,
    };
    let manifest_json = build_native_host_manifest(&binary, extension_id)?;
    let manifest_path = native_host_manifest_path(vault_dir);
    if let Some(parent) = manifest_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("无法创建 native-host 目录：{e}"))?;
    }
    fs::write(&manifest_path, manifest_json.as_bytes())
        .map_err(|e| format!("写入 Native Host manifest 失败：{e}"))?;

    #[cfg(windows)]
    {
        win_register_hkcu_hosts(&manifest_path)
    }

    #[cfg(not(windows))]
    {
        unix_register_manifests(&manifest_json)
    }
}

pub fn unregister_chrome_native_host(vault_dir: &Path) -> Result<Vec<ChromeBrowserRegistration>, String> {
    #[cfg(windows)]
    crate::storage::atomic_write(&vault_dir.join("disable-browser-registration"), b"disabled")?;
    let manifest_path = native_host_manifest_path(vault_dir);
    let _ = fs::remove_file(&manifest_path);

    #[cfg(windows)]
    {
        for browser in Browser::ALL {
            let _ = fs::remove_file(browser_manifest_path(vault_dir, browser));
        }
        win_unregister_hkcu_hosts()
    }
    #[cfg(not(windows))]
    {
        unix_unregister_manifests()
    }
}

pub fn inspect_chrome_registrations(vault_dir: &Path) -> Vec<ChromeBrowserRegistration> {
    let _ = vault_dir;
    #[cfg(windows)]
    {
        win_inspect_hkcu_hosts()
    }
    #[cfg(not(windows))]
    {
        unix_inspect_manifests()
    }
}

#[cfg(windows)]
const WIN_BROWSER_KEYS: &[(&str, &str)] = &[
    ("Google Chrome", r"Software\Google\Chrome"),
    ("Microsoft Edge", r"Software\Microsoft\Edge"),
    ("Brave Browser", r"Software\BraveSoftware\Brave-Browser"),
    ("Chromium", r"Software\Chromium"),
];

/// Each browser's registry key for this build's Native Messaging host.
#[cfg(windows)]
fn win_host_keys() -> impl Iterator<Item = (&'static str, String)> {
    WIN_BROWSER_KEYS.iter()
        .map(|(browser, root)| (*browser, format!(r"{root}\NativeMessagingHosts\{NATIVE_HOST_NAME}")))
}

#[cfg(windows)]
fn win_register_hkcu_hosts(manifest_path: &Path) -> Result<Vec<ChromeBrowserRegistration>, String> {
    use windows_registry::CURRENT_USER;

    let manifest_str = manifest_path.to_string_lossy().to_string();
    let mut results = Vec::new();
    for (browser, subkey) in win_host_keys() {
        let ok = match CURRENT_USER.create(&subkey) {
            Ok(key) => key.set_string("", &manifest_str).is_ok(),
            Err(_) => false,
        };
        results.push(ChromeBrowserRegistration {
            browser: browser.to_string(),
            target_path: format!(r"HKCU\{subkey}"),
            installed: ok,
        });
    }
    Ok(results)
}

#[cfg(windows)]
fn win_unregister_hkcu_hosts() -> Result<Vec<ChromeBrowserRegistration>, String> {
    use windows_registry::CURRENT_USER;

    let mut results = Vec::new();
    for (browser, subkey) in win_host_keys() {
        let _ = CURRENT_USER.remove_tree(&subkey);
        results.push(ChromeBrowserRegistration {
            browser: browser.to_string(),
            target_path: format!(r"HKCU\{subkey}"),
            installed: false,
        });
    }
    Ok(results)
}

#[cfg(windows)]
fn win_inspect_hkcu_hosts() -> Vec<ChromeBrowserRegistration> {
    use windows_registry::CURRENT_USER;

    win_host_keys()
        .map(|(browser, subkey)| {
            let installed = CURRENT_USER
                .open(&subkey)
                .and_then(|k| k.get_string(""))
                .map(|val| !val.trim().is_empty() && Path::new(&val).exists())
                .unwrap_or(false);
            ChromeBrowserRegistration {
                browser: browser.to_string(),
                target_path: format!(r"HKCU\{subkey}"),
                installed,
            }
        })
        .collect()
}

#[cfg(not(windows))]
fn unix_browser_manifest_targets() -> Vec<(&'static str, PathBuf)> {
    let home = PathBuf::from(env::var("HOME").unwrap_or_else(|_| ".".to_string()));
    #[cfg(target_os = "macos")]
    {
        vec![
            (
                "Google Chrome",
                home.join("Library/Application Support/Google/Chrome/NativeMessagingHosts")
                    .join(format!("{NATIVE_HOST_NAME}.json")),
            ),
            (
                "Microsoft Edge",
                home.join("Library/Application Support/Microsoft Edge/NativeMessagingHosts")
                    .join(format!("{NATIVE_HOST_NAME}.json")),
            ),
            (
                "Brave Browser",
                home.join("Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts")
                    .join(format!("{NATIVE_HOST_NAME}.json")),
            ),
            (
                "Chromium",
                home.join("Library/Application Support/Chromium/NativeMessagingHosts")
                    .join(format!("{NATIVE_HOST_NAME}.json")),
            ),
        ]
    }
    #[cfg(not(target_os = "macos"))]
    {
        vec![
            (
                "Google Chrome",
                home.join(".config/google-chrome/NativeMessagingHosts")
                    .join(format!("{NATIVE_HOST_NAME}.json")),
            ),
            (
                "Microsoft Edge",
                home.join(".config/microsoft-edge/NativeMessagingHosts")
                    .join(format!("{NATIVE_HOST_NAME}.json")),
            ),
            (
                "Brave Browser",
                home.join(".config/BraveSoftware/Brave-Browser/NativeMessagingHosts")
                    .join(format!("{NATIVE_HOST_NAME}.json")),
            ),
            (
                "Chromium",
                home.join(".config/chromium/NativeMessagingHosts")
                    .join(format!("{NATIVE_HOST_NAME}.json")),
            ),
        ]
    }
}

#[cfg(not(windows))]
fn unix_register_manifests(manifest_json: &str) -> Result<Vec<ChromeBrowserRegistration>, String> {
    let mut results = Vec::new();
    for (browser, path) in unix_browser_manifest_targets() {
        let ok = path
            .parent()
            .map(|p| fs::create_dir_all(p).is_ok())
            .unwrap_or(false)
            && fs::write(&path, manifest_json.as_bytes()).is_ok();
        results.push(ChromeBrowserRegistration {
            browser: browser.to_string(),
            target_path: path.to_string_lossy().to_string(),
            installed: ok,
        });
    }
    Ok(results)
}

#[cfg(not(windows))]
fn unix_unregister_manifests() -> Result<Vec<ChromeBrowserRegistration>, String> {
    let mut results = Vec::new();
    for (browser, path) in unix_browser_manifest_targets() {
        let _ = fs::remove_file(&path);
        results.push(ChromeBrowserRegistration {
            browser: browser.to_string(),
            target_path: path.to_string_lossy().to_string(),
            installed: false,
        });
    }
    Ok(results)
}

#[cfg(not(windows))]
fn unix_inspect_manifests() -> Vec<ChromeBrowserRegistration> {
    unix_browser_manifest_targets()
        .into_iter()
        .map(|(browser, path)| ChromeBrowserRegistration {
            browser: browser.to_string(),
            installed: path.exists(),
            target_path: path.to_string_lossy().to_string(),
        })
        .collect()
}

#[derive(PartialEq, Eq)]
pub(crate) enum ClipboardWrite {
    Native,
    #[cfg(not(windows))]
    Browser,
    Expired,
}

fn code_expired(window: Option<&std::ops::Range<u64>>) -> bool {
    window.is_some_and(|valid| !valid.contains(&crate::models::now_unix_ms()))
}

/// Copies a secret to the OS clipboard with Windows 10/11 Clipboard History & Cloud Sync
/// suppression (`ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0`,
/// `CanUploadToCloudClipboard = 0`) and automatic 45-second sequence-verified wipe.
pub(crate) fn copy_sensitive_ephemeral(
    secret: &str,
    ttl_secs: u64,
    otp_window: Option<&std::ops::Range<u64>>,
) -> Result<ClipboardWrite, String> {
    if code_expired(otp_window) {
        return Ok(ClipboardWrite::Expired);
    }
    #[cfg(windows)]
    {
        win_copy_sensitive(secret, ttl_secs, otp_window)
    }
    #[cfg(not(windows))]
    {
        let _ = (secret, ttl_secs);
        Ok(ClipboardWrite::Browser)
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn win_copy_sensitive(
    secret: &str,
    ttl_secs: u64,
    otp_window: Option<&std::ops::Range<u64>>,
) -> Result<ClipboardWrite, String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard,
        RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
    use windows_sys::Win32::System::Ole::CF_UNICODETEXT;

    fn wide_nul(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    unsafe fn set_bytes_format(fmt: u32, bytes: &[u8]) {
        if fmt == 0 {
            return;
        }
        let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.len()) };
        if hmem.is_null() {
            return;
        }
        let ptr_dst = unsafe { GlobalLock(hmem) } as *mut u8;
        if !ptr_dst.is_null() {
            unsafe {
                ptr::copy_nonoverlapping(bytes.as_ptr(), ptr_dst, bytes.len());
                GlobalUnlock(hmem);
                if SetClipboardData(fmt, hmem).is_null() {
                    GlobalFree(hmem);
                }
            }
        } else {
            unsafe {
                GlobalFree(hmem);
            }
        }
    }

    let utf16 = wide_nul(secret);
    let byte_len = utf16.len() * std::mem::size_of::<u16>();

    unsafe {
        if OpenClipboard(ptr::null_mut()) == 0 {
            return Err("无法打开 Windows 剪贴板".to_string());
        }
        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        if hmem.is_null() {
            let _ = CloseClipboard();
            return Err("Windows 剪贴板内存分配失败".to_string());
        }
        let dst = GlobalLock(hmem) as *mut u16;
        if dst.is_null() {
            GlobalFree(hmem);
            let _ = CloseClipboard();
            return Err("Windows 剪贴板内存锁定失败".to_string());
        }
        ptr::copy_nonoverlapping(utf16.as_ptr(), dst, utf16.len());
        GlobalUnlock(hmem);
        // The request can spend time waiting for the vault or the system clipboard.
        // Leave the previous clipboard untouched if this period has already ended.
        if code_expired(otp_window) {
            GlobalFree(hmem);
            let _ = CloseClipboard();
            return Ok(ClipboardWrite::Expired);
        }
        let _ = EmptyClipboard();
        if SetClipboardData(CF_UNICODETEXT as u32, hmem).is_null() {
            GlobalFree(hmem);
            let _ = CloseClipboard();
            return Err("写入 Windows 剪贴板失败".to_string());
        }

        // Suppress Windows 10/11 Win+V Clipboard History, Cloud Sync & monitor capture!
        let fmt_exclude = RegisterClipboardFormatW(
            wide_nul("ExcludeClipboardContentFromMonitorProcessing").as_ptr(),
        );
        let fmt_history =
            RegisterClipboardFormatW(wide_nul("CanIncludeInClipboardHistory").as_ptr());
        let fmt_cloud = RegisterClipboardFormatW(wide_nul("CanUploadToCloudClipboard").as_ptr());
        let zero_dword = 0u32.to_le_bytes();
        set_bytes_format(fmt_exclude, &zero_dword);
        set_bytes_format(fmt_history, &zero_dword);
        set_bytes_format(fmt_cloud, &zero_dword);

        let _ = CloseClipboard();
    }

    let seq_after_copy = unsafe { GetClipboardSequenceNumber() };
    COPIED.store(seq_after_copy, Ordering::Relaxed);
    let delay = Duration::from_secs(ttl_secs.max(5));
    std::thread::spawn(move || {
        std::thread::sleep(delay);
        clear_clipboard(seq_after_copy);
    });
    Ok(ClipboardWrite::Native)
}

/// The clipboard's sequence number right after the last copy from this app.
#[cfg(windows)]
static COPIED: AtomicU32 = AtomicU32::new(0);

/// Empties the clipboard unless something else was copied since.
#[cfg(windows)]
#[allow(unsafe_code)]
fn clear_clipboard(sequence: u32) {
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard,
    };
    // SAFETY: plain Win32 calls without pointers to our memory. The clipboard is closed again.
    unsafe {
        if GetClipboardSequenceNumber() == sequence && OpenClipboard(std::ptr::null_mut()) != 0 {
            let _ = EmptyClipboard();
            let _ = CloseClipboard();
        }
    }
}

/// Clears a copied secret right away, because its timer ends with this process.
pub(crate) fn clear_copied_secret() {
    #[cfg(windows)]
    {
        let sequence = COPIED.load(Ordering::Relaxed);
        if sequence != 0 {
            clear_clipboard(sequence);
        }
    }
}

/// Payload read from the OS clipboard for one-time password (TOTP) import.
#[derive(Debug)]
pub enum ClipboardOtpPayload {
    Text(String),
    ImageGray {
        width: usize,
        height: usize,
        gray: Vec<u8>,
    },
    Empty,
}

/// Reads text (`otpauth://` / Base32) OR bitmap image (`CF_DIBV5` / `CF_DIB` from Win+Shift+S /
/// Copy Image) directly from the OS clipboard.
pub fn read_clipboard_otp_payload() -> Result<ClipboardOtpPayload, String> {
    #[cfg(windows)]
    {
        win_read_clipboard_otp()
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("pbpaste").output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !text.is_empty() {
                return Ok(ClipboardOtpPayload::Text(text));
            }
        }
        Ok(ClipboardOtpPayload::Empty)
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        Ok(ClipboardOtpPayload::Empty)
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn win_read_clipboard_otp() -> Result<ClipboardOtpPayload, String> {
    use std::ptr;

    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
    };
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    use windows_sys::Win32::System::Ole::{CF_DIB, CF_DIBV5, CF_UNICODETEXT};

    const MAX_CLIP_TEXT_BYTES: usize = 64 * 1024;
    const MAX_CLIP_IMAGE_BYTES: usize = 32 * 1024 * 1024;

    let mut text_candidate: Option<String> = None;
    let mut dib_candidate: Option<Vec<u8>> = None;

    unsafe {
        if OpenClipboard(ptr::null_mut()) == 0 {
            return Err("无法读取 Windows 剪贴板（可能正被其他应用占用）".to_string());
        }

        // 1. Check Unicode Text (`CF_UNICODETEXT`)
        if IsClipboardFormatAvailable(u32::from(CF_UNICODETEXT)) != 0 {
            let h = GetClipboardData(u32::from(CF_UNICODETEXT));
            if !h.is_null() {
                let sz = GlobalSize(h).min(MAX_CLIP_TEXT_BYTES);
                let ptr_src = GlobalLock(h) as *const u16;
                if !ptr_src.is_null() && sz >= 2 {
                    let units = std::slice::from_raw_parts(ptr_src, sz / 2);
                    let nul_pos = units.iter().position(|&c| c == 0).unwrap_or(units.len());
                    if let Some(slice) = units.get(..nul_pos) {
                        let s = String::from_utf16_lossy(slice).trim().to_string();
                        if !s.is_empty() {
                            text_candidate = Some(s);
                        }
                    }
                    GlobalUnlock(h);
                }
            }
        }

        // 2. Check Image Bitmap (`CF_DIBV5` or `CF_DIB`, auto-synthesized by Windows for PNG/CF_BITMAP/Snipping Tool!)
        let text_is_valid_otp = text_candidate
            .as_deref()
            .is_some_and(|t| keyfold_migration::merge::prepare_single_otp_import(t).is_ok());

        if !text_is_valid_otp {
            for fmt in [u32::from(CF_DIBV5), u32::from(CF_DIB)] {
                if IsClipboardFormatAvailable(fmt) != 0 {
                    let h = GetClipboardData(fmt);
                    if !h.is_null() {
                        let sz = GlobalSize(h);
                        if (40..=MAX_CLIP_IMAGE_BYTES).contains(&sz) {
                            let ptr_src = GlobalLock(h) as *const u8;
                            if !ptr_src.is_null() {
                                let bytes = std::slice::from_raw_parts(ptr_src, sz).to_vec();
                                GlobalUnlock(h);
                                dib_candidate = Some(bytes);
                                break;
                            }
                        }
                    }
                }
            }
        }

        let _ = CloseClipboard();
    }

    if let Some(ref text) = text_candidate
        && keyfold_migration::merge::prepare_single_otp_import(text).is_ok()
    {
        return Ok(ClipboardOtpPayload::Text(text.clone()));
    }

    if let Some(dib_bytes) = dib_candidate {
        let (width, height, gray) = crate::qr_decode::decode_dib_or_bmp_to_gray(&dib_bytes)?;
        return Ok(ClipboardOtpPayload::ImageGray {
            width,
            height,
            gray,
        });
    }

    if let Some(text) = text_candidate {
        return Ok(ClipboardOtpPayload::Text(text));
    }

    Ok(ClipboardOtpPayload::Empty)
}

/// Launches the native Windows UI window (Microsoft Edge App Mode chromeless window)
/// without leaving a standard browser tab bar.
pub fn launch_desktop_window(url: &str) {
    #[cfg(windows)]
    {
        use std::process::Command;
        let edge_candidates = [
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            "msedge.exe",
        ];
        for exe in edge_candidates {
            if Command::new(exe)
                .arg(format!("--app={url}"))
                .arg("--window-size=1240,800")
                .spawn()
                .is_ok()
            {
                return;
            }
        }
        let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

/// Lexically resolves `.` and `..` segments on an already-absolute path without touching the filesystem.
fn normalize_lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Converts a user-provided path into an absolute path against the current working directory (`F178`).
pub fn absolutize_path(target: &Path) -> Result<PathBuf, String> {
    if target.is_absolute() {
        Ok(normalize_lexical(target))
    } else {
        let cwd = std::env::current_dir().map_err(|e| format!("无法解析当前工作目录：{e}"))?;
        Ok(normalize_lexical(&cwd.join(target)))
    }
}

/// Checks whether `candidate` (absolutizing relative paths, normalizing `..`, and resolving symlinks
/// on existing ancestors/targets) lies inside `root_dir`.
/// Fails CLOSED (`true` = blocked) whenever the path or root cannot be resolved safely (`F178`).
pub fn is_path_inside_dir(candidate: &Path, root_dir: &Path) -> bool {
    let Ok(abs_candidate) = absolutize_path(candidate) else {
        return true;
    };
    let Ok(canon_root) = fs::canonicalize(root_dir) else {
        return true;
    };
    if let Ok(canon_target) = fs::canonicalize(&abs_candidate) {
        return canon_target.starts_with(&canon_root);
    }
    let mut existing = abs_candidate;
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            return true;
        };
        tail.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            return true;
        };
        existing = parent.to_path_buf();
    }
    let Ok(mut resolved) = fs::canonicalize(&existing) else {
        return true;
    };
    for part in tail.into_iter().rev() {
        resolved.push(part);
    }
    resolved.starts_with(&canon_root)
}

/// Decodes a Base64-encoded UTF-8 path emitted by PowerShell WinForms file dialogs on Windows.
/// Compiled on all platforms so host tests and clippy always verify it (`F190`).
pub fn decode_ps_base64_utf8_path(stdout: &[u8]) -> Result<Option<PathBuf>, String> {
    use base64ct::Encoding as _;
    let b64 = std::str::from_utf8(stdout)
        .map_err(|_| "系统文件对话框返回了非 ASCII 输出".to_string())?
        .trim();
    if b64.is_empty() {
        return Ok(None);
    }
    let raw = base64ct::Base64::decode_vec(b64)
        .map_err(|_| "系统文件对话框返回路径编码无效".to_string())?;
    let path_str = String::from_utf8(raw)
        .map_err(|_| "系统文件对话框返回路径不是有效 UTF-8".to_string())?;
    let trimmed = path_str.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(PathBuf::from(trimmed)))
    }
}

/// Prompts the user with a native OS Save File Dialog to choose a destination `.cxf` export path
/// so plaintext Passkey private keys never pass through WebView JavaScript.
/// On Windows, the path is emitted as UTF-8 Base64 (pure ASCII) so non-ASCII paths survive any code page.
pub fn pick_cxf_save_path() -> Result<Option<PathBuf>, String> {
    #[cfg(windows)]
    {
        let script = "Add-Type -AssemblyName System.Windows.Forms; \
            $d = New-Object System.Windows.Forms.SaveFileDialog; \
            $d.Title = 'Export FIDO CXF'; \
            $d.FileName = 'keyfold-export.cxf'; \
            $d.Filter = 'FIDO CXF (*.cxf)|*.cxf|JSON (*.json)|*.json'; \
            if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { \
                [Console]::Out.Write([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($d.FileName))) \
            }";
        let out = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-STA", "-Command", script])
            .output()
            .map_err(|e| format!("无法打开系统保存对话框：{e}"))?;
        if !out.status.success() {
            return Err("系统保存对话框未能完成".to_string());
        }
        decode_ps_base64_utf8_path(&out.stdout)
    }
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/usr/bin/osascript")
            .args(["-e", "POSIX path of (choose file name default name \"keyfold-export.cxf\")"])
            .output()
            .map_err(|e| format!("无法打开系统保存对话框：{e}"))?;
        if !out.status.success() {
            return Ok(None);
        }
        let chosen = String::from_utf8(out.stdout)
            .map_err(|_| "系统保存对话框返回路径编码无效".to_string())?;
        let trimmed = chosen.trim();
        if trimmed.is_empty() {
            Ok(None)
        } else {
            Ok(Some(PathBuf::from(trimmed)))
        }
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        Err("请填写导出文件的完整保存路径（.cxf）".to_string())
    }
}

/// Prompts the user with a native OS Open File Dialog to choose a migration file (`.cxf`, `.1pux`, `.csv`)
/// so plaintext Passkey private keys are read directly by Rust and NEVER touch WebView JS or HTTP.
pub fn pick_migration_open_path(provider_id: &str) -> Result<Option<PathBuf>, String> {
    #[cfg(windows)]
    {
        let filter = match provider_id {
            "cxf" => "FIDO CXF (*.cxf;*.json)|*.cxf;*.json|All Files (*.*)|*.*",
            "apple_passwords" => "Apple Passwords CSV / CXF (*.csv;*.cxf;*.json)|*.csv;*.cxf;*.json|All Files (*.*)|*.*",
            _ => "1Password / CXF (*.1pux;*.csv;*.cxf;*.json)|*.1pux;*.csv;*.cxf;*.json|All Files (*.*)|*.*",
        };
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms; \
            $d = New-Object System.Windows.Forms.OpenFileDialog; \
            $d.Title = 'Import Credentials'; \
            $d.Filter = '{filter}'; \
            if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ \
                [Console]::Out.Write([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($d.FileName))) \
            }}"
        );
        let out = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-STA", "-Command", &script])
            .output()
            .map_err(|e| format!("无法打开系统文件选择对话框：{e}"))?;
        if !out.status.success() {
            return Err("系统文件选择对话框未能完成".to_string());
        }
        decode_ps_base64_utf8_path(&out.stdout)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = provider_id;
        let out = std::process::Command::new("/usr/bin/osascript")
            .args(["-e", "POSIX path of (choose file with prompt \"Select migration file\")"])
            .output()
            .map_err(|e| format!("无法打开系统文件选择对话框：{e}"))?;
        if !out.status.success() {
            return Ok(None);
        }
        let chosen = String::from_utf8(out.stdout)
            .map_err(|_| "系统文件选择对话框返回路径编码无效".to_string())?;
        let trimmed = chosen.trim();
        if trimmed.is_empty() {
            Ok(None)
        } else {
            Ok(Some(PathBuf::from(trimmed)))
        }
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let _ = provider_id;
        Err("请填写本地迁移文件的完整路径".to_string())
    }
}

/// Lets the user pick a backup file: where to save it when `save_as` proposes a name,
/// otherwise which one to open. `save_as` comes from `keyfold_crypto::backup::file_name`,
/// which leaves no character that either script could interpret.
pub fn pick_backup_path(save_as: Option<&str>) -> Result<Option<PathBuf>, String> {
    #[cfg(windows)]
    {
        let (class, name) = match save_as {
            Some(name) => ("SaveFileDialog", name),
            None => ("OpenFileDialog", ""),
        };
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms; \
            $d = New-Object System.Windows.Forms.{class}; \
            $d.Title = 'Keyfold Backup'; \
            $d.FileName = '{name}'; \
            $d.Filter = 'Keyfold Backup (*.kfbackup)|*.kfbackup'; \
            if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ \
                [Console]::Out.Write([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($d.FileName))) \
            }}"
        );
        let out = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-STA", "-Command", &script])
            .output()
            .map_err(|_| "backup.failed")?;
        if !out.status.success() {
            return Err("backup.failed".to_string());
        }
        decode_ps_base64_utf8_path(&out.stdout)
    }
    #[cfg(target_os = "macos")]
    {
        let script = match save_as {
            Some(name) => format!("POSIX path of (choose file name default name \"{name}\")"),
            None => "POSIX path of (choose file)".to_string(),
        };
        let out = std::process::Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .output()
            .map_err(|_| "backup.failed")?;
        let chosen = String::from_utf8(out.stdout).map_err(|_| "backup.failed")?;
        let path = chosen.trim();
        Ok((out.status.success() && !path.is_empty()).then(|| PathBuf::from(path)))
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let _ = save_as;
        Err("backup.failed".to_string())
    }
}
