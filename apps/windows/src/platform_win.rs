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
use std::time::Duration;

use zeroize::Zeroizing;

use crate::models::ChromeBrowserRegistration;

pub const NATIVE_HOST_NAME: &str = "app.keyfold.native_host";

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

pub fn native_host_manifest_path(vault_dir: &Path) -> PathBuf {
    vault_dir
        .join("native-host")
        .join(format!("{NATIVE_HOST_NAME}.json"))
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
    let binary = custom_binary
        .map(PathBuf::from)
        .unwrap_or_else(|| resolve_native_host_binary(vault_dir));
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
    let manifest_path = native_host_manifest_path(vault_dir);
    let _ = fs::remove_file(&manifest_path);

    #[cfg(windows)]
    {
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
    (
        "Google Chrome",
        r"Software\Google\Chrome\NativeMessagingHosts\app.keyfold.native_host",
    ),
    (
        "Microsoft Edge",
        r"Software\Microsoft\Edge\NativeMessagingHosts\app.keyfold.native_host",
    ),
    (
        "Brave Browser",
        r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\app.keyfold.native_host",
    ),
    (
        "Chromium",
        r"Software\Chromium\NativeMessagingHosts\app.keyfold.native_host",
    ),
];

#[cfg(windows)]
fn win_register_hkcu_hosts(manifest_path: &Path) -> Result<Vec<ChromeBrowserRegistration>, String> {
    use windows_registry::CURRENT_USER;

    let manifest_str = manifest_path.to_string_lossy().to_string();
    let mut results = Vec::new();
    for (browser, subkey) in WIN_BROWSER_KEYS {
        let ok = match CURRENT_USER.create(subkey) {
            Ok(key) => key.set_string("", &manifest_str).is_ok(),
            Err(_) => false,
        };
        results.push(ChromeBrowserRegistration {
            browser: (*browser).to_string(),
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
    for (browser, subkey) in WIN_BROWSER_KEYS {
        let _ = CURRENT_USER.remove_tree(subkey);
        results.push(ChromeBrowserRegistration {
            browser: (*browser).to_string(),
            target_path: format!(r"HKCU\{subkey}"),
            installed: false,
        });
    }
    Ok(results)
}

#[cfg(windows)]
fn win_inspect_hkcu_hosts() -> Vec<ChromeBrowserRegistration> {
    use windows_registry::CURRENT_USER;

    WIN_BROWSER_KEYS
        .iter()
        .map(|(browser, subkey)| {
            let installed = CURRENT_USER
                .open(subkey)
                .and_then(|k| k.get_string(""))
                .map(|val| !val.trim().is_empty() && Path::new(&val).exists())
                .unwrap_or(false);
            ChromeBrowserRegistration {
                browser: (*browser).to_string(),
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

/// Copies a secret to the OS clipboard with Windows 10/11 Clipboard History & Cloud Sync
/// suppression (`ExcludeClipboardContentFromMonitorProcessing` + `CanIncludeInClipboardHistory = 0`
/// + `CanUploadToCloudClipboard = 0`) and automatic 45-second sequence-verified wipe.
pub fn copy_sensitive_ephemeral(secret: &str, ttl_secs: u64) -> Result<(), String> {
    #[cfg(windows)]
    {
        win_copy_sensitive(secret, ttl_secs)
    }

    #[cfg(not(windows))]
    {
        let _ = (secret, ttl_secs);
        // On non-Windows preview runs, browser JS clipboard handles copy directly.
        Ok(())
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn win_copy_sensitive(secret: &str, ttl_secs: u64) -> Result<(), String> {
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
        let _ = EmptyClipboard();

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
    let delay = Duration::from_secs(ttl_secs.max(5));
    std::thread::spawn(move || {
        std::thread::sleep(delay);
        unsafe {
            if GetClipboardSequenceNumber() == seq_after_copy
                && OpenClipboard(ptr::null_mut()) != 0
            {
                let _ = EmptyClipboard();
                let _ = CloseClipboard();
            }
        }
    });
    Ok(())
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
