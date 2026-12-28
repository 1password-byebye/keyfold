//! The browser owns the final install/permission prompt. The desktop app supplies
//! only its embedded extension or a pinned store listing and sets up Native Messaging.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use base64ct::{Base64, Encoding};
use keyfold_native_host::{DEBUG_BUILD, VERSION};
use keyfold_update::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::platform_win;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Browser {
    Chrome,
    Edge,
    Brave,
    Chromium,
}

impl Browser {
    pub(crate) const ALL: [Self; 4] = [Self::Chrome, Self::Edge, Self::Brave, Self::Chromium];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Chrome => "Google Chrome",
            Self::Edge => "Microsoft Edge",
            Self::Brave => "Brave Browser",
            Self::Chromium => "Chromium",
        }
    }

    fn extensions_page(self) -> &'static str {
        match self {
            Self::Edge => "edge://extensions/",
            Self::Brave => "brave://extensions/",
            Self::Chrome | Self::Chromium => "chrome://extensions/",
        }
    }

    #[cfg(windows)]
    fn executable(self) -> Option<PathBuf> {
        use windows_registry::{CURRENT_USER, LOCAL_MACHINE};
        let relative = match self {
            Self::Chrome => r"Google\Chrome\Application\chrome.exe",
            Self::Edge => r"Microsoft\Edge\Application\msedge.exe",
            Self::Brave => r"BraveSoftware\Brave-Browser\Application\brave.exe",
            Self::Chromium => r"Chromium\Application\chrome.exe",
        };
        let standard = [
            "LOCALAPPDATA",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramW6432",
        ]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(|root| PathBuf::from(root).join(relative))
        .find(|p| p.is_absolute() && p.is_file());
        // Chromium and Chrome share a binary name. Never launch Chrome as Chromium.
        if standard.is_some() || self == Self::Chromium {
            return standard;
        }
        let exe = Path::new(relative).file_name()?;
        let key = format!(
            r"Software\Microsoft\Windows\CurrentVersion\App Paths\{}",
            exe.to_string_lossy()
        );
        [CURRENT_USER, LOCAL_MACHINE].into_iter().find_map(|root| {
            let value = root.open(&key).ok()?.get_string("").ok()?;
            let path = PathBuf::from(value.trim_matches('"'));
            (path.is_absolute() && path.file_name() == Some(exe) && path.is_file()).then_some(path)
        })
    }

    // Unix preview builds use the same restricted list as Windows.
    #[cfg(target_os = "macos")]
    fn executable(self) -> Option<PathBuf> {
        let name = self.name();
        let path = PathBuf::from(format!("/Applications/{name}.app/Contents/MacOS/{name}"));
        path.is_file().then_some(path)
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    fn executable(self) -> Option<PathBuf> {
        let path = PathBuf::from(match self {
            Self::Chrome => "/usr/bin/google-chrome",
            Self::Edge => "/usr/bin/microsoft-edge",
            Self::Brave => "/usr/bin/brave-browser",
            Self::Chromium => "/usr/bin/chromium",
        });
        path.is_file().then_some(path)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Distribution {
    chrome_web_store_id: Option<String>,
    edge_addons_id: Option<String>,
    unpacked_key: String,
}

impl Distribution {
    fn bundled() -> Result<Self, String> {
        Self::load(DEBUG_BUILD)
    }

    /// The debug extension has its own ID, so a browser can hold both without mixing storage.
    fn load(debug: bool) -> Result<Self, String> {
        serde_json::from_str(if debug {
            include_str!("../../browser/distribution.debug.json")
        } else {
            include_str!("../../browser/distribution.json")
        })
        .map_err(|e| e.to_string())
    }

    fn listing(&self, browser: Browser) -> Result<Option<(&str, String)>, String> {
        let listing = match (browser, &self.edge_addons_id, &self.chrome_web_store_id) {
            (Browser::Edge, Some(id), _) => {
                (id, "https://microsoftedge.microsoft.com/addons/detail/")
            }
            (_, _, Some(id)) => (id, "https://chromewebstore.google.com/detail/"),
            _ => return Ok(None),
        };
        let (id, base) = listing;
        if id.trim() != id || !platform_win::is_valid_chrome_extension_id(id) {
            return Err("extension.invalidStore".into());
        }
        Ok(Some((id, format!("{base}{id}"))))
    }

    // Chromium assigns a-p to the nibbles of the first 128 bits of SHA-256(SPKI).
    fn unpacked_id(&self) -> Result<String, String> {
        let key = Base64::decode_vec(&self.unpacked_key).map_err(|e| e.to_string())?;
        Ok(Sha256::digest(&key)
            .iter()
            .take(16)
            .flat_map(|b| [char::from(b'a' + (b >> 4)), char::from(b'a' + (b & 15))])
            .collect())
    }
}

// The portable executable needs neither a source checkout nor an adjacent extension folder.
macro_rules! assets {
    ($($path:literal),+ $(,)?) => {
        &[$(($path, include_bytes!(concat!("../../browser/chrome/", $path)) as &[u8])),+]
    };
}
const ASSETS: &[(&str, &[u8])] = assets![
    "_locales/en/messages.json",
    "_locales/ja/messages.json",
    "_locales/ru/messages.json",
    "_locales/zh_CN/messages.json",
    "_locales/zh_TW/messages.json",
    "icons/icon16.png",
    "icons/icon24.png",
    "icons/icon32.png",
    "icons/icon48.png",
    "icons/icon128.png",
    "icons/locked16.png",
    "icons/locked24.png",
    "icons/locked32.png",
    "icons/locked128.png",
    "icons/ready32.png",
    "popup/passkey.html",
    "popup/passkey.js",
    "popup/popup.html",
    "popup/popup.css",
    "popup/popup.js",
    "src/background.js",
    "src/content.js",
    "src/webauthn_content.js",
    "src/webauthn_page.js",
    "src/shared/desktop_link.js",
    "src/shared/i18n.js",
    "src/shared/kfnm1.js",
    "src/shared/local_vault.js",
    "src/shared/qr_decoder.js",
    "src/shared/security.js",
];

const GUIDE: &[(&str, &[u8])] = &[
    (
        "index.html",
        include_bytes!("../../browser/setup/index.html"),
    ),
    ("setup.js", include_bytes!("../../browser/setup/setup.js")),
    (
        "strings.js",
        include_bytes!("../../browser/setup/strings.js"),
    ),
];

/// The scripts are the same in both builds. They read `version_name` to choose the desktop.
/// The Mac app makes the same changes in `apps/apple/project.yml`.
fn extension_manifest(distribution: &Distribution, debug: bool) -> Result<Vec<u8>, String> {
    let mut source = include_str!("../../browser/chrome/manifest.json").to_owned();
    if debug {
        source = source.replace("127.0.0.1:42851", "127.0.0.1:42852");
    }
    let mut manifest: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&source).map_err(|e| e.to_string())?;
    // Inject the development key only into this copy. Existing source installs keep
    // their original ID and browser storage. Store packages get their own IDs.
    manifest.insert("key".into(), distribution.unpacked_key.clone().into());
    if debug {
        let version = manifest.get("version").and_then(|v| v.as_str()).unwrap_or_default();
        let version = format!("{version}-debug");
        manifest.insert("version_name".into(), version.into());
        for field in ["name", "short_name"] {
            manifest.insert(field.into(), "Keyfold Debug".into());
        }
    } else if let Some(release) = Version::parse(VERSION) {
        // Chrome keeps the old background script until this number changes.
        manifest.insert("version".into(), release.four_numbers().into());
        manifest.insert("version_name".into(), VERSION.into());
    }
    serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())
}

/// Brings an extension that was unpacked by an earlier version up to the one in this program.
/// The extension notices the new files and reloads itself.
pub(crate) fn refresh_unpacked(root: &Path) -> Result<(), String> {
    if root.join("browser/Keyfold/manifest.json").is_file() {
        unpack(root, &Distribution::bundled()?)?;
    }
    Ok(())
}

fn unpack(root: &Path, distribution: &Distribution) -> Result<PathBuf, String> {
    let manifest = extension_manifest(distribution, DEBUG_BUILD)?;
    let guide = root.join("browser").join("setup");
    fs::create_dir_all(&guide).map_err(|e| e.to_string())?;
    for (file, contents) in GUIDE {
        write_changed(&guide.join(file), contents)?;
    }
    let dir = root.join("browser").join("Keyfold");
    // The manifest comes last. A running extension takes its new version as the sign that every
    // other file is in place.
    for (path, data) in ASSETS
        .iter()
        .copied()
        .chain([("manifest.json", manifest.as_slice())])
    {
        let destination = dir.join(path);
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        write_changed(&destination, data)?;
    }
    Ok(dir)
}

fn write_changed(path: &Path, data: &[u8]) -> Result<(), String> {
    if fs::read(path).is_ok_and(|current| current == data) {
        return Ok(());
    }
    crate::storage::atomic_write(path, data)
}

fn reveal(dir: &Path) -> bool {
    #[cfg(windows)]
    {
        let Some(windows) = std::env::var_os("SystemRoot") else {
            return false;
        };
        Command::new(PathBuf::from(windows).join("explorer.exe"))
            .arg("/select,")
            .arg(dir)
            .spawn()
            .is_ok()
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("/usr/bin/open")
            .arg("-R")
            .arg(dir)
            .spawn()
            .is_ok()
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        Command::new("/usr/bin/xdg-open").arg(dir).spawn().is_ok()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InstallOption {
    browser: Browser,
    name: &'static str,
    detected: bool,
    store: bool,
    page: String,
}

pub(crate) fn options() -> Result<Vec<InstallOption>, String> {
    let distribution = Distribution::bundled()?;
    Browser::ALL
        .into_iter()
        .map(|browser| {
            let listing = distribution.listing(browser)?;
            Ok(InstallOption {
                browser,
                name: browser.name(),
                detected: browser.executable().is_some(),
                store: listing.is_some(),
                page: listing
                    .map(|(_, url)| url)
                    .unwrap_or_else(|| browser.extensions_page().into()),
            })
        })
        .collect()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InstallResult {
    browser_opened: bool,
    directory: Option<PathBuf>,
    revealed: bool,
}

/// Prepare the bridge for the current OS user only. No browser is launched,
/// no extension is installed, and this does not grant access to any vault.
#[cfg(any(windows, test))]
fn registration_plan(root: &Path) -> Result<Vec<(Browser, String)>, String> {
    if root.join("disable-browser-registration").exists() || root.join("disable-browser-sharing").exists() {
        return Ok(Vec::new());
    }
    let config = Distribution::bundled()?;
    Browser::ALL.into_iter().map(|browser| {
        let id = match config.listing(browser)? {
            Some((id, _)) => id.to_owned(),
            None => config.unpacked_id()?,
        };
        Ok((browser, id))
    }).collect()
}

#[cfg(windows)]
pub fn prepare_browser_connections(root: &Path) -> Result<(), String> {
    let plan = registration_plan(root)?;
    if plan.is_empty() { return Ok(()); }
    let binary = platform_win::prepare_native_host(root)?;
    let mut result = Ok(());
    for (browser, id) in plan {
        if !platform_win::has_custom_host(root, browser)
            && let Err(error) = platform_win::register_browser_host(root, browser, &binary, &id)
        {
            result = Err(error);
        }
    }
    result
}

pub(crate) fn install(root: &Path, browser: Browser) -> Result<InstallResult, String> {
    let distribution = Distribution::bundled()?;
    let binary = platform_win::prepare_native_host(root)?;
    let (id, page, directory) = match distribution.listing(browser)? {
        Some((id, url)) => (id.to_owned(), url, None),
        None => (
            distribution.unpacked_id()?,
            // Chromium may silently discard chrome:// URLs supplied externally.
            // Open a local, non-privileged guide in the chosen browser instead.
            url::Url::from_file_path(root.join("browser/setup/index.html"))
                .map_err(|()| "extension.missingBundle")?
                .to_string(),
            Some(unpack(root, &distribution)?),
        ),
    };
    // Register first, so the extension's onInstalled handshake can succeed immediately.
    platform_win::register_browser_host(root, browser, &binary, &id)?;
    #[cfg(windows)]
    let _ = fs::remove_file(root.join("disable-browser-registration"));
    let browser_opened = browser
        .executable()
        .is_some_and(|path| Command::new(path).arg(&page).spawn().is_ok());
    let revealed = directory.as_deref().is_some_and(reveal);
    Ok(InstallResult {
        browser_opened,
        directory,
        revealed,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn fresh_install_registers_only_product_ids_and_respects_opt_out() {
        let root = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        fs::create_dir_all(&root).unwrap();
        let config = Distribution::bundled().unwrap();
        let plan = registration_plan(&root).unwrap();
        assert_eq!(plan.len(), Browser::ALL.len());
        for (browser, id) in plan {
            assert!(platform_win::is_valid_chrome_extension_id(&id));
            if let Some((store, _)) = config.listing(browser).unwrap() {
                assert_eq!(store, id);
            } else {
                assert_eq!(config.unpacked_id().unwrap(), id);
            }
        }
        for flag in ["disable-browser-registration", "disable-browser-sharing"] {
            fs::write(root.join(flag), b"disabled").unwrap();
            assert!(registration_plan(&root).unwrap().is_empty());
            fs::remove_file(root.join(flag)).unwrap();
        }
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn use_only_exact_store_listings_and_prefer_edge_for_edge() {
        let mut config = Distribution::bundled().unwrap();
        config.chrome_web_store_id = None;
        config.edge_addons_id = None;
        for browser in Browser::ALL {
            assert!(config.listing(browser).unwrap().is_none());
        }
        let chrome = "abcdefghijklmnopabcdefghijklmnop";
        let edge = "ponmlkjihgfedcbaponmlkjihgfedcba";
        config.chrome_web_store_id = Some(chrome.into());
        for browser in Browser::ALL {
            let listing = config.listing(browser).unwrap().unwrap();
            assert_eq!(listing.0, chrome);
            assert_eq!(
                listing.1,
                format!("https://chromewebstore.google.com/detail/{chrome}")
            );
        }
        config.edge_addons_id = Some(edge.into());
        assert_eq!(
            config.listing(Browser::Edge).unwrap().unwrap(),
            (
                edge,
                format!("https://microsoftedge.microsoft.com/addons/detail/{edge}")
            )
        );
        assert_eq!(config.listing(Browser::Chrome).unwrap().unwrap().0, chrome);
        config.chrome_web_store_id = None;
        assert!(config.listing(Browser::Brave).unwrap().is_none());
        for invalid in [
            format!(" {edge}"),
            format!("{edge}/foo"),
            "bad".into(),
            "https://example.org".into(),
        ] {
            config.edge_addons_id = Some(invalid);
            assert!(config.listing(Browser::Edge).is_err());
        }
    }

    #[test]
    fn debug_extension_differs_from_the_release_only_in_its_manifest() {
        let read = |debug| -> serde_json::Value {
            let config = Distribution::load(debug).unwrap();
            serde_json::from_slice(&extension_manifest(&config, debug).unwrap()).unwrap()
        };
        let (release, mut debug) = (read(false), read(true));
        assert!(release.get("version_name").is_none());
        assert!(release["content_security_policy"]["extension_pages"].as_str().unwrap().contains("127.0.0.1:42851;"));
        assert!(debug["content_security_policy"]["extension_pages"].as_str().unwrap().contains("127.0.0.1:42852;"));
        assert_eq!(debug["version_name"], format!("{}-debug", release["version"].as_str().unwrap()));
        assert_eq!(debug["name"], "Keyfold Debug");
        assert_ne!(debug["key"], release["key"]);
        for field in ["key", "name", "short_name", "content_security_policy"] {
            debug[field] = release[field].clone();
        }
        debug.as_object_mut().unwrap().remove("version_name");
        assert_eq!(debug, release);
        // The store never carries a debug build.
        let config = Distribution::load(true).unwrap();
        assert!(Browser::ALL.into_iter().all(|browser| config.listing(browser).unwrap().is_none()));
    }

    #[test]
    fn bundled_extension_is_complete_and_matches_native_origin() {
        let config = Distribution::bundled().unwrap();
        let root = std::env::temp_dir().join(format!("Keyfold 浏览器 {}", uuid::Uuid::new_v4()));
        let dir = unpack(&root, &config).unwrap();
        let id = config.unpacked_id().unwrap();
        // Also verified by loading this bundle in Chrome for Testing.
        assert_eq!(Distribution::load(false).unwrap().unpacked_id().unwrap(), "iiadcfjnhmhmbjamboifjhnkagcefpgm");
        assert_eq!(Distribution::load(true).unwrap().unpacked_id().unwrap(), "pcjamkpedlooankhfnbdjpgpailiijhn");
        let json_file =
            |p| serde_json::from_slice::<serde_json::Value>(&fs::read(p).unwrap()).unwrap();
        let manifest = json_file(dir.join("manifest.json"));
        assert_eq!(manifest["key"], config.unpacked_key);
        let host = platform_win::build_native_host_manifest(&root.join("host.exe"), &id).unwrap();
        let host: serde_json::Value = serde_json::from_str(&host).unwrap();
        assert_eq!(
            host["allowed_origins"],
            serde_json::json!([format!("chrome-extension://{id}/")])
        );
        assert!(!dir.join("tests").exists());
        assert!(!dir.join("setup").exists());
        assert!(!dir.join("README.md").exists());

        fn compare(src: &Path, dst: &Path) {
            for entry in fs::read_dir(src).unwrap() {
                let file = entry.unwrap();
                if file.file_name().to_string_lossy().starts_with('.') {
                    continue;
                }
                let target = dst.join(file.file_name());
                if file.file_type().unwrap().is_dir() {
                    compare(&file.path(), &target);
                } else {
                    assert_eq!(fs::read(file.path()).unwrap(), fs::read(target).unwrap());
                }
            }
        }
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../browser");
        for folder in ["icons", "popup", "src", "_locales"] {
            compare(&source.join("chrome").join(folder), &dir.join(folder));
        }
        compare(&source.join("setup"), &root.join("browser/setup"));
        fs::write(dir.join("src/background.js"), "old").unwrap();
        assert_eq!(unpack(&root, &config).unwrap(), dir);
        compare(&source.join("chrome/src"), &dir.join("src"));
        fs::remove_dir_all(root).unwrap();
    }
}
