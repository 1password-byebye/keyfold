//! Software updates: looks for a newer release, downloads it and replaces the running program.
//!
//! `keyfold-update` decides which release may be offered and whether it can be trusted. Nothing is
//! fetched until the user asks for it or turns on automatic checks.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};

use keyfold_native_host::VERSION;
use keyfold_update::target::WINDOWS_X64;
use keyfold_update::{MAX_MANIFEST_BYTES, Offer, check_due, manifest_url, verify_file};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Tells the new program that the previous one is still closing. See [`wait_for_previous`].
const AFTER_UPDATE: &str = "--after-update";
const NETWORK: &str = "update.errorNetwork";
const REPLACE: &str = "update.errorReplace";
const STORAGE: &str = "update.errorStorage";
/// A failed automatic check is tried again after this long.
const RETRY: Duration = Duration::from_secs(60 * 60);

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct Saved {
    /// `None` until the user has answered whether to check automatically.
    auto: Option<bool>,
    checked_at: u64,
    /// The last signed manifest, so that a known update is still offered after a restart.
    manifest: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Job {
    Idle,
    Checking,
    Downloading,
    Restarting,
}

struct State {
    saved: Saved,
    offer: Option<Offer>,
    /// The offered installer is complete and checked.
    ready: bool,
    job: Job,
    received: u64,
    error: Option<&'static str>,
    next_automatic_check: Instant,
}

type Fetch = fn(&str, u64, &mut dyn Write, &mut dyn FnMut(u64)) -> io::Result<()>;
type Check = fn(&str, &str, &[u8]) -> Result<Option<Offer>, &'static str>;

pub(crate) struct Updater {
    root: PathBuf,
    version: &'static str,
    fetch: Fetch,
    check: Check,
    state: Mutex<State>,
}

impl Updater {
    pub(crate) fn new(root: &Path) -> Arc<Self> {
        Self::with(root, VERSION, crate::https::get, keyfold_update::check)
    }

    fn with(root: &Path, version: &'static str, fetch: Fetch, check: Check) -> Arc<Self> {
        let saved: Saved = fs::read(root.join("update.json")).ok()
            .and_then(|data| serde_json::from_slice(&data).ok()).unwrap_or_default();
        let offer = check(version, WINDOWS_X64, saved.manifest.as_bytes()).ok().flatten();
        let updater = Self {
            root: root.to_owned(),
            version,
            fetch,
            check,
            state: Mutex::new(State {
                saved, offer: None, ready: false, job: Job::Idle, received: 0, error: None,
                next_automatic_check: Instant::now(),
            }),
        };
        let ready = offer.as_ref().is_some_and(|offer| updater.is_downloaded(offer));
        if !ready {
            let _ = fs::remove_dir_all(updater.downloads());
        }
        {
            let mut state = updater.state();
            state.offer = offer;
            state.ready = ready;
        }
        Arc::new(updater)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn downloads(&self) -> PathBuf {
        self.root.join("updates")
    }

    fn installer(&self, offer: &Offer) -> PathBuf {
        self.downloads().join(format!("Keyfold-{}.exe", offer.version))
    }

    fn is_downloaded(&self, offer: &Offer) -> bool {
        verify_file(&self.installer(offer), &offer.sha256, offer.size).is_ok()
    }

    pub(crate) fn status(&self) -> Value {
        let state = self.state();
        json!({
            "version": self.version,
            "supported": manifest_url(self.version).is_some(),
            "auto": state.saved.auto,
            "checkedAt": state.saved.checked_at,
            "offer": state.offer.as_ref().map(|offer| json!({
                "version": offer.version, "notesUrl": offer.notes_url, "size": offer.size,
            })),
            "job": state.job,
            "ready": state.ready,
            "received": state.received,
            "error": state.error,
        })
    }

    pub(crate) fn set_auto(self: &Arc<Self>, on: bool) -> Result<Value, String> {
        {
            let mut state = self.state();
            state.saved.auto = Some(on);
            state.next_automatic_check = Instant::now();
            self.save(&state).map_err(|_| "settings.failed")?;
        }
        self.check_if_due();
        Ok(self.status())
    }

    fn save(&self, state: &State) -> Result<(), String> {
        let data = serde_json::to_vec(&state.saved).map_err(|e| e.to_string())?;
        crate::storage::atomic_write(&self.root.join("update.json"), &data)
    }

    /// Runs once a second. Fetches at most once a day, and only when the user agreed to it.
    pub(crate) fn check_if_due(self: &Arc<Self>) {
        let due = {
            let state = self.state();
            state.saved.auto == Some(true) && Instant::now() >= state.next_automatic_check
                && check_due(state.saved.checked_at, now_unix())
        };
        if due {
            self.start_check(true);
        }
    }

    pub(crate) fn check_now(self: &Arc<Self>) -> Value {
        self.start_check(false);
        self.status()
    }

    fn start_check(self: &Arc<Self>, automatic: bool) {
        let Some(url) = manifest_url(self.version) else { return };
        if !self.begin(Job::Checking) {
            return;
        }
        let updater = self.clone();
        std::thread::spawn(move || {
            let mut manifest = Vec::new();
            let result = (updater.fetch)(&url, MAX_MANIFEST_BYTES as u64, &mut manifest, &mut |_| {})
                .map_err(|_| NETWORK)
                .and_then(|()| (updater.check)(updater.version, WINDOWS_X64, &manifest));
            let mut state = updater.state();
            state.job = Job::Idle;
            match result {
                Ok(offer) => {
                    state.ready &= offer == state.offer;
                    state.offer = offer;
                    state.saved.checked_at = now_unix();
                    state.saved.manifest = String::from_utf8(manifest).unwrap_or_default();
                    let _ = updater.save(&state);
                }
                // Nobody asked for an automatic check, so its failure stays quiet.
                Err(_) if automatic => state.next_automatic_check = Instant::now() + RETRY,
                Err(error) => state.error = Some(error),
            }
        });
    }

    pub(crate) fn download(self: &Arc<Self>) -> Value {
        let offer = {
            let state = self.state();
            state.offer.clone().filter(|_| !state.ready)
        };
        if let Some(offer) = offer && self.begin(Job::Downloading) {
            let updater = self.clone();
            std::thread::spawn(move || {
                let result = updater.fetch_installer(&offer);
                let mut state = updater.state();
                state.job = Job::Idle;
                state.ready = result.is_ok();
                state.error = result.err();
            });
        }
        self.status()
    }

    fn fetch_installer(&self, offer: &Offer) -> Result<(), &'static str> {
        let _ = fs::remove_dir_all(self.downloads());
        fs::create_dir_all(self.downloads()).map_err(|_| REPLACE)?;
        let path = self.installer(offer);
        let mut file = File::create(&path).map_err(|_| REPLACE)?;
        let result = (self.fetch)(&offer.url, offer.size, &mut file, &mut |received| self.state().received = received)
            .and_then(|()| file.sync_all())
            .map_err(|e| if e.kind() == io::ErrorKind::StorageFull { STORAGE } else { NETWORK });
        drop(file);
        let result = result.and_then(|()| verify_file(&path, &offer.sha256, offer.size));
        if result.is_err() {
            let _ = fs::remove_file(&path);
        }
        result
    }

    /// Only one thing happens at a time.
    fn begin(&self, job: Job) -> bool {
        let mut state = self.state();
        if state.job != Job::Idle {
            return false;
        }
        state.job = job;
        state.received = 0;
        state.error = None;
        true
    }

    /// Puts the downloaded program in place of this one and starts it. The caller then ends this
    /// process, which the new one waits for.
    pub(crate) fn restart(&self) -> Result<(), String> {
        let offer = {
            let state = self.state();
            state.offer.clone().filter(|_| state.ready).ok_or(REPLACE)?
        };
        if !self.begin(Job::Restarting) {
            return Err(REPLACE.into());
        }
        let result = std::env::current_exe().map_err(|_| REPLACE).and_then(|exe| {
            let undo = replace(&exe, &self.installer(&offer), &offer)?;
            start(&exe).map_err(|_| {
                undo();
                REPLACE
            })
        });
        if let Err(error) = result {
            let mut state = self.state();
            state.job = Job::Idle;
            state.error = Some(error);
            // The file may have changed since the check. Offer a new download.
            state.ready = self.is_downloaded(&offer);
            return Err(error.into());
        }
        Ok(())
    }
}

fn now_unix() -> u64 {
    crate::models::now_unix_ms() / 1000
}

/// `name.exe` becomes `name.exe<suffix>` in the same folder.
fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}
const NEW: &str = ".keyfold-new";
const OLD: &str = ".keyfold-old";

/// Virus scanners open new programs for a moment.
fn patiently<T>(mut attempt: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for _ in 0..10 {
        if let Ok(done) = attempt() {
            return Ok(done);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    attempt()
}

/// A running program cannot be overwritten on Windows, but it can be renamed. The path stays the
/// same, so shortcuts keep working. Returns a way back.
fn replace(exe: &Path, installer: &Path, offer: &Offer) -> Result<impl FnOnce() + use<>, &'static str> {
    let (new, old) = (beside(exe, NEW), beside(exe, OLD));
    // Copied first, so that both renames stay on one volume.
    fs::copy(installer, &new).map_err(|_| REPLACE)?;
    let result = verify_file(&new, &offer.sha256, offer.size).and_then(|()| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&new, fs::Permissions::from_mode(0o755)).map_err(|_| REPLACE)?;
        }
        patiently(|| fs::rename(exe, &old)).map_err(|_| REPLACE)?;
        patiently(|| fs::rename(&new, exe)).map_err(|_| {
            let _ = fs::rename(&old, exe);
            REPLACE
        })
    });
    if let Err(error) = result {
        let _ = fs::remove_file(&new);
        return Err(error);
    }
    let exe = exe.to_owned();
    Ok(move || {
        let _ = patiently(|| fs::rename(&old, &exe));
    })
}

/// The new program reads its standard input until this process ends. If it stops before that, it
/// cannot run here.
fn start(exe: &Path) -> io::Result<()> {
    let args = std::env::args_os().skip(1).filter(|arg| arg != AFTER_UPDATE);
    let mut child = Command::new(exe).args(args).arg(AFTER_UPDATE).stdin(Stdio::piped()).spawn()?;
    std::thread::sleep(Duration::from_millis(1500));
    if child.try_wait()?.is_some() {
        return Err(io::Error::other("the new version did not start"));
    }
    // Kept open until this process ends. Dropping `child` would close the pipe.
    std::mem::forget(child);
    Ok(())
}

/// Waits for the previous version to close, so that its ports and pipes are free, and removes what
/// the update left behind.
pub fn finish_update() {
    let after_update = std::env::args_os().any(|arg| arg == AFTER_UPDATE);
    if after_update {
        let (done, closed) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = io::stdin().read_to_end(&mut Vec::new());
            let _ = done.send(());
        });
        let _ = closed.recv_timeout(Duration::from_secs(30));
    }
    let Ok(exe) = std::env::current_exe() else { return };
    let _ = fs::remove_file(beside(&exe, NEW));
    let old = beside(&exe, OLD);
    if old.exists() {
        let _ = patiently(|| fs::remove_file(&old));
    }
}

/// This program carries the browser extension and `kfold`. Copies that it installed earlier have
/// to match it.
pub fn refresh_installed_parts(root: &Path) {
    for result in [crate::extension::refresh_unpacked(root), crate::platform_win::refresh_cli_binary(root)] {
        if let Err(error) = result {
            eprintln!("警告：未能更新随附组件 ({error})");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const PROGRAM: &[u8] = b"the next version";

    fn offer() -> Offer {
        Offer {
            version: "0.1.0-beta.2".into(),
            notes_url: "https://example.test/notes".into(),
            url: "https://example.test/Keyfold.exe".into(),
            sha256: keyfold_crypto::sha256_bytes(PROGRAM).iter().map(|byte| format!("{byte:02x}")).collect(),
            size: PROGRAM.len() as u64,
        }
    }

    fn check(version: &str, target: &str, manifest: &[u8]) -> Result<Option<Offer>, &'static str> {
        assert_eq!((version, target), ("0.1.0-beta.1", "windows-x64"));
        if manifest == b"signed" { Ok(Some(offer())) } else { Err(keyfold_update::UNTRUSTED) }
    }

    fn folder() -> PathBuf {
        let root = std::env::temp_dir().join(format!("kf-update-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn finished(updater: &Updater) -> Value {
        for _ in 0..500 {
            let status = updater.status();
            if status["job"] == "idle" {
                return status;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        updater.status()
    }

    #[test]
    fn a_release_is_found_downloaded_and_remembered_only_after_consent() {
        static REQUESTS: AtomicUsize = AtomicUsize::new(0);
        fn fetch(url: &str, limit: u64, out: &mut dyn Write, progress: &mut dyn FnMut(u64)) -> io::Result<()> {
            REQUESTS.fetch_add(1, Ordering::SeqCst);
            let body: &[u8] = if url.ends_with("/update/preview.json") { b"signed" } else { PROGRAM };
            assert!(body.len() as u64 <= limit);
            out.write_all(body)?;
            progress(body.len() as u64);
            Ok(())
        }
        let root = folder();
        let open = || Updater::with(&root, "0.1.0-beta.1", fetch, check);
        let updater = open();
        updater.check_if_due();
        updater.download();
        assert_eq!(updater.status()["auto"], Value::Null);
        updater.set_auto(false).unwrap();
        updater.check_if_due();
        assert_eq!((REQUESTS.load(Ordering::SeqCst), &updater.status()["offer"]), (0, &Value::Null));

        updater.set_auto(true).unwrap();
        let status = finished(&updater);
        assert_eq!((status["offer"]["version"].as_str(), status["ready"].as_bool()), (Some("0.1.0-beta.2"), Some(false)));
        updater.check_if_due();
        assert_eq!(REQUESTS.load(Ordering::SeqCst), 1, "once a day");
        assert!(updater.restart().is_err(), "nothing to install yet");
        updater.download();
        assert_eq!(finished(&updater)["ready"], true);
        updater.download();
        assert_eq!(REQUESTS.load(Ordering::SeqCst), 2, "already downloaded");

        let status = open().status();
        assert_eq!((&status["auto"], &status["ready"]), (&json!(true), &json!(true)));
        fs::write(updater.installer(&offer()), b"another program").unwrap();
        assert_eq!(open().status()["ready"], false);
        assert!(!updater.downloads().exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_failed_automatic_check_stays_quiet_and_waits() {
        static REQUESTS: AtomicUsize = AtomicUsize::new(0);
        fn fetch(_: &str, _: u64, out: &mut dyn Write, _: &mut dyn FnMut(u64)) -> io::Result<()> {
            match REQUESTS.fetch_add(1, Ordering::SeqCst) {
                0 | 1 => Err(io::Error::other("offline")),
                _ => out.write_all(b"forged"),
            }
        }
        let root = folder();
        let updater = Updater::with(&root, "0.1.0-beta.1", fetch, check);
        updater.set_auto(true).unwrap();
        assert_eq!(finished(&updater)["error"], Value::Null);
        updater.check_if_due();
        assert_eq!(REQUESTS.load(Ordering::SeqCst), 1);
        updater.check_now();
        assert_eq!(finished(&updater)["error"], NETWORK);
        updater.check_now();
        let status = finished(&updater);
        assert_eq!((status["error"].as_str(), &status["checkedAt"]), (Some(keyfold_update::UNTRUSTED), &json!(0)));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_damaged_download_is_deleted() {
        fn fetch(url: &str, _: u64, out: &mut dyn Write, _: &mut dyn FnMut(u64)) -> io::Result<()> {
            out.write_all(if url.ends_with(".json") { b"signed" } else { b"the next version?" })
        }
        let root = folder();
        let updater = Updater::with(&root, "0.1.0-beta.1", fetch, check);
        updater.check_now();
        finished(&updater);
        updater.download();
        let status = finished(&updater);
        assert_eq!((status["error"].as_str(), status["ready"].as_bool()), (Some(keyfold_update::DAMAGED), Some(false)));
        assert!(!updater.installer(&offer()).exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn development_builds_never_look_for_updates() {
        fn fetch(_: &str, _: u64, _: &mut dyn Write, _: &mut dyn FnMut(u64)) -> io::Result<()> {
            unreachable!()
        }
        let root = folder();
        let updater = Updater::with(&root, "0.1.0-dev", fetch, keyfold_update::check);
        updater.set_auto(true).unwrap();
        let status = updater.check_now();
        assert_eq!((&status["supported"], &status["job"]), (&json!(false), &json!("idle")));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_program_is_replaced_in_place_and_can_be_put_back() {
        let root = folder();
        let (exe, installer) = (root.join("My Keyfold.exe"), root.join("download"));
        fs::write(&exe, b"this version").unwrap();
        fs::write(&installer, b"cut off").unwrap();
        assert!(replace(&exe, &installer, &offer()).is_err());
        assert_eq!(fs::read(&exe).unwrap(), b"this version");
        fs::write(&installer, PROGRAM).unwrap();
        let undo = replace(&exe, &installer, &offer()).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), PROGRAM);
        assert_eq!(fs::read(beside(&exe, OLD)).unwrap(), b"this version");
        undo();
        assert_eq!(fs::read(&exe).unwrap(), b"this version");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 2, "nothing is left behind");
        fs::remove_dir_all(root).unwrap();
    }
}
