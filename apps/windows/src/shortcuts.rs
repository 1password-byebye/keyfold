//! Local desktop preferences and notifications to authenticated Edge app windows.
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use keyfold_crypto::session_lock::{UnlockAction, unlock_action};
use keyfold_shortcuts::{ACTIONS, Action, Bindings, Desktop, Error, SETTINGS_KEY, load_bindings, validate};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::storage::atomic_write;
use crate::vault::{BrowserUnlock, UnlockHost, VaultController};

#[cfg(windows)]
mod native;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Change {
    action: String,
    code: u16,
    session_epoch: u64,
}

fn name(action: Action) -> &'static str {
    match action {
        Action::Show => "show",
        Action::QuickSearch => "quick",
        Action::GlobalLock => "globalLock",
        Action::Lock => "lock",
        Action::Find => "find",
        Action::NewItem => "newItem",
        Action::Sync => "sync",
        Action::NewIdentity => "newIdentity",
        Action::Migration => "migration",
        Action::OpenSettings => "settings",
    }
}

fn defaults() -> Bindings {
    load_bindings(Desktop::Windows, &[])
}

const FAILED: &str = "shortcut.failed";

/// The system prompt on screen, and the paired browser that is waiting for the user.
#[derive(Default)]
struct Unlock {
    asked: Option<Instant>,
    verifying: bool,
    cancelled: Option<Instant>,
    /// When a browser asked, and the window to return to once the vault is open.
    browser: Option<(Instant, usize)>,
}

impl Unlock {
    /// A window that never came forward cannot start its prompt, so do not wait for it.
    fn prompting(&self) -> bool {
        self.verifying || self.asked.is_some_and(|at| at.elapsed() < Duration::from_secs(8))
    }

    /// The desktop returns to the browser only while the request is still fresh.
    fn finish(&mut self, unlocked: bool) -> Option<usize> {
        self.asked = None;
        self.verifying = false;
        if !unlocked {
            self.cancelled = Some(Instant::now());
            return None;
        }
        self.cancelled = None;
        self.browser.take().filter(|(at, _)| at.elapsed() < Duration::from_secs(120)).map(|(_, window)| window)
    }
}

struct State {
    path: PathBuf,
    bindings: Bindings,
    registered: BTreeSet<u16>,
    revision: u64,
    event: &'static str,
    captured: u16,
    unlock: Unlock,
    #[cfg(windows)]
    window: native::Window,
}

impl State {
    fn snapshot(&self) -> Value {
        let rows: Vec<_> = ACTIONS.into_iter().zip(self.bindings).map(|(action, code)| {
            json!({
                "action": name(action), "code": code, "global": action.global(),
                "unavailable": action.global() && code != 0 && !self.registered.contains(&code)
            })
        }).collect();
        json!({ "rows": rows, "settingsKey": SETTINGS_KEY, "revision": self.revision,
            "event": self.event, "captured": self.captured })
    }

    fn apply(&mut self, change: Option<Change>, register: impl Fn(u16) -> bool, unregister: impl Fn(u16)) -> Result<(), String> {
        let mut proposed = self.bindings;
        let mut edited = None;
        if let Some(ref change) = change {
            if change.action == "reset" {
                proposed = defaults();
            } else {
                let (_, slot) = ACTIONS.into_iter().zip(&mut proposed)
                    .find(|(a, _)| name(*a) == change.action).ok_or("shortcut.invalid")?;
                *slot = change.code;
                edited = Some(change.code);
            }
            validate(Desktop::Windows, &proposed).map_err(|error| match error {
                Error::Invalid => "shortcut.invalid",
                Error::Reserved => "shortcut.reserved",
                Error::Duplicate => "shortcut.duplicate",
            })?;
        }

        // Keep the old registrations until both registration and persistence have succeeded.
        let wanted: BTreeSet<_> = ACTIONS.into_iter().zip(proposed)
            .filter_map(|(action, key)| (action.global() && key != 0).then_some(key)).collect();
        let mut added = BTreeSet::new();
        for &key in wanted.difference(&self.registered) {
            if register(key) {
                added.insert(key);
            } else if edited == Some(key) {
                added.into_iter().for_each(unregister);
                return Err("shortcut.occupied".into());
            }
        }
        if change.is_some() {
            let data = serde_json::to_vec(&proposed).map_err(|_| FAILED)?;
            if atomic_write(&self.path, &data).is_err() {
                added.into_iter().for_each(unregister);
                return Err(FAILED.into());
            }
        }
        self.registered.difference(&wanted).copied().for_each(unregister);
        self.registered.retain(|key| wanted.contains(key));
        self.registered.extend(added);
        self.bindings = proposed;
        Ok(())
    }
}

struct Shared {
    vault: Arc<VaultController>,
    state: Mutex<State>,
    changed: Condvar,
    #[cfg(windows)]
    port: Option<u16>,
}

impl Shared {
    fn notify(&self, state: &mut State, event: &'static str, captured: u16) {
        state.revision += 1;
        state.event = event;
        state.captured = captured;
        self.changed.notify_all();
    }

    /// The vault has already checked the browser's pairing proof. Reply at once: the browser
    /// polls for the result, because the user may take longer than one request may last.
    fn show_unlock(self: &Arc<Self>, request: Option<BrowserUnlock>) -> Option<&'static str> {
        let mut state = self.state.lock().ok()?;
        let prompting = state.unlock.prompting();
        let Some(request) = request else { return prompting.then_some("prompting") };
        let since_cancel = state.unlock.cancelled.map(|at| i64::try_from(at.elapsed().as_secs()).unwrap_or(i64::MAX));
        let action = unlock_action(prompting, request.quick, request.use_password, since_cancel);
        if action == UnlockAction::Wait { return Some("prompting"); }
        #[cfg(windows)]
        let browser = native::foreground();
        #[cfg(not(windows))]
        let browser = 0;
        state.unlock.browser = Some((Instant::now(), browser));
        let device = action == UnlockAction::Prompt;
        state.unlock.asked = device.then(Instant::now);
        // The page hears about the request before it gains focus, so that asking for the
        // master password does not start Windows Hello. This event also clears an idle session.
        self.vault.take_idle_lock();
        self.notify(&mut state, if device { "unlock" } else { "unlockPassword" }, 0);
        #[cfg(windows)]
        if let Some(port) = self.port {
            let shared = self.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(150));
                if let Ok(state) = shared.state.lock() {
                    state.window.show(port, if device { "" } else { "#password" });
                }
            });
        }
        Some(if device { "prompting" } else { "window" })
    }

    fn update(&self, change: Change, register: impl Fn(u16) -> bool, unregister: impl Fn(u16)) -> Result<Value, String> {
        let mut state = self.state.lock().map_err(|_| FAILED)?;
        if self.vault.active_unlocked_session_epoch().ok() != Some(change.session_epoch) {
            return Err("extension.locked".into());
        }
        state.apply(Some(change), register, unregister)?;
        self.notify(&mut state, "changed", 0);
        Ok(state.snapshot())
    }
}

pub(crate) struct Shortcuts {
    shared: Arc<Shared>,
    #[cfg(windows)]
    worker: Option<native::Worker>,
}

impl Shortcuts {
    pub(crate) fn new(vault: Arc<VaultController>, _port: u16, _desktop: bool) -> Self {
        let path = vault.storage().root_dir().join("shortcuts-v1.json");
        let saved = std::fs::read(&path).ok()
            .and_then(|data| serde_json::from_slice::<Vec<u16>>(&data).ok()).unwrap_or_default();
        let bindings = load_bindings(Desktop::Windows, &saved);
        let shared = Arc::new(Shared {
            vault,
            state: Mutex::new(State {
                path, bindings, registered: BTreeSet::new(), revision: 0, event: "", captured: 0,
                unlock: Unlock::default(),
                #[cfg(windows)]
                window: native::Window::default(),
            }),
            changed: Condvar::new(),
            #[cfg(windows)]
            port: _desktop.then_some(_port),
        });
        let host = Arc::downgrade(&shared);
        shared.vault.set_unlock_host(UnlockHost(Box::new(move |request| host.upgrade()?.show_unlock(request))));
        #[cfg(windows)]
        let worker = _desktop.then(|| native::Worker::start(shared.clone(), _port)).flatten();
        Self {
            shared,
            #[cfg(windows)]
            worker,
        }
    }

    pub(crate) fn current(&self, after: Option<u64>) -> Result<Value, String> {
        let state = self.shared.state.lock().map_err(|_| FAILED)?;
        let (state, _) = self.shared.changed.wait_timeout_while(state, Duration::from_secs(20),
            |s| Some(s.revision) == after).map_err(|_| FAILED)?;
        Ok(state.snapshot())
    }

    pub(crate) fn update(&self, change: Change) -> Result<Value, String> {
        #[cfg(windows)]
        if let Some(worker) = &self.worker {
            return worker.update(change);
        }
        // Test/headless hosts never claim system-wide keys.
        self.shared.update(change, |_| false, |_| {})
    }

    /// Runs the system prompt or a password check, and sends the user back to a waiting browser.
    pub(crate) fn unlock<T>(&self, device: bool, attempt: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
        if device && let Ok(mut state) = self.shared.state.lock() {
            state.unlock.verifying = true;
        }
        let result = attempt();
        // A wrong password is not a dismissed prompt.
        if (device || result.is_ok()) && let Ok(mut state) = self.shared.state.lock()
            && let Some(_window) = state.unlock.finish(result.is_ok())
        {
            #[cfg(windows)]
            native::activate(_window);
        }
        result
    }

    pub(crate) fn lock_if_idle(&self) {
        self.shared.vault.stay_unlocked(false);
        if let Ok(mut state) = self.shared.state.lock() && self.shared.vault.take_idle_lock() {
            self.shared.notify(&mut state, "lock", 0);
        }
    }

    pub(crate) fn focus(&self, _recording: bool) {
        #[cfg(windows)]
        if self.worker.is_some() && let Ok(mut state) = self.shared.state.lock() {
            state.window.focus(_recording);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn occupied_hotkey_keeps_previous_registration_and_saved_binding() -> Result<(), String> {
        let path = std::env::temp_dir().join(format!("kf-shortcuts-{}.json", uuid::Uuid::new_v4()));
        let mut state = State {
            path: path.clone(), bindings: defaults(), registered: BTreeSet::new(),
            revision: 0, event: "", captured: 0, unlock: Unlock::default(),
            #[cfg(windows)]
            window: native::Window::default(),
        };
        let keys = RefCell::new(BTreeSet::new());
        let register = |code| code != 0x54b && keys.borrow_mut().insert(code);
        let unregister = |code| { keys.borrow_mut().remove(&code); };
        let change = |code| Some(Change { action: "globalLock".into(), code, session_epoch: 0 });
        state.apply(None, register, unregister)?;
        assert!(keys.borrow().contains(&0x34c));
        state.apply(change(0x54e), register, unregister)?;
        assert!(!keys.borrow().contains(&0x34c));
        let saved = std::fs::read(&path).map_err(|e| e.to_string())?;
        assert_eq!(state.apply(change(0x54b), register, unregister), Err("shortcut.occupied".into()));
        assert!(keys.borrow().contains(&0x54e));
        assert_eq!(std::fs::read(&path).ok(), Some(saved));
        state.apply(change(0), register, unregister)?;
        assert!(!keys.borrow().contains(&0x54e));
        assert!(keys.borrow().contains(&0x320));
        std::fs::remove_file(&path).map_err(|e| e.to_string())
    }

    #[test]
    fn an_idle_lock_clears_open_windows_whoever_noticed_it() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("kf-idle-event-{}", uuid::Uuid::new_v4()));
        let vault = VaultController::open(dir.clone(), None, None)?;
        vault.create_identity("Test", crate::models::IdentityGlyph::User, "local-only-idle-event!")?;
        let shortcuts = Shortcuts::new(vault.clone(), 0, false);
        let seen = || shortcuts.shared.state.lock().map(|state| (state.event, state.revision)).unwrap_or_default();
        shortcuts.lock_if_idle();
        assert_eq!(seen(), ("", 0));
        vault.set_idle_secs(300);
        assert!(!vault.stay_unlocked(true)); // A late click got there before the timer.
        shortcuts.lock_if_idle();
        shortcuts.lock_if_idle();
        assert_eq!(seen(), ("lock", 1));
        drop((shortcuts, vault));
        std::fs::remove_dir_all(dir).map_err(|e| e.to_string())
    }

    #[test]
    fn unlock_request_follows_the_prompt_until_it_ends_and_backs_off_after_a_cancel() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("kf-unlock-host-{}", uuid::Uuid::new_v4()));
        let vault = VaultController::open(dir.clone(), None, None)?;
        let shortcuts = Shortcuts::new(vault, 0, false);
        let ask = |use_password, quick| shortcuts.shared.show_unlock(Some(BrowserUnlock { use_password, quick }));
        let poll = || shortcuts.shared.show_unlock(None);
        let event = || shortcuts.shared.state.lock().map(|state| state.event).unwrap_or_default();

        assert_eq!(poll(), None);
        assert_eq!(ask(false, true), Some("prompting"));
        assert_eq!((event(), poll()), ("unlock", Some("prompting")));
        // The prompt stays reported until opening the vault has finished, then the cancel shows.
        let cancelled = shortcuts.unlock(true, || {
            assert_eq!(poll(), Some("prompting"));
            Err::<(), _>("cancelled".to_string())
        });
        assert!(cancelled.is_err());
        assert_eq!(poll(), None);
        // Asking again right away must not put the same prompt back in front of the user.
        assert_eq!(ask(false, true), Some("window"));
        assert_eq!(event(), "unlockPassword");

        // A mistyped password keeps the cooldown; a successful unlock ends it.
        assert!(shortcuts.unlock(false, || Err::<(), _>("wrong".to_string())).is_err());
        assert_eq!(ask(false, true), Some("window"));
        shortcuts.unlock(false, || Ok(()))?;
        assert_eq!(ask(false, false), Some("window"));
        assert_eq!(ask(false, true), Some("prompting"));
        assert_eq!(ask(true, true), Some("window"));
        drop(shortcuts);
        std::fs::remove_dir_all(dir).map_err(|e| e.to_string())
    }
}
