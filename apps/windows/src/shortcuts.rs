//! Local desktop preferences and notifications to authenticated Edge app windows.
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use keyfold_shortcuts::{ACTIONS, Action, Bindings, Desktop, Error, SETTINGS_KEY, load_bindings, validate};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::storage::atomic_write;
use crate::vault::VaultController;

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

struct State {
    path: PathBuf,
    bindings: Bindings,
    registered: BTreeSet<u16>,
    revision: u64,
    event: &'static str,
    captured: u16,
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
}

impl Shared {
    fn notify(&self, state: &mut State, event: &'static str, captured: u16) {
        state.revision += 1;
        state.event = event;
        state.captured = captured;
        self.changed.notify_all();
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
                #[cfg(windows)]
                window: native::Window::default(),
            }),
            changed: Condvar::new(),
        });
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
            revision: 0, event: "", captured: 0,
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
}
