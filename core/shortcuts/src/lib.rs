#![forbid(unsafe_code)]
//! Device preferences only. The low byte is an unshifted ASCII key, zero disables a binding.

pub const PRIMARY: u16 = 0x100; // Command on Mac, Ctrl on Windows
pub const SHIFT: u16 = 0x200;
pub const ALT: u16 = 0x400;
pub const MAC_CONTROL: u16 = 0x800;
/// Fixed, application-local Settings command, separate from the optional global shortcut.
pub const SETTINGS_KEY: u16 = PRIMARY | b',' as u16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Desktop {
    Mac,
    Windows,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Show,
    QuickSearch,
    GlobalLock,
    Lock,
    Find,
    NewItem,
    Sync,
    NewIdentity,
    Migration,
    OpenSettings,
}

use Action::*;

// Stable order for v1 preferences and the Apple ABI.
pub const ACTIONS: [Action; 10] = [
    Show, QuickSearch, GlobalLock, Lock, Find, NewItem, Sync, NewIdentity, Migration, OpenSettings,
];
pub type Bindings = [u16; ACTIONS.len()];

impl Action {
    pub fn global(self) -> bool {
        matches!(self, Show | QuickSearch | GlobalLock | OpenSettings)
    }

    pub fn default_binding(self, desktop: Desktop) -> u16 {
        match self {
            Show | OpenSettings => 0,
            QuickSearch => PRIMARY | SHIFT | u16::from(b' '),
            GlobalLock => PRIMARY | SHIFT | u16::from(b'L'),
            Lock => PRIMARY | u16::from(b'L'),
            Find => PRIMARY | u16::from(b'F'),
            NewItem => PRIMARY | u16::from(b'N'),
            Sync => PRIMARY | SHIFT | u16::from(b'S'),
            NewIdentity | Migration if desktop == Desktop::Windows => 0,
            NewIdentity => PRIMARY | SHIFT | u16::from(b'N'),
            Migration => PRIMARY | SHIFT | u16::from(b'I'),
        }
    }
}

/// The first v1 files predate the optional global Settings key. Preserve all nine bindings,
/// including explicit clears, when extending them. Reject incomplete or conflicting profiles.
pub fn load_bindings(desktop: Desktop, saved: &[u16]) -> Bindings {
    let defaults = ACTIONS.map(|action| action.default_binding(desktop));
    let mut keys = defaults;
    if (saved.len() == 9 || saved.len() == ACTIONS.len())
        && let Some(slots) = keys.get_mut(..saved.len())
    {
        slots.copy_from_slice(saved);
        if validate(desktop, &keys).is_ok() {
            return keys;
        }
    }
    defaults
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Reserved,
    Duplicate,
}

pub fn validate(desktop: Desktop, bindings: &Bindings) -> Result<(), Error> {
    for (i, &binding) in bindings.iter().enumerate() {
        if binding == 0 {
            continue;
        }
        let key = binding as u8;
        let mods = binding & !0xff;
        let allowed = PRIMARY | ALT | SHIFT | if desktop == Desktop::Mac { MAC_CONTROL } else { 0 };
        if mods & !allowed != 0 || mods & !SHIFT == 0
            || !(key.is_ascii_uppercase() || key.is_ascii_digit() || b" \\-=[];',./".contains(&key))
        {
            return Err(Error::Invalid);
        }
        // Preserve standard editing, window management and input source commands.
        if binding == SETTINGS_KEY
            || (mods == PRIMARY && b" ACVWXZ".contains(&key))
            || (mods == PRIMARY | SHIFT && b"WZ".contains(&key))
            || (mods == ALT && key == b' ')
            || (desktop == Desktop::Mac && (
                (mods == PRIMARY && b"HMQ".contains(&key))
                || (mods == MAC_CONTROL && key == b' ')
                || (mods == PRIMARY | MAC_CONTROL && b" QF".contains(&key))
                || (mods == PRIMARY | SHIFT && b"345Q".contains(&key))
            ))
            || (desktop == Desktop::Windows && (
                (mods == PRIMARY && b"RTY".contains(&key))
                || (mods == PRIMARY | SHIFT && b"INT".contains(&key))
            ))
        {
            return Err(Error::Reserved);
        }
        if bindings.iter().take(i).any(|&previous| previous == binding) {
            return Err(Error::Duplicate);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_action_can_be_disabled_or_reassigned_but_never_shadowed() {
        for desktop in [Desktop::Mac, Desktop::Windows] {
            let defaults = ACTIONS.map(|action| action.default_binding(desktop));
            assert_eq!(validate(desktop, &defaults), Ok(()));
            for i in 0..ACTIONS.len() {
                let mut bindings = defaults;
                let slot = bindings.get_mut(i).unwrap_or_else(|| unreachable!());
                *slot = 0;
                assert_eq!(validate(desktop, &bindings), Ok(()));
                for (key, result) in [
                    (PRIMARY | ALT | 92, Ok(())),
                    (PRIMARY | 67, Err(Error::Reserved)),
                    (SHIFT | 65, Err(Error::Invalid)),
                    (65, Err(Error::Invalid)),
                    (0x8121, Err(Error::Invalid)),
                    (PRIMARY, Err(Error::Invalid)),
                ] {
                    *bindings.get_mut(i).unwrap_or_else(|| unreachable!()) = key;
                    assert_eq!(validate(desktop, &bindings), result);
                }
                for (j, &key) in defaults.iter().enumerate() {
                    if i != j && key != 0 {
                        *bindings.get_mut(i).unwrap_or_else(|| unreachable!()) = key;
                        assert_eq!(validate(desktop, &bindings), Err(Error::Duplicate));
                    }
                }
            }
        }
    }

    #[test]
    fn platform_modifiers_and_reserved_combinations_are_distinct() {
        let mut keys = [0; ACTIONS.len()];
        keys[0] = MAC_CONTROL | u16::from(b'L');
        assert_eq!(validate(Desktop::Mac, &keys), Ok(()));
        assert_eq!(validate(Desktop::Windows, &keys), Err(Error::Invalid));
        keys[0] = PRIMARY | SHIFT | u16::from(b'N');
        assert_eq!(validate(Desktop::Mac, &keys), Ok(()));
        assert_eq!(validate(Desktop::Windows, &keys), Err(Error::Reserved));
        assert_eq!(ACTIONS.iter().filter(|a| a.global()).count(), 4);
    }

    #[test]
    fn settings_command_stays_reserved_and_older_preferences_keep_their_bindings() {
        for desktop in [Desktop::Mac, Desktop::Windows] {
            let defaults = load_bindings(desktop, &[]);
            let mut saved = defaults;
            saved[2] = PRIMARY | ALT | u16::from(b'K');
            saved[3] = 0;
            assert_eq!(ACTIONS[9], OpenSettings);
            assert_eq!(saved[9], 0);
            assert_eq!(load_bindings(desktop, &saved[..9]), saved);
            assert_eq!(load_bindings(desktop, &saved[..8]), defaults);
            saved[9] = PRIMARY | ALT | u16::from(b',');
            assert_eq!(load_bindings(desktop, &saved), saved);
            saved[9] = SETTINGS_KEY;
            assert_eq!(validate(desktop, &saved), Err(Error::Reserved));
            assert_eq!(load_bindings(desktop, &saved), defaults);
            saved[3] = saved[2];
            assert_eq!(load_bindings(desktop, &saved[..9]), defaults);
        }
    }
}
