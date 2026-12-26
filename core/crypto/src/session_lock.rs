//! Shared desktop rules for idle locking and for unlock requests from a paired browser.
//! Callers measure elapsed time with a clock that keeps running during system sleep.

/// Supported idle periods, in minutes. There is deliberately no "never".
pub const MINUTES: [i32; 4] = [1, 5, 15, 30];
pub const DEFAULT_MINUTES: i32 = 5;
/// After a person dismisses the system prompt, a browser may only show the window for this long.
pub const CANCEL_COOLDOWN_SECS: i64 = 15;

/// A missing, damaged or unsupported preference falls back to the default.
#[must_use]
pub fn minutes(saved: i32) -> i32 {
    if MINUTES.contains(&saved) { saved } else { DEFAULT_MINUTES }
}

/// Seconds left before the session must lock. Zero means lock now.
#[must_use]
pub fn remaining(saved: i32, idle_secs: i64) -> i64 {
    let period = i64::from(minutes(saved)) * 60;
    // A clock that moved backwards cannot extend the session.
    if idle_secs < 0 { 0 } else { period.saturating_sub(idle_secs).max(0) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnlockAction {
    /// A system prompt is already visible. Never stack another one.
    Wait,
    /// Ask for Touch ID, Windows Hello or the system password.
    Prompt,
    /// Bring the desktop unlock screen forward for the master password.
    Window,
}

/// Decide what a verified, paired browser's request may show on the desktop.
#[must_use]
pub fn unlock_action(
    prompting: bool, quick_unlock: bool, use_password: bool, secs_since_cancel: Option<i64>,
) -> UnlockAction {
    if use_password {
        return UnlockAction::Window;
    }
    if prompting {
        return UnlockAction::Wait;
    }
    let cooling = secs_since_cancel.is_some_and(|secs| secs < CANCEL_COOLDOWN_SECS);
    if quick_unlock && !cooling { UnlockAction::Prompt } else { UnlockAction::Window }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_deadline_is_exact_and_preferences_fail_closed() {
        for choice in MINUTES {
            let period = i64::from(choice) * 60;
            assert_eq!(remaining(choice, 0), period);
            assert_eq!(remaining(choice, period - 1), 1);
            assert_eq!(remaining(choice, period), 0);
            assert_eq!(remaining(choice, i64::MAX), 0);
            assert_eq!(remaining(choice, -1), 0);
            assert_eq!(remaining(choice, i64::MIN), 0);
        }
        for invalid in [i32::MIN, -1, 0, 2, 60, i32::MAX] {
            assert_eq!(minutes(invalid), DEFAULT_MINUTES);
        }
    }

    #[test]
    fn browser_requests_never_stack_or_repeat_dismissed_prompts() {
        use UnlockAction::*;
        assert_eq!(unlock_action(false, true, false, None), Prompt);
        assert_eq!(unlock_action(false, false, false, None), Window);
        assert_eq!(unlock_action(false, true, true, None), Window);
        assert_eq!(unlock_action(false, true, false, Some(0)), Window);
        assert_eq!(unlock_action(false, true, false, Some(CANCEL_COOLDOWN_SECS - 1)), Window);
        assert_eq!(unlock_action(false, true, false, Some(CANCEL_COOLDOWN_SECS)), Prompt);
        for quick in [false, true] {
            assert_eq!(unlock_action(true, quick, false, Some(0)), Wait);
            // Choosing the master password always wins over a visible prompt.
            assert_eq!(unlock_action(true, quick, true, None), Window);
        }
    }
}
