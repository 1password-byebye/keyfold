//! Tells somebody about problems that would otherwise wait until the console is opened.
//!
//! The server does not know how to reach a person. The package and the container each provide a
//! program for that, which receives only the kind of problem, never names or data.

use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use crate::admin::{backup_plan, cached_disk_space};
use crate::status::DiskSpace;
use crate::{Ordering, StoreState, now_unix_secs};

const RETRY_SECS: u64 = 3600;
const HOOK_TIMEOUT_SECS: u64 = 30;

/// Waits for the program, so a failure can be shown and tried again.
pub(crate) fn run_hook(hook: &Path, args: &[&str]) -> bool {
    let Ok(mut child) = Command::new(hook).args(args).stdin(Stdio::null()).stdout(Stdio::null()).spawn() else {
        return false;
    };
    for _ in 0..HOOK_TIMEOUT_SECS * 10 {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => thread::sleep(Duration::from_millis(100)),
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    false
}

/// The console warns at the same level. The margin keeps a value near the limit from alerting
/// again and again.
fn disk_is_low(disk: DiskSpace, already_reported: bool) -> bool {
    let limit = (disk.total_bytes / 20).max(1 << 30);
    disk.total_bytes > 0 && disk.free_bytes < if already_reported { limit + limit / 5 } else { limit }
}

/// Sends one message per problem. A solved problem can be reported again when it comes back.
pub(crate) fn check(state: &StoreState, now: u64) {
    let Some(hook) = state.config.hook.as_deref() else { return };
    let reported = state.console_state.reported_problems();
    let was = |kind: &str| reported.iter().any(|k| k == kind);
    let mut problems = Vec::new();
    if backup_plan(state).every_days > 0 && state.console_state.nas_backup().error.is_some() {
        problems.push("backup");
    }
    if state.console_state.last_scrub().is_some_and(|r| !r.is_healthy()) {
        problems.push("data");
    }
    if cached_disk_space(state).is_some_and(|d| disk_is_low(d, was("disk"))) {
        problems.push("disk");
    }

    let may_send = now >= state.alert_retry_at.load(Ordering::Relaxed);
    let mut failed = false;
    let mut next = Vec::new();
    for kind in problems {
        if !was(kind) {
            if !may_send {
                continue;
            }
            let sent = run_hook(hook, &["notify", kind]);
            state.audit.record("-", "POST", "/admin/api/alert", if sent { 200 } else { 502 }, "schedule", kind);
            if !sent {
                failed = true;
                continue;
            }
        }
        next.push(kind.to_string());
    }
    if may_send {
        state.alert_retry_at.store(if failed { now + RETRY_SECS } else { 0 }, Ordering::Relaxed);
    }
    if next != reported {
        state.console_state.record_reported_problems(next);
    }
}

pub(crate) fn json(state: &StoreState) -> String {
    if state.config.hook.is_none() {
        return "null".to_string();
    }
    format!(r#"{{"failed":{}}}"#, state.alert_retry_at.load(Ordering::Relaxed) > now_unix_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn low_disk_matches_the_console_and_does_not_flap() {
        let disk = |free_mib: u64, total_gib: u64| DiskSpace { free_bytes: free_mib << 20, total_bytes: total_gib << 30 };
        assert!(disk_is_low(disk(1000, 10), false)); // 1 GiB at least
        assert!(!disk_is_low(disk(1100, 10), false));
        assert!(disk_is_low(disk(1100, 10), true));
        assert!(!disk_is_low(disk(1300, 10), true));
        assert!(disk_is_low(disk(4 << 10, 100), false)); // 5 %
        assert!(!disk_is_low(disk(6 << 10, 100), false));
        assert!(!disk_is_low(DiskSpace { free_bytes: 0, total_bytes: 0 }, false));
    }
}
