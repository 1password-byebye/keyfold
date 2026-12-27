//! Scheduled copies of the encrypted data in a NAS shared folder, where Hyper Backup can reach them.
//!
//! The folder is shared with other programs and people, so only files whose names match exactly
//! what this module writes are ever listed, restored or removed.

use std::fs;
use std::io;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

use crate::archive::{EXPORT_PREFIX, export_offline};
use crate::security::{is_valid_space_id, sha256_hex};
use crate::status::disk_space;

/// Offered by the console. `0` turns the schedule off.
pub const EVERY_DAYS_CHOICES: [u64; 4] = [0, 1, 7, 30];
pub const KEEP_RANGE: RangeInclusive<usize> = 1..=60;
const RETRY_SECS: u64 = 3600;
const DAY_SECS: u64 = 24 * 3600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    pub every_days: u64,
    pub keep: usize,
}

impl Default for Plan {
    fn default() -> Self {
        Self { every_days: 1, keep: 7 }
    }
}

impl Plan {
    pub fn parse(every_days: &str, keep: &str) -> Option<Self> {
        Some(Self {
            every_days: every_days.parse().ok().filter(|v| EVERY_DAYS_CHOICES.contains(v))?,
            keep: keep.parse().ok().filter(|v| KEEP_RANGE.contains(v))?,
        })
    }

    pub fn is_due(&self, now: u64, last: &LastRun) -> bool {
        let wait = if last.error.is_some() { RETRY_SECS } else { self.every_days.saturating_mul(DAY_SECS) };
        self.every_days > 0 && now.saturating_sub(last.at_unix) >= wait
    }
}

/// The most recent attempt. The default value means none was made yet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LastRun {
    pub at_unix: u64,
    pub error: Option<String>,
    pub ok_unix: u64,
    /// Identifies the content of the newest finished copy.
    pub content: String,
    pub file: String,
}

#[derive(Clone, Debug)]
pub struct StoredBackup {
    pub name: String,
    pub bytes: u64,
    pub created_unix: u64,
}

/// `keyfold-backup-20261227-100600Z.tar`
fn file_name(unix: u64) -> String {
    // Days to a calendar date, after Howard Hinnant's `civil_from_days`.
    let (days, secs) = (unix / DAY_SECS, unix % DAY_SECS);
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "keyfold-backup-{year:04}{month:02}{day:02}-{:02}{:02}{:02}Z.tar",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

pub fn is_backup_name(name: &str) -> bool {
    let Some(stamp) = name.strip_prefix("keyfold-backup-").and_then(|n| n.strip_suffix("Z.tar")) else {
        return false;
    };
    stamp.len() == 15
        && stamp.bytes().enumerate().all(|(i, b)| if i == 8 { b == b'-' } else { b.is_ascii_digit() })
}

/// Newest first.
pub fn list(folder: &Path) -> Vec<StoredBackup> {
    let mut found: Vec<StoredBackup> = fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_str().filter(|n| is_backup_name(n))?.to_string();
            let meta = fs::symlink_metadata(entry.path()).ok().filter(fs::Metadata::is_file)?;
            let modified = meta.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?;
            Some(StoredBackup { name, bytes: meta.len(), created_unix: modified.as_secs() })
        })
        .collect();
    found.sort_by(|a, b| b.name.cmp(&a.name));
    found
}

pub fn find(folder: &Path, name: &str) -> Option<PathBuf> {
    list(folder).into_iter().find(|b| b.name == name).map(|b| folder.join(b.name))
}

/// Names and sizes identify the content, because records are immutable and named by their digest.
/// Only the key package can change in place, so it is hashed.
fn measure(data_dir: &Path) -> io::Result<(String, u64)> {
    let (mut lines, mut bytes) = (Vec::new(), 0u64);
    for space in fs::read_dir(data_dir.join("spaces"))? {
        let space = space?;
        let Some(id) = space.file_name().to_str().filter(|n| is_valid_space_id(n)).map(String::from) else {
            continue;
        };
        let wrap = fs::read(space.path().join("root-key.kfwrap")).unwrap_or_default();
        lines.push(format!("{id}/{}", sha256_hex(&wrap)));
        for object in fs::read_dir(space.path().join("objects")).into_iter().flatten() {
            let object = object?;
            let len = object.metadata()?.len();
            bytes = bytes.saturating_add(len);
            lines.push(format!("{id}/{}/{len}", object.file_name().to_string_lossy()));
        }
    }
    lines.sort();
    Ok((if lines.is_empty() { String::new() } else { sha256_hex(lines.join("\n").as_bytes()) }, bytes))
}

fn remove_partial_files(folder: &Path) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let partial = name
            .to_str()
            .and_then(|n| n.strip_prefix(EXPORT_PREFIX))
            .is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()));
        if partial {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Writes a new copy unless the newest one already has the same content, so unchanged days do not
/// push older versions out. The caller holds the writer lock. Older copies are removed only after
/// the new one is complete. An error returns the code shown in the console.
pub fn run(data_dir: &Path, folder: &Path, keep: usize, last: &LastRun, now: u64) -> LastRun {
    match store(data_dir, folder, keep, last, now) {
        Ok((content, file)) => LastRun { at_unix: now, error: None, ok_unix: now, content, file },
        Err(code) => LastRun { at_unix: now, error: Some(code.to_string()), ..last.clone() },
    }
}

fn store(
    data_dir: &Path,
    folder: &Path,
    keep: usize,
    last: &LastRun,
    now: u64,
) -> Result<(String, String), &'static str> {
    // DSM creates the folder. A missing one is deleted or still encrypted, and creating it here
    // would write to a place that nobody backs up.
    if !folder.is_dir() {
        return Err("backup_folder_missing");
    }
    remove_partial_files(folder);
    let (content, bytes) = measure(data_dir).map_err(|_| "backup_export_failed")?;
    if content.is_empty() {
        return Ok((String::new(), String::new()));
    }
    if content == last.content && find(folder, &last.file).is_some() {
        return Ok((content, last.file.clone()));
    }
    // Stay well clear of filling the volume that also holds the live data.
    if disk_space(folder).is_some_and(|d| d.free_bytes / 2 < bytes) {
        return Err("disk_full");
    }
    let name = file_name(now);
    export_offline(data_dir, &folder.join(&name)).map_err(|err| match err.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::NotFound => "backup_incomplete",
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => "disk_full",
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem => "backup_folder_denied",
        _ => "backup_export_failed",
    })?;
    for old in list(folder).into_iter().filter(|b| b.name != name).skip(keep.saturating_sub(1)) {
        let _ = fs::remove_file(folder.join(old.name));
    }
    Ok((content, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_calendar_dates_and_strict() {
        assert_eq!(file_name(0), "keyfold-backup-19700101-000000Z.tar");
        assert_eq!(file_name(951_782_400), "keyfold-backup-20000229-000000Z.tar");
        assert_eq!(file_name(1_798_365_960), "keyfold-backup-20261227-100600Z.tar");
        assert_eq!(file_name(1_798_761_599), "keyfold-backup-20261231-235959Z.tar");
        assert!(is_backup_name(&file_name(1_798_365_960)));
        for bad in [
            "", "keyfold-backup-.tar", "keyfold-backup-20261227-100600Z.tar.bak", "../keyfold-backup-20261227-100600Z.tar",
            "keyfold-backup-20261227x100600Z.tar", "keyfold-backup-2026122a-100600Z.tar", "photo.tar",
        ] {
            assert!(!is_backup_name(bad), "{bad}");
        }
    }

    #[test]
    fn plan_limits_and_schedule() {
        assert_eq!(Plan::parse("7", "4"), Some(Plan { every_days: 7, keep: 4 }));
        for (days, keep) in [("2", "4"), ("", "4"), ("1", "0"), ("1", "61"), ("-1", "4")] {
            assert_eq!(Plan::parse(days, keep), None, "{days} {keep}");
        }
        let daily = Plan::default();
        let ok = LastRun { at_unix: 1_000_000, ..LastRun::default() };
        assert!(daily.is_due(1_000_000, &LastRun::default()));
        assert!(!daily.is_due(1_000_000 + DAY_SECS - 1, &ok));
        assert!(daily.is_due(1_000_000 + DAY_SECS, &ok));
        let failed = LastRun { error: Some("disk_full".into()), ..ok.clone() };
        assert!(!daily.is_due(1_000_000 + RETRY_SECS - 1, &failed));
        assert!(daily.is_due(1_000_000 + RETRY_SECS, &failed));
        assert!(!Plan { every_days: 0, keep: 7 }.is_due(u64::MAX, &LastRun::default()));
    }
}
