//! What the console shows about the health of this NAS: the last disk check, the last completed
//! backup and the free disk space.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use crate::archive::IntegrityReport;
use crate::nas_backup::{LastRun, is_backup_name};
use crate::security::is_valid_space_id;
use crate::settings::write_private;

#[derive(Clone, Debug, Default)]
struct Remembered {
    last_backup_unix: Option<u64>,
    last_scrub: Option<IntegrityReport>,
    nas_backup: LastRun,
    /// Problems that a notification was already sent for.
    reported: Vec<String>,
}

/// Survives restarts, so a problem found by a scheduled check stays visible.
#[derive(Debug)]
pub struct ConsoleState {
    path: PathBuf,
    values: Mutex<Remembered>,
}

impl ConsoleState {
    pub fn load(data_dir: &Path) -> Self {
        let path = data_dir.join("console-state.tsv");
        let values = fs::read_to_string(&path).map(|text| parse(&text)).unwrap_or_default();
        Self { path, values: Mutex::new(values) }
    }

    pub fn last_backup_unix(&self) -> Option<u64> {
        self.values.lock().ok()?.last_backup_unix
    }

    pub fn last_scrub(&self) -> Option<IntegrityReport> {
        self.values.lock().ok()?.last_scrub.clone()
    }

    pub fn last_scrub_unix(&self) -> Option<u64> {
        self.last_scrub().map(|r| r.checked_at_unix)
    }

    pub fn nas_backup(&self) -> LastRun {
        self.values.lock().map(|v| v.nas_backup.clone()).unwrap_or_default()
    }

    pub fn record_nas_backup(&self, run: LastRun) {
        self.update(|v| v.nas_backup = run);
    }

    pub fn reported_problems(&self) -> Vec<String> {
        self.values.lock().map(|v| v.reported.clone()).unwrap_or_default()
    }

    pub fn record_reported_problems(&self, kinds: Vec<String>) {
        self.update(|v| v.reported = kinds);
    }

    pub fn record_backup(&self, at_unix: u64) {
        self.update(|v| v.last_backup_unix = Some(at_unix));
    }

    pub fn record_scrub(&self, report: &IntegrityReport) {
        self.update(|v| v.last_scrub = Some(report.clone()));
    }

    fn update(&self, change: impl FnOnce(&mut Remembered)) {
        if let Ok(mut values) = self.values.lock() {
            change(&mut values);
            let _ = write_private(&self.path, render(&values).as_bytes());
        }
    }
}

fn render(values: &Remembered) -> String {
    let mut out = String::new();
    if let Some(at) = values.last_backup_unix {
        out.push_str(&format!("backup\t{at}\n"));
    }
    if let Some(r) = &values.last_scrub {
        out.push_str(&format!(
            "scrub\t{}\t{}\t{}\t{}\t{}\n",
            r.checked_at_unix,
            r.spaces_checked,
            r.objects_checked,
            r.root_wraps_checked,
            r.corrupted_items.join(",")
        ));
    }
    let b = &values.nas_backup;
    if b.at_unix > 0 {
        out.push_str(&format!(
            "nas\t{}\t{}\t{}\t{}\t{}\n",
            b.at_unix,
            b.ok_unix,
            b.error.as_deref().unwrap_or(""),
            b.content,
            b.file
        ));
    }
    if !values.reported.is_empty() {
        out.push_str(&format!("reported\t{}\n", values.reported.join(",")));
    }
    out
}

fn parse(text: &str) -> Remembered {
    let mut values = Remembered::default();
    for line in text.lines() {
        match line.split('\t').collect::<Vec<_>>().as_slice() {
            ["backup", at] => values.last_backup_unix = at.parse().ok(),
            ["reported", kinds] => values.reported = kinds.split(',').map(str::to_string).collect(),
            ["scrub", at, spaces, objects, wraps, corrupted] => {
                if let (Ok(checked_at_unix), Ok(spaces_checked), Ok(objects_checked), Ok(root_wraps_checked)) =
                    (at.parse(), spaces.parse(), objects.parse(), wraps.parse())
                {
                    values.last_scrub = Some(IntegrityReport {
                        checked_at_unix,
                        spaces_checked,
                        objects_checked,
                        root_wraps_checked,
                        corrupted_items: corrupted
                            .split(',')
                            .filter(|v| *v == "spaces" || is_valid_space_id(v))
                            .map(str::to_string)
                            .collect(),
                    });
                }
            }
            ["nas", at, ok, error, content, file] => {
                if let (Ok(at_unix), Ok(ok_unix)) = (at.parse(), ok.parse()) {
                    values.nas_backup = LastRun {
                        at_unix,
                        ok_unix,
                        error: Some(error.to_string()).filter(|e| !e.is_empty()),
                        content: content.to_string(),
                        file: if is_backup_name(file) { file.to_string() } else { String::new() },
                    };
                }
            }
            _ => {}
        }
    }
    values
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskSpace {
    pub free_bytes: u64,
    pub total_bytes: u64,
}

/// The standard library has no call for this and the crate forbids unsafe code, so ask `df`.
/// Both DSM and the Alpine image ship it. Callers treat `None` as unknown.
pub fn disk_space(path: &Path) -> Option<DiskSpace> {
    let out = Command::new("df").arg("-Pk").arg(path).output().ok()?;
    if !out.status.success() {
        return None;
    }
    parse_df(std::str::from_utf8(&out.stdout).ok()?)
}

fn parse_df(text: &str) -> Option<DiskSpace> {
    // Volume names may contain spaces. The capacity column is the first one ending in `%`.
    let fields: Vec<&str> = text.lines().nth(1)?.split_whitespace().collect();
    let percent = fields.iter().position(|f| f.ends_with('%'))?;
    let kib = |back: usize| fields.get(percent.checked_sub(back)?)?.parse::<u64>().ok();
    Some(DiskSpace {
        free_bytes: kib(1)?.saturating_mul(1024),
        total_bytes: kib(3)?.saturating_mul(1024),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembers_results_across_restarts() {
        let space = "sp_0123456789abcdef0123456789abcdef";
        let values = Remembered {
            last_backup_unix: Some(7),
            last_scrub: Some(IntegrityReport {
                checked_at_unix: 9,
                spaces_checked: 2,
                objects_checked: 30,
                root_wraps_checked: 1,
                corrupted_items: vec![space.into()],
            }),
            nas_backup: LastRun {
                at_unix: 12,
                ok_unix: 11,
                error: Some("disk_full".into()),
                content: "ab".into(),
                file: "keyfold-backup-20261227-100600Z.tar".into(),
            },
            reported: vec!["backup".into(), "disk".into()],
        };
        let back = parse(&render(&values));
        assert_eq!(back.last_backup_unix, Some(7));
        assert_eq!(back.nas_backup, values.nas_backup);
        assert_eq!(back.reported, values.reported);
        let Some(scrub) = back.last_scrub else {
            assert!(back.last_scrub.is_some());
            return;
        };
        assert_eq!((scrub.checked_at_unix, scrub.objects_checked), (9, 30));
        assert_eq!(scrub.corrupted_items, [space]);
        assert!(!scrub.is_healthy());
        assert!(parse("scrub\tx\t\nnoise\nbackup\tzz").last_scrub.is_none());
    }

    #[test]
    fn reads_df_output() {
        let dsm = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vg1/volume_1 1000 250 750 25% /volume1\n";
        assert_eq!(parse_df(dsm), Some(DiskSpace { free_bytes: 750 * 1024, total_bytes: 1000 * 1024 }));
        assert_eq!(parse_df("Filesystem\n"), None);
        assert!(disk_space(Path::new("/")).is_some_and(|d| d.total_bytes >= d.free_bytes));
    }
}
