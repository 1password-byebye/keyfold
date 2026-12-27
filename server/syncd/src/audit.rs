//! Sanitized append-only security audit log for `keyfold-syncd`.
//!
//! Security invariant (`protocol/README.md`):
//! NEVER records Authorization headers, Bearer tokens, admin secrets, or request bodies.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::security::{enforce_private_file_mode, json_escape, now_unix_secs, sanitize_label};

const MAX_MEMORY_ENTRIES: usize = 1000;
const MAX_LOG_FILE_BYTES: u64 = 5 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct AuditEntry {
    pub ts_unix: u64,
    pub client_ip: String,
    pub method: String,
    pub action: String,
    pub status: u16,
    pub actor: String,
    pub detail: String,
}

impl AuditEntry {
    /// One line of `audit.log`. `sanitize_label` already removed tabs and line breaks.
    fn to_line(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.ts_unix, self.client_ip, self.method, self.action, self.status, self.actor, self.detail
        )
    }

    /// Lines written by earlier versions use another layout and are skipped.
    fn from_line(line: &str) -> Option<Self> {
        let mut parts = line.split('\t');
        let mut next = || parts.next();
        let entry = Self {
            ts_unix: next()?.parse().ok()?,
            client_ip: next()?.to_string(),
            method: next()?.to_string(),
            action: next()?.to_string(),
            status: next()?.parse().ok()?,
            actor: next()?.to_string(),
            detail: next()?.to_string(),
        };
        next().is_none().then_some(entry)
    }

    pub fn to_json(&self) -> String {
        format!(
            r#"{{"ts_unix":{},"client_ip":"{}","method":"{}","action":"{}","status":{},"actor":"{}","detail":"{}"}}"#,
            self.ts_unix,
            json_escape(&self.client_ip),
            json_escape(&self.method),
            json_escape(&self.action),
            self.status,
            json_escape(&self.actor),
            json_escape(&self.detail),
        )
    }
}

#[derive(Debug)]
pub struct AuditLog {
    file_path: PathBuf,
    recent: Mutex<VecDeque<AuditEntry>>,
}

impl AuditLog {
    /// Reads back the latest entries, so the console still shows them after a restart.
    pub fn new(data_dir: &Path) -> Self {
        let log = Self {
            file_path: data_dir.join("audit.log"),
            recent: Mutex::new(VecDeque::with_capacity(MAX_MEMORY_ENTRIES)),
        };
        let text = log.full_log();
        let text = String::from_utf8_lossy(&text);
        if let Ok(mut recent) = log.recent.lock() {
            let mut latest: Vec<_> =
                text.lines().rev().filter_map(AuditEntry::from_line).take(MAX_MEMORY_ENTRIES).collect();
            latest.reverse();
            recent.extend(latest);
        }
        log
    }

    fn rotated_path(&self) -> PathBuf {
        self.file_path.with_extension("log.1")
    }

    /// Both files, oldest first. Rotation keeps this below twice `MAX_LOG_FILE_BYTES`.
    pub fn full_log(&self) -> Vec<u8> {
        let mut out = fs::read(self.rotated_path()).unwrap_or_default();
        out.extend(fs::read(&self.file_path).unwrap_or_default());
        out
    }

    pub fn record(
        &self,
        client_ip: &str,
        method: &str,
        action: &str,
        status: u16,
        actor: &str,
        detail: &str,
    ) {
        let entry = AuditEntry {
            ts_unix: now_unix_secs(),
            client_ip: sanitize_label(client_ip, 64),
            method: sanitize_label(method, 16),
            action: sanitize_label(action, 96),
            status,
            actor: sanitize_label(actor, 64),
            detail: sanitize_label(detail, 128),
        };

        if let Ok(mut guard) = self.recent.lock() {
            if guard.len() >= MAX_MEMORY_ENTRIES {
                guard.pop_front();
            }
            guard.push_back(entry.clone());
        }

        // Rotate if file exceeds 5 MiB so logs cannot fill NAS volume.
        if let Ok(meta) = fs::metadata(&self.file_path)
            && meta.len() >= MAX_LOG_FILE_BYTES
        {
            let rotated = self.rotated_path();
            let _ = fs::rename(&self.file_path, &rotated);
            enforce_private_file_mode(&rotated);
        }

        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.file_path)
        {
            let _ = writeln!(f, "{}", entry.to_line());
            enforce_private_file_mode(&self.file_path);
        }
    }

    pub fn recent(&self) -> Vec<AuditEntry> {
        self.recent
            .lock()
            .map(|g| g.iter().rev().cloned().collect())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_survive_a_restart() -> std::io::Result<()> {
        let dir = std::env::temp_dir().join(format!("keyfold-audit-{}", crate::security::random_hex::<8>()?));
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("audit.log"), "[1] ip=::1 GET /old -> 200 actor=a b c\n")?;
        let log = AuditLog::new(&dir);
        assert!(log.recent().is_empty());
        log.record("::1", "PUT", "/v0/x", 201, "Tom's\tiPhone", "stored");
        log.record("::1", "GET", "/v0/x", 200, "Mac mini", "");
        let again = AuditLog::new(&dir).recent();
        assert_eq!(again.len(), 2);
        assert!(again.first().is_some_and(|e| e.actor == "Mac mini" && e.detail.is_empty()));
        assert!(again.get(1).is_some_and(|e| e.actor == "Tom'siPhone" && e.status == 201));
        fs::remove_dir_all(dir)
    }
}
