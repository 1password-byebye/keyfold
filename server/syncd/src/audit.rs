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

const MAX_MEMORY_ENTRIES: usize = 200;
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
    pub fn new(data_dir: &Path) -> Self {
        Self {
            file_path: data_dir.join("audit.log"),
            recent: Mutex::new(VecDeque::with_capacity(MAX_MEMORY_ENTRIES)),
        }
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
            let rotated = self.file_path.with_extension("log.1");
            let _ = fs::rename(&self.file_path, &rotated);
            enforce_private_file_mode(&rotated);
        }

        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.file_path)
        {
            let _ = writeln!(
                f,
                "[{}] ip={} {} {} -> {} actor={} {}",
                entry.ts_unix,
                entry.client_ip,
                entry.method,
                entry.action,
                entry.status,
                entry.actor,
                entry.detail
            );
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
