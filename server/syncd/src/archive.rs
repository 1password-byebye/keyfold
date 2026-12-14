//! Blind ciphertext integrity scrub (SHA-256 + KFR1/KFW1 magic verification)
//! and pure-Rust POSIX ustar `.tar` encrypted archive exporter.
//!
//! Security invariants:
//! - Strictly NEVER exports `devices.tsv`, `admin.secret`, `syncd.env`, or `audit.log`.
//! - Only exports content-addressed immutable ciphertext objects (`*.kfobj`) and
//!   encrypted root key envelopes (`root-key.kfwrap`).

use std::fs;
use std::io;
use std::path::Path;

use crate::security::{
    is_valid_object_id, is_valid_space_id, json_escape, now_unix_secs, sha256_hex,
};
use crate::{MAX_OBJECT_BYTES, MAX_ROOT_WRAP_BYTES};

#[derive(Clone, Debug)]
pub struct IntegrityReport {
    pub checked_at_unix: u64,
    pub spaces_checked: usize,
    pub objects_checked: usize,
    pub root_wraps_checked: usize,
    pub corrupted_items: Vec<String>,
}

impl IntegrityReport {
    pub fn is_healthy(&self) -> bool {
        self.corrupted_items.is_empty()
    }

    pub fn to_json(&self) -> String {
        let mut corrupted = String::from("[");
        for (i, item) in self.corrupted_items.iter().enumerate() {
            if i > 0 {
                corrupted.push(',');
            }
            corrupted.push('"');
            corrupted.push_str(&json_escape(item));
            corrupted.push('"');
        }
        corrupted.push(']');
        format!(
            r#"{{"checked_at_unix":{},"healthy":{},"spaces_checked":{},"objects_checked":{},"root_wraps_checked":{},"corrupted":{}}}"#,
            self.checked_at_unix,
            self.is_healthy(),
            self.spaces_checked,
            self.objects_checked,
            self.root_wraps_checked,
            corrupted
        )
    }
}

/// Walks every anonymous space on the NAS volume and verifies:
/// 1. Every `.kfobj` matches exact `SHA-256(bytes) == filename`, `<= 4 MiB`, and starts with `KFR1`.
/// 2. Every `root-key.kfwrap` starts with `KFW1` and is `<= 256 B`.
pub fn scrub_ciphertext_integrity(data_dir: &Path) -> IntegrityReport {
    let mut report = IntegrityReport {
        checked_at_unix: now_unix_secs(),
        spaces_checked: 0,
        objects_checked: 0,
        root_wraps_checked: 0,
        corrupted_items: Vec::new(),
    };

    let spaces_root = data_dir.join("spaces");
    let Ok(entries) = fs::read_dir(&spaces_root) else {
        return report;
    };

    let mut space_names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(String::from))
        .filter(|n| is_valid_space_id(n))
        .collect();
    space_names.sort();

    for sp in space_names {
        report.spaces_checked += 1;
        let sp_dir = spaces_root.join(&sp);

        // Verify optional root-key.kfwrap
        let wrap_path = sp_dir.join("root-key.kfwrap");
        if wrap_path.exists() {
            report.root_wraps_checked += 1;
            match fs::read(&wrap_path) {
                Ok(bytes)
                    if bytes.len() >= 25
                        && bytes.len() <= MAX_ROOT_WRAP_BYTES
                        && bytes.get(0..4) == Some(b"KFW1") => {}
                _ => report.corrupted_items.push(format!("{sp}/root-key.kfwrap")),
            }
        }

        // Verify every immutable .kfobj object
        let obj_dir = sp_dir.join("objects");
        if let Ok(objs) = fs::read_dir(&obj_dir) {
            for obj in objs.flatten() {
                let path = obj.path();
                if path.extension().and_then(|s| s.to_str()) != Some("kfobj") {
                    continue;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                if !is_valid_object_id(stem) {
                    continue;
                }
                report.objects_checked += 1;
                match fs::read(&path) {
                    Ok(bytes)
                        if !bytes.is_empty()
                            && bytes.len() <= MAX_OBJECT_BYTES
                            && bytes.get(0..4) == Some(b"KFR1")
                            && sha256_hex(&bytes) == stem => {}
                    _ => report.corrupted_items.push(format!("{sp}/objects/{stem}.kfobj")),
                }
            }
        }
    }

    report
}

/// Builds a pure-Rust POSIX ustar `.tar` archive containing ONLY blind encrypted spaces
/// (`spaces/sp_*/root-key.kfwrap` and `spaces/sp_*/objects/*.kfobj`), capped at 128 MiB per download.
pub fn build_ciphertext_backup_tar(data_dir: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut archive = Vec::new();
    let spaces_root = data_dir.join("spaces");
    let mut manifest = String::from(
        "Keyfold Blind Ciphertext Backup Archive (Protocol v0)\n\
         Zero plaintext secrets are contained in this archive.\n\
         Recovery still requires your Master Password + 14-group offline Emergency Kit (KF1-...).\n\n",
    );

    if let Ok(entries) = fs::read_dir(&spaces_root) {
        let mut space_names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(String::from))
            .filter(|n| is_valid_space_id(n))
            .collect();
        space_names.sort();

        for sp in space_names {
            let sp_dir = spaces_root.join(&sp);
            let wrap_path = sp_dir.join("root-key.kfwrap");
            if let Ok(bytes) = fs::read(&wrap_path)
                && bytes.len() <= MAX_ROOT_WRAP_BYTES
            {
                let tar_name = format!("spaces/{sp}/root-key.kfwrap");
                append_ustar_entry(&mut archive, &tar_name, &bytes, max_bytes)?;
                manifest.push_str(&format!("{tar_name} ({} bytes)\n", bytes.len()));
            }

            let obj_dir = sp_dir.join("objects");
            if let Ok(objs) = fs::read_dir(&obj_dir) {
                let mut ids: Vec<String> = objs
                    .flatten()
                    .filter_map(|e| {
                        let p = e.path();
                        if p.extension().and_then(|s| s.to_str()) == Some("kfobj") {
                            p.file_stem()
                                .and_then(|s| s.to_str())
                                .filter(|id| is_valid_object_id(id))
                                .map(String::from)
                        } else {
                            None
                        }
                    })
                    .collect();
                ids.sort();

                for id in ids {
                    let obj_path = obj_dir.join(format!("{id}.kfobj"));
                    if let Ok(bytes) = fs::read(&obj_path) {
                        let tar_name = format!("spaces/{sp}/objects/{id}.kfobj");
                        append_ustar_entry(&mut archive, &tar_name, &bytes, max_bytes)?;
                        manifest.push_str(&format!("{tar_name} ({} bytes)\n", bytes.len()));
                    }
                }
            }
        }
    }

    append_ustar_entry(&mut archive, "MANIFEST.txt", manifest.as_bytes(), max_bytes)?;
    // POSIX tar terminates with two 512-byte zero blocks.
    archive.extend_from_slice(&[0u8; 1024]);
    Ok(archive)
}

fn append_ustar_entry(
    out: &mut Vec<u8>,
    path: &str,
    data: &[u8],
    max_bytes: usize,
) -> io::Result<()> {
    let padded_data = data.len().div_ceil(512).saturating_mul(512);
    if out.len().saturating_add(512).saturating_add(padded_data).saturating_add(1024) > max_bytes {
        return Err(io::Error::other("archive_size_cap_exceeded"));
    }

    let mut header = [0u8; 512];

    // Split path into ustar prefix (up to 155 bytes) and name (up to 100 bytes) if > 100 bytes.
    let (prefix, name) = if path.len() <= 100 {
        ("", path)
    } else if let Some(pos) = path.rfind('/') {
        let p = path.get(0..pos).unwrap_or("");
        let n = path.get(pos + 1..).unwrap_or(path);
        (p, n)
    } else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "tar_path_too_long"));
    };

    if name.len() > 100 || prefix.len() > 155 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "tar_path_too_long"));
    }

    write_bytes(&mut header, 0, name.as_bytes());
    write_bytes(&mut header, 100, b"0000600\0");
    write_bytes(&mut header, 108, b"0000000\0");
    write_bytes(&mut header, 116, b"0000000\0");

    let size_octal = format!("{:011o}\0", data.len());
    write_bytes(&mut header, 124, size_octal.as_bytes());

    let mtime_octal = format!("{:011o}\0", now_unix_secs());
    write_bytes(&mut header, 136, mtime_octal.as_bytes());

    // Checksum field filled with spaces during computation.
    write_bytes(&mut header, 148, b"        ");
    if let Some(tf) = header.get_mut(156) {
        *tf = b'0'; // regular file
    }
    write_bytes(&mut header, 257, b"ustar\0");
    write_bytes(&mut header, 263, b"00");
    write_bytes(&mut header, 345, prefix.as_bytes());

    let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let cksum_str = format!("{checksum:06o}\0 ");
    write_bytes(&mut header, 148, cksum_str.as_bytes());

    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    let pad = padded_data.saturating_sub(data.len());
    if pad > 0 {
        out.resize(out.len().saturating_add(pad), 0);
    }
    Ok(())
}

fn write_bytes(dst: &mut [u8], offset: usize, src: &[u8]) {
    if let Some(slice) = dst.get_mut(offset..offset.saturating_add(src.len())) {
        slice.copy_from_slice(src);
    }
}
