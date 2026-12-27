//! Blind ciphertext integrity scrub (SHA-256 + KFR1/KFW1 magic verification)
//! and pure-Rust POSIX ustar `.tar` encrypted archive exporter.
//!
//! Security invariants:
//! - Strictly NEVER exports `devices.tsv`, `admin.secret`, `syncd.env`, or `audit.log`.
//! - Only exports content-addressed immutable ciphertext objects (`*.kfobj`) and
//!   encrypted root key envelopes (`root-key.kfwrap`).
//! - Restoring into a running center adds missing spaces and repairs damaged ones. Records that
//!   still match their digest are never replaced.

use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Mutex;

use crate::security::{
    enforce_private_dir_mode, is_valid_object_id, is_valid_space_id, json_escape, now_unix_secs, sha256_hex,
    validate_kfr1_for_space, validate_kfw1_for_space,
};
use crate::{MAX_OBJECT_BYTES, MAX_ROOT_WRAP_BYTES};

/// Temporary names inside the data directory. The next start removes any left by a crash.
pub(crate) const EXPORT_PREFIX: &str = ".export-";
pub(crate) const UPLOAD_PREFIX: &str = ".upload-";
const RESTORE_PREFIX: &str = ".restore-";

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

/// Both scrub and export inspect the exact bytes being read. A failed read,
/// malformed object name or missing key package must never look like success.
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "incomplete ciphertext snapshot")
}

fn read_regular(path: &Path, cap: usize) -> io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() > cap as u64 {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?.take(cap as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != meta.len() {
        return Err(invalid());
    }
    Ok(bytes)
}

fn spaces(root: &Path) -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    let dir = root.join("spaces");
    if !fs::symlink_metadata(&dir)?.is_dir() {
        return Err(invalid());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().ok_or_else(invalid)?;
        if !name.starts_with("sp_") {
            continue;
        }
        if !is_valid_space_id(name) || !entry.file_type()?.is_dir() {
            return Err(invalid());
        }
        names.push(name.to_owned());
    }
    names.sort();
    Ok(names)
}

fn visit_space(
    root: &Path,
    space: &str,
    mut visit: impl FnMut(&str, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    use std::collections::BTreeSet;
    let dir = root.join("spaces").join(space);
    let wrap = read_regular(&dir.join("root-key.kfwrap"), MAX_ROOT_WRAP_BYTES)?;
    validate_kfw1_for_space(&wrap, space).map_err(|_| invalid())?;
    visit("root-key.kfwrap", &wrap)?;
    let objects = dir.join("objects");
    if !fs::symlink_metadata(&objects)?.is_dir() {
        return Err(invalid());
    }
    let mut ids = Vec::new();
    for entry in fs::read_dir(&objects)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().is_none_or(|e| e != "kfobj") {
            continue;
        }
        let id = path.file_stem().and_then(|v| v.to_str()).ok_or_else(invalid)?;
        if !is_valid_object_id(id) {
            return Err(invalid());
        }
        ids.push(id.to_owned());
    }
    if ids.is_empty() {
        return Err(invalid());
    }
    ids.sort();
    let mut revisions = BTreeSet::<[u8; 32]>::new();
    let mut parents = BTreeSet::<[u8; 32]>::new();
    for id in ids {
        let name = format!("{id}.kfobj");
        let body = read_regular(&objects.join(&name), MAX_OBJECT_BYTES)?;
        validate_kfr1_for_space(&body, space, MAX_OBJECT_BYTES).map_err(|_| invalid())?;
        if sha256_hex(&body) != id || body.get(22..26) != wrap.get(21..25) {
            return Err(invalid());
        }
        // Structural check only. Clients still verify authenticity and ancestry.
        let revision: [u8; 32] = body.get(26..58).and_then(|v| v.try_into().ok()).ok_or_else(invalid)?;
        if !revisions.insert(revision) {
            return Err(invalid());
        }
        let count = usize::from(*body.get(58).ok_or_else(invalid)?);
        for p in body.get(59..59 + 32 * count).ok_or_else(invalid)?.as_chunks::<32>().0 {
            let parent = *p;
            if parent == revision {
                return Err(invalid());
            }
            parents.insert(parent);
        }
        visit(&format!("objects/{name}"), &body)?;
    }
    if !parents.is_subset(&revisions) {
        return Err(invalid());
    }
    Ok(())
}

pub fn scrub_ciphertext_integrity(data_dir: &Path) -> IntegrityReport {
    let mut report = IntegrityReport {
        checked_at_unix: now_unix_secs(),
        spaces_checked: 0,
        objects_checked: 0,
        root_wraps_checked: 0,
        corrupted_items: Vec::new(),
    };
    let Ok(names) = spaces(data_dir) else {
        report.corrupted_items.push("spaces".into());
        return report;
    };
    for sp in names {
        report.spaces_checked += 1;
        if visit_space(data_dir, &sp, |name, _| {
            if name == "root-key.kfwrap" {
                report.root_wraps_checked += 1;
            } else {
                report.objects_checked += 1;
            }
            Ok(())
        }).is_err() {
            report.corrupted_items.push(sp);
        }
    }
    report
}

// Keep manifest allocation bounded. File content is processed one record at a time.
const MAX_MANIFEST: usize = 32 * 1024 * 1024;

fn write_snapshot(data_dir: &Path, mut out: impl Write) -> io::Result<()> {
    let manifest = inventory(data_dir, |path, bytes| append_ustar_entry(&mut out, path, bytes))?;
    append_ustar_entry(&mut out, "MANIFEST.txt", manifest.as_bytes())?;
    out.write_all(&[0u8; 1024])?;
    out.flush()
}

fn inventory(
    data_dir: &Path,
    mut visit: impl FnMut(&str, &[u8]) -> io::Result<()>,
) -> io::Result<String> {
    let names = spaces(data_dir)?;
    if names.is_empty() {
        return Err(invalid());
    }
    let mut manifest = String::from(
        "Keyfold Blind Ciphertext Backup Archive (Protocol v0)\n\
         Requires the matching Master Password and Emergency Kit.\n\
         Inventory only. Verify against an independent checkpoint before relying on freshness.\n\n",
    );
    for sp in names {
        visit_space(data_dir, &sp, |name, bytes| {
            let path = format!("spaces/{sp}/{name}");
            visit(&path, bytes)?;
            manifest.push_str(&format!("{}  {path} ({} bytes)\n", sha256_hex(bytes), bytes.len()));
            if manifest.len() > MAX_MANIFEST {
                return Err(invalid());
            }
            Ok(())
        })?;
    }
    Ok(manifest)
}

fn append_ustar_entry(out: &mut impl Write, path: &str, data: &[u8]) -> io::Result<()> {
    let padded_data = data.len().div_ceil(512).saturating_mul(512);
    out.write_all(&ustar_header(path, data.len(), now_unix_secs())?)?;
    out.write_all(data)?;
    out.write_all(&vec![0u8; padded_data - data.len()])
}

fn ustar_header(path: &str, size: usize, mtime: u64) -> io::Result<[u8; 512]> {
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

    let size_octal = format!("{size:011o}\0");
    write_bytes(&mut header, 124, size_octal.as_bytes());

    let mtime_octal = format!("{mtime:011o}\0");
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

    Ok(header)
}

fn write_bytes(dst: &mut [u8], offset: usize, src: &[u8]) {
    if let Some(slice) = dst.get_mut(offset..offset.saturating_add(src.len())) {
        slice.copy_from_slice(src);
    }
}

pub(crate) fn private_file(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.create_new(true).write(true).open(path)
}

fn private_dir(path: &Path) -> io::Result<()> {
    let mut options = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        options.mode(0o700);
    }
    options.create(path)
}

/// The source must be offline, a read-only filesystem snapshot, or protected by the writer lock
/// that both PUT endpoints use. Publish only after the last member passes validation. A previous
/// backup is never replaced.
pub fn export_offline(source: &Path, destination: &Path) -> io::Result<()> {
    let tmp = destination.with_file_name(format!("{EXPORT_PREFIX}{}", crate::security::random_hex::<16>()?));
    let file = private_file(&tmp)?;
    let result = (|| {
        write_snapshot(source, io::BufWriter::new(&file))?;
        file.sync_all()?;
        fs::hard_link(&tmp, destination)
    })();
    let _ = fs::remove_file(tmp);
    result
}

// Accept only the canonical regular-file headers produced above. Never pass
// an archive path to a generic extractor or restore operational credentials.
fn field(bytes: &[u8]) -> io::Result<&str> {
    Ok(std::str::from_utf8(bytes).map_err(|_| invalid())?.trim_end_matches('\0'))
}

fn read_member(input: &mut impl Read) -> io::Result<(String, Vec<u8>)> {
    let mut header = [0u8; 512];
    input.read_exact(&mut header)?;
    let name = field(header.get(..100).ok_or_else(invalid)?)?;
    let prefix = field(header.get(345..500).ok_or_else(invalid)?)?;
    let path = if prefix.is_empty() { name.to_owned() } else { format!("{prefix}/{name}") };
    let size = usize::from_str_radix(field(header.get(124..136).ok_or_else(invalid)?)?, 8)
        .map_err(|_| invalid())?;
    let mtime = u64::from_str_radix(field(header.get(136..148).ok_or_else(invalid)?)?, 8)
        .map_err(|_| invalid())?;
    let limit = match path.split('/').collect::<Vec<_>>().as_slice() {
        ["MANIFEST.txt"] => MAX_MANIFEST,
        ["spaces", space, "root-key.kfwrap"] if is_valid_space_id(space) => MAX_ROOT_WRAP_BYTES,
        ["spaces", space, "objects", file] if is_valid_space_id(space)
            && file.strip_suffix(".kfobj").is_some_and(is_valid_object_id) => MAX_OBJECT_BYTES,
        _ => return Err(invalid()),
    };
    if size == 0 || size > limit || header != ustar_header(&path, size, mtime)? {
        return Err(invalid());
    }
    let mut bytes = vec![0u8; size];
    input.read_exact(&mut bytes)?;
    let mut pad = [0u8; 512];
    input.read_exact(pad.get_mut(..(512 - size % 512) % 512).ok_or_else(invalid)?)?;
    if pad != [0u8; 512] {
        return Err(invalid());
    }
    Ok((path, bytes))
}

fn stage_snapshot(mut input: impl Read, stage: &Path) -> io::Result<()> {
    let mut remaining = MAX_MANIFEST;
    loop {
        let (path, bytes) = read_member(&mut input)?;
        if path == "MANIFEST.txt" {
            let mut end = [0u8; 1024];
            input.read_exact(&mut end)?;
            if end != [0u8; 1024] || input.read(&mut [0])? != 0
                || inventory(stage, |_, _| Ok(()))?.as_bytes() != bytes {
                return Err(invalid());
            }
            return Ok(());
        }
        // Bound the number of entries before seeing the trailing inventory.
        remaining = remaining.checked_sub(64 + path.len()).ok_or_else(invalid)?;
        let file = stage.join(path);
        fs::create_dir_all(file.parent().ok_or_else(invalid)?)?;
        let mut out = private_file(&file)?;
        out.write_all(&bytes)?;
        out.sync_all()?;
    }
}

/// No server state is visible until all records and the complete inventory
/// have been rechecked. Only a fresh, exclusively created directory is allowed.
pub fn restore_offline(archive: &Path, destination: &Path) -> io::Result<()> {
    let input = fs::File::open(archive)?;
    if !input.metadata()?.is_file() {
        return Err(invalid());
    }
    private_dir(destination)?;
    let stage = destination.join(".restoring");
    let result = (|| {
        private_dir(&stage)?;
        stage_snapshot(io::BufReader::new(input), &stage)?;
        fs::rename(stage.join("spaces"), destination.join("spaces"))
    })();
    let _ = fs::remove_dir_all(stage);
    if result.is_err() {
        let _ = fs::remove_dir(destination);
    }
    result
}

#[derive(Clone, Debug, Default)]
pub struct RestoreOutcome {
    pub restored: Vec<String>,
    /// Were damaged and are complete again.
    pub repaired: Vec<String>,
    /// Still have gaps that this backup cannot fill.
    pub incomplete: Vec<String>,
    /// Already present on this NAS without damage and left exactly as they were.
    pub skipped: Vec<String>,
}

/// Restores into a running center. The whole archive is unpacked and verified next to the live
/// data first. Each missing space then appears with a single rename. A healthy space may hold newer
/// changes than the backup, so it stays untouched.
pub fn restore_live(archive: &Path, data_dir: &Path, write_lock: &Mutex<()>) -> io::Result<RestoreOutcome> {
    let input = fs::File::open(archive)?;
    let stage = data_dir.join(format!("{RESTORE_PREFIX}{}", crate::security::random_hex::<16>()?));
    private_dir(&stage)?;
    let result = (|| {
        stage_snapshot(io::BufReader::new(input), &stage)?;
        let mut outcome = RestoreOutcome::default();
        let _guard = write_lock.lock().map_err(|_| io::Error::other("lock_poisoned"))?;
        for space in spaces(&stage)? {
            let from = stage.join("spaces").join(&space);
            let to = data_dir.join("spaces").join(&space);
            if fs::symlink_metadata(&to).is_ok() {
                if visit_space(data_dir, &space, |_, _| Ok(())).is_ok() {
                    outcome.skipped.push(space);
                } else if repair_space(data_dir, &stage, &space)? {
                    outcome.repaired.push(space);
                } else {
                    outcome.incomplete.push(space);
                }
                continue;
            }
            enforce_private_dir_mode(&from);
            enforce_private_dir_mode(&from.join("objects"));
            fs::rename(from, to)?;
            outcome.restored.push(space);
        }
        Ok(outcome)
    })();
    let _ = fs::remove_dir_all(stage);
    result
}

/// Fills the gaps of a damaged space from a verified backup and reports whether it is complete
/// again. Records are named by their digest, so good ones can be told from damaged ones without
/// decrypting. Damaged files move to `damaged/` instead of being deleted. Devices that still have
/// such a record then see that it is missing and upload it again.
fn repair_space(data_dir: &Path, stage: &Path, space: &str) -> io::Result<bool> {
    use std::collections::{BTreeMap, BTreeSet};
    const WRAP: &str = "root-key.kfwrap";
    let live = data_dir.join("spaces").join(space);
    let backup = stage.join("spaces").join(space);
    let objects = live.join("objects");
    if !fs::symlink_metadata(&live)?.is_dir() {
        return Ok(false);
    }
    match fs::symlink_metadata(&objects) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Ok(false),
        Err(err) if err.kind() == io::ErrorKind::NotFound => private_dir(&objects)?,
        Err(err) => return Err(err),
    }

    let (mut good, mut damaged) = (BTreeMap::new(), Vec::new());
    for entry in fs::read_dir(&objects)? {
        let path = entry?.path();
        if path.extension().is_none_or(|e| e != "kfobj") {
            continue;
        }
        let id = path.file_stem().and_then(|v| v.to_str()).unwrap_or("");
        match read_regular(&path, MAX_OBJECT_BYTES) {
            Ok(body) if sha256_hex(&body) == id && validate_kfr1_for_space(&body, space, MAX_OBJECT_BYTES).is_ok() => {
                good.insert(id.to_owned(), body.get(22..58).map(<[u8]>::to_vec));
            }
            _ => damaged.push(path),
        }
    }

    // A key package from before a key change would not open the records that are still here.
    let own_wrap = read_regular(&live.join(WRAP), MAX_ROOT_WRAP_BYTES)
        .ok()
        .filter(|w| validate_kfw1_for_space(w, space).is_ok());
    let wrap = match &own_wrap {
        Some(wrap) => wrap.clone(),
        None => read_regular(&backup.join(WRAP), MAX_ROOT_WRAP_BYTES)?,
    };
    let generation = wrap.get(21..25).map(<[u8]>::to_vec);
    let same_generation = |head: &Option<Vec<u8>>| head.as_ref().and_then(|h| h.get(..4)).map(<[u8]>::to_vec) == generation;
    if own_wrap.is_none() && !good.values().all(same_generation) {
        return Ok(false);
    }

    let aside = data_dir.join("damaged").join(space);
    let set_aside = |path: &Path| -> io::Result<()> {
        fs::create_dir_all(&aside)?;
        enforce_private_dir_mode(&data_dir.join("damaged"));
        enforce_private_dir_mode(&aside);
        let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
        fs::rename(path, aside.join(format!("{name}.{}", crate::security::random_hex::<8>()?)))
    };
    for path in &damaged {
        set_aside(path)?;
    }
    if own_wrap.is_none() {
        if fs::symlink_metadata(live.join(WRAP)).is_ok() {
            set_aside(&live.join(WRAP))?;
        }
        fs::rename(backup.join(WRAP), live.join(WRAP))?;
    }
    let mut revisions: BTreeSet<_> = good.values().cloned().collect();
    for entry in fs::read_dir(backup.join("objects"))? {
        let entry = entry?;
        let id = entry.path().file_stem().and_then(|v| v.to_str()).unwrap_or("").to_owned();
        let head = read_regular(&entry.path(), MAX_OBJECT_BYTES)?.get(22..58).map(<[u8]>::to_vec);
        if !good.contains_key(&id) && same_generation(&head) && revisions.insert(head) {
            fs::rename(entry.path(), objects.join(entry.file_name()))?;
        }
    }
    // No other record points at the newest one, so only its damaged file shows that it is lost.
    let recovered = damaged.iter().all(|path| {
        path.is_file() || !path.file_stem().and_then(|v| v.to_str()).is_some_and(is_valid_object_id)
    });
    Ok(recovered && visit_space(data_dir, space, |_, _| Ok(())).is_ok())
}

/// Call before the server accepts connections.
pub(crate) fn remove_leftovers(data_dir: &Path) {
    for entry in fs::read_dir(data_dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.starts_with(RESTORE_PREFIX) {
            let _ = fs::remove_dir_all(entry.path());
        } else if name.starts_with(EXPORT_PREFIX) || name.starts_with(UPLOAD_PREFIX) {
            let _ = fs::remove_file(entry.path());
        }
    }
}
