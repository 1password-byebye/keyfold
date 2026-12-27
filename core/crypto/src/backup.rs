//! One-file encrypted backup of a single identity, for people without a second
//! device or a sync hub.
//!
//! The file holds the password-wrapped root key and every sealed record exactly as
//! they are stored on disk, so it opens only with the master password AND the
//! emergency kit. A final sealed block authenticates all of it under a key derived
//! from the vault root key. Losing, adding or changing one record fails the whole
//! restore instead of silently returning fewer items.
//!
//! `KFB1`, version, archive ID (16), wrap (u16 length), record count (u32),
//! records (u32 length each), nonce (12), sealed `Info` up to the end of the file.
use std::collections::BTreeSet;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};

use crate::keys::{SubKey, SubKeyPurpose, VaultRootKey};
use crate::{CryptoError, RecordParents, SealedRecord, WrappedRootKey, sha256_bytes};

const MAGIC: &[u8; 4] = b"KFB1";
const VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
/// Files are read into memory. Far above the sync inventory limit for text records.
pub const MAX_BYTES: usize = 1 << 30;
pub const EXTENSION: &str = "kfbackup";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackupError {
    /// Not a Keyfold backup, truncated, or changed after it was written.
    Damaged,
    /// Written by a newer Keyfold.
    Newer,
    /// A record on this device cannot be read, so a backup would be incomplete.
    LocalDamaged,
    /// This device is waiting for an earlier version of a record.
    MissingParent,
    TooLarge,
    Internal,
}

impl BackupError {
    /// Locale key shown to the user.
    pub fn key(self) -> &'static str {
        match self {
            Self::Damaged => "backup.damaged",
            Self::Newer => "backup.newer",
            Self::LocalDamaged => "backup.localDamaged",
            Self::MissingParent => "backup.missingParent",
            Self::TooLarge => "backup.tooLarge",
            Self::Internal => "backup.failed",
        }
    }
}

/// Encrypted in the file, because an identity name is private.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Info {
    pub created_ms: i64,
    pub name: String,
    pub glyph: String,
}

impl Info {
    fn encode(&self) -> Option<Vec<u8>> {
        let mut out = self.created_ms.to_be_bytes().to_vec();
        out.extend(u16::try_from(self.name.len()).ok()?.to_be_bytes());
        out.extend(self.name.as_bytes());
        out.extend(self.glyph.as_bytes());
        Some(out)
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let (created, rest) = bytes.split_first_chunk::<8>()?;
        let (len, rest) = rest.split_first_chunk::<2>()?;
        let (name, glyph) = rest.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
        Some(Self {
            created_ms: i64::from_be_bytes(*created),
            name: String::from_utf8(name.to_vec()).ok()?,
            glyph: String::from_utf8(glyph.to_vec()).ok()?,
        })
    }
}

#[derive(Debug)]
pub struct Opened<'a> {
    pub info: Info,
    /// Length-prefixed sealed records. Read them with [`records`].
    pub frames: &'a [u8],
}

struct Layout<'a> {
    archive_id: [u8; 16],
    wrap: &'a [u8],
    count: u32,
    rest: &'a [u8],
}

fn layout(file: &[u8]) -> Result<Layout<'_>, BackupError> {
    let parse = || {
        let (version, rest) = file.strip_prefix(MAGIC)?.split_first()?;
        if *version != VERSION {
            return Some(Err(BackupError::Newer));
        }
        let (archive_id, rest) = rest.split_first_chunk::<16>()?;
        let (len, rest) = rest.split_first_chunk::<2>()?;
        let (wrap, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
        let (count, rest) = rest.split_first_chunk::<4>()?;
        Some(Ok(Layout { archive_id: *archive_id, wrap, count: u32::from_be_bytes(*count), rest }))
    };
    parse().unwrap_or(Err(BackupError::Damaged))
}

fn next_record<'a>(frames: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = frames.split_first_chunk::<4>()?;
    let (record, rest) = rest.split_at_checked(usize::try_from(u32::from_be_bytes(*len)).ok()?)?;
    *frames = rest;
    Some(record)
}

/// Splits length-prefixed records. `None` when the bytes do not end on a record.
pub fn records(mut frames: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    while !frames.is_empty() {
        out.push(next_record(&mut frames)?);
    }
    Some(out)
}

fn archive_key(root: &VaultRootKey, wrap: &WrappedRootKey, archive_id: [u8; 16]) -> Result<SubKey, CryptoError> {
    root.derive_subkey(wrap.vault_id, wrap.key_generation, SubKeyPurpose::BackupArchive { archive_id })
}

/// A backup may only report success if every record in it opens and no history is missing.
fn check(root: &VaultRootKey, wrap: &WrappedRootKey, objects: &[impl AsRef<[u8]>]) -> Result<(), BackupError> {
    let mut revisions = BTreeSet::new();
    let mut parents = BTreeSet::new();
    for object in objects {
        let record = SealedRecord::from_bytes(object.as_ref()).map_err(|_| BackupError::LocalDamaged)?;
        record.open(root, wrap.vault_id, wrap.key_generation).map_err(|_| BackupError::LocalDamaged)?;
        if !revisions.insert(*record.header.revision_id.as_bytes()) {
            return Err(BackupError::LocalDamaged);
        }
        match record.header.parents {
            RecordParents::Genesis => {}
            RecordParents::Edit(a) => { parents.insert(*a.as_bytes()); }
            RecordParents::Merge(a, b) => { parents.extend([*a.as_bytes(), *b.as_bytes()]); }
        }
    }
    if revisions.is_empty() {
        return Err(BackupError::LocalDamaged);
    }
    if !parents.is_subset(&revisions) {
        return Err(BackupError::MissingParent);
    }
    Ok(())
}

pub fn build(
    root: &VaultRootKey, wrap: &[u8], info: &Info, objects: &[impl AsRef<[u8]>],
) -> Result<Vec<u8>, BackupError> {
    let wrapped = WrappedRootKey::from_bytes(wrap).map_err(|_| BackupError::LocalDamaged)?;
    let size = objects.iter().fold(1024 + wrap.len() + info.name.len(), |sum, o| {
        sum.saturating_add(4).saturating_add(o.as_ref().len())
    });
    if size > MAX_BYTES {
        return Err(BackupError::TooLarge);
    }
    check(root, &wrapped, objects)?;

    let internal = |_| BackupError::Internal;
    let mut archive_id = [0u8; 16];
    let mut nonce = [0u8; NONCE_LEN];
    crate::fill_random(&mut archive_id).map_err(internal)?;
    crate::fill_random(&mut nonce).map_err(internal)?;
    let mut out = Vec::with_capacity(size);
    out.extend(MAGIC);
    out.push(VERSION);
    out.extend(archive_id);
    out.extend(u16::try_from(wrap.len()).map_err(|_| BackupError::Internal)?.to_be_bytes());
    out.extend(wrap);
    out.extend(u32::try_from(objects.len()).map_err(|_| BackupError::TooLarge)?.to_be_bytes());
    for object in objects {
        let bytes = object.as_ref();
        out.extend(u32::try_from(bytes.len()).map_err(|_| BackupError::TooLarge)?.to_be_bytes());
        out.extend(bytes);
    }
    let key = archive_key(root, &wrapped, archive_id).map_err(internal)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| BackupError::Internal)?;
    let sealed = cipher.encrypt(&Nonce::from(nonce), Payload {
        msg: &info.encode().ok_or(BackupError::Internal)?,
        aad: &sha256_bytes(&out),
    }).map_err(|_| BackupError::Internal)?;
    out.extend(nonce);
    out.extend(sealed);
    Ok(out)
}

/// The password-wrapped root key, always within the first 128 KiB. Open it with the master
/// password and emergency kit, then pass the root key to [`open`] before using anything else.
pub fn wrapped_root(file: &[u8]) -> Result<&[u8], BackupError> {
    if file.len() > MAX_BYTES {
        return Err(BackupError::TooLarge);
    }
    let wrap = layout(file)?.wrap;
    WrappedRootKey::from_bytes(wrap).map_err(|_| BackupError::Damaged)?;
    Ok(wrap)
}

/// Verifies the complete file before returning any record.
pub fn open<'a>(file: &'a [u8], root: &VaultRootKey) -> Result<Opened<'a>, BackupError> {
    let wrap = WrappedRootKey::from_bytes(wrapped_root(file)?).map_err(|_| BackupError::Damaged)?;
    let Layout { archive_id, count, rest, .. } = layout(file)?;
    let mut tail = rest;
    for _ in 0..count {
        next_record(&mut tail).ok_or(BackupError::Damaged)?;
    }
    let frames = rest.get(..rest.len() - tail.len()).ok_or(BackupError::Damaged)?;
    let covered = file.get(..file.len() - tail.len()).ok_or(BackupError::Damaged)?;
    let (nonce, sealed) = tail.split_first_chunk::<NONCE_LEN>().ok_or(BackupError::Damaged)?;
    let key = archive_key(root, &wrap, archive_id).map_err(|_| BackupError::Internal)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| BackupError::Internal)?;
    let info = cipher.decrypt(&Nonce::from(*nonce), Payload { msg: sealed, aad: &sha256_bytes(covered) })
        .map_err(|_| BackupError::Damaged)?;
    Ok(Opened { info: Info::decode(&info).ok_or(BackupError::Damaged)?, frames })
}

/// Safe on every file system, and in the system dialogs that receive it.
pub fn file_name(identity: &str, date: &str) -> String {
    let stem: String = identity.chars()
        .map(|c| if c.is_alphanumeric() { c } else { '-' }).take(32).collect();
    let stem = stem.split('-').filter(|s| !s.is_empty()).collect::<Vec<_>>().join("-");
    let name = if stem.is_empty() { "Identity" } else { &stem };
    format!("Keyfold-Backup-{name}-{date}.{EXTENSION}")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
pub enum Reminder {
    None = 0,
    /// Records exist only on this device and were never backed up.
    Never = 1,
    /// Records changed since a backup that is at least a week old.
    Outdated = 2,
}

const REMIND_AFTER_MS: i64 = 7 * 24 * 3600 * 1000;

/// `other_copy`: a paired device, or a hub that has completed a sync.
pub fn reminder(
    has_records: bool, other_copy: bool, last_backup_ms: Option<i64>, changed: bool, now_ms: i64,
) -> Reminder {
    if !has_records || other_copy {
        return Reminder::None;
    }
    match last_backup_ms {
        None => Reminder::Never,
        Some(last) if changed && now_ms.saturating_sub(last) >= REMIND_AFTER_MS => Reminder::Outdated,
        Some(_) => Reminder::None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::{Argon2Params, DeviceId, KeyGeneration, RecordHeader, RecordKind, RevisionId, SecretKey, VaultId};

    const VAULT: VaultId = VaultId([7; 16]);

    fn record(root: &VaultRootKey, id: u8, parents: RecordParents) -> Vec<u8> {
        SealedRecord::seal(root, RecordHeader {
            kind: RecordKind::ItemRevision, vault_id: VAULT, key_generation: KeyGeneration::INITIAL,
            revision_id: RevisionId([id; 32]), parents, author: DeviceId([1; 16]),
        }, b"synthetic-item").unwrap().to_bytes().unwrap()
    }

    struct Fixture { root: VaultRootKey, kit: SecretKey, wrap: Vec<u8>, info: Info, objects: Vec<Vec<u8>> }

    fn fixture() -> Fixture {
        let root = VaultRootKey::generate().unwrap();
        let kit = SecretKey::generate().unwrap();
        let wrap = WrappedRootKey::seal_with_password(
            &root, "synthetic password", &kit, VAULT, KeyGeneration::INITIAL, Argon2Params::RECOMMENDED,
        ).unwrap().to_bytes().unwrap();
        let first = RevisionId([1; 32]);
        let objects = vec![
            record(&root, 1, RecordParents::Genesis),
            record(&root, 2, RecordParents::Edit(first)),
            record(&root, 3, RecordParents::Edit(first)),
            record(&root, 4, RecordParents::Merge(RevisionId([2; 32]), RevisionId([3; 32]))),
        ];
        let info = Info { created_ms: 1_766_000_000_000, name: "个人 secret-name".into(), glyph: "house".into() };
        Fixture { root, kit, wrap, info, objects }
    }

    #[test]
    fn password_and_kit_recover_every_record_without_the_original_device() {
        let f = fixture();
        let file = build(&f.root, &f.wrap, &f.info, &f.objects).unwrap();
        let wrapped = WrappedRootKey::from_bytes(wrapped_root(&file).unwrap()).unwrap();
        assert!(wrapped.open_with_password("wrong", &f.kit, wrapped.vault_id).is_err());
        assert!(wrapped.open_with_password("synthetic password", &SecretKey::generate().unwrap(), wrapped.vault_id).is_err());
        let root = wrapped.open_with_password("synthetic password", &f.kit, wrapped.vault_id).unwrap();
        let opened = open(&file, &root).unwrap();
        assert_eq!(opened.info, f.info);
        assert_eq!(records(opened.frames).unwrap(), f.objects);
        for private in [f.info.name.as_bytes(), b"synthetic-item", f.root.as_bytes(), f.kit.as_bytes()] {
            assert!(!file.windows(private.len()).any(|w| w == private));
        }
    }

    #[test]
    fn any_missing_added_or_changed_byte_is_rejected() {
        let f = fixture();
        let file = build(&f.root, &f.wrap, &f.info, &f.objects).unwrap();
        for i in 0..file.len() {
            let mut bad = file.clone();
            bad[i] ^= 1;
            assert!(open(&bad, &f.root).is_err(), "byte {i}");
            assert!(open(&file[..i], &f.root).is_err(), "length {i}");
        }
        assert_eq!(open(&[file.as_slice(), b"x"].concat(), &f.root).err(), Some(BackupError::Damaged));
        assert_eq!(open(&file, &VaultRootKey::generate().unwrap()).err(), Some(BackupError::Damaged));

        // Drop the last record and fix the count, as a careful attacker would.
        let start = 4 + 1 + 16 + 2 + f.wrap.len();
        let last = f.objects[3].len() + 4;
        let end = start + 4 + f.objects.iter().map(|o| o.len() + 4).sum::<usize>();
        let mut shorter = file.clone();
        shorter.drain(end - last..end);
        shorter[start + 3] = 3;
        assert_eq!(open(&shorter, &f.root).err(), Some(BackupError::Damaged));

        // Apps check a chosen file by its first 128 KiB, so that a large unrelated one is never loaded.
        assert_eq!(wrapped_root(&file[..start + 4]).unwrap(), f.wrap);
        assert!(4 + 1 + 16 + 2 + usize::from(u16::MAX) + 4 <= 128 * 1024);

        let mut newer = file;
        newer[4] = 2;
        assert_eq!(wrapped_root(&newer), Err(BackupError::Newer));
        assert_eq!(wrapped_root(b"PK\x03\x04"), Err(BackupError::Damaged));
    }

    /// Written by the Windows app. Old backups must stay readable, so never regenerate it.
    #[test]
    fn version_1_files_stay_readable() {
        let file = include_bytes!("../tests/backup-v1.kfbackup");
        let kit = SecretKey::from_emergency_kit_string(
            "KF1-UPMC-56EC-XJ74-DSWX-JMDW-JMJK-UFXX-83SX-NMBL-BXFM-MS4R-52KA-AB89-A386").unwrap();
        let wrap = WrappedRootKey::from_bytes(wrapped_root(file).unwrap()).unwrap();
        let root = wrap.open_with_password("synthetic-backup-password", &kit, wrap.vault_id).unwrap();
        let opened = open(file, &root).unwrap();
        assert_eq!((opened.info.name.as_str(), opened.info.glyph.as_str()), ("Synthetic Windows", "house"));
        assert_eq!(records(opened.frames).unwrap().len(), 3);
    }

    #[test]
    fn incomplete_local_records_never_produce_a_backup() {
        let f = fixture();
        let fail = |objects: &[Vec<u8>]| build(&f.root, &f.wrap, &f.info, objects).err();
        assert_eq!(fail(&f.objects[1..]), Some(BackupError::MissingParent));
        assert_eq!(fail(&[]), Some(BackupError::LocalDamaged));
        let mut damaged = f.objects.clone();
        *damaged[2].last_mut().unwrap() ^= 1;
        assert_eq!(fail(&damaged), Some(BackupError::LocalDamaged));
        let twice = [f.objects.clone(), vec![record(&f.root, 1, RecordParents::Genesis)]].concat();
        assert_eq!(fail(&twice), Some(BackupError::LocalDamaged));
        assert_eq!(build(&f.root, b"KFW1", &f.info, &f.objects).err(), Some(BackupError::LocalDamaged));
    }

    #[test]
    fn remind_only_when_this_device_holds_the_only_copy() {
        const DAY: i64 = 24 * 3600 * 1000;
        let now = 100 * DAY;
        for (records, other, last, changed, expected) in [
            (true, false, None, true, Reminder::Never),
            (false, false, None, true, Reminder::None),
            (true, true, None, true, Reminder::None),
            (true, true, Some(0), true, Reminder::None),
            (true, false, Some(now - 7 * DAY), true, Reminder::Outdated),
            (true, false, Some(now - 7 * DAY), false, Reminder::None),
            (true, false, Some(now - 6 * DAY), true, Reminder::None),
            (true, false, Some(now + DAY), true, Reminder::None),
        ] {
            assert_eq!(reminder(records, other, last, changed, now), expected);
        }
    }

    #[test]
    fn file_names_carry_no_shell_or_path_characters() {
        assert_eq!(file_name("个人", "2026-12-26"), "Keyfold-Backup-个人-2026-12-26.kfbackup");
        assert_eq!(file_name("../a'; b\u{2019}\\\n", "2026-12-26"), "Keyfold-Backup-a-b-2026-12-26.kfbackup");
        assert_eq!(file_name(" / ", "2026-12-26"), "Keyfold-Backup-Identity-2026-12-26.kfbackup");
    }
}
