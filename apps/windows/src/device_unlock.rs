//! Per-vault Windows Hello credential. The desktop server only receives Status.
//! The local file holds the public core ticket, a random key name and ciphertext.
use std::path::{Path, PathBuf};
use keyfold_crypto::{VaultRootKey, quick_unlock::{self, Policy, TICKET_LEN}};
use serde::Serialize;
use uuid::Uuid;

pub const FAILED: &str = "quick.failed";
pub const SETUP: &str = "quick.setupFailed";
pub const EXPIRED: &str = "quick.expired";

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub supported: bool,
    pub enabled: bool,
    pub editable: bool,
    pub hours: i32,
    pub periods: &'static [i32],
    pub remaining: i64,
}

pub fn now() -> i64 { crate::models::now_unix_secs() as i64 }

fn path(dir: &Path, vid: &[u8; 16]) -> PathBuf {
    dir.join(format!("quick-{}.bin", Uuid::from_bytes(*vid)))
}

#[derive(PartialEq, Eq)]
pub struct Record {
    id: Uuid,
    ticket: Vec<u8>,
    ciphertext: Vec<u8>,
}

impl Record {
    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 16 + TICKET_LEN + 256 { return None; }
        let (name, data) = bytes.split_at(16);
        let (ticket, ciphertext) = data.split_at(TICKET_LEN);
        if Policy::read(ticket)?.mode != 3 { return None; }
        Some(Self {
            id: Uuid::from_slice(name).ok()?,
            ticket: ticket.to_vec(),
            ciphertext: ciphertext.to_vec(),
        })
    }

    pub fn read(dir: &Path, vid: &[u8; 16]) -> Option<Self> {
        let file = path(dir, vid);
        if std::fs::metadata(&file).ok()?.len() > 4096 { return None; }
        Self::decode(&std::fs::read(file).ok()?)
    }

    fn write(&self, dir: &Path, vid: &[u8; 16]) -> Result<(), String> {
        let bytes = [self.id.as_bytes().as_slice(), &self.ticket, &self.ciphertext].concat();
        crate::storage::atomic_write(&path(dir, vid), &bytes).map_err(|_| SETUP.to_string())
    }

    pub fn valid(&self) -> bool {
        Policy::read(&self.ticket).is_some_and(|p| p.remaining(now()) > 0)
    }

    pub fn open(&self, envelope: &[u8]) -> Result<VaultRootKey, String> {
        if !self.valid() { return Err(EXPIRED.into()); }
        let secret = hello::decrypt(self.id, &self.ciphertext).map_err(|_| FAILED)?;
        let root = quick_unlock::open(&self.ticket, &secret, envelope, now()).ok_or(FAILED)?;
        Ok(VaultRootKey::from_bytes(root.as_slice().try_into().map_err(|_| FAILED)?))
    }
}

pub fn status(dir: &Path, vid: Option<[u8; 16]>, editable: bool) -> Status {
    let policy = vid.and_then(|v| Record::read(dir, &v)).and_then(|r| Policy::read(&r.ticket));
    Status {
        supported: cfg!(windows),
        enabled: policy.is_some(),
        editable,
        hours: policy.map_or(quick_unlock::DEFAULT_HOURS, |p| p.hours),
        periods: &quick_unlock::HOURS,
        remaining: policy.map_or(0, |p| p.remaining(now())),
    }
}

pub fn renew(dir: &Path, vid: &[u8; 16], root: &VaultRootKey, envelope: &[u8], verified: i64) {
    if let Some(mut r) = Record::read(dir, vid)
        && let Some(ticket) = quick_unlock::renew(&r.ticket, root.as_bytes(), envelope, verified)
    {
        r.ticket = ticket;
        let _ = r.write(dir, vid);
    }
}

pub fn remove(dir: &Path, vid: &[u8; 16]) -> Result<(), String> {
    let prior = Record::read(dir, vid);
    match std::fs::remove_file(path(dir, vid)) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(FAILED.into()),
    }
    if let Some(r) = prior { hello::remove(r.id); }
    Ok(())
}

/// Create the system key before taking a copy of any secret. Locking while
/// Windows Hello is on screen can then wipe the entire active vault.
pub struct Enrollment {
    id: Uuid,
    committed: bool,
}

impl Drop for Enrollment {
    fn drop(&mut self) {
        if !self.committed { hello::remove(self.id); }
    }
}

impl Enrollment {
    pub fn begin() -> Result<Self, String> {
        let id = Uuid::new_v4();
        hello::create(id).map_err(|_| SETUP)?;
        Ok(Self { id, committed: false })
    }

    pub fn commit(mut self, dir: &Path, vid: &[u8; 16], pair: &[u8]) -> Result<(), String> {
        let (ticket, secret) = pair.split_at_checked(TICKET_LEN).ok_or(SETUP)?;
        let ciphertext = hello::encrypt(self.id, secret).map_err(|_| SETUP)?;
        let record = Record { id: self.id, ticket: ticket.to_vec(), ciphertext };
        let prior = Record::read(dir, vid);
        if !record.valid() { return Err(EXPIRED.into()); }
        record.write(dir, vid)?;
        self.committed = true;
        if let Some(r) = prior { hello::remove(r.id); }
        Ok(())
    }
}

#[cfg(not(windows))]
mod hello {
    use uuid::Uuid;
    use zeroize::Zeroizing;
    pub fn create(_: Uuid) -> Result<(), ()> { Err(()) }
    pub fn encrypt(_: Uuid, _: &[u8]) -> Result<Vec<u8>, ()> { Err(()) }
    pub fn decrypt(_: Uuid, _: &[u8]) -> Result<Zeroizing<Vec<u8>>, ()> { Err(()) }
    pub fn remove(_: Uuid) {}
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod hello {
    use std::ptr::null_mut;
    use uuid::Uuid;
    use zeroize::Zeroizing;
    use windows_sys::core::{PCWSTR, w};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, LocalFree},
        Security::{Authorization::ConvertSidToStringSidW, Cryptography::*, GetTokenInformation,
                   TOKEN_QUERY, TOKEN_USER, TokenUser},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    const CACHE_TYPE: PCWSTR = w!("NgcCacheType");
    const AUTH_MANDATORY: u32 = 1;

    struct Handle(usize);
    impl Drop for Handle {
        fn drop(&mut self) {
            if self.0 != 0 {
                // SAFETY: exactly one owner per successful CNG allocation.
                unsafe { NCryptFreeObject(self.0); }
            }
        }
    }

    fn ok(status: i32) -> Result<(), ()> { if status == 0 { Ok(()) } else { Err(()) } }

    fn name(id: Uuid) -> Result<Vec<u16>, ()> {
        // SAFETY: TOKEN_USER and its SID fit in the aligned buffer (max SID is 68 bytes).
        // The SID string returned by ConvertSidToStringSidW is NUL terminated and LocalFree-owned.
        unsafe {
            let mut token = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 { return Err(()); }
            let mut buf = [0usize; 64];
            let mut used = 0;
            let success = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(),
                                               std::mem::size_of_val(&buf) as u32, &mut used);
            CloseHandle(token);
            if success == 0 { return Err(()); }
            let sid = (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid;
            let mut wide = null_mut();
            if ConvertSidToStringSidW(sid, &mut wide) == 0 { return Err(()); }
            let mut result = Vec::new();
            while *wide.add(result.len()) != 0 { result.push(*wide.add(result.len())); }
            LocalFree(wide.cast());
            result.extend(format!("//Keyfold//quick-{id}\0").encode_utf16());
            Ok(result)
        }
    }

    fn set(key: &Handle, prop: PCWSTR, value: u32) -> Result<(), ()> {
        // SAFETY: the DWORD lives throughout the call. All property names are static.
        unsafe { ok(NCryptSetProperty(key.0, prop, value.to_le_bytes().as_ptr(), 4, 0)) }
    }

    fn get(key: &Handle, prop: PCWSTR) -> Result<u32, ()> {
        let mut bytes = [0; 4];
        let mut len = 0;
        // SAFETY: the returned DWORD is bounded by the supplied buffer.
        unsafe { ok(NCryptGetProperty(key.0, prop, bytes.as_mut_ptr(), 4, &mut len, 0))?; }
        if len != 4 { return Err(()); }
        Ok(u32::from_le_bytes(bytes))
    }

    fn delete(mut key: Handle) {
        // SAFETY: a successful deletion consumes the handle.
        if unsafe { NCryptDeleteKey(key.0, NCRYPT_SILENT_FLAG) } == 0 { key.0 = 0; }
    }

    fn key(id: Uuid, create: bool) -> Result<Handle, ()> {
        let mut provider = Handle(0);
        let mut k = Handle(0);
        let name = name(id)?;
        // SAFETY: provider and key handles are owned by this function, name is NUL terminated.
        unsafe {
            ok(NCryptOpenStorageProvider(&mut provider.0, MS_NGC_KEY_STORAGE_PROVIDER, 0))?;
            if create {
                ok(NCryptCreatePersistedKey(provider.0, &mut k.0, BCRYPT_RSA_ALGORITHM, name.as_ptr(), 0, 0))?;
                set(&k, NCRYPT_LENGTH_PROPERTY, 2048)?;
                set(&k, NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_ALLOW_DECRYPT_FLAG)?;
                set(&k, CACHE_TYPE, AUTH_MANDATORY)?;
                ok(NCryptFinalizeKey(k.0, 0))?;
            } else {
                ok(NCryptOpenKey(provider.0, &mut k.0, name.as_ptr(), 0, 0))?;
            }
        }
        Ok(k)
    }

    pub fn remove(id: Uuid) {
        if let Ok(k) = key(id, false) { delete(k); }
    }

    fn check_policy(k: &Handle) -> Result<(), ()> {
        if get(k, CACHE_TYPE)? != AUTH_MANDATORY || get(k, NCRYPT_EXPORT_POLICY_PROPERTY)? != 0 {
            return Err(());
        }
        Ok(())
    }

    fn padding() -> BCRYPT_OAEP_PADDING_INFO {
        BCRYPT_OAEP_PADDING_INFO { pszAlgId: BCRYPT_SHA256_ALGORITHM, pbLabel: null_mut(), cbLabel: 0 }
    }

    pub fn create(id: Uuid) -> Result<(), ()> {
        key(id, true).map(drop)
    }

    pub fn encrypt(id: Uuid, data: &[u8]) -> Result<Vec<u8>, ()> {
        let k = key(id, false)?;
        let mut out = vec![0; 256];
        let mut len = 0;
        let pad = padding();
        // SAFETY: lengths correspond to the live input, padding and 2048-bit output buffers.
        if check_policy(&k).is_err() || unsafe {
            NCryptEncrypt(k.0, data.as_ptr(), data.len() as u32, (&raw const pad).cast(),
                          out.as_mut_ptr(), 256, &mut len, NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG)
        } != 0 || len != 256 {
            return Err(());
        }
        Ok(out)
    }

    pub fn decrypt(id: Uuid, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, ()> {
        let k = key(id, false)?;
        check_policy(&k)?;
        set(&k, NCRYPT_PIN_CACHE_IS_GESTURE_REQUIRED_PROPERTY, NCRYPT_PIN_CACHE_REQUIRE_GESTURE_FLAG)?;
        let mut out = Zeroizing::new(vec![0; 256]);
        let mut len = 0;
        let pad = padding();
        // SAFETY: the buffers and padding are valid throughout the synchronous OS prompt.
        unsafe {
            ok(NCryptDecrypt(k.0, data.as_ptr(), data.len() as u32, (&raw const pad).cast(),
                             out.as_mut_ptr(), 256, &mut len, NCRYPT_PAD_OAEP_FLAG))?;
        }
        out.truncate(len as usize);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_is_local_and_renewal_checks_the_password_envelope() {
        let dir = std::env::temp_dir().join(format!("kf-device-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vid = [1; 16];
        let root = VaultRootKey::from_bytes([2; 32]);
        let policy = Policy { mode: 3, hours: 8, verified_at: 7 };
        let pair = quick_unlock::enroll(policy, 7, root.as_bytes(), b"wrap").unwrap();
        let (ticket, _) = pair.split_at(TICKET_LEN);
        let r = Record { id: Uuid::new_v4(), ticket: ticket.to_vec(), ciphertext: vec![4; 256] };
        r.write(&dir, &vid).unwrap();
        assert!(!r.valid());
        assert!(matches!(r.open(b"wrap"), Err(e) if e == EXPIRED));
        assert!(Record::read(&dir, &[0; 16]).is_none());
        assert!(Record::decode(&[0; 32]).is_none());
        renew(&dir, &vid, &root, b"other", now());
        assert!(!Record::read(&dir, &vid).unwrap().valid());
        renew(&dir, &vid, &root, b"wrap", now());
        assert!(Record::read(&dir, &vid).unwrap().valid());
        let public = serde_json::to_string(&status(&dir, Some(vid), true)).unwrap();
        assert!(!public.contains("ticket") && !public.contains("ciphertext") && !public.contains(&r.id.to_string()));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
