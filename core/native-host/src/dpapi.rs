//! Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) protection for per-identity
//! 256-bit Secret Keys shared between Keyfold for Windows and `keyfold-native-host.exe`.
//!
//! Envelope format on Windows: `b"KFDP1" || DPAPI_BLOB`
//! - Bound strictly to the current Windows logon user (`dwFlags = CRYPTPROTECT_UI_FORBIDDEN`,
//!   WITHOUT `CRYPTPROTECT_LOCAL_MACHINE`).
//! - Uses explicit application entropy `b"keyfold/v0/win-dpapi-sk"`.
//! - On Unix platforms, stores raw 32 bytes inside `chmod 0600` private storage.

use zeroize::Zeroizing;

#[cfg(windows)]
const DPAPI_MAGIC: &[u8; 5] = b"KFDP1";
#[cfg(windows)]
const DPAPI_ENTROPY: &[u8] = b"keyfold/v0/win-dpapi-sk";

/// Wraps a 32-byte Secret Key for at-rest storage on the current OS.
pub fn protect_secret_key(secret: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
    #[cfg(windows)]
    {
        win_dpapi_protect(secret)
    }
    #[cfg(not(windows))]
    {
        Ok(secret.to_vec())
    }
}

/// Unwraps a 32-byte Secret Key from at-rest storage on the current OS.
pub fn unprotect_secret_key(stored: &[u8]) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    #[cfg(windows)]
    {
        if stored.len() >= DPAPI_MAGIC.len() && stored.get(..5) == Some(DPAPI_MAGIC.as_slice()) {
            let blob = stored.get(5..).ok_or("secret_key_corrupt")?;
            return win_dpapi_unprotect(blob);
        }
        // Backward-compatible fallback if an existing raw 32-byte file exists.
        let arr: [u8; 32] = stored.try_into().map_err(|_| "secret_key_corrupt")?;
        Ok(Zeroizing::new(arr))
    }
    #[cfg(not(windows))]
    {
        let arr: [u8; 32] = stored.try_into().map_err(|_| "secret_key_corrupt")?;
        Ok(Zeroizing::new(arr))
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn win_dpapi_protect(secret: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    };

    let mut plain_copy = Zeroizing::new(*secret);
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: plain_copy.len() as u32,
        pbData: plain_copy.as_mut_ptr(),
    };
    let mut entropy_copy = DPAPI_ENTROPY.to_vec();
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy_copy.len() as u32,
        pbData: entropy_copy.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            ptr::null(),
            &entropy_blob,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err("dpapi_protect_failed");
    }

    let protected_slice =
        unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let mut result = Vec::with_capacity(DPAPI_MAGIC.len() + protected_slice.len());
    result.extend_from_slice(DPAPI_MAGIC);
    result.extend_from_slice(protected_slice);
    unsafe {
        LocalFree(out_blob.pbData as *mut _);
    }
    Ok(result)
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn win_dpapi_unprotect(blob: &[u8]) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
    };

    let mut in_buf = blob.to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: in_buf.len() as u32,
        pbData: in_buf.as_mut_ptr(),
    };
    let mut entropy_copy = DPAPI_ENTROPY.to_vec();
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy_copy.len() as u32,
        pbData: entropy_copy.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            ptr::null_mut(),
            &entropy_blob,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err("dpapi_unprotect_failed");
    }

    let plain_slice =
        unsafe { std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize) };
    let arr_res: Result<[u8; 32], _> = plain_slice.as_ref().try_into();
    // Wipe DPAPI heap buffer before freeing.
    for b in plain_slice.iter_mut() {
        *b = 0;
    }
    unsafe {
        LocalFree(out_blob.pbData as *mut _);
    }

    let arr = arr_res.map_err(|_| "secret_key_corrupt")?;
    Ok(Zeroizing::new(arr))
}
