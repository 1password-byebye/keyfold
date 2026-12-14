//! Narrow, panic-free C ABI bridge exposing `keyfold-crypto` and `keyfold-sync`
//! to Swift (Apple), Kotlin (Android), and C# (Windows).
//!
//! Safety discipline:
//! - Every entrypoint catches unwinds (`catch_unwind`) so Rust never unwinds across FFI.
//! - All caller pointers are null-checked and length-validated before reading/writing.
//! - All Rust-allocated output buffers are zeroized on `keyfold_buffer_free`.

#![allow(clippy::not_unsafe_ptr_arg_deref)]

use core::panic::AssertUnwindSafe;
use core::slice;
use std::panic::catch_unwind;

use keyfold_crypto::{
    Argon2Params, CryptoError, DeviceId, KeyGeneration, MlDsa65KeyPair, RecordHeader, RecordKind,
    RecordParents, RevisionId, SealedRecord, SecretKey, TotpAlgorithm, VaultId, VaultRootKey,
    WrappedRootKey, XWING_ENCAPSULATED_LEN, XWING_PUBLIC_KEY_LEN, XWingPrivateKey,
    compute_session_fingerprint, compute_totp, derive_unlock_key, generate_passphrase,
    generate_random_password, verify_mldsa65, xwing_hpke_open, xwing_hpke_seal,
};
use keyfold_sync::{Change, History, Parents, Problem, RevisionId as SyncRevisionId, Scope};
use zeroize::Zeroize;

const KF_OK: i32 = 0;
const KF_ERR_NULL_POINTER: i32 = -1;
const KF_ERR_RANDOM_SOURCE: i32 = -2;
const KF_ERR_INVALID_PASSWORD: i32 = -3;
const KF_ERR_INVALID_SECRET_KEY: i32 = -4;
const KF_ERR_INVALID_KDF_PARAMS: i32 = -5;
const KF_ERR_INVALID_GENERATION: i32 = -6;
const KF_ERR_INVALID_LENGTH: i32 = -7;
const KF_ERR_MALFORMED_ENCODING: i32 = -8;
const KF_ERR_AUTH_FAILED: i32 = -9;
const KF_ERR_SCOPE_MISMATCH: i32 = -10;
const KF_ERR_PAIRING_EXPIRED: i32 = -11;
const KF_ERR_PAIRING_CONSUMED: i32 = -12;
const KF_ERR_INVALID_TOTP: i32 = -13;
const KF_ERR_PRIMITIVE: i32 = -14;
const KF_ERR_PANIC: i32 = -99;

const KF_HIST_ALREADY_SEEN: i32 = 1;
const KF_HIST_SINGLE_HEAD: i32 = 2;
const KF_HIST_PRESERVE_BRANCHES: i32 = 3;
const KF_HIST_WRONG_SCOPE: i32 = -20;
const KF_HIST_INCONSISTENT: i32 = -21;
const KF_HIST_MISSING_PARENT: i32 = -22;

#[repr(C)]
pub struct KeyfoldBuffer {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

pub struct KeyfoldHistoryHandle {
    inner: History,
}

fn map_err(err: CryptoError) -> i32 {
    match err {
        CryptoError::RandomSourceFailed => KF_ERR_RANDOM_SOURCE,
        CryptoError::InvalidPassword => KF_ERR_INVALID_PASSWORD,
        CryptoError::InvalidSecretKey => KF_ERR_INVALID_SECRET_KEY,
        CryptoError::InvalidKdfParams => KF_ERR_INVALID_KDF_PARAMS,
        CryptoError::InvalidKeyGeneration => KF_ERR_INVALID_GENERATION,
        CryptoError::InvalidInputLength => KF_ERR_INVALID_LENGTH,
        CryptoError::MalformedEncoding => KF_ERR_MALFORMED_ENCODING,
        CryptoError::AuthenticationFailed => KF_ERR_AUTH_FAILED,
        CryptoError::ScopeMismatch => KF_ERR_SCOPE_MISMATCH,
        CryptoError::PairingExpired => KF_ERR_PAIRING_EXPIRED,
        CryptoError::PairingAlreadyConsumed => KF_ERR_PAIRING_CONSUMED,
        CryptoError::InvalidTotpSecret => KF_ERR_INVALID_TOTP,
        CryptoError::PrimitiveError => KF_ERR_PRIMITIVE,
    }
}

fn ffi_guard<F: FnOnce() -> Result<i32, i32>>(f: F) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(code)) => code,
        Ok(Err(code)) => code,
        Err(_) => KF_ERR_PANIC,
    }
}

unsafe fn read_slice<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(KF_ERR_NULL_POINTER);
    }
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

unsafe fn read_fixed<const N: usize>(ptr: *const u8) -> Result<[u8; N], i32> {
    if ptr.is_null() {
        return Err(KF_ERR_NULL_POINTER);
    }
    let slice = unsafe { slice::from_raw_parts(ptr, N) };
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Ok(out)
}

unsafe fn write_fixed<const N: usize>(ptr: *mut u8, bytes: &[u8; N]) -> Result<(), i32> {
    if ptr.is_null() {
        return Err(KF_ERR_NULL_POINTER);
    }
    let out = unsafe { slice::from_raw_parts_mut(ptr, N) };
    out.copy_from_slice(bytes);
    Ok(())
}

unsafe fn write_buffer(out: *mut KeyfoldBuffer, mut vec: Vec<u8>) -> Result<(), i32> {
    if out.is_null() {
        vec.zeroize();
        return Err(KF_ERR_NULL_POINTER);
    }
    vec.shrink_to_fit();
    let ptr = vec.as_mut_ptr();
    let len = vec.len();
    let cap = vec.capacity();
    core::mem::forget(vec);
    unsafe {
        *out = KeyfoldBuffer { ptr, len, cap };
    }
    Ok(())
}

unsafe fn read_utf8<'a>(ptr: *const u8, len: usize) -> Result<&'a str, i32> {
    let bytes = unsafe { read_slice(ptr, len)? };
    core::str::from_utf8(bytes).map_err(|_| KF_ERR_MALFORMED_ENCODING)
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_buffer_free(buf: KeyfoldBuffer) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !buf.ptr.is_null() && buf.cap > 0 {
            let mut vec = unsafe { Vec::from_raw_parts(buf.ptr, buf.len, buf.cap) };
            vec.zeroize();
        }
    }));
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_generate_secret_key(out_key: *mut u8) -> i32 {
    ffi_guard(|| {
        let sk = SecretKey::generate().map_err(map_err)?;
        unsafe { write_fixed::<32>(out_key, sk.as_bytes())? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_format_secret_key(key: *const u8, out_utf8: *mut KeyfoldBuffer) -> i32 {
    ffi_guard(|| {
        let raw = unsafe { read_fixed::<32>(key)? };
        let sk = SecretKey::from_bytes(raw);
        let formatted = sk.to_emergency_kit_string();
        unsafe { write_buffer(out_utf8, formatted.into_bytes())? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_parse_secret_key(
    utf8_ptr: *const u8,
    utf8_len: usize,
    out_key: *mut u8,
) -> i32 {
    ffi_guard(|| {
        let text = unsafe { read_utf8(utf8_ptr, utf8_len)? };
        let sk = SecretKey::from_emergency_kit_string(text).map_err(map_err)?;
        unsafe { write_fixed::<32>(out_key, sk.as_bytes())? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_generate_root_key(out_root: *mut u8) -> i32 {
    ffi_guard(|| {
        let rk = VaultRootKey::generate().map_err(map_err)?;
        unsafe { write_fixed::<32>(out_root, rk.as_bytes())? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_generate_vault_id(out_vault_id: *mut u8) -> i32 {
    ffi_guard(|| {
        let vid = VaultId::generate().map_err(map_err)?;
        unsafe { write_fixed::<16>(out_vault_id, vid.as_bytes())? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_derive_unlock_key(
    pw_ptr: *const u8,
    pw_len: usize,
    secret_key: *const u8,
    salt: *const u8,
    memory_kib: u32,
    iterations: u32,
    lanes: u32,
    out_unlock_key: *mut u8,
) -> i32 {
    ffi_guard(|| {
        let pw = unsafe { read_utf8(pw_ptr, pw_len)? };
        let sk = SecretKey::from_bytes(unsafe { read_fixed::<32>(secret_key)? });
        let salt_arr = unsafe { read_fixed::<16>(salt)? };
        let params = Argon2Params::new(memory_kib, iterations, lanes).map_err(map_err)?;
        let unlock = derive_unlock_key(pw, &sk, &salt_arr, params).map_err(map_err)?;
        unsafe { write_fixed::<32>(out_unlock_key, unlock.as_bytes())? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_wrap_root_key(
    root_key: *const u8,
    pw_ptr: *const u8,
    pw_len: usize,
    secret_key: *const u8,
    vault_id: *const u8,
    generation: u32,
    memory_kib: u32,
    iterations: u32,
    lanes: u32,
    out_envelope: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let rk = VaultRootKey::from_bytes(unsafe { read_fixed::<32>(root_key)? });
        let pw = unsafe { read_utf8(pw_ptr, pw_len)? };
        let sk = SecretKey::from_bytes(unsafe { read_fixed::<32>(secret_key)? });
        let vid = VaultId(unsafe { read_fixed::<16>(vault_id)? });
        let key_gen = KeyGeneration::new(generation).map_err(map_err)?;
        let params = Argon2Params::new(memory_kib, iterations, lanes).map_err(map_err)?;
        let wrapped = WrappedRootKey::seal_with_password(&rk, pw, &sk, vid, key_gen, params)
            .map_err(map_err)?;
        let encoded = wrapped.to_bytes().map_err(map_err)?;
        unsafe { write_buffer(out_envelope, encoded)? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_unwrap_root_key(
    env_ptr: *const u8,
    env_len: usize,
    pw_ptr: *const u8,
    pw_len: usize,
    secret_key: *const u8,
    expected_vault_id: *const u8,
    out_root_key: *mut u8,
    out_generation: *mut u32,
) -> i32 {
    ffi_guard(|| {
        let env_bytes = unsafe { read_slice(env_ptr, env_len)? };
        let pw = unsafe { read_utf8(pw_ptr, pw_len)? };
        let sk = SecretKey::from_bytes(unsafe { read_fixed::<32>(secret_key)? });
        let expected_vid = VaultId(unsafe { read_fixed::<16>(expected_vault_id)? });
        let wrapped = WrappedRootKey::from_bytes(env_bytes).map_err(map_err)?;
        let root = wrapped
            .open_with_password(pw, &sk, expected_vid)
            .map_err(map_err)?;
        unsafe { write_fixed::<32>(out_root_key, root.as_bytes())? };
        if !out_generation.is_null() {
            unsafe { *out_generation = wrapped.key_generation.get() };
        }
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_seal_item_record(
    root_key: *const u8,
    vault_id: *const u8,
    generation: u32,
    revision_id: *const u8,
    parent_count: u8,
    parent1_or_null: *const u8,
    parent2_or_null: *const u8,
    author_device_id: *const u8,
    plaintext_ptr: *const u8,
    plaintext_len: usize,
    out_sealed: *mut KeyfoldBuffer,
    out_object_id: *mut u8,
) -> i32 {
    ffi_guard(|| {
        let rk = VaultRootKey::from_bytes(unsafe { read_fixed::<32>(root_key)? });
        let vid = VaultId(unsafe { read_fixed::<16>(vault_id)? });
        let key_gen = KeyGeneration::new(generation).map_err(map_err)?;
        let rev = RevisionId(unsafe { read_fixed::<32>(revision_id)? });
        let parents = match parent_count {
            0 => RecordParents::Genesis,
            1 => RecordParents::Edit(RevisionId(unsafe { read_fixed::<32>(parent1_or_null)? })),
            2 => RecordParents::Merge(
                RevisionId(unsafe { read_fixed::<32>(parent1_or_null)? }),
                RevisionId(unsafe { read_fixed::<32>(parent2_or_null)? }),
            ),
            _ => return Err(KF_ERR_MALFORMED_ENCODING),
        };
        let author = DeviceId(unsafe { read_fixed::<16>(author_device_id)? });
        let pt = unsafe { read_slice(plaintext_ptr, plaintext_len)? };

        let header = RecordHeader {
            kind: RecordKind::ItemRevision,
            vault_id: vid,
            key_generation: key_gen,
            revision_id: rev,
            parents,
            author,
        };
        let sealed = SealedRecord::seal(&rk, header, pt).map_err(map_err)?;
        let bytes = sealed.to_bytes().map_err(map_err)?;
        let obj_id = keyfold_crypto::ObjectId::of_bytes(&bytes);
        unsafe {
            write_fixed::<32>(out_object_id, obj_id.as_bytes())?;
            write_buffer(out_sealed, bytes)?;
        }
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_open_item_record(
    root_key: *const u8,
    expected_vault_id: *const u8,
    expected_generation: u32,
    sealed_ptr: *const u8,
    sealed_len: usize,
    out_plaintext: *mut KeyfoldBuffer,
    out_revision_id: *mut u8,
    out_author_device_id: *mut u8,
) -> i32 {
    ffi_guard(|| {
        let rk = VaultRootKey::from_bytes(unsafe { read_fixed::<32>(root_key)? });
        let vid = VaultId(unsafe { read_fixed::<16>(expected_vault_id)? });
        let key_gen = KeyGeneration::new(expected_generation).map_err(map_err)?;
        let bytes = unsafe { read_slice(sealed_ptr, sealed_len)? };
        let record = SealedRecord::from_bytes(bytes).map_err(map_err)?;
        let pt = record.open(&rk, vid, key_gen).map_err(map_err)?;
        unsafe {
            if !out_revision_id.is_null() {
                write_fixed::<32>(out_revision_id, record.header.revision_id.as_bytes())?;
            }
            if !out_author_device_id.is_null() {
                write_fixed::<16>(out_author_device_id, record.header.author.as_bytes())?;
            }
            write_buffer(out_plaintext, pt.to_vec())?;
        }
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_mldsa65_keygen(
    out_seed: *mut u8,
    out_pk: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let kp = MlDsa65KeyPair::generate().map_err(map_err)?;
        let pk = kp.public_key_bytes();
        unsafe {
            write_fixed::<32>(out_seed, kp.seed_bytes())?;
            write_buffer(out_pk, pk)?;
        }
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_mldsa65_sign(
    seed: *const u8,
    ctx_ptr: *const u8,
    ctx_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    out_sig: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let kp = MlDsa65KeyPair::from_seed(unsafe { read_fixed::<32>(seed)? });
        let ctx = unsafe { read_slice(ctx_ptr, ctx_len)? };
        let msg = unsafe { read_slice(msg_ptr, msg_len)? };
        let sig = kp.sign(ctx, msg).map_err(map_err)?;
        unsafe { write_buffer(out_sig, sig)? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_mldsa65_verify(
    pk_ptr: *const u8,
    pk_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
) -> i32 {
    ffi_guard(|| {
        let pk = unsafe { read_slice(pk_ptr, pk_len)? };
        let ctx = unsafe { read_slice(ctx_ptr, ctx_len)? };
        let msg = unsafe { read_slice(msg_ptr, msg_len)? };
        let sig = unsafe { read_slice(sig_ptr, sig_len)? };
        verify_mldsa65(pk, ctx, msg, sig).map_err(map_err)?;
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_xwing_keygen(out_seed: *mut u8, out_pk: *mut u8) -> i32 {
    ffi_guard(|| {
        let sk = XWingPrivateKey::generate().map_err(map_err)?;
        let pk = sk.public_key_bytes();
        unsafe {
            write_fixed::<32>(out_seed, sk.seed_bytes())?;
            write_fixed::<XWING_PUBLIC_KEY_LEN>(out_pk, &pk)?;
        }
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_xwing_hpke_seal(
    recipient_pk: *const u8,
    info_ptr: *const u8,
    info_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    pt_ptr: *const u8,
    pt_len: usize,
    out_enc: *mut u8,
    out_ct: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let pk = unsafe { read_fixed::<XWING_PUBLIC_KEY_LEN>(recipient_pk)? };
        let info = unsafe { read_slice(info_ptr, info_len)? };
        let aad = unsafe { read_slice(aad_ptr, aad_len)? };
        let pt = unsafe { read_slice(pt_ptr, pt_len)? };
        let (enc, ct) = xwing_hpke_seal(&pk, info, aad, pt).map_err(map_err)?;
        unsafe {
            write_fixed::<XWING_ENCAPSULATED_LEN>(out_enc, &enc)?;
            write_buffer(out_ct, ct)?;
        }
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_xwing_hpke_open(
    recipient_seed: *const u8,
    enc: *const u8,
    info_ptr: *const u8,
    info_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    ct_ptr: *const u8,
    ct_len: usize,
    out_pt: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let sk = XWingPrivateKey::from_seed(unsafe { read_fixed::<32>(recipient_seed)? });
        let enc_arr = unsafe { read_fixed::<XWING_ENCAPSULATED_LEN>(enc)? };
        let info = unsafe { read_slice(info_ptr, info_len)? };
        let aad = unsafe { read_slice(aad_ptr, aad_len)? };
        let ct = unsafe { read_slice(ct_ptr, ct_len)? };
        let pt = xwing_hpke_open(&sk, &enc_arr, info, aad, ct).map_err(map_err)?;
        unsafe { write_buffer(out_pt, pt.to_vec())? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_session_fingerprint(
    sender_pk: *const u8,
    sender_pk_len: usize,
    receiver_pk: *const u8,
    receiver_pk_len: usize,
    challenge: *const u8,
    vault_id: *const u8,
    generation: u32,
    expires_at: u64,
    out_formatted_utf8: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let spk = unsafe { read_slice(sender_pk, sender_pk_len)? };
        let rpk = unsafe { read_slice(receiver_pk, receiver_pk_len)? };
        let ch = unsafe { read_fixed::<32>(challenge)? };
        let vid = VaultId(unsafe { read_fixed::<16>(vault_id)? });
        let key_gen = KeyGeneration::new(generation).map_err(map_err)?;
        let fp = compute_session_fingerprint(spk, rpk, &ch, vid, key_gen, expires_at)
            .map_err(map_err)?;
        unsafe { write_buffer(out_formatted_utf8, fp.into_bytes())? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_generate_password(
    length: usize,
    include_symbols: bool,
    out_utf8: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let pw = generate_random_password(length, include_symbols).map_err(map_err)?;
        unsafe { write_buffer(out_utf8, pw.as_bytes().to_vec())? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_generate_passphrase(
    word_count: usize,
    out_utf8: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let phrase = generate_passphrase(word_count).map_err(map_err)?;
        unsafe { write_buffer(out_utf8, phrase.as_bytes().to_vec())? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_compute_totp(
    secret_utf8: *const u8,
    secret_len: usize,
    unix_ts: u64,
    period: u64,
    algorithm: u8,
    out_digits_utf8: *mut KeyfoldBuffer,
    out_remaining: *mut u32,
) -> i32 {
    ffi_guard(|| {
        let secret = unsafe { read_utf8(secret_utf8, secret_len)? };
        let alg = match algorithm {
            0 => TotpAlgorithm::Sha1,
            1 => TotpAlgorithm::Sha256,
            _ => return Err(KF_ERR_MALFORMED_ENCODING),
        };
        let res = compute_totp(secret, unix_ts, period, alg).map_err(map_err)?;
        if !out_remaining.is_null() {
            unsafe { *out_remaining = res.remaining_seconds };
        }
        unsafe { write_buffer(out_digits_utf8, res.digits.into_bytes())? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_history_new(
    scope: *const u8,
    checkpoint: *const u8,
) -> *mut KeyfoldHistoryHandle {
    match catch_unwind(AssertUnwindSafe(|| -> Result<*mut KeyfoldHistoryHandle, i32> {
        let sc = Scope(unsafe { read_fixed::<32>(scope)? });
        let cp = SyncRevisionId(unsafe { read_fixed::<32>(checkpoint)? });
        let boxed = Box::new(KeyfoldHistoryHandle {
            inner: History::from_checkpoint(sc, cp),
        });
        Ok(Box::into_raw(boxed))
    })) {
        Ok(Ok(ptr)) => ptr,
        _ => core::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_history_free(handle: *mut KeyfoldHistoryHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !handle.is_null() {
            drop(unsafe { Box::from_raw(handle) });
        }
    }));
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_history_observe(
    handle: *mut KeyfoldHistoryHandle,
    scope: *const u8,
    revision_id: *const u8,
    parent_count: u8,
    parent1: *const u8,
    parent2_or_null: *const u8,
    out_missing_parent: *mut u8,
) -> i32 {
    ffi_guard(|| {
        if handle.is_null() {
            return Err(KF_ERR_NULL_POINTER);
        }
        let h = unsafe { &mut (*handle).inner };
        let sc = Scope(unsafe { read_fixed::<32>(scope)? });
        let rev = SyncRevisionId(unsafe { read_fixed::<32>(revision_id)? });
        let parents = match parent_count {
            1 => Parents::Edit(SyncRevisionId(unsafe { read_fixed::<32>(parent1)? })),
            2 => Parents::Merge(
                SyncRevisionId(unsafe { read_fixed::<32>(parent1)? }),
                SyncRevisionId(unsafe { read_fixed::<32>(parent2_or_null)? }),
            ),
            _ => return Err(KF_ERR_MALFORMED_ENCODING),
        };
        match h.observe_authenticated(sc, rev, parents) {
            Ok(Change::AlreadySeen) => Ok(KF_HIST_ALREADY_SEEN),
            Ok(Change::SingleHead) => Ok(KF_HIST_SINGLE_HEAD),
            Ok(Change::PreserveBranches) => Ok(KF_HIST_PRESERVE_BRANCHES),
            Err(Problem::WrongScope) => Err(KF_HIST_WRONG_SCOPE),
            Err(Problem::InconsistentHistory) => Err(KF_HIST_INCONSISTENT),
            Err(Problem::MissingParent(missing)) => {
                if !out_missing_parent.is_null() {
                    unsafe { write_fixed::<32>(out_missing_parent, &missing.0)? };
                }
                Err(KF_HIST_MISSING_PARENT)
            }
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_history_heads(
    handle: *const KeyfoldHistoryHandle,
    out_concatenated_32b_ids: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        if handle.is_null() {
            return Err(KF_ERR_NULL_POINTER);
        }
        let h = unsafe { &(*handle).inner };
        let mut flat = Vec::with_capacity(h.heads().len() * 32);
        for head in h.heads() {
            flat.extend_from_slice(&head.0);
        }
        unsafe { write_buffer(out_concatenated_32b_ids, flat)? };
        Ok(KF_OK)
    })
}

/* ---- Cross-Platform Sync Wire Protocol (`KFS1`) & Scope Helpers ---- */

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_wire_encode_frame(
    header_ptr: *const u8,
    header_len: usize,
    payload_ptr: *const u8,
    payload_len: usize,
    out_frame: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let header = unsafe { read_slice(header_ptr, header_len)? };
        let payload = unsafe { read_slice(payload_ptr, payload_len)? };
        let encoded = keyfold_sync::wire::encode_wire_frame(header, payload).map_err(|_| KF_ERR_INVALID_LENGTH)?;
        unsafe { write_buffer(out_frame, encoded)? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_wire_decode_frame(
    body_ptr: *const u8,
    body_len: usize,
    out_header: *mut KeyfoldBuffer,
    out_payload: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let body = unsafe { read_slice(body_ptr, body_len)? };
        let decoded = keyfold_sync::wire::decode_wire_frame_body(body).map_err(|_| KF_ERR_MALFORMED_ENCODING)?;
        unsafe { write_buffer(out_header, decoded.header_json)? };
        unsafe { write_buffer(out_payload, decoded.payload)? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_pairing_build_aad(
    session_nonce: *const u8,
    out_aad: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let nonce = unsafe { read_fixed::<16>(session_nonce)? };
        let aad = keyfold_sync::wire::build_pairing_aad(&nonce);
        unsafe { write_buffer(out_aad, aad)? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_sync_compute_scope(
    vault_id: *const u8,
    generation: u32,
    out_scope: *mut u8,
) -> i32 {
    ffi_guard(|| {
        if generation == 0 {
            return Err(KF_ERR_INVALID_GENERATION);
        }
        let vid = unsafe { read_fixed::<16>(vault_id)? };
        let mut buf = Vec::with_capacity(keyfold_sync::wire::SYNC_SCOPE_DOMAIN.len() + 20);
        buf.extend_from_slice(keyfold_sync::wire::SYNC_SCOPE_DOMAIN);
        buf.extend_from_slice(&vid);
        buf.extend_from_slice(&generation.to_be_bytes());
        let obj = keyfold_crypto::keys::ObjectId::of_bytes(&buf);
        unsafe { write_fixed::<32>(out_scope, obj.as_bytes())? };
        Ok(KF_OK)
    })
}

/* ---- Extensible Vault Migration Engine (keyfold_migration) ---- */

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_migration_providers_json(out_json_utf8: *mut KeyfoldBuffer) -> i32 {
    ffi_guard(|| {
        let reg = keyfold_migration::MigrationRegistry::default();
        let json = reg.providers_json_string();
        unsafe { write_buffer(out_json_utf8, json.into_bytes())? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_migration_parse(
    provider_id_utf8: *const u8,
    provider_id_len: usize,
    filename_utf8: *const u8,
    filename_len: usize,
    input_ptr: *const u8,
    input_len: usize,
    out_preview_json_utf8: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let provider_id = unsafe { read_utf8(provider_id_utf8, provider_id_len)? };
        let filename = unsafe { read_utf8(filename_utf8, filename_len)? };
        let input = unsafe { read_slice(input_ptr, input_len)? };
        let reg = keyfold_migration::MigrationRegistry::default();
        let preview = reg
            .parse_for_provider(provider_id, filename, input)
            .map_err(|err| match err {
                keyfold_migration::MigrationError::EmptyInput
                | keyfold_migration::MigrationError::InputTooLarge
                | keyfold_migration::MigrationError::TooManyItems => KF_ERR_INVALID_LENGTH,
                keyfold_migration::MigrationError::ProviderNotYetImplemented(_)
                | keyfold_migration::MigrationError::UnknownProvider(_) => KF_ERR_PRIMITIVE,
                _ => KF_ERR_MALFORMED_ENCODING,
            })?;
        let json = preview.to_json_string();
        unsafe { write_buffer(out_preview_json_utf8, json.into_bytes())? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_migration_shred_file(path_utf8: *const u8, path_len: usize) -> i32 {
    ffi_guard(|| {
        let path_str = unsafe { read_utf8(path_utf8, path_len)? };
        let path = std::path::Path::new(path_str);
        keyfold_migration::secure_shred_export_file(path).map_err(|_| KF_ERR_PRIMITIVE)?;
        Ok(KF_OK)
    })
}
