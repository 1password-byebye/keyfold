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
const KF_ERR_MIGRATION_TOO_MANY_ITEMS: i32 = -15;
const KF_ERR_MIGRATION_INPUT_TOO_LARGE: i32 = -16;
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

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_mac_shortcuts_load(
    saved: *const u16, saved_count: usize, out: *mut u16, out_count: usize,
) -> i32 {
    use keyfold_shortcuts::{ACTIONS, Bindings, Desktop, load_bindings};
    ffi_guard(|| {
        if out.is_null() || (saved_count != 0 && saved.is_null()) {
            return Err(KF_ERR_NULL_POINTER);
        }
        if out_count != ACTIONS.len() {
            return Err(KF_ERR_INVALID_LENGTH);
        }
        let input = if saved_count == 0 || saved_count > ACTIONS.len() {
            &[][..]
        } else {
            // SAFETY: the caller supplies saved_count readable, aligned u16s.
            unsafe { slice::from_raw_parts(saved, saved_count) }
        };
        let bindings = load_bindings(Desktop::Mac, input);
        // SAFETY: the caller supplies out_count writable u16s, checked against Bindings above.
        unsafe { out.cast::<Bindings>().write_unaligned(bindings) };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_mac_shortcuts_validate(bindings: *const u16, count: usize) -> i32 {
    use keyfold_shortcuts::{ACTIONS, Bindings, Desktop, Error, validate};
    ffi_guard(|| {
        if bindings.is_null() {
            return Err(KF_ERR_NULL_POINTER);
        }
        if count != ACTIONS.len() {
            return Err(KF_ERR_INVALID_LENGTH);
        }
        // SAFETY: caller supplies count readable u16s, checked against the fixed v1 array.
        let values = unsafe { bindings.cast::<Bindings>().read_unaligned() };
        Ok(match validate(Desktop::Mac, &values) {
            Ok(()) => KF_OK,
            Err(Error::Invalid) => 1,
            Err(Error::Reserved) => 2,
            Err(Error::Duplicate) => 3,
        })
    })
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
pub extern "C" fn keyfold_quick_info(ticket: *const u8, len: usize, now: i64, field: i32) -> i32 {
    use keyfold_crypto::quick_unlock::{Policy, DEFAULT_HOURS, HOURS, TICKET_LEN};
    ffi_guard(|| {
        let policy = Policy::read(unsafe { read_slice(ticket, len)? });
        Ok(match field {
            0 => policy.map_or(0, |p| p.mode),
            1 => policy.map_or(0, |p| p.hours),
            2 => policy.map_or(0, |p| p.remaining(now) as i32),
            3 => DEFAULT_HOURS,
            4 => TICKET_LEN as i32,
            10.. => HOURS.get((field - 10) as usize).copied().unwrap_or(0),
            _ => 0,
        })
    })
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn keyfold_quick_action(
    action: i32, mode: i32, hours: i32, verified_at: i64, now: i64,
    ticket: *const u8, ticket_len: usize, secret: *const u8, secret_len: usize,
    envelope: *const u8, envelope_len: usize, out: *mut KeyfoldBuffer,
) -> i32 {
    use keyfold_crypto::quick_unlock::{self, Policy};
    ffi_guard(|| {
        if out.is_null() {
            return Err(KF_ERR_NULL_POINTER);
        }
        let t = unsafe { read_slice(ticket, ticket_len)? };
        let s = unsafe { read_slice(secret, secret_len)? };
        let e = unsafe { read_slice(envelope, envelope_len)? };
        let mut result = match action {
            1 => quick_unlock::enroll(Policy { mode, hours, verified_at }, now, s, e),
            2 => quick_unlock::open(t, s, e, now),
            3 => quick_unlock::renew(t, s, e, now).map(zeroize::Zeroizing::new),
            _ => None,
        }.ok_or(KF_ERR_AUTH_FAILED)?;
        unsafe { write_buffer(out, std::mem::take(&mut *result))? };
        Ok(KF_OK)
    })
}

/// Seconds before an idle desktop session must lock, or a preference value for the interface.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_auto_lock(minutes: i32, idle_secs: i64, field: i32) -> i32 {
    use keyfold_crypto::session_lock::{self, MINUTES};
    ffi_guard(|| {
        Ok(match field {
            0 => session_lock::remaining(minutes, idle_secs) as i32,
            1 => session_lock::minutes(minutes),
            10.. => MINUTES.get((field - 10) as usize).copied().unwrap_or(0),
            _ => 0,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_unlock_action(
    prompting: bool, quick_unlock: bool, use_password: bool, secs_since_cancel: i64,
) -> i32 {
    use keyfold_crypto::session_lock::{UnlockAction, unlock_action};
    ffi_guard(|| {
        let cancelled = (secs_since_cancel >= 0).then_some(secs_since_cancel);
        Ok(match unlock_action(prompting, quick_unlock, use_password, cancelled) {
            UnlockAction::Wait => 0,
            UnlockAction::Prompt => 1,
            UnlockAction::Window => 2,
        })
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

/// Returns the strength level, 0 to 4, or a negative error. Levels below 2 are not allowed.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_master_password_assess(
    password_utf8: *const u8, password_len: usize, identity_utf8: *const u8, identity_len: usize,
    out_missing: *mut u32,
) -> i32 {
    ffi_guard(|| {
        let password = unsafe { read_utf8(password_utf8, password_len)? };
        let identity = unsafe { read_utf8(identity_utf8, identity_len)? };
        if out_missing.is_null() {
            return Err(KF_ERR_NULL_POINTER);
        }
        let found = keyfold_crypto::master_password::assess(password, identity);
        unsafe { *out_missing = found.missing };
        Ok(i32::from(found.level))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_master_password_suggest(out_utf8: *mut KeyfoldBuffer) -> i32 {
    ffi_guard(|| {
        let phrase = keyfold_crypto::master_password::suggest().map_err(map_err)?;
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

/* ---- WebAuthn / FIDO2 Synced Passkeys (keyfold_crypto::passkey) ---- */

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_passkey_create(
    rp_id_utf8: *const u8,
    rp_id_len: usize,
    user_verified: bool,
    out_credential_id: *mut KeyfoldBuffer,
    out_private_key_pkcs8: *mut KeyfoldBuffer,
    out_authenticator_data: *mut KeyfoldBuffer,
    out_attestation_object: *mut KeyfoldBuffer,
    out_public_key_spki: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let rp_id = unsafe { read_utf8(rp_id_utf8, rp_id_len)? };
        let created = keyfold_crypto::create_passkey_credential(rp_id, user_verified)
            .map_err(map_err)?;
        unsafe {
            write_buffer(out_credential_id, created.credential_id)?;
            write_buffer(
                out_private_key_pkcs8,
                created.private_key_pkcs8.as_der().to_vec(),
            )?;
            write_buffer(out_authenticator_data, created.authenticator_data)?;
            write_buffer(out_attestation_object, created.attestation_object)?;
            write_buffer(out_public_key_spki, created.public_key_spki_der)?;
        }
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_passkey_sign_assertion(
    pkcs8_ptr: *const u8,
    pkcs8_len: usize,
    rp_id_utf8: *const u8,
    rp_id_len: usize,
    client_data_hash: *const u8,
    user_verified: bool,
    out_authenticator_data: *mut KeyfoldBuffer,
    out_signature_der: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let pkcs8 = unsafe { read_slice(pkcs8_ptr, pkcs8_len)? };
        let rp_id = unsafe { read_utf8(rp_id_utf8, rp_id_len)? };
        let cdh = unsafe { read_fixed::<32>(client_data_hash)? };
        let assertion =
            keyfold_crypto::sign_passkey_assertion(pkcs8, rp_id, &cdh, user_verified)
                .map_err(map_err)?;
        unsafe {
            write_buffer(out_authenticator_data, assertion.authenticator_data)?;
            write_buffer(out_signature_der, assertion.signature_der)?;
        }
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_passkey_validate_rp_id(
    rp_id_utf8: *const u8,
    rp_id_len: usize,
    origin_host_utf8: *const u8,
    origin_host_len: usize,
    out_normalized_rp_id_utf8: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let rp_id = unsafe { read_utf8(rp_id_utf8, rp_id_len)? };
        let origin_host = unsafe { read_utf8(origin_host_utf8, origin_host_len)? };
        let normalized = keyfold_crypto::validate_rp_id_for_origin(rp_id, origin_host)
            .map_err(map_err)?;
        unsafe { write_buffer(out_normalized_rp_id_utf8, normalized.into_bytes())? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_passkey_validate_web_origin(
    origin_utf8: *const u8,
    origin_len: usize,
    origin_host_utf8: *const u8,
    origin_host_len: usize,
    rp_id_utf8: *const u8,
    rp_id_len: usize,
    out_normalized_rp_id_utf8: *mut KeyfoldBuffer,
    out_canonical_origin_utf8: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        if out_normalized_rp_id_utf8.is_null() || out_canonical_origin_utf8.is_null() {
            return Err(KF_ERR_NULL_POINTER);
        }
        let origin = unsafe { read_utf8(origin_utf8, origin_len)? };
        let origin_host = unsafe { read_utf8(origin_host_utf8, origin_host_len)? };
        let rp_id = unsafe { read_utf8(rp_id_utf8, rp_id_len)? };
        let (validated_rp, canonical_origin) =
            keyfold_crypto::validate_passkey_web_origin(origin, origin_host, rp_id)
                .map_err(map_err)?;
        unsafe {
            write_buffer(out_normalized_rp_id_utf8, validated_rp.into_bytes())?;
            write_buffer(out_canonical_origin_utf8, canonical_origin.into_bytes())?;
        }
        Ok(KF_OK)
    })
}

#[repr(C)]
pub struct KeyfoldPasskeyTimes {
    pub created_at_ms: i64,
    pub last_used_at_ms: i64,
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_complete_passkey_times(
    created: i64, last_used: i64, other_created: i64, other_used: i64,
) -> KeyfoldPasskeyTimes {
    let (created_at_ms, last_used_at_ms) = keyfold_migration::merge::completed_passkey_times(
        created, last_used, other_created, other_used,
    );
    KeyfoldPasskeyTimes { created_at_ms, last_used_at_ms }
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_password_capture_rank(has_password: bool, matches_submitted: bool) -> u8 {
    keyfold_migration::domain::password_capture_rank(has_password, matches_submitted)
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_passkey_is_autofill_domain(rp_id_utf8: *const u8, rp_id_len: usize) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        let Ok(rp) = (unsafe { read_utf8(rp_id_utf8, rp_id_len) }) else { return false; };
        keyfold_migration::domain::passkey_autofill_domain(rp).as_deref() == Some(rp)
    })).unwrap_or(false)
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_passkey_validate_pkcs8(
    der_ptr: *const u8,
    der_len: usize,
    out_canonical_pkcs8: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let der = unsafe { read_slice(der_ptr, der_len)? };
        let parsed = keyfold_crypto::PasskeyPrivateKeyPkcs8::from_der(der).map_err(map_err)?;
        unsafe { write_buffer(out_canonical_pkcs8, parsed.as_der().to_vec())? };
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
pub extern "C" fn keyfold_detect_password_file(
    filename_utf8: *const u8,
    filename_len: usize,
    input_ptr: *const u8,
    input_len: usize,
    out_provider_utf8: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let filename = unsafe { read_utf8(filename_utf8, filename_len)? };
        let input = unsafe { read_slice(input_ptr, input_len)? };
        let provider = keyfold_migration::providers::detect_password_file(filename, input);
        unsafe { write_buffer(out_provider_utf8, provider.as_str().as_bytes().to_vec())? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_op_cli_record(
    input_ptr: *const u8,
    input_len: usize,
    previous_bytes: usize,
    out_record: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let input = unsafe { read_slice(input_ptr, input_len)? };
        let record = keyfold_migration::providers::onepassword::op_cli_record(input, previous_bytes)
            .map_err(|err| match err {
                keyfold_migration::MigrationError::InputTooLarge => KF_ERR_INVALID_LENGTH,
                _ => KF_ERR_MALFORMED_ENCODING,
            })?;
        unsafe { write_buffer(out_record, record)? };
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
                keyfold_migration::MigrationError::EmptyInput => KF_ERR_INVALID_LENGTH,
                keyfold_migration::MigrationError::InputTooLarge => KF_ERR_MIGRATION_INPUT_TOO_LARGE,
                keyfold_migration::MigrationError::TooManyItems => KF_ERR_MIGRATION_TOO_MANY_ITEMS,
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
pub extern "C" fn keyfold_migration_export_cxf(
    request_json_utf8: *const u8,
    request_json_len: usize,
    out_cxf_json_utf8: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let input = unsafe { read_slice(request_json_utf8, request_json_len)? };
        let cxf = keyfold_migration::export_keyfold_json_to_cxf(input).map_err(|err| match err {
            keyfold_migration::MigrationError::EmptyInput
            | keyfold_migration::MigrationError::InputTooLarge
            | keyfold_migration::MigrationError::TooManyItems => KF_ERR_INVALID_LENGTH,
            _ => KF_ERR_MALFORMED_ENCODING,
        })?;
        unsafe { write_buffer(out_cxf_json_utf8, cxf.into_bytes())? };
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

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_migration_read_verified_file(
    path_utf8: *const u8,
    path_len: usize,
    max_bytes: usize,
    out_bytes: *mut KeyfoldBuffer,
    out_sha256_32: *mut u8,
    out_has_identity: *mut bool,
    out_id_primary: *mut u64,
    out_id_secondary: *mut u64,
) -> i32 {
    ffi_guard(|| {
        if out_sha256_32.is_null()
            || out_has_identity.is_null()
            || out_id_primary.is_null()
            || out_id_secondary.is_null()
        {
            return Err(KF_ERR_NULL_POINTER);
        }
        let path_str = unsafe { read_utf8(path_utf8, path_len)? };
        let path = std::path::Path::new(path_str);
        let (bytes, sha256, identity) =
            keyfold_migration::read_verified_export_file(path, max_bytes).map_err(|err| {
                match err {
                    keyfold_migration::MigrationError::InputTooLarge => KF_ERR_INVALID_LENGTH,
                    _ => KF_ERR_PRIMITIVE,
                }
            })?;
        unsafe {
            write_buffer(out_bytes, bytes)?;
            std::ptr::copy_nonoverlapping(sha256.as_ptr(), out_sha256_32, 32);
            if let Some(id) = identity {
                *out_has_identity = true;
                *out_id_primary = id.primary;
                *out_id_secondary = id.secondary;
            } else {
                *out_has_identity = false;
                *out_id_primary = 0;
                *out_id_secondary = 0;
            }
        }
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_migration_shred_verified_file(
    path_utf8: *const u8,
    path_len: usize,
    expected_sha256_ptr: *const u8,
    expected_sha256_len: usize,
    max_bytes: usize,
) -> i32 {
    keyfold_migration_shred_verified_file_with_identity(
        path_utf8,
        path_len,
        expected_sha256_ptr,
        expected_sha256_len,
        false,
        0,
        0,
        max_bytes,
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_migration_shred_verified_file_with_identity(
    path_utf8: *const u8,
    path_len: usize,
    expected_sha256_ptr: *const u8,
    expected_sha256_len: usize,
    has_identity: bool,
    expected_id_primary: u64,
    expected_id_secondary: u64,
    max_bytes: usize,
) -> i32 {
    ffi_guard(|| {
        let path_str = unsafe { read_utf8(path_utf8, path_len)? };
        let expected_digest: Option<[u8; 32]> = if expected_sha256_len == 0 {
            if !expected_sha256_ptr.is_null() {
                return Err(KF_ERR_INVALID_LENGTH);
            }
            None
        } else if expected_sha256_len == 32 {
            let slice = unsafe { read_slice(expected_sha256_ptr, expected_sha256_len)? };
            let mut arr = [0u8; 32];
            arr.copy_from_slice(slice);
            Some(arr)
        } else {
            return Err(KF_ERR_INVALID_LENGTH);
        };
        let expected_identity = has_identity.then_some(keyfold_migration::ExportFileIdentity {
            primary: expected_id_primary,
            secondary: expected_id_secondary,
        });
        let path = std::path::Path::new(path_str);
        keyfold_migration::secure_shred_verified_export_file_with_identity(
            path,
            expected_digest.as_ref(),
            expected_identity,
            max_bytes,
        )
        .map_err(|_| KF_ERR_PRIMITIVE)?;
        Ok(KF_OK)
    })
}

/// One migration commit in progress. See `keyfold_migration::merge::MergeSession`.
pub struct KeyfoldMergeHandle {
    inner: keyfold_migration::merge::MergeSession,
}

/// Starts committing a migration preview. On success `*out_handle` owns the session and
/// `out_op_json_utf8` holds the first operation for the caller to perform against its vault.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_merge_begin(
    request_json_utf8: *const u8,
    request_json_len: usize,
    out_handle: *mut *mut KeyfoldMergeHandle,
    out_op_json_utf8: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        if out_handle.is_null() || out_op_json_utf8.is_null() {
            return Err(KF_ERR_NULL_POINTER);
        }
        let request = unsafe { read_utf8(request_json_utf8, request_json_len)? };
        let (session, first_op) =
            keyfold_migration::merge::MergeSession::begin(request).map_err(|err| match err {
                keyfold_migration::MigrationError::MalformedJson(_) => KF_ERR_MALFORMED_ENCODING,
                _ => KF_ERR_PRIMITIVE,
            })?;
        unsafe { write_buffer(out_op_json_utf8, first_op.into_bytes())? };
        let boxed = Box::new(KeyfoldMergeHandle { inner: session });
        unsafe {
            *out_handle = Box::into_raw(boxed);
        }
        Ok(KF_OK)
    })
}

/// Passes the caller's reply to the previous operation and returns the next one. The session
/// ends with an operation named `done` or `failed`; free the handle afterwards.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_merge_step(
    handle: *mut KeyfoldMergeHandle,
    reply_json_utf8: *const u8,
    reply_json_len: usize,
    out_op_json_utf8: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        if handle.is_null() || out_op_json_utf8.is_null() {
            return Err(KF_ERR_NULL_POINTER);
        }
        let reply = unsafe { read_utf8(reply_json_utf8, reply_json_len)? };
        let session = unsafe { &mut *handle };
        let next_op = session.inner.step(reply);
        unsafe { write_buffer(out_op_json_utf8, next_op.into_bytes())? };
        Ok(KF_OK)
    })
}

/// Ends a session. Freeing one that has not reached `done` stops the commit at its next
/// vault access; items already saved stay saved.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_merge_free(handle: *mut KeyfoldMergeHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !handle.is_null() {
            drop(unsafe { Box::from_raw(handle) });
        }
    }));
}

/// Preview duplicates using the same vault state as the merge load reply.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_merge_duplicate_flags(
    request_json_utf8: *const u8,
    request_json_len: usize,
    out_flags_json_utf8: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let request = unsafe { read_utf8(request_json_utf8, request_json_len)? };
        let flags = keyfold_migration::merge::duplicate_flags_json(request)
            .map_err(|_| KF_ERR_MALFORMED_ENCODING)?;
        unsafe { write_buffer(out_flags_json_utf8, flags.into_bytes())? };
        Ok(KF_OK)
    })
}

/// Whether an address text (one or several lines) has a user name or password in front of its
/// host (`user:secret@host`), sharing the exact rule in `keyfold_migration::providers::urls`.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_url_has_embedded_userinfo(
    url_utf8: *const u8,
    url_len: usize,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        if url_utf8.is_null() || url_len == 0 {
            return false;
        }
        let Ok(raw) = (unsafe { read_utf8(url_utf8, url_len) }) else {
            return false;
        };
        keyfold_migration::url_has_embedded_userinfo(raw)
    }))
    .unwrap_or(false)
}

/// Classify standard and numbered address sections for system credential export.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_cxf_is_structured_address_section(
    name_utf8: *const u8,
    name_len: usize,
    address_count: usize,
    has_parts: bool,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        unsafe { read_utf8(name_utf8, name_len) }.is_ok_and(|name| {
            keyfold_migration::providers::cxf::is_structured_address_section(name, address_count, has_parts)
        })
    })).unwrap_or(false)
}

/// Preserve a custom address label or section alongside the standard credential.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_cxf_keep_address_text(
    label_utf8: *const u8,
    label_len: usize,
    structured: bool,
    has_section: bool,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        unsafe { read_utf8(label_utf8, label_len) }.is_ok_and(|label| {
            keyfold_migration::providers::cxf::keep_address_text(label, structured, has_section)
        })
    })).unwrap_or(false)
}

/// Whether `label_utf8` is a built-in default primary OTP label across shipped languages,
/// sharing the exact table in `keyfold_migration::merge::predicates` (`F842`).
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_is_default_totp_label(
    label_utf8: *const u8,
    label_len: usize,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        if label_utf8.is_null() || label_len == 0 {
            return true;
        }
        let Ok(raw) = (unsafe { read_utf8(label_utf8, label_len) }) else {
            return false;
        };
        keyfold_migration::is_default_primary_totp_label(raw)
    }))
    .unwrap_or(false)
}

/// Parses a whole OTP field for system credential exchange. Every seed is decoded
/// before any output is returned so the caller can preserve a bad field intact.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_parse_exchange_otps(
    input_utf8: *const u8, input_len: usize, out_json_utf8: *mut KeyfoldBuffer,
) -> i32 {
    use keyfold_crypto::totp::{ExchangeOtpAlgorithm, decode_base32_secret, parse_otp_inputs_for_exchange};
    use keyfold_migration::json::{JsonValue, jstr, obj};
    ffi_guard(|| {
        let raw = unsafe { read_utf8(input_utf8, input_len)? };
        let entries = parse_otp_inputs_for_exchange(raw).map_err(|_| KF_ERR_MALFORMED_ENCODING)?;
        let mut rows = Vec::with_capacity(entries.len());
        for entry in entries {
            let secret = decode_base32_secret(&entry.secret).map_err(|_| KF_ERR_MALFORMED_ENCODING)?;
            let algorithm = match entry.algorithm {
                ExchangeOtpAlgorithm::Native(TotpAlgorithm::Sha1) => "sha1",
                ExchangeOtpAlgorithm::Native(TotpAlgorithm::Sha256) => "sha256",
                ExchangeOtpAlgorithm::Sha512 => "sha512",
            };
            rows.push(obj(vec![
                ("secret", jstr(keyfold_migration::base64url_encode(&secret))),
                ("algorithm", jstr(algorithm)),
                ("period", JsonValue::Int(entry.period as i64)),
                ("digits", JsonValue::Int(i64::from(entry.digits))),
                ("issuer", entry.issuer.map_or(JsonValue::Null, jstr)),
                ("account", entry.account.map_or(JsonValue::Null, jstr)),
            ]));
        }
        let json = JsonValue::Array(rows).to_json_string();
        unsafe { write_buffer(out_json_utf8, json.into_bytes())? };
        Ok(KF_OK)
    })
}

/// Strictly parses ONE interactive OTP import input (standalone URI with at most one matched
/// outer delimiter pair, single-entry Google migration URI, or raw Base32 seed), sharing the exact
/// core rule in `keyfold_crypto::parse_single_otp_import` (`F854`).
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_parse_single_otp_import(
    input_utf8: *const u8,
    input_len: usize,
    out_json_utf8: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let raw = unsafe { read_utf8(input_utf8, input_len)? };
        let (parsed, stored_value) = keyfold_migration::merge::prepare_single_otp_import(raw)
            .map_err(|_| KF_ERR_MALFORMED_ENCODING)?;
        let use_sha256 = matches!(parsed.algorithm, keyfold_crypto::TotpAlgorithm::Sha256);
        let mut fields = vec![
            ("secret", keyfold_migration::json::jstr(parsed.secret.as_str())),
            ("storedValue", keyfold_migration::json::jstr(&stored_value)),
            ("useSha256", keyfold_migration::json::JsonValue::Bool(use_sha256)),
            ("period", keyfold_migration::json::JsonValue::Int(parsed.period as i64)),
            ("digits", keyfold_migration::json::JsonValue::Int(i64::from(parsed.digits))),
        ];
        if let Some(ref iss) = parsed.issuer {
            fields.push(("issuer", keyfold_migration::json::jstr(iss)));
        }
        if let Some(ref acc) = parsed.account {
            fields.push(("account", keyfold_migration::json::jstr(acc)));
        }
        let json = keyfold_migration::json::obj(fields).to_json_string();
        unsafe { write_buffer(out_json_utf8, json.into_bytes())? };
        Ok(KF_OK)
    })
}

/// Returns the stable UUID assigned by `keyfold-migration` to an item's protected primary
/// username field (`PRIMARY_PROTECTED_USERNAME_FIELD_ID`). Points to static NUL-terminated
/// UTF-8 storage owned by the library; caller must NOT free it.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_primary_protected_username_field_id() -> *const std::ffi::c_char {
    const ID_NUL: &[u8] = b"6b657966-6f6c-4470-8075-7365726e6165\0";
    const _: () = {
        let expected = keyfold_migration::PRIMARY_PROTECTED_USERNAME_FIELD_ID.as_bytes();
        assert!(ID_NUL.len() == expected.len() + 1);
        let mut i = 0;
        while i < expected.len() {
            assert!(ID_NUL[i] == expected[i]);
            i += 1;
        }
    };
    ID_NUL.as_ptr().cast()
}

/// Whether a database or server save may retain an empty primary host.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_can_save_unbound_endpoint(
    import_write: bool,
    same_kind: bool,
    had_host: bool,
) -> bool {
    keyfold_migration::can_save_unbound_endpoint(import_write, same_kind, had_host)
}

/// Decide whether the custom field editor must retain literal whitespace.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_field_preserves_whitespace(
    field_id_utf8: *const u8, field_id_len: usize, secret: bool,
) -> bool {
    let Ok(id) = (unsafe { read_utf8(field_id_utf8, field_id_len) }) else { return true };
    keyfold_migration::RetainedFieldRole::from_field_id(id).preserves_whitespace(secret)
}

/// Validate an edited URL in the context of its retained field role.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_field_accepts_url_edit(
    field_id_utf8: *const u8, field_id_len: usize, url_utf8: *const u8, url_len: usize,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        let Ok(id) = (unsafe { read_utf8(field_id_utf8, field_id_len) }) else { return false };
        let Ok(url) = (unsafe { read_utf8(url_utf8, url_len) }) else { return false };
        keyfold_migration::RetainedFieldRole::from_field_id(id).accepts_url_edit(url)
    })).unwrap_or(false)
}

/// Return the same surrogate identifier bytes as the file CXF writer.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_cxf_exchange_field_id(
    field_id_utf8: *const u8, field_id_len: usize, index: usize, plain_text: bool, out_id: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let id = unsafe { read_utf8(field_id_utf8, field_id_len)? };
        let surrogate = keyfold_migration::RetainedFieldRole::from_field_id(id).exchange_field_id(index, plain_text);
        unsafe { write_buffer(out_id, surrogate.unwrap_or_default().into_bytes())? };
        Ok(KF_OK)
    })
}

fn connection_fields(json: &keyfold_migration::json::JsonValue) -> Result<Vec<(&str, &str)>, i32> {
    let fields = json.get("fields").and_then(|v| v.as_array()).ok_or(KF_ERR_MALFORMED_ENCODING)?;
    fields.iter().map(|f| Some((f.get_str("id")?, f.get_str("value")?)))
        .collect::<Option<Vec<_>>>().ok_or(KF_ERR_MALFORMED_ENCODING)
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_resolve_ssh_connection(
    request_utf8: *const u8, request_len: usize, out_json_utf8: *mut KeyfoldBuffer,
) -> i32 {
    use keyfold_migration::json::{jstr, obj, parse_json};
    ffi_guard(|| {
        let request = unsafe { read_utf8(request_utf8, request_len)? };
        let json = parse_json(request).ok_or(KF_ERR_MALFORMED_ENCODING)?;
        let get = |key: &str| json.get_str(key).ok_or(KF_ERR_MALFORMED_ENCODING);
        let ssh = keyfold_migration::resolve_ssh_connection(
            get("host")?, get("port")?, get("jumpHost")?, get("username")?, connection_fields(&json)?.into_iter(),
        );
        let out = obj(vec![
            ("host", jstr(ssh.host)), ("port", jstr(ssh.port)),
            ("displayPort", jstr(ssh.display_port)),
            ("command", jstr(ssh.command)), ("hint", jstr(ssh.hint)),
        ]);
        unsafe { write_buffer(out_json_utf8, out.to_json_string().into_bytes())? };
        Ok(KF_OK)
    })
}

/// Only for explicit, authorized CLI access. The returned environment
/// contains secrets and must never be part of ordinary endpoint metadata.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_database_cli_environment(
    request_utf8: *const u8, request_len: usize, out_json_utf8: *mut KeyfoldBuffer,
) -> i32 {
    use keyfold_migration::json::{JsonValue, jstr, parse_json};
    ffi_guard(|| {
        let request = unsafe { read_utf8(request_utf8, request_len)? };
        let json = parse_json(request).ok_or(KF_ERR_MALFORMED_ENCODING)?;
        let get = |key: &str| json.get_str(key).ok_or(KF_ERR_MALFORMED_ENCODING);
        let base = endpoint_fields(&json)?;
        let env = keyfold_migration::database_cli_environment(
            base, connection_fields(&json)?.into_iter(), get("username")?, get("password")?, get("sslMode")?,
        );
        let out = JsonValue::Object(env.into_iter().map(|(k, v)| (k, jstr(v))).collect());
        unsafe { write_buffer(out_json_utf8, out.to_json_string().into_bytes())? };
        Ok(KF_OK)
    })
}

fn endpoint_fields(json: &keyfold_migration::json::JsonValue) -> Result<keyfold_migration::DatabaseFields<&str>, i32> {
    let get = |key: &str| json.get_str(key).ok_or(KF_ERR_MALFORMED_ENCODING);
    Ok(keyfold_migration::DatabaseFields {
        host: get("host")?, port: get("port")?, db_engine: get("dbEngine")?, database_name: get("databaseName")?,
    })
}

fn endpoint_editor(json: &keyfold_migration::json::JsonValue) -> Result<keyfold_migration::EndpointEditor, i32> {
    use keyfold_migration::json::JsonValue;
    let ids = json.get("fieldIds").and_then(JsonValue::as_array).ok_or(KF_ERR_MALFORMED_ENCODING)?;
    let ids = ids.iter().map(JsonValue::as_str).collect::<Option<Vec<_>>>().ok_or(KF_ERR_MALFORMED_ENCODING)?;
    Ok(keyfold_migration::EndpointEditor::from_field_ids(ids))
}

/// Parse a changed address or retain displaced metadata on manual save.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_resolve_endpoint_edit(
    request_utf8: *const u8, request_len: usize, out_json_utf8: *mut KeyfoldBuffer,
) -> i32 {
    use keyfold_migration::json::{jstr, obj, parse_json};
    ffi_guard(|| {
        let request = unsafe { read_utf8(request_utf8, request_len)? };
        let json = parse_json(request).ok_or(KF_ERR_MALFORMED_ENCODING)?;
        let previous = endpoint_fields(json.get("previous").ok_or(KF_ERR_MALFORMED_ENCODING)?)?;
        let editor = endpoint_editor(&json)?;
        let out = if let Some(address) = json.get_str("serverAddress") {
            editor.parse_server_address(previous.host, previous.port, address).map(|parsed| {
                obj(vec![
                    ("host", jstr(parsed.host)), ("port", jstr(parsed.port)), ("username", jstr(parsed.username)),
                ])
            })
        } else if let Some(address) = json.get_str("address") {
            let engine = json.get_str("dbEngine").ok_or(KF_ERR_MALFORMED_ENCODING)?;
            let ssl = json.get_str("sslMode").ok_or(KF_ERR_MALFORMED_ENCODING)?;
            editor.parse_database_address(previous, address, engine, ssl).map(|result| {
                let f = result.fields;
                obj(vec![
                    ("host", jstr(f.host)), ("port", jstr(f.port)),
                    ("dbEngine", jstr(f.db_engine)), ("databaseName", jstr(f.database_name)),
                    ("username", jstr(result.username)), ("password", jstr(result.password)),
                    ("sslMode", jstr(result.ssl_mode)),
                ])
            })
        } else {
            let host = json.get_str("savedHost").ok_or(KF_ERR_MALFORMED_ENCODING)?;
            keyfold_migration::displaced_database_address(previous, host).map(|f| obj(vec![
                ("id", jstr(f.retained_role.new_field_id())),
                ("fieldType", jstr(&f.field_type)), ("label", jstr(&f.label)), ("value", jstr(&f.value)),
            ]))
        }.map_or_else(|| "{}".to_string(), |value| value.to_json_string());
        unsafe { write_buffer(out_json_utf8, out.into_bytes())? };
        Ok(KF_OK)
    })
}

/// Work out what a command line edit saves and what to show for approval.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_plan_item_edit(
    request_utf8: *const u8, request_len: usize, out_json_utf8: *mut KeyfoldBuffer,
) -> i32 {
    use keyfold_migration::item_edit::{EditableItem, ItemEdit, plan_item_edit};
    use keyfold_migration::json::{JsonValue, parse_json};
    ffi_guard(|| {
        let request = unsafe { read_utf8(request_utf8, request_len)? };
        let json = parse_json(request).ok_or(KF_ERR_MALFORMED_ENCODING)?;
        let kind = json.get_str("kind").ok_or(KF_ERR_MALFORMED_ENCODING)?;
        let current = json.get("current").and_then(EditableItem::from_json).ok_or(KF_ERR_MALFORMED_ENCODING)?;
        let ids = json.get("fieldIds").and_then(JsonValue::as_array).ok_or(KF_ERR_MALFORMED_ENCODING)?;
        let ids = ids.iter().map(JsonValue::as_str).collect::<Option<Vec<_>>>().ok_or(KF_ERR_MALFORMED_ENCODING)?;
        let out = match ItemEdit::from_json(&json).and_then(|edit| plan_item_edit(kind, &current, &ids, &edit)) {
            Ok(plan) => plan.to_json(),
            Err(refused) => refused.to_json(),
        };
        unsafe { write_buffer(out_json_utf8, out.to_json_string().into_bytes())? };
        Ok(KF_OK)
    })
}

/// Check a command line request for a new item and work out what to show for approval.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_describe_new_item(
    request_utf8: *const u8, request_len: usize, out_json_utf8: *mut KeyfoldBuffer,
) -> i32 {
    use keyfold_migration::item_edit::{FieldChange, describe_new_item};
    use keyfold_migration::json::{JsonValue, obj, parse_json};
    ffi_guard(|| {
        let request = unsafe { read_utf8(request_utf8, request_len)? };
        let json = parse_json(request).ok_or(KF_ERR_MALFORMED_ENCODING)?;
        let out = match describe_new_item(&json) {
            Ok(changes) => obj(vec![("changes", JsonValue::Array(changes.iter().map(FieldChange::to_json).collect()))]),
            Err(refused) => refused.to_json(),
        };
        unsafe { write_buffer(out_json_utf8, out.to_json_string().into_bytes())? };
        Ok(KF_OK)
    })
}

/// Resolve display metadata with field identifiers only. The ordinary
/// endpoint request contains neither concealed fields nor their values.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_display_dev_endpoint(
    request_utf8: *const u8, request_len: usize, out_json_utf8: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let request = unsafe { read_utf8(request_utf8, request_len)? };
        let json = keyfold_migration::json::parse_json(request).ok_or(KF_ERR_MALFORMED_ENCODING)?;
        let fields = endpoint_fields(&json)?;
        let (raw_host, raw_port) = (fields.host, fields.port);
        let raw_jump = json.get_str("jumpHost").ok_or(KF_ERR_MALFORMED_ENCODING)?;
        let jump_host = keyfold_migration::resolve_dev_jump_host(raw_jump);
        let db = endpoint_editor(&json)?.display_database(fields);
        let ep = db.endpoint(raw_host, raw_port);
        let json = keyfold_migration::json::obj(vec![
            ("host", keyfold_migration::json::jstr(&ep.host)),
            ("uriHost", keyfold_migration::json::jstr(&ep.uri_host)),
            ("port", keyfold_migration::json::jstr(&ep.port)),
            ("dbDisplayPort", keyfold_migration::json::jstr(ep.display_port(raw_port))),
            ("serverPort", keyfold_migration::json::jstr(&keyfold_migration::resolve_dev_endpoint(raw_host, raw_port).port)),
            ("jumpHost", keyfold_migration::json::jstr(&jump_host)),
            ("dbEngine", keyfold_migration::json::jstr(&db.db_engine)),
            ("databaseName", keyfold_migration::json::jstr(&db.database_name)),
            ("dbUriPath", keyfold_migration::json::jstr(db.uri_path())),
            ("defaultDbPort", keyfold_migration::json::jstr(db.default_port)),
            ("dbScheme", keyfold_migration::json::jstr(&db.scheme)),
            ("dbAuthority", keyfold_migration::json::jstr(db.authority(&ep))),
            ("dbHostPrefix", keyfold_migration::json::jstr(db.host_prefix())),
        ])
        .to_json_string();
        unsafe { write_buffer(out_json_utf8, json.into_bytes())? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_wrap_matches_space(
    data: *const u8, len: usize, space: *const u8, space_len: usize,
) -> i32 {
    ffi_guard(|| {
        let wrap = unsafe { read_slice(data, len)? };
        let space = std::str::from_utf8(unsafe { read_slice(space, space_len)? })
            .map_err(|_| KF_ERR_MALFORMED_ENCODING)?;
        Ok(i32::from(keyfold_crypto::wrap_history::matches_space(wrap, space)))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_hub_join_request(
    name: *const u8, name_len: usize, space: *const u8, space_len: usize, out: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let name = unsafe { read_utf8(name, name_len)? };
        let space = unsafe { read_utf8(space, space_len)? };
        unsafe { write_buffer(out, keyfold_sync::hub_join::request_body(name, space).into_bytes())? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_hub_join_requested(
    http_status: i32, body: *const u8, len: usize, out: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let body = unsafe { read_slice(body, len)? };
        let (code, text) = match keyfold_sync::hub_join::requested(u16::try_from(http_status).unwrap_or(0), body) {
            Ok(pending) => (KF_OK, format!("{}\n{}", pending.token, pending.code)),
            Err(key) => (1, key.to_owned()),
        };
        unsafe { write_buffer(out, text.into_bytes())? };
        Ok(code)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_hub_join_answer(http_status: i32, body: *const u8, len: usize) -> i32 {
    ffi_guard(|| {
        let body = unsafe { read_slice(body, len)? };
        Ok(keyfold_sync::hub_join::answer(u16::try_from(http_status).unwrap_or(0), body) as i32)
    })
}

/// Writes a result, or the locale key of the text to show together with status 1.
fn update_result(out: *mut KeyfoldBuffer, result: Result<String, &'static str>) -> Result<i32, i32> {
    let (code, text) = match result {
        Ok(text) => (KF_OK, text),
        Err(key) => (1, key.to_owned()),
    };
    unsafe { write_buffer(out, text.into_bytes())? };
    Ok(code)
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_update_manifest_url(current: *const u8, len: usize, out: *mut KeyfoldBuffer) -> i32 {
    ffi_guard(|| {
        let current = unsafe { read_utf8(current, len)? };
        update_result(out, Ok(keyfold_update::manifest_url(current).unwrap_or_default()))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_update_check(
    current: *const u8, current_len: usize, target: *const u8, target_len: usize,
    manifest: *const u8, manifest_len: usize, out: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let current = unsafe { read_utf8(current, current_len)? };
        let target = unsafe { read_utf8(target, target_len)? };
        let manifest = unsafe { read_slice(manifest, manifest_len)? };
        let offer = keyfold_update::check(current, target, manifest);
        update_result(out, offer.map(|offer| offer.map(|offer| offer.to_json()).unwrap_or_default()))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_update_verify(
    path: *const u8, path_len: usize, sha256: *const u8, sha256_len: usize, size: u64, out: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let path = unsafe { read_utf8(path, path_len)? };
        let sha256 = unsafe { read_utf8(sha256, sha256_len)? };
        let checked = keyfold_update::verify_file(std::path::Path::new(path), sha256, size);
        update_result(out, checked.map(|()| String::new()))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_update_check_due(last_checked_unix: u64, now_unix: u64) -> bool {
    keyfold_update::check_due(last_checked_unix, now_unix)
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_batch_manifest(
    data: *const u8, len: usize, reading: u8, out: *mut KeyfoldBuffer,
) -> i32 {
    use keyfold_crypto::batch;
    ffi_guard(|| {
        let input = unsafe { read_slice(data, len)? };
        let result = match reading {
            0 => batch::marker(input),
            1 => batch::inventory(input).map(<[u8]>::to_vec),
            _ => None,
        }.ok_or(KF_ERR_MALFORMED_ENCODING)?;
        unsafe { write_buffer(out, result)? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_graph_heads(data: *const u8, len: usize, out: *mut KeyfoldBuffer) -> i32 {
    ffi_guard(|| {
        let bytes = unsafe { read_slice(data, len)? };
        let (scope, nodes) = bytes.split_first_chunk::<32>().ok_or(KF_ERR_INVALID_LENGTH)?;
        let result = match keyfold_sync::graph::resolve_authenticated(keyfold_sync::Scope(*scope), nodes) {
            Ok(heads) => {
                let mut bytes = vec![0u8];
                for id in heads {
                    bytes.extend(id.0);
                }
                bytes
            }
            Err(keyfold_sync::Problem::MissingParent(id)) => {
                let mut bytes = vec![1u8];
                bytes.extend(id.0);
                bytes
            }
            Err(_) => return Err(KF_ERR_MALFORMED_ENCODING),
        };
        unsafe { write_buffer(out, result)? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_head_first(
    left_ms: i64, left: *const u8, right_ms: i64, right: *const u8,
) -> i32 {
    ffi_guard(|| {
        let a = unsafe { read_fixed::<32>(left)? };
        let b = unsafe { read_fixed::<32>(right)? };
        Ok(i32::from(keyfold_sync::head_order((left_ms, &a), (right_ms, &b)).is_lt()))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_conflict_choices(heads: *const u8, count: usize, out: *mut KeyfoldBuffer) -> i32 {
    use keyfold_sync::HeadContent::{Deleted, Live, Purged};
    ffi_guard(|| {
        let heads = unsafe { read_slice(heads, count)? }.iter().map(|head| match head {
            0 => Ok(Live),
            1 => Ok(Deleted),
            2 => Ok(Purged),
            _ => Err(KF_ERR_MALFORMED_ENCODING),
        });
        let choices = keyfold_sync::conflict_choices(&heads.collect::<Result<Vec<_>, _>>()?);
        unsafe { write_buffer(out, choices.into_iter().map(u8::from).collect())? };
        Ok(KF_OK)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_inventory_pages() -> u32 {
    keyfold_sync::MAX_INVENTORY_PAGES as u32
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_inventory_ids() -> u32 {
    keyfold_sync::MAX_INVENTORY_IDS as u32
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_record_version() -> i64 {
    keyfold_migration::stored::VERSION
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_record_supported(data: *const u8, len: usize) -> i32 {
    ffi_guard(|| {
        let bytes = unsafe { read_slice(data, len)? };
        Ok(i32::from(keyfold_migration::stored::supported(bytes)))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_wrap_history(
    history: *const u8, history_len: usize,
    current: *const u8, current_len: usize,
    next: *const u8, next_len: usize,
    out: *mut KeyfoldBuffer,
) -> i32 {
    use keyfold_crypto::wrap_history;
    ffi_guard(|| {
        let history = unsafe { read_slice(history, history_len)? };
        let current = unsafe { read_slice(current, current_len)? };
        let result = if next_len == 0 {
            wrap_history::predecessors(history, current).into_bytes()
        } else {
            let next = unsafe { read_slice(next, next_len)? };
            wrap_history::record_change(history, current, next)
        };
        unsafe { write_buffer(out, result)? };
        Ok(KF_OK)
    })
}

/// Returned with the locale key of a user-facing error in the output buffer.
const KF_BACKUP_REJECTED: i32 = 1;

fn backup_result(
    out: *mut KeyfoldBuffer, result: Result<Vec<u8>, keyfold_crypto::backup::BackupError>,
) -> Result<i32, i32> {
    let (code, bytes) = match result {
        Ok(bytes) => (KF_OK, bytes),
        Err(e) => (KF_BACKUP_REJECTED, e.key().as_bytes().to_vec()),
    };
    unsafe { write_buffer(out, bytes)? };
    Ok(code)
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn keyfold_backup_build(
    root: *const u8, wrap: *const u8, wrap_len: usize, created_ms: i64,
    name: *const u8, name_len: usize, glyph: *const u8, glyph_len: usize,
    records: *const u8, records_len: usize, out: *mut KeyfoldBuffer,
) -> i32 {
    use keyfold_crypto::backup::{self, Info};
    ffi_guard(|| {
        let root = VaultRootKey::from_bytes(unsafe { read_fixed::<32>(root)? });
        let wrap = unsafe { read_slice(wrap, wrap_len)? };
        let info = Info {
            created_ms,
            name: unsafe { read_utf8(name, name_len)? }.to_owned(),
            glyph: unsafe { read_utf8(glyph, glyph_len)? }.to_owned(),
        };
        let records = backup::records(unsafe { read_slice(records, records_len)? })
            .ok_or(KF_ERR_MALFORMED_ENCODING)?;
        backup_result(out, backup::build(&root, wrap, &info, &records))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_backup_wrap(file: *const u8, len: usize, out: *mut KeyfoldBuffer) -> i32 {
    ffi_guard(|| {
        let file = unsafe { read_slice(file, len)? };
        backup_result(out, keyfold_crypto::backup::wrapped_root(file).map(<[u8]>::to_vec))
    })
}

/// On rejection `out_records` holds the locale key and the other outputs stay untouched.
#[unsafe(no_mangle)]
pub extern "C" fn keyfold_backup_open(
    file: *const u8, len: usize, root: *const u8, out_created_ms: *mut i64,
    out_name: *mut KeyfoldBuffer, out_glyph: *mut KeyfoldBuffer, out_records: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        if out_created_ms.is_null() || out_name.is_null() || out_glyph.is_null() || out_records.is_null() {
            return Err(KF_ERR_NULL_POINTER);
        }
        let file = unsafe { read_slice(file, len)? };
        let root = VaultRootKey::from_bytes(unsafe { read_fixed::<32>(root)? });
        match keyfold_crypto::backup::open(file, &root) {
            Ok(opened) => {
                // SAFETY: all outputs were null-checked above.
                unsafe {
                    *out_created_ms = opened.info.created_ms;
                    write_buffer(out_name, opened.info.name.into_bytes())?;
                    write_buffer(out_glyph, opened.info.glyph.into_bytes())?;
                }
                backup_result(out_records, Ok(opened.frames.to_vec()))
            }
            Err(e) => backup_result(out_records, Err(e)),
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_backup_reminder(
    has_records: bool, other_copy: bool, last_backup_ms: i64, changed: bool, now_ms: i64,
) -> i32 {
    let last = (last_backup_ms >= 0).then_some(last_backup_ms);
    keyfold_crypto::backup::reminder(has_records, other_copy, last, changed, now_ms) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn keyfold_backup_file_name(
    identity: *const u8, identity_len: usize, date: *const u8, date_len: usize, out: *mut KeyfoldBuffer,
) -> i32 {
    ffi_guard(|| {
        let identity = unsafe { read_utf8(identity, identity_len)? };
        let date = unsafe { read_utf8(date, date_len)? };
        let name = keyfold_crypto::backup::file_name(identity, date);
        unsafe { write_buffer(out, name.into_bytes())? };
        Ok(KF_OK)
    })
}
