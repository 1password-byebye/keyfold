//! Master password normalization and Argon2id v1.3 key derivation.
//!
//! Enforces:
//! - Deterministic cross-platform UTF-8 NFC normalization.
//! - Mandatory 256-bit `SecretKey` passed as RFC 9106 secret input `K` (never silently omitted).
//! - Hard security floor and DoS ceilings on Argon2id parameters before allocation.

use argon2::{Algorithm, Argon2, Params, Version};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::keys::{SecretKey, UnlockKey};
use crate::password_gen::fill_random;

/// Maximum normalized master password length in UTF-8 bytes (anti-DoS).
pub const MAX_MASTER_PASSWORD_BYTES: usize = 1024;

/// Security minimums and DoS caps per `docs/cryptography.md` & RFC 9106 §4.
pub const MIN_ARGON2_MEMORY_KIB: u32 = 65_536; // 64 MiB floor
pub const MAX_ARGON2_MEMORY_KIB: u32 = 524_288; // 512 MiB cap
pub const MIN_ARGON2_ITERATIONS: u32 = 3;
pub const MAX_ARGON2_ITERATIONS: u32 = 16;
pub const MIN_ARGON2_LANES: u32 = 1;
pub const MAX_ARGON2_LANES: u32 = 16;

pub const SALT_LEN: usize = 16;

/// Validated Argon2id v1.3 cost parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Argon2Params {
    pub memory_kib: u32,
    pub iterations: u32,
    pub lanes: u32,
}

impl Argon2Params {
    /// RFC 9106 §4 baseline measurement profile (64 MiB, 3 iterations, 4 lanes).
    pub const RECOMMENDED: Self = Self {
        memory_kib: 65_536,
        iterations: 3,
        lanes: 4,
    };

    /// Validate parameters against security floor and DoS cap.
    /// Rejects silent downgrade attempts or resource exhaustion parameters.
    pub fn new(memory_kib: u32, iterations: u32, lanes: u32) -> Result<Self, CryptoError> {
        if !(MIN_ARGON2_MEMORY_KIB..=MAX_ARGON2_MEMORY_KIB).contains(&memory_kib)
            || !(MIN_ARGON2_ITERATIONS..=MAX_ARGON2_ITERATIONS).contains(&iterations)
            || !(MIN_ARGON2_LANES..=MAX_ARGON2_LANES).contains(&lanes)
        {
            return Err(CryptoError::InvalidKdfParams);
        }
        Ok(Self {
            memory_kib,
            iterations,
            lanes,
        })
    }

    pub(crate) fn validate(self) -> Result<(), CryptoError> {
        let _ = Self::new(self.memory_kib, self.iterations, self.lanes)?;
        Ok(())
    }
}

/// Generate a fresh 16-byte random salt from the OS CSPRNG.
pub fn generate_salt() -> Result<[u8; SALT_LEN], CryptoError> {
    let mut salt = [0u8; SALT_LEN];
    fill_random(&mut salt)?;
    Ok(salt)
}

/// Normalize a user master password deterministically across Apple/Android/Windows:
/// UTF-8 NFC form, non-empty, bounded length, zeroized on drop.
pub fn normalize_master_password(password: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if password.is_empty() {
        return Err(CryptoError::InvalidPassword);
    }
    let normalized = Zeroizing::new(password.nfc().collect::<String>());
    let bytes = normalized.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_MASTER_PASSWORD_BYTES {
        return Err(CryptoError::InvalidPassword);
    }
    Ok(Zeroizing::new(bytes.to_vec()))
}

/// Derive a 32-byte ephemeral `UnlockKey` from `master_password` (P),
/// mandatory 256-bit `secret_key` (K), 16-byte `salt`, and validated `Argon2Params`.
pub fn derive_unlock_key(
    master_password: &str,
    secret_key: &SecretKey,
    salt: &[u8; SALT_LEN],
    params: Argon2Params,
) -> Result<UnlockKey, CryptoError> {
    params.validate()?;
    let pwd = normalize_master_password(master_password)?;
    derive_argon2id_checked(&pwd, secret_key.as_bytes(), salt, params)
}

/// Low-level helper using explicit raw byte slices (always enforcing non-empty secret K
/// and validated parameter floors).
pub fn derive_unlock_key_raw_bytes(
    password_bytes: &[u8],
    secret_key: &SecretKey,
    salt: &[u8; SALT_LEN],
    params: Argon2Params,
) -> Result<UnlockKey, CryptoError> {
    if password_bytes.is_empty() || password_bytes.len() > MAX_MASTER_PASSWORD_BYTES {
        return Err(CryptoError::InvalidPassword);
    }
    params.validate()?;
    derive_argon2id_checked(password_bytes, secret_key.as_bytes(), salt, params)
}

fn derive_argon2id_checked(
    password: &[u8],
    secret: &[u8; 32],
    salt: &[u8],
    params: Argon2Params,
) -> Result<UnlockKey, CryptoError> {
    let argon_params = Params::new(params.memory_kib, params.iterations, params.lanes, Some(32))
        .map_err(|_| CryptoError::InvalidKdfParams)?;
    let hasher = Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, argon_params)
        .map_err(|_| CryptoError::InvalidKdfParams)?;

    let mut out = Zeroizing::new([0u8; 32]);
    hasher
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|_| CryptoError::PrimitiveError)?;
    Ok(UnlockKey::from_bytes(*out))
}
