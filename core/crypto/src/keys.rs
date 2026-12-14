//! Strongly typed identifiers, redacted zeroizing keys, and HKDF-SHA-256 hierarchy.
//!
//! Every secret key type:
//! - Zeroes its backing memory on drop (`ZeroizeOnDrop`).
//! - Prints `[REDACTED]` in `Debug` to prevent accidental log exposure.
//! - Uses constant-time equality (`subtle::ConstantTimeEq`).

use core::fmt;

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::codec::Writer;
use crate::error::CryptoError;
use crate::password_gen::fill_random;

/// Unambiguous 32-character alphabet (omits 0/O and 1/I/L) for Emergency Kit encoding.
const SECRET_KEY_CHARSET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
const SECRET_KEY_PREFIX: &str = "KF1";
const SECRET_KEY_CHECK_DOMAIN: &[u8] = b"keyfold/v0/secret-key-checksum";

/// 128-bit random opaque vault / space identifier (never contains user name or domain).
#[derive(Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct VaultId(pub [u8; 16]);

impl VaultId {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = [0u8; 16];
        fill_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Lowercase hex identifier formatted as `sp_<32-hex>` for opaque sync namespaces.
    pub fn to_space_id_string(&self) -> String {
        let mut s = String::with_capacity(3 + 32);
        s.push_str("sp_");
        for b in self.0 {
            use core::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }
}

impl fmt::Debug for VaultId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("VaultId")
            .field(&self.to_space_id_string())
            .finish()
    }
}

/// 128-bit random device identifier within a vault's member roster.
#[derive(Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct DeviceId(pub [u8; 16]);

impl DeviceId {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = [0u8; 16];
        fill_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({:02x}{:02x}..)", self.0[0], self.0[1])
    }
}

/// Strictly positive vault key generation (`>= 1`). Incremented on device revocation / rotation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct KeyGeneration(u32);

impl KeyGeneration {
    pub const INITIAL: Self = Self(1);

    pub fn new(value: u32) -> Result<Self, CryptoError> {
        if value == 0 {
            return Err(CryptoError::InvalidKeyGeneration);
        }
        Ok(Self(value))
    }

    pub fn get(self) -> u32 {
        self.0
    }

    pub fn next(self) -> Result<Self, CryptoError> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(CryptoError::InvalidKeyGeneration)
    }
}

/// 256-bit random revision identifier (distinct from transport SHA-256 `ObjectId`).
#[derive(Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct RevisionId(pub [u8; 32]);

impl RevisionId {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = [0u8; 32];
        fill_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_short_hex(&self) -> String {
        format!(
            "rev_{:02x}{:02x}{:02x}{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

impl fmt::Debug for RevisionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_short_hex())
    }
}

/// Content-addressed SHA-256 digest of immutable sealed ciphertext bytes.
/// Note: hash alone proves byte integrity, NEVER authenticity or freshness.
#[derive(Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct ObjectId(pub [u8; 32]);

impl ObjectId {
    pub fn of_bytes(sealed_bytes: &[u8]) -> Self {
        let digest = Sha256::digest(sealed_bytes);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Self(out)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        let mut s = String::with_capacity(64);
        for b in self.0 {
            use core::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }
}

impl fmt::Debug for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ObjectId({:02x}{:02x}..)", self.0[0], self.0[1])
    }
}

/// 256-bit independent random Secret Key (stored in device Keychain & offline Emergency Kit).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; 32]);

impl SecretKey {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = [0u8; 32];
        fill_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encode all 256 bits + 24-bit SHA-256 checksum = 35 bytes = 56 unambiguous 5-bit chars
    /// grouped as `KF1-XXXX-XXXX-...` (14 groups of 4 chars, zero wasted padding bits).
    pub fn to_emergency_kit_string(&self) -> String {
        let check = secret_key_checksum(&self.0);
        let mut payload = [0u8; 35];
        payload[..32].copy_from_slice(&self.0);
        payload[32..35].copy_from_slice(&check);

        let mut chars = Vec::with_capacity(56);
        let mut acc: u32 = 0;
        let mut bits: u8 = 0;
        for b in payload {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                let idx = usize::from(((acc >> bits) & 0x1f) as u8);
                if let Some(&ch) = SECRET_KEY_CHARSET.get(idx) {
                    chars.push(ch);
                }
            }
        }
        payload.zeroize();

        let mut out = String::with_capacity(3 + 14 * 5);
        out.push_str(SECRET_KEY_PREFIX);
        for chunk in chars.chunks(4) {
            out.push('-');
            for &ch in chunk {
                out.push(char::from(ch));
            }
        }
        chars.zeroize();
        out
    }

    /// Parse and verify checksum of an Emergency Kit string (`KF1-XXXX-...`).
    /// Ignores spaces, hyphens, and ASCII case differences.
    pub fn from_emergency_kit_string(input: &str) -> Result<Self, CryptoError> {
        let cleaned: String = input
            .chars()
            .filter(|c| !c.is_ascii_whitespace() && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect();

        let body = cleaned
            .strip_prefix(SECRET_KEY_PREFIX)
            .ok_or(CryptoError::InvalidSecretKey)?;

        if body.len() != 56 {
            return Err(CryptoError::InvalidSecretKey);
        }

        let mut decoded = [0u8; 35];
        let mut out_idx = 0usize;
        let mut acc: u32 = 0;
        let mut bits: u8 = 0;

        for b in body.bytes() {
            let val = SECRET_KEY_CHARSET
                .iter()
                .position(|&c| c == b)
                .ok_or(CryptoError::InvalidSecretKey)?;
            acc = (acc << 5) | u32::try_from(val).map_err(|_| CryptoError::InvalidSecretKey)?;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                let slot = decoded
                    .get_mut(out_idx)
                    .ok_or(CryptoError::InvalidSecretKey)?;
                *slot = ((acc >> bits) & 0xff) as u8;
                out_idx += 1;
            }
        }

        if out_idx != 35 || bits != 0 {
            decoded.zeroize();
            return Err(CryptoError::InvalidSecretKey);
        }

        let mut key = [0u8; 32];
        key.copy_from_slice(&decoded[..32]);
        let expected = secret_key_checksum(&key);
        let provided = [decoded[32], decoded[33], decoded[34]];
        decoded.zeroize();

        if bool::from(expected.ct_eq(&provided)) {
            Ok(Self(key))
        } else {
            key.zeroize();
            Err(CryptoError::InvalidSecretKey)
        }
    }
}

fn secret_key_checksum(raw: &[u8; 32]) -> [u8; 3] {
    let mut hasher = Sha256::new();
    hasher.update(SECRET_KEY_CHECK_DOMAIN);
    hasher.update(raw);
    let digest = hasher.finalize();
    let mut out = [0u8; 3];
    if let Some(prefix) = digest.get(..3) {
        out.copy_from_slice(prefix);
    }
    out
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}
impl Eq for SecretKey {}

/// Ephemeral 256-bit Unlock Key derived via Argon2id(MasterPassword, SecretKey, salt).
/// Used solely to wrap/unwrap the random `VaultRootKey`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct UnlockKey([u8; 32]);

impl UnlockKey {
    pub(crate) fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for UnlockKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnlockKey([REDACTED])")
    }
}

impl PartialEq for UnlockKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}
impl Eq for UnlockKey {}

/// 256-bit independent random Vault Root Key.
/// Never derived directly from the master password; wrapped by `UnlockKey`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultRootKey([u8; 32]);

impl VaultRootKey {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = [0u8; 32];
        fill_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derive a domain-separated 256-bit subkey via HKDF-SHA-256 (RFC 5869).
    pub fn derive_subkey(
        &self,
        vault_id: VaultId,
        generation: KeyGeneration,
        purpose: SubKeyPurpose,
    ) -> Result<SubKey, CryptoError> {
        let mut salt = [0u8; 20];
        salt[..16].copy_from_slice(vault_id.as_bytes());
        salt[16..20].copy_from_slice(&generation.get().to_be_bytes());

        let mut info = Writer::with_capacity(64);
        info.write_len_u16(b"keyfold/v0/subkey")?;
        info.write_fixed(vault_id.as_bytes());
        info.write_u32(generation.get());

        match purpose {
            SubKeyPurpose::ItemRevision(rev) => {
                info.write_u8(1);
                info.write_fixed(rev.as_bytes());
            }
            SubKeyPurpose::AttachmentChunk {
                attachment_id,
                chunk_index,
            } => {
                info.write_u8(2);
                info.write_fixed(&attachment_id);
                info.write_u32(chunk_index);
            }
            SubKeyPurpose::LocalIndex => {
                info.write_u8(3);
            }
            SubKeyPurpose::BackupArchive { archive_id } => {
                info.write_u8(4);
                info.write_fixed(&archive_id);
            }
        }

        let hk = Hkdf::<Sha256>::new(Some(&salt), &self.0);
        let mut okm = [0u8; 32];
        hk.expand(&info.into_vec(), &mut okm)
            .map_err(|_| CryptoError::PrimitiveError)?;
        Ok(SubKey(okm))
    }
}

impl fmt::Debug for VaultRootKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultRootKey([REDACTED])")
    }
}

impl PartialEq for VaultRootKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}
impl Eq for VaultRootKey {}

/// Explicit purpose isolation for HKDF-SHA-256 subkeys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubKeyPurpose {
    /// Per-revision item encryption key (unique random revision ID per write).
    ItemRevision(RevisionId),
    /// Per-chunk attachment encryption key.
    AttachmentChunk {
        attachment_id: [u8; 32],
        chunk_index: u32,
    },
    /// Local encrypted search index / database protection key.
    LocalIndex,
    /// Offsite encrypted backup archive key.
    BackupArchive { archive_id: [u8; 16] },
}

/// 256-bit purpose-bound derived subkey.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SubKey([u8; 32]);

impl SubKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SubKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SubKey([REDACTED])")
    }
}

impl PartialEq for SubKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}
impl Eq for SubKey {}
