//! Authenticated encrypted envelopes for root-key wrapping and immutable vault records.
//!
//! Every ciphertext binds all structural metadata (version, vault ID, key generation,
//! KDF params or revision lineage & author) into AES-256-GCM AAD so any tampering,
//! cross-vault swap, or parameter downgrade fails authentication immediately.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::Zeroizing;

use crate::codec::{MAX_ENVELOPE_BYTES, Reader, Writer};
use crate::error::CryptoError;
use crate::kdf::{Argon2Params, SALT_LEN, derive_unlock_key, generate_salt};
use crate::keys::{
    DeviceId, KeyGeneration, ObjectId, RevisionId, SecretKey, SubKeyPurpose, UnlockKey, VaultId,
    VaultRootKey,
};
use crate::password_gen::fill_random;

const FORMAT_VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const ROOT_WRAP_MAGIC: &[u8; 4] = b"KFW1";
const RECORD_MAGIC: &[u8; 4] = b"KFR1";

/// Self-contained authenticated root-key package.
/// Safe to store locally or relay via an untrusted sync hub; cannot be opened
/// without BOTH the matching Master Password and 256-bit Secret Key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WrappedRootKey {
    pub vault_id: VaultId,
    pub key_generation: KeyGeneration,
    pub kdf_params: Argon2Params,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl WrappedRootKey {
    /// Wrap a random `VaultRootKey` using `master_password` + `secret_key` with fresh salt & nonce.
    pub fn seal_with_password(
        root_key: &VaultRootKey,
        master_password: &str,
        secret_key: &SecretKey,
        vault_id: VaultId,
        key_generation: KeyGeneration,
        kdf_params: Argon2Params,
    ) -> Result<Self, CryptoError> {
        kdf_params.validate()?;
        let salt = generate_salt()?;
        let unlock_key = derive_unlock_key(master_password, secret_key, &salt, kdf_params)?;
        Self::seal_with_unlock_key(
            root_key,
            &unlock_key,
            vault_id,
            key_generation,
            kdf_params,
            salt,
        )
    }

    /// Wrap a `VaultRootKey` using a pre-derived `UnlockKey` and explicit `salt`.
    pub fn seal_with_unlock_key(
        root_key: &VaultRootKey,
        unlock_key: &UnlockKey,
        vault_id: VaultId,
        key_generation: KeyGeneration,
        kdf_params: Argon2Params,
        salt: [u8; SALT_LEN],
    ) -> Result<Self, CryptoError> {
        kdf_params.validate()?;
        let mut nonce = [0u8; NONCE_LEN];
        fill_random(&mut nonce)?;
        let aad = build_root_wrap_aad(vault_id, key_generation, kdf_params, &salt)?;

        let cipher = Aes256Gcm::new_from_slice(unlock_key.as_bytes())
            .map_err(|_| CryptoError::PrimitiveError)?;
        let ciphertext = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: root_key.as_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::PrimitiveError)?;

        Ok(Self {
            vault_id,
            key_generation,
            kdf_params,
            salt,
            nonce,
            ciphertext,
        })
    }

    /// Unwrap using `master_password` + `secret_key`. Verifies KDF bounds and AAD before opening.
    pub fn open_with_password(
        &self,
        master_password: &str,
        secret_key: &SecretKey,
        expected_vault_id: VaultId,
    ) -> Result<VaultRootKey, CryptoError> {
        if self.vault_id != expected_vault_id {
            return Err(CryptoError::ScopeMismatch);
        }
        self.kdf_params.validate()?;
        let unlock_key = derive_unlock_key(master_password, secret_key, &self.salt, self.kdf_params)?;
        self.open_with_unlock_key(&unlock_key, expected_vault_id)
    }

    /// Unwrap using a pre-derived `UnlockKey`.
    pub fn open_with_unlock_key(
        &self,
        unlock_key: &UnlockKey,
        expected_vault_id: VaultId,
    ) -> Result<VaultRootKey, CryptoError> {
        if self.vault_id != expected_vault_id {
            return Err(CryptoError::ScopeMismatch);
        }
        self.kdf_params.validate()?;
        let aad = build_root_wrap_aad(
            self.vault_id,
            self.key_generation,
            self.kdf_params,
            &self.salt,
        )?;
        let cipher = Aes256Gcm::new_from_slice(unlock_key.as_bytes())
            .map_err(|_| CryptoError::PrimitiveError)?;
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    &Nonce::from(self.nonce),
                    Payload {
                        msg: &self.ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| CryptoError::AuthenticationFailed)?,
        );
        if plain.len() != 32 {
            return Err(CryptoError::AuthenticationFailed);
        }
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&plain);
        Ok(VaultRootKey::from_bytes(raw))
    }

    /// Deterministic canonical binary encoding.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let mut w = Writer::with_capacity(128);
        w.write_fixed(ROOT_WRAP_MAGIC);
        w.write_u8(FORMAT_VERSION);
        w.write_fixed(self.vault_id.as_bytes());
        w.write_u32(self.key_generation.get());
        w.write_u32(self.kdf_params.memory_kib);
        w.write_u32(self.kdf_params.iterations);
        w.write_u32(self.kdf_params.lanes);
        w.write_fixed(&self.salt);
        w.write_fixed(&self.nonce);
        w.write_len_u16(&self.ciphertext)?;
        Ok(w.into_vec())
    }

    /// Decode and validate parameter bounds before any KDF work is attempted.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut r = Reader::new(bytes)?;
        let magic = r.read_fixed::<4>()?;
        if &magic != ROOT_WRAP_MAGIC {
            return Err(CryptoError::MalformedEncoding);
        }
        if r.read_u8()? != FORMAT_VERSION {
            return Err(CryptoError::MalformedEncoding);
        }
        let vault_id = VaultId(r.read_fixed::<16>()?);
        let key_generation = KeyGeneration::new(r.read_u32()?)?;
        let memory_kib = r.read_u32()?;
        let iterations = r.read_u32()?;
        let lanes = r.read_u32()?;
        let kdf_params = Argon2Params::new(memory_kib, iterations, lanes)?;
        let salt = r.read_fixed::<SALT_LEN>()?;
        let nonce = r.read_fixed::<NONCE_LEN>()?;
        // 32-byte key + 16-byte GCM tag = 48 bytes exact.
        let ct = r.read_len_u16(64)?;
        if ct.len() != 48 {
            return Err(CryptoError::MalformedEncoding);
        }
        r.finish()?;
        Ok(Self {
            vault_id,
            key_generation,
            kdf_params,
            salt,
            nonce,
            ciphertext: ct.to_vec(),
        })
    }
}

fn build_root_wrap_aad(
    vault_id: VaultId,
    key_generation: KeyGeneration,
    kdf_params: Argon2Params,
    salt: &[u8; SALT_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let mut w = Writer::with_capacity(80);
    w.write_len_u16(b"keyfold/v0/root-wrap")?;
    w.write_u8(FORMAT_VERSION);
    w.write_fixed(vault_id.as_bytes());
    w.write_u32(key_generation.get());
    w.write_u32(kdf_params.memory_kib);
    w.write_u32(kdf_params.iterations);
    w.write_u32(kdf_params.lanes);
    w.write_fixed(salt);
    Ok(w.into_vec())
}

/// Record classification authenticated in every immutable vault object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RecordKind {
    ItemRevision = 1,
    AttachmentChunk = 2,
    MemberManifest = 3,
}

impl RecordKind {
    fn from_u8(v: u8) -> Result<Self, CryptoError> {
        match v {
            1 => Ok(Self::ItemRevision),
            2 => Ok(Self::AttachmentChunk),
            3 => Ok(Self::MemberManifest),
            _ => Err(CryptoError::MalformedEncoding),
        }
    }
}

/// Parent lineage for a record revision (0 = genesis, 1 = edit, 2 = explicit merge).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordParents {
    Genesis,
    Edit(RevisionId),
    Merge(RevisionId, RevisionId),
}

/// Authenticated header of an immutable encrypted vault record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordHeader {
    pub kind: RecordKind,
    pub vault_id: VaultId,
    pub key_generation: KeyGeneration,
    pub revision_id: RevisionId,
    pub parents: RecordParents,
    pub author: DeviceId,
}

/// Immutable encrypted object exchanged identically over direct LAN and sync hubs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedRecord {
    pub header: RecordHeader,
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl SealedRecord {
    /// Seal plaintext bytes under a unique HKDF-SHA-256 revision key + AES-256-GCM.
    pub fn seal(
        root_key: &VaultRootKey,
        header: RecordHeader,
        plaintext: &[u8],
    ) -> Result<Self, CryptoError> {
        if plaintext.len() > MAX_ENVELOPE_BYTES - 512 {
            return Err(CryptoError::InvalidInputLength);
        }
        if let RecordParents::Merge(l, r) = header.parents
            && l == r
        {
            return Err(CryptoError::MalformedEncoding);
        }

        let subkey = root_key.derive_subkey(
            header.vault_id,
            header.key_generation,
            SubKeyPurpose::ItemRevision(header.revision_id),
        )?;
        let mut nonce = [0u8; NONCE_LEN];
        fill_random(&mut nonce)?;
        let aad = build_record_aad(&header)?;

        let cipher =
            Aes256Gcm::new_from_slice(subkey.as_bytes()).map_err(|_| CryptoError::PrimitiveError)?;
        let ciphertext = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::PrimitiveError)?;

        Ok(Self {
            header,
            nonce,
            ciphertext,
        })
    }

    /// Authenticate scope, AAD, and decrypt into a zeroizing buffer.
    pub fn open(
        &self,
        root_key: &VaultRootKey,
        expected_vault_id: VaultId,
        expected_generation: KeyGeneration,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if self.header.vault_id != expected_vault_id
            || self.header.key_generation != expected_generation
        {
            return Err(CryptoError::ScopeMismatch);
        }
        let subkey = root_key.derive_subkey(
            self.header.vault_id,
            self.header.key_generation,
            SubKeyPurpose::ItemRevision(self.header.revision_id),
        )?;
        let aad = build_record_aad(&self.header)?;
        let cipher =
            Aes256Gcm::new_from_slice(subkey.as_bytes()).map_err(|_| CryptoError::PrimitiveError)?;
        let plain = cipher
            .decrypt(
                &Nonce::from(self.nonce),
                Payload {
                    msg: &self.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        Ok(Zeroizing::new(plain))
    }

    /// Deterministic canonical binary encoding ready for `CiphertextTransport`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let mut w = Writer::with_capacity(160 + self.ciphertext.len());
        w.write_fixed(RECORD_MAGIC);
        w.write_u8(FORMAT_VERSION);
        encode_header(&mut w, &self.header);
        w.write_fixed(&self.nonce);
        w.write_len_u32(&self.ciphertext)?;
        Ok(w.into_vec())
    }

    /// Decode an untrusted byte buffer with strict length and trailing-byte checks.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut r = Reader::new(bytes)?;
        let magic = r.read_fixed::<4>()?;
        if &magic != RECORD_MAGIC {
            return Err(CryptoError::MalformedEncoding);
        }
        if r.read_u8()? != FORMAT_VERSION {
            return Err(CryptoError::MalformedEncoding);
        }
        let header = decode_header(&mut r)?;
        let nonce = r.read_fixed::<NONCE_LEN>()?;
        let ct = r.read_len_u32(MAX_ENVELOPE_BYTES)?;
        if ct.len() < 16 {
            return Err(CryptoError::MalformedEncoding);
        }
        r.finish()?;
        Ok(Self {
            header,
            nonce,
            ciphertext: ct.to_vec(),
        })
    }

    /// Compute content-addressed transport SHA-256 `ObjectId`.
    pub fn object_id(&self) -> Result<ObjectId, CryptoError> {
        Ok(ObjectId::of_bytes(&self.to_bytes()?))
    }
}

fn encode_header(w: &mut Writer, h: &RecordHeader) {
    w.write_u8(h.kind as u8);
    w.write_fixed(h.vault_id.as_bytes());
    w.write_u32(h.key_generation.get());
    w.write_fixed(h.revision_id.as_bytes());
    match h.parents {
        RecordParents::Genesis => w.write_u8(0),
        RecordParents::Edit(p) => {
            w.write_u8(1);
            w.write_fixed(p.as_bytes());
        }
        RecordParents::Merge(l, r) => {
            w.write_u8(2);
            w.write_fixed(l.as_bytes());
            w.write_fixed(r.as_bytes());
        }
    }
    w.write_fixed(h.author.as_bytes());
}

fn decode_header(r: &mut Reader<'_>) -> Result<RecordHeader, CryptoError> {
    let kind = RecordKind::from_u8(r.read_u8()?)?;
    let vault_id = VaultId(r.read_fixed::<16>()?);
    let key_generation = KeyGeneration::new(r.read_u32()?)?;
    let revision_id = RevisionId(r.read_fixed::<32>()?);
    let parent_count = r.read_u8()?;
    let parents = match parent_count {
        0 => RecordParents::Genesis,
        1 => RecordParents::Edit(RevisionId(r.read_fixed::<32>()?)),
        2 => {
            let left = RevisionId(r.read_fixed::<32>()?);
            let right = RevisionId(r.read_fixed::<32>()?);
            if left == right {
                return Err(CryptoError::MalformedEncoding);
            }
            RecordParents::Merge(left, right)
        }
        _ => return Err(CryptoError::MalformedEncoding),
    };
    let author = DeviceId(r.read_fixed::<16>()?);
    Ok(RecordHeader {
        kind,
        vault_id,
        key_generation,
        revision_id,
        parents,
        author,
    })
}

fn build_record_aad(header: &RecordHeader) -> Result<Vec<u8>, CryptoError> {
    let mut w = Writer::with_capacity(160);
    w.write_len_u16(b"keyfold/v0/record")?;
    w.write_u8(FORMAT_VERSION);
    encode_header(&mut w, header);
    Ok(w.into_vec())
}
