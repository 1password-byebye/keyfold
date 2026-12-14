//! Post-quantum hybrid X-Wing HPKE pairing & mutual session fingerprint verification.
//!
//! Implements:
//! - X-Wing Hybrid KEM (`draft-connolly-cfrg-xwing-kem`: ML-KEM-768 + X25519 + SHA3-256 combiner)
//! - RFC 9180 HPKE Base mode with ciphersuite `XWingMLKEM768X25519_SHA256_AES_GCM_256`
//!   (`kem_id = 0x647a`, `kdf_id = 0x0001`, `aead_id = 0x0002`)
//!   — wire-compatible with Apple CryptoKit's `HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256`.
//! - Single-use ephemeral pairing receiver with TTL expiry and replay protection.
//! - Mutual human-verifiable session fingerprint covering full transcript & negotiated parameters.

use core::fmt;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use ml_kem::{
    Ciphertext as MlKemCiphertext, DecapsulationKey as MlKemDk, EncapsulationKey as MlKemEk,
    KeyExport, MlKem768,
    kem::{Decapsulate, Encapsulate},
};
use sha2::{Digest as Sha2Digest, Sha256};
use sha3::Sha3_256;
use shake::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::codec::Writer;
use crate::error::CryptoError;
use crate::keys::{KeyGeneration, VaultId};
use crate::password_gen::fill_random;

pub const XWING_MLKEM_PK_LEN: usize = 1184;
pub const XWING_X25519_PK_LEN: usize = 32;
pub const XWING_PUBLIC_KEY_LEN: usize = XWING_MLKEM_PK_LEN + XWING_X25519_PK_LEN; // 1216

pub const XWING_MLKEM_CT_LEN: usize = 1088;
pub const XWING_X25519_CT_LEN: usize = 32;
pub const XWING_ENCAPSULATED_LEN: usize = XWING_MLKEM_CT_LEN + XWING_X25519_CT_LEN; // 1120

/// Exact 6-byte X-Wing combiner label: `\./` followed by `/^\` (`0x5c2e2f2f5e5c`).
const XWING_LABEL: &[u8; 6] = b"\\.//^\\";

/// RFC 9180 HPKE identifiers for `XWingMLKEM768X25519_SHA256_AES_GCM_256`.
const HPKE_KEM_ID_XWING: u16 = 0x647a;
const HPKE_KDF_ID_HKDF_SHA256: u16 = 0x0001;
const HPKE_AEAD_ID_AES_256_GCM: u16 = 0x0002;
const HPKE_MODE_BASE: u8 = 0x00;

/// Ephemeral X-Wing private key backed by a 32-byte zeroizing seed.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct XWingPrivateKey {
    seed: [u8; 32],
}

impl XWingPrivateKey {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = [0u8; 32];
        fill_random(&mut seed)?;
        Ok(Self { seed })
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self { seed }
    }

    pub fn seed_bytes(&self) -> &[u8; 32] {
        &self.seed
    }

    fn expand(&self) -> (MlKemDk<MlKem768>, X25519StaticSecret, [u8; 32]) {
        let mut expanded = Zeroizing::new([0u8; 96]);
        let mut hasher = Shake256::default();
        hasher.update(&self.seed);
        let mut reader = hasher.finalize_xof();
        reader.read(expanded.as_mut());

        let mut mlkem_seed = Zeroizing::new([0u8; 64]);
        let mut x25519_sk_bytes = Zeroizing::new([0u8; 32]);
        let (first, second) = expanded.split_at(64);
        mlkem_seed.copy_from_slice(first);
        x25519_sk_bytes.copy_from_slice(second);

        let dk_m = MlKemDk::<MlKem768>::from_seed((*mlkem_seed).into());
        let sk_x = X25519StaticSecret::from(*x25519_sk_bytes);
        let pk_x = X25519PublicKey::from(&sk_x).to_bytes();
        (dk_m, sk_x, pk_x)
    }

    /// Derive the 1216-byte X-Wing public key (`ek_MLKEM768 || pk_X25519`).
    pub fn public_key_bytes(&self) -> [u8; XWING_PUBLIC_KEY_LEN] {
        let (dk_m, _sk_x, pk_x) = self.expand();
        let ek_bytes = dk_m.encapsulation_key().to_bytes();
        let mut out = [0u8; XWING_PUBLIC_KEY_LEN];
        out[..XWING_MLKEM_PK_LEN].copy_from_slice(&ek_bytes);
        out[XWING_MLKEM_PK_LEN..].copy_from_slice(&pk_x);
        out
    }

    /// X-Wing KEM decapsulation recovering the 32-byte combined shared secret.
    pub fn decapsulate(
        &self,
        enc: &[u8; XWING_ENCAPSULATED_LEN],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let (dk_m, sk_x, pk_x) = self.expand();

        let ct_m_slice = enc
            .get(..XWING_MLKEM_CT_LEN)
            .ok_or(CryptoError::InvalidInputLength)?;
        let ct_x_slice = enc
            .get(XWING_MLKEM_CT_LEN..)
            .ok_or(CryptoError::InvalidInputLength)?;

        let ct_m: MlKemCiphertext<MlKem768> = ct_m_slice
            .try_into()
            .map_err(|_| CryptoError::MalformedEncoding)?;
        let mut ct_x = [0u8; 32];
        ct_x.copy_from_slice(ct_x_slice);

        let ss_m = Zeroizing::new(dk_m.decapsulate(&ct_m));
        let peer_pk = X25519PublicKey::from(ct_x);
        let ss_x = Zeroizing::new(sk_x.diffie_hellman(&peer_pk).to_bytes());

        Ok(xwing_combine(ss_m.as_slice(), &ss_x, &ct_x, &pk_x))
    }
}

impl fmt::Debug for XWingPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("XWingPrivateKey([REDACTED])")
    }
}

/// X-Wing KEM encapsulation to a 1216-byte recipient public key.
pub fn xwing_encapsulate(
    recipient_pk: &[u8; XWING_PUBLIC_KEY_LEN],
) -> Result<([u8; XWING_ENCAPSULATED_LEN], Zeroizing<[u8; 32]>), CryptoError> {
    let ek_slice = recipient_pk
        .get(..XWING_MLKEM_PK_LEN)
        .ok_or(CryptoError::InvalidInputLength)?;
    let pk_x_slice = recipient_pk
        .get(XWING_MLKEM_PK_LEN..)
        .ok_or(CryptoError::InvalidInputLength)?;

    let ek_arr = ek_slice
        .try_into()
        .map_err(|_| CryptoError::MalformedEncoding)?;
    let ek_m =
        MlKemEk::<MlKem768>::new(&ek_arr).map_err(|_| CryptoError::MalformedEncoding)?;
    let (ct_m, ss_m) = ek_m.encapsulate();
    let ss_m = Zeroizing::new(ss_m);

    let mut pk_x = [0u8; 32];
    pk_x.copy_from_slice(pk_x_slice);

    let mut eph_sk_bytes = Zeroizing::new([0u8; 32]);
    fill_random(eph_sk_bytes.as_mut())?;
    let eph_sk = X25519StaticSecret::from(*eph_sk_bytes);
    let ct_x = X25519PublicKey::from(&eph_sk).to_bytes();
    let ss_x = Zeroizing::new(eph_sk.diffie_hellman(&X25519PublicKey::from(pk_x)).to_bytes());

    let shared = xwing_combine(ss_m.as_slice(), &ss_x, &ct_x, &pk_x);

    let mut enc = [0u8; XWING_ENCAPSULATED_LEN];
    enc[..XWING_MLKEM_CT_LEN].copy_from_slice(ct_m.as_slice());
    enc[XWING_MLKEM_CT_LEN..].copy_from_slice(&ct_x);

    Ok((enc, shared))
}

fn xwing_combine(ss_m: &[u8], ss_x: &[u8; 32], ct_x: &[u8; 32], pk_x: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha3_256::new();
    Sha2Digest::update(&mut hasher, ss_m);
    Sha2Digest::update(&mut hasher, ss_x);
    Sha2Digest::update(&mut hasher, ct_x);
    Sha2Digest::update(&mut hasher, pk_x);
    Sha2Digest::update(&mut hasher, XWING_LABEL);
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    out
}

// ---- RFC 9180 HPKE Base Mode (HKDF-SHA-256 + AES-256-GCM) ----

fn hpke_suite_id() -> [u8; 10] {
    let mut id = [0u8; 10];
    id[0..4].copy_from_slice(b"HPKE");
    id[4..6].copy_from_slice(&HPKE_KEM_ID_XWING.to_be_bytes());
    id[6..8].copy_from_slice(&HPKE_KDF_ID_HKDF_SHA256.to_be_bytes());
    id[8..10].copy_from_slice(&HPKE_AEAD_ID_AES_256_GCM.to_be_bytes());
    id
}

fn labeled_extract(salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let suite = hpke_suite_id();
    let mut labeled_ikm = Zeroizing::new(Vec::with_capacity(7 + suite.len() + label.len() + ikm.len()));
    labeled_ikm.extend_from_slice(b"HPKE-v1");
    labeled_ikm.extend_from_slice(&suite);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);

    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &labeled_ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&prk);
    out
}

fn labeled_expand(
    prk: &[u8; 32],
    label: &[u8],
    info: &[u8],
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let len_u16 = u16::try_from(out_len).map_err(|_| CryptoError::InvalidInputLength)?;
    let suite = hpke_suite_id();
    let mut labeled_info = Vec::with_capacity(2 + 7 + suite.len() + label.len() + info.len());
    labeled_info.extend_from_slice(&len_u16.to_be_bytes());
    labeled_info.extend_from_slice(b"HPKE-v1");
    labeled_info.extend_from_slice(&suite);
    labeled_info.extend_from_slice(label);
    labeled_info.extend_from_slice(info);

    let hk = Hkdf::<Sha256>::from_prk(prk).map_err(|_| CryptoError::PrimitiveError)?;
    let mut out = Zeroizing::new(vec![0u8; out_len]);
    hk.expand(&labeled_info, out.as_mut_slice())
        .map_err(|_| CryptoError::PrimitiveError)?;
    Ok(out)
}

type HpkeKeyNonce = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 12]>);

fn hpke_key_schedule_base(
    shared_secret: &[u8; 32],
    info: &[u8],
) -> Result<HpkeKeyNonce, CryptoError> {
    let psk_id_hash = labeled_extract(b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(b"", b"info_hash", info);

    let mut ks_context = Vec::with_capacity(1 + 32 + 32);
    ks_context.push(HPKE_MODE_BASE);
    ks_context.extend_from_slice(psk_id_hash.as_ref());
    ks_context.extend_from_slice(info_hash.as_ref());

    let secret = labeled_extract(shared_secret, b"secret", b"");
    let key_vec = labeled_expand(&secret, b"key", &ks_context, 32)?;
    let nonce_vec = labeled_expand(&secret, b"base_nonce", &ks_context, 12)?;

    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&key_vec);
    let mut nonce = Zeroizing::new([0u8; 12]);
    nonce.copy_from_slice(&nonce_vec);
    Ok((key, nonce))
}

/// Single-shot RFC 9180 HPKE Base mode seal using `XWingMLKEM768X25519_SHA256_AES_GCM_256`.
pub fn xwing_hpke_seal(
    recipient_pk: &[u8; XWING_PUBLIC_KEY_LEN],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; XWING_ENCAPSULATED_LEN], Vec<u8>), CryptoError> {
    let (enc, shared) = xwing_encapsulate(recipient_pk)?;
    let (key, nonce) = hpke_key_schedule_base(&shared, info)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| CryptoError::PrimitiveError)?;
    let ct = cipher
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::PrimitiveError)?;
    Ok((enc, ct))
}

/// Single-shot RFC 9180 HPKE Base mode open using `XWingMLKEM768X25519_SHA256_AES_GCM_256`.
pub fn xwing_hpke_open(
    recipient_sk: &XWingPrivateKey,
    enc: &[u8; XWING_ENCAPSULATED_LEN],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let shared = recipient_sk.decapsulate(enc)?;
    let (key, nonce) = hpke_key_schedule_base(&shared, info)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| CryptoError::PrimitiveError)?;
    let pt = cipher
        .decrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(Zeroizing::new(pt))
}

/// Single-use ephemeral receiver enforcing TTL expiry, challenge binding, and
/// immediate private-key destruction on open (`docs/cryptography.md §3`).
#[derive(Debug)]
pub struct EphemeralPairingReceiver {
    private_key: Option<XWingPrivateKey>,
    public_key: [u8; XWING_PUBLIC_KEY_LEN],
    challenge: [u8; 32],
    expires_at_unix: u64,
    consumed: bool,
}

impl EphemeralPairingReceiver {
    pub fn start(expires_at_unix: u64) -> Result<Self, CryptoError> {
        let sk = XWingPrivateKey::generate()?;
        let pk = sk.public_key_bytes();
        let mut challenge = [0u8; 32];
        fill_random(&mut challenge)?;
        Ok(Self {
            private_key: Some(sk),
            public_key: pk,
            challenge,
            expires_at_unix,
            consumed: false,
        })
    }

    pub fn public_key_bytes(&self) -> &[u8; XWING_PUBLIC_KEY_LEN] {
        &self.public_key
    }

    pub fn challenge(&self) -> &[u8; 32] {
        &self.challenge
    }

    pub fn expires_at_unix(&self) -> u64 {
        self.expires_at_unix
    }

    /// Open a pairing envelope at most once while unexpired, immediately dropping
    /// and zeroizing the ephemeral private key on success.
    pub fn open_once(
        &mut self,
        now_unix: u64,
        enc: &[u8; XWING_ENCAPSULATED_LEN],
        info: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if self.consumed {
            return Err(CryptoError::PairingAlreadyConsumed);
        }
        if now_unix > self.expires_at_unix {
            self.abort_and_destroy();
            return Err(CryptoError::PairingExpired);
        }
        let sk = self
            .private_key
            .as_ref()
            .ok_or(CryptoError::PairingAlreadyConsumed)?;
        let opened = xwing_hpke_open(sk, enc, info, &self.challenge, ciphertext)?;
        self.consumed = true;
        self.private_key = None; // drops & zeroizes immediately
        Ok(opened)
    }

    /// Abort pairing (e.g. on fingerprint mismatch) and immediately wipe the ephemeral key.
    pub fn abort_and_destroy(&mut self) {
        self.consumed = true;
        self.private_key = None;
    }
}

/// Compute a 24-hex-char (6 groups of 4) human-verifiable mutual session fingerprint
/// binding protocol version, cipher suite, both public keys, one-time challenge,
/// vault ID, key generation, and session expiry.
pub fn compute_session_fingerprint(
    sender_pubkey: &[u8],
    receiver_pubkey: &[u8],
    challenge: &[u8; 32],
    vault_id: VaultId,
    generation: KeyGeneration,
    expires_at_unix: u64,
) -> Result<String, CryptoError> {
    let mut w = Writer::with_capacity(128 + sender_pubkey.len() + receiver_pubkey.len());
    w.write_len_u16(b"keyfold/v0/pairing-fingerprint")?;
    w.write_u16(HPKE_KEM_ID_XWING);
    w.write_u16(HPKE_KDF_ID_HKDF_SHA256);
    w.write_u16(HPKE_AEAD_ID_AES_256_GCM);
    w.write_len_u16(sender_pubkey)?;
    w.write_len_u16(receiver_pubkey)?;
    w.write_fixed(challenge);
    w.write_fixed(vault_id.as_bytes());
    w.write_u32(generation.get());
    w.write_u64(expires_at_unix);

    let digest = Sha256::digest(w.into_vec());
    let mut groups = Vec::with_capacity(6);
    for chunk in digest.get(..12).ok_or(CryptoError::PrimitiveError)?.chunks(2) {
        if let (Some(&hi), Some(&lo)) = (chunk.first(), chunk.get(1)) {
            groups.push(format!("{hi:02X}{lo:02X}"));
        }
    }
    Ok(groups.join(" · "))
}
