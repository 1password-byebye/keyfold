//! Hybrid post-quantum dual signatures: ECDSA P-256 + FIPS 204 ML-DSA-65.
//!
//! High-security Keyfold policy requires BOTH signatures to verify over the exact
//! same domain-separated canonical message.
//!
//! Hardware boundary:
//! - On Apple/Android/Windows production devices, the P-256 private key lives in
//!   hardware (Secure Enclave / StrongBox / TPM) via the `P256Signer` trait and
//!   never enters software memory.
//! - The ML-DSA-65 seed (32 bytes) is wrapped in `ZeroizeOnDrop` and stored
//!   encrypted under OS Keychain/Keystore protection.

use core::fmt;

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa65, Signature as MlDsaSignature,
    SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
    signature::{Signer, Verifier},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::codec::Writer;
use crate::error::CryptoError;
use crate::password_gen::fill_random;

/// Maximum ML-DSA FIPS 204 context length (specification hard limit is 255 bytes).
pub const MAX_SIG_CONTEXT_LEN: usize = 255;

/// Trait implemented by platform hardware signers (Apple Secure Enclave, Android StrongBox, TPM)
/// or software fallback in tests. Must produce raw 64-byte `r || s` ECDSA P-256 signatures.
pub trait P256Signer {
    fn public_key_sec1(&self) -> Vec<u8>;
    fn sign_p256(&self, canonical_message: &[u8]) -> Result<[u8; 64], CryptoError>;
}

/// Software P-256 keypair (used in cross-platform tests and environments without Secure Enclave).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SoftwareP256KeyPair {
    secret_bytes: [u8; 32],
}

impl SoftwareP256KeyPair {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut raw = [0u8; 32];
        loop {
            fill_random(&mut raw)?;
            if P256SigningKey::from_slice(&raw).is_ok() {
                return Ok(Self { secret_bytes: raw });
            }
        }
    }

    pub fn from_bytes(secret_bytes: [u8; 32]) -> Result<Self, CryptoError> {
        let _ = P256SigningKey::from_slice(&secret_bytes)
            .map_err(|_| CryptoError::MalformedEncoding)?;
        Ok(Self { secret_bytes })
    }

    fn signing_key(&self) -> Result<P256SigningKey, CryptoError> {
        P256SigningKey::from_slice(&self.secret_bytes).map_err(|_| CryptoError::PrimitiveError)
    }
}

impl fmt::Debug for SoftwareP256KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SoftwareP256KeyPair([REDACTED])")
    }
}

impl P256Signer for SoftwareP256KeyPair {
    fn public_key_sec1(&self) -> Vec<u8> {
        match self.signing_key() {
            Ok(sk) => sk.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
            Err(_) => Vec::new(),
        }
    }

    fn sign_p256(&self, canonical_message: &[u8]) -> Result<[u8; 64], CryptoError> {
        let sk = self.signing_key()?;
        let sig: P256Signature = sk.sign(canonical_message);
        let bytes = sig.to_bytes();
        if bytes.len() != 64 {
            return Err(CryptoError::PrimitiveError);
        }
        let mut out = [0u8; 64];
        out.copy_from_slice(&bytes);
        Ok(out)
    }
}

/// Post-quantum FIPS 204 ML-DSA-65 private key backed by a 32-byte zeroizing seed.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlDsa65KeyPair {
    seed: [u8; 32],
}

impl MlDsa65KeyPair {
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

    /// Encode the FIPS 204 ML-DSA-65 public verifying key (1952 bytes).
    pub fn public_key_bytes(&self) -> Vec<u8> {
        let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&self.seed.into());
        sk.verifying_key().encode().to_vec()
    }

    /// Sign `message` with explicit FIPS 204 domain separation `context` (`<= 255` bytes).
    pub fn sign(&self, context: &[u8], message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if context.len() > MAX_SIG_CONTEXT_LEN {
            return Err(CryptoError::InvalidInputLength);
        }
        let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&self.seed.into());
        let sig = sk
            .expanded_key()
            .sign_deterministic(message, context)
            .map_err(|_| CryptoError::PrimitiveError)?;
        Ok(sig.encode().to_vec())
    }
}

impl fmt::Debug for MlDsa65KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlDsa65KeyPair([REDACTED])")
    }
}

/// Verify an ML-DSA-65 signature with explicit FIPS 204 `context`.
pub fn verify_mldsa65(
    public_key_bytes: &[u8],
    context: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), CryptoError> {
    if context.len() > MAX_SIG_CONTEXT_LEN {
        return Err(CryptoError::InvalidInputLength);
    }
    let pk_arr: EncodedVerifyingKey<MlDsa65> = public_key_bytes
        .try_into()
        .map_err(|_| CryptoError::MalformedEncoding)?;
    let vk = MlDsaVerifyingKey::<MlDsa65>::decode(&pk_arr);

    let sig_arr: EncodedSignature<MlDsa65> = signature_bytes
        .try_into()
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let sig = MlDsaSignature::<MlDsa65>::decode(&sig_arr)
        .ok_or(CryptoError::AuthenticationFailed)?;

    if vk.verify_with_context(message, context, &sig) {
        Ok(())
    } else {
        Err(CryptoError::AuthenticationFailed)
    }
}

/// Public dual-signature identity of an authorized Keyfold device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DualPublicKey {
    /// SEC1 uncompressed (65 bytes) or compressed (33 bytes) P-256 public key.
    pub p256_sec1: Vec<u8>,
    /// FIPS 204 encoded ML-DSA-65 public key (1952 bytes).
    pub mldsa65: Vec<u8>,
}

/// Dual signature requiring BOTH classical P-256 and post-quantum ML-DSA-65 verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DualSignature {
    /// Fixed 64-byte raw `r || s` ECDSA P-256 signature (matches Apple CryptoKit `rawRepresentation`).
    pub p256_raw: [u8; 64],
    /// FIPS 204 encoded ML-DSA-65 signature (3309 bytes).
    pub mldsa65: Vec<u8>,
}

/// Canonical domain-separated message signed by the P-256 half of a dual signature.
/// Ensures P-256 signatures cannot be replayed across different contexts even though
/// ECDSA lacks a native FIPS 204 context parameter.
pub fn p256_domain_message(context: &[u8], message: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if context.len() > MAX_SIG_CONTEXT_LEN {
        return Err(CryptoError::InvalidInputLength);
    }
    let mut w = Writer::with_capacity(32 + context.len() + message.len());
    w.write_len_u16(b"keyfold/v0/dual-sig-p256")?;
    w.write_len_u16(context)?;
    w.write_len_u32(message)?;
    Ok(w.into_vec())
}

/// Produce a hybrid P-256 + ML-DSA-65 dual signature over `(context, message)`.
pub fn sign_dual(
    p256_signer: &dyn P256Signer,
    mldsa_key: &MlDsa65KeyPair,
    context: &[u8],
    message: &[u8],
) -> Result<DualSignature, CryptoError> {
    let p256_msg = p256_domain_message(context, message)?;
    let p256_raw = p256_signer.sign_p256(&p256_msg)?;
    let mldsa65 = mldsa_key.sign(context, message)?;
    Ok(DualSignature { p256_raw, mldsa65 })
}

/// Verify BOTH P-256 and ML-DSA-65 signatures strictly. Rejects if EITHER fails.
pub fn verify_dual(
    public_key: &DualPublicKey,
    context: &[u8],
    message: &[u8],
    signature: &DualSignature,
) -> Result<(), CryptoError> {
    // 1. Verify classical P-256 over domain-separated canonical message.
    let p256_vk = P256VerifyingKey::from_sec1_bytes(&public_key.p256_sec1)
        .map_err(|_| CryptoError::MalformedEncoding)?;
    let p256_sig = P256Signature::from_slice(&signature.p256_raw)
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let p256_msg = p256_domain_message(context, message)?;
    p256_vk
        .verify(&p256_msg, &p256_sig)
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    // 2. Verify post-quantum ML-DSA-65 with native FIPS 204 context.
    verify_mldsa65(&public_key.mldsa65, context, message, &signature.mldsa65)?;
    Ok(())
}
