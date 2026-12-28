//! Signs manifests. Only the release tool and tests hold a seed; clients never sign.

use hkdf::Hkdf;
use keyfold_crypto::{CryptoError, DualPublicKey, MlDsa65KeyPair, P256Signer, SoftwareP256KeyPair, sign_dual};
use keyfold_migration::json::{jstr, obj};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::manifest::CONTEXT;
use crate::{hex, unhex};

/// `scripts/release.mjs` derives the Ed25519 key for Sparkle from the same seed with this salt.
const SALT: &[u8] = b"keyfold/update-signing/v1";

/// The P-256 and ML-DSA-65 keys derived from the one seed kept in the release secrets.
#[derive(Debug)]
pub struct SigningKeys {
    p256: SoftwareP256KeyPair,
    mldsa65: MlDsa65KeyPair,
}

impl SigningKeys {
    pub fn from_seed_hex(seed: &str) -> Result<Self, CryptoError> {
        let seed = Zeroizing::new(unhex(seed.trim()).ok_or(CryptoError::MalformedEncoding)?);
        if seed.len() != 32 {
            return Err(CryptoError::InvalidInputLength);
        }
        let derive = |label: &[u8]| {
            let mut key = [0u8; 32];
            Hkdf::<Sha256>::new(Some(SALT), &seed)
                .expand(label, &mut key)
                .map(|()| key)
                .map_err(|_| CryptoError::PrimitiveError)
        };
        Ok(Self {
            p256: SoftwareP256KeyPair::from_bytes(derive(b"p256")?)?,
            mldsa65: MlDsa65KeyPair::from_seed(derive(b"mldsa65")?),
        })
    }

    #[must_use]
    pub fn public(&self) -> DualPublicKey {
        DualPublicKey { p256_sec1: self.p256.public_key_sec1(), mldsa65: self.mldsa65.public_key_bytes() }
    }

    /// Wraps `payload` in the format that [`crate::check`] reads.
    pub fn sign(&self, payload: &str) -> Result<String, CryptoError> {
        let signature = sign_dual(&self.p256, &self.mldsa65, CONTEXT, payload.as_bytes())?;
        Ok(obj(vec![
            ("payload", jstr(payload)),
            ("p256", jstr(hex(&signature.p256_raw))),
            ("mldsa65", jstr(hex(&signature.mldsa65))),
        ])
        .to_json_string())
    }
}
