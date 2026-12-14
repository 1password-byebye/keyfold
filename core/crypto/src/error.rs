use core::fmt;

/// Closed error taxonomy for `keyfold-crypto`.
///
/// Cryptographic failures intentionally collapse into `AuthenticationFailed`
/// so callers and remote peers cannot distinguish padding, tag, key, or AAD
/// mismatches (preventing decryption/verification oracles).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CryptoError {
    /// OS CSPRNG failed to supply random bytes.
    RandomSourceFailed,
    /// Master password is empty or exceeds the safe length bound.
    InvalidPassword,
    /// Secret key encoding, length, or checksum is invalid.
    InvalidSecretKey,
    /// Argon2id parameters fall below security minimums or exceed DoS caps.
    InvalidKdfParams,
    /// Key generation must be strictly positive (`>= 1`).
    InvalidKeyGeneration,
    /// Input or output buffer exceeds hard caps or violates fixed-size constraints.
    InvalidInputLength,
    /// Binary envelope is malformed, unsupported version, truncated, or has trailing bytes.
    MalformedEncoding,
    /// AEAD tag, key unwrap, dual signature, or HPKE decryption failed.
    AuthenticationFailed,
    /// Authenticated vault ID or key generation does not match expected scope.
    ScopeMismatch,
    /// Pairing invitation has expired.
    PairingExpired,
    /// One-time pairing receiver was already consumed.
    PairingAlreadyConsumed,
    /// Underlying TOTP secret or base32 input is invalid.
    InvalidTotpSecret,
    /// Underlying cryptographic primitive reported an internal constraint error.
    PrimitiveError,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::RandomSourceFailed => "operating system CSPRNG failed",
            Self::InvalidPassword => "master password is empty or exceeds maximum length",
            Self::InvalidSecretKey => "secret key format, length, or checksum is invalid",
            Self::InvalidKdfParams => "KDF parameters violate security floor or resource cap",
            Self::InvalidKeyGeneration => "key generation must be >= 1",
            Self::InvalidInputLength => "input length violates protocol bounds",
            Self::MalformedEncoding => "malformed or unsupported binary encoding",
            Self::AuthenticationFailed => "cryptographic authentication failed",
            Self::ScopeMismatch => "vault identity or key generation mismatch",
            Self::PairingExpired => "pairing session has expired",
            Self::PairingAlreadyConsumed => "pairing session was already consumed",
            Self::InvalidTotpSecret => "invalid TOTP base32 secret",
            Self::PrimitiveError => "cryptographic primitive error",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for CryptoError {}
