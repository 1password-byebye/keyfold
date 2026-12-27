#![forbid(unsafe_code)]
//! `keyfold-crypto` — Auditable, zero-unsafe shared cryptographic core for Keyfold.
//!
//! Design invariants (`docs/cryptography.md` & `docs/architecture.md`):
//! - Master Password + 256-bit Secret Key -> Argon2id v1.3 (mandatory secret K) -> Ephemeral Unlock Key
//! - Unlock Key -> AES-256-GCM authenticated unwrap -> 256-bit random Vault Root Key
//! - Vault Root Key -> HKDF-SHA-256 purpose/generation/revision isolation -> AES-256-GCM records
//! - Dual-signature primitives (P-256 + FIPS 204 ML-DSA-65) require explicit protocol integration.
//! - Face-to-face device pairing -> X-Wing HPKE (X25519 + ML-KEM-768 + SHA-256 + AES-256-GCM)
//! - All secret buffers zeroize on drop and print `[REDACTED]` in `Debug`.

pub mod backup;
pub mod batch;
pub mod codec;
pub mod envelope;
pub mod error;
pub mod kdf;
pub mod keys;
pub mod master_password;
pub mod pairing;
pub mod passkey;
pub mod password_gen;
mod psl_rules;
pub mod quick_unlock;
pub mod session_lock;
pub mod signing;
pub mod totp;
pub mod wrap_history;

pub use envelope::{RecordHeader, RecordKind, RecordParents, SealedRecord, WrappedRootKey};
pub use error::CryptoError;
pub use kdf::{Argon2Params, SALT_LEN, derive_unlock_key, generate_salt, normalize_master_password};
pub use keys::{
    DeviceId, KeyGeneration, ObjectId, RevisionId, SecretKey, SubKey, SubKeyPurpose, UnlockKey,
    VaultId, VaultRootKey,
};
pub use pairing::{
    EphemeralPairingReceiver, XWING_ENCAPSULATED_LEN, XWING_PUBLIC_KEY_LEN, XWingPrivateKey,
    compute_session_fingerprint, xwing_encapsulate, xwing_hpke_open, xwing_hpke_seal,
};
pub use passkey::{
    AUTH_FLAG_AT, AUTH_FLAG_BE, AUTH_FLAG_BS, AUTH_FLAG_UP, AUTH_FLAG_UV, COSE_ALG_ES256,
    KEYFOLD_CREDENTIAL_ID_LEN, KEYFOLD_PASSKEY_AAGUID, PasskeyAssertionOutput, PasskeyCreateOutput,
    PasskeyPrivateKeyPkcs8, build_assertion_authenticator_data,
    build_registration_authenticator_data, create_passkey_credential,
    encode_cose_ec2_p256_public_key, encode_none_attestation_object, normalize_rp_id,
    public_suffix_label_count, sign_passkey_assertion, validate_passkey_web_origin,
    validate_rp_id_for_origin, verify_passkey_assertion_for_pkcs8,
};
pub use password_gen::{fill_random, generate_passphrase, generate_random_password};
pub use signing::{
    DualPublicKey, DualSignature, MlDsa65KeyPair, P256Signer, SoftwareP256KeyPair,
    p256_domain_message, sign_dual, verify_dual, verify_mldsa65,
};
pub use totp::{
    ParsedOtpConfig, TotpAlgorithm, TotpCode, compute_totp, decode_base32_secret,
    encode_base32_secret, parse_otp_input, parse_otp_inputs_lossless, parse_single_otp_import,
};

/// Computes a standard SHA-256 digest of `data`.
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Normalizes text via Unicode NFC canonical composition and full Unicode lowercasing so
/// vault/collection name keys match Swift's canonical-equivalence `String` semantics (`R27`).
#[must_use]
pub fn normalize_nfc_lowercase(input: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    let nfc: String = input.nfc().collect();
    nfc.to_lowercase().nfc().collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::kdf::derive_unlock_key_raw_bytes;

    fn decode_hex(s: &str) -> Vec<u8> {
        let cleaned: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        (0..cleaned.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn argon2id_matches_openssl_keyfold_vectors_exact() {
        // Exact OpenSSL Argon2id v1.3 vectors from `apps/apple/Tests/KeyfoldTransportTests/CryptoFeasibilityTests.swift`:
        // m=65536 KiB, t=3, p=4, out=32, salt = [0x02; 16].
        let salt = [0x02u8; 16];
        let params = Argon2Params::RECOMMENDED;

        let cases: [([u8; 32], [u8; 32], &str); 3] = [
            (
                [0x01; 32],
                [0x03; 32],
                "e45ca37578184d271068d2ed4b04c182ec2c3ed44b65ee587258dfe8a55f2b71",
            ),
            (
                [0x04; 32],
                [0x03; 32],
                "570fe4a056bd784cd3941efd2485515c4daa47ab5d66ca4acba80b848084bcaa",
            ),
            (
                [0x01; 32],
                [0x04; 32],
                "c26648bb4dd951f499409c992abe2fe1de00e026882aa46963715fac614689be",
            ),
        ];

        for (pwd, secret, expected_hex) in cases {
            let expected = decode_hex(expected_hex);
            let sk = SecretKey::from_bytes(secret);
            let derived = derive_unlock_key_raw_bytes(&pwd, &sk, &salt, params).unwrap();
            assert_eq!(derived.as_bytes(), expected.as_slice());
        }
    }

    #[test]
    fn kdf_rejects_downgrade_or_dos_params_and_normalizes_unicode_nfc() {
        assert_eq!(Argon2Params::new(1024, 3, 4), Err(CryptoError::InvalidKdfParams));
        assert_eq!(Argon2Params::new(65_536, 2, 4), Err(CryptoError::InvalidKdfParams));
        assert_eq!(Argon2Params::new(1_000_000, 3, 4), Err(CryptoError::InvalidKdfParams));
        assert_eq!(Argon2Params::new(65_536, 3, 0), Err(CryptoError::InvalidKdfParams));

        assert_eq!(normalize_master_password(""), Err(CryptoError::InvalidPassword));
        let nfc = normalize_master_password("caf\u{00E9}").unwrap();
        let nfd = normalize_master_password("cafe\u{0301}").unwrap();
        assert_eq!(*nfc, *nfd);
    }

    #[test]
    fn secret_key_emergency_kit_roundtrip_and_checksum_detection() {
        let sk = SecretKey::generate().unwrap();
        assert_eq!(format!("{sk:?}"), "SecretKey([REDACTED])");

        let kit = sk.to_emergency_kit_string();
        assert!(kit.starts_with("KF1-"));
        assert_eq!(kit.split('-').count(), 15); // KF1 + 14 groups of 4 chars

        // Parsing ignores case and whitespace/hyphens.
        let parsed = SecretKey::from_emergency_kit_string(&kit.to_lowercase()).unwrap();
        assert_eq!(parsed, sk);

        // Single-character typo must fail checksum!
        let mut chars: Vec<char> = kit.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
        let corrupted: String = chars.into_iter().collect();
        assert_eq!(
            SecretKey::from_emergency_kit_string(&corrupted),
            Err(CryptoError::InvalidSecretKey)
        );
    }

    #[test]
    fn wrapped_root_key_authenticates_both_factors_scope_and_params() {
        let vault_id = VaultId::generate().unwrap();
        let other_vault = VaultId::generate().unwrap();
        let root_key = VaultRootKey::generate().unwrap();
        let sk = SecretKey::generate().unwrap();
        let wrong_sk = SecretKey::generate().unwrap();
        assert_eq!(format!("{root_key:?}"), "VaultRootKey([REDACTED])");

        let wrapped = WrappedRootKey::seal_with_password(
            &root_key,
            "origami-cedar-vault-2026!",
            &sk,
            vault_id,
            KeyGeneration::INITIAL,
            Argon2Params::RECOMMENDED,
        )
        .unwrap();

        let encoded = wrapped.to_bytes().unwrap();
        let decoded = WrappedRootKey::from_bytes(&encoded).unwrap();
        assert!(wrap_history::matches_space(&encoded, &vault_id.to_space_id_string()));
        assert!(!wrap_history::matches_space(&encoded, &other_vault.to_space_id_string()));
        let opened = decoded
            .open_with_password("origami-cedar-vault-2026!", &sk, vault_id)
            .unwrap();
        assert_eq!(opened, root_key);

        // Missing or wrong master password fails.
        assert_eq!(
            decoded.open_with_password("wrong-password", &sk, vault_id),
            Err(CryptoError::AuthenticationFailed)
        );
        // Wrong Secret Key fails even with right master password.
        assert_eq!(
            decoded.open_with_password("origami-cedar-vault-2026!", &wrong_sk, vault_id),
            Err(CryptoError::AuthenticationFailed)
        );
        // Cross-vault replay fails.
        assert_eq!(
            decoded.open_with_password("origami-cedar-vault-2026!", &sk, other_vault),
            Err(CryptoError::ScopeMismatch)
        );

        // Trailing bytes rejected.
        let mut with_trailing = encoded.clone();
        with_trailing.push(0);
        assert_eq!(
            WrappedRootKey::from_bytes(&with_trailing),
            Err(CryptoError::MalformedEncoding)
        );

        // Tampered parameter field in wire encoding fails AAD check (or parameter floor).
        let mut tampered_kdf = decoded.clone();
        tampered_kdf.kdf_params = Argon2Params::new(65_536, 4, 4).unwrap();
        assert_eq!(
            tampered_kdf.open_with_password("origami-cedar-vault-2026!", &sk, vault_id),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn sealed_record_hides_plaintext_and_rejects_tampering_or_scope_swap() {
        let vault_id = VaultId::generate().unwrap();
        let other_vault = VaultId::generate().unwrap();
        let root_key = VaultRootKey::generate().unwrap();
        let rev = RevisionId::generate().unwrap();
        let parent = RevisionId::generate().unwrap();
        let author = DeviceId::generate().unwrap();

        let secret_payload = b"github.com|dev@keyfold.example|SuperSecretPass!99|TOTPSEED";
        let header = RecordHeader {
            kind: RecordKind::ItemRevision,
            vault_id,
            key_generation: KeyGeneration::INITIAL,
            revision_id: rev,
            parents: RecordParents::Edit(parent),
            author,
        };

        let sealed = SealedRecord::seal(&root_key, header, secret_payload).unwrap();
        let bytes = sealed.to_bytes().unwrap();

        // Ensure zero plaintext leakage anywhere in serialized bytes.
        for marker in [b"github.com".as_slice(), b"SuperSecretPass!99", b"TOTPSEED"] {
            assert!(!bytes.windows(marker.len()).any(|w| w == marker));
        }

        let decoded = SealedRecord::from_bytes(&bytes).unwrap();
        let opened = decoded
            .open(&root_key, vault_id, KeyGeneration::INITIAL)
            .unwrap();
        assert_eq!(opened.as_slice(), secret_payload);

        // Wrong vault or generation fails closed.
        assert_eq!(
            decoded.open(&root_key, other_vault, KeyGeneration::INITIAL),
            Err(CryptoError::ScopeMismatch)
        );
        assert_eq!(
            decoded.open(&root_key, vault_id, KeyGeneration::new(2).unwrap()),
            Err(CryptoError::ScopeMismatch)
        );

        // Tampering author ID in header breaks AAD tag even with recomputed ObjectId.
        let mut tampered = decoded.clone();
        tampered.header.author = DeviceId::generate().unwrap();
        assert_eq!(
            tampered.open(&root_key, vault_id, KeyGeneration::INITIAL),
            Err(CryptoError::AuthenticationFailed)
        );

        // HKDF subkeys strictly isolate purposes & revisions.
        let k_a = root_key
            .derive_subkey(vault_id, KeyGeneration::INITIAL, SubKeyPurpose::ItemRevision(rev))
            .unwrap();
        let k_b = root_key
            .derive_subkey(vault_id, KeyGeneration::INITIAL, SubKeyPurpose::ItemRevision(parent))
            .unwrap();
        let k_idx = root_key
            .derive_subkey(vault_id, KeyGeneration::INITIAL, SubKeyPurpose::LocalIndex)
            .unwrap();
        assert_ne!(k_a, k_b);
        assert_ne!(k_a, k_idx);
    }

    #[test]
    fn dual_signature_requires_both_p256_and_mldsa65_with_exact_context() {
        let p256_a = SoftwareP256KeyPair::generate().unwrap();
        let p256_b = SoftwareP256KeyPair::generate().unwrap();
        let mldsa_a = MlDsa65KeyPair::generate().unwrap();
        let mldsa_b = MlDsa65KeyPair::generate().unwrap();

        let pub_a = DualPublicKey {
            p256_sec1: p256_a.public_key_sec1(),
            mldsa65: mldsa_a.public_key_bytes(),
        };
        let ctx = b"keyfold/v0/device-grant";
        let msg = b"authorize device B into vault Gen 2";

        let sig = sign_dual(&p256_a, &mldsa_a, ctx, msg).unwrap();
        verify_dual(&pub_a, ctx, msg, &sig).unwrap();

        // Wrong P-256 key rejected even if ML-DSA-65 matches.
        let wrong_p256 = DualPublicKey {
            p256_sec1: p256_b.public_key_sec1(),
            mldsa65: mldsa_a.public_key_bytes(),
        };
        assert_eq!(
            verify_dual(&wrong_p256, ctx, msg, &sig),
            Err(CryptoError::AuthenticationFailed)
        );

        // Wrong ML-DSA-65 key rejected even if P-256 matches.
        let wrong_pq = DualPublicKey {
            p256_sec1: p256_a.public_key_sec1(),
            mldsa65: mldsa_b.public_key_bytes(),
        };
        assert_eq!(
            verify_dual(&wrong_pq, ctx, msg, &sig),
            Err(CryptoError::AuthenticationFailed)
        );

        // Wrong domain context rejected.
        assert_eq!(
            verify_dual(&pub_a, b"keyfold/v0/different-ctx", msg, &sig),
            Err(CryptoError::AuthenticationFailed)
        );

        // 1-bit message tamper rejected.
        let mut altered = msg.to_vec();
        altered[0] ^= 1;
        assert_eq!(
            verify_dual(&pub_a, ctx, &altered, &sig),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn xwing_hpke_pairing_enforces_recipient_context_expiry_and_single_use() {
        let info = b"keyfold/v0/enroll";
        let mut receiver = EphemeralPairingReceiver::start(1_000).unwrap();
        let other = XWingPrivateKey::generate().unwrap();
        let secret_to_deliver = SecretKey::generate().unwrap();

        let (enc, ct) = xwing_hpke_seal(
            receiver.public_key_bytes(),
            info,
            receiver.challenge(),
            secret_to_deliver.as_bytes(),
        )
        .unwrap();

        // Wrong recipient cannot open.
        assert_eq!(
            xwing_hpke_open(&other, &enc, info, receiver.challenge(), &ct),
            Err(CryptoError::AuthenticationFailed)
        );
        // Tampered ciphertext rejected.
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 1;
        assert_eq!(
            xwing_hpke_open(
                &XWingPrivateKey::generate().unwrap(),
                &enc,
                info,
                receiver.challenge(),
                &bad_ct
            ),
            Err(CryptoError::AuthenticationFailed)
        );

        // Valid single-use open succeeds.
        let opened = receiver.open_once(900, &enc, info, &ct).unwrap();
        assert_eq!(opened.as_slice(), secret_to_deliver.as_bytes());

        // Replay attempt rejected immediately (ephemeral private key already destroyed).
        assert_eq!(
            receiver.open_once(901, &enc, info, &ct),
            Err(CryptoError::PairingAlreadyConsumed)
        );

        // Expired session rejected & destroyed.
        let mut expiring = EphemeralPairingReceiver::start(500).unwrap();
        let (enc2, ct2) = xwing_hpke_seal(
            expiring.public_key_bytes(),
            info,
            expiring.challenge(),
            b"secret",
        )
        .unwrap();
        assert_eq!(
            expiring.open_once(501, &enc2, info, &ct2),
            Err(CryptoError::PairingExpired)
        );

        // Session fingerprint changes if any transcript field changes.
        let v = VaultId::generate().unwrap();
        let fp1 = compute_session_fingerprint(
            b"sender-pk",
            receiver.public_key_bytes(),
            receiver.challenge(),
            v,
            KeyGeneration::INITIAL,
            1_000,
        )
        .unwrap();
        let fp2 = compute_session_fingerprint(
            b"attacker-pk",
            receiver.public_key_bytes(),
            receiver.challenge(),
            v,
            KeyGeneration::INITIAL,
            1_000,
        )
        .unwrap();
        assert_ne!(fp1, fp2);
        assert_eq!(fp1.split(" · ").count(), 6);
    }

    #[test]
    fn password_generator_and_totp_rfc6238_vector() {
        let pw = generate_random_password(24, true).unwrap();
        assert_eq!(pw.len(), 24);
        assert!(generate_random_password(8, true).is_err());

        let phrase = generate_passphrase(4).unwrap();
        assert_eq!(phrase.split('-').count(), 5);

        // RFC 6238 Appendix B test vector for SHA-1:
        // Secret = "12345678901234567890" (Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ)
        // At t = 59s, 8-digit TOTP = 94287082 -> 6-digit = "287082".
        let totp = compute_totp(
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            59,
            30,
            TotpAlgorithm::Sha1,
        )
        .unwrap();
        assert_eq!(totp.digits, "287082");
        assert_eq!(totp.remaining_seconds, 1);

        // Universal OTP parser: otpauth:// URI, embedded text, raw Base32, Google migration URI, HOTP rejection.
        let uri = "otpauth://totp/GitHub:alice%40example.com?secret=gezd-gnbv-gy3t-qojq-gezd-gnbv-gy3t-qojq&issuer=GitHub&algorithm=SHA1&digits=6&period=30";
        let parsed = parse_otp_input(uri).unwrap();
        assert_eq!(parsed.secret.as_str(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(parsed.issuer.as_deref(), Some("GitHub"));
        assert_eq!(parsed.account.as_deref(), Some("alice@example.com"));
        assert_eq!(parsed.period, 30);
        assert_eq!(parsed.digits, 6);
        assert!(format!("{parsed:?}").contains("[REDACTED]"));

        // compute_totp accepts otpauth:// URI directly too
        let totp_from_uri = compute_totp(uri, 59, 30, TotpAlgorithm::Sha1).unwrap();
        assert_eq!(totp_from_uri.digits, "287082");
        assert_eq!(totp.period, 30);
        let minute = compute_totp(&uri.replace("period=30", "period=60"), 61, 30, TotpAlgorithm::Sha1).unwrap();
        assert_eq!((minute.period, minute.remaining_seconds), (60, 59));

        // Embedded otpauth URI inside pasted paragraph
        let embedded = parse_otp_input("Backup 2FA link: otpauth://totp/Cloudflare:ops@dev.io?secret=JBSWY3DPEHPK3PXP&issuer=Cloudflare (keep secret)").unwrap();
        assert_eq!(embedded.secret.as_str(), "JBSWY3DPEHPK3PXP");
        assert_eq!(embedded.issuer.as_deref(), Some("Cloudflare"));
        assert_eq!(embedded.account.as_deref(), Some("ops@dev.io"));

        // Raw Base32 with spaces/lowercase
        let raw = parse_otp_input("  jbsw y3dp ehpk 3pxp  ").unwrap();
        assert_eq!(raw.secret.as_str(), "JBSWY3DPEHPK3PXP");

        // HOTP must be rejected
        assert_eq!(
            parse_otp_input("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP&counter=1"),
            Err(CryptoError::InvalidTotpSecret)
        );
    }
}
