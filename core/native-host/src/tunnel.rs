//! `KFNM1` End-to-End Encrypted Native Messaging Tunnel (ECDH P-256 + HKDF-SHA-256 + AES-256-GCM).
//!
//! Security guarantees:
//! - Fresh ephemeral ECDH P-256 keypair per browser session (forward secrecy).
//! - Bidirectional HKDF-SHA-256 subkeys (`ext-to-host`, `host-to-ext`) bound to the full
//!   handshake transcript (`client_epk || host_epk || client_nonce || host_nonce`).
//! - Deterministic 6-digit Short Authentication String (`sas_code`) independently derived by
//!   both Chrome Web Crypto and Rust host for out-of-band confirmation.
//! - Strictly monotonic 64-bit sequence counter authenticated in AES-256-GCM AAD (`KFNM1|DIR|seq`)
//!   preventing replay, reordering, direction-reflection, or tampering.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64ct::{Base64, Encoding};
use hkdf::Hkdf;
use p256::PublicKey;
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::ToSec1Point;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const TRANSCRIPT_DOMAIN: &[u8] = b"keyfold/v0/native-messaging/kfnm1";
const INFO_EXT_TO_HOST: &[u8] = b"keyfold/kfnm1/ext-to-host";
const INFO_HOST_TO_EXT: &[u8] = b"keyfold/kfnm1/host-to-ext";
const INFO_SAS_CODE: &[u8] = b"keyfold/kfnm1/sas-code";
const INFO_BROWSER_PAIRING: &[u8] = b"keyfold/kfnm1/browser-pairing-v1";

const CLI_TRANSCRIPT_DOMAIN: &[u8] = b"keyfold/v1/cli-tunnel/kfcli1";
const CLI_INFO_C2H: &[u8] = b"keyfold/kfcli1/cli-to-host";
const CLI_INFO_H2C: &[u8] = b"keyfold/kfcli1/host-to-cli";
const CLI_INFO_SAS_CODE: &[u8] = b"keyfold/kfcli1/sas-code";
const CLI_INFO_PAIRING: &[u8] = b"keyfold/kfcli1/cli-pairing-v1";

/// Cryptographic domain separator keeping browser (`KFNM1`) and CLI (`KFCLI1`)
/// tunnels strictly non-interchangeable across handshake transcripts, HKDF info,
/// and AES-256-GCM AAD tags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelDomain {
    BrowserKfnm1,
    CliKfcli1,
}

impl TunnelDomain {
    pub const fn protocol_name(self) -> &'static str {
        match self {
            Self::BrowserKfnm1 => "KFNM1",
            Self::CliKfcli1 => "KFCLI1",
        }
    }

    const fn transcript_domain(self) -> &'static [u8] {
        match self {
            Self::BrowserKfnm1 => TRANSCRIPT_DOMAIN,
            Self::CliKfcli1 => CLI_TRANSCRIPT_DOMAIN,
        }
    }

    const fn info_c2h(self) -> &'static [u8] {
        match self {
            Self::BrowserKfnm1 => INFO_EXT_TO_HOST,
            Self::CliKfcli1 => CLI_INFO_C2H,
        }
    }

    const fn info_h2c(self) -> &'static [u8] {
        match self {
            Self::BrowserKfnm1 => INFO_HOST_TO_EXT,
            Self::CliKfcli1 => CLI_INFO_H2C,
        }
    }

    const fn info_sas(self) -> &'static [u8] {
        match self {
            Self::BrowserKfnm1 => INFO_SAS_CODE,
            Self::CliKfcli1 => CLI_INFO_SAS_CODE,
        }
    }

    const fn info_pairing(self) -> &'static [u8] {
        match self {
            Self::BrowserKfnm1 => INFO_BROWSER_PAIRING,
            Self::CliKfcli1 => CLI_INFO_PAIRING,
        }
    }

    const fn aad_prefix(self) -> &'static [u8] {
        match self {
            Self::BrowserKfnm1 => b"KFNM1|",
            Self::CliKfcli1 => b"KFCLI1|",
        }
    }
}

#[derive(Debug)]
pub struct HandshakeOutput {
    pub host_epk_b64: String,
    pub host_nonce_b64: String,
    pub sas_code: String,
    pub session: TunnelSession,
}

#[derive(Debug)]
pub struct EncryptedEnvelope {
    pub seq: u64,
    pub iv_b64: String,
    pub ct_b64: String,
}

pub struct TunnelSession {
    domain: TunnelDomain,
    ext_to_host_key: Zeroizing<[u8; 32]>,
    host_to_ext_key: Zeroizing<[u8; 32]>,
    next_c2h_seq: u64,
    next_h2c_seq: u64,
    binding: [u8; 32],
    pairing_key: Zeroizing<[u8; 32]>,
    sas_code: String,
}

impl std::fmt::Debug for TunnelSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelSession")
            .field("domain", &self.domain)
            .field("next_c2h_seq", &self.next_c2h_seq)
            .field("next_h2c_seq", &self.next_h2c_seq)
            .field("sas_code", &self.sas_code)
            .finish()
    }
}

impl TunnelSession {
    /// Performs host-side ephemeral ECDH P-256 handshake with Chrome extension's Web Crypto key.
    pub fn accept_handshake(client_epk_b64: &str, client_nonce_b64: &str) -> Result<HandshakeOutput, &'static str> {
        Self::accept_handshake_with_domain(
            TunnelDomain::BrowserKfnm1,
            client_epk_b64,
            client_nonce_b64,
        )
    }

    /// Performs host-side ephemeral ECDH P-256 handshake in the isolated `KFCLI1` CLI domain.
    pub fn accept_cli_handshake(client_epk_b64: &str, client_nonce_b64: &str) -> Result<HandshakeOutput, &'static str> {
        Self::accept_handshake_with_domain(
            TunnelDomain::CliKfcli1,
            client_epk_b64,
            client_nonce_b64,
        )
    }

    /// Performs host-side ephemeral ECDH P-256 handshake for an explicit protocol domain.
    pub fn accept_handshake_with_domain(
        domain: TunnelDomain,
        client_epk_b64: &str,
        client_nonce_b64: &str,
    ) -> Result<HandshakeOutput, &'static str> {
        let client_epk_bytes = Base64::decode_vec(client_epk_b64).map_err(|_| "invalid_client_epk_b64")?;
        let client_nonce = Base64::decode_vec(client_nonce_b64).map_err(|_| "invalid_client_nonce_b64")?;
        if client_epk_bytes.len() != 65 || client_nonce.len() != 16 {
            return Err("invalid_handshake_lengths");
        }

        let client_pk = PublicKey::from_sec1_bytes(&client_epk_bytes).map_err(|_| "invalid_p256_point")?;

        let host_secret = EphemeralSecret::try_generate_from_rng(&mut OsGetRandomRng)
            .map_err(|_| "rng_failed")?;
        let host_pk = host_secret.public_key();
        let host_epk_point = host_pk.to_sec1_point(false);
        let host_epk_bytes = host_epk_point.as_bytes();
        if host_epk_bytes.len() != 65 {
            return Err("host_epk_encode_failed");
        }

        let mut host_nonce = [0u8; 16];
        getrandom::fill(&mut host_nonce).map_err(|_| "rng_failed")?;

        let shared = host_secret.diffie_hellman(&client_pk);
        let shared_bytes = shared.raw_secret_bytes();

        let derived = derive_session_material_for_domain(
            domain,
            shared_bytes.as_slice(),
            &client_epk_bytes,
            host_epk_bytes,
            &client_nonce,
            &host_nonce,
        )?;

        Ok(HandshakeOutput {
            host_epk_b64: Base64::encode_string(host_epk_bytes),
            host_nonce_b64: Base64::encode_string(&host_nonce),
            sas_code: derived.sas_code.clone(),
            session: Self {
                domain,
                ext_to_host_key: derived.ext_to_host,
                host_to_ext_key: derived.host_to_ext,
                next_c2h_seq: 1,
                next_h2c_seq: 1,
                binding: derived.binding,
                pairing_key: derived.pairing_key,
                sas_code: derived.sas_code,
            },
        })
    }

    pub fn domain(&self) -> TunnelDomain {
        self.domain
    }

    pub fn binding(&self) -> &[u8; 32] {
        &self.binding
    }

    /// Domain-separated pairing material, only retained with explicit consent.
    pub fn pairing_key(&self) -> &[u8; 32] {
        &self.pairing_key
    }

    pub fn sas_code(&self) -> &str {
        &self.sas_code
    }

    pub fn next_c2h_seq(&self) -> u64 {
        self.next_c2h_seq
    }

    /// Decrypts and authenticates an incoming Chrome -> Host frame with strict monotonic seq check.
    pub fn open_from_extension(
        &mut self,
        seq: u64,
        iv_b64: &str,
        ct_b64: &str,
    ) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        if seq != self.next_c2h_seq {
            return Err("replay_or_out_of_order_seq");
        }
        let iv = Base64::decode_vec(iv_b64).map_err(|_| "invalid_iv_b64")?;
        let ct = Base64::decode_vec(ct_b64).map_err(|_| "invalid_ct_b64")?;
        if iv.len() != 12 || ct.len() < 16 {
            return Err("invalid_cipher_lengths");
        }

        let aad = build_domain_aad(self.domain, b"C2H", seq);
        let cipher = Aes256Gcm::new_from_slice(self.ext_to_host_key.as_slice())
            .map_err(|_| "cipher_init_failed")?;
        let nonce_arr: [u8; 12] = iv.as_slice().try_into().map_err(|_| "invalid_iv")?;
        let nonce = Nonce::from(nonce_arr);
        let plaintext = cipher
            .decrypt(&nonce, Payload { msg: &ct, aad: &aad })
            .map_err(|_| "tunnel_auth_failed")?;

        self.next_c2h_seq = self.next_c2h_seq.saturating_add(1);
        Ok(Zeroizing::new(plaintext))
    }

    /// Encrypts an outgoing Host -> Client frame under `host_to_ext_key` with monotonic seq AAD.
    pub fn seal_to_extension(&mut self, plaintext: &[u8]) -> Result<EncryptedEnvelope, &'static str> {
        let seq = self.next_h2c_seq;
        let mut iv = [0u8; 12];
        getrandom::fill(&mut iv).map_err(|_| "rng_failed")?;
        let aad = build_domain_aad(self.domain, b"H2C", seq);

        let cipher = Aes256Gcm::new_from_slice(self.host_to_ext_key.as_slice())
            .map_err(|_| "cipher_init_failed")?;
        let nonce = Nonce::from(iv);
        let ct = cipher
            .encrypt(&nonce, Payload { msg: plaintext, aad: &aad })
            .map_err(|_| "tunnel_encrypt_failed")?;

        self.next_h2c_seq = self.next_h2c_seq.saturating_add(1);
        Ok(EncryptedEnvelope {
            seq,
            iv_b64: Base64::encode_string(&iv),
            ct_b64: Base64::encode_string(&ct),
        })
    }
}

/// Client half of `KFNM1` / `KFCLI1` encrypted tunnel handshake.
pub struct PendingClientHandshake {
    domain: TunnelDomain,
    secret: EphemeralSecret,
    client_epk_bytes: Vec<u8>,
    client_nonce: [u8; 16],
    pub client_epk_b64: String,
    pub client_nonce_b64: String,
}

impl std::fmt::Debug for PendingClientHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingClientHandshake")
            .field("domain", &self.domain)
            .field("client_epk_len", &self.client_epk_bytes.len())
            .finish()
    }
}

impl PendingClientHandshake {
    pub fn initiate() -> Result<Self, &'static str> {
        Self::initiate_with_domain(TunnelDomain::BrowserKfnm1)
    }

    pub fn initiate_cli() -> Result<Self, &'static str> {
        Self::initiate_with_domain(TunnelDomain::CliKfcli1)
    }

    pub fn initiate_with_domain(domain: TunnelDomain) -> Result<Self, &'static str> {
        let secret = EphemeralSecret::try_generate_from_rng(&mut OsGetRandomRng)
            .map_err(|_| "rng_failed")?;
        let pk = secret.public_key();
        let point = pk.to_sec1_point(false);
        let epk_bytes = point.as_bytes().to_vec();
        if epk_bytes.len() != 65 {
            return Err("client_epk_encode_failed");
        }
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| "rng_failed")?;
        Ok(Self {
            domain,
            secret,
            client_epk_b64: Base64::encode_string(&epk_bytes),
            client_nonce_b64: Base64::encode_string(&nonce),
            client_epk_bytes: epk_bytes,
            client_nonce: nonce,
        })
    }

    pub fn domain(&self) -> TunnelDomain {
        self.domain
    }

    pub fn finish(
        self,
        host_epk_b64: &str,
        host_nonce_b64: &str,
    ) -> Result<TunnelClient, &'static str> {
        let host_epk_bytes = Base64::decode_vec(host_epk_b64).map_err(|_| "invalid_host_epk_b64")?;
        let host_nonce = Base64::decode_vec(host_nonce_b64).map_err(|_| "invalid_host_nonce_b64")?;
        if host_epk_bytes.len() != 65 || host_nonce.len() != 16 {
            return Err("invalid_handshake_lengths");
        }
        let host_pk = PublicKey::from_sec1_bytes(&host_epk_bytes).map_err(|_| "invalid_p256_point")?;
        let shared = self.secret.diffie_hellman(&host_pk);
        let derived = derive_session_material_for_domain(
            self.domain,
            shared.raw_secret_bytes().as_slice(),
            &self.client_epk_bytes,
            &host_epk_bytes,
            &self.client_nonce,
            &host_nonce,
        )?;
        Ok(TunnelClient {
            domain: self.domain,
            ext_to_host_key: derived.ext_to_host,
            host_to_ext_key: derived.host_to_ext,
            next_c2h_seq: 1,
            next_h2c_seq: 1,
            binding: derived.binding,
            pairing_key: derived.pairing_key,
            sas_code: derived.sas_code,
        })
    }
}

/// Client-side `KFNM1` / `KFCLI1` encrypted tunnel session (symmetric counterpart to `TunnelSession`).
pub struct TunnelClient {
    domain: TunnelDomain,
    ext_to_host_key: Zeroizing<[u8; 32]>,
    host_to_ext_key: Zeroizing<[u8; 32]>,
    next_c2h_seq: u64,
    next_h2c_seq: u64,
    binding: [u8; 32],
    pairing_key: Zeroizing<[u8; 32]>,
    sas_code: String,
}

impl std::fmt::Debug for TunnelClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelClient")
            .field("domain", &self.domain)
            .field("next_c2h_seq", &self.next_c2h_seq)
            .field("next_h2c_seq", &self.next_h2c_seq)
            .field("sas_code", &self.sas_code)
            .finish()
    }
}

impl TunnelClient {
    pub fn domain(&self) -> TunnelDomain {
        self.domain
    }

    pub fn binding(&self) -> &[u8; 32] {
        &self.binding
    }

    /// Domain-separated pairing material, only retained with explicit consent.
    pub fn pairing_key(&self) -> &[u8; 32] {
        &self.pairing_key
    }

    pub fn sas_code(&self) -> &str {
        &self.sas_code
    }

    pub fn seal_to_host(&mut self, plaintext: &[u8]) -> Result<EncryptedEnvelope, &'static str> {
        let seq = self.next_c2h_seq;
        let mut iv = [0u8; 12];
        getrandom::fill(&mut iv).map_err(|_| "rng_failed")?;
        let aad = build_domain_aad(self.domain, b"C2H", seq);
        let cipher = Aes256Gcm::new_from_slice(self.ext_to_host_key.as_slice())
            .map_err(|_| "cipher_init_failed")?;
        let ct = cipher
            .encrypt(&Nonce::from(iv), Payload { msg: plaintext, aad: &aad })
            .map_err(|_| "tunnel_encrypt_failed")?;
        self.next_c2h_seq = self.next_c2h_seq.saturating_add(1);
        Ok(EncryptedEnvelope {
            seq,
            iv_b64: Base64::encode_string(&iv),
            ct_b64: Base64::encode_string(&ct),
        })
    }

    pub fn open_from_host(
        &mut self,
        seq: u64,
        iv_b64: &str,
        ct_b64: &str,
    ) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        if seq != self.next_h2c_seq {
            return Err("replay_or_out_of_order_seq");
        }
        let iv = Base64::decode_vec(iv_b64).map_err(|_| "invalid_iv_b64")?;
        let ct = Base64::decode_vec(ct_b64).map_err(|_| "invalid_ct_b64")?;
        if iv.len() != 12 || ct.len() < 16 {
            return Err("invalid_cipher_lengths");
        }
        let aad = build_domain_aad(self.domain, b"H2C", seq);
        let cipher = Aes256Gcm::new_from_slice(self.host_to_ext_key.as_slice())
            .map_err(|_| "cipher_init_failed")?;
        let nonce_arr: [u8; 12] = iv.as_slice().try_into().map_err(|_| "invalid_iv")?;
        let pt = cipher
            .decrypt(&Nonce::from(nonce_arr), Payload { msg: &ct, aad: &aad })
            .map_err(|_| "tunnel_auth_failed")?;
        self.next_h2c_seq = self.next_h2c_seq.saturating_add(1);
        Ok(Zeroizing::new(pt))
    }
}

pub fn build_aad(dir: &[u8; 3], seq: u64) -> [u8; 18] {
    let s = seq.to_be_bytes();
    [
        b'K', b'F', b'N', b'M', b'1', b'|', dir[0], dir[1], dir[2], b'|', s[0], s[1], s[2], s[3],
        s[4], s[5], s[6], s[7],
    ]
}

pub fn build_domain_aad(domain: TunnelDomain, dir: &[u8; 3], seq: u64) -> Vec<u8> {
    let prefix = domain.aad_prefix();
    let mut aad = Vec::with_capacity(prefix.len() + 3 + 1 + 8);
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(dir);
    aad.push(b'|');
    aad.extend_from_slice(&seq.to_be_bytes());
    aad
}

pub struct DerivedSessionKeys {
    binding: [u8; 32],
    pairing_key: Zeroizing<[u8; 32]>,
    pub ext_to_host: Zeroizing<[u8; 32]>,
    pub host_to_ext: Zeroizing<[u8; 32]>,
    pub sas_code: String,
}

impl std::fmt::Debug for DerivedSessionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DerivedSessionKeys")
            .field("ext_to_host", &"[REDACTED]")
            .field("host_to_ext", &"[REDACTED]")
            .field("sas_code", &self.sas_code)
            .finish()
    }
}

pub fn derive_session_material(
    shared_secret: &[u8],
    client_epk: &[u8],
    host_epk: &[u8],
    client_nonce: &[u8],
    host_nonce: &[u8],
) -> Result<DerivedSessionKeys, &'static str> {
    derive_session_material_for_domain(
        TunnelDomain::BrowserKfnm1,
        shared_secret,
        client_epk,
        host_epk,
        client_nonce,
        host_nonce,
    )
}

pub fn derive_session_material_for_domain(
    domain: TunnelDomain,
    shared_secret: &[u8],
    client_epk: &[u8],
    host_epk: &[u8],
    client_nonce: &[u8],
    host_nonce: &[u8],
) -> Result<DerivedSessionKeys, &'static str> {
    let mut hasher = Sha256::new();
    hasher.update(domain.transcript_domain());
    hasher.update(client_epk);
    hasher.update(host_epk);
    hasher.update(client_nonce);
    hasher.update(host_nonce);
    let transcript_salt: [u8; 32] = hasher.finalize().into();

    let hk = Hkdf::<Sha256>::new(Some(&transcript_salt), shared_secret);
    let mut c2h = Zeroizing::new([0u8; 32]);
    let mut h2c = Zeroizing::new([0u8; 32]);
    let mut sas_raw = [0u8; 4];
    hk.expand(domain.info_c2h(), c2h.as_mut())
        .map_err(|_| "hkdf_failed")?;
    hk.expand(domain.info_h2c(), h2c.as_mut())
        .map_err(|_| "hkdf_failed")?;
    hk.expand(domain.info_sas(), &mut sas_raw)
        .map_err(|_| "hkdf_failed")?;

    let mut pairing_key = Zeroizing::new([0u8; 32]);
    hk.expand(domain.info_pairing(), pairing_key.as_mut())
        .map_err(|_| "hkdf_failed")?;
    let num = u32::from_be_bytes(sas_raw) % 1_000_000;
    let sas_code = format!("{:03} {:03}", num / 1000, num % 1000);
    Ok(DerivedSessionKeys {
        binding: transcript_salt,
        pairing_key,
        ext_to_host: c2h,
        host_to_ext: h2c,
        sas_code,
    })
}

/// Minimal `CryptoRng` adapter over `getrandom` for `p256::ecdh::EphemeralSecret`.
struct OsGetRandomRng;

impl p256::elliptic_curve::rand_core::TryRng for OsGetRandomRng {
    type Error = getrandom::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        getrandom::fill(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dst)
    }
}

impl p256::elliptic_curve::rand_core::TryCryptoRng for OsGetRandomRng {}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn kfcli1_round_trip_and_strict_domain_isolation_from_kfnm1() {
        let pending = PendingClientHandshake::initiate_cli().unwrap();
        let host = TunnelSession::accept_cli_handshake(
            &pending.client_epk_b64,
            &pending.client_nonce_b64,
        )
        .unwrap();
        let mut client = pending
            .finish(&host.host_epk_b64, &host.host_nonce_b64)
            .unwrap();
        let mut server = host.session;
        assert_eq!(client.sas_code(), server.sas_code());
        assert_eq!(client.binding(), server.binding());

        let env = client.seal_to_host(br#"{"op":"status"}"#).unwrap();
        let opened = server
            .open_from_extension(env.seq, &env.iv_b64, &env.ct_b64)
            .unwrap();
        assert_eq!(opened.as_slice(), br#"{"op":"status"}"#);

        // Cross-domain confusion MUST fail authentication even with identical handshake bytes.
        let browser_pending = PendingClientHandshake::initiate().unwrap();
        let cli_host = TunnelSession::accept_cli_handshake(
            &browser_pending.client_epk_b64,
            &browser_pending.client_nonce_b64,
        )
        .unwrap();
        let mut browser_client = browser_pending
            .finish(&cli_host.host_epk_b64, &cli_host.host_nonce_b64)
            .unwrap();
        let mut cli_server = cli_host.session;
        assert_ne!(browser_client.binding(), cli_server.binding());
        let bad_env = browser_client.seal_to_host(br#"{"op":"status"}"#).unwrap();
        assert!(
            cli_server
                .open_from_extension(bad_env.seq, &bad_env.iv_b64, &bad_env.ct_b64)
                .is_err()
        );
    }
}
