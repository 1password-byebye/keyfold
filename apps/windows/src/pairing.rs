//! Ephemeral X-Wing HPKE (ML-KEM-768 + X25519) face-to-face pairing session.
//!
//! 100% wire-compatible with Apple (`BonjourPeerSync.swift`) and Android (`LanPeerSync.kt`)
//! — uses `protocolVersion = 2`, 8-digit pairing code (`keyfold/v2/pair-lan/<code>`),
//! 6-group verification fingerprints, and identical X-Wing HPKE ciphertexts.

use std::sync::Mutex;

use base64ct::{Base64, Encoding};
use keyfold_crypto::{
    KeyGeneration, VaultId, XWING_ENCAPSULATED_LEN, XWING_PUBLIC_KEY_LEN, XWingPrivateKey,
    compute_session_fingerprint, fill_random, xwing_hpke_open, xwing_hpke_seal,
};
use keyfold_sync::wire::build_pairing_aad;
use sha2::{Digest, Sha256};

use crate::models::{PairingOfferDTO, PairingSecretPayload, now_unix_secs};

pub fn is_valid_pairing_code(code: &str) -> bool {
    code.len() == 8 && code.bytes().all(|b| b.is_ascii_digit())
}

fn pairing_hpke_info(code: &str) -> Vec<u8> {
    format!("keyfold/v2/pair-lan/{code}").into_bytes()
}

fn generate_8_digit_code() -> Result<String, String> {
    let mut raw = [0u8; 4];
    fill_random(&mut raw).map_err(|e| format!("随机数生成失败：{e:?}"))?;
    let val = u32::from_be_bytes(raw) % 100_000_000;
    Ok(format!("{val:08}"))
}

/// Computes the exact cross-platform 6-group verification fingerprint matching
/// Apple `VaultController.computePairingOfferFingerprint` and Android `VaultController.computePairingOfferFingerprint`.
pub fn compute_pairing_offer_fingerprint(offer: &PairingOfferDTO) -> Result<String, String> {
    let pk = Base64::decode_vec(&offer.xwing_public_key_base64)
        .map_err(|_| "无效的 X-Wing 公钥 Base64".to_string())?;
    let nonce = Base64::decode_vec(&offer.session_nonce_base64)
        .map_err(|_| "无效的会话 nonce Base64".to_string())?;
    if pk.len() != XWING_PUBLIC_KEY_LEN || nonce.len() != 16 {
        return Err("X-Wing 配对参数长度非法".to_string());
    }

    let pk_digest: [u8; 32] = Sha256::digest(&pk).into();
    let mut binding_id = [0u8; 16];
    binding_id.copy_from_slice(pk_digest.get(..16).ok_or("摘要长度错误")?);

    let mut ch = Sha256::new();
    ch.update(b"keyfold/v0/pair-challenge:");
    ch.update(&nonce);
    let challenge32: [u8; 32] = ch.finalize().into();

    compute_session_fingerprint(
        b"keyfold/v0/pair-offer",
        &pk,
        &challenge32,
        VaultId(binding_id),
        KeyGeneration::INITIAL,
        offer.expires_at_unix,
    )
    .map_err(|e| format!("指纹计算失败：{e:?}"))
}

#[derive(Debug)]
pub struct SealedPairingEnvelope {
    pub encapsulated_key: Vec<u8>,
    pub aad: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// Seals a `PairingSecretPayload` under the receiver's ephemeral X-Wing public key and 8-digit pairing code.
pub fn seal_pairing_payload(
    offer: &PairingOfferDTO,
    payload: &PairingSecretPayload,
    code: &str,
) -> Result<SealedPairingEnvelope, String> {
    if offer.protocol_version != 2 {
        return Err("对端配对协议版本不兼容，请更新 Keyfold。".to_string());
    }
    if !is_valid_pairing_code(code) {
        return Err("请输入对端显示的 8 位配对数字码。".to_string());
    }
    if now_unix_secs() > offer.expires_at_unix {
        return Err("对端配对会话已过期，请重新开启接收。".to_string());
    }
    let pk_vec = Base64::decode_vec(&offer.xwing_public_key_base64)
        .map_err(|_| "无效的 X-Wing 公钥".to_string())?;
    let nonce_vec = Base64::decode_vec(&offer.session_nonce_base64)
        .map_err(|_| "无效的配对 nonce".to_string())?;
    let pk: [u8; XWING_PUBLIC_KEY_LEN] = pk_vec
        .try_into()
        .map_err(|_| "X-Wing 公钥必须为 1216 字节".to_string())?;
    let nonce: [u8; 16] = nonce_vec
        .try_into()
        .map_err(|_| "配对 nonce 必须为 16 字节".to_string())?;

    let aad = build_pairing_aad(&nonce);
    let info = pairing_hpke_info(code);
    let plaintext = serde_json::to_vec(payload).map_err(|e| format!("序列化配对数据失败：{e}"))?;
    let (enc, ct) = xwing_hpke_seal(&pk, &info, &aad, &plaintext)
        .map_err(|e| format!("X-Wing HPKE 加密失败：{e:?}"))?;
    Ok(SealedPairingEnvelope {
        encapsulated_key: enc.to_vec(),
        aad,
        ciphertext: ct,
    })
}

struct SessionInner {
    private_key: Option<XWingPrivateKey>,
    consumed: bool,
}

/// Active receiver-side single-use 3-minute X-Wing pairing session with automatic key zeroization.
pub struct EphemeralPairingSession {
    inner: Mutex<SessionInner>,
    pub offer: PairingOfferDTO,
    pub fingerprint: String,
    pub code: String,
}

impl std::fmt::Debug for EphemeralPairingSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralPairingSession")
            .field("fingerprint", &self.fingerprint)
            .field("expires_at_unix", &self.offer.expires_at_unix)
            .finish()
    }
}

impl EphemeralPairingSession {
    pub fn start(
        receiver_device_name: String,
        receiver_device_id_hex: String,
        ttl_seconds: u64,
    ) -> Result<Self, String> {
        let sk = XWingPrivateKey::generate().map_err(|e| format!("生成 X-Wing 密钥失败：{e:?}"))?;
        let pk = sk.public_key_bytes();
        let mut nonce = [0u8; 16];
        fill_random(&mut nonce).map_err(|e| format!("随机数生成失败：{e:?}"))?;
        let code = generate_8_digit_code()?;
        let expires = now_unix_secs().saturating_add(ttl_seconds);

        let offer = PairingOfferDTO {
            protocol_version: 2,
            receiver_device_name,
            receiver_device_id_hex,
            xwing_public_key_base64: Base64::encode_string(&pk),
            session_nonce_base64: Base64::encode_string(&nonce),
            expires_at_unix: expires,
        };
        let fingerprint = compute_pairing_offer_fingerprint(&offer)?;
        Ok(Self {
            inner: Mutex::new(SessionInner {
                private_key: Some(sk),
                consumed: false,
            }),
            offer,
            fingerprint,
            code,
        })
    }

    pub fn open_once(
        &self,
        encapsulated_key: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<PairingSecretPayload, String> {
        let enc: [u8; XWING_ENCAPSULATED_LEN] = encapsulated_key
            .try_into()
            .map_err(|_| "无效的 X-Wing 封装密钥长度".to_string())?;
        let nonce_vec = Base64::decode_vec(&self.offer.session_nonce_base64)
            .map_err(|_| "无效会话 nonce".to_string())?;
        let nonce: [u8; 16] = nonce_vec
            .try_into()
            .map_err(|_| "无效会话 nonce 长度".to_string())?;
        if aad != build_pairing_aad(&nonce).as_slice() {
            return Err("配对 AAD 校验失败".to_string());
        }

        let sk = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "配对会话锁异常".to_string())?;
            if guard.consumed {
                return Err("该配对会话已使用完毕（单次有效）".to_string());
            }
            if now_unix_secs() > self.offer.expires_at_unix {
                guard.consumed = true;
                guard.private_key = None;
                return Err("配对会话已超过 3 分钟有效期，请重新开启".to_string());
            }
            guard.consumed = true;
            guard
                .private_key
                .take()
                .ok_or_else(|| "配对临时私钥已销毁".to_string())?
        };

        let info = pairing_hpke_info(&self.code);
        let opened = xwing_hpke_open(&sk, &enc, &info, aad, ciphertext)
            .map_err(|e| format!("X-Wing HPKE 解密验签失败：{e:?}"))?;
        // `sk` drops & zeroizes immediately here!
        serde_json::from_slice(&opened).map_err(|e| format!("解析配对内容失败：{e}"))
    }

    pub fn cancel(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.consumed = true;
            guard.private_key = None;
        }
    }
}
