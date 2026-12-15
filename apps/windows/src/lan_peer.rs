//! Real LAN v3 Direct Peer Server & Client speaking authenticated AES-256-GCM encrypted
//! Rust `KFS1` binary wire frames (`HELLO3` / `HELLO3_OK` + hourly-rotating discovery tags).
//!
//! 100% byte-for-byte wire-compatible with Apple (`LANChannel.swift` + `BonjourPeerSync.swift`)
//! and Android (`LanChannel.kt` + `LanPeerSync.kt`) so Windows PCs pair and sync directly
//! with macOS, iOS, and Android over LAN — both when unlocked AND in locked blind-ciphertext mode!

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit as AeadKeyInit, Payload},
};
use base64ct::{Base64, Encoding};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use keyfold_crypto::fill_random;
use keyfold_sync::wire::{MAX_WIRE_BODY_BYTES, decode_wire_frame_body, encode_wire_frame};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::models::{IdentityProfile, PairingOfferDTO, PairingSecretPayload, bytes_to_hex, hex_to_bytes, now_unix_secs};
use crate::pairing::EphemeralPairingSession;
use crate::sync::{CiphertextTransport, ObjectPage, VerifiedSealedObject};

type HmacSha256 = Hmac<Sha256>;

// MARK: - LAN v3 Key-Separated Identity & AES-256-GCM Channel

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanLink {
    pub device_id: String,
    pub name: String,
    pub key: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct LanIdentity {
    pub profile_id: String,
    pub space: String,
    pub vault_id: [u8; 16],
    pub key_generation: u32,
    pub is_locked: bool,
    pub tag: String,
    /// Accepted peer tags across `[hour - 1, hour, hour + 1]` -> pairwise `LanLink`.
    pub contacts: BTreeMap<String, LanLink>,
    /// Current-hour canonical tag per peer deviceID.
    pub peer_tags: BTreeMap<String, String>,
}

impl LanIdentity {
    pub fn mac(key: &[u8], label: &str) -> Result<[u8; 32], String> {
        let mut mac = <HmacSha256 as HmacKeyInit>::new_from_slice(key)
            .map_err(|_| "HMAC 初始化失败".to_string())?;
        mac.update(b"keyfold/lan/3/");
        mac.update(label.as_bytes());
        let out: [u8; 32] = mac.finalize().into_bytes().into();
        Ok(out)
    }

    pub fn verify_proof(proof_b64: Option<&str>, key: &[u8], label: &str) -> bool {
        let Some(p) = proof_b64 else { return false };
        let Ok(bytes) = Base64::decode_vec(p) else {
            return false;
        };
        if bytes.len() != 32 {
            return false;
        }
        let Ok(mut mac) = <HmacSha256 as HmacKeyInit>::new_from_slice(key) else {
            return false;
        };
        mac.update(b"keyfold/lan/3/");
        mac.update(label.as_bytes());
        mac.verify_slice(&bytes).is_ok()
    }

    pub fn valid_device_id(id: &str) -> bool {
        id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    pub fn hour_bucket(unix_secs: u64) -> i64 {
        (unix_secs / 3600) as i64
    }

    pub fn discovery_tag(discovery_key: &[u8; 32], device_id: &str, hour: i64) -> Result<String, String> {
        let digest = Self::mac(discovery_key, &format!("discover/{device_id}/{hour}"))?;
        let prefix = digest.get(..16).ok_or("摘要长度错误")?;
        Ok(format!("kf3-{}", bytes_to_hex(prefix)))
    }

    pub fn link_key(
        link_secret: &[u8; 32],
        space: &str,
        local_id: &str,
        remote_id: &str,
    ) -> Result<[u8; 32], String> {
        let binding = if local_id <= remote_id {
            format!("{local_id}/{remote_id}")
        } else {
            format!("{remote_id}/{local_id}")
        };
        Self::mac(link_secret, &format!("link/{space}/{binding}"))
    }

    pub fn from_profile(profile: &IdentityProfile, is_locked: bool) -> Option<Self> {
        let disc_b64 = profile.lan_discovery_key.as_deref()?;
        let disc_vec = Base64::decode_vec(disc_b64).ok()?;
        let discovery_key: [u8; 32] = disc_vec.try_into().ok()?;
        let vault_id = profile.vault_id_bytes()?;
        let local_bytes = profile.local_device_id_bytes()?;
        let local = bytes_to_hex(&local_bytes);
        if !Self::valid_device_id(&local) {
            return None;
        }
        let hour = Self::hour_bucket(now_unix_secs());
        let space = profile.space_id();
        let tag = Self::discovery_tag(&discovery_key, &local, hour).ok()?;

        let mut contacts = BTreeMap::new();
        let mut peer_tags = BTreeMap::new();
        for peer in &profile.trusted_peers {
            let id = peer.device_id_hex.as_str();
            if !Self::valid_device_id(id) || id == local {
                continue;
            }
            let Some(seed_b64) = profile.lan_links.get(id) else {
                continue;
            };
            let Ok(seed_vec) = Base64::decode_vec(seed_b64) else {
                continue;
            };
            let Ok(seed) = <[u8; 32]>::try_from(seed_vec) else {
                continue;
            };
            let Ok(key) = Self::link_key(&seed, &space, &local, id) else {
                continue;
            };
            let link = LanLink {
                device_id: id.to_string(),
                name: peer.name.clone(),
                key,
            };
            for h in (hour - 1)..=(hour + 1) {
                if let Ok(ptag) = Self::discovery_tag(&discovery_key, id, h) {
                    contacts.insert(ptag, link.clone());
                }
            }
            if let Ok(cur_tag) = Self::discovery_tag(&discovery_key, id, hour) {
                peer_tags.insert(id.to_string(), cur_tag);
            }
        }
        Some(Self {
            profile_id: profile.id.clone(),
            space,
            vault_id,
            key_generation: profile.key_generation,
            is_locked,
            tag,
            contacts,
            peer_tags,
        })
    }
}

struct LanChannel {
    link: LanLink,
    transcript: String,
}

impl LanChannel {
    fn new(
        link: LanLink,
        client: &str,
        server: &str,
        challenge: &str,
        response: &str,
    ) -> Result<Self, String> {
        let c_len = Base64::decode_vec(challenge).map(|v| v.len()).unwrap_or(0);
        let r_len = Base64::decode_vec(response).map(|v| v.len()).unwrap_or(0);
        if client == server || c_len != 32 || r_len != 32 {
            return Err("握手参数无效".to_string());
        }
        Ok(Self {
            link,
            transcript: format!("{client}:{server}:{challenge}:{response}"),
        })
    }

    fn proof(&self) -> Result<String, String> {
        let mac = LanIdentity::mac(&self.link.key, &format!("server/{}", self.transcript))?;
        Ok(Base64::encode_string(&mac))
    }

    fn verify(&self, proof: Option<&str>) -> bool {
        LanIdentity::verify_proof(proof, &self.link.key, &format!("server/{}", self.transcript))
    }

    fn subkey(&self, reply: bool) -> Result<[u8; 32], String> {
        let prefix = if reply { "reply/" } else { "request/" };
        LanIdentity::mac(&self.link.key, &format!("{prefix}{}", self.transcript))
    }

    /// Length-prefixed `nonce(12) || ciphertext || GCM tag(16)`, authenticating `transcript` as AAD.
    fn seal(&self, kfs1_frame: &[u8], reply: bool) -> Result<Vec<u8>, String> {
        let body = kfs1_frame.get(4..).ok_or("KFS1 帧长度非法")?;
        let key_bytes = self.subkey(reply)?;
        let cipher = Aes256Gcm::new_from_slice(&key_bytes)
            .map_err(|_| "AES-GCM 初始化失败".to_string())?;
        let mut nonce = [0u8; 12];
        fill_random(&mut nonce).map_err(|_| "随机数生成失败".to_string())?;
        let ct = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: body,
                    aad: self.transcript.as_bytes(),
                },
            )
            .map_err(|_| "信道加密失败".to_string())?;
        let total = 12usize.saturating_add(ct.len());
        let len_u32 = u32::try_from(total).map_err(|_| "加密帧过大".to_string())?;
        let mut out = Vec::with_capacity(4 + total);
        out.extend_from_slice(&len_u32.to_be_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn open(&self, data: &[u8], reply: bool) -> Result<Vec<u8>, String> {
        if data.len() < 28 {
            return Err("加密帧长度不足".to_string());
        }
        let nonce_arr: [u8; 12] = data
            .get(..12)
            .and_then(|s| s.try_into().ok())
            .ok_or("无效 nonce")?;
        let ct = data.get(12..).ok_or("无效密文")?;
        let key_bytes = self.subkey(reply)?;
        let cipher = Aes256Gcm::new_from_slice(&key_bytes)
            .map_err(|_| "AES-GCM 初始化失败".to_string())?;
        cipher
            .decrypt(
                &Nonce::from(nonce_arr),
                Payload {
                    msg: ct,
                    aad: self.transcript.as_bytes(),
                },
            )
            .map_err(|_| "对端认证加密校验失败".to_string())
    }
}

// MARK: - Canonical Wire Envelope & Framing

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct FrameEnvelope {
    op: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    proof: Option<String>,
    #[serde(rename = "spaceID", skip_serializing_if = "Option::is_none")]
    space_id: Option<String>,
    #[serde(rename = "objectID", skip_serializing_if = "Option::is_none")]
    object_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ids: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next: Option<String>,
    #[serde(rename = "deviceName", skip_serializing_if = "Option::is_none")]
    device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    heads: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    locked: Option<bool>,
    #[serde(rename = "objectDigest", skip_serializing_if = "Option::is_none")]
    object_digest: Option<String>,
    #[serde(rename = "objectCount", skip_serializing_if = "Option::is_none")]
    object_count: Option<usize>,
    #[serde(rename = "pairingOffer", skip_serializing_if = "Option::is_none")]
    pairing_offer: Option<PairingOfferDTO>,
    #[serde(rename = "encapsulatedKeyBase64", skip_serializing_if = "Option::is_none")]
    encapsulated_key_base64: Option<String>,
    #[serde(rename = "aadBase64", skip_serializing_if = "Option::is_none")]
    aad_base64: Option<String>,
}

fn encode_kfs1(env: &FrameEnvelope, payload: &[u8]) -> Result<Vec<u8>, String> {
    let header = serde_json::to_vec(env).map_err(|e| format!("帧头序列化失败：{e}"))?;
    encode_wire_frame(&header, payload).map_err(|e| format!("KFS1 编码失败：{e:?}"))
}

fn decode_kfs1_body(body: &[u8]) -> Result<(FrameEnvelope, Vec<u8>), String> {
    let decoded = decode_wire_frame_body(body)
        .map_err(|_| "无法读取另一台设备发来的数据，请确认两台设备的 Keyfold 都已更新。".to_string())?;
    let env: FrameEnvelope = serde_json::from_slice(&decoded.header_json)
        .map_err(|_| "另一台设备发来的连接信息格式有误。".to_string())?;
    Ok((env, decoded.payload))
}

fn recv_body(stream: &mut TcpStream, limit: usize) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| format!("读取协议帧长度失败：{e}"))?;
    let total_len = u32::from_be_bytes(len_buf) as usize;
    if total_len < 4 || total_len > limit {
        return Err(format!("协议帧长度超出安全上限 ({total_len})"));
    }
    let mut body = vec![0u8; total_len];
    stream
        .read_exact(&mut body)
        .map_err(|e| format!("读取协议帧正文失败：{e}"))?;
    Ok(body)
}

fn send_kfs1(stream: &mut TcpStream, env: &FrameEnvelope, payload: &[u8]) -> Result<(), String> {
    let framed = encode_kfs1(env, payload)?;
    stream
        .write_all(&framed)
        .map_err(|e| format!("网络发送失败：{e}"))?;
    stream.flush().map_err(|e| format!("网络刷新失败：{e}"))
}

fn recv_kfs1(stream: &mut TcpStream, limit: usize) -> Result<(FrameEnvelope, Vec<u8>), String> {
    let body = recv_body(stream, limit)?;
    decode_kfs1_body(&body)
}

fn recv_secure(
    stream: &mut TcpStream,
    channel: &LanChannel,
    reply: bool,
) -> Result<(FrameEnvelope, Vec<u8>), String> {
    let sealed = recv_body(stream, MAX_WIRE_BODY_BYTES + 28)?;
    let plain_body = channel.open(&sealed, reply)?;
    decode_kfs1_body(&plain_body)
}

// MARK: - Server Delegate & Listener

#[derive(Clone, Debug)]
pub struct PeerCheckpointReply {
    pub heads: Vec<String>,
    pub locked: bool,
    pub object_digest: String,
    pub object_count: usize,
}

#[derive(Clone, Debug)]
pub struct PeerCheckpointResult {
    pub device_name: String,
    pub remote_heads: Vec<String>,
    pub remote_locked: bool,
    pub remote_object_digest: Option<String>,
    pub remote_object_count: Option<usize>,
}

pub trait LanPeerDelegate: Send + Sync + 'static {
    fn identities(&self) -> Vec<LanIdentity>;
    fn device_name(&self) -> String;
    fn list_objects(&self, space_id: &str, after: Option<&str>) -> ObjectPage;
    fn fetch_object(&self, space_id: &str, object_id: &str) -> Option<Vec<u8>>;
    fn receive_object(&self, space_id: &str, peer_id: &str, object_id: &str, bytes: &[u8]) -> bool;
    fn exchange_checkpoint(
        &self,
        space_id: &str,
        peer_id: &str,
        remote_heads: &[String],
        remote_locked: bool,
        remote_digest: Option<&str>,
    ) -> PeerCheckpointReply;
    fn active_pairing_session(&self) -> Option<Arc<EphemeralPairingSession>>;
    fn on_pairing_rejected(&self, session: &Arc<EphemeralPairingSession>);
    fn on_pairing_received(
        &self,
        payload: PairingSecretPayload,
        session: &Arc<EphemeralPairingSession>,
    ) -> Result<String, String>;
}

pub struct LanPeerServerHandle {
    pub port: u16,
    running: Arc<AtomicBool>,
}

impl std::fmt::Debug for LanPeerServerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LanPeerServerHandle")
            .field("port", &self.port)
            .finish()
    }
}

impl LanPeerServerHandle {
    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

impl Drop for LanPeerServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn start_lan_peer_server(
    requested_port: u16,
    delegate: Arc<dyn LanPeerDelegate>,
) -> Result<LanPeerServerHandle, String> {
    let listener = TcpListener::bind(("0.0.0.0", requested_port))
        .map_err(|e| format!("无法监听局域网同步端口：{e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("读取监听端口失败：{e}"))?
        .port();
    let _ = listener.set_nonblocking(false);

    let running = Arc::new(AtomicBool::new(true));
    let flag = Arc::clone(&running);

    thread::spawn(move || {
        for incoming in listener.incoming() {
            if !flag.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = incoming else { continue };
            let del = Arc::clone(&delegate);
            thread::spawn(move || {
                handle_client(stream, &del);
            });
        }
    });

    Ok(LanPeerServerHandle { port, running })
}

fn handle_client(mut stream: TcpStream, delegate: &Arc<dyn LanPeerDelegate>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let Ok((hello, data)) = recv_kfs1(&mut stream, 32_768) else {
        return;
    };
    if hello.op == "PAIR_INFO" || hello.op == "PAIR_SUBMIT" {
        let (env, body) = process_pairing_request(delegate, hello, data);
        let _ = send_kfs1(&mut stream, &env, &body);
        return;
    }
    if hello.op != "HELLO3" {
        return;
    }
    let (Some(tag), Some(c_nonce)) = (hello.tag.as_deref(), hello.nonce.as_deref()) else {
        return;
    };
    let identities = delegate.identities();
    let Some(identity) = identities.iter().find(|id| id.contacts.contains_key(tag)) else {
        return;
    };
    let Some(link) = identity.contacts.get(tag).cloned() else {
        return;
    };

    let mut s_raw = [0u8; 32];
    if fill_random(&mut s_raw).is_err() {
        return;
    }
    let s_nonce = Base64::encode_string(&s_raw);
    let Ok(channel) = LanChannel::new(link.clone(), tag, &identity.tag, c_nonce, &s_nonce) else {
        return;
    };
    let Ok(proof) = channel.proof() else { return };
    let ack = FrameEnvelope {
        op: "HELLO3_OK".to_string(),
        tag: Some(identity.tag.clone()),
        nonce: Some(s_nonce),
        proof: Some(proof),
        ..Default::default()
    };
    if send_kfs1(&mut stream, &ack, &[]).is_err() {
        return;
    }

    let Ok((req, body)) = recv_secure(&mut stream, &channel, false) else {
        return;
    };
    // Re-check live identity authorization right before touching storage!
    let live_ok = delegate.identities().iter().any(|live| {
        live.space == identity.space
            && live.contacts.get(tag).is_some_and(|l| l.key == link.key)
    });
    if !live_ok || req.space_id.as_deref() != Some(identity.space.as_str()) {
        return;
    }
    if !matches!(req.op.as_str(), "LIST" | "FETCH" | "PUT" | "CHECKPOINT") {
        return;
    }
    if let Some(ref oid) = req.object_id
        && (oid.len() != 64 || hex_to_bytes(oid).is_none())
    {
        return;
    }
    let (resp_env, resp_payload) = process_authenticated_request(delegate, req, body, &link.device_id);
    if let Ok(encoded) = encode_kfs1(&resp_env, &resp_payload)
        && let Ok(sealed) = channel.seal(&encoded, true)
    {
        let _ = stream.write_all(&sealed);
        let _ = stream.flush();
    }
}

fn err_env(code: &str) -> (FrameEnvelope, Vec<u8>) {
    (
        FrameEnvelope {
            op: "ERR".to_string(),
            ok: Some(false),
            error: Some(code.to_string()),
            ..Default::default()
        },
        Vec::new(),
    )
}

fn process_pairing_request(
    delegate: &Arc<dyn LanPeerDelegate>,
    req: FrameEnvelope,
    payload: Vec<u8>,
) -> (FrameEnvelope, Vec<u8>) {
    match req.op.as_str() {
        "PAIR_INFO" => match delegate.active_pairing_session() {
            Some(sess) => (
                FrameEnvelope {
                    op: "PAIR_INFO_OK".to_string(),
                    ok: Some(true),
                    pairing_offer: Some(sess.offer.clone()),
                    ..Default::default()
                },
                Vec::new(),
            ),
            None => err_env("pairing_not_active"),
        },
        "PAIR_SUBMIT" => {
            let (Some(sess), Some(enc_b64), Some(aad_b64)) = (
                delegate.active_pairing_session(),
                req.encapsulated_key_base64.as_deref(),
                req.aad_base64.as_deref(),
            ) else {
                return err_env("pairing_not_active");
            };
            let (Ok(enc_key), Ok(aad)) = (Base64::decode_vec(enc_b64), Base64::decode_vec(aad_b64))
            else {
                delegate.on_pairing_rejected(&sess);
                return err_env("invalid_base64");
            };
            match sess.open_once(&enc_key, &aad, &payload) {
                Ok(opened) => {
                    let link_secret = Base64::decode_vec(&opened.link_secret).unwrap_or_default();
                    match delegate.on_pairing_received(opened, &sess) {
                        Ok(local_dev_id) => {
                            let label = format!(
                                "paired/{}/{}",
                                sess.offer.session_nonce_base64, local_dev_id
                            );
                            let Ok(proof_raw) = LanIdentity::mac(&link_secret, &label) else {
                                delegate.on_pairing_rejected(&sess);
                                return err_env("proof_failed");
                            };
                            (
                                FrameEnvelope {
                                    op: "PAIR_OK".to_string(),
                                    tag: Some(local_dev_id),
                                    proof: Some(Base64::encode_string(&proof_raw)),
                                    ok: Some(true),
                                    device_name: Some(delegate.device_name()),
                                    ..Default::default()
                                },
                                Vec::new(),
                            )
                        }
                        Err(_) => {
                            delegate.on_pairing_rejected(&sess);
                            err_env("import_failed")
                        }
                    }
                }
                Err(_) => {
                    delegate.on_pairing_rejected(&sess);
                    err_env("pairing_rejected")
                }
            }
        }
        _ => err_env("unknown_op"),
    }
}

fn process_authenticated_request(
    delegate: &Arc<dyn LanPeerDelegate>,
    req: FrameEnvelope,
    payload: Vec<u8>,
    peer_id: &str,
) -> (FrameEnvelope, Vec<u8>) {
    match req.op.as_str() {
        "LIST" => {
            let Some(space_id) = req.space_id.as_deref() else {
                return err_env("missing_space");
            };
            let page = delegate.list_objects(space_id, req.cursor.as_deref());
            (
                FrameEnvelope {
                    op: "LIST_OK".to_string(),
                    ok: Some(true),
                    ids: Some(page.ids),
                    next: page.next,
                    ..Default::default()
                },
                Vec::new(),
            )
        }
        "FETCH" => {
            let (Some(space_id), Some(obj_id)) = (req.space_id.as_deref(), req.object_id.as_deref())
            else {
                return err_env("not_found");
            };
            match delegate.fetch_object(space_id, obj_id) {
                Some(bytes) => (
                    FrameEnvelope {
                        op: "FETCH_OK".to_string(),
                        ok: Some(true),
                        ..Default::default()
                    },
                    bytes,
                ),
                None => err_env("not_found"),
            }
        }
        "PUT" => {
            let (Some(space_id), Some(obj_id)) = (req.space_id.as_deref(), req.object_id.as_deref())
            else {
                return err_env("invalid_put");
            };
            if payload.is_empty() {
                return err_env("invalid_put");
            }
            let actual_hex = bytes_to_hex(&Sha256::digest(&payload));
            if actual_hex != obj_id.to_ascii_lowercase() {
                return err_env("digest_mismatch");
            }
            if delegate.receive_object(space_id, peer_id, &actual_hex, &payload) {
                (
                    FrameEnvelope {
                        op: "PUT_OK".to_string(),
                        ok: Some(true),
                        ..Default::default()
                    },
                    Vec::new(),
                )
            } else {
                err_env("rejected")
            }
        }
        "CHECKPOINT" => {
            let Some(space_id) = req.space_id.as_deref() else {
                return err_env("missing_space");
            };
            let reply = delegate.exchange_checkpoint(
                space_id,
                peer_id,
                req.heads.as_deref().unwrap_or(&[]),
                req.locked.unwrap_or(false),
                req.object_digest.as_deref(),
            );
            (
                FrameEnvelope {
                    op: "CHECKPOINT_OK".to_string(),
                    ok: Some(true),
                    device_name: Some(delegate.device_name()),
                    heads: Some(reply.heads),
                    locked: Some(reply.locked),
                    object_digest: Some(reply.object_digest),
                    object_count: Some(reply.object_count),
                    ..Default::default()
                },
                Vec::new(),
            )
        }
        _ => err_env("unknown_op"),
    }
}

// MARK: - Authenticated LAN v3 Client (`CiphertextTransport`)

pub struct LanPeerTransport {
    pub host: String,
    pub port: u16,
    pub space_id: String,
    identity: Option<LanIdentity>,
    pinned_peer: Mutex<Option<String>>,
}

impl std::fmt::Debug for LanPeerTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LanPeerTransport")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("space_id", &self.space_id)
            .finish()
    }
}

impl LanPeerTransport {
    pub fn new_pairing(host: String, port: u16, space_id: String) -> Self {
        Self {
            host,
            port,
            space_id,
            identity: None,
            pinned_peer: Mutex::new(None),
        }
    }

    pub fn new_authenticated(
        host: String,
        port: u16,
        identity: LanIdentity,
        expected_peer: Option<String>,
    ) -> Self {
        let space_id = identity.space.clone();
        Self {
            host,
            port,
            space_id,
            identity: Some(identity),
            pinned_peer: Mutex::new(expected_peer),
        }
    }

    pub fn peer_id(&self) -> Option<String> {
        self.pinned_peer.lock().ok().and_then(|g| g.clone())
    }

    fn connect(&self) -> Result<TcpStream, String> {
        let addr_str = format!("{}:{}", self.host.trim(), self.port);
        let sock_addr = addr_str
            .to_socket_addrs()
            .map_err(|e| format!("解析对端地址失败：{e}"))?
            .next()
            .ok_or_else(|| format!("未解析出对端地址 {addr_str}"))?;
        let stream = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(8))
            .map_err(|e| format!("无法连接局域网对端 {addr_str}：{e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
        Ok(stream)
    }

    fn roundtrip(&self, env: FrameEnvelope, payload: &[u8]) -> Result<(FrameEnvelope, Vec<u8>), String> {
        let mut stream = self.connect()?;
        let (resp, resp_payload) = if let Some(ref identity) = self.identity {
            if identity.space != self.space_id {
                return Err("同步空间不匹配".to_string());
            }
            let mut c_raw = [0u8; 32];
            fill_random(&mut c_raw).map_err(|_| "随机数生成失败".to_string())?;
            let c_nonce = Base64::encode_string(&c_raw);
            let hello = FrameEnvelope {
                op: "HELLO3".to_string(),
                tag: Some(identity.tag.clone()),
                nonce: Some(c_nonce.clone()),
                ..Default::default()
            };
            send_kfs1(&mut stream, &hello, &[])?;
            let (ack, _) = recv_kfs1(&mut stream, 32_768)?;
            if ack.op != "HELLO3_OK" {
                return Err("无法核验对端设备，请确认双方已完成配对。".to_string());
            }
            let srv_tag = ack.tag.as_deref().ok_or("对端未提供设备标识")?;
            let srv_nonce = ack.nonce.as_deref().ok_or("对端未提供随机挑战")?;
            let link = identity
                .contacts
                .get(srv_tag)
                .cloned()
                .ok_or_else(|| "对端设备不在当前身份的已配对列表中".to_string())?;
            let channel = LanChannel::new(link.clone(), &identity.tag, srv_tag, &c_nonce, srv_nonce)?;
            if !channel.verify(ack.proof.as_deref()) {
                return Err("对端身份证明校验失败，已终止同步。".to_string());
            }
            {
                let mut pin = self
                    .pinned_peer
                    .lock()
                    .map_err(|_| "对端锁状态异常".to_string())?;
                if let Some(ref expected) = *pin {
                    if expected != &link.device_id {
                        return Err("目标地址的对端身份与预期不一致，已拒绝同步。".to_string());
                    }
                } else {
                    *pin = Some(link.device_id.clone());
                }
            }
            let encoded = encode_kfs1(&env, payload)?;
            let sealed = channel.seal(&encoded, false)?;
            stream
                .write_all(&sealed)
                .map_err(|e| format!("加密发送失败：{e}"))?;
            stream.flush().map_err(|e| format!("加密刷新失败：{e}"))?;
            let (r_env, r_body) = recv_secure(&mut stream, &channel, true)?;
            if r_env.op != format!("{}_OK", env.op) {
                return Err(r_env.error.unwrap_or_else(|| "对端返回异常响应".to_string()));
            }
            (r_env, r_body)
        } else {
            if env.op != "PAIR_INFO" && env.op != "PAIR_SUBMIT" {
                return Err("未认证连接仅允许用于面对面配对。".to_string());
            }
            send_kfs1(&mut stream, &env, payload)?;
            recv_kfs1(&mut stream, 32_768)?
        };
        if resp.ok != Some(true) {
            return Err(resp.error.unwrap_or_else(|| "remote_rejected".to_string()));
        }
        Ok((resp, resp_payload))
    }

    pub fn exchange_checkpoint(
        &self,
        local_heads: &[String],
        local_locked: bool,
        local_object_digest: Option<&str>,
    ) -> Result<PeerCheckpointResult, String> {
        let (resp, _) = self.roundtrip(
            FrameEnvelope {
                op: "CHECKPOINT".to_string(),
                space_id: Some(self.space_id.clone()),
                heads: Some(local_heads.to_vec()),
                locked: Some(local_locked),
                object_digest: local_object_digest.map(String::from),
                ..Default::default()
            },
            &[],
        )?;
        Ok(PeerCheckpointResult {
            device_name: resp.device_name.unwrap_or_else(|| "局域网设备".to_string()),
            remote_heads: resp.heads.unwrap_or_default(),
            remote_locked: resp.locked.unwrap_or(false),
            remote_object_digest: resp.object_digest,
            remote_object_count: resp.object_count,
        })
    }

    pub fn fetch_pairing_offer(&self) -> Result<PairingOfferDTO, String> {
        let (resp, _) = self.roundtrip(
            FrameEnvelope {
                op: "PAIR_INFO".to_string(),
                ..Default::default()
            },
            &[],
        )?;
        resp.pairing_offer
            .ok_or_else(|| "对端未返回有效配对信息".to_string())
    }

    pub fn submit_pairing_envelope(
        &self,
        encapsulated_key: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        link_secret: &[u8; 32],
        offer: &PairingOfferDTO,
    ) -> Result<(String, String), String> {
        let (resp, _) = self.roundtrip(
            FrameEnvelope {
                op: "PAIR_SUBMIT".to_string(),
                encapsulated_key_base64: Some(Base64::encode_string(encapsulated_key)),
                aad_base64: Some(Base64::encode_string(aad)),
                ..Default::default()
            },
            ciphertext,
        )?;
        let remote_id = resp
            .tag
            .ok_or_else(|| "对端未返回配对设备 ID".to_string())?;
        if resp.op != "PAIR_OK" || !LanIdentity::valid_device_id(&remote_id) {
            return Err("对端配对确认响应无效".to_string());
        }
        let label = format!("paired/{}/{}", offer.session_nonce_base64, remote_id);
        if !LanIdentity::verify_proof(resp.proof.as_deref(), link_secret, &label) {
            return Err("配对确认签名校验失败，请重新开启接收。".to_string());
        }
        let remote_name = resp
            .device_name
            .unwrap_or_else(|| offer.receiver_device_name.clone());
        Ok((remote_id, remote_name))
    }
}

impl CiphertextTransport for LanPeerTransport {
    fn list(&self, after_cursor: Option<&str>) -> Result<ObjectPage, String> {
        let (resp, _) = self.roundtrip(
            FrameEnvelope {
                op: "LIST".to_string(),
                space_id: Some(self.space_id.clone()),
                cursor: after_cursor.map(String::from),
                ..Default::default()
            },
            &[],
        )?;
        Ok(ObjectPage {
            ids: resp.ids.unwrap_or_default(),
            next: resp.next,
        })
    }

    fn put(&self, obj: &VerifiedSealedObject) -> Result<(), String> {
        let _ = self.roundtrip(
            FrameEnvelope {
                op: "PUT".to_string(),
                space_id: Some(self.space_id.clone()),
                object_id: Some(obj.id_hex.clone()),
                ..Default::default()
            },
            &obj.bytes,
        )?;
        Ok(())
    }

    fn fetch(&self, object_id_hex: &str, limit: usize) -> Result<Vec<u8>, String> {
        let (_, payload) = self.roundtrip(
            FrameEnvelope {
                op: "FETCH".to_string(),
                space_id: Some(self.space_id.clone()),
                object_id: Some(object_id_hex.to_string()),
                ..Default::default()
            },
            &[],
        )?;
        if payload.len() > limit {
            return Err("对端对象超过大小限制".to_string());
        }
        Ok(payload)
    }
}
