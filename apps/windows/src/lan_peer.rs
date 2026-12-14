//! Real LAN Direct Peer Server & Client speaking canonical Rust `KFS1` binary wire frames.
//!
//! 100% wire-compatible with Apple (`BonjourPeerSync.swift`) and Android (`LanPeerSync.kt`)
//! so Windows PCs sync and pair directly with macOS, iOS, and Android over LAN.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use base64ct::{Base64, Encoding};
use keyfold_sync::wire::{MAX_WIRE_BODY_BYTES, decode_wire_frame_body, encode_wire_frame};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::models::{PairingOfferDTO, PairingSecretPayload, bytes_to_hex};
use crate::pairing::EphemeralPairingSession;
use crate::sync::{CiphertextTransport, ObjectPage, VerifiedSealedObject};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct FrameEnvelope {
    op: String,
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
    #[serde(rename = "pairingOffer", skip_serializing_if = "Option::is_none")]
    pairing_offer: Option<PairingOfferDTO>,
    #[serde(rename = "encapsulatedKeyBase64", skip_serializing_if = "Option::is_none")]
    encapsulated_key_base64: Option<String>,
    #[serde(rename = "aadBase64", skip_serializing_if = "Option::is_none")]
    aad_base64: Option<String>,
}

fn send_kfs1(stream: &mut TcpStream, env: &FrameEnvelope, payload: &[u8]) -> Result<(), String> {
    let header = serde_json::to_vec(env).map_err(|e| format!("帧头序列化失败：{e}"))?;
    let framed =
        encode_wire_frame(&header, payload).map_err(|e| format!("KFS1 编码失败：{e:?}"))?;
    stream
        .write_all(&framed)
        .map_err(|e| format!("网络发送失败：{e}"))?;
    stream.flush().map_err(|e| format!("网络刷新失败：{e}"))
}

fn recv_kfs1(stream: &mut TcpStream) -> Result<(FrameEnvelope, Vec<u8>), String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| format!("读取协议帧长度失败：{e}"))?;
    let total_len = u32::from_be_bytes(len_buf) as usize;
    if !(9..=MAX_WIRE_BODY_BYTES).contains(&total_len) {
        return Err(format!("协议帧长度超出 4 MiB 安全上限 ({total_len})"));
    }
    let mut body = vec![0u8; total_len];
    stream
        .read_exact(&mut body)
        .map_err(|e| format!("读取协议帧正文失败：{e}"))?;
    let decoded =
        decode_wire_frame_body(&body).map_err(|_| "无法读取另一台设备发来的数据，请确认两台设备的 Keyfold 都已更新。".to_string())?;
    let env: FrameEnvelope = serde_json::from_slice(&decoded.header_json)
        .map_err(|_| "另一台设备发来的连接信息格式有误。".to_string())?;
    Ok((env, decoded.payload))
}

pub trait LanPeerDelegate: Send + Sync + 'static {
    fn device_name(&self) -> String;
    fn list_objects(&self, space_id: &str, after: Option<&str>) -> ObjectPage;
    fn fetch_object(&self, space_id: &str, object_id: &str) -> Option<Vec<u8>>;
    fn receive_object(&self, space_id: &str, object_id: &str, bytes: &[u8]) -> bool;
    fn current_heads(&self, space_id: &str) -> Vec<String>;
    fn active_pairing_session(&self) -> Option<Arc<EphemeralPairingSession>>;
    fn on_pairing_received(&self, payload: PairingSecretPayload) -> Result<(), String>;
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
            let Ok(mut stream) = incoming else { continue };
            let del = Arc::clone(&delegate);
            thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
                if let Ok((req, payload)) = recv_kfs1(&mut stream) {
                    let (resp_env, resp_payload) = process_lan_request(&del, req, payload);
                    let _ = send_kfs1(&mut stream, &resp_env, &resp_payload);
                }
            });
        }
    });

    Ok(LanPeerServerHandle { port, running })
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

fn process_lan_request(
    delegate: &Arc<dyn LanPeerDelegate>,
    req: FrameEnvelope,
    payload: Vec<u8>,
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
            if delegate.receive_object(space_id, &actual_hex, &payload) {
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
            (
                FrameEnvelope {
                    op: "CHECKPOINT_OK".to_string(),
                    ok: Some(true),
                    device_name: Some(delegate.device_name()),
                    heads: Some(delegate.current_heads(space_id)),
                    ..Default::default()
                },
                Vec::new(),
            )
        }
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
                return err_env("invalid_base64");
            };
            match sess.open_once(&enc_key, &aad, &payload) {
                Ok(opened) => match delegate.on_pairing_received(opened) {
                    Ok(()) => (
                        FrameEnvelope {
                            op: "PAIR_OK".to_string(),
                            ok: Some(true),
                            device_name: Some(delegate.device_name()),
                            ..Default::default()
                        },
                        Vec::new(),
                    ),
                    Err(_) => err_env("import_failed"),
                },
                Err(e) => err_env(&e),
            }
        }
        _ => err_env("unknown_op"),
    }
}

/// Direct LAN client speaking canonical `KFS1` over TCP.
#[derive(Clone, Debug)]
pub struct LanPeerTransport {
    pub host: String,
    pub port: u16,
    pub space_id: String,
}

impl LanPeerTransport {
    fn roundtrip(&self, env: FrameEnvelope, payload: &[u8]) -> Result<(FrameEnvelope, Vec<u8>), String> {
        let addr_str = format!("{}:{}", self.host.trim(), self.port);
        let sock_addr = addr_str
            .to_socket_addrs()
            .map_err(|e| format!("解析对端地址失败：{e}"))?
            .next()
            .ok_or_else(|| format!("未解析出对端地址 {addr_str}"))?;
        let mut stream = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(8))
            .map_err(|e| format!("无法连接局域网对端 {addr_str}：{e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
        send_kfs1(&mut stream, &env, payload)?;
        recv_kfs1(&mut stream)
    }

    pub fn exchange_checkpoint(&self) -> Result<(String, Vec<String>), String> {
        let (resp, _) = self.roundtrip(
            FrameEnvelope {
                op: "CHECKPOINT".to_string(),
                space_id: Some(self.space_id.clone()),
                ..Default::default()
            },
            &[],
        )?;
        if resp.ok != Some(true) {
            return Err(resp.error.unwrap_or_else(|| "checkpoint_failed".to_string()));
        }
        Ok((
            resp.device_name.unwrap_or_else(|| "局域网设备".to_string()),
            resp.heads.unwrap_or_default(),
        ))
    }

    pub fn fetch_pairing_offer(&self) -> Result<PairingOfferDTO, String> {
        let (resp, _) = self.roundtrip(
            FrameEnvelope {
                op: "PAIR_INFO".to_string(),
                ..Default::default()
            },
            &[],
        )?;
        if resp.ok != Some(true) {
            return Err(resp
                .error
                .unwrap_or_else(|| "请在另一台设备上选择“从其他设备接收”。".to_string()));
        }
        resp.pairing_offer
            .ok_or_else(|| "对端未返回有效配对信息".to_string())
    }

    pub fn submit_pairing_envelope(
        &self,
        encapsulated_key: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<String, String> {
        let (resp, _) = self.roundtrip(
            FrameEnvelope {
                op: "PAIR_SUBMIT".to_string(),
                encapsulated_key_base64: Some(Base64::encode_string(encapsulated_key)),
                aad_base64: Some(Base64::encode_string(aad)),
                ..Default::default()
            },
            ciphertext,
        )?;
        if resp.ok != Some(true) {
            return Err(resp.error.unwrap_or_else(|| "对端拒绝了配对载荷".to_string()));
        }
        Ok(resp.device_name.unwrap_or_else(|| "另一台设备".to_string()))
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
        if resp.ok != Some(true) {
            return Err(resp.error.unwrap_or_else(|| "list_failed".to_string()));
        }
        Ok(ObjectPage {
            ids: resp.ids.unwrap_or_default(),
            next: resp.next,
        })
    }

    fn put(&self, obj: &VerifiedSealedObject) -> Result<(), String> {
        let (resp, _) = self.roundtrip(
            FrameEnvelope {
                op: "PUT".to_string(),
                space_id: Some(self.space_id.clone()),
                object_id: Some(obj.id_hex.clone()),
                ..Default::default()
            },
            &obj.bytes,
        )?;
        if resp.ok != Some(true) {
            return Err(resp.error.unwrap_or_else(|| "put_failed".to_string()));
        }
        Ok(())
    }

    fn fetch(&self, object_id_hex: &str, limit: usize) -> Result<Vec<u8>, String> {
        let (resp, payload) = self.roundtrip(
            FrameEnvelope {
                op: "FETCH".to_string(),
                space_id: Some(self.space_id.clone()),
                object_id: Some(object_id_hex.to_string()),
                ..Default::default()
            },
            &[],
        )?;
        if resp.ok != Some(true) {
            return Err(resp.error.unwrap_or_else(|| "fetch_failed".to_string()));
        }
        if payload.len() > limit {
            return Err("对端对象超过大小限制".to_string());
        }
        Ok(payload)
    }
}
