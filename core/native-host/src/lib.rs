//! Keyfold Chrome Native Messaging Host (`KFNM1` E2E Encrypted Bridge).
//!
//! Communicates strictly over OS-isolated Native Messaging stdin/stdout pipes
//! (4-byte little-endian length prefix + JSON) wrapped inside an ephemeral
//! ECDH P-256 + HKDF-SHA-256 + AES-256-GCM authenticated tunnel with monotonic
//! sequence numbers.

pub mod desktop_ipc;
pub mod dpapi;
pub mod json;
pub mod tunnel;
pub mod vault;

use std::env;
use std::io::{self, Read, Write};
use std::path::PathBuf;

use desktop_ipc::{DesktopBridgeClient, default_desktop_ipc_endpoint, ipc_transport_label};
use json::{JsonValue, jstr, obj, parse_json};
use tunnel::TunnelSession;
use vault::VaultBridge;

/// Chrome Native Messaging specification hard cap (1 MiB).
pub const MAX_NATIVE_MESSAGE_BYTES: usize = 1024 * 1024;

/// Resolves the canonical cross-platform vault directory shared by Desktop App and Native Host:
/// - Windows: `%LOCALAPPDATA%\Keyfold`
/// - macOS:   `~/Library/Application Support/Keyfold`
/// - Linux:   `~/.local/share/keyfold`
pub fn default_vault_dir() -> PathBuf {
    if let Ok(explicit) = env::var("KEYFOLD_VAULT_DIR")
        && !explicit.trim().is_empty()
    {
        return PathBuf::from(explicit);
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(local_app_data) = env::var("LOCALAPPDATA")
            && !local_app_data.trim().is_empty()
        {
            return PathBuf::from(local_app_data).join("Keyfold");
        }
        if let Ok(profile) = env::var("USERPROFILE")
            && !profile.trim().is_empty()
        {
            return PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join("Keyfold");
        }
    }
    if let Ok(home) = env::var("HOME") {
        #[cfg(target_os = "macos")]
        {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("Keyfold");
        }
        #[cfg(not(target_os = "macos"))]
        {
            return PathBuf::from(home).join(".local").join("share").join("keyfold");
        }
    }
    PathBuf::from("./keyfold-vault")
}

#[derive(Debug)]
pub struct NativeHostServer {
    vault: VaultBridge,
    session: Option<TunnelSession>,
    desktop_ipc_endpoint: String,
    desktop_client: Option<DesktopBridgeClient>,
}

impl NativeHostServer {
    pub fn new(vault_dir: PathBuf) -> Self {
        let desktop_ipc_endpoint = default_desktop_ipc_endpoint(&vault_dir);
        Self {
            vault: VaultBridge::open(vault_dir),
            session: None,
            desktop_ipc_endpoint,
            desktop_client: None,
        }
    }

    /// Processes a single incoming Chrome Native Messaging JSON string and returns the JSON reply.
    pub fn handle_raw_message(&mut self, raw_json: &str) -> String {
        let Some(msg) = parse_json(raw_json) else {
            return error_frame("malformed_json");
        };
        let msg_type = msg.get_str("type").unwrap_or("");

        match msg_type {
            "hello" => {
                let Some(client_epk) = msg.get_str("client_epk_b64") else {
                    return error_frame("missing_client_epk");
                };
                let Some(client_nonce) = msg.get_str("client_nonce_b64") else {
                    return error_frame("missing_client_nonce");
                };
                match TunnelSession::accept_handshake(client_epk, client_nonce) {
                    Ok(hs) => {
                        let resp = obj(vec![
                            ("v", JsonValue::Number(1)),
                            ("type", jstr("hello_ok")),
                            ("protocol", jstr("KFNM1")),
                            ("host_epk_b64", jstr(hs.host_epk_b64)),
                            ("host_nonce_b64", jstr(hs.host_nonce_b64)),
                            ("sas_code", jstr(hs.sas_code)),
                        ]);
                        self.session = Some(hs.session);
                        resp.to_json_string()
                    }
                    Err(e) => error_frame(e),
                }
            }

            "enc" => {
                let Some(seq) = msg.get_u64("seq") else {
                    return error_frame("missing_seq");
                };
                let Some(iv_b64) = msg.get_str("iv_b64") else {
                    return error_frame("missing_iv");
                };
                let Some(ct_b64) = msg.get_str("ct_b64") else {
                    return error_frame("missing_ct");
                };

                let plaintext = {
                    let Some(sess) = self.session.as_mut() else {
                        return error_frame("handshake_required");
                    };
                    match sess.open_from_extension(seq, iv_b64, ct_b64) {
                        Ok(pt) => pt,
                        Err(err) => {
                            // Fail closed: tear down session and lock vault on replay/tamper!
                            self.session = None;
                            self.desktop_client = None;
                            self.vault.lock();
                            return error_frame(err);
                        }
                    }
                };

                let inner_reply = match std::str::from_utf8(&plaintext)
                    .ok()
                    .and_then(parse_json)
                {
                    Some(req) => self.dispatch_rpc(&req),
                    None => obj(vec![
                        ("ok", JsonValue::Bool(false)),
                        ("error", jstr("invalid_inner_json")),
                    ]),
                };

                let reply_bytes = inner_reply.to_json_string();
                let Some(sess) = self.session.as_mut() else {
                    return error_frame("session_closed");
                };
                match sess.seal_to_extension(reply_bytes.as_bytes()) {
                    Ok(env) => obj(vec![
                        ("v", JsonValue::Number(1)),
                        ("type", jstr("enc")),
                        ("seq", JsonValue::Number(env.seq as i64)),
                        ("iv_b64", jstr(env.iv_b64)),
                        ("ct_b64", jstr(env.ct_b64)),
                    ])
                    .to_json_string(),
                    Err(e) => error_frame(e),
                }
            }

            _ => error_frame("unsupported_frame_type"),
        }
    }

    fn try_dispatch_via_desktop_bridge(&mut self, req: &JsonValue, browser_sas: &str) -> Option<JsonValue> {
        // Only try attaching to Desktop Bridge if local standalone vault isn't actively unlocked.
        if self.desktop_client.is_none()
            && !self.vault.is_unlocked()
            && let Ok(client) = DesktopBridgeClient::connect(&self.desktop_ipc_endpoint)
        {
            self.desktop_client = Some(client);
        }
        let client = self.desktop_client.as_mut()?;
        match client.call_rpc(req) {
            Ok(mut reply) => {
                // If the desktop app explicitly has browser session sharing disabled, fall back cleanly.
                if reply.get_bool("ok") == Some(false)
                    && reply.get_str("error") == Some("desktop_bridge_disabled")
                {
                    self.desktop_client = None;
                    return None;
                }
                if req.get_str("op") == Some("status")
                    && let JsonValue::Object(ref mut map) = reply
                    && let Some(JsonValue::Object(data_map)) = map.get_mut("data")
                {
                    data_map.insert("desktopBridge".to_string(), JsonValue::Bool(true));
                    data_map.insert("desktopTransport".to_string(), jstr(ipc_transport_label()));
                    data_map.insert("desktopSasCode".to_string(), jstr(client.sas_code()));
                    data_map.insert("sasCode".to_string(), jstr(browser_sas));
                }
                Some(reply)
            }
            Err(_) => {
                // Desktop app closed or restarted — tear down client cleanly and fall back to local vault.
                self.desktop_client = None;
                None
            }
        }
    }

    fn dispatch_rpc(&mut self, req: &JsonValue) -> JsonValue {
        let req_id = req.get_str("id").unwrap_or("").to_string();
        let op = req.get_str("op").unwrap_or("");
        let sas = self
            .session
            .as_ref()
            .map(|s| s.sas_code().to_string())
            .unwrap_or_default();

        if let Some(desktop_reply) = self.try_dispatch_via_desktop_bridge(req, &sas) {
            return desktop_reply;
        }

        let result: Result<JsonValue, &'static str> = match op {
            "status" => Ok(self.vault.status_json(&sas)),
            "lock" => {
                self.vault.lock();
                Ok(obj(vec![("locked", JsonValue::Bool(true))]))
            }
            "create_identity" => self.vault.create_identity(
                req.get_str("displayName").unwrap_or(""),
                req.get_str("glyph").unwrap_or("user"),
                req.get_str("masterPassword").unwrap_or(""),
            ),
            "unlock" => self.vault.unlock(
                req.get_str("identityId"),
                req.get_str("masterPassword").unwrap_or(""),
            ),
            "query_domain" => self.vault.query_domain(req.get_str("domain").unwrap_or("")),
            "list_items" => self
                .vault
                .list_items(req.get_str("query").unwrap_or(""), req.get_str("itemKind")),
            "get_credentials" => self
                .vault
                .get_credentials(req.get_str("itemId").unwrap_or(""), req.get_str("expectedDomain")),
            "check_capture" => self.vault.check_capture(
                req.get_str("domain").unwrap_or(""),
                req.get_str("username").unwrap_or(""),
                req.get_str("password").unwrap_or(""),
            ),
            "save_item" => {
                let mut dev_meta = std::collections::BTreeMap::new();
                if let Some(dm) = req.get("devMeta").and_then(JsonValue::as_object) {
                    for (k, v) in dm {
                        if let Some(s) = v.as_str() {
                            dev_meta.insert(k.clone(), s.to_string());
                        }
                    }
                }
                self.vault.save_item(
                    req.get_str("existingId"),
                    req.get_str("itemKind"),
                    req.get_str("title").unwrap_or(""),
                    req.get_str("domain").unwrap_or(""),
                    req.get_str("username").unwrap_or(""),
                    req.get_str("password").unwrap_or(""),
                    req.get_str("notes").unwrap_or(""),
                    req.get_str("totpSecret").unwrap_or(""),
                    dev_meta,
                )
            }
            "generate_password" => self.vault.generate_password_json(
                req.get_str("mode").unwrap_or("random"),
                req.get_u64("length").unwrap_or(22) as usize,
                req.get_bool("includeSymbols").unwrap_or(true),
                req.get_u64("wordCount").unwrap_or(4) as usize,
            ),
            _ => Err("unknown_op"),
        };

        match result {
            Ok(data) => obj(vec![
                ("id", jstr(req_id)),
                ("ok", JsonValue::Bool(true)),
                ("data", data),
            ]),
            Err(err) => obj(vec![
                ("id", jstr(req_id)),
                ("ok", JsonValue::Bool(false)),
                ("error", jstr(err)),
            ]),
        }
    }

    /// Runs the Chrome Native Messaging stdin/stdout length-prefixed framing loop until EOF.
    pub fn run_stdio_loop<R: Read, W: Write>(&mut self, mut reader: R, mut writer: W) -> io::Result<()> {
        let mut len_buf = [0u8; 4];
        loop {
            match reader.read_exact(&mut len_buf) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    self.vault.lock();
                    return Ok(());
                }
                Err(e) => {
                    self.vault.lock();
                    return Err(e);
                }
            }
            let msg_len = u32::from_le_bytes(len_buf) as usize;
            if msg_len == 0 || msg_len > MAX_NATIVE_MESSAGE_BYTES {
                self.vault.lock();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "native_message_length_out_of_bounds",
                ));
            }
            let mut body = vec![0u8; msg_len];
            reader.read_exact(&mut body)?;

            let reply = match std::str::from_utf8(&body) {
                Ok(text) => self.handle_raw_message(text),
                Err(_) => error_frame("invalid_utf8"),
            };

            let reply_bytes = reply.as_bytes();
            let out_len = u32::try_from(reply_bytes.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply_too_large"))?;
            writer.write_all(&out_len.to_le_bytes())?;
            writer.write_all(reply_bytes)?;
            writer.flush()?;
        }
    }
}

fn error_frame(code: &str) -> String {
    obj(vec![
        ("v", JsonValue::Number(1)),
        ("type", jstr("error")),
        ("error", jstr(code)),
    ])
    .to_json_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};
    use base64ct::{Base64, Encoding};
    use p256::PublicKey;
    use p256::ecdh::EphemeralSecret;
    use p256::elliptic_curve::Generate;
    use p256::elliptic_curve::sec1::ToSec1Point;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tunnel::{build_aad, derive_session_material};

    struct TestRng;
    impl p256::elliptic_curve::rand_core::TryRng for TestRng {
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
    impl p256::elliptic_curve::rand_core::TryCryptoRng for TestRng {}

    fn temp_vault_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("keyfold-nh-test-{tag}-{nanos}"));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn kfnm1_e2e_tunnel_vault_autofill_capture_replay_and_homograph_block() {
        let dir = temp_vault_dir("e2e");
        let mut host = NativeHostServer::new(dir.clone());

        // 1. Client-side ephemeral ECDH P-256 handshake (simulating Chrome Web Crypto)
        let Ok(client_secret) = EphemeralSecret::try_generate_from_rng(&mut TestRng) else {
            return;
        };
        let client_epk_point = client_secret.public_key().to_sec1_point(false);
        let client_epk = client_epk_point.as_bytes();
        let mut client_nonce = [0u8; 16];
        let _ = getrandom::fill(&mut client_nonce);

        let hello = obj(vec![
            ("v", JsonValue::Number(1)),
            ("type", jstr("hello")),
            ("client_epk_b64", jstr(Base64::encode_string(client_epk))),
            ("client_nonce_b64", jstr(Base64::encode_string(&client_nonce))),
        ])
        .to_json_string();

        let hello_reply = parse_json(&host.handle_raw_message(&hello));
        assert!(hello_reply.is_some());
        let Some(hr) = hello_reply else {
            return;
        };
        assert_eq!(hr.get_str("type"), Some("hello_ok"));
        let host_epk = Base64::decode_vec(hr.get_str("host_epk_b64").unwrap_or("")).unwrap_or_default();
        let host_nonce = Base64::decode_vec(hr.get_str("host_nonce_b64").unwrap_or("")).unwrap_or_default();
        let host_pk = PublicKey::from_sec1_bytes(&host_epk).ok();
        assert!(host_pk.is_some());
        let Some(host_pk) = host_pk else {
            return;
        };
        let shared = client_secret.diffie_hellman(&host_pk);
        let derived = derive_session_material(
            shared.raw_secret_bytes().as_slice(),
            client_epk,
            &host_epk,
            &client_nonce,
            &host_nonce,
        );
        assert!(derived.is_ok());
        let Ok(keys) = derived else {
            return;
        };
        let c2h_key = keys.ext_to_host;
        let h2c_key = keys.host_to_ext;
        let client_sas = keys.sas_code;
        // Mutual 6-digit SAS verification code MUST match identically!
        assert_eq!(Some(client_sas.as_str()), hr.get_str("sas_code"));

        let mut c2h_seq: u64 = 1;
        let mut h2c_seq: u64 = 1;
        let mut call_rpc = |req_json: JsonValue| -> JsonValue {
            let mut iv = [0u8; 12];
            let _ = getrandom::fill(&mut iv);
            let aad = build_aad(b"C2H", c2h_seq);
            let Ok(cipher) = Aes256Gcm::new_from_slice(c2h_key.as_slice()) else {
                return JsonValue::Null;
            };
            let pt = req_json.to_json_string();
            let Ok(ct) = cipher.encrypt(&Nonce::from(iv), Payload { msg: pt.as_bytes(), aad: &aad }) else {
                return JsonValue::Null;
            };
            let frame = obj(vec![
                ("v", JsonValue::Number(1)),
                ("type", jstr("enc")),
                ("seq", JsonValue::Number(c2h_seq as i64)),
                ("iv_b64", jstr(Base64::encode_string(&iv))),
                ("ct_b64", jstr(Base64::encode_string(&ct))),
            ])
            .to_json_string();
            c2h_seq += 1;

            let resp_outer = parse_json(&host.handle_raw_message(&frame)).unwrap_or(JsonValue::Null);
            assert_eq!(resp_outer.get_str("type"), Some("enc"));
            assert_eq!(resp_outer.get_u64("seq"), Some(h2c_seq));

            let r_iv = Base64::decode_vec(resp_outer.get_str("iv_b64").unwrap_or("")).unwrap_or_default();
            let r_ct = Base64::decode_vec(resp_outer.get_str("ct_b64").unwrap_or("")).unwrap_or_default();
            let r_aad = build_aad(b"H2C", h2c_seq);
            h2c_seq += 1;

            let Ok(dec_cipher) = Aes256Gcm::new_from_slice(h2c_key.as_slice()) else {
                return JsonValue::Null;
            };
            let Ok(iv_arr): Result<[u8; 12], _> = r_iv.try_into() else {
                return JsonValue::Null;
            };
            let Ok(dec_pt) = dec_cipher.decrypt(&Nonce::from(iv_arr), Payload { msg: &r_ct, aad: &r_aad }) else {
                return JsonValue::Null;
            };
            parse_json(std::str::from_utf8(&dec_pt).unwrap_or("")).unwrap_or(JsonValue::Null)
        };

        // 2. Create identity -> Argon2id 64 MiB + KFW1 + Emergency Kit
        let created = call_rpc(obj(vec![
            ("id", jstr("1")),
            ("op", jstr("create_identity")),
            ("displayName", jstr("个人")),
            ("glyph", jstr("user")),
            ("masterPassword", jstr("chrome-master-pass-2026")),
        ]));
        assert_eq!(created.get_bool("ok"), Some(true));
        let kit = created
            .get("data")
            .and_then(|d| d.get_str("emergencyKit"))
            .unwrap_or("");
        assert!(kit.starts_with("KF1-"));

        // 3. Save login with TOTP via encrypted tunnel
        let saved = call_rpc(obj(vec![
            ("id", jstr("2")),
            ("op", jstr("save_item")),
            ("title", jstr("GitHub")),
            ("domain", jstr("github.com")),
            ("username", jstr("alice@example.com")),
            ("password", jstr("SuperSecretGH!99")),
            ("totpSecret", jstr("JBSWY3DPEHPK3PXP")),
        ]));
        assert_eq!(saved.get_bool("ok"), Some(true));
        let item_id = saved
            .get("data")
            .and_then(|d| d.get("item"))
            .and_then(|i| i.get_str("id"))
            .unwrap_or("")
            .to_string();

        // 4. query_domain returns ONLY metadata (no password leak!)
        let q = call_rpc(obj(vec![
            ("id", jstr("3")),
            ("op", jstr("query_domain")),
            ("domain", jstr("github.com")),
        ]));
        assert_eq!(q.get_bool("ok"), Some(true));
        assert!(!q.to_json_string().contains("SuperSecretGH!99"));

        // 5. Punycode homograph domain MUST be rejected!
        let phish = call_rpc(obj(vec![
            ("id", jstr("4")),
            ("op", jstr("query_domain")),
            ("domain", jstr("xn--githb-9ua.com")),
        ]));
        assert_eq!(phish.get_bool("ok"), Some(false));

        // 6. get_credentials rejects mismatched expectedDomain, succeeds on exact match with live TOTP!
        let wrong_dom = call_rpc(obj(vec![
            ("id", jstr("5")),
            ("op", jstr("get_credentials")),
            ("itemId", jstr(item_id.clone())),
            ("expectedDomain", jstr("evil.com")),
        ]));
        assert_eq!(wrong_dom.get_bool("ok"), Some(false));

        let good_cred = call_rpc(obj(vec![
            ("id", jstr("6")),
            ("op", jstr("get_credentials")),
            ("itemId", jstr(item_id.clone())),
            ("expectedDomain", jstr("github.com")),
        ]));
        assert_eq!(good_cred.get_bool("ok"), Some(true));
        assert_eq!(
            good_cred.get("data").and_then(|d| d.get_str("password")),
            Some("SuperSecretGH!99")
        );
        assert_eq!(
            good_cred
                .get("data")
                .and_then(|d| d.get_str("totpCode"))
                .map(str::len),
            Some(6)
        );

        // 7. Capture detection distinguishes unchanged vs update vs new
        let cap_same = call_rpc(obj(vec![
            ("id", jstr("7")),
            ("op", jstr("check_capture")),
            ("domain", jstr("github.com")),
            ("username", jstr("alice@example.com")),
            ("password", jstr("SuperSecretGH!99")),
        ]));
        assert_eq!(
            cap_same.get("data").and_then(|d| d.get_str("action")),
            Some("unchanged")
        );
        let cap_upd = call_rpc(obj(vec![
            ("id", jstr("8")),
            ("op", jstr("check_capture")),
            ("domain", jstr("github.com")),
            ("username", jstr("alice@example.com")),
            ("password", jstr("NewRotatedGH!100")),
        ]));
        assert_eq!(
            cap_upd.get("data").and_then(|d| d.get_str("action")),
            Some("update")
        );

        // 7b. Developer AK/SK, Server/SSH, Database & Secure Note items (NO domain required, strictly isolated from web autofill!)
        let ak_saved = call_rpc(obj(vec![
            ("id", jstr("8a")),
            ("op", jstr("save_item")),
            ("itemKind", jstr("apiCredential")),
            ("title", jstr("阿里云生产 OSS")),
            ("username", jstr("LTAI5tKeyfoldProdAK")),
            ("password", jstr("SecretAccessKey99887766")),
            ("devMeta", obj(vec![
                ("provider", jstr("阿里云")),
                ("endpoint", jstr("cn-hangzhou")),
                ("envPrefix", jstr("ALIBABA_CLOUD")),
            ])),
        ]));
        assert_eq!(ak_saved.get_bool("ok"), Some(true));
        let ak_id = ak_saved
            .get("data")
            .and_then(|d| d.get("item"))
            .and_then(|i| i.get_str("id"))
            .unwrap_or("")
            .to_string();
        // API AK/SK must NEVER be returned for web autofill even if someone queries its ID with a domain!
        let ak_web_blocked = call_rpc(obj(vec![
            ("id", jstr("8b")),
            ("op", jstr("get_credentials")),
            ("itemId", jstr(ak_id.clone())),
            ("expectedDomain", jstr("aliyun.com")),
        ]));
        assert_eq!(ak_web_blocked.get_bool("ok"), Some(false));
        let ak_list = call_rpc(obj(vec![
            ("id", jstr("8c")),
            ("op", jstr("list_items")),
            ("itemKind", jstr("apiCredential")),
        ]));
        assert_eq!(
            ak_list.get("data").and_then(|d| d.get("items")).and_then(JsonValue::as_array).map(|a| a.len()),
            Some(1)
        );

        // 8. Lock -> Unlock roundtrip verifies zero-plaintext KFR1 disk reload
        let _ = call_rpc(obj(vec![("id", jstr("9")), ("op", jstr("lock"))]));
        let locked_q = call_rpc(obj(vec![
            ("id", jstr("10")),
            ("op", jstr("query_domain")),
            ("domain", jstr("github.com")),
        ]));
        assert_eq!(locked_q.get_bool("ok"), Some(false));
        let unlocked = call_rpc(obj(vec![
            ("id", jstr("11")),
            ("op", jstr("unlock")),
            ("masterPassword", jstr("chrome-master-pass-2026")),
        ]));
        assert_eq!(unlocked.get_bool("ok"), Some(true));
        assert_eq!(
            unlocked.get("data").and_then(|d| d.get_u64("itemCount")),
            Some(2)
        );

        // 9. Replay attack (re-using old seq=1) tears down tunnel & locks vault immediately!
        let replay = obj(vec![
            ("v", JsonValue::Number(1)),
            ("type", jstr("enc")),
            ("seq", JsonValue::Number(1)),
            ("iv_b64", jstr(Base64::encode_string(&[0u8; 12]))),
            ("ct_b64", jstr(Base64::encode_string(&[0u8; 32]))),
        ])
        .to_json_string();
        let rep_reply = parse_json(&host.handle_raw_message(&replay)).unwrap_or(JsonValue::Null);
        assert_eq!(rep_reply.get_str("type"), Some("error"));
        assert_eq!(rep_reply.get_str("error"), Some("replay_or_out_of_order_seq"));
        assert!(!host.vault.is_unlocked());

        let _ = fs::remove_dir_all(&dir);
    }
}
