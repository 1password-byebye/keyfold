//! End-to-end integration test suite for Keyfold for Windows:
//! 1. Multi-identity isolation, 5 credential kinds, 8 custom field types, zero-plaintext disk scan, autofill isolation
//! 2. Real TCP KFS1 LAN direct sync, X-Wing HPKE face-to-face pairing, concurrent conflict & 2-parent merge
//! 3. Honest Synology Hub status, MissingParent history gap protection & offline 14-group Emergency Kit recovery
//! 4. Hardened Desktop UI server (Host guard, single-use bootstrap token, HttpOnly cookie, CSRF header, CSP, API roundtrip)
//! 5. Real LIVE Chrome Native Host (`keyfold-native-host`) <-> Keyfold Windows Desktop `KFNM1` Encrypted Pipe Bridge!

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use base64ct::{Base64, Encoding};
use keyfold_crypto::{
    DeviceId, KeyGeneration, RecordHeader, RecordKind, RecordParents, RevisionId, SealedRecord,
    SecretKey, VaultId, WrappedRootKey, fill_random,
};
use keyfold_native_host::NativeHostServer;
use keyfold_native_host::tunnel::PendingClientHandshake;
use keyfold_windows::chrome_bridge::start_chrome_bridge_server;
use keyfold_windows::desktop_server::start_desktop_ui_server;
use keyfold_windows::models::{
    DevCredentialMeta, ExtraField, ExtraFieldType, FieldSection, HonestSyncState, IdentityGlyph,
    SyncChannelKind, VaultColor, VaultDeleteStrategy, VaultIcon, VaultItemKind, bytes_to_hex,
};
use keyfold_windows::platform_win::{build_native_host_manifest, is_valid_chrome_extension_id};
use keyfold_windows::sync::{CiphertextTransport, ObjectPage, VerifiedSealedObject};
use keyfold_windows::synology::{SynologyNetworkSafety, evaluate_network_safety};
use keyfold_windows::vault::{SaveItemInput, VaultController};
use serde_json::{Value, json};
use uuid::Uuid;

struct TempVaultDir(PathBuf);

impl TempVaultDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempVaultDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn walk_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                walk_files(&p, out);
            } else {
                out.push(p);
            }
        }
    }
}

struct SimpleHttpResp {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

fn http_request(
    port: u16,
    method: &str,
    target: &str,
    host_override: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> SimpleHttpResp {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(10))).unwrap();

    let host_hdr = host_override
        .map(String::from)
        .unwrap_or_else(|| format!("127.0.0.1:{port}"));
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!(
        "{method} {target} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body_bytes.len()
    );
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body_bytes).unwrap();
    stream.flush().unwrap();

    let mut resp_bytes = Vec::new();
    stream.read_to_end(&mut resp_bytes).unwrap();
    let sep = resp_bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&resp_bytes[..sep]).unwrap();
    let body_str = String::from_utf8_lossy(&resp_bytes[sep + 4..]).to_string();

    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line.split_whitespace().nth(1).unwrap().parse().unwrap();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    SimpleHttpResp {
        status,
        headers,
        body: body_str,
    }
}

#[test]
fn test_multi_identity_5_kinds_8_fields_zero_plaintext_and_autofill_isolation() {
    let dir = TempVaultDir::new("kf-win-core");
    let vc = VaultController::open(dir.path().to_path_buf(), Some("Surface Pro 11".into()), None)
        .unwrap();

    let p1 = vc
        .create_identity("个人", IdentityGlyph::User, "win-master-pw-1!")
        .unwrap();
    assert!(p1.emergency_kit_string.starts_with("KF1-"));
    assert_eq!(p1.emergency_kit_groups.len(), 14);

    // 1. Standard web login with all 8 custom field types
    let all_eight = vec![
        ExtraField { id: Uuid::new_v4().to_string(), field_type: ExtraFieldType::Question, label: "出生地".into(), value: "Hangzhou".into(), region: "".into(), postal: "".into() },
        ExtraField { id: Uuid::new_v4().to_string(), field_type: ExtraFieldType::Password, label: "恢复口令".into(), value: "Recovery#Win88".into(), region: "".into(), postal: "".into() },
        ExtraField { id: Uuid::new_v4().to_string(), field_type: ExtraFieldType::Otp, label: "2FA".into(), value: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(), region: "".into(), postal: "".into() },
        ExtraField { id: Uuid::new_v4().to_string(), field_type: ExtraFieldType::Text, label: "工号".into(), value: "KF-WIN-01".into(), region: "".into(), postal: "".into() },
        ExtraField { id: Uuid::new_v4().to_string(), field_type: ExtraFieldType::Url, label: "管理后台".into(), value: "https://admin.aliyun.com".into(), region: "".into(), postal: "".into() },
        ExtraField { id: Uuid::new_v4().to_string(), field_type: ExtraFieldType::Email, label: "备用邮箱".into(), value: "backup@example.com".into(), region: "".into(), postal: "".into() },
        ExtraField { id: Uuid::new_v4().to_string(), field_type: ExtraFieldType::Tel, label: "绑定手机".into(), value: "+86 13800138000".into(), region: "".into(), postal: "".into() },
        ExtraField { id: Uuid::new_v4().to_string(), field_type: ExtraFieldType::Address, label: "账单地址".into(), value: "西湖大道 1 号".into(), region: "杭州".into(), postal: "310000".into() },
    ];
    let login = vc
        .save_item(SaveItemInput {
            vault_id: None,
            existing_id: None,
            item_kind: VaultItemKind::Login,
            title: "Aliyun Console".into(),
            domain: "aliyun.com".into(),
            domains: None,
            username: "admin@company.dev".into(),
            password: "ConsoleSecret#Win1".into(),
            totp_secret: String::new(),
            notes: "ConsoleNoteSecret99".into(),
            dev_meta: DevCredentialMeta::default(),
            sections: Some(vec![FieldSection {
                id: Uuid::new_v4().to_string(),
                name: "全部 8 类扩展字段".into(),
                fields: all_eight,
            }]),
        })
        .unwrap();

    // 2. API Credential (AK/SK) with console domain set — MUST NEVER appear in accounts_for_domain!
    let ak = vc
        .save_item(SaveItemInput {
            vault_id: None,
            existing_id: None,
            item_kind: VaultItemKind::ApiCredential,
            title: "阿里云生产 OSS".into(),
            domain: "aliyun.com".into(),
            domains: None,
            username: "LTAI5tWinProdAK001".into(),
            password: "WinSuperSecretSK998877".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta {
                provider: "Aliyun OSS".into(),
                endpoint: "cn-hangzhou".into(),
                env_prefix: "OSS".into(),
                scope: "oss:PutObject".into(),
                ..Default::default()
            },
            sections: None,
        })
        .unwrap();

    // 3. Server / SSH with PEM key
    let ssh_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nWIN_TEST_SSH_PEM_SECRET_BODY\n-----END OPENSSH PRIVATE KEY-----";
    let srv = vc
        .save_item(SaveItemInput {
            vault_id: None,
            existing_id: None,
            item_kind: VaultItemKind::Server,
            title: "生产节点-01".into(),
            domain: String::new(),
            domains: None,
            username: "deploy".into(),
            password: String::new(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta {
                host: "10.24.0.15".into(),
                port: "2222".into(),
                jump_host: "bastion.internal".into(),
                ssh_private_key: ssh_pem.into(),
                ..Default::default()
            },
            sections: None,
        })
        .unwrap();

    // 4. Database
    let db = vc
        .save_item(SaveItemInput {
            vault_id: None,
            existing_id: None,
            item_kind: VaultItemKind::Database,
            title: "订单主库 PG".into(),
            domain: String::new(),
            domains: None,
            username: "orders_rw".into(),
            password: "WinPgSecret#88".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta {
                db_engine: "PostgreSQL".into(),
                host: "pg-prod.internal".into(),
                port: "5432".into(),
                database_name: "orders_prod".into(),
                ssl_mode: "require".into(),
                ..Default::default()
            },
            sections: None,
        })
        .unwrap();

    // 5. Secure Note (.env)
    let note = vc
        .save_item(SaveItemInput {
            vault_id: None,
            existing_id: None,
            item_kind: VaultItemKind::SecureNote,
            title: "支付网关 .env".into(),
            domain: String::new(),
            domains: None,
            username: "prod-env".into(),
            password: String::new(),
            totp_secret: String::new(),
            notes: "STRIPE_WEBHOOK_SECRET=whsec_win_secret_123".into(),
            dev_meta: DevCredentialMeta {
                note_format: "env".into(),
                ..Default::default()
            },
            sections: None,
        })
        .unwrap();

    // Strict Web-Autofill Isolation
    let aliyun_autofill = vc.accounts_for_domain("aliyun.com");
    assert_eq!(aliyun_autofill.len(), 1);
    assert_eq!(aliyun_autofill[0].id, login.id);
    assert_eq!(aliyun_autofill[0].item_kind, VaultItemKind::Login);

    // Quick-copy developer snippets
    assert!(
        ak.quick_copy_snippet()
            .unwrap()
            .value
            .contains("export OSS_SECRET_ACCESS_KEY='WinSuperSecretSK998877'")
    );
    assert_eq!(
        srv.quick_copy_snippet().unwrap().value,
        "ssh -J bastion.internal deploy@10.24.0.15 -p 2222"
    );
    assert_eq!(
        db.quick_copy_snippet().unwrap().value,
        "postgresql://orders_rw:WinPgSecret#88@pg-prod.internal:5432/orders_prod?sslmode=require"
    );
    assert_eq!(
        note.quick_copy_snippet().unwrap().value,
        "STRIPE_WEBHOOK_SECRET=whsec_win_secret_123"
    );

    // Create second isolated identity & verify strict wipe on switch
    let _p2 = vc
        .create_identity("工作", IdentityGlyph::Work, "win-work-pw-2!")
        .unwrap();
    assert_eq!(vc.snapshot().unwrap().items.len(), 0);

    vc.switch_identity(&p1.profile.id).unwrap();
    assert!(!vc.snapshot().unwrap().is_unlocked);
    assert!(vc.unlock_selected_identity(None, "wrong-pw").is_err());
    vc.unlock_selected_identity(None, "win-master-pw-1!").unwrap();
    assert_eq!(vc.snapshot().unwrap().items.len(), 5);

    // Master Password rotation (zero re-encryption of items)
    vc.change_master_password("win-master-pw-1!", "win-rotated-pw-9!")
        .unwrap();
    vc.lock_current_session();
    assert!(vc.unlock_selected_identity(None, "win-master-pw-1!").is_err());
    vc.unlock_selected_identity(None, "win-rotated-pw-9!").unwrap();
    let reloaded_srv = vc
        .snapshot()
        .unwrap()
        .items
        .into_iter()
        .find(|i| i.id == srv.id)
        .unwrap();
    assert_eq!(reloaded_srv.dev_meta.ssh_private_key, ssh_pem);

    // Zero plaintext disk scan across ALL persisted files!
    let forbidden = [
        "ConsoleSecret#Win1",
        "Recovery#Win88",
        "ConsoleNoteSecret99",
        "LTAI5tWinProdAK001",
        "WinSuperSecretSK998877",
        "WIN_TEST_SSH_PEM_SECRET_BODY",
        "WinPgSecret#88",
        "whsec_win_secret_123",
    ];
    let mut files = Vec::new();
    walk_files(dir.path(), &mut files);
    for f in files {
        let raw = fs::read(&f).unwrap();
        let text = String::from_utf8_lossy(&raw);
        for needle in forbidden {
            assert!(!text.contains(needle), "Plaintext '{needle}' leaked in {:?}", f);
        }
    }
}

#[test]
fn test_only_identifying_fields_are_required_when_saving_items() {
    let dir = TempVaultDir::new("kf-win-optional");
    let vc = VaultController::open(dir.path().to_path_buf(), Some("Surface Pro 11".into()), None)
        .unwrap();
    vc.create_identity("可选字段", IdentityGlyph::User, "win-master-pw-1!")
        .unwrap();
    let save = |kind: VaultItemKind, title: &str, domain: &str, user: &str, pw: &str, host: &str| {
        vc.save_item(SaveItemInput {
            vault_id: None,
            existing_id: None,
            item_kind: kind,
            title: title.into(),
            domain: domain.into(),
            domains: None,
            username: user.into(),
            password: pw.into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta {
                host: host.into(),
                ..Default::default()
            },
            sections: None,
        })
    };

    // A login needs neither a username nor a password: a name, or just a domain, is enough.
    let unnamed = save(VaultItemKind::Login, "", "github.com", "", "", "").unwrap();
    assert!(!unnamed.title.is_empty());
    assert!(unnamed.username.is_empty() && unnamed.password.is_empty());
    assert_eq!(unnamed.subtitle_text(), "github.com");

    // Username-less accounts on one platform never count as duplicates of each other…
    let second = save(VaultItemKind::Login, "GitHub", "github.com", "", "", "").unwrap();
    assert_ne!(unnamed.id, second.id);
    save(VaultItemKind::Login, "GitHub", "github.com", "dev", "", "").unwrap();
    assert_eq!(vc.accounts_for_domain("github.com").len(), 3);
    // …while a repeated, non-empty username still does.
    assert!(save(VaultItemKind::Login, "GitHub", "github.com", "dev", "x", "").is_err());

    // What identifies a record stays required.
    assert!(save(VaultItemKind::Login, " ", "", "dev", "pw", "").is_err());
    assert!(save(VaultItemKind::Server, "Bastion", "", "root", "pw", "").is_err());
    assert!(save(VaultItemKind::Database, "Orders", "", "rw", "pw", "").is_err());
    assert!(save(VaultItemKind::SecureNote, "Empty note", "", "", "", "").is_err());
    save(VaultItemKind::ApiCredential, "Token later", "", "", "", "").unwrap();
    save(VaultItemKind::Server, "Bastion", "", "", "", "10.0.0.8").unwrap();
}

#[test]
fn test_real_tcp_kfs1_lan_sync_xwing_pairing_conflict_and_two_parent_merge() {
    let dir_a = TempVaultDir::new("kf-win-peer-a");
    let dir_b = TempVaultDir::new("kf-win-peer-b");
    let dev_a =
        VaultController::open(dir_a.path().to_path_buf(), Some("Windows Desktop".into()), None)
            .unwrap();
    let dev_b =
        VaultController::open(dir_b.path().to_path_buf(), Some("MacBook Pro".into()), None)
            .unwrap();

    let master_pw = "xwing-lan-master-2026!";
    dev_a.create_identity("个人", IdentityGlyph::User, master_pw).unwrap();
    let initial = dev_a
        .save_item(SaveItemInput {
            vault_id: None,
            existing_id: None,
            item_kind: VaultItemKind::Login,
            title: "Cloudflare".into(),
            domain: "cloudflare.com".into(),
            domains: None,
            username: "ops@example.com".into(),
            password: "v1-initial-password".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();

    // 1. Real TCP X-Wing HPKE Face-to-Face Pairing (protocolVersion=2 + 8-digit code)
    let (port_b, _offer_b, receiver_fp, code_b) = dev_b.start_receiving_pairing(0).unwrap();
    let (fetched_offer, sender_fp) = dev_a.fetch_peer_pairing_offer("127.0.0.1", port_b).unwrap();
    assert_eq!(receiver_fp, sender_fp);

    let peer_name = dev_a
        .complete_xwing_pairing_as_sender(&fetched_offer, &code_b, "127.0.0.1", port_b)
        .unwrap();
    assert_eq!(peer_name, "MacBook Pro");

    // Device B received DPAPI Secret Key + KFW1, remains locked until Master Password is entered!
    assert!(!dev_b.snapshot().unwrap().is_unlocked);
    dev_b.unlock_selected_identity(None, master_pw).unwrap();

    // 2. Real TCP KFS1 Ciphertext Sync
    let port_a = dev_a.start_lan_server(0).unwrap();
    let sum1 = dev_b
        .sync_with_lan_peer("127.0.0.1", port_a, Some("Windows Desktop".into()))
        .unwrap();
    assert_eq!(sum1.downloaded_count, 2); // 1 default VaultRecord + 1 LoginItem
    assert_eq!(sum1.conflict_count, 0);
    assert_eq!(dev_b.snapshot().unwrap().items[0].password, "v1-initial-password");
    assert!(matches!(
        dev_b.snapshot().unwrap().honest_sync_state,
        HonestSyncState::P2pVerified { .. }
    ));

    // 3. Concurrent Offline Edits on BOTH devices -> PreserveBranches (2 heads)!
    dev_a
        .save_item(SaveItemInput {
            vault_id: None,
            existing_id: Some(initial.id.clone()),
            item_kind: VaultItemKind::Login,
            title: "Cloudflare".into(),
            domain: "cloudflare.com".into(),
            domains: None,
            username: "ops@example.com".into(),
            password: "v2-from-windows".into(),
            totp_secret: String::new(),
            notes: "win edit".into(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    dev_b
        .save_item(SaveItemInput {
            vault_id: None,
            existing_id: Some(initial.id.clone()),
            item_kind: VaultItemKind::Login,
            title: "Cloudflare".into(),
            domain: "cloudflare.com".into(),
            domains: None,
            username: "ops@example.com".into(),
            password: "v2-from-mac".into(),
            totp_secret: String::new(),
            notes: "mac edit".into(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();

    let conflict_sum = dev_b
        .sync_with_lan_peer("127.0.0.1", port_a, Some("Windows Desktop".into()))
        .unwrap();
    assert_eq!(conflict_sum.conflict_count, 1);
    let snap_b = dev_b.snapshot().unwrap();
    assert_eq!(snap_b.conflicts.len(), 1);
    assert_eq!(snap_b.conflicts[0].branches.len(), 2);

    // 4. Explicit 2-Parent Merge -> converges back to SingleHead on BOTH devices!
    let conflict = &snap_b.conflicts[0];
    dev_b
        .resolve_conflict(
            &conflict.id,
            "Cloudflare".into(),
            "cloudflare.com".into(),
            "ops@example.com".into(),
            "v3-merged-final".into(),
            "Merged Windows + Mac".into(),
            conflict.branches[0].sections.clone(),
            Some(VaultItemKind::Login),
            None,
        )
        .unwrap();
    assert!(dev_b.snapshot().unwrap().conflicts.is_empty());

    let converge_sum = dev_b
        .sync_with_lan_peer("127.0.0.1", port_a, Some("Windows Desktop".into()))
        .unwrap();
    assert_eq!(converge_sum.conflict_count, 0);
    assert_eq!(dev_a.snapshot().unwrap().items[0].password, "v3-merged-final");
    assert!(dev_a.snapshot().unwrap().conflicts.is_empty());

    dev_a.stop_lan_server();
    dev_b.stop_lan_server();
}

#[test]
fn test_honest_synology_hub_missing_parent_pause_and_offline_emergency_recovery() {
    assert_eq!(
        evaluate_network_safety("https://nas.home.arpa:8443"),
        SynologyNetworkSafety::PrivateOrVpn
    );
    assert_eq!(
        evaluate_network_safety("http://127.0.0.1:8443"),
        SynologyNetworkSafety::PrivateOrVpn
    );
    assert_eq!(
        evaluate_network_safety("http://192.168.1.20:8443"),
        SynologyNetworkSafety::InvalidUrl
    );
    assert_eq!(
        evaluate_network_safety("https://sync.public-example.com"),
        SynologyNetworkSafety::PublicExposureWarning
    );

    struct MockHub(Mutex<BTreeMap<String, Vec<u8>>>);
    impl CiphertextTransport for MockHub {
        fn list(&self, _after: Option<&str>) -> Result<ObjectPage, String> {
            let ids: Vec<String> = self.0.lock().unwrap().keys().cloned().collect();
            Ok(ObjectPage { ids, next: None })
        }
        fn put(&self, obj: &VerifiedSealedObject) -> Result<(), String> {
            self.0
                .lock()
                .unwrap()
                .insert(obj.id_hex.clone(), obj.bytes.clone());
            Ok(())
        }
        fn fetch(&self, oid: &str, _limit: usize) -> Result<Vec<u8>, String> {
            self.0
                .lock()
                .unwrap()
                .get(oid)
                .cloned()
                .ok_or_else(|| "missing".to_string())
        }
    }

    let dir = TempVaultDir::new("kf-win-hub");
    let vc = VaultController::open(dir.path().to_path_buf(), Some("WinPC".into()), None).unwrap();
    let receipt = vc
        .create_identity("家庭", IdentityGlyph::House, "family-win-pw!")
        .unwrap();
    let item = vc
        .save_item(SaveItemInput {
            vault_id: None,
            existing_id: None,
            item_kind: VaultItemKind::Login,
            title: "Notion".into(),
            domain: "notion.so".into(),
            domains: None,
            username: "home@example.com".into(),
            password: "notion-win-secret".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();

    vc.bind_synology_hub("https://nas.home.arpa:8443", "dev-token", true)
        .unwrap();
    let hub = MockHub(Mutex::new(BTreeMap::new()));
    let push = vc
        .sync_with_transport::<_, fn(&[String], &str) -> Result<keyfold_windows::sync::CheckpointOutcome, String>>(
            &hub,
            SyncChannelKind::SynologyHub,
            None,
            None,
            None,
        )
        .unwrap();
    assert_eq!(push.uploaded_count, 2); // 1 default VaultRecord + 1 LoginItem
    assert!(!push.checkpoint_verified);
    assert!(matches!(
        vc.snapshot().unwrap().honest_sync_state,
        HonestSyncState::HubUnverified { .. }
    ));

    // Inject an orphan child revision with missing parent -> MUST pause sync atomically!
    let wrapped = vc
        .storage()
        .load_wrapped_root_key(&receipt.profile.space_id())
        .unwrap();
    let sk = SecretKey::from_emergency_kit_string(&receipt.emergency_kit_string).unwrap();
    let vid = receipt.profile.vault_id_bytes().unwrap();
    let rk = WrappedRootKey::from_bytes(&wrapped)
        .unwrap()
        .open_with_password("family-win-pw!", &sk, VaultId(vid))
        .unwrap();

    let mut orphan_rev = [0u8; 32];
    let mut missing_parent = [0u8; 32];
    fill_random(&mut orphan_rev).unwrap();
    fill_random(&mut missing_parent).unwrap();
    let mut orphan_item = item.clone();
    orphan_item.revision_id_base64 = Base64::encode_string(&orphan_rev);
    orphan_item.password = "tampered-orphan".into();
    let sealed_orphan = SealedRecord::seal(
        &rk,
        RecordHeader {
            kind: RecordKind::ItemRevision,
            vault_id: VaultId(vid),
            key_generation: KeyGeneration::INITIAL,
            revision_id: RevisionId(orphan_rev),
            parents: RecordParents::Edit(RevisionId(missing_parent)),
            author: DeviceId(receipt.profile.local_device_id_bytes().unwrap()),
        },
        &serde_json::to_vec(&orphan_item).unwrap(),
    )
    .unwrap();
    let orphan_oid = bytes_to_hex(sealed_orphan.object_id().unwrap().as_bytes());
    hub.0
        .lock()
        .unwrap()
        .insert(orphan_oid.clone(), sealed_orphan.to_bytes().unwrap());

    let gap = vc
        .sync_with_transport::<_, fn(&[String], &str) -> Result<keyfold_windows::sync::CheckpointOutcome, String>>(
            &hub,
            SyncChannelKind::SynologyHub,
            None,
            None,
            None,
        )
        .unwrap();
    assert!(gap.missing_parent_hex.is_some());
    assert_eq!(gap.downloaded_count, 0);
    assert_eq!(vc.snapshot().unwrap().items[0].password, "notion-win-secret");
    assert!(matches!(
        vc.snapshot().unwrap().honest_sync_state,
        HonestSyncState::HistoryGapPaused { .. }
    ));

    // Remove orphan and recover onto a brand-new Windows PC using ONLY 14-group KF1 Emergency Kit!
    hub.0.lock().unwrap().remove(&orphan_oid);
    let fresh_dir = TempVaultDir::new("kf-win-recovered");
    let fresh_pc =
        VaultController::open(fresh_dir.path().to_path_buf(), Some("New Win11".into()), None)
            .unwrap();
    fresh_pc
        .recover_identity(
            "恢复的家庭库",
            IdentityGlyph::House,
            &receipt.emergency_kit_string,
            "family-win-pw!",
            &wrapped,
            None,
            None,
        )
        .unwrap();
    let rec_sync = fresh_pc
        .sync_with_transport::<_, fn(&[String], &str) -> Result<keyfold_windows::sync::CheckpointOutcome, String>>(
            &hub,
            SyncChannelKind::SynologyHub,
            None,
            None,
            None,
        )
        .unwrap();
    assert_eq!(rec_sync.downloaded_count, 2); // 1 default VaultRecord + 1 LoginItem
    assert_eq!(
        fresh_pc.snapshot().unwrap().items[0].password,
        "notion-win-secret"
    );
}

#[test]
fn test_extension_installer_requires_ui_auth_unlock_and_a_known_browser() {
    let dir = TempVaultDir::new("kf-win-extension");
    let vault = VaultController::open(dir.path().to_owned(), None, None).unwrap();
    let ui = start_desktop_ui_server(vault.clone()).unwrap();
    let cookie = format!("kf_sid={}", ui.session_cookie);
    let auth = [("Cookie", cookie.as_str()), ("X-Keyfold-CSRF", ui.csrf_token.as_str())];
    let install = |headers: &[(&str, &str)], body: &str| {
        http_request(ui.port, "POST", "/api/chrome/install", None, headers, Some(body))
    };
    let body = r#"{"browser":"chrome"}"#;
    assert_eq!(install(&[], body).status, 401);
    assert_eq!(install(&auth[..1], body).status, 401);
    let locked = install(&auth, body);
    assert_eq!(locked.status, 400);
    assert!(locked.body.contains("extension.locked"));
    vault.create_identity("Test", IdentityGlyph::User, "installer-only-test!").unwrap();
    for invalid in [
        r#"{"browser":"unknown"}"#,
        r#"{"browser":"edge","url":"https://example.com"}"#,
        r#"{"browser":"brave","extensionId":"abcdefghijklmnopabcdefghijklmnop"}"#,
        r#"{"browser":"chrome","customBinary":"example.exe"}"#,
    ] {
        assert_eq!(install(&auth, invalid).status, 400);
    }
    let options = http_request(ui.port, "GET", "/api/chrome/installer", None, &auth, None);
    let options: Value = serde_json::from_str(&options.body).unwrap();
    let options = options["data"].as_array().unwrap();
    assert_eq!(options.len(), 4);
    for (option, browser) in options.iter().zip(["chrome", "edge", "brave", "chromium"]) {
        assert_eq!(option["browser"], browser);
        assert!(option["detected"].is_boolean());
        if option["store"] == false {
            assert!(option["page"].as_str().unwrap().ends_with("://extensions/"));
        }
    }
    assert!(!dir.path().join("browser").exists());
    assert!(!dir.path().join("native-host").exists());
    vault.note_chrome_bridge_connected("123 456");
    let status = http_request(ui.port, "GET", "/api/chrome/connections", None, &auth, None);
    let status: Value = serde_json::from_str(&status.body).unwrap();
    assert_eq!(status["data"], json!({"activeConnections": 1, "lastSasCode":"123 456", "locked":false, "pending":null}));
}

#[test]
fn test_hardened_desktop_ui_server_bootstrap_csrf_and_api_roundtrip() {
    let dir = TempVaultDir::new("kf-win-ui");
    let vc =
        VaultController::open(dir.path().to_path_buf(), Some("WinUI Test".into()), None).unwrap();
    let srv = start_desktop_ui_server(vc).unwrap();
    let boot_path = srv
        .bootstrap_url
        .split_once(&format!("127.0.0.1:{}", srv.port))
        .unwrap()
        .1;

    // 1. DNS Rebinding protection: wrong Host header MUST fail 403!
    let r_bad_host = http_request(srv.port, "GET", boot_path, Some("evil.attacker:80"), &[], None);
    assert_eq!(r_bad_host.status, 403);

    // 2. Unauthenticated /api/state MUST fail 401
    let r_unauth = http_request(srv.port, "GET", "/api/state", None, &[], None);
    assert_eq!(r_unauth.status, 401);

    // 3. First bootstrap succeeds and issues HttpOnly; SameSite=Strict cookie + CSP + X-Frame-Options
    let r_boot = http_request(srv.port, "GET", boot_path, None, &[], None);
    assert_eq!(r_boot.status, 200);
    let set_cookie = r_boot.headers.get("set-cookie").unwrap().clone();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(r_boot.headers.contains_key("content-security-policy"));
    assert_eq!(
        r_boot.headers.get("x-frame-options").map(String::as_str),
        Some("DENY")
    );
    assert!(r_boot.body.contains(&srv.csrf_token));

    for path in ["/keyfold.svg", "/keyfold-small.svg"] {
        assert!(r_boot.body.contains(path));
        let icon = http_request(srv.port, "GET", path, None, &[], None);
        assert_eq!(icon.status, 200);
        assert_eq!(icon.headers["content-type"], "image/svg+xml");
        assert!(icon.body.starts_with("<svg"));
        let denied = http_request(srv.port, "GET", path, Some("invalid.test"), &[], None);
        assert_eq!(denied.status, 403);
    }

    // The icon module loads before app.js and is Host-guarded like the other UI assets.
    assert!(r_boot.body.contains(r#"<script src="/icons.js"></script>"#));
    let icons_js = http_request(srv.port, "GET", "/icons.js", None, &[], None);
    assert_eq!(icons_js.status, 200);
    assert_eq!(icons_js.headers["content-type"], "application/javascript; charset=utf-8");
    assert!(icons_js.body.contains("KeyfoldIcons"));
    let icons_denied = http_request(srv.port, "GET", "/icons.js", Some("invalid.test"), &[], None);
    assert_eq!(icons_denied.status, 403);

    // 4. Replaying single-use bootstrap token MUST fail 401!
    let r_replay = http_request(srv.port, "GET", boot_path, None, &[], None);
    assert_eq!(r_replay.status, 401);

    let cookie_kv = set_cookie.split(';').next().unwrap();

    // 5. Valid cookie WITHOUT X-Keyfold-CSRF header MUST fail 401!
    let r_no_csrf = http_request(
        srv.port,
        "GET",
        "/api/state",
        None,
        &[("Cookie", cookie_kv)],
        None,
    );
    assert_eq!(r_no_csrf.status, 401);

    // 6. Valid cookie + X-Keyfold-CSRF succeeds cleanly on GET & POST API roundtrips!
    let auth_headers = [("Cookie", cookie_kv), ("X-Keyfold-CSRF", &srv.csrf_token)];
    let r_ok = http_request(srv.port, "GET", "/api/state", None, &auth_headers, None);
    assert_eq!(r_ok.status, 200);
    let body: Value = serde_json::from_str(&r_ok.body).unwrap();
    assert_eq!(body["ok"], true);

    let r_create = http_request(
        srv.port,
        "POST",
        "/api/identities/create",
        None,
        &auth_headers,
        Some(
            &json!({
                "displayName": "WinUI测试身份",
                "glyph": "work",
                "masterPassword": "ui-test-password-1!"
            })
            .to_string(),
        ),
    );
    assert_eq!(r_create.status, 200);
    let created: Value = serde_json::from_str(&r_create.body).unwrap();
    assert_eq!(created["ok"], true);
    assert_eq!(created["data"]["emergencyKitGroups"].as_array().unwrap().len(), 14);

    let r_save = http_request(
        srv.port,
        "POST",
        "/api/items/save",
        None,
        &auth_headers,
        Some(
            &json!({
                "itemKind": "apiCredential",
                "title": "AWS Prod AK",
                "username": "AKIAWINUI0001",
                "password": "secret_ui_api_value",
                "devMeta": { "provider": "AWS", "envPrefix": "AWS" }
            })
            .to_string(),
        ),
    );
    assert_eq!(r_save.status, 200);
    let saved: Value = serde_json::from_str(&r_save.body).unwrap();
    assert_eq!(saved["ok"], true);
    assert_eq!(saved["data"]["itemKind"], "apiCredential");

    // 7. OTP parse endpoint (otpauth:// URI, embedded text & HOTP rejection)
    let r_otp = http_request(
        srv.port,
        "POST",
        "/api/otp/parse",
        None,
        &auth_headers,
        Some(
            &json!({
                "text": "2FA link: otpauth://totp/GitHub:alice%40example.com?secret=gezd-gnbv-gy3t-qojq-gezd-gnbv-gy3t-qojq&issuer=GitHub"
            })
            .to_string(),
        ),
    );
    assert_eq!(r_otp.status, 200);
    let otp_parsed: Value = serde_json::from_str(&r_otp.body).unwrap();
    assert_eq!(otp_parsed["ok"], true);
    assert_eq!(otp_parsed["data"]["secret"], "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    assert_eq!(otp_parsed["data"]["issuer"], "GitHub");
    assert_eq!(otp_parsed["data"]["account"], "alice@example.com");
    assert_eq!(otp_parsed["data"]["liveCode"].as_str().unwrap().len(), 6);

    let r_hotp = http_request(
        srv.port,
        "POST",
        "/api/otp/parse",
        None,
        &auth_headers,
        Some(&json!({ "text": "otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP&counter=1" }).to_string()),
    );
    assert_eq!(r_hotp.status, 400);
}

#[test]
fn test_live_chrome_native_host_to_windows_desktop_kfnm1_encrypted_pipe_bridge() {
    let dir = TempVaultDir::new("kf-win-chrome-bridge");
    let ipc_endpoint = keyfold_native_host::desktop_ipc::default_desktop_ipc_endpoint(dir.path());
    let desktop = VaultController::open(
        dir.path().to_path_buf(),
        Some("Windows Workstation".into()),
        Some(ipc_endpoint),
    )
    .unwrap();

    // 1. Start live KFNM1 encrypted pipe bridge inside Keyfold for Windows Desktop!
    let _bridge_handle = start_chrome_bridge_server(desktop.clone()).unwrap();

    // 2. Unlock Desktop App and store a Web Login + AK/SK + SSH Server with PEM private key
    desktop
        .create_identity("个人", IdentityGlyph::User, "desktop-bridge-master!")
        .unwrap();
    let gh = desktop
        .save_item(SaveItemInput {
            vault_id: None,
            existing_id: None,
            item_kind: VaultItemKind::Login,
            title: "GitHub".into(),
            domain: "github.com".into(),
            domains: None,
            username: "win_dev@example.com".into(),
            password: "GitHubDesktopSecret!99".into(),
            totp_secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let ak = desktop
        .save_item(SaveItemInput {
            vault_id: None,
            existing_id: None,
            item_kind: VaultItemKind::ApiCredential,
            title: "阿里云生产 OSS".into(),
            domain: "aliyun.com".into(),
            domains: None,
            username: "LTAI5tBridgeDesktopAK".into(),
            password: "DesktopBridgeSecretSK!".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta {
                provider: "Aliyun OSS".into(),
                env_prefix: "OSS".into(),
                ..Default::default()
            },
            sections: None,
        })
        .unwrap();
    let ssh_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nDESKTOP_BRIDGE_SSH_SECRET\n-----END OPENSSH PRIVATE KEY-----";
    let srv = desktop
        .save_item(SaveItemInput {
            vault_id: None,
            existing_id: None,
            item_kind: VaultItemKind::Server,
            title: "核心节点".into(),
            domain: String::new(),
            domains: None,
            username: "root".into(),
            password: String::new(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta {
                host: "10.0.0.5".into(),
                port: "22".into(),
                ssh_private_key: ssh_pem.into(),
                ..Default::default()
            },
            sections: None,
        })
        .unwrap();

    // 3. Drive a REAL `keyfold-native-host` (identical binary Chrome Extension spawns over stdio!)
    let mut host = NativeHostServer::new(dir.path().to_path_buf());

    // Chrome Web Crypto -> Native Host KFNM1 Handshake
    let pending = PendingClientHandshake::initiate().unwrap();
    let hello = json!({
        "v": 1,
        "type": "hello",
        "client_epk_b64": pending.client_epk_b64,
        "client_nonce_b64": pending.client_nonce_b64,
    });
    let hello_reply: Value =
        serde_json::from_str(&host.handle_raw_message(&hello.to_string())).unwrap();
    assert_eq!(hello_reply["type"], "hello_ok");
    let mut chrome_tunnel = pending
        .finish(
            hello_reply["host_epk_b64"].as_str().unwrap(),
            hello_reply["host_nonce_b64"].as_str().unwrap(),
        )
        .unwrap();

    use hmac::{Hmac, KeyInit, Mac};
    let client = "a".repeat(32);
    let mut proof = Hmac::<sha2::Sha256>::new_from_slice(chrome_tunnel.pairing_key()).unwrap();
    proof.update(format!("keyfold/browser/v1/extension/{client}/Chrome/").as_bytes());
    proof.update(chrome_tunnel.binding());
    let auth = json!({"op":"connect", "request":true, "clientId":client, "browser":"Chrome",
                      "proof":Base64::encode_string(&proof.finalize().into_bytes())});
    let mut call_chrome = |req: Value| -> Value {
        let env = chrome_tunnel
            .seal_to_host(req.to_string().as_bytes())
            .unwrap();
        let wire = json!({
            "v": 1, "type": "enc", "seq": env.seq, "iv_b64": env.iv_b64, "ct_b64": env.ct_b64
        });
        let raw_resp: Value =
            serde_json::from_str(&host.handle_raw_message(&wire.to_string())).unwrap();
        assert_eq!(raw_resp["type"], "enc");
        let pt = chrome_tunnel
            .open_from_host(
                raw_resp["seq"].as_u64().unwrap(),
                raw_resp["iv_b64"].as_str().unwrap(),
                raw_resp["ct_b64"].as_str().unwrap(),
            )
            .unwrap();
        serde_json::from_slice(&pt).unwrap()
    };

    assert_eq!(call_chrome(json!({"op":"status"}))["error"], "approval_required");
    assert_eq!(call_chrome(auth.clone())["data"]["state"], "pending");
    assert_eq!(call_chrome(json!({"op":"query_domain", "domain":"github.com"}))["error"], "approval_required");
    let status = desktop.browser_connection_status().unwrap();
    let pending = &status["pending"];
    assert_eq!(pending["code"], hello_reply["sas_code"]);
    assert!(desktop.decide_browser("expired", true).is_err());
    desktop.decide_browser(pending["request"].as_str().unwrap(), true).unwrap();
    assert_eq!(call_chrome(auth.clone())["data"]["state"], "ready");
    assert_eq!(call_chrome(json!({"op":"unlock"}))["error"], "unknown_op");
    assert_eq!(call_chrome(json!({"op":"create_identity"}))["error"], "unknown_op");
    let st = call_chrome(json!({ "id": "1", "op": "status" }));
    assert_eq!(st["ok"], true);
    assert_eq!(st["data"]["locked"], false);
    assert_eq!(st["data"]["desktopBridge"], true);
    assert_eq!(st["data"]["itemCount"], 3);
    let user = call_chrome(json!({"op":"get_credentials", "itemId":gh.id,
        "expectedDomain":"github.com", "fields":["username"]}));
    assert_eq!(user["data"], json!({"username":"win_dev@example.com"}));

    let mut invalid = auth.clone();
    invalid["proof"] = json!(Base64::encode_string(&[0; 32]));
    assert_eq!(call_chrome(invalid)["data"]["state"], "revoked");
    assert_eq!(call_chrome(json!({"op":"status"}))["error"], "approval_required");
    assert_eq!(call_chrome(auth.clone())["data"]["state"], "ready");

    // B. Autofill query_domain: GitHub returned; Aliyun AK/SK STRICTLY BLOCKED from web autofill!
    let q_gh = call_chrome(json!({ "id": "2", "op": "query_domain", "domain": "github.com" }));
    assert_eq!(q_gh["data"]["accounts"].as_array().unwrap().len(), 1);
    assert_eq!(q_gh["data"]["accounts"][0]["username"], "win_dev@example.com");

    let q_ali = call_chrome(json!({ "id": "3", "op": "query_domain", "domain": "aliyun.com" }));
    assert_eq!(q_ali["data"]["accounts"].as_array().unwrap().len(), 0);

    let blocked_ak = call_chrome(json!({
        "id": "4", "op": "get_credentials", "itemId": ak.id, "expectedDomain": "aliyun.com"
    }));
    assert_eq!(blocked_ak["ok"], false);
    assert_eq!(blocked_ak["error"], "domain_mismatch_blocked");

    // C. Explicit get_credentials for GitHub returns password + live 6-digit Rust TOTP!
    let creds = call_chrome(json!({
        "id": "5", "op": "get_credentials", "itemId": gh.id, "expectedDomain": "github.com", "fields":["password","totpCode"]
    }));
    assert_eq!(creds["ok"], true);
    assert_eq!(creds["data"]["password"], "GitHubDesktopSecret!99");
    assert_eq!(creds["data"]["totpCode"].as_str().unwrap().len(), 6);

    // D. list_items redacts sshPrivateKey; explicit get_credentials without expectedDomain reveals full PEM
    let list_srv = call_chrome(json!({ "id": "6", "op": "list_items", "itemKind": "server" }));
    assert_eq!(list_srv["data"]["items"].as_array().unwrap().len(), 1);
    assert!(list_srv["data"]["items"][0]["devMeta"]["sshPrivateKey"].is_null());

    let full_srv = call_chrome(json!({ "id": "7", "op": "get_credentials", "itemId": srv.id, "purpose":"detail" }));
    assert_eq!(full_srv["data"]["devMeta"]["sshPrivateKey"], ssh_pem);

    // E. Save a new password captured from Chrome -> IMMEDIATELY appears in Windows Desktop App!
    let cap_save = call_chrome(json!({
        "id": "8",
        "op": "save_item",
        "itemKind": "login",
        "title": "GitLab",
        "domain": "gitlab.com",
        "username": "captured_from_chrome@example.com",
        "password": "CapturedPassword#2026"
    }));
    assert_eq!(cap_save["ok"], true);
    let desktop_gitlab = desktop.accounts_for_domain("gitlab.com");
    assert_eq!(desktop_gitlab.len(), 1);
    assert_eq!(desktop_gitlab[0].password, "CapturedPassword#2026");

    // F. Disable desktop session sharing -> Chrome MUST fail-closed (no longer inherits unlocked session!)
    desktop.set_share_session_with_browser(false).unwrap();
    let after_disable = call_chrome(json!({ "id": "9", "op": "status" }));
    assert_eq!(after_disable["error"], "approval_required");

    // G. Re-enable sharing & then lock Windows Desktop App -> Chrome IMMEDIATELY sees locked state!
    desktop.set_share_session_with_browser(true).unwrap();
    let re_enabled = call_chrome(json!({ "id": "10", "op": "status" }));
    assert_eq!(re_enabled["data"]["locked"], false);
    assert_eq!(re_enabled["data"]["desktopBridge"], true);

    desktop.lock_current_session();
    let after_lock = call_chrome(json!({ "id": "11", "op": "query_domain", "domain": "github.com" }));
    assert_eq!(after_lock["ok"], false);
    assert_eq!(after_lock["error"], "vault_locked");
    assert_eq!(call_chrome(auth)["data"]["state"], "locked");
}

#[test]
fn test_chrome_manifest_validation_and_extension_id_guard() {
    assert!(is_valid_chrome_extension_id("abcdefghijklmnopabcdefghijklmnop"));
    assert!(!is_valid_chrome_extension_id("abcdefghijklmnopqrstuvwxyzabcdef")); // q..z invalid in Chrome IDs
    assert!(!is_valid_chrome_extension_id("invalid-ext-id"));
    assert!(!is_valid_chrome_extension_id("ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP"));
    assert!(
        build_native_host_manifest(Path::new(r"C:\Keyfold\keyfold-native-host.exe"), "bad").is_err()
    );

    let manifest = build_native_host_manifest(
        Path::new(r"C:\Users\dev\AppData\Local\Keyfold\native-host\keyfold-native-host.exe"),
        "abcdefghijklmnopabcdefghijklmnop",
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&manifest).unwrap();
    assert_eq!(parsed["name"], "app.keyfold.native_host");
    assert_eq!(parsed["type"], "stdio");
    assert_eq!(
        parsed["allowed_origins"][0],
        "chrome-extension://abcdefghijklmnopabcdefghijklmnop/"
    );
}

#[test]
fn test_onepassword_migration_e2e_zero_plaintext_dedup_and_secure_shred() {
    let tmp = TempVaultDir::new("migration-1p");
    let vault = VaultController::open(tmp.path().to_path_buf(), Some("WinMigrate".into()), None).unwrap();
    vault
        .create_identity("迁移测试", IdentityGlyph::User, "migrate-master-2026!")
        .unwrap();

    // 1. Provider registry lists 1Password active + Apple Passwords / Chrome / Bitwarden / KeePass reserved
    let providers_val = keyfold_windows::migration_bridge::providers_payload();
    let providers = providers_val["providers"].as_array().unwrap();
    assert_eq!(providers.len(), 5);
    assert_eq!(providers[0]["id"], "onepassword");
    assert_eq!(providers[0]["status"], "available");
    assert_eq!(providers[1]["id"], "apple_passwords");
    assert_eq!(providers[1]["status"], "coming_soon");

    // 2. Preview 1Password CSV with Login + TOTP + API Credential + Secure Note
    let csv = "Title,Url,Username,Password,OTPAuth,Favorite,Tags,Notes,Type\n\
GitHub,https://github.com/login,alice@corp.dev,1P_GitHub_Secret!99,otpauth://totp/GH:alice@corp.dev?secret=JBSWY3DPEHPK3PXP,true,dev,Primary git,Login\n\
Aliyun OSS,https://oss.console.aliyun.com,LTAI5tMigrateAK,1P_Aliyun_SecretSK!88,,false,cloud,Prod OSS,API Credential\n\
Prod Env,,,\"\",,false,ops,STRIPE_KEY=sk_1p_secret_777,Secure Note\n";

    let tmp_export = tmp.path().join("1password_export.csv");
    std::fs::write(&tmp_export, csv).unwrap();

    let preview = keyfold_windows::migration_bridge::preview_from_bytes(
        &vault,
        "onepassword",
        "1password_export.csv",
        csv.as_bytes(),
    )
    .unwrap();
    assert_eq!(preview["summary"]["totalItems"], 3);
    assert_eq!(preview["summary"]["loginCount"], 1);
    assert_eq!(preview["summary"]["apiCredentialCount"], 1);
    assert_eq!(preview["summary"]["secureNoteCount"], 1);
    assert_eq!(preview["summary"]["totpCount"], 1);
    assert_eq!(preview["summary"]["duplicateCount"], 0);

    // 3. Commit with AES-256-GCM encryption + secure shred of temp CSV
    let items: Vec<keyfold_windows::migration_bridge::CommitMigratedItemInput> =
        serde_json::from_value(preview["items"].clone()).unwrap();
    let report = keyfold_windows::migration_bridge::commit_migrated_items(
        &vault,
        items.clone(),
        "skip",
        "single",
        None,
        Some(tmp_export.to_str().unwrap()),
    )
    .unwrap();
    assert_eq!(report.imported_count, 3);
    assert_eq!(report.updated_count, 0);
    assert_eq!(report.skipped_count, 0);
    assert!(report.shredded_source_file);
    assert!(!tmp_export.exists(), "Temporary export CSV MUST be shredded after commit");

    // 4. Verify ZERO plaintext secrets leaked anywhere in the vault directory!
    let mut disk_files = Vec::new();
    walk_files(tmp.path(), &mut disk_files);
    for file in &disk_files {
        let raw = fs::read(file).unwrap();
        let text = String::from_utf8_lossy(&raw);
        for secret in ["1P_GitHub_Secret!99", "JBSWY3DPEHPK3PXP", "1P_Aliyun_SecretSK!88", "sk_1p_secret_777"] {
            assert!(
                !text.contains(secret),
                "Migrated secret '{secret}' leaked in plaintext inside {}!",
                file.display()
            );
        }
    }

    // 5. Re-importing same items with `skip` skips all 3 duplicates; `overwrite` updates all 3
    let skip_rep = keyfold_windows::migration_bridge::commit_migrated_items(&vault, items.clone(), "skip", "single", None, None).unwrap();
    assert_eq!(skip_rep.imported_count, 0);
    assert_eq!(skip_rep.skipped_count, 3);

    let overwrite_rep = keyfold_windows::migration_bridge::commit_migrated_items(&vault, items, "overwrite", "single", None, None).unwrap();
    assert_eq!(overwrite_rep.imported_count, 0);
    assert_eq!(overwrite_rep.updated_count, 3);

    // 6. Lock & re-unlock verifies migrated records decrypt cleanly from Rust KFR1 .kfobj!
    vault.lock_current_session();
    vault.unlock_selected_identity(None, "migrate-master-2026!").unwrap();
    let snap = vault.snapshot().unwrap();
    assert_eq!(snap.items.len(), 3);
    let gh = snap.items.iter().find(|i| i.primary_domain() == "github.com").unwrap();
    assert_eq!(gh.password, "1P_GitHub_Secret!99");
    let otp = gh
        .sections
        .iter()
        .flat_map(|s| s.fields.iter())
        .find(|f| f.field_type == ExtraFieldType::Otp)
        .unwrap();
    assert_eq!(otp.value, "JBSWY3DPEHPK3PXP");
}

#[test]
fn test_multi_vault_crud_move_delete_http_api_and_preserve_migration() {
    let dir_a = TempVaultDir::new("kf-win-mv-a");
    let dir_b = TempVaultDir::new("kf-win-mv-b");
    let dev_a = std::sync::Arc::new(
        VaultController::open(dir_a.path().to_path_buf(), Some("WinA".into()), None).unwrap(),
    );
    let dev_b = VaultController::open(dir_b.path().to_path_buf(), Some("WinB".into()), None).unwrap();
    let pw = "win-multi-vault-master-2026!";

    // 1. Default vault auto-seeded on create_identity
    dev_a.create_identity("Alice", IdentityGlyph::User, pw).unwrap();
    let snap0 = dev_a.snapshot().unwrap();
    assert_eq!(snap0.vaults.len(), 1);
    let personal_id = snap0.default_vault_id.clone().unwrap();
    assert!(snap0.vaults[0].is_default);

    // Cannot delete last vault
    assert!(dev_a.delete_vault(&personal_id, VaultDeleteStrategy::DeleteItems).is_err());

    // 2. Desktop UI HTTP API multi-vault CRUD + move + groups filtering
    let srv = start_desktop_ui_server(std::sync::Arc::clone(&dev_a)).unwrap();
    let boot_path = srv
        .bootstrap_url
        .split_once(&format!("127.0.0.1:{}", srv.port))
        .unwrap()
        .1
        .to_string();
    let boot = http_request(srv.port, "GET", &boot_path, None, &[], None);
    assert_eq!(boot.status, 200);
    let cookie = format!("kf_sid={}", srv.session_cookie);
    let auth = [
        ("Cookie", cookie.as_str()),
        ("X-Keyfold-CSRF", srv.csrf_token.as_str()),
    ];

    let create_work = http_request(
        srv.port,
        "POST",
        "/api/vaults/create",
        None,
        &auth,
        Some(r#"{"name":"Work","icon":"work","color":"emerald","notes":"Team","isDefault":false}"#),
    );
    assert_eq!(create_work.status, 200);
    let work_json: Value = serde_json::from_str(&create_work.body).unwrap();
    assert_eq!(work_json["ok"], true);
    let work_id = work_json["data"]["id"].as_str().unwrap().to_string();

    // Duplicate vault name rejected
    let dup_work = http_request(
        srv.port,
        "POST",
        "/api/vaults/create",
        None,
        &auth,
        Some(r#"{"name":"work","icon":"lock","color":"slate","notes":"","isDefault":false}"#),
    );
    assert_eq!(dup_work.status, 400);

    // Rename Work -> Engineering
    let upd = http_request(
        srv.port,
        "POST",
        "/api/vaults/update",
        None,
        &auth,
        Some(&json!({
            "id": work_id,
            "name": "Engineering",
            "icon": "shield",
            "color": "teal",
            "notes": "Updated",
            "isDefault": Value::Null
        })
        .to_string()),
    );
    assert_eq!(upd.status, 200);
    let devops = dev_a
        .create_vault("DevOps", VaultIcon::Server, VaultColor::Amber, "Infra", false)
        .unwrap();

    // Save items in distinct vaults & verify cross-vault same-username isolation + vault filtering
    let personal_gh = dev_a
        .save_item(SaveItemInput {
            vault_id: Some(personal_id.clone()),
            existing_id: None,
            item_kind: VaultItemKind::Login,
            title: "GitHub Personal".into(),
            domain: "github.com".into(),
            domains: None,
            username: "alice@example.com".into(),
            password: "PersonalPw!1".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let work_gh = dev_a
        .save_item(SaveItemInput {
            vault_id: Some(work_id.clone()),
            existing_id: None,
            item_kind: VaultItemKind::Login,
            title: "GitHub Eng".into(),
            domain: "github.com".into(),
            domains: None,
            username: "alice@example.com".into(),
            password: "EngPw!2".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let bastion = dev_a
        .save_item(SaveItemInput {
            vault_id: Some(devops.id.clone()),
            existing_id: None,
            item_kind: VaultItemKind::Server,
            title: "Bastion".into(),
            domain: String::new(),
            domains: None,
            username: "deploy".into(),
            password: "BastionPw!3".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta {
                host: "10.0.0.10".into(),
                port: "22".into(),
                ..DevCredentialMeta::default()
            },
            sections: None,
        })
        .unwrap();

    let groups_work = http_request(
        srv.port,
        "POST",
        "/api/items/groups",
        None,
        &auth,
        Some(&json!({ "query": "", "sortAlphabetical": false, "vaultId": work_id }).to_string()),
    );
    let gw_val: Value = serde_json::from_str(&groups_work.body).unwrap();
    assert_eq!(gw_val["data"].as_array().unwrap().len(), 1);
    assert_eq!(gw_val["data"][0]["accounts"][0]["id"], work_gh.id);

    // Move Bastion from DevOps -> Engineering via HTTP API
    let mv = http_request(
        srv.port,
        "POST",
        "/api/items/move",
        None,
        &auth,
        Some(&json!({ "itemId": bastion.id, "targetVaultId": work_id }).to_string()),
    );
    assert_eq!(mv.status, 200);
    assert_eq!(
        dev_a.snapshot().unwrap().items.iter().find(|i| i.id == bastion.id).unwrap().vault_id,
        work_id
    );

    // 3. Pair & sync over LAN to Device B
    let (port_b, _, _, code_b) = dev_b.start_receiving_pairing(0).unwrap();
    let (offer, _) = dev_a.fetch_peer_pairing_offer("127.0.0.1", port_b).unwrap();
    dev_a.complete_xwing_pairing_as_sender(&offer, &code_b, "127.0.0.1", port_b).unwrap();
    dev_b.unlock_selected_identity(None, pw).unwrap();
    let port_a = dev_a.start_lan_server(0).unwrap();
    dev_b.sync_with_lan_peer("127.0.0.1", port_a, None).unwrap();
    assert_eq!(dev_b.snapshot().unwrap().vaults.len(), 3);
    assert_eq!(dev_b.snapshot().unwrap().items.len(), 3);

    // 4. Delete default vault (MoveItems -> Engineering promoted to default)
    let del_move = http_request(
        srv.port,
        "POST",
        "/api/vaults/delete",
        None,
        &auth,
        Some(&json!({ "id": personal_id, "mode": "move", "targetVaultId": work_id }).to_string()),
    );
    assert_eq!(del_move.status, 200);
    let snap_after_move = dev_a.snapshot().unwrap();
    assert_eq!(snap_after_move.vaults.len(), 2);
    assert_eq!(snap_after_move.default_vault_id.as_deref(), Some(work_id.as_str()));
    assert_eq!(
        snap_after_move.items.iter().find(|i| i.id == personal_gh.id).unwrap().vault_id,
        work_id
    );

    // 5. Delete DevOps WITH items -> tombstones sync cleanly to Device B and survive lock/unlock
    let doomed = dev_a
        .save_item(SaveItemInput {
            vault_id: Some(devops.id.clone()),
            existing_id: None,
            item_kind: VaultItemKind::Login,
            title: "Temp".into(),
            domain: "temp.internal".into(),
            domains: None,
            username: "tmp".into(),
            password: "TempPw!4".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let del_items = http_request(
        srv.port,
        "POST",
        "/api/vaults/delete",
        None,
        &auth,
        Some(&json!({ "id": devops.id, "mode": "delete" }).to_string()),
    );
    assert_eq!(del_items.status, 200);
    assert_eq!(dev_a.snapshot().unwrap().vaults.len(), 1);
    assert!(!dev_a.snapshot().unwrap().items.iter().any(|i| i.id == doomed.id));

    dev_b.sync_with_lan_peer("127.0.0.1", port_a, None).unwrap();
    assert_eq!(dev_b.snapshot().unwrap().vaults.len(), 1);
    assert!(!dev_b.snapshot().unwrap().items.iter().any(|i| i.id == doomed.id));
    dev_b.lock_current_session();
    dev_b.unlock_selected_identity(None, pw).unwrap();
    assert_eq!(dev_b.snapshot().unwrap().vaults.len(), 1);
    assert_eq!(dev_b.snapshot().unwrap().items.len(), 3);

    // 6. 1Password migration preserve-source-vaults mode creates matching vaults automatically
    let commit_items = vec![
        keyfold_windows::migration_bridge::CommitMigratedItemInput {
            source_vault: "Finance".into(),
            item_kind: "login".into(),
            title: "Bank".into(),
            domain: "bank.example.com".into(),
            domains: vec!["bank.example.com".into()],
            username: "alice".into(),
            password: "BankPassword!9".into(),
            totp_secret: String::new(),
            notes: String::new(),
            is_favorite: false,
            dev_meta: DevCredentialMeta::default(),
            sections: Vec::new(),
        },
        keyfold_windows::migration_bridge::CommitMigratedItemInput {
            source_vault: "ServerOps".into(),
            item_kind: "server".into(),
            title: "Edge Node".into(),
            domain: String::new(),
            domains: Vec::new(),
            username: "root".into(),
            password: "EdgePassword!9".into(),
            totp_secret: String::new(),
            notes: String::new(),
            is_favorite: false,
            dev_meta: DevCredentialMeta {
                host: "10.1.2.3".into(),
                port: "22".into(),
                ..DevCredentialMeta::default()
            },
            sections: Vec::new(),
        },
    ];
    let rep = keyfold_windows::migration_bridge::commit_migrated_items(
        &dev_a,
        commit_items,
        "skip",
        "preserve",
        None,
        None,
    )
    .unwrap();
    assert_eq!(rep.imported_count, 2);
    assert_eq!(rep.created_vaults_count, 2);
    let final_snap = dev_a.snapshot().unwrap();
    assert!(final_snap.vaults.iter().any(|v| v.name == "Finance"));
    assert!(final_snap.vaults.iter().any(|v| v.name == "ServerOps"));

    srv.stop();
    dev_a.stop_lan_server();
    dev_b.stop_lan_server();
}

#[test]
fn test_emergency_kit_encrypted_vault_storage_api_and_autofill_isolation() {
    let dir = TempVaultDir::new("kf-win-kit-vault");
    let vc = std::sync::Arc::new(
        VaultController::open(dir.path().to_path_buf(), Some("WinKit".into()), None).unwrap(),
    );
    let master_pw = "WinMasterPass_NeverInKit_2026!";
    let receipt = vc
        .create_identity("个人", IdentityGlyph::User, master_pw)
        .unwrap();

    let srv = start_desktop_ui_server(std::sync::Arc::clone(&vc)).unwrap();
    let cookie = format!("kf_sid={}", srv.session_cookie);
    let auth = [
        ("Cookie", cookie.as_str()),
        ("X-Keyfold-CSRF", srv.csrf_token.as_str()),
    ];

    // 1. GET /api/identities/emergency-kit returns metadata & storedInVault == false
    let kit_before = http_request(srv.port, "GET", "/api/identities/emergency-kit", None, &auth, None);
    assert_eq!(kit_before.status, 200);
    let before_val: Value = serde_json::from_str(&kit_before.body).unwrap();
    assert_eq!(before_val["data"]["storedInVault"], false);
    assert_eq!(before_val["data"]["emergencyKitString"], receipt.emergency_kit_string);
    assert_eq!(before_val["data"]["spaceId"], receipt.profile.space_id());

    // 2. POST /api/identities/emergency-kit/save-to-vault stores encrypted SecureNote in default vault
    let save_resp = http_request(
        srv.port,
        "POST",
        "/api/identities/emergency-kit/save-to-vault",
        None,
        &auth,
        Some(r#"{"title":"Keyfold 应急卡 · 个人"}"#),
    );
    assert_eq!(save_resp.status, 200);
    let saved_val: Value = serde_json::from_str(&save_resp.body).unwrap();
    assert_eq!(saved_val["ok"], true);
    let saved_id = saved_val["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(saved_val["data"]["itemKind"], "secureNote");
    assert_eq!(saved_val["data"]["isFavorite"], true);
    assert_eq!(saved_val["data"]["password"], "");

    // Verify storedInVault is now true & idempotent on second POST
    let kit_after = http_request(srv.port, "GET", "/api/identities/emergency-kit", None, &auth, None);
    let after_val: Value = serde_json::from_str(&kit_after.body).unwrap();
    assert_eq!(after_val["data"]["storedInVault"], true);

    let save_again = http_request(
        srv.port,
        "POST",
        "/api/identities/emergency-kit/save-to-vault",
        None,
        &auth,
        Some("{}"),
    );
    let again_val: Value = serde_json::from_str(&save_again.body).unwrap();
    assert_eq!(again_val["data"]["id"].as_str().unwrap(), saved_id);
    assert_eq!(vc.snapshot().unwrap().items.len(), 1);

    // 3. Strictly isolated from domain autofill & never contains master password
    assert!(vc.accounts_for_domain(&receipt.profile.space_id()).is_empty());
    let snap = vc.snapshot().unwrap();
    let item = &snap.items[0];
    assert!(!item.notes.contains(master_pw));
    let secret_field = item
        .sections
        .iter()
        .flat_map(|s| s.fields.iter())
        .find(|f| f.field_type == ExtraFieldType::Password)
        .unwrap();
    assert_eq!(secret_field.value, receipt.emergency_kit_string);

    // 4. Zero plaintext leak on disk
    let mut files = Vec::new();
    walk_files(dir.path(), &mut files);
    for f in &files {
        let raw = fs::read(f).unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(!text.contains(&receipt.emergency_kit_string), "Emergency kit leaked in {}", f.display());
        assert!(!text.contains(master_pw), "Master password leaked in {}", f.display());
    }

    // 5. Survives lock & fresh unlock
    vc.lock_current_session();
    vc.unlock_selected_identity(None, master_pw).unwrap();
    assert!(vc.has_emergency_kit_in_vault());
    srv.stop();
}

#[test]
fn test_locked_state_blind_lan_v3_and_multi_identity_isolation() {
    let dir_a = TempVaultDir::new("kf-win-locked-a");
    let dir_b = TempVaultDir::new("kf-win-locked-b");
    let dev_a = VaultController::open(dir_a.path().to_path_buf(), Some("WinA".into()), None).unwrap();
    let dev_b = VaultController::open(dir_b.path().to_path_buf(), Some("WinB".into()), None).unwrap();
    let pw = "locked-sync-master-2026!";

    dev_a.create_identity("Main", IdentityGlyph::User, pw).unwrap();
    let item = dev_a
        .save_item(SaveItemInput {
            vault_id: None,
            existing_id: None,
            item_kind: VaultItemKind::Login,
            title: "GitHub".into(),
            domain: "github.com".into(),
            domains: None,
            username: "alice".into(),
            password: "v1-password".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();

    // Wrong 8-digit pairing code MUST fail and burn the ephemeral pairing session!
    let (port_b, offer_bad, _, code_bad) = dev_b.start_receiving_pairing(0).unwrap();
    let wrong_code = if code_bad == "00000000" { "11111111" } else { "00000000" };
    assert!(
        dev_a
            .complete_xwing_pairing_as_sender(&offer_bad, wrong_code, "127.0.0.1", port_b)
            .is_err()
    );
    assert!(dev_b.snapshot().unwrap().profiles.is_empty());

    // Valid 8-digit pairing succeeds and NEVER leaks lanDiscoveryKey or lanLinks into profiles.json!
    let (port_b, offer_ok, _, code_ok) = dev_b.start_receiving_pairing(0).unwrap();
    dev_a
        .complete_xwing_pairing_as_sender(&offer_ok, &code_ok, "127.0.0.1", port_b)
        .unwrap();
    let profiles_json_b = fs::read_to_string(dir_b.path().join("profiles.json")).unwrap();
    assert!(!profiles_json_b.contains("lanDiscoveryKey"));
    assert!(!profiles_json_b.contains("lanLinks"));

    // Device B is STILL LOCKED (zero VaultRootKey in RAM) with default syncWhileLocked=true!
    assert!(!dev_b.snapshot().unwrap().is_unlocked);
    let delivered = dev_a
        .sync_with_lan_peer("127.0.0.1", port_b, Some("WinB".into()))
        .unwrap();
    assert_eq!(delivered.uploaded_count, 2); // default VaultRecord + GitHub item
    assert!(delivered.peer_locked_delivered);
    assert!(!delivered.checkpoint_verified);
    assert!(matches!(
        dev_a.snapshot().unwrap().honest_sync_state,
        HonestSyncState::PeerDeliveredPendingUnlock { .. }
    ));
    let snap_b_locked = dev_b.snapshot().unwrap();
    assert!(!snap_b_locked.is_unlocked);
    assert!(snap_b_locked.items.is_empty());
    assert_eq!(snap_b_locked.active_profile.unwrap().unverified_locked_object_count, 2);

    // Edit password on A and push again while B is still locked!
    dev_a
        .save_item(SaveItemInput {
            vault_id: None,
            existing_id: Some(item.id),
            item_kind: VaultItemKind::Login,
            title: "GitHub".into(),
            domain: "github.com".into(),
            domains: None,
            username: "alice".into(),
            password: "v2-updated-while-b-locked".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let delivered2 = dev_a
        .sync_with_lan_peer("127.0.0.1", port_b, Some("WinB".into()))
        .unwrap();
    assert_eq!(delivered2.uploaded_count, 1);
    assert!(delivered2.peer_locked_delivered);

    // Take A offline, then unlock B -> B immediately decrypts v2 password offline!
    dev_a.stop_lan_server();
    dev_b.unlock_selected_identity(None, pw).unwrap();
    let snap_b = dev_b.snapshot().unwrap();
    assert_eq!(snap_b.active_profile.as_ref().unwrap().unverified_locked_object_count, 0);
    assert_eq!(snap_b.items.len(), 1);
    assert_eq!(snap_b.items[0].password, "v2-updated-while-b-locked");

    // Disable syncWhileLocked on B -> lock -> A MUST be rejected!
    dev_b.set_sync_while_locked(false).unwrap();
    dev_b.lock_current_session();
    assert!(
        dev_a
            .sync_with_lan_peer("127.0.0.1", port_b, Some("WinB".into()))
            .is_err()
    );

    // Re-enable syncWhileLocked on Main, then create & unlock a DIFFERENT identity ("Other") -> A MUST still be rejected!
    dev_b.unlock_selected_identity(None, pw).unwrap();
    dev_b.set_sync_while_locked(true).unwrap();
    dev_b.create_identity("Other", IdentityGlyph::Work, pw).unwrap();
    assert!(
        dev_a
            .sync_with_lan_peer("127.0.0.1", port_b, Some("WinB".into()))
            .is_err()
    );

    // Verify hourly tag rotation and blind KFR1 validator!
    let dk = [0x5Au8; 32];
    let dev_hex = "0123456789abcdef0123456789abcdef";
    let t1 = keyfold_windows::lan_peer::LanIdentity::discovery_tag(&dk, dev_hex, 500_000).unwrap();
    let t2 = keyfold_windows::lan_peer::LanIdentity::discovery_tag(&dk, dev_hex, 500_001).unwrap();
    assert!(t1.starts_with("kf3-"));
    assert_ne!(t1, t2);
    assert!(!keyfold_windows::sync::validate_blind_kfr1(
        b"{\"password\":\"plain\"}",
        &[0x11u8; 16],
        1,
        &"0".repeat(64)
    ));

    dev_b.stop_lan_server();
}

#[test]
fn test_locked_synology_hub_blind_sync_summary_fast_path_and_offline_unlock() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    // Minimal real HTTP server speaking Synology `keyfold-syncd` Protocol v0 + `/summary`
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let hub_port = listener.local_addr().unwrap().port();
    let _ = listener.set_nonblocking(true);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let root_wrap: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let list_calls = Arc::new(AtomicUsize::new(0));
    let objects_bg = Arc::clone(&objects);
    let wrap_bg = Arc::clone(&root_wrap);
    let list_bg = Arc::clone(&list_calls);

    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                raw.extend_from_slice(&buf[..n]);
                                if let Some(sep) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                    let head = String::from_utf8_lossy(&raw[..sep]);
                                    let clen = head
                                        .lines()
                                        .find_map(|l| {
                                            let lower = l.to_ascii_lowercase();
                                            lower
                                                .strip_prefix("content-length:")
                                                .and_then(|v| v.trim().parse::<usize>().ok())
                                        })
                                        .unwrap_or(0);
                                    if raw.len() >= sep + 4 + clen {
                                        break;
                                    }
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let Some(sep) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&raw[..sep]);
                    let first = head.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("").split('?').next().unwrap_or("");
                    let body = &raw[sep + 4..];

                    let (status, ctype, resp_body): (u16, &str, Vec<u8>) = if method == "GET" && path.ends_with("/summary") {
                        use sha2::Digest;
                        let map = objects_bg.lock().unwrap();
                        let ids: Vec<String> = map.keys().cloned().collect();
                        let mut hasher = sha2::Sha256::new();
                        for id in &ids {
                            hasher.update(id.as_bytes());
                            hasher.update(b"\n");
                        }
                        let digest = bytes_to_hex(&hasher.finalize());
                        let has_wrap = wrap_bg.lock().unwrap().is_some();
                        let j = json!({
                            "space": "sp_mock",
                            "object_count": ids.len(),
                            "object_digest": digest,
                            "has_root_wrap": has_wrap
                        })
                        .to_string();
                        (200, "application/json", j.into_bytes())
                    } else if method == "GET" && path.ends_with("/objects") {
                        list_bg.fetch_add(1, Ordering::SeqCst);
                        let ids: Vec<String> = objects_bg.lock().unwrap().keys().cloned().collect();
                        let j = json!({ "ids": ids, "next": Value::Null }).to_string();
                        (200, "application/json", j.into_bytes())
                    } else if method == "PUT" && path.contains("/objects/") {
                        let oid = path.rsplit('/').next().unwrap_or("").to_string();
                        objects_bg.lock().unwrap().insert(oid, body.to_vec());
                        (201, "application/octet-stream", Vec::new())
                    } else if method == "GET" && path.contains("/objects/") {
                        let oid = path.rsplit('/').next().unwrap_or("");
                        match objects_bg.lock().unwrap().get(oid) {
                            Some(b) => (200, "application/octet-stream", b.clone()),
                            None => (404, "application/json", b"{}".to_vec()),
                        }
                    } else if method == "PUT" && path.ends_with("/root-wrap") {
                        *wrap_bg.lock().unwrap() = Some(body.to_vec());
                        (201, "application/octet-stream", Vec::new())
                    } else {
                        (404, "application/json", b"{}".to_vec())
                    };
                    let header = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(&resp_body);
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let dir_a = TempVaultDir::new("kf-win-hub-lock-a");
    let dir_b = TempVaultDir::new("kf-win-hub-lock-b");
    let dev_a = VaultController::open(dir_a.path().to_path_buf(), Some("WinA".into()), None).unwrap();
    let dev_b = VaultController::open(dir_b.path().to_path_buf(), Some("WinB".into()), None).unwrap();
    let pw = "hub-locked-master-2026!";
    let hub_url = format!("http://127.0.0.1:{hub_port}");

    dev_a.create_identity("Main", IdentityGlyph::User, pw).unwrap();
    let (port_b, offer, _, code) = dev_b.start_receiving_pairing(0).unwrap();
    dev_a.complete_xwing_pairing_as_sender(&offer, &code, "127.0.0.1", port_b).unwrap();
    dev_b.stop_lan_server();

    // Both devices bind the same Synology Hub endpoint
    dev_a.bind_synology_hub(&hub_url, "kfd_a", true).unwrap();
    dev_b.unlock_selected_identity(None, pw).unwrap();
    dev_b.bind_synology_hub(&hub_url, "kfd_b", true).unwrap();
    dev_b.lock_current_session();

    // Device A saves a password and uploads to Hub
    dev_a
        .save_item(SaveItemInput {
            vault_id: None,
            existing_id: None,
            item_kind: VaultItemKind::Login,
            title: "Synology NAS".into(),
            domain: "nas.home.arpa".into(),
            domains: None,
            username: "admin".into(),
            password: "nas-pw-synced-while-locked!".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    dev_a.run_synology_async_sync().unwrap();

    // Device B (LOCKED!) calls `sync_synology_hub_while_locked` -> downloads blind ciphertext without VaultRootKey!
    let r1 = dev_b.sync_synology_hub_while_locked(None).unwrap();
    assert_eq!(r1.downloaded, 2); // default VaultRecord + Synology NAS item
    assert_eq!(dev_b.snapshot().unwrap().active_profile.unwrap().unverified_locked_object_count, 2);
    assert!(dev_b.snapshot().unwrap().items.is_empty());

    // Second locked poll hits `/summary` fast-path -> 0 extra `/objects` list calls!
    let lists_before = list_calls.load(Ordering::SeqCst);
    let r2 = dev_b.sync_synology_hub_while_locked(None).unwrap();
    assert_eq!(r2.uploaded, 0);
    assert_eq!(r2.downloaded, 0);
    assert_eq!(list_calls.load(Ordering::SeqCst), lists_before);

    // Shut down Hub completely -> unlock Device B offline -> password is already right there!
    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();
    dev_b.unlock_selected_identity(None, pw).unwrap();
    let snap_b = dev_b.snapshot().unwrap();
    assert_eq!(snap_b.active_profile.unwrap().unverified_locked_object_count, 0);
    assert_eq!(snap_b.items.len(), 1);
    assert_eq!(snap_b.items[0].password, "nas-pw-synced-while-locked!");
}

#[test]
fn test_kf_cli_cross_process_kfcli1_approval_masking_and_agent_lease_isolation() {
    use keyfold_native_host::desktop_ipc::DesktopRelay;
    use keyfold_native_host::tunnel::PendingClientHandshake;
    use keyfold_windows::cli_access::CliSettings;
    use keyfold_windows::cli_bridge::start_cli_bridge_server;
    use std::path::PathBuf;
    use std::process::Command;

    let kf_bin = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
        "../../core/target/debug/kf{}",
        std::env::consts::EXE_SUFFIX
    ));
    assert!(
        kf_bin.is_file(),
        "Build core/target/debug/kf first (`cd core && cargo build -p keyfold-cli --bin kf`)"
    );

    let tmp = TempVaultDir::new("cli-e2e");
    let pw = "win-cli-master-2026!";
    let vault = VaultController::open(tmp.0.clone(), Some("WinCLI".into()), None).unwrap();
    vault
        .create_identity("Dev Win", IdentityGlyph::Work, pw)
        .unwrap();

    let agent_vault = vault
        .create_vault("Agent-Dev", VaultIcon::Server, VaultColor::Emerald, "", false)
        .unwrap();
    let api_secret = "sk_win_live_112233445566";
    vault
        .save_item(SaveItemInput {
            vault_id: Some(agent_vault.id.clone()),
            existing_id: None,
            item_kind: VaultItemKind::ApiCredential,
            title: "OpenAI Dev".into(),
            domain: "api.openai.com".into(),
            domains: None,
            username: "ak_dev_01".into(),
            password: api_secret.into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta {
                provider: "OpenAI".into(),
                env_prefix: "OPENAI".into(),
                ..DevCredentialMeta::default()
            },
            sections: None,
        })
        .unwrap();
    vault
        .save_item(SaveItemInput {
            vault_id: None,
            existing_id: None,
            item_kind: VaultItemKind::Login,
            title: "Personal Bank".into(),
            domain: "bank.example".into(),
            domains: None,
            username: "me".into(),
            password: "bank-secret-password".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();

    let cli_server = start_cli_bridge_server(vault.clone()).unwrap();
    let ep = cli_server.endpoint.clone();

    // 1. Default opt-in disabled: CLI receives `cli_disabled` before user turns switch on!
    let disabled_out = Command::new(&kf_bin)
        .args(["--endpoint", &ep, "--json", "status"])
        .env_remove("KEYFOLD_SESSION")
        .output()
        .unwrap();
    assert!(!disabled_out.status.success());
    let disabled_stdout = String::from_utf8_lossy(&disabled_out.stdout);
    assert!(disabled_stdout.contains("cli_disabled"), "got: {disabled_stdout}");

    // 2. Cross-domain KFNM1 browser handshake MUST be rejected by KFCLI1 CLI bridge!
    {
        let mut relay = DesktopRelay::connect(&ep).unwrap();
        let browser_hello = PendingClientHandshake::initiate().unwrap();
        let bad_hello = serde_json::json!({
            "v": 1,
            "type": "hello",
            "protocol": "KFNM1",
            "client_epk_b64": browser_hello.client_epk_b64,
            "client_nonce_b64": browser_hello.client_nonce_b64,
        });
        let reply = relay.forward(&bad_hello.to_string()).unwrap();
        assert!(reply.contains("protocol_mismatch"), "got: {reply}");
    }

    // 3. Enable CLI bridge and lock vault -> test locked on-demand unlock + approve!
    vault
        .update_cli_settings(CliSettings {
            enabled: true,
            restrict_vaults: false,
            allowed_vault_ids: Vec::new(),
            auth_window_secs: 600,
            always_confirm_secret_read: true,
        })
        .unwrap();
    vault.lock_current_session();
    assert!(!vault.is_unlocked());

    let approve_vault = vault.clone();
    let approver = std::thread::spawn(move || {
        for _ in 0..200 {
            if let Ok(st) = approve_vault.cli_status()
                && let Some(id) = st.pointer("/pending/id").and_then(|v| v.as_str())
            {
                assert_eq!(st.pointer("/pending/isVaultLocked").and_then(|v| v.as_bool()), Some(true));
                // Wrong password must fail while keeping prompt open
                assert!(approve_vault.decide_cli_approval(id, true, Some("wrong"), true, None, false).is_err());
                // Correct password unlocks vault + approves!
                approve_vault.decide_cli_approval(id, true, Some(pw), true, None, false).unwrap();
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        panic!("never saw pending CLI approval");
    });

    let list_out = Command::new(&kf_bin)
        .args(["--endpoint", &ep, "--json", "item", "list", "--vault", "Agent-Dev"])
        .env_remove("KEYFOLD_SESSION")
        .output()
        .unwrap();
    approver.join().unwrap();
    assert!(list_out.status.success(), "stderr: {}", String::from_utf8_lossy(&list_out.stderr));
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_stdout.contains("OpenAI Dev"));
    assert!(!list_stdout.contains(api_secret));
    assert!(vault.is_unlocked());

    // 4. Inside auth window: `kf item get` redacts secrets & `kf run` masks stdout!
    let get_out = Command::new(&kf_bin)
        .args(["--endpoint", &ep, "--json", "item", "get", "OpenAI Dev", "--vault", "Agent-Dev"])
        .env_remove("KEYFOLD_SESSION")
        .output()
        .unwrap();
    assert!(get_out.status.success());
    let get_stdout = String::from_utf8_lossy(&get_out.stdout);
    assert!(get_stdout.contains("[REDACTED]"));
    assert!(!get_stdout.contains(api_secret));

    #[cfg(unix)]
    {
        let run_out = Command::new(&kf_bin)
            .args([
                "--endpoint",
                &ep,
                "run",
                "--item",
                "Agent-Dev/OpenAI Dev",
                "--",
                "/bin/sh",
                "-c",
                "printf 'secret=%s len=%d\\n' \"$OPENAI_SECRET_ACCESS_KEY\" \"${#OPENAI_SECRET_ACCESS_KEY}\"",
            ])
            .env_remove("KEYFOLD_SESSION")
            .output()
            .unwrap();
        assert!(run_out.status.success(), "stderr: {}", String::from_utf8_lossy(&run_out.stderr));
        let run_stdout = String::from_utf8_lossy(&run_out.stdout);
        assert!(run_stdout.contains("secret=<concealed by keyfold>"), "got: {run_stdout}");
        assert!(run_stdout.contains(&format!("len={}", api_secret.len())));
        assert!(!run_stdout.contains(api_secret));
    }

    // 5. Mint scoped Agent lease (`list,run` only on `Agent-Dev`) -> verify read & Personal vault denied!
    let approve_vault2 = vault.clone();
    let approver2 = std::thread::spawn(move || {
        for _ in 0..200 {
            if let Ok(st) = approve_vault2.cli_status()
                && let Some(id) = st.pointer("/pending/id").and_then(|v| v.as_str())
            {
                approve_vault2.decide_cli_approval(id, true, Some(pw), false, None, false).unwrap();
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        panic!("never saw pending session approval");
    });
    let auth_out = Command::new(&kf_bin)
        .args([
            "--endpoint", &ep, "--json", "auth",
            "--name", "WinAgent", "--vault", "Agent-Dev",
            "--allow", "list,run", "--ttl", "15m",
        ])
        .env_remove("KEYFOLD_SESSION")
        .output()
        .unwrap();
    approver2.join().unwrap();
    assert!(auth_out.status.success());
    let auth_json: serde_json::Value = serde_json::from_slice(&auth_out.stdout).unwrap();
    let token = auth_json["token"].as_str().unwrap().to_string();
    assert!(token.starts_with("kfs_"));

    let read_blocked = Command::new(&kf_bin)
        .args(["--endpoint", &ep, "--json", "read", "kf://Agent-Dev/OpenAI%20Dev/secret_key"])
        .env("KEYFOLD_SESSION", &token)
        .output()
        .unwrap();
    assert!(!read_blocked.status.success());
    assert!(String::from_utf8_lossy(&read_blocked.stdout).contains("scope_denied"));

    // Lock wipes Agent session immediately!
    let lock_out = Command::new(&kf_bin)
        .args(["--endpoint", &ep, "--json", "lock"])
        .env("KEYFOLD_SESSION", &token)
        .output()
        .unwrap();
    assert!(lock_out.status.success());
    assert!(!vault.is_unlocked());

    let after_lock = Command::new(&kf_bin)
        .args(["--endpoint", &ep, "--json", "item", "list"])
        .env("KEYFOLD_SESSION", &token)
        .output()
        .unwrap();
    assert!(!after_lock.status.success());
    assert!(String::from_utf8_lossy(&after_lock.stdout).contains("session_invalid"));

    drop(cli_server);
}

#[test]
fn test_multi_domain_subdomain_matching_and_offline_platform_recognition() {
    let tmp = TempVaultDir::new("kf-win-multidom");
    let vault = VaultController::open(tmp.path().to_path_buf(), Some("WinTest".into()), None).unwrap();
    vault
        .create_identity("个人", IdentityGlyph::User, "multi-dom-master-2026!")
        .unwrap();

    // 1. Multi-domain Apple login with URL normalization + blank title auto-recognized as "Apple"
    let apple = vault
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: None,
            item_kind: VaultItemKind::Login,
            title: String::new(),
            domain: String::new(),
            domains: Some(vec![
                "https://account.apple.com/sign-in".into(),
                "icloud.com".into(),
            ]),
            username: "alice@icloud.com".into(),
            password: "AppleMultiDomSecret#1".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    assert_eq!(apple.title, "Apple");
    assert_eq!(
        apple.domains,
        vec!["account.apple.com".to_string(), "icloud.com".to_string()]
    );

    // 2. Subdomain + secondary domain matching works, while phishing/homograph/multi-tenant blocked!
    assert_eq!(vault.accounts_for_domain("developer.apple.com").len(), 1);
    assert_eq!(vault.accounts_for_domain("apple.com").len(), 1);
    assert_eq!(vault.accounts_for_domain("www.icloud.com").len(), 1);
    assert!(vault.accounts_for_domain("apple.com.evil.net").is_empty());
    assert!(vault.accounts_for_domain("xn--pple-43d.com").is_empty());

    // 3. Domainless login is allowed and isolated from web autofill
    let local = vault
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: None,
            item_kind: VaultItemKind::Login,
            title: "Desktop Game".into(),
            domain: String::new(),
            domains: Some(vec![]),
            username: "player1".into(),
            password: "LocalGamePassword#1".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    assert!(local.domains.is_empty());

    // 4. Offline platform name suggestions (Chinese + English + fallback)
    assert_eq!(
        vault.suggest_platform_name(&["https://ram.console.aliyun.com".into()], None, "zh-Hans"),
        Some("阿里云".to_string())
    );
    assert_eq!(
        vault.suggest_platform_name(&["https://ram.console.aliyun.com".into()], None, "en"),
        Some("Alibaba Cloud".to_string())
    );
    assert_eq!(
        vault.suggest_platform_name(&["login.my-app.co.uk".into()], None, "zh-Hans"),
        Some("My App".to_string())
    );

    // 5. Lock & unlock round-trip preserves all domains in KFR1 encrypted storage
    vault.lock_current_session();
    vault
        .unlock_selected_identity(None, "multi-dom-master-2026!")
        .unwrap();
    assert_eq!(vault.accounts_for_domain("www.icloud.com").len(), 1);
    assert_eq!(vault.accounts_for_domain("developer.apple.com").len(), 1);
}

#[test]
fn test_archive_recently_deleted_30_day_retention_http_api_and_p2p_sync() {
    let dir_a = TempVaultDir::new("kf-win-lifecycle-a");
    let dir_b = TempVaultDir::new("kf-win-lifecycle-b");
    let dev_a = VaultController::open(dir_a.path().to_path_buf(), Some("WinA".into()), None).unwrap();
    let dev_b = VaultController::open(dir_b.path().to_path_buf(), Some("WinB".into()), None).unwrap();
    let pw = "win-lifecycle-2026!";

    dev_a.create_identity("Lifecycle", IdentityGlyph::User, pw).unwrap();
    let keep = dev_a
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: None,
            item_kind: VaultItemKind::Login,
            title: "GitHub".into(),
            domain: "github.com".into(),
            domains: None,
            username: "keep@dev".into(),
            password: "pw1".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let arch = dev_a
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: None,
            item_kind: VaultItemKind::Login,
            title: "Old Jira".into(),
            domain: "jira-archive.test".into(),
            domains: None,
            username: "arch@dev".into(),
            password: "pw2".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let trash = dev_a
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: None,
            item_kind: VaultItemKind::Login,
            title: "Temp Portal".into(),
            domain: "temp-portal.test".into(),
            domains: None,
            username: "trash@dev".into(),
            password: "pw3".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let perm = dev_a
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: None,
            item_kind: VaultItemKind::Login,
            title: "Burn After".into(),
            domain: "burn-after.test".into(),
            domains: None,
            username: "burn@dev".into(),
            password: "pw4".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();

    // 1. Exercise hardened Desktop UI HTTP API for archive, unarchive, delete, restore, permanent-delete
    let srv = start_desktop_ui_server(std::sync::Arc::clone(&dev_a)).unwrap();
    let boot_path = srv
        .bootstrap_url
        .split_once(&format!("127.0.0.1:{}", srv.port))
        .unwrap()
        .1
        .to_string();
    assert_eq!(http_request(srv.port, "GET", &boot_path, None, &[], None).status, 200);
    let cookie = format!("kf_sid={}", srv.session_cookie);
    let auth = [
        ("Cookie", cookie.as_str()),
        ("X-Keyfold-CSRF", srv.csrf_token.as_str()),
    ];

    let r_arch = http_request(
        srv.port,
        "POST",
        "/api/items/archive",
        None,
        &auth,
        Some(&json!({ "itemId": arch.id }).to_string()),
    );
    assert_eq!(r_arch.status, 200);
    assert!(dev_a.accounts_for_domain("jira-archive.test").is_empty());
    assert_eq!(dev_a.snapshot().unwrap().archived_items.len(), 1);
    assert_eq!(dev_a.snapshot().unwrap().items.len(), 3);

    let r_unarch = http_request(
        srv.port,
        "POST",
        "/api/items/unarchive",
        None,
        &auth,
        Some(&json!({ "itemId": arch.id }).to_string()),
    );
    assert_eq!(r_unarch.status, 200);
    assert_eq!(dev_a.accounts_for_domain("jira-archive.test").len(), 1);
    assert!(dev_a.snapshot().unwrap().archived_items.is_empty());
    dev_a.archive_item(&arch.id).unwrap();

    // 2. Soft delete -> Recently Deleted (30-day retention) -> Restore -> Delete again
    let r_del = http_request(
        srv.port,
        "POST",
        "/api/items/delete",
        None,
        &auth,
        Some(&json!({ "itemId": trash.id }).to_string()),
    );
    assert_eq!(r_del.status, 200);
    assert!(dev_a.accounts_for_domain("temp-portal.test").is_empty());
    assert_eq!(dev_a.snapshot().unwrap().deleted_items.len(), 1);

    let r_res = http_request(
        srv.port,
        "POST",
        "/api/items/restore",
        None,
        &auth,
        Some(&json!({ "itemId": trash.id }).to_string()),
    );
    assert_eq!(r_res.status, 200);
    assert_eq!(dev_a.accounts_for_domain("temp-portal.test").len(), 1);
    assert!(dev_a.snapshot().unwrap().deleted_items.is_empty());

    let t0 = keyfold_windows::models::now_unix_ms();
    dev_a.delete_item_at(&trash.id, t0).unwrap();
    dev_a.delete_item_at(&perm.id, t0).unwrap();
    assert_eq!(dev_a.snapshot().unwrap().deleted_items.len(), 2);

    // 3. Permanent delete via HTTP API
    let r_perm = http_request(
        srv.port,
        "POST",
        "/api/items/permanent-delete",
        None,
        &auth,
        Some(&json!({ "itemId": perm.id }).to_string()),
    );
    assert_eq!(r_perm.status, 200);
    assert_eq!(dev_a.snapshot().unwrap().deleted_items.len(), 1);
    assert_eq!(dev_a.snapshot().unwrap().deleted_items[0].id, trash.id);

    // 4. Lock wipes archived & deleted from memory; unlock reconstructs faithfully
    dev_a.lock_current_session();
    let locked_snap = dev_a.snapshot().unwrap();
    assert!(locked_snap.items.is_empty());
    assert!(locked_snap.archived_items.is_empty());
    assert!(locked_snap.deleted_items.is_empty());
    dev_a.unlock_selected_identity(None, pw).unwrap();
    let unlocked_snap = dev_a.snapshot().unwrap();
    assert_eq!(unlocked_snap.items.len(), 1);
    assert_eq!(unlocked_snap.items[0].id, keep.id);
    assert_eq!(unlocked_snap.archived_items.len(), 1);
    assert_eq!(unlocked_snap.archived_items[0].id, arch.id);
    assert_eq!(unlocked_snap.deleted_items.len(), 1);
    assert_eq!(unlocked_snap.deleted_items[0].id, trash.id);

    // 5. Real LAN P2P sync replicates active, archived, recently deleted & permanently deleted states
    let (port_b, offer, _fp_b, code_b) = dev_b.start_receiving_pairing(0).unwrap();
    dev_a.complete_xwing_pairing_as_sender(&offer, &code_b, "127.0.0.1", port_b).unwrap();
    dev_b.unlock_selected_identity(None, pw).unwrap();
    let port_a = dev_a.start_lan_server(0).unwrap();
    dev_b.sync_with_lan_peer("127.0.0.1", port_a, Some("WinA".into())).unwrap();
    let snap_b = dev_b.snapshot().unwrap();
    assert_eq!(snap_b.items.len(), 1);
    assert_eq!(snap_b.items[0].id, keep.id);
    assert_eq!(snap_b.archived_items.len(), 1);
    assert_eq!(snap_b.archived_items[0].id, arch.id);
    assert_eq!(snap_b.deleted_items.len(), 1);
    assert_eq!(snap_b.deleted_items[0].id, trash.id);

    // 6. 30-day automatic expiration purges expired Recently Deleted items permanently
    let day_ms = 24 * 60 * 60 * 1000;
    assert_eq!(dev_a.purge_expired_deleted_items_at(t0 + 29 * day_ms).unwrap(), 0);
    assert_eq!(dev_a.snapshot().unwrap().deleted_items.len(), 1);
    assert_eq!(dev_a.purge_expired_deleted_items_at(t0 + 30 * day_ms + 60_000).unwrap(), 1);
    assert!(dev_a.snapshot().unwrap().deleted_items.is_empty());

    // 7. Delete archived item & empty Recently Deleted via HTTP API
    dev_a.delete_item(&arch.id).unwrap();
    assert!(dev_a.snapshot().unwrap().archived_items.is_empty());
    assert_eq!(dev_a.snapshot().unwrap().deleted_items.len(), 1);
    let r_empty = http_request(srv.port, "POST", "/api/items/empty-trash", None, &auth, Some("{}"));
    assert_eq!(r_empty.status, 200);
    assert!(dev_a.snapshot().unwrap().deleted_items.is_empty());

    srv.stop();
    dev_a.stop_lan_server();
    dev_b.stop_lan_server();
}
