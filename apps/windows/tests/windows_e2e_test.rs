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
use keyfold_windows::desktop_server::{SESSION_COOKIE, start_desktop_ui_server};
use keyfold_windows::models::{
    DevCredentialMeta, ExtraField, ExtraFieldType, FieldSection, HonestSyncState, IdentityGlyph,
    SyncChannelKind, VaultColor, VaultDeleteStrategy, VaultIcon, VaultItemKind, bytes_to_hex,
};
use keyfold_windows::platform_win::{NATIVE_HOST_NAME, build_native_host_manifest, is_valid_chrome_extension_id};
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
    assert!(db.quick_copy_snippet().is_none());
    assert_eq!(db.dev_meta.host, "pg-prod.internal");
    assert_eq!(db.dev_meta.database_name, "orders_prod");
    assert_eq!(db.dev_meta.ssl_mode, "require");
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
fn test_import_cannot_name_an_existing_item() {
    let dir = TempVaultDir::new("kf-win-stale-replace");
    let vc = VaultController::open(dir.path().to_path_buf(), Some("Surface Pro 11".into()), None)
        .unwrap();
    vc.create_identity("版本校验", IdentityGlyph::User, "win-master-pw-1!")
        .unwrap();
    let note = |existing_id: Option<String>, body: &str| SaveItemInput {
        vault_id: None,
        existing_id,
        item_kind: VaultItemKind::SecureNote,
        title: "Wi-Fi".into(),
        domain: String::new(),
        domains: None,
        username: String::new(),
        password: String::new(),
        totp_secret: String::new(),
        notes: body.into(),
        dev_meta: DevCredentialMeta::default(),
        sections: None,
    };
    let first = vc.save_item(note(None, "first")).unwrap();
    // Even a valid existing ID must be refused by the import adapter.
    let edited = vc.save_item(note(Some(first.id.clone()), "edited elsewhere")).unwrap();
    assert_ne!(first.revision_id_base64, edited.revision_id_base64);

    let attempt = vc.create_item_for_migration_session(
        note(Some(first.id.clone()), "from the import"), None, None, true, false,
    );
    assert!(attempt.is_err());
    let stored = vc.snapshot().unwrap().items.into_iter().find(|i| i.id == first.id).unwrap();
    assert_eq!(stored.notes, "edited elsewhere");
    assert_eq!(stored.revision_id_base64, edited.revision_id_base64);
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

/// Three devices change the same items before they sync. A version that was deleted for good holds
/// nothing: it is never offered, and the only version left with content stays without a question.
#[test]
fn a_version_deleted_for_good_is_no_choice_in_a_conflict() {
    use keyfold_windows::migration_bridge::commit_stored_preview;

    let dirs = ["a", "b", "c"].map(|name| TempVaultDir::new(&format!("kf-win-purged-{name}")));
    let open = |dir: &TempVaultDir| VaultController::open(dir.path().to_path_buf(), Some("PC".into()), None).unwrap();
    // Brings over what is not there yet: the whole vault at first, new versions later.
    let copy_missing = |from: &TempVaultDir, to: &TempVaultDir| {
        let mut files = Vec::new();
        walk_files(from.path(), &mut files);
        for file in files {
            let target = to.path().join(file.strip_prefix(from.path()).unwrap());
            if !target.exists() {
                fs::create_dir_all(target.parent().unwrap()).unwrap();
                fs::copy(&file, &target).unwrap();
            }
        }
    };
    let sync = |devices: [&VaultController; 3]| {
        for (from, to) in [(1, 0), (2, 0), (0, 1), (0, 2)] {
            copy_missing(&dirs[from], &dirs[to]);
        }
        for device in devices {
            device.lock_current_session();
            device.unlock_selected_identity(None, EXCLUSIVE_IMPORT_PW).unwrap();
        }
    };
    let save = |device: &VaultController, id: Option<&String>, title: &str, password: &str| {
        let input = exclusive_import_login(id.cloned(), title, &format!("{title}.example"), password);
        device.save_item(SaveItemInput { username: format!("{title}-user"), ..input }).unwrap().id
    };

    let a = open(&dirs[0]);
    a.create_identity("个人", IdentityGlyph::User, EXCLUSIVE_IMPORT_PW).unwrap();
    let titles = ["Kept", "Both", "Archived", "Trashed", "Shelved"];
    let [kept, both, archived, trashed, shelved] = titles.map(|title| save(&a, None, title, "old"));
    let merged: Vec<String> = (0..9).map(|n| save(&a, None, &format!("Merged{n}"), "old")).collect();
    copy_missing(&dirs[0], &dirs[1]);
    copy_missing(&dirs[0], &dirs[2]);
    let (b, c) = (open(&dirs[1]), open(&dirs[2]));
    for device in [&b, &c] {
        device.unlock_selected_identity(None, EXCLUSIVE_IMPORT_PW).unwrap();
    }

    for id in [&kept, &both, &archived] {
        c.delete_item(id).unwrap();
        c.permanently_delete_item(id).unwrap();
    }
    for id in [&trashed, &shelved] {
        c.delete_item(id).unwrap();
    }
    save(&a, Some(&both), "Both", "from a");
    save(&b, Some(&both), "Both", "from b");
    save(&b, Some(&kept), "Kept", "Kept-pw");
    save(&b, Some(&trashed), "Trashed", "from b");
    for id in [&archived, &shelved] {
        b.archive_item(id).unwrap();
    }
    sync([&a, &b, &c]);

    let choices = |device: &VaultController| -> BTreeMap<String, Vec<String>> {
        let conflicts = device.snapshot().unwrap().conflicts;
        conflicts.into_iter().map(|conflict| {
            let mut passwords: Vec<_> = conflict.branches.into_iter().map(|version| version.password).collect();
            passwords.sort();
            (conflict.item_title, passwords)
        }).collect()
    };
    let expected = BTreeMap::from([
        ("Both".to_string(), vec!["from a".to_string(), "from b".to_string()]),
        ("Trashed".to_string(), vec!["from b".to_string(), "old".to_string()]),
        ("Shelved".to_string(), vec!["old".to_string(), "old".to_string()]),
    ]);
    for device in [&a, &b, &c] {
        assert_eq!(choices(device), expected);
        let snap = device.snapshot().unwrap();
        assert_eq!(snap.items.iter().find(|item| item.id == kept).unwrap().password, "Kept-pw");
        assert_eq!(snap.archived_items.iter().map(|item| &item.password).collect::<Vec<_>>(), ["old", "old"]);
    }

    // Not even by its ID can the empty version be saved over the item.
    for id in [&kept, &both] {
        let snap = a.snapshot().unwrap();
        let item = snap.items.iter().find(|item| item.id == *id).unwrap();
        let offered = snap.conflicts.iter().flat_map(|conflict| &conflict.branches).chain([item]);
        let offered: Vec<_> = offered.filter_map(|version| version.revision_id_bytes()).collect();
        let empty = item.head_revision_ids.iter().find(|head| !offered.contains(head)).unwrap();
        let empty = Base64::encode_string(empty);
        let blank = String::new;
        a.resolve_conflict_from_revision(
            id, Some(&empty), blank(), blank(), blank(), blank(), blank(), Vec::new(), None, None,
        ).unwrap_err();
        assert_eq!(a.snapshot().unwrap().items.iter().find(|item| item.id == *id).unwrap().password, item.password);
    }

    // Choosing one of the others settles it everywhere.
    let snap = a.snapshot().unwrap();
    let conflict = snap.conflicts.iter().find(|conflict| conflict.id == both).unwrap();
    let chosen = conflict.branches.iter().find(|version| version.password == "from b").unwrap();
    a.resolve_conflict_from_revision(
        &both, Some(&chosen.revision_id_base64), chosen.title.clone(), chosen.domains.join(","), chosen.username.clone(),
        chosen.password.clone(), chosen.notes.clone(), chosen.sections.clone(), None, None,
    ).unwrap();
    sync([&a, &b, &c]);
    for device in [&a, &b, &c] {
        assert_eq!(choices(device).into_keys().collect::<Vec<_>>(), ["Shelved", "Trashed"]);
        assert_eq!(device.snapshot().unwrap().items.iter().find(|item| item.id == both).unwrap().password, "from b");
    }

    // An import knows the item that is left, too.
    let (preview, epoch) = exclusive_import_preview(&a, &[("", "Kept")]);
    let report = commit_stored_preview(&a, &preview, Some(epoch), "skip", "single", None).unwrap();
    assert_eq!((report.imported_count, report.skipped_count), (0, 1), "{:?}", report.errors);

    for device in [&a, &b] {
        for (n, id) in merged.iter().enumerate() {
            if n < 6 {
                save(device, Some(id), &format!("Merged{n}"), "new");
            } else {
                device.delete_item(id).unwrap();
            }
        }
    }
    // Whoever still wants it gone deletes it once more. Now no other version is left.
    // Of the rest, the version deleted for good is the latest.
    for id in merged.iter().chain([&kept]) {
        c.delete_item(id).unwrap();
        c.permanently_delete_item(id).unwrap();
    }
    sync([&a, &b, &c]);
    for device in [&a, &b, &c] {
        let snap = device.snapshot().unwrap();
        let shown = snap.items.iter().chain(&snap.archived_items).chain(&snap.deleted_items);
        assert!(shown.chain(snap.conflicts.iter().flat_map(|conflict| &conflict.branches)).all(|item| item.id != kept));
    }

    // Both other devices still have a version of the rest. The empty one does not take its place in a merge:
    // one step puts the item away, or brings it back.
    for id in &merged[..3] {
        a.archive_item(id).unwrap();
    }
    for id in &merged[3..6] {
        a.delete_item(id).unwrap();
    }
    for id in &merged[6..] {
        a.restore_deleted_item(id).unwrap();
    }
    assert_eq!(choices(&a).into_keys().collect::<Vec<_>>(), ["Shelved", "Trashed"]);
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
fn desktop_preferences_work_before_unlock_and_survive_a_new_ui_origin() {
    let dir = TempVaultDir::new("kf-win-preferences");
    let vault = VaultController::open(dir.path().to_owned(), None, None).unwrap();
    let ui = start_desktop_ui_server(vault.clone()).unwrap();
    let cookie = format!("{SESSION_COOKIE}={}", ui.session_cookie);
    let auth = [("Cookie", cookie.as_str()), ("X-Keyfold-CSRF", ui.csrf_token.as_str())];
    let endpoint = "/api/preferences";
    let choice = json!({ "language": "zh-Hant", "appearance": "dark" });
    let body = choice.to_string();
    assert_eq!(http_request(ui.port, "GET", endpoint, None, &[], None).status, 401);
    assert_eq!(http_request(ui.port, "POST", endpoint, None, &[], Some(&body)).status, 401);
    assert_eq!(http_request(ui.port, "POST", endpoint, None, &auth, Some(&body)).status, 200);
    for invalid in [
        json!({ "language": "xx", "appearance": "system" }),
        json!({ "language": "en", "appearance": "invalid" }),
        json!({ "language": "system", "appearance": "light", "extra": 0 }),
    ] {
        assert_eq!(http_request(ui.port, "POST", endpoint, None, &auth, Some(&invalid.to_string())).status, 400);
    }
    let other = start_desktop_ui_server(vault).unwrap();
    let cookie = format!("{SESSION_COOKIE}={}", other.session_cookie);
    let headers = [("Cookie", cookie.as_str()), ("X-Keyfold-CSRF", other.csrf_token.as_str())];
    let saved = http_request(other.port, "GET", endpoint, None, &headers, None);
    assert_eq!(serde_json::from_str::<Value>(&saved.body).unwrap()["data"], choice);
}

#[test]
fn desktop_shortcuts_persist_locally_and_reject_stale_or_conflicting_edits() {
    let dir = TempVaultDir::new("kf-win-shortcuts");
    let vault = VaultController::open(dir.path().to_owned(), None, None).unwrap();
    vault.create_identity("Test", IdentityGlyph::User, "shortcuts-only-test!").unwrap();
    let epoch = vault.active_unlocked_session_epoch().unwrap();
    let ui = start_desktop_ui_server(vault.clone()).unwrap();
    let cookie = format!("{SESSION_COOKIE}={}", ui.session_cookie);
    let auth = [("Cookie", cookie.as_str()), ("X-Keyfold-CSRF", ui.csrf_token.as_str())];
    let endpoint = "/api/shortcuts";
    let edit = |action: &str, code: u16| {
        let body = json!({ "action": action, "code": code, "sessionEpoch": epoch });
        let response = http_request(ui.port, "POST", endpoint, None, &auth, Some(&body.to_string()));
        serde_json::from_str::<Value>(&response.body).unwrap()
    };
    assert_eq!(http_request(ui.port, "GET", endpoint, None, &[], None).status, 401);
    let original = http_request(ui.port, "GET", endpoint, None, &auth, None);
    let original: Value = serde_json::from_str(&original.body).unwrap();
    assert_eq!(original["data"]["rows"].as_array().unwrap().len(), 10);
    assert_eq!(original["data"]["settingsKey"], 0x12c);
    assert_eq!(original["data"]["rows"][9], json!({
        "action": "settings", "code": 0, "global": true, "unavailable": false
    }));
    assert_eq!(edit("settings", 0x12c)["errorKey"], "shortcut.reserved");
    assert_eq!(edit("settings", 0x34c)["errorKey"], "shortcut.duplicate");
    assert_eq!(edit("lock", 0x34c)["errorKey"], "shortcut.duplicate");
    assert_eq!(edit("lock", 0x143)["errorKey"], "shortcut.reserved");
    assert_eq!(edit("lock", 0x4c)["errorKey"], "shortcut.invalid");
    assert_eq!(edit("unknown", 0)["errorKey"], "shortcut.invalid");
    assert_eq!(edit("lock", 0x54b)["ok"], true);
    let cleared = edit("newItem", 0);
    assert_eq!(cleared["data"]["revision"], 2);
    let other = start_desktop_ui_server(vault.clone()).unwrap();
    let other_cookie = format!("{SESSION_COOKIE}={}", other.session_cookie);
    let headers = [("Cookie", other_cookie.as_str()), ("X-Keyfold-CSRF", other.csrf_token.as_str())];
    let saved = http_request(other.port, "GET", endpoint, None, &headers, None);
    let saved: Value = serde_json::from_str(&saved.body).unwrap();
    assert_eq!(saved["data"]["rows"], cleared["data"]["rows"]);
    assert_eq!(edit("reset", 0)["data"]["rows"], original["data"]["rows"]);
    vault.lock_current_session();
    assert_eq!(edit("lock", 0)["errorKey"], "extension.locked");
    vault.unlock_selected_identity(None, "shortcuts-only-test!").unwrap();
    assert_eq!(edit("lock", 0)["errorKey"], "extension.locked");
}

#[test]
fn test_extension_installer_requires_ui_auth_unlock_and_a_known_browser() {
    let dir = TempVaultDir::new("kf-win-extension");
    let vault = VaultController::open(dir.path().to_owned(), None, None).unwrap();
    let ui = start_desktop_ui_server(vault.clone()).unwrap();
    let cookie = format!("{SESSION_COOKIE}={}", ui.session_cookie);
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
    assert_eq!(status["data"], json!({
        "activeConnections": 1, "lastSasCode":"123 456", "locked":false, "pending":null,
        "sessionEpoch":vault.active_unlocked_session_epoch().unwrap(),
        "isImportInProgress":false, "importGeneration":0,
        "contentGeneration":vault.snapshot().unwrap().content_generation,
    }));
}

#[test]
fn test_hardened_desktop_ui_server_bootstrap_csrf_and_api_roundtrip() {
    let dir = TempVaultDir::new("kf-win-ui");
    let vc =
        VaultController::open(dir.path().to_path_buf(), Some("WinUI Test".into()), None).unwrap();
    let srv = start_desktop_ui_server(vc.clone()).unwrap();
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

    let assess = |password: &str| -> Value {
        let body = json!({ "password": password, "identityName": "WinUI测试身份" }).to_string();
        let r = http_request(srv.port, "POST", "/api/master-password/assess", None, &auth_headers, Some(&body));
        serde_json::from_str::<Value>(&r.body).unwrap()["data"].clone()
    };
    assert_eq!(assess("vT9#kq"), json!({ "level": 1, "missing": 6, "accepted": false }));
    assert_eq!(assess("password1234"), json!({ "level": 1, "missing": 0, "accepted": false }));
    let r_suggest = http_request(srv.port, "POST", "/api/master-password/suggest", None, &auth_headers, Some("{}"));
    let suggested: Value = serde_json::from_str(&r_suggest.body).unwrap();
    assert_eq!(assess(suggested["data"]["password"].as_str().unwrap())["level"], 4);
    let r_weak = http_request(
        srv.port, "POST", "/api/identities/create", None, &auth_headers,
        Some(&json!({ "displayName": "Weak", "glyph": "work", "masterPassword": "password1234" }).to_string()),
    );
    assert_eq!(r_weak.status, 400);
    assert_eq!(serde_json::from_str::<Value>(&r_weak.body).unwrap()["errorKey"], "masterPassword.guessable");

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
                "masterPassword": "synthetic-ui-phrase-1!"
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

    // 7. OTP parse endpoint (standalone / paired-delimiter otpauth:// URI, prose rejection & HOTP rejection)
    let r_otp = http_request(
        srv.port,
        "POST",
        "/api/otp/parse",
        None,
        &auth_headers,
        Some(
            &json!({
                "text": "<otpauth://totp/GitHub:alice%40example.com?secret=gezd-gnbv-gy3t-qojq-gezd-gnbv-gy3t-qojq&issuer=GitHub>"
            })
            .to_string(),
        ),
    );
    assert_eq!(r_otp.status, 200);
    let otp_parsed: Value = serde_json::from_str(&r_otp.body).unwrap();
    assert_eq!(otp_parsed["ok"], true);
    // What is handed to the editor is the code as a save stores it: with whose it is and its
    // settings, and without outer paired delimiters.
    assert_eq!(
        otp_parsed["data"]["secret"],
        "otpauth://totp/GitHub:alice%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub&algorithm=SHA1&digits=6&period=30"
    );
    assert_eq!(otp_parsed["data"]["issuer"], "GitHub");
    assert_eq!(otp_parsed["data"]["account"], "alice@example.com");
    assert_eq!(otp_parsed["data"]["liveCode"].as_str().unwrap().len(), 6);

    // Surrounding prose MUST be rejected cleanly under strict standalone OTP import (A2).
    let r_prose = http_request(
        srv.port,
        "POST",
        "/api/otp/parse",
        None,
        &auth_headers,
        Some(
            &json!({
                "text": "2FA link: otpauth://totp/GitHub:alice%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub"
            })
            .to_string(),
        ),
    );
    assert_eq!(r_prose.status, 400);

    let r_hotp = http_request(
        srv.port,
        "POST",
        "/api/otp/parse",
        None,
        &auth_headers,
        Some(&json!({ "text": "otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP&counter=1" }).to_string()),
    );
    assert_eq!(r_hotp.status, 400);

    // Batch TOTP endpoint computes multiple fields in ONE HTTP request (`F871`).
    let r_batch_otp = http_request(
        srv.port,
        "POST",
        "/api/items/totp/batch",
        None,
        &auth_headers,
        Some(
            &json!({
                "secrets": [
                    "JBSWY3DPEHPK3PXP",
                    "otpauth://totp/ACME:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60",
                    "not-a-valid-seed!!!"
                ]
            })
            .to_string(),
        ),
    );
    assert_eq!(r_batch_otp.status, 200);
    let batch_json: Value = serde_json::from_str(&r_batch_otp.body).unwrap();
    let batch_results = batch_json["data"]["results"].as_array().unwrap();
    assert_eq!(batch_results.len(), 3);
    assert_eq!(batch_results[0]["digits"].as_str().unwrap().len(), 6);
    assert_eq!(batch_results[1]["digits"].as_str().unwrap().len(), 8);
    assert!(batch_results[2].is_null());
    assert_eq!(batch_results[0]["period"], 30);
    assert_eq!(batch_results[1]["period"], 60);
    let single = http_request(
        srv.port, "POST", "/api/items/totp", None, &auth_headers,
        Some(&json!({ "secret": "otpauth://totp/Site?secret=JBSWY3DPEHPK3PXP&period=15" }).to_string()),
    );
    let single: Value = serde_json::from_str(&single.body).unwrap();
    assert_eq!(single["data"]["period"], 15);

    // Replacing one selection must invalidate it before reading the new file,
    // while a separate selection in the same session remains usable.
    let temp = TempVaultDir::new("kf-preview-file");
    let source = temp.path().join("test.cxf");
    fs::write(&source, exclusive_import_cxf(&[("", "Preview Only")])).unwrap();
    let preview = |body: Value| {
        let r = http_request(srv.port, "POST", "/api/migration/preview-file", None, &auth_headers, Some(&body.to_string()));
        serde_json::from_str::<Value>(&r.body).unwrap()
    };
    let first = preview(json!({"providerId":"cxf","localPath":source}));
    let separate = preview(json!({"providerId":"cxf","localPath":source}));
    let first_id = first["data"]["previewId"].as_str().unwrap();
    let other_id = separate["data"]["previewId"].as_str().unwrap();
    let epoch = first["data"]["sessionEpoch"].as_u64().unwrap();
    // One client is still parsing. Selecting a file that fails in a second
    // window replaces only that window's request, even before either publishes.
    let (_, pending) = vc.begin_migration_preview_request(Some(epoch)).unwrap();
    let other_window = Uuid::new_v4().to_string();
    let error = preview(json!({"providerId":"cxf", "sessionEpoch":epoch, "replacesPreviewId":first_id,
                              "selectionId":other_window,
                              "localPath":temp.path().join("missing.cxf")}));
    assert_eq!(error["ok"], false);
    let delayed = keyfold_windows::migration_bridge::preview_from_bytes_with_request(
        &vc, "cxf", "delayed.cxf", &fs::read(&source).unwrap(), Some(epoch), Some(pending), None, None, None,
    ).unwrap();
    assert!(delayed["previewId"].is_string());
    let commit = |id: &str| {
        let body = json!({"previewId":id, "sessionEpoch":epoch, "dedupPolicy":"skip", "vaultMode":"single"});
        let r = http_request(srv.port, "POST", "/api/migration/commit", None, &auth_headers, Some(&body.to_string()));
        serde_json::from_str::<Value>(&r.body).unwrap()
    };
    assert_eq!(commit(first_id)["ok"], false);
    // Changing providers in a window with no preview must not discard another window's selection.
    let clear = http_request(srv.port, "POST", "/api/migration/clear-preview", None, &auth_headers, Some("{}"));
    assert_eq!(serde_json::from_str::<Value>(&clear.body).unwrap()["ok"], true);
    assert_eq!(commit(other_id)["ok"], true);
    assert!(source.exists());

    // Client choice order takes precedence over HTTP arrival. The window has
    // not seen the previous id, so replacement/clear must find it by owner.
    let choose = |seq: u64| preview(json!({
        "providerId": "cxf", "sessionEpoch":epoch, "selectionId":other_window,
        "selectionSeq":seq, "localPath":source,
    }));
    let undisplayed = choose(1);
    let latest = choose(3);
    let latest_id = latest["data"]["previewId"].as_str().unwrap();
    assert_eq!(commit(undisplayed["data"]["previewId"].as_str().unwrap())["ok"], false);
    assert_eq!(choose(2)["ok"], false);
    let clear_for = |seq: u64| {
        let body = json!({"sessionEpoch":epoch,"selectionId":other_window,"selectionSeq":seq});
        http_request(srv.port, "POST", "/api/migration/clear-preview", None, &auth_headers, Some(&body.to_string()))
    };
    assert_eq!(clear_for(2).status, 200);
    assert_eq!(commit(latest_id)["ok"], true);
    let hidden = choose(4);
    assert_eq!(clear_for(6).status, 200);
    assert_eq!(choose(5)["ok"], false);
    assert_eq!(commit(hidden["data"]["previewId"].as_str().unwrap())["ok"], false);

    // The active UI language belongs to the selection. Preview, retargeting
    // and saving the same untitled record must all see the very same title.
    let untitled = temp.path().join("untitled.cxf");
    let fixture = json!({"accounts":[{"items":[{"credentials":[{"type":"generated-password","value":"fixture"}]}]}]});
    fs::write(&untitled, fixture.to_string()).unwrap();
    for expected_duplicate in [false, true] {
        let view = preview(json!({"providerId":"cxf", "localPath":untitled, "defaultItemTitle":"Untitled Item"}));
        let data = &view["data"];
        assert_eq!(data["items"][0]["title"], "Untitled Item");
        let id = data["previewId"].as_str().unwrap();
        let home = vc.snapshot().unwrap().default_vault_id.unwrap();
        let flags = keyfold_windows::migration_bridge::duplicate_flags_for_target(&vc, id, epoch, Some(&home)).unwrap();
        assert_eq!(flags, [expected_duplicate]);
        assert_eq!(commit(id)["ok"], true);
        assert_eq!(vc.snapshot().unwrap().items.iter().filter(|it| it.title == "Untitled Item").count(), 1);
    }

    // A delayed or not-yet-valid code cannot be copied, even on the preview path.
    for (seq, window) in [json!({"start": 0, "end": 1}), json!({"start": 8_000_000_000_000_u64, "end": 8_000_000_060_000_u64})].into_iter().enumerate() {
        let stale = http_request(
            srv.port, "POST", "/api/clipboard/copy", None, &auth_headers,
            Some(&json!({"secret":"000000", "otpWindow":window, "sessionEpoch":epoch, "copySequence":seq+1}).to_string()),
        );
        let data: Value = serde_json::from_str(&stale.body).unwrap();
        assert_eq!(data["data"]["copied"], false);
        assert_eq!(data["data"]["expired"], true);
    }
    #[cfg(not(windows))]
    {
        let copy = http_request(
            srv.port, "POST", "/api/clipboard/copy", None, &auth_headers,
            Some(&json!({ "secret": "preview", "ttlSeconds": 45, "sessionEpoch":epoch, "copySequence":3 }).to_string()),
        );
        let result: Value = serde_json::from_str(&copy.body).unwrap();
        assert_eq!(result["data"]["copied"], false);

        // Deliver a later click first, then the delayed request. Both are in-period.
        let send = |sequence: u64, session: u64| {
            let body = json!({"secret":"000000","sessionEpoch":session,"copySequence":sequence,
                              "otpWindow":{"start":0,"end":8_000_000_000_000_u64}});
            let r = http_request(srv.port, "POST", "/api/clipboard/copy", None, &auth_headers, Some(&body.to_string()));
            serde_json::from_str::<Value>(&r.body).unwrap()["data"].clone()
        };
        assert_eq!(send(5, epoch)["superseded"], false);
        assert_eq!(send(4, epoch)["superseded"], true);
        assert_eq!(send(6, epoch + 1)["superseded"], true);
        assert_eq!(send(6, epoch)["superseded"], false);
        let r = http_request(srv.port, "GET", "/api/state", None, &auth_headers, None);
        assert_eq!(serde_json::from_str::<Value>(&r.body).unwrap()["data"]["lastCopySequence"], 6);
    }


    // Manual shred endpoint requires explicit confirmation and a committed local file source (A1).
    let r_shred_unconfirmed = http_request(
        srv.port,
        "POST",
        "/api/migration/shred-source",
        None,
        &auth_headers,
        Some(&json!({ "confirmed": false }).to_string()),
    );
    assert_eq!(r_shred_unconfirmed.status, 400);
    let r_shred_none = http_request(
        srv.port,
        "POST",
        "/api/migration/shred-source",
        None,
        &auth_headers,
        Some(&json!({ "confirmed": true }).to_string()),
    );
    assert_eq!(r_shred_none.status, 400);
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
    assert_eq!(q_gh["data"]["accounts"][0]["hasPassword"], true);
    assert!(q_gh["data"]["accounts"][0].get("password").is_none());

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

    let otp_uri = "otpauth://totp/Bank:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60";
    let save_otp = |raw: &str| json!({
        "op":"save_item", "itemKind":"login", "title":"Bank", "domain":"bank.example",
        "username":"alice", "password":"example", "totpSecret":raw
    });
    for invalid in [format!("setup {otp_uri}"), format!("{otp_uri}&digits=6"), format!("{otp_uri}#help")] {
        let res = call_chrome(json!({"op":"preview_otp", "raw":invalid}));
        assert_eq!(res["data"]["valid"], false);
        assert_eq!(call_chrome(save_otp(&invalid))["ok"], false);
    }
    assert!(desktop.accounts_for_domain("bank.example").is_empty());
    let preview = call_chrome(json!({"op":"preview_otp","raw":otp_uri}));
    assert_eq!(preview["data"]["valid"], true);
    assert_eq!(preview["data"]["digits"].as_str().unwrap().len(), 8);
    assert_eq!(preview["data"]["issuer"], "Bank");
    assert_eq!(preview["data"]["account"], "alice");
    assert!(preview["data"].get("secret").is_none());
    assert_eq!(call_chrome(save_otp(&format!("<{otp_uri}>")))["ok"], true);
    let stored = desktop.accounts_for_domain("bank.example")[0].primary_totp_secret().unwrap();
    let config = keyfold_crypto::parse_single_otp_import(&stored).unwrap();
    assert_eq!((config.digits, config.period), (8, 60));
    assert_eq!(config.algorithm, keyfold_crypto::TotpAlgorithm::Sha256);

    // Importing alongside a pure passkey is supported. A default passkey
    // must not shadow the actual password in a form submission.
    let (only_key, _, _) = desktop.register_passkey(
        "capture.example", "capture.example", "Site", "alice", "Alice", "YQ", None,
    ).unwrap();
    let login = desktop.create_item_for_migration_session(SaveItemInput {
        vault_id: None, existing_id: None, item_kind: VaultItemKind::Login,
        title: "Site".into(), domain: "capture.example".into(), domains: None,
        username: "alice".into(), password: "original".into(), totp_secret: String::new(),
        notes: String::new(), dev_meta: DevCredentialMeta::default(), sections: None,
    }, None, None, true, false).unwrap();
    desktop.set_default_account(&only_key.id, "capture.example").unwrap();
    assert_eq!(desktop.accounts_for_domain("capture.example")[0].id, only_key.id);
    let mut capture = |pw: &str| call_chrome(json!({
        "op":"check_capture", "domain":"capture.example", "username":"alice", "password":pw,
    }));
    assert_eq!(capture("original")["data"]["action"], "unchanged");
    assert_eq!(capture("changed")["data"]["existingId"], login.id);

    // H. Browser detail exposes `hasProtectedPrimaryUsername` without leaking secret (`F1143`),
    // and saving an existing Secure Note with omitted password preserves its password (`F1142`).
    let hidden_login = desktop
        .save_item(SaveItemInput {
            vault_id: None,
            existing_id: None,
            item_kind: VaultItemKind::Login,
            title: "Hidden User Portal".into(),
            domain: "hidden.example".into(),
            domains: None,
            username: String::new(),
            password: "hidden-login-pw".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: Some(vec![FieldSection {
                id: "sec-hidden".into(),
                name: String::new(),
                fields: vec![ExtraField {
                    id: keyfold_migration::PRIMARY_PROTECTED_USERNAME_FIELD_ID.to_string(),
                    field_type: ExtraFieldType::Password,
                    label: "Username (Protected)".into(),
                    value: "secret-alice".into(),
                    region: String::new(),
                    postal: String::new(),
                }],
            }]),
        })
        .unwrap();
    let hidden_detail = call_chrome(json!({
        "op": "get_credentials", "itemId": hidden_login.id, "purpose": "detail"
    }));
    assert_eq!(hidden_detail["ok"], true);
    assert_eq!(hidden_detail["data"]["username"], "");
    assert_eq!(hidden_detail["data"]["hasProtectedPrimaryUsername"], true);
    let normal_detail = call_chrome(json!({
        "op": "get_credentials", "itemId": gh.id, "purpose": "detail"
    }));
    assert_eq!(normal_detail["data"]["hasProtectedPrimaryUsername"], false);

    let pw_note = desktop
        .save_item(SaveItemInput {
            vault_id: None,
            existing_id: None,
            item_kind: VaultItemKind::SecureNote,
            title: "Imported Vault Key".into(),
            domain: String::new(),
            domains: None,
            username: String::new(),
            password: "note-secret-pw".into(),
            totp_secret: String::new(),
            notes: "Imported Vault Key".into(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let note_detail = call_chrome(json!({
        "op": "get_credentials", "itemId": pw_note.id, "purpose": "detail"
    }));
    assert_eq!(note_detail["data"]["password"], "note-secret-pw");
    let note_save_omitted = call_chrome(json!({
        "op": "save_item",
        "existingId": pw_note.id,
        "itemKind": "secureNote",
        "title": "Renamed Vault Key",
        "notes": "Renamed Vault Key"
    }));
    assert_eq!(note_save_omitted["ok"], true);
    let updated_note = desktop
        .snapshot()
        .unwrap()
        .items
        .into_iter()
        .find(|i| i.id == pw_note.id)
        .unwrap();
    assert_eq!(updated_note.title, "Renamed Vault Key");
    assert_eq!(updated_note.password, "note-secret-pw");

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
    assert_eq!(parsed["name"], NATIVE_HOST_NAME);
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

    // 1. Provider registry lists 1Password, Apple Passwords, and FIDO CXF active + Chrome / Bitwarden / KeePass reserved
    let providers_val = keyfold_windows::migration_bridge::providers_payload();
    let providers = providers_val["providers"].as_array().unwrap();
    assert_eq!(providers.len(), 6);
    assert_eq!(providers[0]["id"], "onepassword");
    assert_eq!(providers[0]["status"], "available");
    assert_eq!(providers[1]["id"], "apple_passwords");
    assert_eq!(providers[1]["status"], "available");
    assert_eq!(providers[2]["id"], "cxf");
    assert_eq!(providers[2]["status"], "available");
    assert_eq!(providers[3]["status"], "coming_soon");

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
    )
    .unwrap();
    assert_eq!(report.imported_count, 3);
    assert_eq!(report.skipped_count, 0);
    assert!(!report.can_shred_source_file);
    assert!(tmp_export.exists(), "Commit MUST NOT auto-shred source file (A1)");
    let _ = fs::remove_file(&tmp_export);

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

    // 5. Re-importing identical content skips all three. An unsupported policy is refused.
    let skip_rep = keyfold_windows::migration_bridge::commit_migrated_items(&vault, items.clone(), "skip", "single", None).unwrap();
    assert_eq!(skip_rep.imported_count, 0);
    assert_eq!(skip_rep.skipped_count, 3);

    assert!(keyfold_windows::migration_bridge::commit_migrated_items(
        &vault, items, "overwrite", "single", None
    ).is_err());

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
    assert!(
        otp.value.contains("secret=JBSWY3DPEHPK3PXP") && otp.value.contains("issuer=GH"),
        "1Password CSV OTP must preserve full URI metadata (`F613`): {}",
        otp.value
    );
    assert_eq!(
        keyfold_crypto::parse_otp_input(&otp.value)
            .unwrap()
            .secret
            .as_str(),
        "JBSWY3DPEHPK3PXP"
    );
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
    let cookie = format!("{SESSION_COOKIE}={}", srv.session_cookie);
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
            passkeys: Vec::new(),
            source_had_passkeys: false,
            has_damaged_credentials: false,
            has_passkey_conflict: false,
            rejected_passkey_checks: Vec::new(),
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
            passkeys: Vec::new(),
            source_had_passkeys: false,
            has_damaged_credentials: false,
            has_passkey_conflict: false,
            rejected_passkey_checks: Vec::new(),
        },
    ];
    let rep = keyfold_windows::migration_bridge::commit_migrated_items(
        &dev_a,
        commit_items,
        "skip",
        "preserve",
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
    let cookie = format!("{SESSION_COOKIE}={}", srv.session_cookie);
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
                    // Only accept() should poll. On macOS the accepted stream can inherit
                    // nonblocking mode and return WouldBlock before the first HTTP bytes.
                    stream.set_nonblocking(false).unwrap();
                    stream.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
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
        "../../core/target/debug/kfold{}",
        std::env::consts::EXE_SUFFIX
    ));
    assert!(
        kf_bin.is_file(),
        "Build core/target/debug/kfold first (`cd core && cargo build -p keyfold-cli --bin kfold`)"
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
            notes: "synthetic recovery hint".into(),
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

    // 4. Inside auth window: `kfold item get` redacts secrets & `kfold run` masks stdout!
    let get_out = Command::new(&kf_bin)
        .args(["--endpoint", &ep, "--json", "item", "get", "OpenAI Dev", "--vault", "Agent-Dev"])
        .env_remove("KEYFOLD_SESSION")
        .output()
        .unwrap();
    assert!(get_out.status.success());
    let get_stdout = String::from_utf8_lossy(&get_out.stdout);
    assert!(get_stdout.contains("[REDACTED]"));
    assert!(!get_stdout.contains(api_secret));
    assert!(!get_stdout.contains("synthetic recovery hint"));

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
        .args(["--endpoint", &ep, "--json", "read", "kfold://Agent-Dev/OpenAI%20Dev/secret_key"])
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

/// Runs the real `kfold` against a desktop host whose user approves every prompt.
#[test]
fn test_kf_cli_edits_moves_and_lists_items_with_approval() {
    use keyfold_windows::cli_access::CliSettings;
    use keyfold_windows::cli_bridge::start_cli_bridge_server;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let kf_bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../core/target/debug/kfold{}", std::env::consts::EXE_SUFFIX));
    let tmp = TempVaultDir::new("cli-edit");
    let pw = "win-cli-master-2026!";
    let vault = VaultController::open(tmp.0.clone(), Some("WinCLI".into()), None).unwrap();
    vault.create_identity("Dev Win", IdentityGlyph::Work, pw).unwrap();
    vault.update_cli_settings(CliSettings { enabled: true, ..Default::default() }).unwrap();
    let server = start_cli_bridge_server(vault.clone()).unwrap();

    let (done, approved) = (AtomicBool::new(false), AtomicUsize::new(0));
    let kfold = |args: &[&str], input: &str| {
        let mut child = Command::new(&kf_bin)
            .args(["--endpoint", &server.endpoint])
            .args(args)
            .env_remove("KEYFOLD_SESSION")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn()
            .expect("Build core/target/debug/kfold first (`cd core && cargo build -p keyfold-cli --bin kfold`)");
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        (out.status.success(), text(&out.stdout), text(&out.stderr))
    };
    let run = |args: &[&str], input: &str| {
        let (ok, stdout, stderr) = kfold(args, input);
        assert!(ok, "{args:?}: {stderr}");
        stdout
    };

    /// Ends the approvals below, also when a check fails.
    struct Finish<'a>(&'a AtomicBool);
    impl Drop for Finish<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    std::thread::scope(|scope| {
        let _finish = Finish(&done);
        scope.spawn(|| {
            while !done.load(Ordering::SeqCst) {
                let status = vault.cli_status().unwrap();
                if let Some(id) = status.pointer("/pending/id").and_then(Value::as_str) {
                    vault.decide_cli_approval(id, true, Some(pw), false, None, false).unwrap();
                    approved.fetch_add(1, Ordering::SeqCst);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        run(&["item", "create", "--kind", "db", "--title", "Orders/Main", "--host", "db.example", "--port", "6432",
              "--database", "orders", "--username", "dba", "--password-stdin"], "SYNTHETIC-OLD\n");
        let out = run(&["item", "edit", "Orders/Main", "--title", "Orders", "--host", "new.example", "--password-stdin",
                        "--clear", "database"], "SYNTHETIC-NEW\n");
        assert!(out.starts_with("Updated item 'Orders' (") && out.ends_with("): title, password, host, database\n"), "{out}");
        let item = vault.snapshot().unwrap().items[0].clone();
        assert_eq!((item.title.as_str(), item.password.as_str(), item.username.as_str()), ("Orders", "SYNTHETIC-NEW", "dba"));
        assert_eq!([&item.dev_meta.host, &item.dev_meta.port, &item.dev_meta.database_name], ["new.example", "6432", ""]);

        // Nothing on standard input is a failed pipe, not an empty password.
        let (ok, _, stderr) = kfold(&["item", "edit", "Orders", "--password-stdin"], "\n");
        assert!(!ok && stderr.contains("[empty_input]"), "{stderr}");
        assert_eq!(vault.snapshot().unwrap().items[0].password, "SYNTHETIC-NEW");

        assert!(run(&["item", "delete", "orders"], "").contains(&format!("kfold item restore {}", item.id)));
        assert_eq!(run(&["item", "list"], ""), "");
        assert!(run(&["item", "list", "--deleted"], "").contains("\tOrders\t"));
        let (ok, _, stderr) = kfold(&["item", "get", "Orders"], "");
        assert!(!ok && stderr.contains("'Orders' is in Recently Deleted"), "{stderr}");
        run(&["item", "restore", &item.id], "");
        run(&["item", "archive", "Orders"], "");
        let listed: Value = serde_json::from_str(&run(&["--json", "item", "list", "--archived"], "")).unwrap();
        assert_eq!((&listed["state"], &listed["items"][0]["id"]), (&json!("archived"), &json!(item.id)));
    });
    // Without an authorization window every single one of these requests was put to the user.
    assert_eq!(approved.load(Ordering::SeqCst), 9);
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
    let pw = "synthetic-win-cycle-4827";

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
    let cookie = format!("{SESSION_COOKIE}={}", srv.session_cookie);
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

#[test]
fn windows_saves_a_passkey_without_an_autofill_domain() {
    use keyfold_windows::migration_bridge::{commit_stored_preview, preview_from_bytes};
    let dir = TempVaultDir::new("win-passkey-no-domain");
    let vc = VaultController::open(dir.path().to_path_buf(), Some("WinPasskey".into()), None).unwrap();
    vc.create_identity("PasskeyUser", IdentityGlyph::Shield, "WinPasskey#2026!").unwrap();
    let rp = "xn--bcher-kva.de";
    let pk = keyfold_crypto::create_passkey_credential(rp, true).unwrap();
    let cxf = serde_json::json!({"accounts":[{"items":[{"title":"Books","credentials":[{
        "type":"passkey", "rpId":rp, "userName":"alice", "userHandle":"YQ",
        "credentialId":keyfold_migration::base64url_encode(&pk.credential_id),
        "key":keyfold_migration::base64url_encode(pk.private_key_pkcs8.as_der())
    }]}]}]});
    let preview = preview_from_bytes(&vc, "cxf", "books.cxf", cxf.to_string().as_bytes()).unwrap();
    let report = commit_stored_preview(
        &vc, preview["previewId"].as_str().unwrap(), preview["sessionEpoch"].as_u64(),
        "skip", "preserve", None,
    ).unwrap();
    assert_eq!((report.imported_count, report.failed_count), (1, 0));
    vc.lock_current_session();
    vc.unlock_selected_identity(None, "WinPasskey#2026!").unwrap();
    let items = vc.snapshot().unwrap().items;
    assert_eq!(items.len(), 1);
    assert!(items[0].domains.is_empty());
    assert_eq!(items[0].passkeys[0].rp_id, rp);

    let register = || vc.register_passkey(rp, rp, "Books", "bob", "Bob", "Yg", None).unwrap().0;
    let first = register();
    let second = register();
    assert_eq!(first.id, second.id);
    assert!(first.domains.is_empty() && second.domains.is_empty());
    assert_eq!(second.passkeys.len(), 2);
}

#[test]
fn windows_passkey_create_sign_cxf_roundtrip_and_import_rules() {
    let dir = TempVaultDir::new("win-passkey-cxf");
    let vc = VaultController::open(dir.path().to_path_buf(), Some("WinPasskey".into()), None).unwrap();
    vc.create_identity("PasskeyUser", IdentityGlyph::Shield, "WinPasskey#2026!").unwrap();

    // 1. Register passwordless Passkey login item (1Password model)
    let (item, pk, created) = vc
        .register_passkey("github.com", "github.com", "GitHub", "alice@dev.io", "Alice", "dXNlci0x", None)
        .unwrap();
    assert!(item.is_passkey_only());
    assert_eq!(item.passkeys.len(), 1);
    assert_eq!(created.credential_id.len(), 32);

    // 2. Sign WebAuthn assertion & reject phishing origin
    let cdh = [0x55u8; 32];
    let (signed_pk, assertion) = vc
        .sign_passkey_assertion(&item.id, &pk.credential_id, "github.com", "gist.github.com", &cdh)
        .unwrap();
    assert_eq!(signed_pk.rp_id, "github.com");
    assert_eq!(assertion.authenticator_data.len(), 37);

    let err = vc
        .sign_passkey_assertion(&item.id, &pk.credential_id, "github.com", "evilgithub.com", &cdh)
        .unwrap_err();
    assert_eq!(err, "domain_mismatch_blocked");

    // 3. Export CXF -> preview -> verify passkey count AND zero privateKeyPkcs8 in UI snapshot/preview!
    let ui_snap_json = serde_json::to_string(&vc.snapshot().unwrap().redacted_for_ui()).unwrap();
    assert!(!ui_snap_json.contains(&pk.private_key_pkcs8));
    assert!(!ui_snap_json.contains("privateKeyPkcs8"));

    let cxf = vc.export_vault_as_cxf().unwrap();
    assert!(cxf.contains("\"exporterRpId\":\"app.keyfold\""));
    let preview = keyfold_windows::migration_bridge::preview_from_bytes(&vc, "cxf", "out.cxf", cxf.as_bytes()).unwrap();
    assert_eq!(preview["summary"]["passkeyCount"], 1);
    let preview_str = preview.to_string();
    assert!(!preview_str.contains(&pk.private_key_pkcs8));
    let preview_id = preview["previewId"].as_str().unwrap().to_string();
    let preview_epoch = preview["sessionEpoch"].as_u64().unwrap();

    // 4. Locking / switching identity MUST invalidate the stored migration preview!
    vc.lock_current_session();
    assert!(
        keyfold_windows::migration_bridge::commit_stored_preview(
            &vc,
            &preview_id,
            Some(preview_epoch),
            "skip",
            "preserve",
            None,
        )
        .is_err()
    );
    vc.unlock_selected_identity(None, "WinPasskey#2026!").unwrap();
    assert!(
        keyfold_windows::migration_bridge::commit_stored_preview(
            &vc,
            &preview_id,
            Some(preview_epoch),
            "skip",
            "preserve",
            None,
        )
        .is_err()
    );

    // 5. A passkey-only login is an item of its own: on import it is stored
    //    beside the password login of the same account, which stays exactly as it was.
    let existing_pw = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: None,
            item_kind: VaultItemKind::Login,
            title: "GitHub".into(),
            domain: "github.com".into(),
            domains: Some(vec!["github.com".into()]),
            username: "bob@dev.io".into(),
            password: "KeepMyWinPassword!88".into(),
            totp_secret: "JBSWY3DPEHPK3PXP".into(),
            notes: "Keep notes".into(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let bob_step5_raw = keyfold_crypto::create_passkey_credential("github.com", true).unwrap();
    let bob_step5_cid = keyfold_migration::base64url_encode(&bob_step5_raw.credential_id);
    let bob_step5_key = keyfold_migration::base64url_encode(bob_step5_raw.private_key_pkcs8.as_der());
    // Keyfold exports a nonempty login name in basic-auth even when the only
    // secret is a passkey. Its credential username alone is not a login name.
    let bob_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"app.keyfold","exporterDisplayName":"Keyfold","timestamp":1765900000,"accounts":[{{"id":"a1","fullName":"个人","items":[{{"id":"i1","title":"GitHub","credentials":[{{"type":"basic-auth","username":{{"fieldType":"string","value":"bob@dev.io"}}}},{{"type":"passkey","credentialId":"{}","rpId":"github.com","username":"bob@dev.io","userHandle":"Ym9i","key":"{}"}}]}}]}}]}}"#,
        bob_step5_cid, bob_step5_key
    );
    let bob_preview = keyfold_windows::migration_bridge::preview_from_bytes(&vc, "cxf", "bob.cxf", bob_cxf.as_bytes()).unwrap();
    let bob_pid = bob_preview["previewId"].as_str().unwrap();
    let bob_epoch = bob_preview["sessionEpoch"].as_u64();
    let rep = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc,
        bob_pid,
        bob_epoch,
        "skip",
        "preserve",
        None,
    )
    .unwrap();
    assert_eq!((rep.imported_count, rep.failed_count), (1, 0));
    let after_bob = vc.snapshot().unwrap().items;
    let kept_bob = after_bob.iter().find(|i| i.id == existing_pw.id).unwrap();
    assert_eq!(kept_bob.password, "KeepMyWinPassword!88");
    assert_eq!(kept_bob.primary_totp_secret().as_deref(), Some("JBSWY3DPEHPK3PXP"));
    assert_eq!(kept_bob.notes, "Keep notes");
    assert!(kept_bob.passkeys.is_empty());
    let bob_passkey_items: Vec<_> = after_bob
        .iter()
        .filter(|i| i.username == "bob@dev.io" && i.is_passkey_only())
        .collect();
    assert_eq!(bob_passkey_items.len(), 1);
    assert_eq!(bob_passkey_items[0].passkeys.len(), 1);
    assert_eq!(bob_passkey_items[0].passkeys[0].credential_id, bob_step5_cid);

    // 6. An incoming passkey item with custom fields leaves the password login of that account
    //    alone (non-default SHA-256 8-digit TOTP included), and passkeys of unrelated RPs stay apart
    let sha256_otp_uri = "otpauth://totp/Bank?secret=JBSWY3DPEHPK3PXP&issuer=Bank&algorithm=SHA256&digits=8&period=60";
    let bank_pw = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: None,
            item_kind: VaultItemKind::Login,
            title: "Bank A".to_string(),
            domain: "bank-a.example".to_string(),
            domains: Some(vec!["bank-a.example".to_string()]),
            username: "carol@example.com".to_string(),
            password: "BankSecretPassword!1".to_string(),
            totp_secret: sha256_otp_uri.to_string(),
            notes: "Bank notes".to_string(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    // Non-default OTP URI parameters MUST NOT be stripped to bare Base32!
    let saved_otp = bank_pw.primary_totp_secret().unwrap();
    assert!(saved_otp.contains("algorithm=SHA256"));
    assert!(saved_otp.contains("digits=8"));
    assert!(saved_otp.contains("period=60"));

    let pk_a = keyfold_crypto::create_passkey_credential("bank-a.example", true).unwrap();
    let pk_b = keyfold_crypto::create_passkey_credential("bank-b.example", true).unwrap();
    let multi_rp_cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterRpId": "com.test",
          "exporterDisplayName": "Test",
          "timestamp": 1765800001,
          "accounts": [{{
            "id": "YWNjb3VudC0xMjM0NTY3OA",
            "username": "carol",
            "collections": [],
            "items": [{{
              "id": "aXRlbS0xMjM0NTY3ODkwMTI",
              "title": "Bank A",
              "scope": {{"urls": ["https://bank-a.example"]}},
              "credentials": [
                {{"type": "passkey", "credentialId": "{}", "rpId": "bank-a.example", "username": "carol@example.com", "userHandle": "dTE", "key": "{}"}},
                {{"type": "passkey", "credentialId": "{}", "rpId": "bank-b.example", "username": "carol@example.com", "userHandle": "dTE", "key": "{}"}},
                {{"type": "custom-fields", "label": "Extra", "fields": [{{"label": "Tier", "fieldType": "string", "value": "Gold"}}]}}
              ]
            }}]
          }}]
        }}"#,
        keyfold_migration::base64url_encode(&pk_a.credential_id),
        keyfold_migration::base64url_encode(pk_a.private_key_pkcs8.as_der()),
        keyfold_migration::base64url_encode(&pk_b.credential_id),
        keyfold_migration::base64url_encode(pk_b.private_key_pkcs8.as_der()),
    );
    let multi_prev = keyfold_windows::migration_bridge::preview_from_bytes(&vc, "cxf", "multi.cxf", multi_rp_cxf.as_bytes()).unwrap();
    let multi_rep = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc,
        multi_prev["previewId"].as_str().unwrap(),
        multi_prev["sessionEpoch"].as_u64(),
        "skip",
        "preserve",
        None,
    )
    .unwrap();
    // Two items come out of the file (one per RP); neither is the stored password login.
    assert_eq!((multi_rep.imported_count, multi_rep.failed_count), (2, 0));
    let after_multi = vc.snapshot().unwrap().items;
    let kept_bank = after_multi.iter().find(|i| i.id == bank_pw.id).unwrap();
    assert_eq!(kept_bank.password, "BankSecretPassword!1");
    assert_eq!(kept_bank.domains, vec!["bank-a.example".to_string()]); // NEVER expanded to bank-b.example!
    assert_eq!(kept_bank.primary_totp_secret().as_deref(), Some(saved_otp.as_str()));
    assert!(kept_bank.passkeys.is_empty());
    assert!(!kept_bank.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "Gold"));
    let bank_a_pk = after_multi
        .iter()
        .find(|i| i.id != bank_pw.id && i.passkeys.iter().any(|p| p.rp_id == "bank-a.example"))
        .unwrap();
    assert!(bank_a_pk.is_passkey_only());
    assert_eq!(bank_a_pk.passkeys.len(), 1);
    assert_eq!(bank_a_pk.domains, vec!["bank-a.example".to_string()]);
    assert!(bank_a_pk.sections.iter().flat_map(|s| &s.fields).any(|f| f.label == "Tier" && f.value == "Gold"));
    let bank_b_pk = after_multi
        .iter()
        .find(|i| i.passkeys.iter().any(|p| p.rp_id == "bank-b.example"))
        .unwrap();
    assert_ne!(bank_b_pk.id, bank_a_pk.id);
    assert_eq!(bank_b_pk.passkeys.len(), 1);

    // 7. Round 3 regressions:
    //    (a) Empty or >64-byte userHandle rejected; session-bound CXF export fails on stale epoch;
    //    (b) a.co.ke vs b.co.ke NEVER collide; a passkey-only item is never a duplicate of a password login;
    //    (c) Importing it NEVER widens the domains of the password login nor touches its custom fields;
    //    (d) A mismatched shred path is ignored!
    assert!(vc.register_passkey("github.com", "github.com", "GitHub", "u", "U", "", None).is_err());
    let cur_epoch = vc.active_unlocked_session_epoch().unwrap();
    assert!(vc.export_vault_as_cxf_for_session(Some(cur_epoch + 99)).is_err());

    let co_ke_a = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: None,
            item_kind: VaultItemKind::Login,
            title: "Tenant A".to_string(),
            domain: "a.co.ke".to_string(),
            domains: Some(vec!["a.co.ke".to_string()]),
            username: "shared@org.ke".to_string(),
            password: "TenantAPassword!1".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: Some(vec![FieldSection {
                id: "sec-a".to_string(),
                name: String::new(),
                fields: vec![ExtraField {
                    id: "f-pin".to_string(),
                    field_type: ExtraFieldType::Password,
                    label: "Recovery PIN".to_string(),
                    value: "994411".to_string(),
                    region: String::new(),
                    postal: String::new(),
                }],
            }]),
        })
        .unwrap();
    let pk_coke_b = keyfold_crypto::create_passkey_credential("b.co.ke", true).unwrap();
    let pk_coke_a = keyfold_crypto::create_passkey_credential("a.co.ke", true).unwrap();
    let coke_b_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"com.t","exporterDisplayName":"T","timestamp":1765900700,"accounts":[{{"id":"YWNj","collections":[],"items":[{{"id":"aXRi","title":"Tenant B","scope":{{"urls":["https://b.co.ke"]}},"credentials":[{{"type":"passkey","credentialId":"{}","rpId":"b.co.ke","username":"shared@org.ke","userHandle":"dQ","key":"{}"}}]}}]}}]}}"#,
        keyfold_migration::base64url_encode(&pk_coke_b.credential_id),
        keyfold_migration::base64url_encode(pk_coke_b.private_key_pkcs8.as_der()),
    );
    let coke_b_prev = keyfold_windows::migration_bridge::preview_from_bytes(&vc, "cxf", "b.cxf", coke_b_cxf.as_bytes()).unwrap();
    assert_eq!(coke_b_prev["summary"]["duplicateCount"], 0); // a.co.ke MUST NOT match b.co.ke!
    let coke_b_rep = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc,
        coke_b_prev["previewId"].as_str().unwrap(),
        coke_b_prev["sessionEpoch"].as_u64(),
        "skip",
        "preserve",
        None,
    )
    .unwrap();
    assert_eq!(coke_b_rep.imported_count, 1);

    // A passkey item for a.co.ke with an extra scope URL + custom field: stored as its own item;
    // the password login keeps its password, domains AND Recovery PIN, and gains nothing!
    let coke_a_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"com.t","exporterDisplayName":"T","timestamp":1765900701,"accounts":[{{"id":"YWNj","collections":[],"items":[{{"id":"aXRh","title":"Tenant A","scope":{{"urls":["https://a.co.ke","https://evil-scope.example"]}},"credentials":[{{"type":"passkey","credentialId":"{}","rpId":"a.co.ke","username":"shared@org.ke","userHandle":"dQ","key":"{}"}},{{"type":"custom-fields","label":"Meta","fields":[{{"label":"Dept","fieldType":"string","value":"SecOps"}}]}}]}}]}}]}}"#,
        keyfold_migration::base64url_encode(&pk_coke_a.credential_id),
        keyfold_migration::base64url_encode(pk_coke_a.private_key_pkcs8.as_der()),
    );
    let coke_a_prev = keyfold_windows::migration_bridge::preview_from_bytes(&vc, "cxf", "a.cxf", coke_a_cxf.as_bytes()).unwrap();
    assert_eq!(coke_a_prev["summary"]["duplicateCount"], 0); // Not the same item as the password login!
    let unrelated_file = dir.path().join("do-not-shred.cxf");
    std::fs::write(&unrelated_file, "{}").unwrap();
    let coke_a_rep = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc,
        coke_a_prev["previewId"].as_str().unwrap(),
        coke_a_prev["sessionEpoch"].as_u64(),
        "skip",
        "preserve",
        None,
    )
    .unwrap();
    assert_eq!((coke_a_rep.imported_count, coke_a_rep.failed_count), (1, 0));
    assert!(!coke_a_rep.can_shred_source_file); // Non-file preview MUST NOT allow shredding!
    assert!(unrelated_file.exists());
    let after_coke_a = vc.snapshot().unwrap().items;
    let kept_a = after_coke_a.iter().find(|i| i.id == co_ke_a.id).unwrap();
    assert_eq!(kept_a.password, "TenantAPassword!1");
    assert_eq!(kept_a.domains, vec!["a.co.ke".to_string()]); // NEVER widened to evil-scope.example!
    assert!(kept_a.passkeys.is_empty());
    assert!(kept_a.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "994411"));
    assert!(!kept_a.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "SecOps"));
    let coke_a_pk_item = after_coke_a
        .iter()
        .find(|i| i.passkeys.iter().any(|p| p.rp_id == "a.co.ke"))
        .unwrap();
    assert!(coke_a_pk_item.is_passkey_only());
    assert!(coke_a_pk_item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "SecOps"));
    assert!(!coke_a_pk_item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "994411"));

    // 8. Round 4 regressions:
    //    (a) Native file CXF export refuses vault directory, writes cleanly outside, and requires valid session epoch;
    //    (b) Shred refuses to delete a file whose content changed after preview (SHA-256 mismatch);
    //    (c) Critical-section excludeCredentials blocks duplicate registration;
    //    (d) Subdomain passkey (`login.subtest.example`) attaches cleanly to parent `subtest.example` Login!
    let epoch_now = vc.active_unlocked_session_epoch().unwrap();
    let inside_vault = dir.path().join("forbidden-export.cxf");
    assert!(vc.export_vault_as_cxf_to_file(epoch_now, &inside_vault).is_err());
    assert!(!inside_vault.exists());

    let outside_dir = TempVaultDir::new("win-cxf-export-out");
    let valid_export = outside_dir.path().join("ok-export.cxf");
    vc.export_vault_as_cxf_to_file(epoch_now, &valid_export).unwrap();
    assert!(valid_export.exists());
    let exported_bytes = std::fs::read(&valid_export).unwrap();
    assert!(String::from_utf8_lossy(&exported_bytes).contains("\"exporterRpId\":\"app.keyfold\""));

    // Preview local file with verified identity + SHA-256, then mutate file before commit -> MUST NOT shred mutated file!
    let mut_file = outside_dir.path().join("mutated-after-preview.cxf");
    std::fs::write(&mut_file, &exported_bytes).unwrap();
    let (mut_bytes, orig_sha, orig_id) = keyfold_windows::migration_bridge::read_bounded_verified_migration_file(
        &mut_file,
        keyfold_windows::migration_bridge::MAX_MIGRATION_FILE_BYTES,
    )
    .unwrap();
    let (_, mut_req_seq) = vc.begin_migration_preview_request(Some(epoch_now)).unwrap();
    let mut_prev = keyfold_windows::migration_bridge::preview_from_bytes_with_request(
        &vc,
        "cxf",
        "mutated-after-preview.cxf",
        &mut_bytes,
        Some(epoch_now),
        Some(mut_req_seq),
        Some(mut_file.to_string_lossy().into_owned()),
        Some(orig_sha),
        orig_id,
    )
    .unwrap();
    std::fs::write(&mut_file, b"{\"newer\":\"unimported-data\"}").unwrap();
    let mut_rep = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc,
        mut_prev["previewId"].as_str().unwrap(),
        mut_prev["sessionEpoch"].as_u64(),
        "skip",
        "preserve",
        None,
    )
    .unwrap();
    assert!(mut_rep.can_shred_source_file);
    assert!(mut_file.exists(), "Commit never auto-shreds source file");
    assert!(
        keyfold_windows::migration_bridge::shred_last_committed_source(
            &vc,
            mut_prev["sessionEpoch"].as_u64(),
            mut_rep.shred_token.as_deref().unwrap_or(""),
        )
        .is_err(),
        "Manual shred MUST refuse file mutated after preview (`F524`)"
    );
    assert!(mut_file.exists());

    // Critical-section excludeCredentials guard
    assert_eq!(
        vc.register_passkey_with_exclusions(
            "github.com",
            "github.com",
            "GitHub",
            "alice@dev.io",
            "Alice",
            "dXNlci0x",
            None,
            std::slice::from_ref(&pk.credential_id),
        )
        .unwrap_err(),
        "excluded_credential_exists"
    );

    // Subdomain passkey attaches cleanly to parent domain Login without duplicateUsername!
    let parent_login = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: None,
            item_kind: VaultItemKind::Login,
            title: "SubTest".to_string(),
            domain: "subtest.example".to_string(),
            domains: Some(vec!["subtest.example".to_string()]),
            username: "alice@subtest.example".to_string(),
            password: "ParentPassword!1".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let (sub_saved, sub_pk, _) = vc
        .register_passkey(
            "login.subtest.example",
            "login.subtest.example",
            "SubTest",
            "alice@subtest.example",
            "Alice",
            "c3Vi",
            None,
        )
        .unwrap();
    assert_eq!(sub_saved.id, parent_login.id);
    assert_eq!(sub_pk.rp_id, "login.subtest.example");

    // 8b. Round 5 regressions:
    //     (a) Safe CXF export leaves ZERO sibling `.tmp` files behind (`F142`);
    // A new password with a narrower scope keeps only its own sites.
    //     (c) OTP normalization preserves per-OTP `Issuer:Account` (`F158`);
    //     (d) Browser passkey operations reject stale session epochs (`F162`).
    let tmp_leftovers: Vec<_> = std::fs::read_dir(outside_dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(tmp_leftovers.is_empty());

    let otp_acct_saved = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: None,
            item_kind: VaultItemKind::Login,
            title: "OTP Account Preservation".to_string(),
            domain: "otp-acct.example".to_string(),
            domains: Some(vec!["otp-acct.example".to_string()]),
            username: "alice".to_string(),
            password: "pw".to_string(),
            totp_secret: "otpauth://totp/Corp:alice?secret=JBSWY3DPEHPK3PXP&issuer=Corp".to_string(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let stored_otp = otp_acct_saved
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .find(|f| f.field_type == keyfold_windows::models::ExtraFieldType::Otp)
        .unwrap()
        .value
        .clone();
    assert!(stored_otp.contains("Corp:alice"));

    let multi_dom_old = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: None,
            item_kind: VaultItemKind::Login,
            title: "Narrow Scope".to_string(),
            domain: "narrow-a.example".to_string(),
            domains: Some(vec!["narrow-a.example".to_string(), "narrow-b.example".to_string()]),
            username: "alice@narrow.example".to_string(),
            password: "OldPassword!1".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let narrow_pk = keyfold_crypto::create_passkey_credential("narrow-a.example", true).unwrap();
    let narrow_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765900999,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"n1","title":"Narrow Scope","scope":{{"urls":["https://narrow-a.example"]}},"credentials":[{{"type":"basic-auth","username":{{"value":"alice@narrow.example"}},"password":{{"value":"NewNarrowPassword!2"}}}},{{"type":"passkey","credentialId":"{}","rpId":"narrow-a.example","userName":"alice@narrow.example","userHandle":"YQ","key":"{}"}}]}}]}}]}}"#,
        keyfold_migration::base64url_encode(&narrow_pk.credential_id),
        keyfold_migration::base64url_encode(narrow_pk.private_key_pkcs8.as_der())
    );
    let narrow_prev = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc,
        "cxf",
        "narrow.cxf",
        narrow_cxf.as_bytes(),
        Some(epoch_now),
        None,
        None,
    )
    .unwrap();
    let narrow_rep = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc,
        narrow_prev["previewId"].as_str().unwrap(),
        narrow_prev["sessionEpoch"].as_u64(),
        "skip",
        // The same item is only looked for in the vault the incoming one lands in.
        "single",
        Some(&multi_dom_old.vault_id),
    )
    .unwrap();
    assert_eq!(narrow_rep.imported_count, 1);
    let narrow_items = vc.snapshot().unwrap().items;
    let original = narrow_items.iter().find(|i| i.id == multi_dom_old.id).unwrap();
    assert_eq!(original.password, "OldPassword!1");
    assert_eq!(original.domains, multi_dom_old.domains);
    assert!(original.passkeys.is_empty());
    let narrowed = narrow_items.iter().find(|i| i.password == "NewNarrowPassword!2").unwrap();
    assert_eq!(narrowed.password, "NewNarrowPassword!2");
    assert_eq!(narrowed.domains, vec!["narrow-a.example".to_string()]);
    assert_eq!(narrowed.passkeys.len(), 1);

    // Stale session epoch MUST be rejected for passkey_create / passkey_assert (`F162`).
    assert_eq!(
        vc.register_passkey_with_exclusions_for_session(
            "github.com",
            "github.com",
            "GitHub",
            "stale@dev.io",
            "Stale",
            "c3RhbGU",
            None,
            &[],
            Some(epoch_now + 999),
        )
        .unwrap_err(),
        "vault_locked"
    );

    // 8c. Round 6 regressions:
    //     (a) `F185`: Sibling subdomains (`foo.sib.example` vs `bar.sib.example`) allow same username;
    //     (b) `F186`: Default SHA1/6/30 OTP with explicit account preserves account name;
    // The original OTP keeps its initial site, even when a new password lists more sites.
    // A passkey with different HMAC metadata is stored independently.
    //     (e) `F172`: Skip-mode duplicate passkey with differing private key blocks source-file auto-shred;
    //     (f) `F178`: `is_path_inside_dir` catches relative/traversal paths inside vault directory.
    let sib_foo = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: None,
            item_kind: VaultItemKind::Login,
            title: "Sibling Foo".to_string(),
            domain: "foo.sib.example".to_string(),
            domains: Some(vec!["foo.sib.example".to_string()]),
            username: "shared-user".to_string(),
            password: "FooPassword!1".to_string(),
            totp_secret: "otpauth://totp/bob-acct?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30".to_string(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let sib_bar = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: None,
            item_kind: VaultItemKind::Login,
            title: "Sibling Bar".to_string(),
            domain: "bar.sib.example".to_string(),
            domains: Some(vec!["bar.sib.example".to_string()]),
            username: "shared-user".to_string(),
            password: "BarPassword!2".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    assert_ne!(sib_foo.id, sib_bar.id);
    let sib_otp = sib_foo
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .find(|f| f.field_type == keyfold_windows::models::ExtraFieldType::Otp)
        .unwrap()
        .value
        .clone();
    assert!(
        sib_otp.contains("bob-acct"),
        "Default SHA1/6/30 OTP with explicit account MUST preserve account (`F186`), got {sib_otp}"
    );

    // The original OTP keeps its initial site, even when a new password lists more sites.
    let r6_otp_cxf = r#"{"version":{"major":1,"minor":0},"exporterName":"Test","timestamp":1765901111,"accounts":[{"id":"a","collections":[],"items":[{"id":"o1","title":"Sibling Foo","scope":{"urls":["https://foo.sib.example","https://evil.example"]},"credentials":[{"type":"basic-auth","username":{"value":"shared-user"},"password":{"value":"RotatedFoo!3"}}]}]}]}"#;
    let r6_otp_prev = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc,
        "cxf",
        "r6-otp.cxf",
        r6_otp_cxf.as_bytes(),
        Some(epoch_now),
        None,
        None,
    )
    .unwrap();
    let r6_otp_rep = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc,
        r6_otp_prev["previewId"].as_str().unwrap(),
        r6_otp_prev["sessionEpoch"].as_u64(),
        "skip",
        "single",
        Some(&sib_foo.vault_id),
    )
    .unwrap();
    assert_eq!(r6_otp_rep.imported_count, 1);
    let sib_foo_after = vc
        .snapshot()
        .unwrap()
        .items
        .into_iter()
        .find(|i| i.id == sib_foo.id)
        .unwrap();
    assert_eq!(sib_foo_after.password, "FooPassword!1");
    assert_eq!(
        sib_foo_after.domains,
        vec!["foo.sib.example".to_string()],
        "Preserved existing TOTP on import MUST NOT widen onto evil.example (`F169`)"
    );

    // A passkey with different HMAC metadata is stored independently.
    let hmac_pk = keyfold_crypto::create_passkey_credential("hmac-r6.example", true).unwrap();
    let hmac_pk_other = keyfold_crypto::create_passkey_credential("hmac-r6.example", true).unwrap();
    let hmac_cid = keyfold_migration::base64url_encode(&hmac_pk.credential_id);
    let hmac_key_a = keyfold_migration::base64url_encode(hmac_pk.private_key_pkcs8.as_der());
    let hmac_key_b = keyfold_migration::base64url_encode(hmac_pk_other.private_key_pkcs8.as_der());
    let hmac_cxf_initial = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765901200,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"h1","title":"HMAC Keep","scope":{{"urls":["https://hmac-r6.example"]}},"credentials":[{{"type":"passkey","credentialId":"{hmac_cid}","rpId":"hmac-r6.example","userName":"hmac@r6.example","userHandle":"YQ","key":"{hmac_key_a}","fido2Extensions":{{"hmacCredentials":{{"algorithm":"sha-256","credWithUV":"AQIDBA","credWithoutUV":"BQYHCA"}}}}}}]}}]}}]}}"#
    );
    let h_prev1 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "cxf", "h1.cxf", hmac_cxf_initial.as_bytes(), Some(epoch_now), None, None,
    ).unwrap();
    let h_rep1 = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc, h_prev1["previewId"].as_str().unwrap(), h_prev1["sessionEpoch"].as_u64(), "skip", "preserve", None,
    ).unwrap();
    assert_eq!(h_rep1.imported_count, 1);

    // Import a second record without HMAC metadata.
    let hmac_cxf_no_ext = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765901201,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"h1","title":"HMAC Keep","scope":{{"urls":["https://hmac-r6.example"]}},"credentials":[{{"type":"passkey","credentialId":"{hmac_cid}","rpId":"hmac-r6.example","userName":"hmac@r6.example","userHandle":"YQ","key":"{hmac_key_a}"}}]}}]}}]}}"#
    );
    let h_prev2 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "cxf", "h2.cxf", hmac_cxf_no_ext.as_bytes(), Some(epoch_now), None, None,
    ).unwrap();
    let h_rep2 = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc, h_prev2["previewId"].as_str().unwrap(), h_prev2["sessionEpoch"].as_u64(), "skip", "preserve", None,
    ).unwrap();
    assert_eq!(h_rep2.imported_count, 1);
    let mut secrets: Vec<_> = vc.snapshot().unwrap().items.into_iter()
        .filter(|item| item.title == "HMAC Keep")
        .map(|item| item.passkeys[0].hmac_secret.clone()).collect();
    secrets.sort();
    assert_eq!(secrets, ["", "AQIDBA:BQYHCA"]);

    // Skip-mode duplicate (rpId, credentialId) with DIFFERENT private key MUST block auto-shred (`F172`)!
    let conflict_file = outside_dir.path().join("r6-key-conflict.cxf");
    let hmac_cxf_conflict = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765901202,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"h1","title":"HMAC Keep","scope":{{"urls":["https://hmac-r6.example"]}},"credentials":[{{"type":"passkey","credentialId":"{hmac_cid}","rpId":"hmac-r6.example","userName":"hmac@r6.example","userHandle":"YQ","key":"{hmac_key_b}"}}]}}]}}]}}"#
    );
    std::fs::write(&conflict_file, &hmac_cxf_conflict).unwrap();
    let conflict_sha = keyfold_crypto::sha256_bytes(hmac_cxf_conflict.as_bytes());
    let h_prev3 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc,
        "cxf",
        "r6-key-conflict.cxf",
        hmac_cxf_conflict.as_bytes(),
        Some(epoch_now),
        Some(conflict_file.to_string_lossy().into_owned()),
        Some(conflict_sha),
    )
    .unwrap();
    let _h_rep3 = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc,
        h_prev3["previewId"].as_str().unwrap(),
        h_prev3["sessionEpoch"].as_u64(),
        "skip",
        "preserve",
        None,
    )
    .unwrap();
    assert!(
        conflict_file.exists(),
        "Commit MUST NOT auto-shred source file (`F172`)"
    );

    // `F178`: `is_path_inside_dir` catches `..` traversal back into vault directory!
    let traversal_path = outside_dir
        .path()
        .join("..")
        .join(dir.path().file_name().unwrap())
        .join("leak-r6.cxf");
    assert!(keyfold_windows::platform_win::is_path_inside_dir(&traversal_path, dir.path()));

    // 8d. Round 7 regressions:
    //     (a) `F190`: PowerShell Base64 UTF-8 path decoder handles non-ASCII Windows paths;
    //     (b) `F191`: Registering a passkey on a password Login NEVER widens password autofill domains;
    //     (d) `F197`: Direct commit without previewId rejects items carrying passkeys;
    // A passkey with different HMAC metadata is stored independently.
    // The existing sections and whitespace-only secrets remain untouched.
    let utf8_win_path = Base64::encode_string(r"C:\Users\测试用户\keyfold-export.cxf".as_bytes());
    let decoded_win = keyfold_windows::platform_win::decode_ps_base64_utf8_path(utf8_win_path.as_bytes()).unwrap();
    assert_eq!(decoded_win.unwrap().to_str().unwrap(), r"C:\Users\测试用户\keyfold-export.cxf");

    // `F191`: Attaching a `b-r7.example` passkey to an `a-r7.example` password Login keeps `domains == ["a-r7.example"]`
    let f191_base = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: None,
            item_kind: VaultItemKind::Login,
            title: "F191 Base".to_string(),
            domain: "a-r7.example".to_string(),
            domains: Some(vec!["a-r7.example".to_string()]),
            username: "f191@example.com".to_string(),
            password: "StrictScopePw!1".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: Some(vec![
                keyfold_windows::models::FieldSection {
                    id: "sec-prod".to_string(),
                    name: "Production".to_string(),
                    fields: vec![keyfold_windows::models::ExtraField {
                        id: "f-prod-tok".to_string(),
                        field_type: keyfold_windows::models::ExtraFieldType::Password,
                        label: "Token".to_string(),
                        value: "prod-secret-token".to_string(),
                        region: String::new(),
                        postal: String::new(),
                    }],
                },
                keyfold_windows::models::FieldSection {
                    id: "sec-test".to_string(),
                    name: "Test".to_string(),
                    fields: vec![
                        keyfold_windows::models::ExtraField {
                            id: "f-test-tok".to_string(),
                            field_type: keyfold_windows::models::ExtraFieldType::Password,
                            label: "Token".to_string(),
                            value: "old-test-token".to_string(),
                            region: String::new(),
                            postal: String::new(),
                        },
                        keyfold_windows::models::ExtraField {
                            id: "f-space-sec".to_string(),
                            field_type: keyfold_windows::models::ExtraFieldType::Password,
                            label: "SpacePIN".to_string(),
                            value: "   ".to_string(),
                            region: String::new(),
                            postal: String::new(),
                        },
                    ],
                },
            ]),
        })
        .unwrap();
    let (f191_attached, _, _) = vc
        .register_passkey(
            "b-r7.example",
            "b-r7.example",
            "B",
            "f191@example.com",
            "F191",
            "ZjE5MQ",
            Some(&f191_base.id),
        )
        .unwrap();
    assert_eq!(
        f191_attached.domains,
        vec!["a-r7.example".to_string()],
        "Registering passkey on password Login MUST NOT widen domains (`F191`)"
    );

    // The existing sections and whitespace-only secrets remain untouched.
    let sec_cxf = r#"{"version":{"major":1,"minor":0},"exporterName":"Test","timestamp":1765902100,"accounts":[{"id":"a","collections":[],"items":[{"id":"s1","title":"F191 Base","scope":{"urls":["https://a-r7.example"]},"credentials":[{"type":"basic-auth","username":{"value":"f191@example.com"},"password":{"value":"StrictScopePw!2"}},{"type":"custom-fields","label":"Test","fields":[{"label":"Token","fieldType":"concealed-string","value":"new-test-token"}]}]}]}]}"#;
    let sec_prev = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "cxf", "sec.cxf", sec_cxf.as_bytes(), Some(epoch_now), None, None,
    ).unwrap();
    let sec_rep = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc, sec_prev["previewId"].as_str().unwrap(), sec_prev["sessionEpoch"].as_u64(),
        "skip", "single", Some(&f191_base.vault_id),
    ).unwrap();
    assert_eq!(sec_rep.imported_count, 1);
    let f191_after = vc.snapshot().unwrap().items.into_iter().find(|i| i.id == f191_base.id).unwrap();
    assert!(
        f191_after.sections.iter().any(|s| s.name == "Production" && s.fields.iter().any(|f| f.value == "prod-secret-token")),
        "Production/Token MUST survive importing another token (`F206`)"
    );
    assert!(
        f191_after.sections.iter().any(|s| s.name == "Test" && s.fields.iter().any(|f| f.label == "SpacePIN" && f.value == "   ")),
        "Whitespace-only secret MUST survive import (`F207`)"
    );

    // A UV-only extension stays on its own record.
    let hmac_cxf_uv_only = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765902200,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"h1","title":"HMAC Keep","scope":{{"urls":["https://hmac-r6.example"]}},"credentials":[{{"type":"passkey","credentialId":"{hmac_cid}","rpId":"hmac-r6.example","userName":"hmac@r6.example","userHandle":"YQ","key":"{hmac_key_a}","fido2Extensions":{{"hmacCredentials":{{"algorithm":"sha-256","credWithUV":"AQIDBA"}}}}}}]}}]}}]}}"#
    );
    let h_prev_uv = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "cxf", "h-uv.cxf", hmac_cxf_uv_only.as_bytes(), Some(epoch_now), None, None,
    ).unwrap();
    let h_rep_uv = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc, h_prev_uv["previewId"].as_str().unwrap(), h_prev_uv["sessionEpoch"].as_u64(),
        "skip", "preserve", None,
    ).unwrap();
    assert_eq!(h_rep_uv.imported_count, 1);
    let mut secrets: Vec<_> = vc.snapshot().unwrap().items.into_iter()
        .filter(|item| item.title == "HMAC Keep")
        .map(|item| item.passkeys[0].hmac_secret.clone()).collect();
    secrets.sort();
    assert_eq!(secrets, ["", "AQIDBA", "AQIDBA:BQYHCA"]);

    // `F197`: Direct commit without previewId MUST reject passkey-bearing items!
    let direct_pk_err = keyfold_windows::migration_bridge::commit_migrated_items_with_guard(
        &vc,
        vec![keyfold_windows::migration_bridge::CommitMigratedItemInput {
            source_vault: "Personal".to_string(),
            item_kind: "login".to_string(),
            title: "Direct PK".to_string(),
            domain: "direct.example".to_string(),
            domains: vec!["direct.example".to_string()],
            username: "u".to_string(),
            password: String::new(),
            totp_secret: String::new(),
            notes: String::new(),
            is_favorite: false,
            dev_meta: DevCredentialMeta::default(),
            sections: Vec::new(),
            passkeys: vec![pk.clone()],
            source_had_passkeys: false,
            has_damaged_credentials: false,
            has_passkey_conflict: false,
            rejected_passkey_checks: Vec::new(),
        }],
        "skip",
        "single",
        None,
        Some(epoch_now),
    );
    assert!(direct_pk_err.is_err(), "Direct commit without previewId MUST reject passkeys (`F197`)");

    // 8e. Round 8 regressions (`F214`, `F216`, `F218`, `F219`, `F220`):
    //     (a) `F218`: A passkey item whose passkey another login already holds is stored as its
    //         own item; neither that login nor a sibling login of the same user is touched!
    let r8_a = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: None,
            item_kind: VaultItemKind::Login,
            title: "R8 Sibling A".to_string(),
            domain: "a.r8-prio.example".to_string(),
            domains: Some(vec!["a.r8-prio.example".to_string()]),
            username: "shared_r8".to_string(),
            password: "PwA".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let r8_b = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "R8 Sibling B".to_string(),
            domain: "b.r8-prio.example".to_string(),
            domains: Some(vec!["b.r8-prio.example".to_string()]),
            username: "shared_r8".to_string(),
            password: "PwB".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let (_, r8_b_pk, _) = vc
        .register_passkey(
            "r8-prio.example",
            "r8-prio.example",
            "R8",
            "shared_r8",
            "Shared R8",
            "c2hhcmVkX3I4",
            Some(&r8_b.id),
        )
        .unwrap();
    let r8_reimport_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765903000,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"p1","title":"R8 Reimport","scope":{{"urls":["https://r8-prio.example"]}},"credentials":[{{"type":"passkey","credentialId":"{}","rpId":"r8-prio.example","userName":"shared_r8","userHandle":"c2hhcmVkX3I4","key":"{}"}}]}}]}}]}}"#,
        r8_b_pk.credential_id, r8_b_pk.private_key_pkcs8
    );
    let r8_prev = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc,
        "cxf",
        "r8-prio.cxf",
        r8_reimport_cxf.as_bytes(),
        Some(epoch_now),
        None,
        None,
    )
    .unwrap();
    let r8_rep = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc,
        r8_prev["previewId"].as_str().unwrap(),
        r8_prev["sessionEpoch"].as_u64(),
        "skip",
        "single",
        Some(&r8_a.vault_id),
    )
    .unwrap();
    assert_eq!((r8_rep.imported_count, r8_rep.skipped_count, r8_rep.failed_count), (1, 0, 0));
    let r8_after = vc.snapshot().unwrap().items;
    assert!(
        r8_after.iter().find(|i| i.id == r8_a.id).unwrap().passkeys.is_empty(),
        "An imported passkey NEVER lands on a sibling login of the same user (`F218`)"
    );
    let r8_b_after = r8_after.iter().find(|i| i.id == r8_b.id).unwrap();
    assert_eq!(r8_b_after.passkeys.len(), 1);
    assert_eq!(r8_b_after.password, "PwB");
    let r8_reimported = r8_after.iter().find(|i| i.title == "R8 Reimport").unwrap();
    assert!(r8_reimported.is_passkey_only());
    assert_eq!(r8_reimported.passkeys[0].credential_id, r8_b_pk.credential_id);

    //     (b) `F220`: The same item again, skipped, with same key but DIFFERENT userHandle blocks auto-shred!
    let uh_file = outside_dir.path().join("r8-user-handle-conflict.cxf");
    let uh_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765903001,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"p1","title":"R8 Reimport","scope":{{"urls":["https://r8-prio.example"]}},"credentials":[{{"type":"passkey","credentialId":"{}","rpId":"r8-prio.example","userName":"shared_r8","userHandle":"b3RoZXJfaGFuZGxl","key":"{}"}}]}}]}}]}}"#,
        r8_b_pk.credential_id, r8_b_pk.private_key_pkcs8
    );
    std::fs::write(&uh_file, &uh_cxf).unwrap();
    let uh_sha = keyfold_crypto::sha256_bytes(uh_cxf.as_bytes());
    let uh_prev = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc,
        "cxf",
        "r8-user-handle-conflict.cxf",
        uh_cxf.as_bytes(),
        Some(epoch_now),
        Some(uh_file.to_string_lossy().into_owned()),
        Some(uh_sha),
    )
    .unwrap();
    let uh_rep = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc,
        uh_prev["previewId"].as_str().unwrap(),
        uh_prev["sessionEpoch"].as_u64(),
        "skip",
        "single",
        Some(&r8_a.vault_id),
    )
    .unwrap();
    assert_eq!((uh_rep.skipped_count, uh_rep.imported_count), (0, 1));
    assert!(
        uh_file.exists(),
        "Commit MUST NOT auto-shred source file (`F220`)"
    );

    //     (c) `F216`: An item with Alice's password and a passkey named for Bob is stored as the one
    //         item it is in the file: Bob's existing Login gains nothing, and the hybrid
    //         (alice@hyb + alice_handle) stays one Login too!
    let r8_bob = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "Bob Existing".to_string(),
            domain: "r8-mix.example".to_string(),
            domains: Some(vec!["r8-mix.example".to_string()]),
            username: "bob".to_string(),
            password: "BobPw!1".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let bob_raw = keyfold_crypto::create_passkey_credential("r8-mix.example", true).unwrap();
    let bob_cid = keyfold_migration::base64url_encode(&bob_raw.credential_id);
    let bob_key = keyfold_migration::base64url_encode(bob_raw.private_key_pkcs8.as_der());
    let hyb_raw = keyfold_crypto::create_passkey_credential("r8-hyb.example", true).unwrap();
    let hyb_cid = keyfold_migration::base64url_encode(&hyb_raw.credential_id);
    let hyb_key = keyfold_migration::base64url_encode(hyb_raw.private_key_pkcs8.as_der());
    let mix_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765903002,"accounts":[{{"id":"a","collections":[],"items":[
          {{"id":"m1","title":"Alice Mix","scope":{{"urls":["https://r8-mix.example"]}},"credentials":[
            {{"type":"basic-auth","username":{{"value":"alice"}},"password":{{"value":"AlicePw!1"}}}},
            {{"type":"passkey","credentialId":"{bob_cid}","rpId":"r8-mix.example","userName":"bob","userHandle":"Ym9i","key":"{bob_key}"}}
          ]}},
          {{"id":"m2","title":"Alice Hybrid","scope":{{"urls":["https://r8-hyb.example"]}},"credentials":[
            {{"type":"basic-auth","username":{{"value":"alice@r8-hyb.example"}},"password":{{"value":"HybPw!1"}}}},
            {{"type":"passkey","credentialId":"{hyb_cid}","rpId":"r8-hyb.example","userName":"alice_handle","userHandle":"YWxpY2U","key":"{hyb_key}"}}
          ]}}
        ]}}]}}"#
    );
    let mix_prev = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc,
        "cxf",
        "r8-mix.cxf",
        mix_cxf.as_bytes(),
        Some(epoch_now),
        None,
        None,
    )
    .unwrap();
    let _mix_rep = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc,
        mix_prev["previewId"].as_str().unwrap(),
        mix_prev["sessionEpoch"].as_u64(),
        "skip",
        "single",
        Some(&r8_a.vault_id),
    )
    .unwrap();
    let mix_snap = vc.snapshot().unwrap();
    let bob_after = mix_snap.items.iter().find(|i| i.id == r8_bob.id).unwrap();
    assert!(bob_after.passkeys.is_empty(), "Nothing of an imported item lands on another Login (`F216`)");
    assert_eq!(bob_after.password, "BobPw!1");
    let alice_mix = mix_snap.items.iter().find(|i| i.title == "Alice Mix").unwrap();
    assert_eq!((alice_mix.username.as_str(), alice_mix.password.as_str()), ("alice", "AlicePw!1"));
    assert_eq!(alice_mix.passkeys.len(), 1);
    assert_eq!(alice_mix.passkeys[0].credential_id, bob_cid);
    assert_eq!(
        mix_snap.items.iter().filter(|i| i.passkeys.iter().any(|p| p.credential_id == bob_cid)).count(),
        1
    );
    let alice_hyb = mix_snap.items.iter().find(|i| i.title == "Alice Hybrid").unwrap();
    assert_eq!(
        alice_hyb.passkeys.len(),
        1,
        "A hybrid passkey MUST remain on Alice Hybrid Login (`F216`)"
    );

    //     (d) `F214` + `F219`: Offline conflict archive/unarchive preserves BOTH branches' passkeys,
    //         and `resolve_conflict` merges complementary UV/non-UV HMAC extensions!
    {
        let dir_a = TempVaultDir::new("kf-win-r8-sync-a");
        let dir_b = TempVaultDir::new("kf-win-r8-sync-b");
        let dev_a = std::sync::Arc::new(
            VaultController::open(dir_a.path().to_path_buf(), Some("WinA".into()), None).unwrap(),
        );
        let dev_b = std::sync::Arc::new(
            VaultController::open(dir_b.path().to_path_buf(), Some("WinB".into()), None).unwrap(),
        );
        let pw = "SyncPasskeyR8!2026";
        dev_a.create_identity("R8Sync", IdentityGlyph::User, pw).unwrap();
        let (port_b, _, _, code_b) = dev_b.start_receiving_pairing(0).unwrap();
        let (offer, _) = dev_a.fetch_peer_pairing_offer("127.0.0.1", port_b).unwrap();
        dev_a.complete_xwing_pairing_as_sender(&offer, &code_b, "127.0.0.1", port_b).unwrap();
        dev_b.unlock_selected_identity(None, pw).unwrap();
        let port_a = dev_a.start_lan_server(0).unwrap();
        let base_arch = dev_a
            .save_item(SaveItemInput {
                existing_id: None,
                vault_id: None,
                item_kind: VaultItemKind::Login,
                title: "Conflict Archive PK".to_string(),
                domain: "arch-r8.example".to_string(),
                domains: Some(vec!["arch-r8.example".to_string()]),
                username: "arch@r8.example".to_string(),
                password: "Pw1".to_string(),
                totp_secret: String::new(),
                notes: String::new(),
                dev_meta: DevCredentialMeta::default(),
                sections: None,
            })
            .unwrap();
        let base_hmac = dev_a
            .save_item(SaveItemInput {
                existing_id: None,
                vault_id: None,
                item_kind: VaultItemKind::Login,
                title: "Conflict HMAC PK".to_string(),
                domain: "hmac-r8.example".to_string(),
                domains: Some(vec!["hmac-r8.example".to_string()]),
                username: "hmac@r8.example".to_string(),
                password: "Pw2".to_string(),
                totp_secret: String::new(),
                notes: String::new(),
                dev_meta: DevCredentialMeta::default(),
                sections: None,
            })
            .unwrap();
        dev_b.sync_with_lan_peer("127.0.0.1", port_a, None).unwrap();

        // Both devices offline register different passkeys on `base_arch` -> conflict!
        let (_, pk_a, _) = dev_a
            .register_passkey("arch-r8.example", "arch-r8.example", "Arch", "arch@r8.example", "A", "YQ", Some(&base_arch.id))
            .unwrap();
        let (_, pk_b, _) = dev_b
            .register_passkey("arch-r8.example", "arch-r8.example", "Arch", "arch@r8.example", "B", "Yg", Some(&base_arch.id))
            .unwrap();

        // Both devices offline attach the SAME (rpId, credentialId, key) with complementary UV/noUV HMAC!
        let shared_raw = keyfold_crypto::create_passkey_credential("hmac-r8.example", true).unwrap();
        let shared_cid = keyfold_migration::base64url_encode(&shared_raw.credential_id);
        let shared_key = keyfold_migration::base64url_encode(shared_raw.private_key_pkcs8.as_der());
        let pk_uv = keyfold_windows::models::PasskeyRecord {
            credential_id: shared_cid.clone(),
            rp_id: "hmac-r8.example".to_string(),
            rp_name: "HMAC".to_string(),
            user_name: "hmac@r8.example".to_string(),
            user_display_name: "HMAC".to_string(),
            user_handle: "aG1hYw".to_string(),
            private_key_pkcs8: shared_key.clone(),
            cose_algorithm: -7,
            created_at_ms: 1000,
            last_used_at_ms: 1000,
            origin: "https://hmac-r8.example".to_string(),
            hmac_secret: "AQIDBA".to_string(),
        };
        let mut pk_nouv = pk_uv.clone();
        pk_nouv.created_at_ms = 2000;
        pk_nouv.hmac_secret = ":BQYHCA".to_string();
        dev_a.attach_passkeys_for_session(&base_hmac.id, vec![pk_uv], "hmac@r8.example", None).unwrap();
        dev_b.attach_passkeys_for_session(&base_hmac.id, vec![pk_nouv], "hmac@r8.example", None).unwrap();

        dev_b.sync_with_lan_peer("127.0.0.1", port_a, None).unwrap();
        assert_eq!(dev_b.snapshot().unwrap().conflicts.len(), 2);

        // `F214`: Archive conflicted item directly -> unarchive -> BOTH passkeys survive!
        dev_b.archive_item(&base_arch.id).unwrap();
        let restored = dev_b.unarchive_item(&base_arch.id).unwrap();
        assert_eq!(restored.passkeys.len(), 2, "Archive+unarchive on conflicted item MUST preserve BOTH branches' passkeys (`F214`)");
        assert!(restored.passkeys.iter().any(|p| p.credential_id == pk_a.credential_id));
        assert!(restored.passkeys.iter().any(|p| p.credential_id == pk_b.credential_id));

        // `F219`: Resolve conflict on complementary HMAC branches -> combined `AQIDBA:BQYHCA`!
        let snapshot = dev_b.snapshot().unwrap();
        let chosen = snapshot.conflicts.iter().find(|c| c.id == base_hmac.id).unwrap().branches.last().unwrap();
        let resolved = dev_b
            .resolve_conflict_from_revision(
                &base_hmac.id,
                Some(&chosen.revision_id_base64),
                "Conflict HMAC PK".to_string(),
                "hmac-r8.example".to_string(),
                "hmac@r8.example".to_string(),
                "Pw2".to_string(),
                String::new(),
                Vec::new(),
                Some(VaultItemKind::Login),
                None,
            )
            .unwrap();
        assert_eq!(resolved.passkeys.len(), 1);
        assert_eq!(resolved.passkeys[0].created_at_ms, chosen.passkeys[0].created_at_ms);
        assert_eq!(
            resolved.passkeys[0].hmac_secret, "AQIDBA:BQYHCA",
            "Conflict resolution MUST merge complementary UV/non-UV HMAC halves (`F219`)"
        );
        dev_a.stop_lan_server();
    }

    // 8f. Round 9 regressions (`F233` [P1], `F235` [P2]):
    //     (a) `F233`: Bob ALREADY holds passkey X; importing Alice's basic-auth + Bob's passkey X
    //         leaves Bob's login unchanged. Alice's Login is created as the file has it
    //         (the same key is no conflict, so her item keeps its copy of X)!
    let r9_bob = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "R9 Bob Owns X".to_string(),
            domain: "r9-f233.example".to_string(),
            domains: Some(vec!["r9-f233.example".to_string()]),
            username: "bob".to_string(),
            password: "BobOriginalPw!9".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let (_, r9_bob_pk, _) = vc
        .register_passkey(
            "r9-f233.example",
            "r9-f233.example",
            "R9",
            "bob",
            "Bob",
            "Ym9iOQ",
            Some(&r9_bob.id),
        )
        .unwrap();
    let r9_mixed_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765904000,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"f233","title":"Alice Mixed R9","scope":{{"urls":["https://r9-f233.example"]}},"credentials":[{{"type":"basic-auth","username":{{"value":"alice"}},"password":{{"value":"AliceNewPw!9"}}}},{{"type":"passkey","credentialId":"{}","rpId":"r9-f233.example","userName":"bob","userHandle":"Ym9iOQ","key":"{}"}}]}}]}}]}}"#,
        r9_bob_pk.credential_id, r9_bob_pk.private_key_pkcs8
    );
    let r9_prev = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "cxf", "r9-f233.cxf", r9_mixed_cxf.as_bytes(), Some(epoch_now), None, None,
    )
    .unwrap();
    let _r9_rep = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc, r9_prev["previewId"].as_str().unwrap(), r9_prev["sessionEpoch"].as_u64(),
        "skip", "single", Some(&r8_a.vault_id),
    )
    .unwrap();
    let r9_snap = vc.snapshot().unwrap();
    let r9_bob_after = r9_snap.items.iter().find(|i| i.id == r9_bob.id).unwrap();
    assert_eq!(r9_bob_after.username, "bob", "Bob's username MUST NOT be overwritten by Alice (`F233`)");
    assert_eq!(r9_bob_after.password, "BobOriginalPw!9", "Bob's password MUST NOT be overwritten by Alice (`F233`)");
    assert_eq!(r9_bob_after.passkeys.len(), 1);
    let r9_alice = r9_snap.items.iter().find(|i| i.title == "Alice Mixed R9").unwrap();
    assert_eq!(r9_alice.username, "alice");
    assert_eq!(r9_alice.password, "AliceNewPw!9");
    assert_eq!(r9_alice.passkeys.len(), 1);
    assert_eq!(r9_alice.passkeys[0].credential_id, r9_bob_pk.credential_id);
    assert_eq!(r9_bob_after.passkeys[0].credential_id, r9_bob_pk.credential_id);

    //     (b) `F235`: A passkey item titled like password Login A (`a.r9-f235.example`), carrying the
    //         passkey Y that Login B ALREADY holds for `r9-f235.example` -> it is neither A nor B:
    //         `skip` stores it as its own item and puts nothing on A or B!
    let r9_exact_a = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "R9 Exact Hit A".to_string(),
            domain: "a.r9-f235.example".to_string(),
            domains: Some(vec!["a.r9-f235.example".to_string()]),
            username: "shared_f235".to_string(),
            password: "PwA".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let r9_exact_b = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "R9 Owner B".to_string(),
            domain: "b.r9-f235.example".to_string(),
            domains: Some(vec!["b.r9-f235.example".to_string()]),
            username: "shared_f235".to_string(),
            password: "PwB".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let (_, r9_pk_y, _) = vc
        .register_passkey(
            "r9-f235.example",
            "r9-f235.example",
            "R9",
            "shared_f235",
            "Shared",
            "ZjIzNQ",
            Some(&r9_exact_b.id),
        )
        .unwrap();
    let r9_f235_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765904001,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"f235","title":"R9 Exact Hit A","scope":{{"urls":["https://a.r9-f235.example"]}},"credentials":[{{"type":"passkey","credentialId":"{}","rpId":"r9-f235.example","userName":"shared_f235","userHandle":"ZjIzNQ","key":"{}"}}]}}]}}]}}"#,
        r9_pk_y.credential_id, r9_pk_y.private_key_pkcs8
    );
    let r9_f235_prev = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "cxf", "r9-f235.cxf", r9_f235_cxf.as_bytes(), Some(epoch_now), None, None,
    )
    .unwrap();
    let r9_f235_rep = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc, r9_f235_prev["previewId"].as_str().unwrap(), r9_f235_prev["sessionEpoch"].as_u64(),
        "skip", "single", Some(&r8_a.vault_id),
    )
    .unwrap();
    assert_eq!((r9_f235_rep.imported_count, r9_f235_rep.skipped_count), (1, 0));
    let r9_f235_snap = vc.snapshot().unwrap();
    let r9_a_after = r9_f235_snap.items.iter().find(|i| i.id == r9_exact_a.id).unwrap();
    assert!(
        r9_a_after.passkeys.is_empty() && r9_a_after.password == "PwA",
        "Password Login A MUST NOT receive the passkey of a passkey item with its title (`F235`)"
    );
    let r9_y_holders = passkey_holders(&r9_f235_snap.items, &r9_pk_y.credential_id);
    assert_eq!(r9_y_holders.len(), 2);
    assert!(r9_y_holders.iter().any(|i| i.id == r9_exact_b.id && i.password == "PwB" && i.passkeys.len() == 1));
    assert!(r9_y_holders.iter().any(|i| i.id != r9_exact_b.id && i.is_passkey_only()));

    // 8e. Round 10 regressions (`F253`, `F256`, `F257`, `F258`, `F261`, `F264`, `F267`):
    //     (a) `F253`: Passkeys `[pk1, pk2]` with same `(rpId, userName)` held by two distinct
    //         Logins B & C, imported on Alice's item, stay on that item: B & C gain nothing!
    let r10_b = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "R10 Owner B".to_string(),
            domain: "b.r10-f253.example".to_string(),
            domains: Some(vec!["b.r10-f253.example".to_string()]),
            username: "shared_f253".to_string(),
            password: "PwB".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let r10_c = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "R10 Owner C".to_string(),
            domain: "c.r10-f253.example".to_string(),
            domains: Some(vec!["c.r10-f253.example".to_string()]),
            username: "shared_f253".to_string(),
            password: "PwC".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let (_, r10_pk1, _) = vc
        .register_passkey(
            "r10-f253.example",
            "r10-f253.example",
            "R10",
            "shared_f253",
            "Shared",
            "ZjI1MzE",
            Some(&r10_b.id),
        )
        .unwrap();
    let (_, r10_pk2, _) = vc
        .register_passkey(
            "r10-f253.example",
            "r10-f253.example",
            "R10",
            "shared_f253",
            "Shared",
            "ZjI1MzI",
            Some(&r10_c.id),
        )
        .unwrap();
    let r10_f253_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765905000,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"f253","title":"R10 Alice F253","scope":{{"urls":["https://r10-f253.example"]}},"credentials":[{{"type":"basic-auth","username":{{"value":"alice_f253"}},"password":{{"value":"AlicePw10"}}}},{{"type":"passkey","credentialId":"{}","rpId":"r10-f253.example","userName":"shared_f253","userHandle":"ZjI1MzE","key":"{}"}},{{"type":"passkey","credentialId":"{}","rpId":"r10-f253.example","userName":"shared_f253","userHandle":"ZjI1MzI","key":"{}"}}]}}]}}]}}"#,
        r10_pk1.credential_id, r10_pk1.private_key_pkcs8,
        r10_pk2.credential_id, r10_pk2.private_key_pkcs8
    );
    let r10_f253_prev = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "cxf", "r10-f253.cxf", r10_f253_cxf.as_bytes(), Some(epoch_now), None, None,
    )
    .unwrap();
    // `F264`: Preview duplicateCount must match commit (alice_f253 != shared_f253 -> 0 duplicates).
    assert_eq!(
        r10_f253_prev["summary"]["duplicateCount"], 0,
        "Different-user item carrying another owner's passkey MUST NOT count as duplicate (`F264`)"
    );
    // `F261`: Second concurrent preview in same session MUST NOT invalidate the first previewId.
    let r10_other_prev = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "cxf", "r10-f261.cxf", r10_f253_cxf.as_bytes(), Some(epoch_now), None, None,
    )
    .unwrap();
    assert_ne!(r10_f253_prev["previewId"], r10_other_prev["previewId"]);
    let _r10_f253_rep = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc, r10_f253_prev["previewId"].as_str().unwrap(), r10_f253_prev["sessionEpoch"].as_u64(),
        "skip", "single", Some(&r8_a.vault_id),
    )
    .unwrap();
    let r10_snap = vc.snapshot().unwrap();
    let r10_b_after = r10_snap.items.iter().find(|i| i.id == r10_b.id).unwrap();
    let r10_c_after = r10_snap.items.iter().find(|i| i.id == r10_c.id).unwrap();
    assert_eq!(r10_b_after.passkeys.len(), 1, "Owner B MUST NOT receive C's passkey (`F253`)");
    assert_eq!(r10_c_after.passkeys.len(), 1, "Owner C MUST NOT receive B's passkey (`F253`)");
    let r10_alice = r10_snap.items.iter().find(|i| i.title == "R10 Alice F253").unwrap();
    assert_eq!((r10_alice.username.as_str(), r10_alice.password.as_str()), ("alice_f253", "AlicePw10"));
    assert_eq!(r10_alice.passkeys.len(), 2);

    //     (b) `F256`: Skipped API Credential with differing `dev_meta` (endpoint/provider) MUST block auto-shred.
    let api_meta_old = DevCredentialMeta {
        provider: "OldCloud".to_string(),
        endpoint: "https://old.api.example".to_string(),
        ..Default::default()
    };
    let _r10_api = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::ApiCredential,
            title: "R10 API Key".to_string(),
            domain: String::new(),
            domains: Some(vec![]),
            username: "ak_r10".to_string(),
            password: "sk_r10_same".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: api_meta_old,
            sections: None,
        })
        .unwrap();
    let r10_api_cxf = r#"{"version":{"major":1,"minor":0},"exporterName":"Test","timestamp":1765905001,"accounts":[{"id":"a","collections":[],"items":[{"id":"f256","title":"R10 API Key","credentials":[{"type":"api-key","key":"sk_r10_same","username":"ak_r10","vendor":"NewCloud","url":"https://new.api.example"}]}]}]}"#;
    let r10_shred_path = dir.path().join("r10-f256.cxf");
    std::fs::write(&r10_shred_path, r10_api_cxf).unwrap();
    let r10_api_hash = keyfold_crypto::sha256_bytes(r10_api_cxf.as_bytes());
    let r10_api_prev = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc,
        "cxf",
        "r10-f256.cxf",
        r10_api_cxf.as_bytes(),
        Some(epoch_now),
        Some(r10_shred_path.to_string_lossy().to_string()),
        Some(r10_api_hash),
    )
    .unwrap();
    let _r10_api_rep = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc,
        r10_api_prev["previewId"].as_str().unwrap(),
        r10_api_prev["sessionEpoch"].as_u64(),
        "skip",
        "single",
        Some(&r8_a.vault_id),
    )
    .unwrap();
    assert!(r10_shred_path.exists(), "Commit MUST NOT auto-shred source file (`F256`)");

    // The new record keeps both declared sites and its passkey. The original stays intact.
    let r10_f257_alice = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "R10 F257 Alice".to_string(),
            domain: "a.r10-f257.example".to_string(),
            domains: Some(vec!["a.r10-f257.example".to_string()]),
            username: "alice_f257".to_string(),
            password: "OldPw".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let bob_f257_pk = keyfold_crypto::create_passkey_credential("b.r10-f257.example", true).unwrap();
    let bob_f257_cid = keyfold_migration::base64url_encode(&bob_f257_pk.credential_id);
    let bob_f257_key = keyfold_migration::base64url_encode(bob_f257_pk.private_key_pkcs8.as_der());
    let r10_f257_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765905002,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"f257","title":"R10 F257 Alice","scope":{{"urls":["https://a.r10-f257.example","https://b.r10-f257.example"]}},"credentials":[{{"type":"basic-auth","username":{{"value":"alice_f257"}},"password":{{"value":"NewPw257"}}}},{{"type":"passkey","credentialId":"{}","rpId":"b.r10-f257.example","userName":"bob_f257","userHandle":"Ym9iMjU3","key":"{}"}}]}}]}}]}}"#,
        bob_f257_cid, bob_f257_key
    );
    let r10_f257_prev = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "cxf", "r10-f257.cxf", r10_f257_cxf.as_bytes(), Some(epoch_now), None, None,
    )
    .unwrap();
    let _r10_f257_rep = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc, r10_f257_prev["previewId"].as_str().unwrap(), r10_f257_prev["sessionEpoch"].as_u64(),
        "skip", "single", Some(&r8_a.vault_id),
    )
    .unwrap();
    let r10_f257_alice_after = vc
        .snapshot()
        .unwrap()
        .items
        .into_iter()
        .find(|i| i.id != r10_f257_alice.id && i.password == "NewPw257")
        .unwrap();
    assert!(
        r10_f257_alice_after.domains.iter().any(|d| d == "a.r10-f257.example")
            && r10_f257_alice_after.domains.iter().any(|d| d == "b.r10-f257.example"),
        "Explicit URLs on password import MUST NOT be stripped (`F257`): {:?}",
        r10_f257_alice_after.domains
    );
    assert_eq!(r10_f257_alice_after.password, "NewPw257");
    assert_eq!(r10_f257_alice_after.passkeys.len(), 1);
    assert_eq!(r10_f257_alice_after.passkeys[0].credential_id, bob_f257_cid);

    //     (d) `F258`: Pure-passkey Login whose username was renamed -> importing the original pure-passkey
    //         CXF stores it as an item of its own, passkey included: NEVER an empty ghost Login!
    let r10_f258_owner = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "R10 F258 Renamed".to_string(),
            domain: "r10-f258.example".to_string(),
            domains: Some(vec!["r10-f258.example".to_string()]),
            username: "alice_f258_renamed".to_string(),
            password: String::new(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let (_, r10_f258_pk, _) = vc
        .register_passkey(
            "r10-f258.example",
            "r10-f258.example",
            "R10",
            "alice_f258",
            "Alice",
            "YWxpY2UyNTg",
            Some(&r10_f258_owner.id),
        )
        .unwrap();
    let r10_f258_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765905003,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"f258","title":"R10 F258 Original","scope":{{"urls":["https://r10-f258.example"]}},"credentials":[{{"type":"passkey","credentialId":"{}","rpId":"r10-f258.example","userName":"alice_f258","userHandle":"YWxpY2UyNTg","key":"{}"}}]}}]}}]}}"#,
        r10_f258_pk.credential_id, r10_f258_pk.private_key_pkcs8
    );
    let r10_f258_prev = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "cxf", "r10-f258.cxf", r10_f258_cxf.as_bytes(), Some(epoch_now), None, None,
    )
    .unwrap();
    let _r10_f258_rep = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc, r10_f258_prev["previewId"].as_str().unwrap(), r10_f258_prev["sessionEpoch"].as_u64(),
        "skip", "single", Some(&r8_a.vault_id),
    )
    .unwrap();
    let f258_items: Vec<_> = vc
        .snapshot()
        .unwrap()
        .items
        .into_iter()
        .filter(|i| i.domains.iter().any(|d| d == "r10-f258.example"))
        .collect();
    assert_eq!(f258_items.len(), 2);
    assert!(
        f258_items.iter().all(|i| i.passkeys.len() == 1 && i.passkeys[0].credential_id == r10_f258_pk.credential_id),
        "Re-importing pure-passkey item after username rename MUST NOT create ghost Login (`F258`)"
    );
    let f258_owner_after = f258_items.iter().find(|i| i.id == r10_f258_owner.id).unwrap();
    assert_eq!(f258_owner_after.username, "alice_f258_renamed");
    assert!(f258_items.iter().any(|i| i.title == "R10 F258 Original" && i.username == "alice_f258"));

    //     (e) `F267`: Whitespace-only password with passkey MUST NOT be classified as passkey-only.
    let mut ws_pw_item = r10_f258_owner.clone();
    ws_pw_item.passkeys = vec![r10_f258_pk];
    ws_pw_item.password = "   ".to_string();
    assert!(!ws_pw_item.is_passkey_only(), "Whitespace password is a real secret (`F267`)");

    // 8f. Round 11 regressions (`F273`, `F277`):
    //     (a) `F273`: Skipped Login whose incoming explicit URLs contain an extra domain `b.r11-f273.example`
    //         MUST keep existing domains unchanged AND block source-file auto-shred!
    let r11_f273_existing = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "R11 F273 Login".to_string(),
            domain: "a.r11-f273.example".to_string(),
            domains: Some(vec!["a.r11-f273.example".to_string()]),
            username: "alice_f273".to_string(),
            password: "SamePassword!11".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let r11_f273_cxf = r#"{"version":{"major":1,"minor":0},"exporterName":"Test","timestamp":1765906000,"accounts":[{"id":"a","collections":[],"items":[{"id":"f273","title":"R11 F273 Login","scope":{"urls":["https://a.r11-f273.example","https://b.r11-f273.example"]},"credentials":[{"type":"basic-auth","username":{"value":"alice_f273"},"password":{"value":"SamePassword!11"}}]}]}]}"#;
    let r11_f273_path = dir.path().join("r11-f273.cxf");
    std::fs::write(&r11_f273_path, r11_f273_cxf).unwrap();
    let r11_f273_hash = keyfold_crypto::sha256_bytes(r11_f273_cxf.as_bytes());
    let r11_f273_prev = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc,
        "cxf",
        "r11-f273.cxf",
        r11_f273_cxf.as_bytes(),
        Some(epoch_now),
        Some(r11_f273_path.to_string_lossy().to_string()),
        Some(r11_f273_hash),
    )
    .unwrap();
    let r11_f273_rep = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc,
        r11_f273_prev["previewId"].as_str().unwrap(),
        r11_f273_prev["sessionEpoch"].as_u64(),
        "skip",
        "single",
        Some(&r8_a.vault_id),
    )
    .unwrap();
    assert_eq!(r11_f273_rep.failed_count, 0);
    assert!(r11_f273_path.exists());
    let r11_f273_after = vc
        .snapshot()
        .unwrap()
        .items
        .into_iter()
        .find(|i| i.id == r11_f273_existing.id)
        .unwrap();
    assert_eq!(
        r11_f273_after.domains,
        vec!["a.r11-f273.example".to_string()],
        "Skip MUST NOT widen existing Login's domains (`F273`)"
    );

    //     (b) `F277`: Five stale slow preview parses completing AFTER a newer fast preview
    //         MUST be rejected by server-side `req_seq` and NEVER evict the active preview!
    let mut stale_seqs = Vec::new();
    for _ in 0..5 {
        let (_, seq) = vc.begin_migration_preview_request(Some(epoch_now)).unwrap();
        stale_seqs.push(seq);
    }
    let (_, latest_seq) = vc.begin_migration_preview_request(Some(epoch_now)).unwrap();
    let r11_f277_cxf = r#"{"version":{"major":1,"minor":0},"exporterName":"Test","timestamp":1765906001,"accounts":[{"id":"a","collections":[],"items":[{"id":"f277","title":"R11 Latest Preview","scope":{"urls":["https://latest-f277.example"]},"credentials":[{"type":"basic-auth","username":{"value":"latest"},"password":{"value":"LatestPw!11"}}]}]}]}"#;
    let latest_prev = keyfold_windows::migration_bridge::preview_from_bytes_with_request(
        &vc,
        "cxf",
        "latest.cxf",
        r11_f277_cxf.as_bytes(),
        Some(epoch_now),
        Some(latest_seq),
        None,
        None,
        None,
    )
    .unwrap();
    for stale_seq in stale_seqs {
        let stale_res = keyfold_windows::migration_bridge::preview_from_bytes_with_request(
            &vc,
            "cxf",
            "stale.cxf",
            r11_f277_cxf.as_bytes(),
            Some(epoch_now),
            Some(stale_seq),
            None,
            None,
            None,
        );
        assert!(stale_res.is_err(), "Stale preview seq {stale_seq} MUST be rejected (`F277`)");
    }
    let latest_commit = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc,
        latest_prev["previewId"].as_str().unwrap(),
        latest_prev["sessionEpoch"].as_u64(),
        "skip",
        "single",
        Some(&r8_a.vault_id),
    )
    .unwrap();
    assert_eq!(latest_commit.imported_count, 1, "Active latest preview MUST NOT be evicted by stale parses (`F277`)");

    // 8g. Round 12 regressions (`F285`, `F286`, `F287`, `F288`, `F289`):
    //     (a) `F285`: Overwrite keeping preserved TOTP intersects domains AND blocks auto-shred when
    //         an explicit incoming domain (`b.r12-f285.example`) is dropped!
    let r12_f285 = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "R12 F285 Overwrite".to_string(),
            domain: "a.r12-f285.example".to_string(),
            domains: Some(vec!["a.r12-f285.example".to_string()]),
            username: "alice_f285".to_string(),
            password: "OldPw285".to_string(),
            totp_secret: "JBSWY3DPEHPK3PXP".to_string(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let r12_f285_cxf = r#"{"version":{"major":1,"minor":0},"exporterName":"Test","timestamp":1765907000,"accounts":[{"id":"a","collections":[],"items":[{"id":"f285","title":"R12 F285 Overwrite","scope":{"urls":["https://a.r12-f285.example","https://b.r12-f285.example"]},"credentials":[{"type":"basic-auth","username":{"value":"alice_f285"},"password":{"value":"NewPw285"}}]}]}]}"#;
    let r12_f285_path = dir.path().join("r12-f285.cxf");
    std::fs::write(&r12_f285_path, r12_f285_cxf).unwrap();
    let r12_f285_hash = keyfold_crypto::sha256_bytes(r12_f285_cxf.as_bytes());
    let r12_f285_prev = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc,
        "cxf",
        "r12-f285.cxf",
        r12_f285_cxf.as_bytes(),
        Some(epoch_now),
        Some(r12_f285_path.to_string_lossy().to_string()),
        Some(r12_f285_hash),
    )
    .unwrap();
    let _r12_f285_rep = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc,
        r12_f285_prev["previewId"].as_str().unwrap(),
        r12_f285_prev["sessionEpoch"].as_u64(),
        "skip",
        "single",
        Some(&r8_a.vault_id),
    )
    .unwrap();
    assert!(r12_f285_path.exists());
    assert_eq!(
        vc.snapshot().unwrap().items.into_iter().find(|i| i.id == r12_f285.id).unwrap().domains,
        vec!["a.r12-f285.example".to_string()]
    );

    //     (b) `F286`: A Login without a site that brings a new `f286.example` passkey is the same item as
    //         the stored Login without a site: `skip` writes nothing, so neither that Login nor the
    //         Login of the same user on `f286.example` gains the passkey!
    let r12_domainless = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "R12 Domainless".to_string(),
            domain: String::new(),
            domains: Some(vec![]),
            username: "alice_f286".to_string(),
            password: "DomainlessPw".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let r12_scoped = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "R12 Scoped Site".to_string(),
            domain: "f286.example".to_string(),
            domains: Some(vec!["f286.example".to_string()]),
            username: "alice_f286".to_string(),
            password: "ScopedPw".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let f286_pk_raw = keyfold_crypto::create_passkey_credential("f286.example", true).unwrap();
    let f286_cid = keyfold_migration::base64url_encode(&f286_pk_raw.credential_id);
    let f286_key = keyfold_migration::base64url_encode(f286_pk_raw.private_key_pkcs8.as_der());
    let r12_f286_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765907001,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"f286","title":"R12 Domainless","credentials":[{{"type":"basic-auth","username":{{"value":"alice_f286"}},"password":{{"value":"DomainlessPw"}}}},{{"type":"passkey","credentialId":"{f286_cid}","rpId":"f286.example","userName":"alice_f286","userHandle":"YQ","key":"{f286_key}"}}]}}]}}]}}"#
    );
    let r12_f286_prev = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "cxf", "r12-f286.cxf", r12_f286_cxf.as_bytes(), Some(epoch_now), None, None,
    )
    .unwrap();
    let rep_f286 = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc, r12_f286_prev["previewId"].as_str().unwrap(), r12_f286_prev["sessionEpoch"].as_u64(),
        "skip", "single", Some(&r8_a.vault_id),
    )
    .unwrap();
    assert_eq!((rep_f286.skipped_count, rep_f286.imported_count), (0, 1));
    let snap_f286 = vc.snapshot().unwrap();
    assert_eq!(passkey_holders(&snap_f286.items, &f286_cid).len(), 1);
    assert!(snap_f286.items.iter().find(|i| i.id == r12_domainless.id).unwrap().passkeys.is_empty());
    assert_eq!(snap_f286.items.iter().find(|i| i.id == r12_scoped.id).unwrap().password, "ScopedPw");

    //     (c) `F287`: A passkey item for `alice` is stored on its own beside the `Alice` and `alice` Logins!
    let r12_upper = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "R12 Case Upper".to_string(),
            domain: "case-r12.example".to_string(),
            domains: Some(vec!["case-r12.example".to_string()]),
            username: "Alice".to_string(),
            password: "PwU".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let r12_lower = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "R12 Case Lower".to_string(),
            domain: "case-r12.example".to_string(),
            domains: Some(vec!["case-r12.example".to_string()]),
            username: "alice".to_string(),
            password: "PwL".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let f287_pk_raw = keyfold_crypto::create_passkey_credential("case-r12.example", true).unwrap();
    let f287_cid = keyfold_migration::base64url_encode(&f287_pk_raw.credential_id);
    let f287_key = keyfold_migration::base64url_encode(f287_pk_raw.private_key_pkcs8.as_der());
    let r12_f287_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765907002,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"f287","title":"Third Title Case","scope":{{"urls":["https://case-r12.example"]}},"credentials":[{{"type":"passkey","credentialId":"{f287_cid}","rpId":"case-r12.example","userName":"alice","userHandle":"YQ","key":"{f287_key}"}}]}}]}}]}}"#
    );
    let r12_f287_prev = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "cxf", "r12-f287.cxf", r12_f287_cxf.as_bytes(), Some(epoch_now), None, None,
    )
    .unwrap();
    let _ = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc, r12_f287_prev["previewId"].as_str().unwrap(), r12_f287_prev["sessionEpoch"].as_u64(),
        "skip", "single", Some(&r8_a.vault_id),
    )
    .unwrap();
    let snap_f287 = vc.snapshot().unwrap();
    assert!(snap_f287.items.iter().find(|i| i.id == r12_upper.id).unwrap().passkeys.is_empty(), "Upper-case `Alice` MUST NOT steal `alice`'s passkey (`F287`)");
    assert!(snap_f287.items.iter().find(|i| i.id == r12_lower.id).unwrap().passkeys.is_empty(), "`F287`");
    let f287_holders = passkey_holders(&snap_f287.items, &f287_cid);
    assert_eq!(f287_holders.len(), 1);
    assert!(f287_holders[0].is_passkey_only());
    assert_eq!((f287_holders[0].title.as_str(), f287_holders[0].username.as_str()), ("Third Title Case", "alice"));

    // A passkey with different HMAC metadata is stored independently.
    let f288_pk_raw = keyfold_crypto::create_passkey_credential("hmac-r12.example", true).unwrap();
    let f288_cid = keyfold_migration::base64url_encode(&f288_pk_raw.credential_id);
    let f288_key = keyfold_migration::base64url_encode(f288_pk_raw.private_key_pkcs8.as_der());
    let r12_f288_cxf1 = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765907003,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"f288a","title":"HMAC R12","scope":{{"urls":["https://hmac-r12.example"]}},"credentials":[{{"type":"passkey","credentialId":"{f288_cid}","rpId":"hmac-r12.example","userName":"h12","userHandle":"YQ","key":"{f288_key}","fido2Extensions":{{"hmacCredentials":{{"credWithUV":"AQIDBA","credWithoutUV":"CQoLDA"}}}}}}]}}]}}]}}"#
    );
    let r12_f288_cxf2 = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765907004,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"f288b","title":"HMAC R12","scope":{{"urls":["https://hmac-r12.example"]}},"credentials":[{{"type":"passkey","credentialId":"{f288_cid}","rpId":"hmac-r12.example","userName":"h12","userHandle":"YQ","key":"{f288_key}","fido2Extensions":{{"hmacCredentials":{{"credWithUV":"BQYHCA"}}}}}}]}}]}}]}}"#
    );
    let p288_1 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(&vc, "cxf", "h1.cxf", r12_f288_cxf1.as_bytes(), Some(epoch_now), None, None).unwrap();
    let _ = keyfold_windows::migration_bridge::commit_stored_preview(&vc, p288_1["previewId"].as_str().unwrap(), p288_1["sessionEpoch"].as_u64(), "skip", "single", Some(&r8_a.vault_id)).unwrap();
    let p288_2 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(&vc, "cxf", "h2.cxf", r12_f288_cxf2.as_bytes(), Some(epoch_now), None, None).unwrap();
    let _ = keyfold_windows::migration_bridge::commit_stored_preview(&vc, p288_2["previewId"].as_str().unwrap(), p288_2["sessionEpoch"].as_u64(), "skip", "single", Some(&r8_a.vault_id)).unwrap();
    let mut secrets: Vec<_> = vc.snapshot().unwrap().items.into_iter()
        .filter(|item| item.title == "HMAC R12")
        .map(|item| item.passkeys[0].hmac_secret.clone()).collect();
    secrets.sort();
    assert_eq!(secrets, ["AQIDBA:CQoLDA", "BQYHCA"]);

    //     (e) `F289`: Ordinary Apple CSV row with ONLY title + URL MUST persist instead of being dropped!
    let r12_csv_only_url = "Title,URL,Username,Password,Notes,OTPAuth\nBookmarkOnly,https://f289-only.example,,,,\n";
    let p289 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "apple_passwords", "f289.csv", r12_csv_only_url.as_bytes(), Some(epoch_now), None, None,
    )
    .unwrap();
    let rep289 = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc, p289["previewId"].as_str().unwrap(), p289["sessionEpoch"].as_u64(),
        "skip", "single", Some(&r8_a.vault_id),
    )
    .unwrap();
    assert_eq!(rep289.imported_count, 1, "Ordinary title+URL CSV Login MUST be imported (`F289`)");
    assert!(vc.snapshot().unwrap().items.iter().any(|i| i.primary_domain() == "f289-only.example"));

    // 8i. Round 13 regressions (`F298`, `F299`, `F300`, `F301`, `F302`):
    //     (a) `F299` + `F301`: Same title & domain with `Alice` before `alice`:
    //         - `register_passkey` auto-match MUST attach to exact-case `alice` (NOT `Alice`)!
    //         - A passkey item with that title + domain for `alice` is its own item beside both!
    let r13_upper = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "R13 Shared Title".to_string(),
            domain: "r13-case.example".to_string(),
            domains: Some(vec!["r13-case.example".to_string()]),
            username: "Alice".to_string(),
            password: "PwUpper13".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let r13_lower = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "R13 Shared Title".to_string(),
            domain: "r13-case.example".to_string(),
            domains: Some(vec!["r13-case.example".to_string()]),
            username: "alice".to_string(),
            password: "PwLower13".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    // `F301`: register_passkey auto-match prefers exact-case `alice` over earlier `Alice`
    let (r13_reg_item, _, _) = vc
        .register_passkey(
            "r13-case.example",
            "r13-case.example",
            "R13 Case",
            "alice",
            "alice",
            "YWxpY2U",
            None,
        )
        .unwrap();
    assert_eq!(
        r13_reg_item.id, r13_lower.id,
        "register_passkey auto-match MUST pick exact-case `alice` over earlier `Alice` (`F301`)"
    );
    // `F299`: A passkey-only item with identical title & domain is the same item as neither Login!
    let f299_pk = keyfold_crypto::create_passkey_credential("r13-case.example", true).unwrap();
    let f299_cid = keyfold_migration::base64url_encode(&f299_pk.credential_id);
    let f299_key = keyfold_migration::base64url_encode(f299_pk.private_key_pkcs8.as_der());
    let r13_f299_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765908001,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"f299","title":"R13 Shared Title","scope":{{"urls":["https://r13-case.example"]}},"credentials":[{{"type":"passkey","credentialId":"{f299_cid}","rpId":"r13-case.example","userName":"alice","userHandle":"YQ","key":"{f299_key}"}}]}}]}}]}}"#
    );
    let p299 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "cxf", "f299.cxf", r13_f299_cxf.as_bytes(), Some(epoch_now), None, None,
    )
    .unwrap();
    let _ = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc, p299["previewId"].as_str().unwrap(), p299["sessionEpoch"].as_u64(),
        "skip", "single", Some(&r8_a.vault_id),
    )
    .unwrap();
    let snap_r13_case = vc.snapshot().unwrap();
    assert!(
        snap_r13_case.items.iter().find(|i| i.id == r13_upper.id).unwrap().passkeys.is_empty(),
        "Normal dedup MUST NOT route `alice` to earlier `Alice` (`F299`)"
    );
    assert_eq!(
        snap_r13_case.items.iter().find(|i| i.id == r13_lower.id).unwrap().passkeys.len(),
        1,
        "Exact-case `alice` keeps the passkey registered on it and gains no imported one (`F299`+`F301`)"
    );
    let f299_holders = passkey_holders(&snap_r13_case.items, &f299_cid);
    assert_eq!(f299_holders.len(), 1);
    assert!(f299_holders[0].is_passkey_only() && f299_holders[0].id != r13_lower.id);

    //     (b) `F302`: An item with Alice's user name, no password, explicit
    //         `[a-f302.example, b-f302.example]` + a `b-f302.example` passkey named for Bob is a passkey
    //         item, not Alice's password Login: import stores it beside that Login, whose scope
    //         stays `a-f302.example`. The file stays: it has members the importer does not recognise!
    let r13_f302_alice = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "R13 Explicit Scope".to_string(),
            domain: "a-f302.example".to_string(),
            domains: Some(vec!["a-f302.example".to_string()]),
            username: "alice_f302".to_string(),
            password: "KeepAlicePw!13".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let f302_bob_pk = keyfold_crypto::create_passkey_credential("b-f302.example", true).unwrap();
    let f302_cid = keyfold_migration::base64url_encode(&f302_bob_pk.credential_id);
    let f302_key = keyfold_migration::base64url_encode(f302_bob_pk.private_key_pkcs8.as_der());
    let r13_f302_file = outside_dir.path().join("r13-f302.cxf");
    let r13_f302_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765908002,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"f302","title":"R13 Explicit Scope","scope":{{"urls":["https://a-f302.example","https://b-f302.example"]}},"credentials":[{{"type":"basic-auth","username":{{"value":"alice_f302"}}}},{{"type":"passkey","credentialId":"{f302_cid}","rpId":"b-f302.example","userName":"bob_f302","userHandle":"Yg","key":"{f302_key}"}}]}}]}}]}}"#
    );
    std::fs::write(&r13_f302_file, &r13_f302_cxf).unwrap();
    let f302_sha = keyfold_crypto::sha256_bytes(r13_f302_cxf.as_bytes());
    let p302 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc,
        "cxf",
        "r13-f302.cxf",
        r13_f302_cxf.as_bytes(),
        Some(epoch_now),
        Some(r13_f302_file.to_string_lossy().into_owned()),
        Some(f302_sha),
    )
    .unwrap();
    let rep302 = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc,
        p302["previewId"].as_str().unwrap(),
        p302["sessionEpoch"].as_u64(),
        "skip",
        "single",
        Some(&r8_a.vault_id),
    )
    .unwrap();
    let snap_f302 = vc.snapshot().unwrap();
    let alice_after_f302 = snap_f302.items.iter().find(|i| i.id == r13_f302_alice.id).unwrap();
    assert_eq!((rep302.imported_count, rep302.failed_count), (1, 0));
    assert_eq!(
        alice_after_f302.domains,
        vec!["a-f302.example".to_string()],
        "Alice's preserved password MUST NOT widen onto b-f302.example (`F302`)"
    );
    assert_eq!((alice_after_f302.password.as_str(), alice_after_f302.passkeys.len()), ("KeepAlicePw!13", 0));
    let f302_holders = passkey_holders(&snap_f302.items, &f302_cid);
    assert_eq!(f302_holders.len(), 1);
    assert!(f302_holders[0].is_passkey_only());
    assert_eq!(f302_holders[0].domains, vec!["a-f302.example".to_string(), "b-f302.example".to_string()]);
    assert!(r13_f302_file.exists());

    // 8j. Round 14 regressions (`F312`, `F313`, `F315`, `F323`):
    //     (a) `F312`: Same-batch split `Alice` & `alice` passkeys on an empty RP MUST stay as two
    //         distinct Logins (user names are compared exactly)!
    let f312_pk1 = keyfold_crypto::create_passkey_credential("batch-case-r14.example", true).unwrap();
    let f312_pk2 = keyfold_crypto::create_passkey_credential("batch-case-r14.example", true).unwrap();
    let f312_cid1 = keyfold_migration::base64url_encode(&f312_pk1.credential_id);
    let f312_key1 = keyfold_migration::base64url_encode(f312_pk1.private_key_pkcs8.as_der());
    let f312_cid2 = keyfold_migration::base64url_encode(&f312_pk2.credential_id);
    let f312_key2 = keyfold_migration::base64url_encode(f312_pk2.private_key_pkcs8.as_der());
    let r14_f312_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765909001,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"f312","title":"Batch Split","credentials":[{{"type":"passkey","credentialId":"{f312_cid1}","rpId":"batch-case-r14.example","userName":"Alice","userHandle":"QQ","key":"{f312_key1}"}},{{"type":"passkey","credentialId":"{f312_cid2}","rpId":"batch-case-r14.example","userName":"alice","userHandle":"YQ","key":"{f312_key2}"}}]}}]}}]}}"#
    );
    let p312 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "cxf", "f312.cxf", r14_f312_cxf.as_bytes(), Some(epoch_now), None, None,
    )
    .unwrap();
    let rep312 = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc, p312["previewId"].as_str().unwrap(), p312["sessionEpoch"].as_u64(),
        "skip", "single", Some(&r8_a.vault_id),
    )
    .unwrap();
    assert_eq!(rep312.imported_count, 2, "Batch-split Alice and alice MUST create two distinct Logins (`F312`)");
    let snap_f312 = vc.snapshot().unwrap();
    let batch_r14_logins: Vec<_> = snap_f312
        .items
        .iter()
        .filter(|i| i.domains.iter().any(|d| d == "batch-case-r14.example"))
        .collect();
    assert_eq!(batch_r14_logins.len(), 2);
    assert!(batch_r14_logins.iter().any(|i| i.username == "Alice" && i.passkeys.len() == 1));
    assert!(batch_r14_logins.iter().any(|i| i.username == "alice" && i.passkeys.len() == 1));

    //     (b) `F313`: Mixed item (`basic-auth: Alice` + single passkey for `alice`) is the same item as
    //         the stored `Alice` Login: `skip` writes nothing, and the `alice` Login gains nothing either!
    let f313_upper = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "F313 Mixed".to_string(),
            domain: "f313.example".to_string(),
            domains: Some(vec!["f313.example".to_string()]),
            username: "Alice".to_string(),
            password: "PwUpper313".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let f313_lower = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "F313 Lower".to_string(),
            domain: "f313.example".to_string(),
            domains: Some(vec!["f313.example".to_string()]),
            username: "alice".to_string(),
            password: "PwLower313".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let f313_pk = keyfold_crypto::create_passkey_credential("f313.example", true).unwrap();
    let f313_cid = keyfold_migration::base64url_encode(&f313_pk.credential_id);
    let f313_key = keyfold_migration::base64url_encode(f313_pk.private_key_pkcs8.as_der());
    let r14_f313_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765909002,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"f313","title":"F313 Mixed","scope":{{"urls":["https://f313.example"]}},"credentials":[{{"type":"basic-auth","username":{{"value":"Alice"}},"password":{{"value":"PwUpper313"}}}},{{"type":"passkey","credentialId":"{f313_cid}","rpId":"f313.example","userName":"alice","userHandle":"YQ","key":"{f313_key}"}}]}}]}}]}}"#
    );
    let p313 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "cxf", "f313.cxf", r14_f313_cxf.as_bytes(), Some(epoch_now), None, None,
    )
    .unwrap();
    let rep313 = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc, p313["previewId"].as_str().unwrap(), p313["sessionEpoch"].as_u64(),
        "skip", "single", Some(&r8_a.vault_id),
    )
    .unwrap();
    assert_eq!((rep313.skipped_count, rep313.imported_count), (0, 1));
    let snap_f313 = vc.snapshot().unwrap();
    assert!(snap_f313.items.iter().find(|i| i.id == f313_upper.id).unwrap().passkeys.is_empty(), "`F313`");
    assert!(snap_f313.items.iter().find(|i| i.id == f313_lower.id).unwrap().passkeys.is_empty(), "`F313`");
    assert_eq!(passkey_holders(&snap_f313.items, &f313_cid).len(), 1);

    //     (c) `F315`: A passkey item for another user of that RP, with an extra explicit site, is
    //         stored as its own item with that site; no stored Login of the RP is touched!
    let r14_f315_file = outside_dir.path().join("r14-f315.cxf");
    let r14_f315_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765909003,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"f315","title":"Extra Site Dup PK","scope":{{"urls":["https://extra-portal.f313.example"]}},"credentials":[{{"type":"passkey","credentialId":"{f313_cid}","rpId":"f313.example","userName":"other_user","userHandle":"YQ","key":"{f313_key}"}}]}}]}}]}}"#
    );
    std::fs::write(&r14_f315_file, &r14_f315_cxf).unwrap();
    let f315_sha = keyfold_crypto::sha256_bytes(r14_f315_cxf.as_bytes());
    let p315 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc,
        "cxf",
        "r14-f315.cxf",
        r14_f315_cxf.as_bytes(),
        Some(epoch_now),
        Some(r14_f315_file.to_string_lossy().into_owned()),
        Some(f315_sha),
    )
    .unwrap();
    let rep315 = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc,
        p315["previewId"].as_str().unwrap(),
        p315["sessionEpoch"].as_u64(),
        "skip",
        "single",
        Some(&r8_a.vault_id),
    )
    .unwrap();
    // Everything in the file is stored; it is kept only because it has members the importer
    // does not recognise (`exporterName`, `userName`), which rules auto-shred out on its own.
    assert_eq!((rep315.imported_count, rep315.skipped_count, rep315.failed_count), (1, 0, 0));
    assert!(r14_f315_file.exists());
    let snap_f315 = vc.snapshot().unwrap();
    let f315_holders = passkey_holders(&snap_f315.items, &f313_cid);
    assert_eq!(f315_holders.len(), 2);
    let extra_site = f315_holders.iter().find(|i| i.title == "Extra Site Dup PK").unwrap();
    assert_eq!(extra_site.username, "other_user");
    assert!(extra_site.domains.iter().any(|d| d == "extra-portal.f313.example"));
    assert!(snap_f315.items.iter().find(|i| i.id == f313_lower.id).unwrap().passkeys.is_empty());

    //     (d) `F323`: Lightweight `matching_passkeys` returns public candidates directly!
    let f323_matches = vc.matching_passkeys("batch-case-r14.example", &[]).unwrap();
    assert_eq!(f323_matches.len(), 2);

    // 10. Round 15 regressions (`F327`, `F335`):
    //     (a) `F327`: Existing `Alice` + batch `[Mixed(Alice, pk1(alice)), Mixed(alice, pw_lower, pk2(alice))]` under `skip`:
    //         the first is the stored `Alice` item and is skipped whole (0 passkeys, `pk1` stored nowhere);
    //         the second becomes the `alice` Login with `pw_lower` and its own `pk2`!
    let f327_alice = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "F327 Alice".to_string(),
            domain: "f327.example".to_string(),
            domains: Some(vec!["f327.example".to_string()]),
            username: "Alice".to_string(),
            password: "PwAlice327".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let f327_pk1 = keyfold_crypto::create_passkey_credential("f327.example", true).unwrap();
    let f327_pk2 = keyfold_crypto::create_passkey_credential("f327.example", true).unwrap();
    let f327_cid1 = keyfold_migration::base64url_encode(&f327_pk1.credential_id);
    let f327_key1 = keyfold_migration::base64url_encode(f327_pk1.private_key_pkcs8.as_der());
    let f327_cid2 = keyfold_migration::base64url_encode(&f327_pk2.credential_id);
    let f327_key2 = keyfold_migration::base64url_encode(f327_pk2.private_key_pkcs8.as_der());
    let r15_f327_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765909101,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"f327-1","title":"F327 Alice","scope":{{"urls":["https://f327.example"]}},"credentials":[{{"type":"basic-auth","username":{{"value":"Alice"}},"password":{{"value":"PwAlice327"}}}},{{"type":"passkey","credentialId":"{f327_cid1}","rpId":"f327.example","userName":"alice","userHandle":"YQ","key":"{f327_key1}"}}]}},{{"id":"f327-2","title":"F327 Lower","scope":{{"urls":["https://f327.example"]}},"credentials":[{{"type":"basic-auth","username":{{"value":"alice"}},"password":{{"value":"PwLower327"}}}},{{"type":"passkey","credentialId":"{f327_cid2}","rpId":"f327.example","userName":"alice","userHandle":"YQ","key":"{f327_key2}"}}]}}]}}]}}"#
    );
    let p327 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "cxf", "f327.cxf", r15_f327_cxf.as_bytes(), Some(epoch_now), None, None,
    )
    .unwrap();
    let rep327 = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc, p327["previewId"].as_str().unwrap(), p327["sessionEpoch"].as_u64(),
        "skip", "single", Some(&r8_a.vault_id),
    )
    .unwrap();
    assert_eq!((rep327.skipped_count, rep327.imported_count, rep327.failed_count), (0, 2, 0));
    let snap_f327 = vc.snapshot().unwrap();
    assert!(
        snap_f327.items.iter().find(|i| i.id == f327_alice.id).unwrap().passkeys.is_empty(),
        "Existing Alice MUST stay at 0 passkeys when batch has exact `alice` target (`F327`)"
    );
    let f327_lower = snap_f327
        .items
        .iter()
        .find(|i| i.domains.iter().any(|d| d == "f327.example") && i.username == "alice")
        .expect("Lowercase `alice` Login must be created (`F327`)");
    assert_eq!(f327_lower.password, "PwLower327", "`alice`'s password MUST be stored (`F327`)");
    assert_eq!(f327_lower.passkeys.len(), 1, "Lowercase `alice` holds the passkey of its own item (`F327`)");
    assert_eq!(f327_lower.passkeys[0].credential_id, f327_cid2);
    assert_eq!(passkey_holders(&snap_f327.items, &f327_cid1).len(), 1);

    //     (b) `F335`: Same-host Databases with distinct `databaseName` MUST stay separate items!
    let r15_f335_cxf = r#"{"version":{"major":1,"minor":0},"exporterName":"Test","timestamp":1765909102,"accounts":[{"id":"a","collections":[],"items":[{"id":"db1","title":"Postgres","credentials":[{"type":"basic-auth","username":{"value":"postgres"},"password":{"value":"DevPw"}},{"type":"custom-fields","label":"Keyfold Database","fields":[{"id":"1","fieldType":"string","label":"host","value":"db.r15.internal"},{"id":"2","fieldType":"string","label":"port","value":"5432"},{"id":"3","fieldType":"string","label":"databaseName","value":"dev"}]}]},{"id":"db2","title":"Postgres","credentials":[{"type":"basic-auth","username":{"value":"postgres"},"password":{"value":"ProdPw"}},{"type":"custom-fields","label":"Keyfold Database","fields":[{"id":"1","fieldType":"string","label":"host","value":"db.r15.internal"},{"id":"2","fieldType":"string","label":"port","value":"5432"},{"id":"3","fieldType":"string","label":"databaseName","value":"prod"}]}]}]}]}"#;
    let p335 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "cxf", "f335.cxf", r15_f335_cxf.as_bytes(), Some(epoch_now), None, None,
    )
    .unwrap();
    let rep335 = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc, p335["previewId"].as_str().unwrap(), p335["sessionEpoch"].as_u64(),
        "skip", "single", Some(&r8_a.vault_id),
    )
    .unwrap();
    assert_eq!(rep335.imported_count, 2, "Distinct databaseName on same host MUST stay 2 items (`F335`)");

    // 11. Round 16 regressions (`F339`, `F340`, `F352`):
    //     (a) `F340`: `[PurePasskey, PasswordOnly]` with different titles on the same
    //         `(domain, username)` are stored as the TWO items they are: one holds the passkey, one the password!
    let f340_pk = keyfold_crypto::create_passkey_credential("f340-order.example", true).unwrap();
    let f340_cid = keyfold_migration::base64url_encode(&f340_pk.credential_id);
    let f340_key = keyfold_migration::base64url_encode(f340_pk.private_key_pkcs8.as_der());
    let r16_f340_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765911201,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"pk-first","title":"GitHub Passkey","scope":{{"urls":["https://f340-order.example"]}},"credentials":[{{"type":"passkey","credentialId":"{f340_cid}","rpId":"f340-order.example","userName":"alice_f340","userHandle":"YQ","key":"{f340_key}"}}]}},{{"id":"pw-second","title":"GitHub Account","scope":{{"urls":["https://f340-order.example"]}},"credentials":[{{"type":"basic-auth","username":{{"value":"alice_f340"}},"password":{{"value":"SecretPw340!"}}}}]}}]}}]}}"#
    );
    let p340 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "cxf", "f340.cxf", r16_f340_cxf.as_bytes(), Some(epoch_now), None, None,
    )
    .unwrap();
    let rep340 = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc, p340["previewId"].as_str().unwrap(), p340["sessionEpoch"].as_u64(),
        "skip", "single", Some(&r8_a.vault_id),
    )
    .unwrap();
    assert_eq!(rep340.failed_count, 0, "PurePasskey-before-Password MUST NOT fail duplicate check (`F340`): {:?}", rep340.errors);
    assert_eq!(rep340.imported_count, 2);
    let snap_f340 = vc.snapshot().unwrap();
    let f340_items: Vec<_> = snap_f340
        .items
        .iter()
        .filter(|i| i.domains.iter().any(|d| d == "f340-order.example"))
        .collect();
    assert_eq!(f340_items.len(), 2, "PurePasskey + PasswordOnly are two items (`F340`)");
    let f340_pw = f340_items.iter().find(|i| i.title == "GitHub Account").unwrap();
    assert_eq!((f340_pw.password.as_str(), f340_pw.passkeys.len()), ("SecretPw340!", 0));
    let f340_pk_item = f340_items.iter().find(|i| i.title == "GitHub Passkey").unwrap();
    assert!(f340_pk_item.is_passkey_only());
    assert_eq!(f340_pk_item.passkeys[0].credential_id, f340_cid);

    //     (b) `F352`: Same-host Databases differing ONLY by `databaseName` case (`Orders` vs `orders`) stay separate!
    let r16_f352_cxf = r#"{"version":{"major":1,"minor":0},"exporterName":"Test","timestamp":1765911202,"accounts":[{"id":"a","collections":[],"items":[{"id":"db-up","title":"Postgres","credentials":[{"type":"basic-auth","username":{"value":"postgres"},"password":{"value":"UpperDbPw"}},{"type":"custom-fields","label":"Keyfold Database","fields":[{"id":"1","fieldType":"string","label":"host","value":"db.r16.internal"},{"id":"2","fieldType":"string","label":"port","value":"5432"},{"id":"3","fieldType":"string","label":"databaseName","value":"Orders"}]}]},{"id":"db-lo","title":"Postgres","credentials":[{"type":"basic-auth","username":{"value":"postgres"},"password":{"value":"LowerDbPw"}},{"type":"custom-fields","label":"Keyfold Database","fields":[{"id":"1","fieldType":"string","label":"host","value":"db.r16.internal"},{"id":"2","fieldType":"string","label":"port","value":"5432"},{"id":"3","fieldType":"string","label":"databaseName","value":"orders"}]}]}]}]}"#;
    let p352 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "cxf", "f352.cxf", r16_f352_cxf.as_bytes(), Some(epoch_now), None, None,
    )
    .unwrap();
    let rep352 = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc, p352["previewId"].as_str().unwrap(), p352["sessionEpoch"].as_u64(),
        "skip", "single", Some(&r8_a.vault_id),
    )
    .unwrap();
    assert_eq!(rep352.imported_count, 2, "Case-distinct databaseName (`Orders` vs `orders`) MUST stay 2 items (`F352`)");

    //     (c) `F339`: Restoring a concurrently-deleted Login unions passkeys from BOTH deleted parent heads!
    let f339_login = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "F339 Concurrent Delete".to_string(),
            domain: "f339.example".to_string(),
            domains: Some(vec!["f339.example".to_string()]),
            username: "shared_f339".to_string(),
            password: "Pw339".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        })
        .unwrap();
    let dir_del_b = TempVaultDir::new("kf-win-f339-b");
    fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) {
        std::fs::create_dir_all(dst).unwrap();
        for entry in std::fs::read_dir(src).unwrap().flatten() {
            let p = entry.path();
            let target = dst.join(entry.file_name());
            if p.is_dir() {
                copy_dir_recursive(&p, &target);
            } else {
                let _ = std::fs::copy(&p, &target);
            }
        }
    }
    copy_dir_recursive(dir.path(), dir_del_b.path());
    let vc_b = VaultController::open(dir_del_b.path().to_path_buf(), Some("WinF339B".into()), None).unwrap();
    vc_b.unlock_selected_identity(None, "WinPasskey#2026!").unwrap();
    let space_a = vc.snapshot().unwrap().active_profile.unwrap().space_id();
    let objs_a_dir = dir.path().join("spaces").join(&space_a).join("objects");
    let objs_b_dir = dir_del_b.path().join("spaces").join(&space_a).join("objects");
    // Offline on A: register pkA then soft-delete
    let (_, pk_339_a, _) = vc
        .register_passkey("f339.example", "f339.example", "F339", "shared_f339", "Shared", "dS0zMzktYQ", Some(&f339_login.id))
        .unwrap();
    vc.delete_item(&f339_login.id).unwrap();
    // Offline on B: register pkB then soft-delete
    let (_, pk_339_b, _) = vc_b
        .register_passkey("f339.example", "f339.example", "F339", "shared_f339", "Shared", "dS0zMzktYg", Some(&f339_login.id))
        .unwrap();
    vc_b.delete_item(&f339_login.id).unwrap();
    // Sync B's sealed objects onto A and refresh A
    for entry in std::fs::read_dir(&objs_b_dir).unwrap().flatten() {
        if entry.path().extension().and_then(|e| e.to_str()) == Some("kfobj") {
            let dst = objs_a_dir.join(entry.file_name());
            if !dst.exists() {
                std::fs::copy(entry.path(), dst).unwrap();
            }
        }
    }
    vc.lock_current_session();
    vc.unlock_selected_identity(None, "WinPasskey#2026!").unwrap();
    let before_restore = vc.snapshot().unwrap();
    assert!(before_restore.conflicts.iter().all(|c| c.id != f339_login.id), "Concurrently deleted item has no UI conflict");
    let restored_339 = vc.restore_deleted_item(&f339_login.id).unwrap();
    assert_eq!(restored_339.passkeys.len(), 2, "Restoring concurrently deleted Login MUST union BOTH parent passkeys (`F339`)");
    assert!(restored_339.passkeys.iter().any(|p| p.credential_id == pk_339_a.credential_id));
    assert!(restored_339.passkeys.iter().any(|p| p.credential_id == pk_339_b.credential_id));

    // 12. Round 17 regressions (`F362`, `F363`, `F364`, `F366`, `F369`):
    //     (a) `F366`: Passwordless passkey Login WITH notes + custom fields appearing BEFORE
    //         password Login in a `skip` batch: two items, and the notes & custom fields stay
    //         with the passkey item they came with!
    let f366_pk = keyfold_crypto::create_passkey_credential("f366-notes.example", true).unwrap();
    let f366_cid = keyfold_migration::base64url_encode(&f366_pk.credential_id);
    let f366_key = keyfold_migration::base64url_encode(f366_pk.private_key_pkcs8.as_der());
    let r17_f366_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"exporterName":"Test","timestamp":1765912201,"accounts":[{{"id":"a","collections":[],"items":[{{"id":"pk-notes","title":"GitHub Passkey","scope":{{"urls":["https://f366-notes.example"]}},"credentials":[{{"type":"passkey","credentialId":"{f366_cid}","rpId":"f366-notes.example","userName":"alice_f366","userHandle":"YQ","key":"{f366_key}"}},{{"type":"note","content":{{"value":"Created on laptop"}}}},{{"type":"custom-fields","label":"Meta","fields":[{{"label":"Dept","fieldType":"string","value":"Security"}}]}}]}},{{"id":"pw-later","title":"GitHub Account","scope":{{"urls":["https://f366-notes.example"]}},"credentials":[{{"type":"basic-auth","username":{{"value":"alice_f366"}},"password":{{"value":"SecretPw366!"}}}}]}}]}}]}}"#
    );
    let epoch_r17 = vc.active_unlocked_session_epoch().unwrap();
    let p366 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
        &vc, "cxf", "f366.cxf", r17_f366_cxf.as_bytes(), Some(epoch_r17), None, None,
    )
    .unwrap();
    let rep366 = keyfold_windows::migration_bridge::commit_stored_preview(
        &vc, p366["previewId"].as_str().unwrap(), p366["sessionEpoch"].as_u64(),
        "skip", "single", Some(&r8_a.vault_id),
    )
    .unwrap();
    assert_eq!(rep366.failed_count, 0, "Passkey Login with notes MUST NOT fail (`F366`): {:?}", rep366.errors);
    assert_eq!(rep366.imported_count, 2);
    let snap_f366 = vc.snapshot().unwrap();
    let f366_items: Vec<_> = snap_f366
        .items
        .iter()
        .filter(|i| i.domains.iter().any(|d| d == "f366-notes.example"))
        .collect();
    assert_eq!(f366_items.len(), 2, "Passkey+notes and Password are two items (`F366`)");
    let f366_pk_item = f366_items.iter().find(|i| i.passkeys.len() == 1).unwrap();
    assert!(f366_pk_item.is_passkey_only());
    assert_eq!(f366_pk_item.passkeys[0].credential_id, f366_cid);
    assert!(f366_pk_item.notes.contains("Created on laptop"));
    assert!(f366_pk_item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "Security"));
    let f366_pw = f366_items.iter().find(|i| i.passkeys.is_empty()).unwrap();
    assert_eq!(f366_pw.password, "SecretPw366!");
    assert!(!f366_pw.notes.contains("Created on laptop"));
    assert!(!f366_pw.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "Security"));

    //     (b) `F369`: Saving multi-account `otpauth-migration://` expands ALL accounts into `Otp`
    //         fields, and mixed TOTP+HOTP preserves full original URI as protected `Password` field!
    fn build_r17_mig_entry(secret: &[u8], name: &str, issuer: &str, otp_type: u8) -> Vec<u8> {
        let mut e = Vec::new();
        e.push(0x0a);
        e.push(secret.len() as u8);
        e.extend_from_slice(secret);
        e.push(0x12);
        e.push(name.len() as u8);
        e.extend_from_slice(name.as_bytes());
        e.push(0x1a);
        e.push(issuer.len() as u8);
        e.extend_from_slice(issuer.as_bytes());
        e.extend_from_slice(&[0x20, 0x01, 0x28, 0x01, 0x30, otp_type]);
        e
    }
    let me1 = build_r17_mig_entry(&[0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef], "Corp:alice", "Corp", 2);
    let me2 = build_r17_mig_entry(&[0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30], "Bank:bob", "Bank", 2);
    let me_hotp = build_r17_mig_entry(&[0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30], "Legacy:hotp", "Legacy", 1);
    let mut mp_two = vec![0x0a, me1.len() as u8];
    mp_two.extend_from_slice(&me1);
    mp_two.extend_from_slice(&[0x0a, me2.len() as u8]);
    mp_two.extend_from_slice(&me2);
    let mut mp_hotp = vec![0x0a, me1.len() as u8];
    mp_hotp.extend_from_slice(&me1);
    mp_hotp.extend_from_slice(&[0x0a, me_hotp.len() as u8]);
    mp_hotp.extend_from_slice(&me_hotp);
    let two_mig_uri = format!("otpauth-migration://offline?data={}", keyfold_migration::base64url_encode(&mp_two));
    let hotp_mig_uri = format!("otpauth-migration://offline?data={}", keyfold_migration::base64url_encode(&mp_hotp));
    let f369_saved = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "F369 Multi OTP".to_string(),
            domain: "f369-otp.example".to_string(),
            domains: Some(vec!["f369-otp.example".to_string()]),
            username: "otp_multi".to_string(),
            password: "pw".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: Some(vec![FieldSection {
                id: "sec-f369".to_string(),
                name: String::new(),
                fields: vec![
                    ExtraField {
                        id: "f-two".to_string(),
                        field_type: ExtraFieldType::Otp,
                        label: "TwoGA".to_string(),
                        value: two_mig_uri,
                        region: String::new(),
                        postal: String::new(),
                    },
                    ExtraField {
                        id: "f-hotp".to_string(),
                        field_type: ExtraFieldType::Otp,
                        label: "HotpGA".to_string(),
                        value: hotp_mig_uri.clone(),
                        region: String::new(),
                        postal: String::new(),
                    },
                ],
            }]),
        })
        .unwrap();
    let f369_otps: Vec<_> = f369_saved
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == ExtraFieldType::Otp)
        .collect();
    assert_eq!(f369_otps.len(), 2, "Both TOTP accounts in otpauth-migration MUST be preserved (`F369`)");
    assert!(
        f369_saved.sections.iter().flat_map(|s| &s.fields).any(|f| {
            f.field_type == ExtraFieldType::Password && f.value == hotp_mig_uri
        }),
        "Mixed TOTP+HOTP migration URI MUST be preserved verbatim as protected Password field (`F369`)"
    );

    //     (c) `F363`: Passkey deleted locally DURING `sync_with_transport` peer checkpoint wait MUST
    //         NOT be resurrected by stale snapshot digest; signing immediately fails closed!
    struct R17NoopTransport;
    impl CiphertextTransport for R17NoopTransport {
        fn list(&self, _after: Option<&str>) -> Result<ObjectPage, String> {
            Ok(ObjectPage { ids: Vec::new(), next: None })
        }
        fn put(&self, _obj: &VerifiedSealedObject) -> Result<(), String> {
            Ok(())
        }
        fn fetch(&self, _id: &str, _limit: usize) -> Result<Vec<u8>, String> {
            Err("not_found".to_string())
        }
    }
    let (f363_item, f363_pk, _) = vc
        .register_passkey("f363-sync.example", "f363-sync.example", "F363", "u363", "U363", "dTM2Mw", None)
        .unwrap();
    let vc_ref = &vc;
    let del_item_id = f363_item.id.clone();
    let del_cred_id = f363_pk.credential_id.clone();
    vc.sync_with_transport(
        &R17NoopTransport,
        SyncChannelKind::PeerDirect,
        None,
        Some("PeerR17".to_string()),
        Some(move |_heads: &[String], _digest: &str| {
            // Simulate user deleting passkey while waiting for peer checkpoint!
            vc_ref
                .remove_passkey(&del_item_id, Some("f363-sync.example"), &del_cred_id)
                .unwrap();
            Ok(keyfold_windows::sync::CheckpointOutcome::Verified)
        }),
    )
    .unwrap();
    assert!(
        vc.sign_passkey_assertion(&f363_item.id, &f363_pk.credential_id, "f363-sync.example", "f363-sync.example", &cdh)
            .is_err(),
        "Passkey deleted during sync checkpoint wait MUST NOT remain signable (`F363`)"
    );

    //     (d) `F362`: Locking session DURING `sync_with_transport` MUST refuse to install decrypted
    //         items or passkey branch caches when sync finishes!
    vc.sync_with_transport(
        &R17NoopTransport,
        SyncChannelKind::PeerDirect,
        None,
        Some("PeerR17Lock".to_string()),
        Some(move |_heads: &[String], _digest: &str| {
            vc_ref.lock_current_session();
            Ok(keyfold_windows::sync::CheckpointOutcome::Verified)
        }),
    )
    .unwrap();
    let locked_after_sync = vc.snapshot().unwrap();
    assert!(!locked_after_sync.is_unlocked, "Session locked during sync MUST stay locked (`F362`)");
    assert!(locked_after_sync.items.is_empty(), "Decrypted items MUST NOT be reinstalled after lock (`F362`)");
    vc.unlock_selected_identity(None, "WinPasskey#2026!").unwrap();

    //     (e) `F364`: `recover_identity` MUST rotate `session_epoch` so prior identity's export auth fails!
    let rec_dir = TempVaultDir::new("win-r17-recover");
    let rec_src = VaultController::open(rec_dir.path().to_path_buf(), Some("WinRecSrc".into()), None).unwrap();
    let rec_receipt = rec_src
        .create_identity("RecoveredB", IdentityGlyph::Shield, "RecPass#2026!")
        .unwrap();
    let rec_wrap_path = rec_dir
        .path()
        .join("spaces")
        .join(rec_receipt.profile.space_id())
        .join("root-key.kfwrap");
    let rec_wrap_bytes = std::fs::read(&rec_wrap_path).unwrap();
    let epoch_before_recover = vc.active_unlocked_session_epoch().unwrap();
    vc.recover_identity(
        "RecoveredB",
        IdentityGlyph::Shield,
        &rec_receipt.emergency_kit_string,
        "RecPass#2026!",
        &rec_wrap_bytes,
        None,
        None,
    )
    .unwrap();
    let epoch_after_recover = vc.active_unlocked_session_epoch().unwrap();
    assert_ne!(epoch_after_recover, epoch_before_recover, "recover_identity MUST rotate session_epoch (`F364`)");
    assert!(
        vc.export_vault_as_cxf_for_session(Some(epoch_before_recover)).is_err(),
        "Old session epoch export MUST be rejected after recover_identity (`F364`)"
    );
    // Switch back to original identity for final step 9 check
    let orig_profile_id = vc.snapshot().unwrap().profiles.iter().find(|p| p.display_name == "PasskeyUser").unwrap().id.clone();
    vc.switch_identity(&orig_profile_id).unwrap();
    vc.unlock_selected_identity(None, "WinPasskey#2026!").unwrap();

    // 9. Round 18 regressions (`F377`/`F378`/`F379`/`F380`/`F381`/`F382`/`F384`/`F391`):
    //    (a) `F377` + `F379` + `F380`: Missing-parent orphan revision MUST keep `last_objects_digest`
    //        incomplete across unlock, fail closed on export / matching_passkeys / register_passkey /
    //        migration commit, and NEVER shred the source file!
    {
        use keyfold_windows::migration_bridge::CommitMigratedItemInput;
        let r18_dir = TempVaultDir::new("win-r18-incomplete");
        let r18_vc = VaultController::open(r18_dir.path().to_path_buf(), Some("WinR18".into()), None).unwrap();
        let r18_receipt = r18_vc
            .create_identity("R18Incomplete", IdentityGlyph::Shield, "Synthetic#Fixture#R18")
            .unwrap();
        let (r18_item, _r18_pk, _) = r18_vc
            .register_passkey("r18-orphan.example", "r18-orphan.example", "R18", "u18", "U18", "dTE4", None)
            .unwrap();
        let orig_oid = r18_item.object_id_hex.clone();
        r18_vc.delete_item(&r18_item.id).unwrap();
        let space_objects = r18_dir
            .path()
            .join("spaces")
            .join(r18_receipt.profile.space_id())
            .join("objects");
        // Remove parent revision so disk holds a dangling deletion child (incomplete DAG).
        std::fs::remove_file(space_objects.join(format!("{orig_oid}.kfobj"))).unwrap();
        r18_vc.lock_current_session();
        r18_vc.unlock_selected_identity(None, "Synthetic#Fixture#R18").unwrap();
        assert!(
            r18_vc.export_vault_as_cxf().is_err(),
            "Unlocking with missing parent MUST NOT cache digest or allow empty CXF export (`F377`)"
        );
        assert!(
            r18_vc.matching_passkeys("r18-orphan.example", &[]).is_err(),
            "matching_passkeys MUST fail closed when shared storage is incomplete (`F379`)"
        );
        assert!(
            r18_vc
                .register_passkey("r18-new.example", "r18-new.example", "R18New", "u18", "U18", "dTE4", None)
                .is_err(),
            "register_passkey MUST fail closed when shared storage is incomplete (`F379`)"
        );
        let r18_src_file = r18_dir.path().join("r18-import.cxf");
        std::fs::write(&r18_src_file, b"{}").unwrap();
        let r18_commit = keyfold_windows::migration_bridge::commit_migrated_items(
            &r18_vc,
            vec![CommitMigratedItemInput {
                source_vault: "个人".into(),
                item_kind: "login".into(),
                title: "R18 Keep Source".into(),
                domain: "r18-keep.example".into(),
                domains: vec!["r18-keep.example".into()],
                username: "u18".into(),
                password: "pw".into(),
                totp_secret: String::new(),
                notes: String::new(),
                is_favorite: false,
                dev_meta: DevCredentialMeta::default(),
                sections: Vec::new(),
                passkeys: Vec::new(),
                source_had_passkeys: false,
                has_damaged_credentials: false,
                has_passkey_conflict: false,
                rejected_passkey_checks: Vec::new(),
            }],
            "skip",
            "preserve_source_vaults",
            None,
        );
        assert!(r18_commit.is_err(), "Migration commit MUST fail closed when storage is incomplete (`F380`)");
        assert!(r18_src_file.exists(), "Source file MUST NOT be shredded when storage is incomplete (`F380`)");
    }

    //    (b) `F378`: Unreadable `.kfobj` (e.g. a newly synced deletion revision that enumerates but
    //        fails `fs::read`) MUST fail strict refresh / signing / export instead of silently skipping!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let f378_dir = TempVaultDir::new("win-f378-unreadable");
        let f378_main = VaultController::open(f378_dir.path().to_path_buf(), Some("Win378A".into()), None).unwrap();
        let f378_receipt = f378_main
            .create_identity("F378User", IdentityGlyph::Shield, "F378Pass#2026!")
            .unwrap();
        let (f378_item, f378_pk, _) = f378_main
            .register_passkey("f378-io.example", "f378-io.example", "F378", "u378", "U378", "dTM3OA", None)
            .unwrap();
        let f378_peer = VaultController::open(f378_dir.path().to_path_buf(), Some("Win378B".into()), None).unwrap();
        f378_peer.unlock_selected_identity(None, "F378Pass#2026!").unwrap();
        let deleted_rev = f378_main
            .remove_passkey(&f378_item.id, Some("f378-io.example"), &f378_pk.credential_id)
            .unwrap();
        let del_obj_path = f378_dir
            .path()
            .join("spaces")
            .join(f378_receipt.profile.space_id())
            .join("objects")
            .join(format!("{}.kfobj", deleted_rev.object_id_hex));
        std::fs::set_permissions(&del_obj_path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let sign_res = f378_peer.sign_passkey_assertion(
            &f378_item.id,
            &f378_pk.credential_id,
            "f378-io.example",
            "f378-io.example",
            &cdh,
        );
        let export_res = f378_peer.export_vault_as_cxf();
        let _ = std::fs::set_permissions(&del_obj_path, std::fs::Permissions::from_mode(0o600));
        assert!(sign_res.is_err(), "Unreadable deletion object MUST fail closed on signing (`F378`)");
        assert!(export_res.is_err(), "Unreadable deletion object MUST fail closed on export (`F378`)");
    }

    //    (c) `F381` + `F382` + `F391`: A multi-RP passwordless Login carrying a whitespace-only
    //        concealed secret (`"   "`), and one carrying a favorite star, are each stored whole beside
    //        the password Login of the same account: no password, passkey, whitespace secret or star is dropped,
    //        and no note, field or passkey moves to the other item!
    {
        use keyfold_windows::migration_bridge::CommitMigratedItemInput;
        use keyfold_windows::models::PasskeyRecord;
        let m_pk1 = keyfold_crypto::create_passkey_credential("login.r18-multi.example", true).unwrap();
        let m_pk2 = keyfold_crypto::create_passkey_credential("r18-multi.example", true).unwrap();
        let f_pk = keyfold_crypto::create_passkey_credential("r18-fav.example", true).unwrap();
        let r18_mig = keyfold_windows::migration_bridge::commit_migrated_items(
            &vc,
            vec![
                CommitMigratedItemInput {
                    source_vault: "个人".into(),
                    item_kind: "login".into(),
                    title: "R18 MultiRP".into(),
                    domain: "login.r18-multi.example".into(),
                    domains: vec!["login.r18-multi.example".into()],
                    username: "alice18".into(),
                    password: String::new(),
                    totp_secret: String::new(),
                    notes: "MultiRP note".into(),
                    is_favorite: false,
                    dev_meta: DevCredentialMeta::default(),
                    sections: vec![keyfold_windows::migration_bridge::CommitSectionInput {
                        name: "Secrets".into(),
                        fields: vec![keyfold_windows::migration_bridge::CommitFieldInput {
                            field_type: "password".into(),
                            label: "SpacesOnly".into(),
                            value: "   ".into(),
                            region: String::new(),
                            postal: String::new(),
                            is_primary_username: false,
                            retained_role: String::new(),
                        }],
                    }],
                    passkeys: vec![
                        PasskeyRecord {
                            credential_id: keyfold_migration::base64url_encode(&m_pk1.credential_id),
                            rp_id: "login.r18-multi.example".into(),
                            rp_name: "Login".into(),
                            user_handle: "YQ".into(),
                            user_name: "alice18".into(),
                            user_display_name: "Alice18".into(),
                            private_key_pkcs8: keyfold_migration::base64url_encode(m_pk1.private_key_pkcs8.as_der()),
                            cose_algorithm: keyfold_crypto::COSE_ALG_ES256,
                            created_at_ms: 0,
                            last_used_at_ms: 0,
                            origin: "https://login.r18-multi.example".into(),
                            hmac_secret: String::new(),
                        },
                        PasskeyRecord {
                            credential_id: keyfold_migration::base64url_encode(&m_pk2.credential_id),
                            rp_id: "r18-multi.example".into(),
                            rp_name: "Apex".into(),
                            user_handle: "YQ".into(),
                            user_name: "alice18".into(),
                            user_display_name: "Alice18".into(),
                            private_key_pkcs8: keyfold_migration::base64url_encode(m_pk2.private_key_pkcs8.as_der()),
                            cose_algorithm: keyfold_crypto::COSE_ALG_ES256,
                            created_at_ms: 0,
                            last_used_at_ms: 0,
                            origin: "https://r18-multi.example".into(),
                            hmac_secret: String::new(),
                        },
                    ],
                    source_had_passkeys: false,
                    has_damaged_credentials: false,
                    has_passkey_conflict: false,
                    rejected_passkey_checks: Vec::new(),
                },
                CommitMigratedItemInput {
                    source_vault: "个人".into(),
                    item_kind: "login".into(),
                    title: "R18 MultiRP".into(),
                    domain: "login.r18-multi.example".into(),
                    domains: vec!["login.r18-multi.example".into()],
                    username: "alice18".into(),
                    password: "MultiRpSecret!18".into(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    is_favorite: false,
                    dev_meta: DevCredentialMeta::default(),
                    sections: Vec::new(),
                    passkeys: Vec::new(),
                    source_had_passkeys: false,
                    has_damaged_credentials: false,
                    has_passkey_conflict: false,
                    rejected_passkey_checks: Vec::new(),
                },
                // Pure favorited passkey (no notes/custom fields) before unfavorited password (`F391`)
                CommitMigratedItemInput {
                    source_vault: "个人".into(),
                    item_kind: "login".into(),
                    title: "R18 FavOnly".into(),
                    domain: "r18-fav.example".into(),
                    domains: vec!["r18-fav.example".into()],
                    username: "fav18".into(),
                    password: String::new(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    is_favorite: true,
                    dev_meta: DevCredentialMeta::default(),
                    sections: Vec::new(),
                    passkeys: vec![PasskeyRecord {
                        credential_id: keyfold_migration::base64url_encode(&f_pk.credential_id),
                        rp_id: "r18-fav.example".into(),
                        rp_name: "Fav".into(),
                        user_handle: "Zg".into(),
                        user_name: "fav18".into(),
                        user_display_name: "Fav18".into(),
                        private_key_pkcs8: keyfold_migration::base64url_encode(f_pk.private_key_pkcs8.as_der()),
                        cose_algorithm: keyfold_crypto::COSE_ALG_ES256,
                        created_at_ms: 0,
                        last_used_at_ms: 0,
                        origin: "https://r18-fav.example".into(),
                        hmac_secret: String::new(),
                    }],
                    source_had_passkeys: false,
                    has_damaged_credentials: false,
                    has_passkey_conflict: false,
                    rejected_passkey_checks: Vec::new(),
                },
                CommitMigratedItemInput {
                    source_vault: "个人".into(),
                    item_kind: "login".into(),
                    title: "R18 FavOnly".into(),
                    domain: "r18-fav.example".into(),
                    domains: vec!["r18-fav.example".into()],
                    username: "fav18".into(),
                    password: "FavSecret!18".into(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    is_favorite: false,
                    dev_meta: DevCredentialMeta::default(),
                    sections: Vec::new(),
                    passkeys: Vec::new(),
                    source_had_passkeys: false,
                    has_damaged_credentials: false,
                    has_passkey_conflict: false,
                    rejected_passkey_checks: Vec::new(),
                },
            ],
            "skip",
            "preserve_source_vaults",
            None,
        )
        .unwrap();
        assert_eq!(r18_mig.failed_count, 0);
        let snap18 = vc.snapshot().unwrap();
        let multi_items: Vec<_> = snap18
            .items
            .iter()
            .filter(|i| i.username == "alice18")
            .collect();
        assert_eq!(r18_mig.imported_count, 4);
        assert_eq!(multi_items.len(), 2, "Multi-RP passwordless and password Logins are two items (`F382`)");
        let multi_pk = multi_items.iter().find(|i| i.is_passkey_only()).unwrap();
        assert_eq!(multi_pk.passkeys.len(), 2, "BOTH subdomain & apex passkeys MUST be stored (`F382`)");
        assert_eq!(multi_pk.notes, "MultiRP note");
        assert!(
            multi_pk.sections.iter().flat_map(|s| &s.fields).any(|f| f.label == "SpacesOnly" && f.value == "   "),
            "Whitespace-only secret field MUST survive the import (`F381`)"
        );
        let multi_pw = multi_items.iter().find(|i| !i.is_passkey_only()).unwrap();
        assert_eq!((multi_pw.password.as_str(), multi_pw.passkeys.len()), ("MultiRpSecret!18", 0));
        assert!(multi_pw.notes.is_empty());
        assert!(!multi_pw.sections.iter().flat_map(|s| &s.fields).any(|f| f.label == "SpacesOnly"));
        let fav_items: Vec<_> = snap18.items.iter().filter(|i| i.username == "fav18").collect();
        assert_eq!(fav_items.len(), 2);
        let fav_pk = fav_items.iter().find(|i| i.is_passkey_only()).unwrap();
        assert_eq!(fav_pk.passkeys.len(), 1);
        assert!(fav_pk.is_favorite, "Favorite star on pure passkey MUST survive the import (`F391`)");
        let fav_pw = fav_items.iter().find(|i| !i.is_passkey_only()).unwrap();
        assert_eq!((fav_pw.password.as_str(), fav_pw.passkeys.len()), ("FavSecret!18", 0));
        // The imported star belongs only to the passkey record.
        assert!(!fav_pw.is_favorite);
    }

    //    (d) `F384`: Pipe characters in Database `database_name` and `username` MUST NOT collide!
    {
        use keyfold_windows::migration_bridge::CommitMigratedItemInput;
        let db_a = DevCredentialMeta {
            host: "pg-r18.internal".into(),
            port: "5432".into(),
            database_name: "orders|svc".into(),
            ..Default::default()
        };
        let db_b = DevCredentialMeta {
            host: "pg-r18.internal".into(),
            port: "5432".into(),
            database_name: "orders".into(),
            ..Default::default()
        };
        let r18_db = keyfold_windows::migration_bridge::commit_migrated_items(
            &vc,
            vec![
                CommitMigratedItemInput {
                    source_vault: "个人".into(),
                    item_kind: "database".into(),
                    title: "Prod DB R18".into(),
                    domain: String::new(),
                    domains: Vec::new(),
                    username: "alice".into(),
                    password: "db-pw-a".into(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    is_favorite: false,
                    dev_meta: db_a,
                    sections: Vec::new(),
                    passkeys: Vec::new(),
                    source_had_passkeys: false,
                    has_damaged_credentials: false,
                    has_passkey_conflict: false,
                    rejected_passkey_checks: Vec::new(),
                },
                CommitMigratedItemInput {
                    source_vault: "个人".into(),
                    item_kind: "database".into(),
                    title: "Prod DB R18".into(),
                    domain: String::new(),
                    domains: Vec::new(),
                    username: "svc|alice".into(),
                    password: "db-pw-b".into(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    is_favorite: false,
                    dev_meta: db_b,
                    sections: Vec::new(),
                    passkeys: Vec::new(),
                    source_had_passkeys: false,
                    has_damaged_credentials: false,
                    has_passkey_conflict: false,
                    rejected_passkey_checks: Vec::new(),
                },
            ],
            "skip",
            "preserve_source_vaults",
            None,
        )
        .unwrap();
        assert_eq!(r18_db.failed_count, 0);
        let dbs18: Vec<_> = vc
            .snapshot()
            .unwrap()
            .items
            .into_iter()
            .filter(|i| i.item_kind == VaultItemKind::Database && i.dev_meta.host == "pg-r18.internal")
            .collect();
        assert_eq!(dbs18.len(), 2, "Pipe characters in database_name/username MUST NOT collide (`F384`)");
    }

    // 10. Round 19 regressions (`F395`/`F401`/`F406`):
    //     (a) `F401`: Bounded migration file reader rejects oversized file cleanly without OOM!
    {
        let f401_path = dir.path().join("f401-oversize.cxf");
        std::fs::write(&f401_path, vec![b'A'; 512]).unwrap();
        assert!(
            keyfold_windows::migration_bridge::read_bounded_migration_file(&f401_path, 128).is_err(),
            "read_bounded_migration_file MUST reject files exceeding max_bytes (`F401`)"
        );
        let _ = std::fs::remove_file(&f401_path);
    }

    //     (b) `F406`: Importing a favorited pure-passkey item into Vault B MUST NOT flip the existing
    //         favorited same-domain account in Vault A to unfavorited!
    {
        use keyfold_windows::migration_bridge::CommitMigratedItemInput;
        use keyfold_windows::models::PasskeyRecord;
        let v_a = vc.create_vault("FavVaultA", VaultIcon::Work, VaultColor::Indigo, "", false).unwrap();
        let v_b = vc.create_vault("FavVaultB", VaultIcon::Folder, VaultColor::Emerald, "", false).unwrap();
        let existing_a = vc
            .save_item(SaveItemInput {
                existing_id: None,
                vault_id: Some(v_a.id.clone()),
                item_kind: VaultItemKind::Login,
                title: "F406 Site".into(),
                domain: "f406-fav.example".into(),
                domains: Some(vec!["f406-fav.example".into()]),
                username: "existingA".into(),
                password: "pwA".into(),
                totp_secret: String::new(),
                notes: String::new(),
                dev_meta: DevCredentialMeta::default(),
                sections: None,
            })
            .unwrap();
        let epoch_fav = vc.active_unlocked_session_epoch().unwrap();
        let existing_a_fav = vc
            .set_item_favorite_for_session(&existing_a.id, true, Some(epoch_fav))
            .unwrap();
        assert!(existing_a_fav.is_favorite);

        let f406_pk = keyfold_crypto::create_passkey_credential("f406-fav.example", true).unwrap();
        let rep406 = keyfold_windows::migration_bridge::commit_migrated_items(
            &vc,
            vec![
                CommitMigratedItemInput {
                    source_vault: "FavVaultB".into(),
                    item_kind: "login".into(),
                    title: "F406 Site".into(),
                    domain: "f406-fav.example".into(),
                    domains: vec!["f406-fav.example".into()],
                    username: "userB".into(),
                    password: String::new(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    is_favorite: true,
                    dev_meta: DevCredentialMeta::default(),
                    sections: Vec::new(),
                    passkeys: vec![PasskeyRecord {
                        credential_id: keyfold_migration::base64url_encode(&f406_pk.credential_id),
                        rp_id: "f406-fav.example".into(),
                        rp_name: "F406".into(),
                        user_handle: "dUI".into(),
                        user_name: "userB".into(),
                        user_display_name: "UserB".into(),
                        private_key_pkcs8: keyfold_migration::base64url_encode(f406_pk.private_key_pkcs8.as_der()),
                        cose_algorithm: keyfold_crypto::COSE_ALG_ES256,
                        created_at_ms: 0,
                        last_used_at_ms: 0,
                        origin: "https://f406-fav.example".into(),
                        hmac_secret: String::new(),
                    }],
                    source_had_passkeys: false,
                    has_damaged_credentials: false,
                    has_passkey_conflict: false,
                    rejected_passkey_checks: Vec::new(),
                },
                CommitMigratedItemInput {
                    source_vault: "FavVaultB".into(),
                    item_kind: "login".into(),
                    title: "F406 Site".into(),
                    domain: "f406-fav.example".into(),
                    domains: vec!["f406-fav.example".into()],
                    username: "userB".into(),
                    password: "pwB".into(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    is_favorite: false,
                    dev_meta: DevCredentialMeta::default(),
                    sections: Vec::new(),
                    passkeys: Vec::new(),
                    source_had_passkeys: false,
                    has_damaged_credentials: false,
                    has_passkey_conflict: false,
                    rejected_passkey_checks: Vec::new(),
                },
            ],
            "skip",
            "single",
            Some(&v_b.id),
        )
        .unwrap();
        assert_eq!(rep406.failed_count, 0);
        let snap406 = vc.snapshot().unwrap();
        let live_a = snap406.items.iter().find(|i| i.id == existing_a.id).unwrap();
        let in_b: Vec<_> = snap406.items.iter().filter(|i| i.username == "userB").collect();
        assert_eq!(in_b.len(), 2, "The passkey item and the password Login are two items (`F406`)");
        assert!(in_b.iter().all(|i| i.vault_id == v_b.id));
        let live_b = in_b.iter().find(|i| i.is_passkey_only()).unwrap();
        assert!(live_a.is_favorite, "Existing favorited account in Vault A MUST NOT be un-favorited (`F406`)");
        assert!(live_b.is_favorite, "The favorited passkey item in Vault B MUST be favorited (`F406`)");
        assert_eq!(in_b.iter().find(|i| !i.is_passkey_only()).unwrap().password, "pwB");
    }

    // 11. Round 20 regressions (`F411`/`F412`/`F413`/`F414`/`F415`):
    // Different passwords in one file are retained independently. The source stays on disk.
    {
        let f411_path = dir.path().join("f411-overwrite-shred.cxf");
        let f411_json = r#"{
          "version": {"major": 1, "minor": 0},
          "exporterRpId": "com.test",
          "exporterDisplayName": "Test",
          "timestamp": 1765910000,
          "accounts": [{
            "id": "YWNjLTQxMQ",
            "username": "u",
            "collections": [],
            "items": [
              {
                "id": "aXRlbS0x",
                "title": "F411 SameSite",
                "scope": {"urls": ["https://f411-shred.example"]},
                "credentials": [{"type": "basic-auth", "username": "alice", "password": "PasswordOne!1"}]
              },
              {
                "id": "aXRlbS0y",
                "title": "F411 SameSite",
                "scope": {"urls": ["https://f411-shred.example"]},
                "credentials": [{"type": "basic-auth", "username": "alice", "password": "PasswordTwo!2"}]
              }
            ]
          }]
        }"#;
        std::fs::write(&f411_path, f411_json.as_bytes()).unwrap();
        let sha = keyfold_crypto::sha256_bytes(f411_json.as_bytes());
        let ep = vc.active_unlocked_session_epoch().unwrap();
        let prev = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc,
            "cxf",
            "f411-overwrite-shred.cxf",
            f411_json.as_bytes(),
            Some(ep),
            Some(f411_path.to_string_lossy().into_owned()),
            Some(sha),
        )
        .unwrap();
        let rep = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc,
            prev["previewId"].as_str().unwrap(),
            Some(ep),
            "skip",
            "preserve",
            None,
        )
        .unwrap();
        assert_eq!(rep.failed_count, 0);
        assert!(f411_path.exists());
        let _ = std::fs::remove_file(&f411_path);
    }

    //     (b) `F412`: Multi-RP passwordless Login with notes & favorite + two distinct site
    //         password Logins -> three items: the passwordless one keeps both passkeys, its notes
    //         and its star; both passwords survive on Logins that gain no passkey and no note!
    {
        use keyfold_windows::migration_bridge::CommitMigratedItemInput;
        use keyfold_windows::models::PasskeyRecord;
        let pk_z = keyfold_crypto::create_passkey_credential("zeta-f412.example", true).unwrap();
        let pk_a = keyfold_crypto::create_passkey_credential("alpha-f412.example", true).unwrap();
        let rep412 = keyfold_windows::migration_bridge::commit_migrated_items(
            &vc,
            vec![
                CommitMigratedItemInput {
                    source_vault: "个人".into(),
                    item_kind: "login".into(),
                    title: "Zeta Portal F412".into(),
                    domain: "zeta-f412.example".into(),
                    domains: vec!["zeta-f412.example".into(), "alpha-f412.example".into()],
                    username: "alice412".into(),
                    password: String::new(),
                    totp_secret: String::new(),
                    notes: "Primary site recovery note".into(),
                    is_favorite: true,
                    dev_meta: DevCredentialMeta::default(),
                    sections: Vec::new(),
                    passkeys: vec![
                        PasskeyRecord {
                            credential_id: keyfold_migration::base64url_encode(&pk_z.credential_id),
                            rp_id: "zeta-f412.example".into(),
                            rp_name: "Zeta".into(),
                            user_handle: "eXo".into(),
                            user_name: "alice412".into(),
                            user_display_name: "Alice".into(),
                            private_key_pkcs8: keyfold_migration::base64url_encode(pk_z.private_key_pkcs8.as_der()),
                            cose_algorithm: keyfold_crypto::COSE_ALG_ES256,
                            created_at_ms: 0,
                            last_used_at_ms: 0,
                            origin: "https://zeta-f412.example".into(),
                            hmac_secret: String::new(),
                        },
                        PasskeyRecord {
                            credential_id: keyfold_migration::base64url_encode(&pk_a.credential_id),
                            rp_id: "alpha-f412.example".into(),
                            rp_name: "Alpha".into(),
                            user_handle: "eGE".into(),
                            user_name: "alice412".into(),
                            user_display_name: "Alice".into(),
                            private_key_pkcs8: keyfold_migration::base64url_encode(pk_a.private_key_pkcs8.as_der()),
                            cose_algorithm: keyfold_crypto::COSE_ALG_ES256,
                            created_at_ms: 0,
                            last_used_at_ms: 0,
                            origin: "https://alpha-f412.example".into(),
                            hmac_secret: String::new(),
                        },
                    ],
                    source_had_passkeys: false,
                    has_damaged_credentials: false,
                    has_passkey_conflict: false,
                    rejected_passkey_checks: Vec::new(),
                },
                CommitMigratedItemInput {
                    source_vault: "个人".into(),
                    item_kind: "login".into(),
                    title: "Zeta Portal F412".into(),
                    domain: "zeta-f412.example".into(),
                    domains: vec!["zeta-f412.example".into()],
                    username: "alice412".into(),
                    password: "ZetaPassword!412".into(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    is_favorite: false,
                    dev_meta: DevCredentialMeta::default(),
                    sections: Vec::new(),
                    passkeys: Vec::new(),
                    source_had_passkeys: false,
                    has_damaged_credentials: false,
                    has_passkey_conflict: false,
                    rejected_passkey_checks: Vec::new(),
                },
                CommitMigratedItemInput {
                    source_vault: "个人".into(),
                    item_kind: "login".into(),
                    title: "Alpha Portal F412".into(),
                    domain: "alpha-f412.example".into(),
                    domains: vec!["alpha-f412.example".into()],
                    username: "alice412".into(),
                    password: "AlphaPassword!412".into(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    is_favorite: false,
                    dev_meta: DevCredentialMeta::default(),
                    sections: Vec::new(),
                    passkeys: Vec::new(),
                    source_had_passkeys: false,
                    has_damaged_credentials: false,
                    has_passkey_conflict: false,
                    rejected_passkey_checks: Vec::new(),
                },
            ],
            "skip",
            "preserve",
            None,
        )
        .unwrap();
        assert_eq!(rep412.failed_count, 0);
        let snap412 = vc.snapshot().unwrap();
        assert_eq!(rep412.imported_count, 3);
        let of_412: Vec<_> = snap412.items.iter().filter(|i| i.username == "alice412").collect();
        assert_eq!(of_412.len(), 3);
        let passwordless = of_412.iter().find(|i| i.is_passkey_only()).unwrap();
        assert_eq!(passwordless.passkeys.len(), 2);
        assert!(passwordless.notes.contains("Primary site recovery note"));
        assert!(passwordless.is_favorite);
        let zeta = of_412.iter().find(|i| i.password == "ZetaPassword!412").expect("Primary site password MUST NOT be skipped (`F412`)");
        let alpha = of_412.iter().find(|i| i.password == "AlphaPassword!412").unwrap();
        assert!(zeta.passkeys.is_empty() && zeta.notes.is_empty());
        assert!(alpha.passkeys.is_empty() && alpha.notes.is_empty());
        assert_eq!(alpha.domains, vec!["alpha-f412.example".to_string()]);
    }

    //     (c) `F413`: Empty target Vault A imports `[Passkey, Password]` while Vault B already
    //         holds same `(domain, username)` -> both land in Vault A as two items; nothing
    //         reaches Vault B!
    {
        use keyfold_windows::migration_bridge::CommitMigratedItemInput;
        use keyfold_windows::models::PasskeyRecord;
        let vault_b = vc.create_vault("F413VaultB", VaultIcon::Folder, VaultColor::Indigo, "", false).unwrap();
        let vault_a = vc.create_vault("F413VaultA", VaultIcon::Work, VaultColor::Emerald, "", false).unwrap();
        let existing_b = vc
            .save_item(SaveItemInput {
                existing_id: None,
                vault_id: Some(vault_b.id.clone()),
                item_kind: VaultItemKind::Login,
                title: "F413 Site".into(),
                domain: "f413-vault.example".into(),
                domains: Some(vec!["f413-vault.example".into()]),
                username: "alice413".into(),
                password: "VaultBPassword!".into(),
                totp_secret: String::new(),
                notes: String::new(),
                dev_meta: DevCredentialMeta::default(),
                sections: None,
            })
            .unwrap();
        let pk413 = keyfold_crypto::create_passkey_credential("f413-vault.example", true).unwrap();
        let rep413 = keyfold_windows::migration_bridge::commit_migrated_items(
            &vc,
            vec![
                CommitMigratedItemInput {
                    source_vault: "F413VaultA".into(),
                    item_kind: "login".into(),
                    title: "F413 Site".into(),
                    domain: "f413-vault.example".into(),
                    domains: vec!["f413-vault.example".into()],
                    username: "alice413".into(),
                    password: String::new(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    is_favorite: false,
                    dev_meta: DevCredentialMeta::default(),
                    sections: Vec::new(),
                    passkeys: vec![PasskeyRecord {
                        credential_id: keyfold_migration::base64url_encode(&pk413.credential_id),
                        rp_id: "f413-vault.example".into(),
                        rp_name: "F413".into(),
                        user_handle: "YTQxMw".into(),
                        user_name: "alice413".into(),
                        user_display_name: "Alice".into(),
                        private_key_pkcs8: keyfold_migration::base64url_encode(pk413.private_key_pkcs8.as_der()),
                        cose_algorithm: keyfold_crypto::COSE_ALG_ES256,
                        created_at_ms: 0,
                        last_used_at_ms: 0,
                        origin: "https://f413-vault.example".into(),
                        hmac_secret: String::new(),
                    }],
                    source_had_passkeys: false,
                    has_damaged_credentials: false,
                    has_passkey_conflict: false,
                    rejected_passkey_checks: Vec::new(),
                },
                CommitMigratedItemInput {
                    source_vault: "F413VaultA".into(),
                    item_kind: "login".into(),
                    title: "F413 Site".into(),
                    domain: "f413-vault.example".into(),
                    domains: vec!["f413-vault.example".into()],
                    username: "alice413".into(),
                    password: "VaultAPassword!".into(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    is_favorite: false,
                    dev_meta: DevCredentialMeta::default(),
                    sections: Vec::new(),
                    passkeys: Vec::new(),
                    source_had_passkeys: false,
                    has_damaged_credentials: false,
                    has_passkey_conflict: false,
                    rejected_passkey_checks: Vec::new(),
                },
            ],
            "skip",
            "single",
            Some(&vault_a.id),
        )
        .unwrap();
        assert_eq!(rep413.failed_count, 0);
        let snap413 = vc.snapshot().unwrap();
        let live_b = snap413.items.iter().find(|i| i.id == existing_b.id).unwrap();
        let in_a: Vec<_> = snap413
            .items
            .iter()
            .filter(|i| i.vault_id == vault_a.id && i.domains.contains(&"f413-vault.example".to_string()))
            .collect();
        assert!(live_b.passkeys.is_empty(), "Cross-vault Vault B MUST NOT steal Vault A's passkey (`F413`)");
        assert_eq!(rep413.imported_count, 2);
        assert_eq!(in_a.len(), 2);
        let live_a = in_a.iter().find(|i| !i.is_passkey_only()).unwrap();
        assert_eq!((live_a.password.as_str(), live_a.passkeys.len()), ("VaultAPassword!", 0));
        assert_eq!(in_a.iter().find(|i| i.is_passkey_only()).unwrap().passkeys.len(), 1);
    }

    //     (d) `F414` + `F415`: `keep_both` saves duplicate-username passkey Login keeping exact
    //         username/user_name/user_handle, AND hostless explicit Server & Database save cleanly!
    {
        use keyfold_windows::migration_bridge::CommitMigratedItemInput;
        use keyfold_windows::models::PasskeyRecord;
        let _orig = vc
            .save_item(SaveItemInput {
                existing_id: None,
                vault_id: None,
                item_kind: VaultItemKind::Login,
                title: "F414 KeepBoth".into(),
                domain: "f414-kb.example".into(),
                domains: Some(vec!["f414-kb.example".into()]),
                username: "alice414".into(),
                password: "OrigPw414!".into(),
                totp_secret: String::new(),
                notes: String::new(),
                dev_meta: DevCredentialMeta::default(),
                sections: None,
            })
            .unwrap();
        let pk414 = keyfold_crypto::create_passkey_credential("f414-kb.example", true).unwrap();
        let rep414 = keyfold_windows::migration_bridge::commit_migrated_items(
            &vc,
            vec![
                CommitMigratedItemInput {
                    source_vault: "个人".into(),
                    item_kind: "login".into(),
                    title: "F414 KeepBoth".into(),
                    domain: "f414-kb.example".into(),
                    domains: vec!["f414-kb.example".into()],
                    username: "alice414".into(),
                    password: String::new(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    is_favorite: false,
                    dev_meta: DevCredentialMeta::default(),
                    sections: Vec::new(),
                    passkeys: vec![PasskeyRecord {
                        credential_id: keyfold_migration::base64url_encode(&pk414.credential_id),
                        rp_id: "f414-kb.example".into(),
                        rp_name: "F414".into(),
                        user_handle: "dWgtNDE0".into(),
                        user_name: "alice414".into(),
                        user_display_name: "Alice 414".into(),
                        private_key_pkcs8: keyfold_migration::base64url_encode(pk414.private_key_pkcs8.as_der()),
                        cose_algorithm: keyfold_crypto::COSE_ALG_ES256,
                        created_at_ms: 0,
                        last_used_at_ms: 0,
                        origin: "https://f414-kb.example".into(),
                        hmac_secret: String::new(),
                    }],
                    source_had_passkeys: false,
                    has_damaged_credentials: false,
                    has_passkey_conflict: false,
                    rejected_passkey_checks: Vec::new(),
                },
                CommitMigratedItemInput {
                    source_vault: "个人".into(),
                    item_kind: "server".into(),
                    title: "F415 Hostless Server".into(),
                    domain: String::new(),
                    domains: Vec::new(),
                    username: "deploy".into(),
                    password: String::new(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    is_favorite: false,
                    dev_meta: DevCredentialMeta {
                        ssh_private_key: "-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----".into(),
                        ..Default::default()
                    },
                    sections: Vec::new(),
                    passkeys: Vec::new(),
                    source_had_passkeys: false,
                    has_damaged_credentials: false,
                    has_passkey_conflict: false,
                    rejected_passkey_checks: Vec::new(),
                },
                CommitMigratedItemInput {
                    source_vault: "个人".into(),
                    item_kind: "database".into(),
                    title: "F415 Hostless DB".into(),
                    domain: String::new(),
                    domains: Vec::new(),
                    username: "dbadmin".into(),
                    password: "DbSecret!415".into(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    is_favorite: false,
                    dev_meta: DevCredentialMeta {
                        database_name: "analytics".into(),
                        ..Default::default()
                    },
                    sections: Vec::new(),
                    passkeys: Vec::new(),
                    source_had_passkeys: false,
                    has_damaged_credentials: false,
                    has_passkey_conflict: false,
                    rejected_passkey_checks: Vec::new(),
                },
            ],
            "keep_both",
            "preserve",
            None,
        )
        .unwrap();
        assert_eq!(rep414.failed_count, 0, "keep_both duplicate passkey + hostless Server/DB MUST succeed (`F414`/`F415`): {:?}", rep414.errors);
        assert_eq!(rep414.imported_count, 3);
        let snap414 = vc.snapshot().unwrap();
        let kb_items: Vec<_> = snap414.items.iter().filter(|i| i.domains.contains(&"f414-kb.example".to_string())).collect();
        assert_eq!(kb_items.len(), 2);
        let kb_pk_item = kb_items.iter().find(|i| !i.passkeys.is_empty()).unwrap();
        assert_eq!(kb_pk_item.username, "alice414");
        assert_eq!(kb_pk_item.passkeys[0].user_name, "alice414");
        assert_eq!(kb_pk_item.passkeys[0].user_handle, "dWgtNDE0");
        let srv415 = snap414.items.iter().find(|i| i.title == "F415 Hostless Server").unwrap();
        assert_eq!(srv415.item_kind, VaultItemKind::Server);
        assert!(srv415.domains.is_empty());
        let db415 = snap414.items.iter().find(|i| i.title == "F415 Hostless DB").unwrap();
        assert_eq!(db415.item_kind, VaultItemKind::Database);
        assert!(db415.domains.is_empty());

        // `F424`: Updating / removing passkey on an ALREADY-existing `keep_both` duplicate-username
        // Login MUST NOT be blocked by `duplicate_username` check!
        let removed_kb = vc
            .remove_passkey(&kb_pk_item.id, Some(&kb_pk_item.passkeys[0].rp_id), &kb_pk_item.passkeys[0].credential_id)
            .expect("Removing passkey on existing keep_both duplicate-username Login MUST succeed (`F424`)");
        assert!(removed_kb.passkeys.is_empty());
    }

    // 12. Round 21 regressions (`F425`/`F426`/`F428`/`F429`):
    //     (a) `F425`: Multi-RP passwordless Login with notes (`[a, b]`, `[pkA, pkB]`) + a password
    //         Login ONLY for `a` -> two items: the passwordless one keeps `pkA`, `pkB` and its notes;
    //         the password Login for `a` keeps its password and gains nothing!
    {
        use keyfold_windows::migration_bridge::CommitMigratedItemInput;
        use keyfold_windows::models::PasskeyRecord;
        let pk_a = keyfold_crypto::create_passkey_credential("part-a.f425.example", true).unwrap();
        let pk_b = keyfold_crypto::create_passkey_credential("part-b.f425.example", true).unwrap();
        let rep425 = keyfold_windows::migration_bridge::commit_migrated_items(
            &vc,
            vec![
                CommitMigratedItemInput {
                    source_vault: "个人".into(),
                    item_kind: "login".into(),
                    title: "Partial Split F425".into(),
                    domain: "part-a.f425.example".into(),
                    domains: vec!["part-a.f425.example".into(), "part-b.f425.example".into()],
                    username: "alice425".into(),
                    password: String::new(),
                    totp_secret: String::new(),
                    notes: "Keep on unmatched B".into(),
                    is_favorite: true,
                    dev_meta: DevCredentialMeta::default(),
                    sections: Vec::new(),
                    passkeys: vec![
                        PasskeyRecord {
                            credential_id: keyfold_migration::base64url_encode(&pk_a.credential_id),
                            rp_id: "part-a.f425.example".into(),
                            rp_name: "A".into(),
                            user_handle: "YUE".into(),
                            user_name: "alice425".into(),
                            user_display_name: "Alice".into(),
                            private_key_pkcs8: keyfold_migration::base64url_encode(pk_a.private_key_pkcs8.as_der()),
                            cose_algorithm: keyfold_crypto::COSE_ALG_ES256,
                            created_at_ms: 0,
                            last_used_at_ms: 0,
                            origin: "https://part-a.f425.example".into(),
                            hmac_secret: String::new(),
                        },
                        PasskeyRecord {
                            credential_id: keyfold_migration::base64url_encode(&pk_b.credential_id),
                            rp_id: "part-b.f425.example".into(),
                            rp_name: "B".into(),
                            user_handle: "YUI".into(),
                            user_name: "alice425".into(),
                            user_display_name: "Alice".into(),
                            private_key_pkcs8: keyfold_migration::base64url_encode(pk_b.private_key_pkcs8.as_der()),
                            cose_algorithm: keyfold_crypto::COSE_ALG_ES256,
                            created_at_ms: 0,
                            last_used_at_ms: 0,
                            origin: "https://part-b.f425.example".into(),
                            hmac_secret: String::new(),
                        },
                    ],
                    source_had_passkeys: false,
                    has_damaged_credentials: false,
                    has_passkey_conflict: false,
                    rejected_passkey_checks: Vec::new(),
                },
                CommitMigratedItemInput {
                    source_vault: "个人".into(),
                    item_kind: "login".into(),
                    title: "Partial Split F425".into(),
                    domain: "part-a.f425.example".into(),
                    domains: vec!["part-a.f425.example".into()],
                    username: "alice425".into(),
                    password: "PartAPassword!425".into(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    is_favorite: false,
                    dev_meta: DevCredentialMeta::default(),
                    sections: Vec::new(),
                    passkeys: Vec::new(),
                    source_had_passkeys: false,
                    has_damaged_credentials: false,
                    has_passkey_conflict: false,
                    rejected_passkey_checks: Vec::new(),
                },
            ],
            "skip",
            "preserve",
            None,
        )
        .unwrap();
        assert_eq!(rep425.failed_count, 0);
        let snap425 = vc.snapshot().unwrap();
        assert_eq!(rep425.imported_count, 2);
        let of_425: Vec<_> = snap425.items.iter().filter(|i| i.domains.contains(&"part-a.f425.example".to_string())).collect();
        assert_eq!(of_425.len(), 2);
        let item_a = of_425.iter().find(|i| !i.is_passkey_only()).unwrap();
        assert_eq!(item_a.password, "PartAPassword!425", "Password for A MUST NOT be skipped (`F425`)");
        assert!(item_a.passkeys.is_empty() && item_a.notes.is_empty());
        let item_b = of_425.iter().find(|i| i.is_passkey_only()).unwrap();
        assert_eq!(item_b.passkeys.len(), 2);
        assert!(item_b.domains.contains(&"part-b.f425.example".to_string()));
        assert!(item_b.notes.contains("Keep on unmatched B"));
    }

    //     (b) `F426`: Vault B already holds passkey X; importing `[Item 0 ([X, Y], Vault A),
    //         Item 1 (Password, Vault A)]` leaves Vault B's Login as it is and stores both items in
    //         Vault A as they are: Item 0 with X (same key, so no conflict) and Y, Item 1 with its password!
    {
        use keyfold_windows::migration_bridge::CommitMigratedItemInput;
        use keyfold_windows::models::PasskeyRecord;
        let vb = vc.create_vault("F426VaultB", VaultIcon::Folder, VaultColor::Indigo, "", false).unwrap();
        let va = vc.create_vault("F426VaultA", VaultIcon::Work, VaultColor::Emerald, "", false).unwrap();
        let pk_x_raw = keyfold_crypto::create_passkey_credential("f426-split.example", true).unwrap();
        let pk_y_raw = keyfold_crypto::create_passkey_credential("f426-split.example", true).unwrap();
        let pk_x = PasskeyRecord {
            credential_id: keyfold_migration::base64url_encode(&pk_x_raw.credential_id),
            rp_id: "f426-split.example".into(),
            rp_name: "F426".into(),
            user_handle: "dXg".into(),
            user_name: "alice426".into(),
            user_display_name: "Alice".into(),
            private_key_pkcs8: keyfold_migration::base64url_encode(pk_x_raw.private_key_pkcs8.as_der()),
            cose_algorithm: keyfold_crypto::COSE_ALG_ES256,
            created_at_ms: 0,
            last_used_at_ms: 0,
            origin: "https://f426-split.example".into(),
            hmac_secret: String::new(),
        };
        let pk_y = PasskeyRecord {
            credential_id: keyfold_migration::base64url_encode(&pk_y_raw.credential_id),
            rp_id: "f426-split.example".into(),
            rp_name: "F426".into(),
            user_handle: "dXk".into(),
            user_name: "alice426".into(),
            user_display_name: "Alice".into(),
            private_key_pkcs8: keyfold_migration::base64url_encode(pk_y_raw.private_key_pkcs8.as_der()),
            cose_algorithm: keyfold_crypto::COSE_ALG_ES256,
            created_at_ms: 0,
            last_used_at_ms: 0,
            origin: "https://f426-split.example".into(),
            hmac_secret: String::new(),
        };
        let owner_b = vc
            .save_item_with_passkeys(
                SaveItemInput {
                    existing_id: None,
                    vault_id: Some(vb.id.clone()),
                    item_kind: VaultItemKind::Login,
                    title: "F426 Existing B".into(),
                    domain: "f426-split.example".into(),
                    domains: Some(vec!["f426-split.example".into()]),
                    username: "alice426".into(),
                    password: "OldBPassword!".into(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    dev_meta: DevCredentialMeta::default(),
                    sections: None,
                },
                Some(vec![pk_x.clone()]),
            )
            .unwrap();
        let rep426 = keyfold_windows::migration_bridge::commit_migrated_items(
            &vc,
            vec![
                CommitMigratedItemInput {
                    source_vault: "F426VaultA".into(),
                    item_kind: "login".into(),
                    title: "F426 Mixed XY".into(),
                    domain: "f426-split.example".into(),
                    domains: vec!["f426-split.example".into()],
                    username: "alice426".into(),
                    password: String::new(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    is_favorite: false,
                    dev_meta: DevCredentialMeta::default(),
                    sections: Vec::new(),
                    passkeys: vec![pk_x.clone(), pk_y.clone()],
                    source_had_passkeys: false,
                    has_damaged_credentials: false,
                    has_passkey_conflict: false,
                    rejected_passkey_checks: Vec::new(),
                },
                CommitMigratedItemInput {
                    source_vault: "F426VaultA".into(),
                    item_kind: "login".into(),
                    title: "F426 Vault A Password".into(),
                    domain: "f426-split.example".into(),
                    domains: vec!["f426-split.example".into()],
                    username: "alice426".into(),
                    password: "VaultAPassword!426".into(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    is_favorite: false,
                    dev_meta: DevCredentialMeta::default(),
                    sections: Vec::new(),
                    passkeys: Vec::new(),
                    source_had_passkeys: false,
                    has_damaged_credentials: false,
                    has_passkey_conflict: false,
                    rejected_passkey_checks: Vec::new(),
                },
            ],
            "skip",
            "single",
            Some(&va.id),
        )
        .unwrap();
        assert_eq!(rep426.failed_count, 0);
        let snap426 = vc.snapshot().unwrap();
        let live_b = snap426.items.iter().find(|i| i.id == owner_b.id).unwrap();
        let in_a: Vec<_> = snap426
            .items
            .iter()
            .filter(|i| i.vault_id == va.id && i.domains.contains(&"f426-split.example".to_string()))
            .collect();
        assert_eq!(live_b.passkeys.len(), 1, "Vault B MUST NOT steal unowned passkey Y (`F426`)");
        assert_eq!(live_b.passkeys[0].credential_id, pk_x.credential_id);
        assert_eq!(live_b.password, "OldBPassword!");
        assert_eq!(rep426.imported_count, 2);
        assert_eq!(in_a.len(), 2);
        let live_a = in_a.iter().find(|i| !i.is_passkey_only()).unwrap();
        assert_eq!((live_a.password.as_str(), live_a.passkeys.len()), ("VaultAPassword!426", 0));
        let mixed_xy = in_a.iter().find(|i| i.is_passkey_only()).unwrap();
        assert_eq!(mixed_xy.title, "F426 Mixed XY");
        assert_eq!(mixed_xy.passkeys.len(), 2);
        assert!(mixed_xy.passkeys.iter().any(|p| p.credential_id == pk_x.credential_id));
        assert!(mixed_xy.passkeys.iter().any(|p| p.credential_id == pk_y.credential_id));
    }

    //     (c) `F428` + `F429`: Plain text `Color=Blue` MUST NOT satisfy protected `question`
    //         `Favorite color?=Blue` before shred, AND mismatched API Credential Access Key ID
    //         MUST block auto-shred!
    {
        use keyfold_windows::models::{ExtraField, ExtraFieldType, FieldSection};
        let _ex428 = vc
            .save_item(SaveItemInput {
                existing_id: None,
                vault_id: None,
                item_kind: VaultItemKind::Login,
                title: "F428 Field Identity".into(),
                domain: "f428-field.example".into(),
                domains: Some(vec!["f428-field.example".into()]),
                username: "alice428".into(),
                password: "Pw428!".into(),
                totp_secret: String::new(),
                notes: String::new(),
                dev_meta: DevCredentialMeta::default(),
                sections: Some(vec![FieldSection {
                    id: uuid::Uuid::new_v4().to_string(),
                    name: String::new(),
                    fields: vec![ExtraField {
                        id: uuid::Uuid::new_v4().to_string(),
                        field_type: ExtraFieldType::Text,
                        label: "Color".into(),
                        value: "Blue".into(),
                        region: String::new(),
                        postal: String::new(),
                    }],
                }]),
            })
            .unwrap();
        let f428_path = dir.path().join("f428-field-shred.cxf");
        let f428_json = r#"{
          "version": {"major": 1, "minor": 0},
          "exporterRpId": "com.test",
          "exporterDisplayName": "Test",
          "timestamp": 1765921000,
          "accounts": [{
            "id": "YWNjLTQyOA",
            "fullName": "个人",
            "collections": [],
            "items": [{
              "id": "aXRlbS00Mjg",
              "title": "F428 Field Identity",
              "scope": {"urls": ["https://f428-field.example"]},
              "credentials": [
                {"type": "basic-auth", "username": "alice428", "password": "Pw428!"},
                {"type": "custom-fields", "label": "Security", "fields": [
                  {"label": "Favorite color?", "fieldType": "concealed-string", "value": "Blue"}
                ]}
              ]
            }]
          }]
        }"#;
        std::fs::write(&f428_path, f428_json.as_bytes()).unwrap();
        let sha428 = keyfold_crypto::sha256_bytes(f428_json.as_bytes());
        let ep428 = vc.active_unlocked_session_epoch().unwrap();
        let prev428 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc,
            "cxf",
            "f428-field-shred.cxf",
            f428_json.as_bytes(),
            Some(ep428),
            Some(f428_path.to_string_lossy().into_owned()),
            Some(sha428),
        )
        .unwrap();
        let _rep428 = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc,
            prev428["previewId"].as_str().unwrap(),
            Some(ep428),
            "skip",
            "preserve",
            None,
        )
        .unwrap();
        assert!(f428_path.exists());
        let _ = std::fs::remove_file(&f428_path);

        // Different access key IDs remain separate even if the secret is identical.
        let f429_path = dir.path().join("f429-ak-shred.cxf");
        let f429_json = r#"{
          "version": {"major": 1, "minor": 0},
          "exporterRpId": "com.test",
          "exporterDisplayName": "Test",
          "timestamp": 1765921001,
          "accounts": [{
            "id": "YWNjLTQyOQ",
            "fullName": "个人",
            "collections": [],
            "items": [
              {
                "id": "aXRlbS00MjktMQ",
                "title": "F429 API Key",
                "credentials": [
                  {"type": "api-key", "username": {"fieldType": "string", "value": "AKIA_FIRST"}, "secret": {"fieldType": "concealed-string", "value": "SAME_SECRET_KEY"}}
                ]
              },
              {
                "id": "aXRlbS00MjktMg",
                "title": "F429 API Key",
                "credentials": [
                  {"type": "api-key", "username": {"fieldType": "string", "value": "AKIA_SECOND"}, "secret": {"fieldType": "concealed-string", "value": "SAME_SECRET_KEY"}}
                ]
              }
            ]
          }]
        }"#;
        std::fs::write(&f429_path, f429_json.as_bytes()).unwrap();
        let _ = std::fs::remove_file(&f429_path);
        // Verify directly via a pre-existing API Credential whose Access Key ID differs (`F429`)!
        let ex_api = vc
            .save_item(SaveItemInput {
                existing_id: None,
                vault_id: None,
                item_kind: VaultItemKind::ApiCredential,
                title: "F429 API Key".into(),
                domain: String::new(),
                domains: Some(Vec::new()),
                username: "AKIA_ORIGINAL".into(),
                password: "SAME_SECRET_KEY".into(),
                totp_secret: String::new(),
                notes: String::new(),
                dev_meta: DevCredentialMeta::default(),
                sections: None,
            })
            .unwrap();
        // The stored item's Access Key ID changes after the import above.
        let _ = vc.save_item(SaveItemInput {
            existing_id: Some(ex_api.id.clone()),
            vault_id: Some(ex_api.vault_id.clone()),
            item_kind: VaultItemKind::ApiCredential,
            title: "F429 API Key".into(),
            domain: String::new(),
            domains: Some(Vec::new()),
            username: "AKIA_MUTATED".into(),
            password: "SAME_SECRET_KEY".into(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: None,
        }).unwrap();
        // User names are compared exactly: `alice429` is not the stored `Alice429` Login, so under `skip`
        // it is stored as a new item, whole, and only then may the source file go (`F429`)!
        let pk429 = keyfold_crypto::create_passkey_credential("f429-user.example", true).unwrap();
        let pk429_rec = keyfold_windows::models::PasskeyRecord {
            credential_id: keyfold_migration::base64url_encode(&pk429.credential_id),
            rp_id: "f429-user.example".into(),
            rp_name: "F429".into(),
            user_handle: "YTQyOQ".into(),
            user_name: "alice429".into(),
            user_display_name: "Alice".into(),
            private_key_pkcs8: keyfold_migration::base64url_encode(pk429.private_key_pkcs8.as_der()),
            cose_algorithm: keyfold_crypto::COSE_ALG_ES256,
            created_at_ms: 0,
            last_used_at_ms: 0,
            origin: "https://f429-user.example".into(),
            hmac_secret: String::new(),
        };
        let existing429 = vc
            .save_item_with_passkeys(
                SaveItemInput {
                    existing_id: None,
                    vault_id: None,
                    item_kind: VaultItemKind::Login,
                    title: "F429 User Check".into(),
                    domain: "f429-user.example".into(),
                    domains: Some(vec!["f429-user.example".into()]),
                    username: "Alice429".into(),
                    password: "SamePw429!".into(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    dev_meta: DevCredentialMeta::default(),
                    sections: None,
                },
                Some(vec![pk429_rec.clone()]),
            )
            .unwrap();
        let f429_login_path = dir.path().join("f429-login-shred.cxf");
        let f429_login_json = format!(
            r#"{{
              "version": {{"major": 1, "minor": 0}},
              "exporterRpId": "com.test",
              "exporterDisplayName": "Test",
              "timestamp": 1765921002,
              "accounts": [{{
                "id": "YWNjLTQyOS0y",
                "fullName": "个人",
                "collections": [],
                "items": [{{
                  "id": "aXRlbS00MjktbG9naW4",
                  "title": "F429 User Check",
                  "scope": {{"urls": ["https://f429-user.example"]}},
                  "credentials": [
                    {{"type": "basic-auth", "username": "alice429", "password": "SamePw429!"}},
                    {{"type": "passkey", "credentialId": "{}", "rpId": "f429-user.example", "username": "alice429", "userHandle": "YTQyOQ", "key": "{}"}}
                  ]
                }}]
              }}]
            }}"#,
            pk429_rec.credential_id, pk429_rec.private_key_pkcs8
        );
        std::fs::write(&f429_login_path, f429_login_json.as_bytes()).unwrap();
        let (bytes429, sha429, id429) = keyfold_windows::migration_bridge::read_bounded_verified_migration_file(
            &f429_login_path,
            keyfold_windows::migration_bridge::MAX_MIGRATION_FILE_BYTES,
        )
        .unwrap();
        let ep429 = vc.active_unlocked_session_epoch().unwrap();
        let (_, seq429) = vc.begin_migration_preview_request(Some(ep429)).unwrap();
        let prev429 = keyfold_windows::migration_bridge::preview_from_bytes_with_request(
            &vc,
            "cxf",
            "f429-login-shred.cxf",
            &bytes429,
            Some(ep429),
            Some(seq429),
            Some(f429_login_path.to_string_lossy().into_owned()),
            Some(sha429),
            id429,
        )
        .unwrap();
        let rep429 = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc,
            prev429["previewId"].as_str().unwrap(),
            Some(ep429),
            "skip",
            "preserve",
            None,
        )
        .unwrap();
        assert_eq!((rep429.imported_count, rep429.skipped_count, rep429.failed_count), (1, 0, 0));
        let snap429 = vc.snapshot().unwrap();
        let kept429 = snap429.items.iter().find(|i| i.id == existing429.id).unwrap();
        assert_eq!((kept429.username.as_str(), kept429.passkeys.len()), ("Alice429", 1));
        let new429 = snap429
            .items
            .iter()
            .find(|i| i.id != existing429.id && i.title == "F429 User Check")
            .expect("`alice429` MUST NOT be taken for `Alice429` (`F429`)");
        assert_eq!((new429.username.as_str(), new429.password.as_str()), ("alice429", "SamePw429!"));
        assert_eq!(new429.passkeys.len(), 1);
        assert_eq!(new429.passkeys[0].credential_id, pk429_rec.credential_id);
        assert!(rep429.can_shred_source_file && f429_login_path.exists());
        assert!(keyfold_windows::migration_bridge::shred_last_committed_source(&vc, Some(ep429), rep429.shred_token.as_deref().unwrap_or("")).unwrap());
        assert!(!f429_login_path.exists());
    }

    // 12f. Round 22 regressions (`F440`/`F442`/`F443`/`F445`/`F446`):
    //      (a) `F440`: Passwordless Login (`notes`, `Alice`, `[A, B]`, `[X(A), Y(B)]`) where Bob's Login
    //          ALREADY holds `Y(B)`, followed by `(A, Alice, password)` -> the passwordless Login is stored
    //          with its note and X, Alice's copy of Y as an item of its own (Bob's Login is not touched),
    //          and `(A, Alice, password)` beside them, not skipped!
    {
        let pk_x = keyfold_crypto::create_passkey_credential("a.f440.example", true).unwrap();
        let pk_y = keyfold_crypto::create_passkey_credential("b.f440.example", true).unwrap();
        let pk_x_cid = keyfold_migration::base64url_encode(&pk_x.credential_id);
        let pk_x_key = keyfold_migration::base64url_encode(pk_x.private_key_pkcs8.as_der());
        let pk_y_cid = keyfold_migration::base64url_encode(&pk_y.credential_id);
        let pk_y_key = keyfold_migration::base64url_encode(pk_y.private_key_pkcs8.as_der());
        let pk_y_rec = keyfold_windows::models::PasskeyRecord {
            credential_id: pk_y_cid.clone(),
            rp_id: "b.f440.example".into(),
            rp_name: "B440".into(),
            user_handle: "Ym9i".into(),
            user_name: "bob440".into(),
            user_display_name: "Bob".into(),
            private_key_pkcs8: pk_y_key.clone(),
            cose_algorithm: keyfold_crypto::COSE_ALG_ES256,
            created_at_ms: 0,
            last_used_at_ms: 0,
            origin: "https://b.f440.example".into(),
            hmac_secret: String::new(),
        };
        let bob_owner = vc
            .save_item_with_passkeys(
                SaveItemInput {
                    existing_id: None,
                    vault_id: None,
                    item_kind: VaultItemKind::Login,
                    title: "Bob Owns Y440".into(),
                    domain: "b.f440.example".into(),
                    domains: Some(vec!["b.f440.example".into()]),
                    username: "bob440".into(),
                    password: "BobPw440!".into(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    dev_meta: DevCredentialMeta::default(),
                    sections: None,
                },
                Some(vec![pk_y_rec]),
            )
            .unwrap();
        let f440_cxf = format!(
            r#"{{
              "version": {{"major": 1, "minor": 0}},
              "exporterRpId": "com.test",
              "exporterDisplayName": "Test",
              "timestamp": 1765931000,
              "accounts": [{{
                "id": "YWNjLTQ0MA",
                "fullName": "个人",
                "collections": [],
                "items": [
                  {{
                    "id": "aXRlbS00NDAtMA",
                    "title": "F440 Shared Portal",
                    "scope": {{"urls": ["https://a.f440.example", "https://b.f440.example"]}},
                    "credentials": [
                      {{"type": "note", "content": "Alice note on B"}},
                      {{"type": "passkey", "credentialId": "{pk_x_cid}", "rpId": "a.f440.example", "username": "alice440", "userHandle": "YVg", "key": "{pk_x_key}"}},
                      {{"type": "passkey", "credentialId": "{pk_y_cid}", "rpId": "b.f440.example", "username": "alice440", "userHandle": "YVk", "key": "{pk_y_key}"}}
                    ]
                  }},
                  {{
                    "id": "aXRlbS00NDAtMQ",
                    "title": "F440 Shared Portal",
                    "scope": {{"urls": ["https://a.f440.example"]}},
                    "credentials": [
                      {{"type": "basic-auth", "username": "alice440", "password": "AliceSecret!440"}}
                    ]
                  }}
                ]
              }}]
            }}"#
        );
        let ep440 = vc.active_unlocked_session_epoch().unwrap();
        let prev440 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc, "cxf", "f440.cxf", f440_cxf.as_bytes(), Some(ep440), None, None,
        ).unwrap();
        let rep440 = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev440["previewId"].as_str().unwrap(), Some(ep440), "skip", "preserve", None,
        ).unwrap();
        assert_eq!(rep440.failed_count, 0);
        let snap440 = vc.snapshot().unwrap();
        // The file's first item reaches the vault as two (the passkey of the second RP apart).
        assert_eq!((rep440.imported_count, rep440.skipped_count), (3, 0));
        let a_item = snap440
            .items
            .iter()
            .find(|i| i.domains.iter().any(|d| d == "a.f440.example") && i.username == "alice440" && !i.is_passkey_only())
            .expect("Later password Login on a.f440.example MUST NOT be skipped (`F440`)");
        assert_eq!(a_item.password, "AliceSecret!440");
        assert!(a_item.passkeys.is_empty());
        let portal = passkey_holders(&snap440.items, &pk_x_cid);
        assert_eq!(portal.len(), 1);
        assert!(portal[0].is_passkey_only());
        assert_eq!(portal[0].passkeys.len(), 1);
        assert!(portal[0].notes.contains("Alice note on B"));
        let y_holders = passkey_holders(&snap440.items, &pk_y_cid);
        assert_eq!(y_holders.len(), 2);
        assert!(y_holders.iter().any(|i| i.username == "alice440" && i.is_passkey_only()));
        let bob_after = snap440.items.iter().find(|i| i.id == bob_owner.id).unwrap();
        assert_eq!((bob_after.password.as_str(), bob_after.passkeys.len()), ("BobPw440!", 1));
        assert_eq!(bob_after.passkeys[0].credential_id, pk_y_cid);
    }

    //      (b) `F442`: Existing `Password` field holding the same Base32 string MUST NOT satisfy
    //          an incoming `Otp` custom field (`VPN`) before source-file shredding!
    {
        let _ex442 = vc
            .save_item(SaveItemInput {
                existing_id: None,
                vault_id: None,
                item_kind: VaultItemKind::Login,
                title: "F442 OTP Identity".into(),
                domain: "f442-otp.example".into(),
                domains: Some(vec!["f442-otp.example".into()]),
                username: "alice442".into(),
                password: "Pw442!".into(),
                totp_secret: String::new(),
                notes: String::new(),
                dev_meta: DevCredentialMeta::default(),
                sections: Some(vec![keyfold_windows::models::FieldSection {
                    id: uuid::Uuid::new_v4().to_string(),
                    name: String::new(),
                    fields: vec![keyfold_windows::models::ExtraField {
                        id: uuid::Uuid::new_v4().to_string(),
                        field_type: keyfold_windows::models::ExtraFieldType::Password,
                        label: "Backup".into(),
                        value: "JBSWY3DPEHPK3PXP".into(),
                        region: String::new(),
                        postal: String::new(),
                    }],
                }]),
            })
            .unwrap();
        let f442_path = dir.path().join("f442-otp-shred.cxf");
        let f442_json = r#"{
          "version": {"major": 1, "minor": 0},
          "exporterRpId": "com.test",
          "exporterDisplayName": "Test",
          "timestamp": 1765931001,
          "accounts": [{
            "id": "YWNjLTQ0Mg",
            "fullName": "个人",
            "collections": [],
            "items": [{
              "id": "aXRlbS00NDI",
              "title": "F442 OTP Identity",
              "scope": {"urls": ["https://f442-otp.example"]},
              "credentials": [
                {"type": "basic-auth", "username": "alice442", "password": "Pw442!"},
                {"type": "custom-fields", "label": "2FA", "fields": [
                  {"id": "vpn-otp", "label": "VPN", "fieldType": "totp", "value": "JBSWY3DPEHPK3PXP"}
                ]}
              ]
            }]
          }]
        }"#;
        std::fs::write(&f442_path, f442_json.as_bytes()).unwrap();
        let sha442 = keyfold_crypto::sha256_bytes(f442_json.as_bytes());
        let ep442 = vc.active_unlocked_session_epoch().unwrap();
        let prev442 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc,
            "cxf",
            "f442-otp-shred.cxf",
            f442_json.as_bytes(),
            Some(ep442),
            Some(f442_path.to_string_lossy().into_owned()),
            Some(sha442),
        ).unwrap();
        let _rep442 = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc,
            prev442["previewId"].as_str().unwrap(),
            Some(ep442),
            "skip",
            "preserve",
            None,
        ).unwrap();
        assert!(f442_path.exists());
        let _ = std::fs::remove_file(&f442_path);
    }

    //      (c) `F443`: Two `ApiCredential` items with identical title/user/key but DIFFERENT `scope.urls`
    //          MUST NOT collide under `skip` (nor silently pass shred verification)!
    {
        let _ex443 = vc
            .save_item(SaveItemInput {
                existing_id: None,
                vault_id: None,
                item_kind: VaultItemKind::ApiCredential,
                title: "F443 API".into(),
                domain: "api-a.f443.example".into(),
                domains: Some(vec!["api-a.f443.example".into()]),
                username: "AKIA443".into(),
                password: "SECRET443".into(),
                totp_secret: String::new(),
                notes: String::new(),
                dev_meta: DevCredentialMeta::default(),
                sections: None,
            })
            .unwrap();
        let f443_cxf = r#"{
          "version": {"major": 1, "minor": 0},
          "exporterRpId": "com.test",
          "exporterDisplayName": "Test",
          "timestamp": 1765931002,
          "accounts": [{
            "id": "YWNjLTQ0Mw",
            "fullName": "个人",
            "collections": [],
            "items": [{
              "id": "aXRlbS00NDM",
              "title": "F443 API",
              "scope": {"urls": ["https://api-b.f443.example"]},
              "credentials": [
                {"type": "api-key", "username": "AKIA443", "key": "SECRET443"}
              ]
            }]
          }]
        }"#;
        let ep443 = vc.active_unlocked_session_epoch().unwrap();
        let prev443 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc, "cxf", "f443.cxf", f443_cxf.as_bytes(), Some(ep443), None, None,
        ).unwrap();
        let rep443 = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev443["previewId"].as_str().unwrap(), Some(ep443), "skip", "preserve", None,
        ).unwrap();
        assert_eq!(rep443.imported_count, 1, "API credential with distinct domain MUST NOT collide (`F443`)");
        let snap443 = vc.snapshot().unwrap();
        assert!(snap443.items.iter().any(|i| {
            i.item_kind == VaultItemKind::ApiCredential
                && i.domains.iter().any(|d| d == "api-b.f443.example")
        }));
    }

    //      (d) `F445` + `F446`: Pure-passkey Login carrying `notes`, `favorite: true`, AND
    //          two Address sections both with `Country: US`, followed by a password Login that
    //          carries the SAME passkey X -> two items; the first keeps notes, favorite, AND BOTH
    //          Address `Country: US`, the second its password and its own copy of X!
    {
        let pk446 = keyfold_crypto::create_passkey_credential("f446-meta.example", true).unwrap();
        let pk446_cid = keyfold_migration::base64url_encode(&pk446.credential_id);
        let pk446_key = keyfold_migration::base64url_encode(pk446.private_key_pkcs8.as_der());
        let f446_cxf = format!(
            r#"{{
              "version": {{"major": 1, "minor": 0}},
              "exporterRpId": "com.test",
              "exporterDisplayName": "Test",
              "timestamp": 1765931003,
              "accounts": [{{
                "id": "YWNjLTQ0Ng",
                "fullName": "个人",
                "collections": [],
                "items": [
                  {{
                    "id": "aXRlbS00NDYtMA",
                    "title": "F446 Deferred Meta",
                    "favorite": true,
                    "scope": {{"urls": ["https://f446-meta.example"]}},
                    "credentials": [
                      {{"type": "note", "content": "Recovery hint 446"}},
                      {{"type": "address", "streetAddress": "1 Main St", "city": "NYC", "country": "US", "postalCode": "10001"}},
                      {{"type": "address", "streetAddress": "2 Oak Ave", "city": "Austin", "country": "US", "postalCode": "78701"}},
                      {{"type": "passkey", "credentialId": "{pk446_cid}", "rpId": "f446-meta.example", "username": "alice446", "userHandle": "YTQ0Ng", "key": "{pk446_key}"}}
                    ]
                  }},
                  {{
                    "id": "aXRlbS00NDYtMQ",
                    "title": "F446 Password Also Has X",
                    "scope": {{"urls": ["https://f446-meta.example"]}},
                    "credentials": [
                      {{"type": "basic-auth", "username": "alice446", "password": "Pw446Secret!"}},
                      {{"type": "passkey", "credentialId": "{pk446_cid}", "rpId": "f446-meta.example", "username": "alice446", "userHandle": "YTQ0Ng", "key": "{pk446_key}"}}
                    ]
                  }}
                ]
              }}]
            }}"#
        );
        let ep446 = vc.active_unlocked_session_epoch().unwrap();
        let prev446 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc, "cxf", "f446.cxf", f446_cxf.as_bytes(), Some(ep446), None, None,
        ).unwrap();
        let rep446 = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev446["previewId"].as_str().unwrap(), Some(ep446), "skip", "preserve", None,
        ).unwrap();
        assert_eq!(rep446.failed_count, 0);
        let snap446 = vc.snapshot().unwrap();
        assert_eq!(rep446.imported_count, 2);
        let of_446 = passkey_holders(&snap446.items, &pk446_cid);
        assert_eq!(of_446.len(), 2);
        let pw446 = of_446.iter().find(|i| !i.is_passkey_only()).unwrap();
        assert_eq!((pw446.title.as_str(), pw446.password.as_str()), ("F446 Password Also Has X", "Pw446Secret!"));
        assert_eq!(pw446.passkeys.len(), 1);
        assert!(pw446.notes.is_empty() && !pw446.sections.iter().any(|s| s.name == "Address"));
        let live446 = of_446.iter().find(|i| i.is_passkey_only()).unwrap();
        assert_eq!(live446.passkeys.len(), 1);
        assert!(live446.is_favorite, "Favorite star MUST survive even when a later Login also holds X (`F446`)");
        assert!(live446.notes.contains("Recovery hint 446"), "Notes MUST survive (`F446`)");
        let addr1 = live446.sections.iter().find(|s| s.name == "Address").expect("Address section MUST exist (`F445`)");
        let addr2 = live446.sections.iter().find(|s| s.name == "Address 2").expect("Address 2 section MUST exist (`F445`)");
        assert!(addr1.fields.iter().any(|f| f.label == "Country" && f.value == "US"));
        assert!(addr2.fields.iter().any(|f| f.label == "Country" && f.value == "US"), "Address 2 Country MUST NOT be deduplicated against Address 1 (`F445`)");
    }

    // 12f. Round 23 regressions (`F455`, `F458`, `F462`):
    //      (a) `F455`: Existing Bob Login holds passkey X; `skip` batch imports (1) Alice+X with
    //          notes and (2) Alice password Login with same title/site -> Bob's Login is not touched
    //          (no note of Alice's), Alice's notes survive, AND Alice's password Login is NOT skipped!
    {
        let pk455 = keyfold_crypto::create_passkey_credential("f455-owned.example", true).unwrap();
        let pk455_cid = keyfold_migration::base64url_encode(&pk455.credential_id);
        let pk455_key = keyfold_migration::base64url_encode(pk455.private_key_pkcs8.as_der());
        let bob455 = vc
            .create_item_for_migration_session(
                SaveItemInput {
                    existing_id: None,
                    vault_id: Some(r8_a.vault_id.clone()),
                    item_kind: VaultItemKind::Login,
                    title: "Bob F455".to_string(),
                    domain: "f455-owned.example".to_string(),
                    domains: Some(vec!["f455-owned.example".to_string()]),
                    username: "bob455".to_string(),
                    password: "BobPw455!".to_string(),
                    totp_secret: String::new(),
                    notes: "Bob own note".to_string(),
                    dev_meta: DevCredentialMeta::default(),
                    sections: Some(vec![]),
                },
                Some(vec![keyfold_windows::models::PasskeyRecord {
                    credential_id: pk455_cid.clone(),
                    rp_id: "f455-owned.example".to_string(),
                    rp_name: "F455".to_string(),
                    user_handle: "YTQ1NQ".to_string(),
                    user_name: "alice455".to_string(),
                    user_display_name: "Alice 455".to_string(),
                    private_key_pkcs8: pk455_key.clone(),
                    cose_algorithm: -7,
                    hmac_secret: String::new(),
                    created_at_ms: 1_765_932_000_000,
                    last_used_at_ms: 0,
                    origin: "https://f455-owned.example".to_string(),
                }]),
                None,
                false,
                false,
            )
            .unwrap();
        let f455_cxf = format!(
            r#"{{
              "version": {{"major": 1, "minor": 0}},
              "exporterRpId": "com.test",
              "exporterDisplayName": "Test",
              "timestamp": 1765932001,
              "accounts": [{{
                "id": "YWNjLTQ1NQ",
                "fullName": "个人",
                "collections": [],
                "items": [
                  {{
                    "id": "aXRlbS00NTUtMA",
                    "title": "Shared F455 Title",
                    "scope": {{"urls": ["https://f455-owned.example"]}},
                    "credentials": [
                      {{"type": "note", "content": "Alice recovery 455"}},
                      {{"type": "passkey", "credentialId": "{pk455_cid}", "rpId": "f455-owned.example", "username": "alice455", "userHandle": "YTQ1NQ", "key": "{pk455_key}"}}
                    ]
                  }},
                  {{
                    "id": "aXRlbS00NTUtMQ",
                    "title": "Shared F455 Title",
                    "scope": {{"urls": ["https://f455-owned.example"]}},
                    "credentials": [
                      {{"type": "basic-auth", "username": "alice455", "password": "AliceSecret455!"}}
                    ]
                  }}
                ]
              }}]
            }}"#
        );
        let ep455 = vc.active_unlocked_session_epoch().unwrap();
        let prev455 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc, "cxf", "f455.cxf", f455_cxf.as_bytes(), Some(ep455), None, None,
        ).unwrap();
        let rep455 = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev455["previewId"].as_str().unwrap(), Some(ep455), "skip", "single", Some(&r8_a.vault_id),
        ).unwrap();
        assert_eq!(rep455.failed_count, 0);
        let snap455 = vc.snapshot().unwrap();
        let live_bob = snap455.items.iter().find(|i| i.id == bob455.id).unwrap();
        assert_eq!(rep455.imported_count, 2);
        assert_eq!(live_bob.passkeys.len(), 1, "Bob's Login MUST keep passkey X (`F455`)");
        assert!(!live_bob.notes.contains("Alice recovery 455"), "Alice's notes MUST NOT leak onto Bob (`F455`)");
        let alice_pw = snap455.items.iter().find(|i| {
            i.username == "alice455" && i.password == "AliceSecret455!" && i.domains.iter().any(|d| d == "f455-owned.example")
        });
        assert!(alice_pw.is_some(), "Alice's password Login MUST NOT be skipped (`F455`)");
        assert!(
            snap455.items.iter().any(|i| i.username == "alice455" && i.notes.contains("Alice recovery 455")),
            "Alice's recovery note MUST be preserved (`F455`)"
        );
    }

    //      (b) `F458`: Unsectioned (`""`) concealed field MUST NOT be satisfied by an identical
    //          field living only in a named section (`VPN`) before shredding under `skip`!
    {
        vc.save_item(SaveItemInput {
            existing_id: None,
            vault_id: Some(r8_a.vault_id.clone()),
            item_kind: VaultItemKind::Login,
            title: "F458 Section Identity".to_string(),
            domain: "f458-sec.example".to_string(),
            domains: Some(vec!["f458-sec.example".to_string()]),
            username: "alice458".to_string(),
            password: "Pw458!".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: Some(vec![FieldSection {
                id: "sec-vpn-458".to_string(),
                name: "VPN".to_string(),
                fields: vec![ExtraField {
                    id: "f-vpn-458".to_string(),
                    field_type: ExtraFieldType::Password,
                    label: "Recovery".to_string(),
                    value: "REC-458-VAL".to_string(),
                    region: String::new(),
                    postal: String::new(),
                }],
            }]),
        })
        .unwrap();
        let f458_path = dir.path().join("f458-shred.cxf");
        let f458_cxf = r#"{
          "version": {"major": 1, "minor": 0},
          "exporterRpId": "com.test",
          "exporterDisplayName": "Test",
          "timestamp": 1765932002,
          "accounts": [{
            "id": "YWNjLTQ1OA",
            "fullName": "个人",
            "collections": [],
            "items": [{
              "id": "aXRlbS00NTg",
              "title": "F458 Section Identity",
              "scope": {"urls": ["https://f458-sec.example"]},
              "credentials": [
                {"type": "basic-auth", "username": "alice458", "password": "Pw458!"},
                {"type": "custom-fields", "label": "", "fields": [{"label": "Recovery", "fieldType": "concealed-string", "value": "REC-458-VAL"}]},
                {"type": "custom-fields", "label": "VPN", "fields": [{"label": "Recovery", "fieldType": "concealed-string", "value": "REC-458-VAL"}]}
              ]
            }]
          }]
        }"#;
        std::fs::write(&f458_path, f458_cxf).unwrap();
        let sha458 = keyfold_crypto::sha256_bytes(f458_cxf.as_bytes());
        let ep458 = vc.active_unlocked_session_epoch().unwrap();
        let prev458 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc,
            "cxf",
            "f458-shred.cxf",
            f458_cxf.as_bytes(),
            Some(ep458),
            Some(f458_path.to_string_lossy().into_owned()),
            Some(sha458),
        ).unwrap();
        let _rep458 = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev458["previewId"].as_str().unwrap(), Some(ep458), "skip", "single", Some(&r8_a.vault_id),
        ).unwrap();
        assert!(f458_path.exists());
        let _ = std::fs::remove_file(&f458_path);
    }

    //      (c) `F462`: The note `"Recovery code: 123"` of a passkey item and the note
    //          `"Recovery code: 1234"` of the password Login after it each stay on their own item,
    //          and with both stored whole the source file is shredded!
    {
        let pk462 = keyfold_crypto::create_passkey_credential("f462-notes.example", true).unwrap();
        let pk462_cid = keyfold_migration::base64url_encode(&pk462.credential_id);
        let pk462_key = keyfold_migration::base64url_encode(pk462.private_key_pkcs8.as_der());
        let f462_path = dir.path().join("f462-shred.cxf");
        let f462_cxf = format!(
            r#"{{
              "version": {{"major": 1, "minor": 0}},
              "exporterRpId": "com.test",
              "exporterDisplayName": "Test",
              "timestamp": 1765932003,
              "accounts": [{{
                "id": "YWNjLTQ2Mg",
                "fullName": "个人",
                "collections": [],
                "items": [
                  {{
                    "id": "aXRlbS00NjItMA",
                    "title": "F462 Passkey",
                    "scope": {{"urls": ["https://f462-notes.example"]}},
                    "credentials": [
                      {{"type": "note", "content": "Recovery code: 123"}},
                      {{"type": "passkey", "credentialId": "{pk462_cid}", "rpId": "f462-notes.example", "username": "alice462", "userHandle": "YTQ2Mg", "key": "{pk462_key}"}}
                    ]
                  }},
                  {{
                    "id": "aXRlbS00NjItMQ",
                    "title": "F462 Password",
                    "scope": {{"urls": ["https://f462-notes.example"]}},
                    "credentials": [
                      {{"type": "note", "content": "Recovery code: 1234"}},
                      {{"type": "basic-auth", "username": "alice462", "password": "Pw462!"}}
                    ]
                  }}
                ]
              }}]
            }}"#
        );
        std::fs::write(&f462_path, &f462_cxf).unwrap();
        let (bytes462, sha462, id462) = keyfold_windows::migration_bridge::read_bounded_verified_migration_file(
            &f462_path,
            keyfold_windows::migration_bridge::MAX_MIGRATION_FILE_BYTES,
        )
        .unwrap();
        let ep462 = vc.active_unlocked_session_epoch().unwrap();
        let (_, seq462) = vc.begin_migration_preview_request(Some(ep462)).unwrap();
        let prev462 = keyfold_windows::migration_bridge::preview_from_bytes_with_request(
            &vc,
            "cxf",
            "f462-shred.cxf",
            &bytes462,
            Some(ep462),
            Some(seq462),
            Some(f462_path.to_string_lossy().into_owned()),
            Some(sha462),
            id462,
        ).unwrap();
        let rep462 = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev462["previewId"].as_str().unwrap(), Some(ep462), "skip", "single", Some(&r8_a.vault_id),
        ).unwrap();
        assert_eq!(rep462.failed_count, 0);
        let snap462 = vc.snapshot().unwrap();
        assert_eq!(rep462.imported_count, 2);
        let of_462: Vec<_> = snap462.items.iter().filter(|i| i.domains.iter().any(|d| d == "f462-notes.example")).collect();
        assert_eq!(of_462.len(), 2);
        let pk_item462 = of_462.iter().find(|i| i.is_passkey_only()).unwrap();
        assert_eq!((pk_item462.notes.as_str(), pk_item462.passkeys.len()), ("Recovery code: 123", 1));
        let pw_item462 = of_462.iter().find(|i| !i.is_passkey_only()).unwrap();
        assert_eq!((pw_item462.notes.as_str(), pw_item462.password.as_str()), ("Recovery code: 1234", "Pw462!"));
        assert!(pw_item462.passkeys.is_empty());
        assert!(rep462.can_shred_source_file && f462_path.exists());
        assert!(keyfold_windows::migration_bridge::shred_last_committed_source(&vc, Some(ep462), rep462.shred_token.as_deref().unwrap_or("")).unwrap());
        assert!(!f462_path.exists());
    }

    // 12g. Round 25 regressions (`F470`, `F473`):
    //      (a) `F470`: Domainless mixed DTO (`username="alice470"`, `password="AliceNew470!"`,
    //          `passkeys=[pk_bob(rp="f470-rp.example", userName="bob470")]`) during import MUST
    //          NOT match/clobber an existing `(f470-rp.example, alice470)` Login via Bob's RP!
    {
        let alice_ex470 = vc
            .save_item(SaveItemInput {
                existing_id: None,
                vault_id: Some(r8_a.vault_id.clone()),
                item_kind: VaultItemKind::Login,
                title: "Alice F470 Original".to_string(),
                domain: "f470-rp.example".to_string(),
                domains: Some(vec!["f470-rp.example".to_string()]),
                username: "alice470".to_string(),
                password: "AliceOrigPw470!".to_string(),
                totp_secret: String::new(),
                notes: String::new(),
                dev_meta: DevCredentialMeta::default(),
                sections: Some(vec![]),
            })
            .unwrap();
        let pk470 = keyfold_crypto::create_passkey_credential("f470-rp.example", true).unwrap();
        let pk470_cid = keyfold_migration::base64url_encode(&pk470.credential_id);
        let pk470_key = keyfold_migration::base64url_encode(pk470.private_key_pkcs8.as_der());
        let f470_cxf = format!(
            r#"{{
              "version": {{"major": 1, "minor": 0}},
              "exporterRpId": "com.test",
              "exporterDisplayName": "Test",
              "timestamp": 1765933001,
              "accounts": [{{
                "id": "YWNjLTQ3MA",
                "fullName": "个人",
                "collections": [],
                "items": [{{
                  "id": "aXRlbS00NzA",
                  "title": "Domainless Mixed F470",
                  "credentials": [
                    {{"type": "basic-auth", "username": "alice470", "password": "AliceNew470!"}},
                    {{"type": "passkey", "credentialId": "{pk470_cid}", "rpId": "f470-rp.example", "username": "bob470", "userHandle": "YjQ3MA", "key": "{pk470_key}"}}
                  ]
                }}]
              }}]
            }}"#
        );
        let ep470 = vc.active_unlocked_session_epoch().unwrap();
        let prev470 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc, "cxf", "f470.cxf", f470_cxf.as_bytes(), Some(ep470), None, None,
        ).unwrap();
        assert_eq!(prev470["summary"]["duplicateCount"].as_u64(), Some(0), "Bob's passkey RP MUST NOT mark Alice's domainless DTO as duplicate (`F470`)");
        let rep470 = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev470["previewId"].as_str().unwrap(), Some(ep470), "skip", "single", Some(&r8_a.vault_id),
        ).unwrap();
        assert_eq!(rep470.failed_count, 0);
        let snap470 = vc.snapshot().unwrap();
        let live_alice_orig = snap470.items.iter().find(|i| i.id == alice_ex470.id).unwrap();
        assert_eq!(live_alice_orig.password, "AliceOrigPw470!", "Existing Alice Login MUST NOT be clobbered via Bob's passkey RP (`F470`)");
        assert_eq!(live_alice_orig.domains, vec!["f470-rp.example".to_string()]);
        assert!(snap470.items.iter().any(|i| i.username == "alice470" && i.password == "AliceNew470!"));
        assert!(snap470.items.iter().any(|i| i.passkeys.iter().any(|p| p.credential_id == pk470_cid && p.user_name == "bob470")));
    }

    //      (b) `F473`: Existing Login owns passkey X with empty `user_name`, incoming `skip` CXF
    //          carries non-empty `userName="alice473"` on X -> MUST block source-file auto-shred!
    {
        let pk473 = keyfold_crypto::create_passkey_credential("f473-pkuser.example", true).unwrap();
        let pk473_cid = keyfold_migration::base64url_encode(&pk473.credential_id);
        let pk473_key = keyfold_migration::base64url_encode(pk473.private_key_pkcs8.as_der());
        vc.create_item_for_migration_session(
            SaveItemInput {
                existing_id: None,
                vault_id: Some(r8_a.vault_id.clone()),
                item_kind: VaultItemKind::Login,
                title: "F473 Existing".to_string(),
                domain: "f473-pkuser.example".to_string(),
                domains: Some(vec!["f473-pkuser.example".to_string()]),
                username: "alice473".to_string(),
                password: "Pw473!".to_string(),
                totp_secret: String::new(),
                notes: String::new(),
                dev_meta: DevCredentialMeta::default(),
                sections: Some(vec![]),
            },
            Some(vec![keyfold_windows::models::PasskeyRecord {
                credential_id: pk473_cid.clone(),
                rp_id: "f473-pkuser.example".to_string(),
                rp_name: "F473".to_string(),
                user_handle: "YTQ3Mw".to_string(),
                user_name: String::new(),
                user_display_name: String::new(),
                private_key_pkcs8: pk473_key.clone(),
                cose_algorithm: -7,
                hmac_secret: String::new(),
                created_at_ms: 1_765_933_000_000,
                last_used_at_ms: 0,
                origin: "https://f473-pkuser.example".to_string(),
            }]),
            None,
            false,
            false,
        )
        .unwrap();
        let f473_path = dir.path().join("f473-shred.cxf");
        let f473_cxf = format!(
            r#"{{
              "version": {{"major": 1, "minor": 0}},
              "exporterRpId": "com.test",
              "exporterDisplayName": "Test",
              "timestamp": 1765933002,
              "accounts": [{{
                "id": "YWNjLTQ3Mw",
                "fullName": "个人",
                "collections": [],
                "items": [{{
                  "id": "aXRlbS00NzM",
                  "title": "F473 Existing",
                  "scope": {{"urls": ["https://f473-pkuser.example"]}},
                  "credentials": [
                    {{"type": "basic-auth", "username": "alice473", "password": "Pw473!"}},
                    {{"type": "passkey", "credentialId": "{pk473_cid}", "rpId": "f473-pkuser.example", "username": "alice473", "userHandle": "YTQ3Mw", "key": "{pk473_key}"}}
                  ]
                }}]
              }}]
            }}"#
        );
        std::fs::write(&f473_path, &f473_cxf).unwrap();
        let sha473 = keyfold_crypto::sha256_bytes(f473_cxf.as_bytes());
        let ep473 = vc.active_unlocked_session_epoch().unwrap();
        let prev473 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc,
            "cxf",
            "f473-shred.cxf",
            f473_cxf.as_bytes(),
            Some(ep473),
            Some(f473_path.to_string_lossy().into_owned()),
            Some(sha473),
        ).unwrap();
        let _rep473 = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev473["previewId"].as_str().unwrap(), Some(ep473), "skip", "single", Some(&r8_a.vault_id),
        ).unwrap();
        assert!(f473_path.exists());
        let _ = std::fs::remove_file(&f473_path);
    }

    // 12f. Round 26 regressions (`F483`, `F489`, `F490`):
    //      (a) `F483`: Existing domainless Login carrying Alice's password + Bob's `f483.example`
    //          passkey MUST NOT match/overwrite when importing Alice's new `(f483.example, alice483)` Login!
    {
        let bob483_pk = keyfold_crypto::create_passkey_credential("f483.example", true).unwrap();
        let bob483_cid = keyfold_migration::base64url_encode(&bob483_pk.credential_id);
        let bob483_key = keyfold_migration::base64url_encode(bob483_pk.private_key_pkcs8.as_der());
        let alice483_orig = vc
            .create_item_for_migration_session(
                SaveItemInput {
                    existing_id: None,
                    vault_id: Some(r8_a.vault_id.clone()),
                    item_kind: VaultItemKind::Login,
                    title: "Alice Domainless F483".to_string(),
                    domain: String::new(),
                    domains: Some(vec![]),
                    username: "alice483".to_string(),
                    password: "AliceUnrelatedPw483!".to_string(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    dev_meta: DevCredentialMeta::default(),
                    sections: Some(vec![]),
                },
                Some(vec![keyfold_windows::models::PasskeyRecord {
                    credential_id: bob483_cid,
                    rp_id: "f483.example".to_string(),
                    rp_name: "F483".to_string(),
                    user_handle: "YjQ4Mw".to_string(),
                    user_name: "bob483".to_string(),
                    user_display_name: "Bob 483".to_string(),
                    private_key_pkcs8: bob483_key,
                    cose_algorithm: -7,
                    hmac_secret: String::new(),
                    created_at_ms: 1_765_934_000_000,
                    last_used_at_ms: 0,
                    origin: "https://f483.example".to_string(),
                }]),
                None,
                false,
                false,
            )
            .unwrap();
        let alice483_new_pk = keyfold_crypto::create_passkey_credential("f483.example", true).unwrap();
        let alice483_new_cid = keyfold_migration::base64url_encode(&alice483_new_pk.credential_id);
        let alice483_new_key = keyfold_migration::base64url_encode(alice483_new_pk.private_key_pkcs8.as_der());
        let f483_cxf = format!(
            r#"{{
              "version": {{"major": 1, "minor": 0}},
              "exporterRpId": "com.test",
              "exporterDisplayName": "Test",
              "timestamp": 1765934001,
              "accounts": [{{
                "id": "YWNjLTQ4Mw",
                "fullName": "个人",
                "collections": [],
                "items": [{{
                  "id": "aXRlbS00ODM",
                  "title": "Alice Site B F483",
                  "scope": {{"urls": ["https://f483.example"]}},
                  "credentials": [
                    {{"type": "basic-auth", "username": "alice483", "password": "AliceSiteBPw483!"}},
                    {{"type": "passkey", "credentialId": "{alice483_new_cid}", "rpId": "f483.example", "username": "alice483", "userHandle": "YTQ4Mw", "key": "{alice483_new_key}"}}
                  ]
                }}]
              }}]
            }}"#
        );
        let ep483 = vc.active_unlocked_session_epoch().unwrap();
        let prev483 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc, "cxf", "f483.cxf", f483_cxf.as_bytes(), Some(ep483), None, None,
        ).unwrap();
        assert_eq!(prev483["summary"]["duplicateCount"].as_u64(), Some(0), "Bob's existing passkey RP MUST NOT match Alice's new Login (`F483`)");
        let rep483 = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev483["previewId"].as_str().unwrap(), Some(ep483), "skip", "single", Some(&r8_a.vault_id),
        ).unwrap();
        assert_eq!(rep483.failed_count, 0);
        let snap483 = vc.snapshot().unwrap();
        let live_orig483 = snap483.items.iter().find(|i| i.id == alice483_orig.id).unwrap();
        assert_eq!(live_orig483.password, "AliceUnrelatedPw483!", "Alice's unrelated domainless Login MUST NOT be overwritten via Bob's passkey RP (`F483`)");
        assert!(snap483.items.iter().any(|i| i.id != alice483_orig.id && i.password == "AliceSiteBPw483!"));
    }

    //      (b) `F489`: Existing passkey with empty `user_name` & empty `user_display_name`, incoming
    //          `skip` CXF carries sole `userDisplayName="Alice Sole Label"` -> MUST block auto-shred!
    {
        let pk489 = keyfold_crypto::create_passkey_credential("f489-disp.example", true).unwrap();
        let pk489_cid = keyfold_migration::base64url_encode(&pk489.credential_id);
        let pk489_key = keyfold_migration::base64url_encode(pk489.private_key_pkcs8.as_der());
        vc.create_item_for_migration_session(
            SaveItemInput {
                existing_id: None,
                vault_id: Some(r8_a.vault_id.clone()),
                item_kind: VaultItemKind::Login,
                title: "F489 Display Only".to_string(),
                domain: "f489-disp.example".to_string(),
                domains: Some(vec!["f489-disp.example".to_string()]),
                username: String::new(),
                password: String::new(),
                totp_secret: String::new(),
                notes: String::new(),
                dev_meta: DevCredentialMeta::default(),
                sections: Some(vec![]),
            },
            Some(vec![keyfold_windows::models::PasskeyRecord {
                credential_id: pk489_cid.clone(),
                rp_id: "f489-disp.example".to_string(),
                rp_name: "F489".to_string(),
                user_handle: "YTQ4OQ".to_string(),
                user_name: String::new(),
                user_display_name: String::new(),
                private_key_pkcs8: pk489_key.clone(),
                cose_algorithm: -7,
                hmac_secret: String::new(),
                created_at_ms: 1_765_934_000_000,
                last_used_at_ms: 0,
                origin: "https://f489-disp.example".to_string(),
            }]),
            None,
            false,
            false,
        )
        .unwrap();
        let f489_path = dir.path().join("f489-shred.cxf");
        let f489_cxf = format!(
            r#"{{
              "version": {{"major": 1, "minor": 0}},
              "exporterRpId": "com.test",
              "exporterDisplayName": "Test",
              "timestamp": 1765934002,
              "accounts": [{{
                "id": "YWNjLTQ4OQ",
                "fullName": "个人",
                "collections": [],
                "items": [{{
                  "id": "aXRlbS00ODk",
                  "title": "F489 Display Only",
                  "scope": {{"urls": ["https://f489-disp.example"]}},
                  "credentials": [
                    {{"type": "passkey", "credentialId": "{pk489_cid}", "rpId": "f489-disp.example", "userDisplayName": "Alice Sole Label", "userHandle": "YTQ4OQ", "key": "{pk489_key}"}}
                  ]
                }}]
              }}]
            }}"#
        );
        std::fs::write(&f489_path, &f489_cxf).unwrap();
        let sha489 = keyfold_crypto::sha256_bytes(f489_cxf.as_bytes());
        let ep489 = vc.active_unlocked_session_epoch().unwrap();
        let prev489 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc,
            "cxf",
            "f489-shred.cxf",
            f489_cxf.as_bytes(),
            Some(ep489),
            Some(f489_path.to_string_lossy().into_owned()),
            Some(sha489),
        ).unwrap();
        let _rep489 = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev489["previewId"].as_str().unwrap(), Some(ep489), "skip", "single", Some(&r8_a.vault_id),
        ).unwrap();
        assert!(f489_path.exists());
        let _ = std::fs::remove_file(&f489_path);
    }

    //      (c) `F490`: CXF collection `subtitle` MUST be preserved as `VaultRecord.notes` in `preserve`
    //          mode (and stripped from UI preview JSON)!
    {
        let f490_cxf = r#"{
          "version": {"major": 1, "minor": 0},
          "exporterRpId": "com.test",
          "exporterDisplayName": "Test",
          "timestamp": 1765934003,
          "accounts": [{
            "id": "YWNjLTQ5MA",
            "collections": [{
              "id": "Y29sLTQ5MA",
              "title": "VaultNote490",
              "subtitle": "Production finance vault note 490",
              "items": [{"item": "aXRlbS00OTA"}]
            }],
            "items": [{
              "id": "aXRlbS00OTA",
              "title": "F490 Item",
              "scope": {"urls": ["https://f490-vault.example"]},
              "credentials": [{"type": "basic-auth", "username": "fin490", "password": "Pw490!"}]
            }]
          }]
        }"#;
        let ep490 = vc.active_unlocked_session_epoch().unwrap();
        let prev490 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc, "cxf", "f490.cxf", f490_cxf.as_bytes(), Some(ep490), None, None,
        ).unwrap();
        assert!(prev490["summary"].get("vaultNotes").is_none(), "UI preview MUST redact vaultNotes (`F490`)");
        let rep490 = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev490["previewId"].as_str().unwrap(), Some(ep490), "skip", "preserve", None,
        ).unwrap();
        assert_eq!(rep490.failed_count, 0);
        let v490 = vc.snapshot().unwrap().vaults.into_iter().find(|v| v.name == "VaultNote490").unwrap();
        assert_eq!(v490.notes, "Production finance vault note 490", "Collection subtitle MUST persist into VaultRecord.notes (`F490`)");
    }

    // 12g. Round 27 structural invariants (`source_had_passkeys`, case-sensitive existing passkey
    //      owner, `.autoMatch` owner RP guard, existing-vault `vaultNotes` auto-shred block &
    //      standard `.cxf` export `collection.subtitle` roundtrip):
    {
        // (1) Split-RP passkey item (`a-r27.example` passwordless + `b-r27.example` passkey) under
        //     import preserves existing Alice password on `[a-r27.example, b-r27.example]`;
        //     the `b-r27.example` passkey is stored as its own item!
        let split_orig = vc
            .save_item(SaveItemInput {
                existing_id: None,
                vault_id: Some(r8_a.vault_id.clone()),
                item_kind: VaultItemKind::Login,
                title: "Split R27".to_string(),
                domain: "a-r27.example".to_string(),
                domains: Some(vec!["a-r27.example".to_string(), "b-r27.example".to_string()]),
                username: "alice_split27".to_string(),
                password: "KeepSplitPw27!".to_string(),
                totp_secret: String::new(),
                notes: String::new(),
                dev_meta: DevCredentialMeta::default(),
                sections: Some(vec![]),
            })
            .unwrap();
        let pk27 = keyfold_crypto::create_passkey_credential("b-r27.example", true).unwrap();
        let pk27_cid = keyfold_migration::base64url_encode(&pk27.credential_id);
        let pk27_key = keyfold_migration::base64url_encode(pk27.private_key_pkcs8.as_der());
        let split_cxf = format!(
            r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"com.test","exporterDisplayName":"Test","timestamp":1765941000,"accounts":[{{"id":"a27","collections":[],"items":[{{"id":"i27","title":"Split R27","scope":{{"urls":["https://a-r27.example"]}},"credentials":[{{"type":"basic-auth","username":"alice_split27","password":"","urls":["https://a-r27.example"]}},{{"type":"passkey","credentialId":"{pk27_cid}","rpId":"b-r27.example","username":"alice_split27","userHandle":"YXM","key":"{pk27_key}"}}]}}]}}]}}"#
        );
        let ep27 = vc.active_unlocked_session_epoch().unwrap();
        let prev27 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc, "cxf", "split27.cxf", split_cxf.as_bytes(), Some(ep27), None, None,
        ).unwrap();
        let rep27 = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev27["previewId"].as_str().unwrap(), Some(ep27), "skip", "single", Some(&r8_a.vault_id),
        ).unwrap();
        assert_eq!((rep27.failed_count, rep27.imported_count), (0, 2));
        let snap27 = vc.snapshot().unwrap();
        let live_split = snap27.items.iter().find(|i| i.id == split_orig.id).unwrap();
        assert_eq!(live_split.password, "KeepSplitPw27!", "Split-RP passkey source item MUST NOT wipe existing password on overwrite (`R27`)");
        assert!(live_split.passkeys.is_empty());
        // The passkey of the other RP reaches the vault as an item of its own.
        let pk27_holders = passkey_holders(&snap27.items, &pk27_cid);
        assert_eq!(pk27_holders.len(), 1);
        assert!(pk27_holders[0].is_passkey_only());
        assert_eq!(pk27_holders[0].domains, vec!["b-r27.example".to_string()]);

        // (2) Case-sensitive batch (`Alice27` + `alice27`) MUST NOT let existing domainless
        //     `Alice27` Login match `cs27.example` via `alice27`'s passkey!
        let low_pk = keyfold_crypto::create_passkey_credential("cs27.example", true).unwrap();
        let low_cid = keyfold_migration::base64url_encode(&low_pk.credential_id);
        let low_key = keyfold_migration::base64url_encode(low_pk.private_key_pkcs8.as_der());
        let upper_orig = vc
            .create_item_for_migration_session(
                SaveItemInput {
                    existing_id: None,
                    vault_id: Some(r8_a.vault_id.clone()),
                    item_kind: VaultItemKind::Login,
                    title: "Upper Domainless 27".to_string(),
                    domain: String::new(),
                    domains: Some(vec![]),
                    username: "Alice27".to_string(),
                    password: "UpperOrigPw27!".to_string(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    dev_meta: DevCredentialMeta::default(),
                    sections: Some(vec![]),
                },
                Some(vec![keyfold_windows::models::PasskeyRecord {
                    credential_id: low_cid,
                    rp_id: "cs27.example".to_string(),
                    rp_name: "CS27".to_string(),
                    user_handle: "bG93".to_string(),
                    user_name: "alice27".to_string(),
                    user_display_name: "alice27".to_string(),
                    private_key_pkcs8: low_key,
                    cose_algorithm: -7,
                    hmac_secret: String::new(),
                    created_at_ms: 1_765_941_000_000,
                    last_used_at_ms: 0,
                    origin: "https://cs27.example".to_string(),
                }]),
                None,
                false,
                false,
            )
            .unwrap();
        let new_up_pk = keyfold_crypto::create_passkey_credential("cs27.example", true).unwrap();
        let new_up_cid = keyfold_migration::base64url_encode(&new_up_pk.credential_id);
        let new_up_key = keyfold_migration::base64url_encode(new_up_pk.private_key_pkcs8.as_der());
        let cs27_cxf = format!(
            r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"com.test","exporterDisplayName":"Test","timestamp":1765941001,"accounts":[{{"id":"acs","collections":[],"items":[{{"id":"ics1","title":"Upper Site 27","scope":{{"urls":["https://cs27.example"]}},"credentials":[{{"type":"basic-auth","username":"Alice27","password":"UpperNewPw27!"}},{{"type":"passkey","credentialId":"{new_up_cid}","rpId":"cs27.example","username":"Alice27","userHandle":"dXA","key":"{new_up_key}"}}]}},{{"id":"ics2","title":"Lower Peer 27","scope":{{"urls":["https://other-cs27.example"]}},"credentials":[{{"type":"basic-auth","username":"alice27","password":"LowPw27!"}}]}}]}}]}}"#
        );
        let prev_cs27 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc, "cxf", "cs27.cxf", cs27_cxf.as_bytes(), Some(ep27), None, None,
        ).unwrap();
        assert_eq!(prev_cs27["summary"]["duplicateCount"].as_u64(), Some(0));
        let _ = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev_cs27["previewId"].as_str().unwrap(), Some(ep27), "skip", "single", Some(&r8_a.vault_id),
        ).unwrap();
        let live_upper = vc.snapshot().unwrap().items.into_iter().find(|i| i.id == upper_orig.id).unwrap();
        assert_eq!(live_upper.password, "UpperOrigPw27!", "Case-sensitive batch MUST NOT match Upper Login via lowercase passkey RP (`R27`)");

        // (3) Auto-registration MUST NOT infer RP from Bob's passkey on Alice's domainless Login!
        let bob_reg_pk = keyfold_crypto::create_passkey_credential("reg27.example", true).unwrap();
        let alice_reg_orig = vc
            .create_item_for_migration_session(
                SaveItemInput {
                    existing_id: None,
                    vault_id: Some(r8_a.vault_id.clone()),
                    item_kind: VaultItemKind::Login,
                    title: "Alice Domainless Reg27".to_string(),
                    domain: String::new(),
                    domains: Some(vec![]),
                    username: "alice_reg27".to_string(),
                    password: "AliceRegPw27!".to_string(),
                    totp_secret: String::new(),
                    notes: String::new(),
                    dev_meta: DevCredentialMeta::default(),
                    sections: Some(vec![]),
                },
                Some(vec![keyfold_windows::models::PasskeyRecord {
                    credential_id: keyfold_migration::base64url_encode(&bob_reg_pk.credential_id),
                    rp_id: "reg27.example".to_string(),
                    rp_name: "Reg27".to_string(),
                    user_handle: "Ym9i".to_string(),
                    user_name: "bob_reg27".to_string(),
                    user_display_name: "Bob".to_string(),
                    private_key_pkcs8: keyfold_migration::base64url_encode(bob_reg_pk.private_key_pkcs8.as_der()),
                    cose_algorithm: -7,
                    hmac_secret: String::new(),
                    created_at_ms: 1_765_941_000_000,
                    last_used_at_ms: 0,
                    origin: "https://reg27.example".to_string(),
                }]),
                None,
                false,
                false,
            )
            .unwrap();
        let (reg27_item, _, _) = vc
            .register_passkey(
                "reg27.example",
                "reg27.example",
                "Reg27",
                "alice_reg27",
                "Alice",
                "YWxpY2UyNw",
                None,
            )
            .unwrap();
        assert_ne!(reg27_item.id, alice_reg_orig.id, "Auto-match registration MUST NOT infer RP from Bob's passkey (`R27`)");

        // (4) Existing vault with empty notes MUST block auto-shred when CXF carries collection
        //     subtitle, AND standard `.cxf` file export roundtrips `VaultRecord.notes`!
        let _existing_empty_v = vc.create_vault("ExistingVault27", VaultIcon::Folder, VaultColor::Indigo, "", false).unwrap();
        let vnote_path = dir.path().join("vnote27.cxf");
        let vnote_cxf = r#"{"version":{"major":1,"minor":0},"exporterRpId":"com.test","exporterDisplayName":"Test","timestamp":1765941002,"accounts":[{"id":"avn","collections":[{"id":"cvn","title":"ExistingVault27","subtitle":"Important vault note 27","items":[{"item":"ivn"}]}],"items":[{"id":"ivn","title":"VN Item 27","scope":{"urls":["https://vn27.example"]},"credentials":[{"type":"basic-auth","username":"u27","password":"p27"}]}]}]}"#;
        std::fs::write(&vnote_path, vnote_cxf).unwrap();
        let sha_vn = keyfold_crypto::sha256_bytes(vnote_cxf.as_bytes());
        let prev_vn = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc, "cxf", "vnote27.cxf", vnote_cxf.as_bytes(), Some(ep27),
            Some(vnote_path.to_string_lossy().into_owned()), Some(sha_vn),
        ).unwrap();
        let _rep_vn = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev_vn["previewId"].as_str().unwrap(), Some(ep27), "skip", "preserve", None,
        ).unwrap();
        assert!(vnote_path.exists());
        let _ = std::fs::remove_file(&vnote_path);

        let exported_cxf27 = vc.export_vault_as_cxf().unwrap();
        let reg_rt27 = keyfold_migration::MigrationRegistry::default();
        let rt27 = reg_rt27.parse_for_provider("cxf", "export27.cxf", exported_cxf27.as_bytes()).unwrap();
        assert_eq!(
            rt27.summary.vault_notes.get("VaultNote490").map(String::as_str),
            Some("Production finance vault note 490"),
            "Standard .cxf export MUST preserve VaultRecord.notes in collection.subtitle (`R27`)"
        );

        // (5) `R28` (`F523` / `F524`):
        //     - Exported CXF collections MUST use stable vault IDs (`SHA-256("keyfold-collection-id:<vault_id>")[..16]`).
        //     - Single-handle `secure_shred_verified_export_file` MUST refuse a file modified
        //       between preview and commit while leaving the modified file untouched, AND shred an
        //       unmodified clean import cleanly!
        let parsed_exp28: serde_json::Value = serde_json::from_str(&exported_cxf27).unwrap();
        let cols28 = parsed_exp28["accounts"][0]["collections"].as_array().unwrap();
        let expected_v_id_b64 = {
            let digest = keyfold_crypto::sha256_bytes(
                format!("keyfold-collection-id:{}", r8_a.vault_id).as_bytes(),
            );
            keyfold_migration::base64url_encode(&digest[..16])
        };
        assert!(
            cols28.iter().any(|c| c["id"].as_str() == Some(expected_v_id_b64.as_str())),
            "Windows `.cxf` export must group collections by stable vault ID (`F523`)"
        );

        let clean28_path = dir.path().join("r28_verified_shred.cxf");
        let clean28_cxf = r#"{"version":{"major":1,"minor":0},"exporterRpId":"com.test","exporterDisplayName":"Test","timestamp":1765942001,"accounts":[{"id":"a28s","collections":[],"items":[{"id":"i28s","title":"Shred28","scope":{"urls":["https://shred28.example"]},"credentials":[{"type":"basic-auth","username":"u28s","password":"p28s"}]}]}]}"#;
        std::fs::write(&clean28_path, clean28_cxf).unwrap();
        let (bytes28, sha28, id28) = keyfold_windows::migration_bridge::read_bounded_verified_migration_file(
            &clean28_path,
            keyfold_windows::migration_bridge::MAX_MIGRATION_FILE_BYTES,
        )
        .unwrap();
        let (_, seq28_mod) = vc.begin_migration_preview_request(Some(ep27)).unwrap();
        let prev28_mod = keyfold_windows::migration_bridge::preview_from_bytes_with_request(
            &vc, "cxf", "r28_verified_shred.cxf", &bytes28, Some(ep27), Some(seq28_mod),
            Some(clean28_path.to_string_lossy().into_owned()), Some(sha28), id28,
        ).unwrap();
        // Simulate concurrent replacement before commit: MUST NOT wipe or delete!
        std::fs::write(&clean28_path, b"{\"replaced_by_sync\":true}").unwrap();
        let rep28_mod = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev28_mod["previewId"].as_str().unwrap(), Some(ep27), "skip", "single", Some(&r8_a.vault_id),
        ).unwrap();
        assert!(rep28_mod.can_shred_source_file);
        assert!(
            keyfold_windows::migration_bridge::shred_last_committed_source(
                &vc,
                Some(ep27),
                rep28_mod.shred_token.as_deref().unwrap_or(""),
            )
            .is_err(),
            "Modified file MUST NOT be shredded (`F524`)"
        );
        assert_eq!(std::fs::read(&clean28_path).unwrap(), b"{\"replaced_by_sync\":true}");
        // Now restore exact original bytes and commit fresh: MUST verify & shred atomically!
        let clean28_ok_path = dir.path().join("r28_verified_shred_ok.cxf");
        let clean28_ok_cxf = r#"{"version":{"major":1,"minor":0},"exporterRpId":"com.test","exporterDisplayName":"Test","timestamp":1765942002,"accounts":[{"id":"a28ok","collections":[],"items":[{"id":"i28ok","title":"Shred28Ok","scope":{"urls":["https://shred28ok.example"]},"credentials":[{"type":"basic-auth","username":"u28ok","password":"p28ok"}]}]}]}"#;
        std::fs::write(&clean28_ok_path, clean28_ok_cxf).unwrap();
        let (bytes28_ok, sha28_ok, id28_ok) = keyfold_windows::migration_bridge::read_bounded_verified_migration_file(
            &clean28_ok_path,
            keyfold_windows::migration_bridge::MAX_MIGRATION_FILE_BYTES,
        )
        .unwrap();
        let (_, seq28_ok) = vc.begin_migration_preview_request(Some(ep27)).unwrap();
        let prev28_ok = keyfold_windows::migration_bridge::preview_from_bytes_with_request(
            &vc, "cxf", "r28_verified_shred_ok.cxf", &bytes28_ok, Some(ep27), Some(seq28_ok),
            Some(clean28_ok_path.to_string_lossy().into_owned()), Some(sha28_ok), id28_ok,
        ).unwrap();
        let rep28_ok = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev28_ok["previewId"].as_str().unwrap(), Some(ep27), "skip", "single", Some(&r8_a.vault_id),
        ).unwrap();
        assert!(rep28_ok.can_shred_source_file && clean28_ok_path.exists(), "Commit never auto-shreds");
        assert!(
            keyfold_windows::migration_bridge::shred_last_committed_source(
                &vc,
                Some(ep27),
                rep28_ok.shred_token.as_deref().unwrap_or(""),
            )
            .unwrap()
                && !clean28_ok_path.exists(),
            "Exact-match manual shred MUST verify SHA-256 and shred atomically (`F524`)"
        );
        let _ = std::fs::remove_file(&clean28_path);

        // (6) `R29` (`F535` / `F534`):
        //     - `F535`: An uppercase `Alice` passwordless item holding a lowercase `alice` passkey is
        //       stored as it is, and the existing `alice` password Login gains nothing!
        let existing_lower29 = vc
            .save_item(SaveItemInput {
                existing_id: None,
                vault_id: Some(r8_a.vault_id.clone()),
                item_kind: VaultItemKind::Login,
                title: "Existing Lower Alice 29".to_string(),
                domain: "case29.example".to_string(),
                domains: Some(vec!["case29.example".to_string()]),
                username: "alice_r29".to_string(),
                password: "LowerPw29!".to_string(),
                totp_secret: String::new(),
                notes: String::new(),
                dev_meta: DevCredentialMeta::default(),
                sections: Some(vec![]),
            })
            .unwrap();
        let pk29_case = keyfold_crypto::create_passkey_credential("case29.example", true).unwrap();
        let pk29_case_b64 = keyfold_migration::base64url_encode(pk29_case.private_key_pkcs8.as_der());
        let pk29_case_cid = keyfold_migration::base64url_encode(&pk29_case.credential_id);
        let case29_cxf = format!(
            r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"com.test","exporterDisplayName":"Test","timestamp":1765943001,"accounts":[{{"id":"ac29","collections":[],"items":[{{"id":"ic29","title":"Upper Alice 29","scope":{{"urls":["https://case29.example"]}},"credentials":[{{"type":"basic-auth","username":"Alice_r29"}},{{"type":"passkey","credentialId":"{pk29_case_cid}","rpId":"case29.example","username":"alice_r29","userHandle":"YWxpY2UyOQ","key":"{pk29_case_b64}"}}]}}]}}]}}"#
        );
        let prev_c29 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc, "cxf", "case29.cxf", case29_cxf.as_bytes(), Some(ep27), None, None,
        ).unwrap();
        let _ = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev_c29["previewId"].as_str().unwrap(), Some(ep27), "skip", "single", Some(&r8_a.vault_id),
        ).unwrap();
        let snap_c29 = vc.snapshot().unwrap();
        let upper29 = snap_c29
            .items
            .iter()
            .find(|i| i.username == "Alice_r29")
            .expect("Primary `Alice_r29` Login MUST NOT be suppressed (`F535`)");
        assert_eq!(upper29.passkeys.len(), 1);
        assert_eq!(upper29.passkeys[0].credential_id, pk29_case_cid);
        let lower29 = snap_c29.items.iter().find(|i| i.id == existing_lower29.id).unwrap();
        assert_eq!((lower29.password.as_str(), lower29.passkeys.len()), ("LowerPw29!", 0));

        // An unresolved sync conflict cannot cause an incoming item to be skipped.
        let _ = vc.trigger_concurrent_conflict_demo();
        let conflicted_target = vc
            .snapshot()
            .unwrap()
            .conflicts
            .first()
            .and_then(|cb| cb.branches.first().cloned())
            .expect("trigger_sync_conflict_demo must produce a conflicted Login item");
        let conflict_dom = conflicted_target.domains.first().cloned().unwrap_or_else(|| "conflict29.example".to_string());
        let conflict29_path = dir.path().join("conflict_target29.cxf");
        let conflict29_cxf = format!(
            r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"com.test","exporterDisplayName":"Test","timestamp":1765943002,"accounts":[{{"id":"acf29","collections":[],"items":[{{"id":"icf29","title":"{}","scope":{{"urls":["https://{}"]}},"credentials":[{{"type":"basic-auth","username":"{}","password":"ImportedConflictPw29!"}}]}}]}}]}}"#,
            conflicted_target.title, conflict_dom, conflicted_target.username
        );
        std::fs::write(&conflict29_path, &conflict29_cxf).unwrap();
        let sha_cf29 = keyfold_crypto::sha256_bytes(conflict29_cxf.as_bytes());
        let prev_cf29 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc, "cxf", "conflict_target29.cxf", conflict29_cxf.as_bytes(), Some(ep27),
            Some(conflict29_path.to_string_lossy().into_owned()), Some(sha_cf29),
        ).unwrap();
        let _rep_cf29 = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev_cf29["previewId"].as_str().unwrap(), Some(ep27), "skip", "single", Some(&conflicted_target.vault_id),
        ).unwrap();
        assert!(conflict29_path.exists());
        let _ = std::fs::remove_file(&conflict29_path);

        // (7) `R30` (`F552` / `F559`):
        //     - `F552`: Target `VaultRecord` carrying 2 concurrent DAG heads (even when the winning
        //       head's `notes` matches CXF `vaultNotes`) MUST block auto-shred!
        let v30 = vc
            .create_vault("VaultHead30", VaultIcon::Folder, VaultColor::Indigo, "InitNote30", false)
            .unwrap();
        let dir_b30 = TempVaultDir::new("win-passkey-cxf-b30");
        fn copy_dir_recursive_r30(src: &std::path::Path, dst: &std::path::Path) {
            std::fs::create_dir_all(dst).unwrap();
            for ent in std::fs::read_dir(src).unwrap() {
                let ent = ent.unwrap();
                let sp = ent.path();
                let dp = dst.join(ent.file_name());
                if sp.is_dir() {
                    copy_dir_recursive_r30(&sp, &dp);
                } else {
                    std::fs::copy(&sp, &dp).unwrap();
                }
            }
        }
        copy_dir_recursive_r30(dir.path(), dir_b30.path());
        let vc_b30 = VaultController::open(dir_b30.path().to_path_buf(), Some("WinPasskeyB30".into()), None).unwrap();
        vc_b30.unlock_selected_identity(None, "WinPasskey#2026!").unwrap();
        vc_b30
            .update_vault(&v30.id, "VaultHead30", VaultIcon::Folder, VaultColor::Indigo, "LosingVaultNote30", Some(false))
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(25));
        vc.update_vault(&v30.id, "VaultHead30", VaultIcon::Folder, VaultColor::Indigo, "WinningVaultNote30", Some(false))
            .unwrap();
        let space_id30 = vc.snapshot().unwrap().active_profile.unwrap().space_id();
        let obj_src30 = dir_b30.path().join("spaces").join(&space_id30).join("objects");
        let obj_dst30 = dir.path().join("spaces").join(&space_id30).join("objects");
        for ent in std::fs::read_dir(&obj_src30).unwrap() {
            let ent = ent.unwrap();
            let dst_file = obj_dst30.join(ent.file_name());
            if !dst_file.exists() {
                std::fs::copy(ent.path(), dst_file).unwrap();
            }
        }
        vc.refresh_from_disk_if_changed_strict().unwrap();
        let conflicted_v30 = vc
            .snapshot()
            .unwrap()
            .vaults
            .into_iter()
            .find(|v| v.id == v30.id)
            .unwrap();
        assert_eq!(conflicted_v30.head_revision_ids.len(), 2);
        assert_eq!(conflicted_v30.notes, "WinningVaultNote30");
        let vh30_path = dir.path().join("vaulthead30.cxf");
        let vh30_cxf = r#"{"version":{"major":1,"minor":0},"exporterRpId":"com.test","exporterDisplayName":"Test","timestamp":1765944001,"accounts":[{"id":"a30","collections":[{"id":"col30","title":"VaultHead30","subtitle":"WinningVaultNote30","items":[{"item":"i30"}]}],"items":[{"id":"i30","title":"VH30 Login","scope":{"urls":["https://vh30.example"]},"credentials":[{"type":"basic-auth","username":"u30","password":"Pw30!"}]}]}]}"#;
        std::fs::write(&vh30_path, vh30_cxf).unwrap();
        let sha_vh30 = keyfold_crypto::sha256_bytes(vh30_cxf.as_bytes());
        let prev_vh30 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc, "cxf", "vaulthead30.cxf", vh30_cxf.as_bytes(), Some(ep27),
            Some(vh30_path.to_string_lossy().into_owned()), Some(sha_vh30),
        ).unwrap();
        let rep_vh30 = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev_vh30["previewId"].as_str().unwrap(), Some(ep27), "skip", "preserve", None,
        ).unwrap();
        assert_eq!(rep_vh30.failed_count, 0);
        assert!(vh30_path.exists());
        let _ = std::fs::remove_file(&vh30_path);

        //     - `F559`: Archiving or removing a Passkey MUST cause `sign_passkey_assertion_for_session`
        //       to reject signing with `passkey_not_found`!
        let (f559_item, f559_pk, _) = vc
            .register_passkey("f559.example", "f559.example", "F559", "u559", "U559", "dTU1OQ", None)
            .unwrap();
        assert!(vc.sign_passkey_assertion_for_session(&f559_item.id, &f559_pk.credential_id, "f559.example", "f559.example", &cdh, Some(ep27)).is_ok());
        vc.archive_item(&f559_item.id).unwrap();
        assert_eq!(
            vc.sign_passkey_assertion_for_session(&f559_item.id, &f559_pk.credential_id, "f559.example", "f559.example", &cdh, Some(ep27)).unwrap_err(),
            "item_not_found"
        );
        vc.unarchive_item(&f559_item.id).unwrap();
        vc.remove_passkey(&f559_item.id, Some("f559.example"), &f559_pk.credential_id).unwrap();
        assert_eq!(
            vc.sign_passkey_assertion_for_session(&f559_item.id, &f559_pk.credential_id, "f559.example", "f559.example", &cdh, Some(ep27)).unwrap_err(),
            "passkey_not_found"
        );

        // (8) `R31` (`F564`): Importing Alice (with a passkey named for Bob) into clean vault
        //     `r8_a.vault_id` writes to that vault alone: Bob's Login inside conflicted 2-head
        //     `VaultHead30` is not touched, so nothing of the file depends on the conflicted vault
        //     and the file, stored whole, is shredded!
        let bob_in_conflicted_v30 = vc
            .save_item(SaveItemInput {
                existing_id: None,
                vault_id: Some(v30.id.clone()),
                item_kind: VaultItemKind::Login,
                title: "Bob In Conflicted Vault 31".to_string(),
                domain: "cross31.example".to_string(),
                domains: Some(vec!["cross31.example".to_string()]),
                username: "bob31".to_string(),
                password: "BobPw31!".to_string(),
                totp_secret: String::new(),
                notes: String::new(),
                dev_meta: DevCredentialMeta::default(),
                sections: Some(vec![]),
            })
            .unwrap();
        let bob31_pk = keyfold_crypto::create_passkey_credential("cross31.example", true).unwrap();
        let bob31_cid = keyfold_migration::base64url_encode(&bob31_pk.credential_id);
        let bob31_key = keyfold_migration::base64url_encode(bob31_pk.private_key_pkcs8.as_der());
        let cross31_path = dir.path().join("cross31_detached_conflicted_vault.cxf");
        let cross31_cxf = format!(
            r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"com.test","exporterDisplayName":"Test","timestamp":1765945001,"accounts":[{{"id":"a31","collections":[],"items":[{{"id":"i31","title":"Alice Clean Vault 31","scope":{{"urls":["https://cross31.example"]}},"credentials":[{{"type":"basic-auth","username":"alice31","password":"AlicePw31!"}},{{"type":"passkey","credentialId":"{bob31_cid}","rpId":"cross31.example","username":"bob31","userHandle":"Ym9iMzE","key":"{bob31_key}"}}]}}]}}]}}"#
        );
        std::fs::write(&cross31_path, &cross31_cxf).unwrap();
        let (bytes_cross31, sha_cross31, id_cross31) = keyfold_windows::migration_bridge::read_bounded_verified_migration_file(
            &cross31_path,
            keyfold_windows::migration_bridge::MAX_MIGRATION_FILE_BYTES,
        )
        .unwrap();
        let (_, seq_cross31) = vc.begin_migration_preview_request(Some(ep27)).unwrap();
        let prev_cross31 = keyfold_windows::migration_bridge::preview_from_bytes_with_request(
            &vc, "cxf", "cross31_detached_conflicted_vault.cxf", &bytes_cross31, Some(ep27), Some(seq_cross31),
            Some(cross31_path.to_string_lossy().into_owned()), Some(sha_cross31), id_cross31,
        ).unwrap();
        let rep_cross31 = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev_cross31["previewId"].as_str().unwrap(), Some(ep27), "skip", "single", Some(&r8_a.vault_id),
        ).unwrap();
        assert_eq!((rep_cross31.failed_count, rep_cross31.imported_count), (0, 1));
        let snap_cross31 = vc.snapshot().unwrap();
        let bob31_after = snap_cross31.items.iter().find(|i| i.id == bob_in_conflicted_v30.id).unwrap();
        assert!(bob31_after.passkeys.is_empty(), "Nothing is written into the conflicted vault (`F564`)");
        let cross31_holders = passkey_holders(&snap_cross31.items, &bob31_cid);
        assert_eq!(cross31_holders.len(), 1);
        assert_eq!(cross31_holders[0].vault_id, r8_a.vault_id);
        assert_eq!(
            (cross31_holders[0].title.as_str(), cross31_holders[0].username.as_str(), cross31_holders[0].password.as_str()),
            ("Alice Clean Vault 31", "alice31", "AlicePw31!")
        );
        assert!(rep_cross31.can_shred_source_file && cross31_path.exists());
        assert!(keyfold_windows::migration_bridge::shred_last_committed_source(&vc, Some(ep27), rep_cross31.shred_token.as_deref().unwrap_or("")).unwrap());
        assert!(!cross31_path.exists());

        // (9) `R32` (`F580`): `single` mode targeting conflicted 2-head `v30.id`: a pure Passkey
        //     item lands there as its own item (the Login of that account inside CLEAN vault
        //     `r8_a.vault_id` is not touched) and auto-shred is blocked because the selected
        //     `single_target_vault_id` (`v30.id`) is conflicted!
        let clean_target32 = vc
            .save_item(SaveItemInput {
                existing_id: None,
                vault_id: Some(r8_a.vault_id.clone()),
                item_kind: VaultItemKind::Login,
                title: "Clean Vault Owner 32".to_string(),
                domain: "single32.example".to_string(),
                domains: Some(vec!["single32.example".to_string()]),
                username: "u32".to_string(),
                password: "Pw32!".to_string(),
                totp_secret: String::new(),
                notes: String::new(),
                dev_meta: DevCredentialMeta::default(),
                sections: Some(vec![]),
            })
            .unwrap();
        let pk32_s = keyfold_crypto::create_passkey_credential("single32.example", true).unwrap();
        let pk32_cid = keyfold_migration::base64url_encode(&pk32_s.credential_id);
        let pk32_key = keyfold_migration::base64url_encode(pk32_s.private_key_pkcs8.as_der());
        let single32_path = dir.path().join("single32_conflicted_target.cxf");
        let single32_cxf = format!(
            r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"com.test","exporterDisplayName":"Test","timestamp":1765946001,"accounts":[{{"id":"a32","collections":[],"items":[{{"id":"i32","title":"Pure PK 32","scope":{{"urls":["https://single32.example"]}},"credentials":[{{"type":"passkey","credentialId":"{pk32_cid}","rpId":"single32.example","username":"u32","userHandle":"dTMy","key":"{pk32_key}"}}]}}]}}]}}"#
        );
        std::fs::write(&single32_path, &single32_cxf).unwrap();
        let sha_single32 = keyfold_crypto::sha256_bytes(single32_cxf.as_bytes());
        let prev_single32 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc, "cxf", "single32_conflicted_target.cxf", single32_cxf.as_bytes(), Some(ep27),
            Some(single32_path.to_string_lossy().into_owned()), Some(sha_single32),
        ).unwrap();
        let rep_single32 = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev_single32["previewId"].as_str().unwrap(), Some(ep27), "skip", "single", Some(&v30.id),
        ).unwrap();
        assert_eq!(rep_single32.failed_count, 0);
        let snap_single32 = vc.snapshot().unwrap();
        assert!(snap_single32.items.iter().find(|i| i.id == clean_target32.id).unwrap().passkeys.is_empty());
        let single32_holders = passkey_holders(&snap_single32.items, &pk32_cid);
        assert_eq!(single32_holders.len(), 1);
        assert_eq!(single32_holders[0].vault_id, v30.id);
        assert!(single32_path.exists());
        let _ = std::fs::remove_file(&single32_path);

        // (10) `R33` (`F596`): `single` mode targeting an explicitly specified vault ID that no
        //      longer exists (e.g. deleted by sync right before commit) MUST NOT fall back to
        //      verifying the default vault and shred the source file!
        let deleted_target33_path = dir.path().join("deleted_target33.cxf");
        let deleted_target33_cxf = r#"{"version":{"major":1,"minor":0},"exporterRpId":"com.test","exporterDisplayName":"Test","timestamp":1765947001,"accounts":[{"id":"a33","collections":[],"items":[{"id":"i33","title":"DeletedTarget33","scope":{"urls":["https://deltarget33.example"]},"credentials":[{"type":"basic-auth","username":"u33","password":"Pw33!"}]}]}]}"#;
        std::fs::write(&deleted_target33_path, deleted_target33_cxf).unwrap();
        let sha_del33 = keyfold_crypto::sha256_bytes(deleted_target33_cxf.as_bytes());
        let prev_del33 = keyfold_windows::migration_bridge::preview_from_bytes_with_session(
            &vc, "cxf", "deleted_target33.cxf", deleted_target33_cxf.as_bytes(), Some(ep27),
            Some(deleted_target33_path.to_string_lossy().into_owned()), Some(sha_del33),
        ).unwrap();
        let rep_del33 = keyfold_windows::migration_bridge::commit_stored_preview(
            &vc, prev_del33["previewId"].as_str().unwrap(), Some(ep27), "skip", "single", Some("00000000-0000-0000-0000-00000000dead"),
        ).unwrap();
        assert_eq!(rep_del33.failed_count, 0);
        assert!(deleted_target33_path.exists());
        let _ = std::fs::remove_file(&deleted_target33_path);
    }

    // 13. Remove passkey scoped cleanly by (rpId, credentialId)
    let after = vc.remove_passkey(&item.id, Some(&pk.rp_id), &pk.credential_id).unwrap();
    assert!(after.passkeys.is_empty());
}

// MARK: - An import has the vault to itself

const EXCLUSIVE_IMPORT_PW: &str = "import-exclusive-2026!";

fn exclusive_import_login(existing_id: Option<String>, title: &str, host: &str, password: &str) -> SaveItemInput {
    SaveItemInput {
        vault_id: None,
        existing_id,
        item_kind: VaultItemKind::Login,
        title: title.into(),
        domain: host.into(),
        domains: None,
        username: format!("{}@example.com", title.to_ascii_lowercase()),
        password: password.into(),
        totp_secret: String::new(),
        notes: String::new(),
        dev_meta: DevCredentialMeta::default(),
        sections: None,
    }
}

/// A CXF export with one login per `(collection, name)` pair, in that order. An empty
/// collection name leaves the login outside every collection.
fn exclusive_import_cxf(entries: &[(&str, &str)]) -> String {
    let mut collections: Vec<(String, Vec<Value>)> = Vec::new();
    let mut items = Vec::new();
    for (idx, (collection, name)) in entries.iter().enumerate() {
        let id = format!("item-{idx}");
        items.push(json!({
            "id": id,
            "title": name,
            "scope": { "urls": [format!("https://{}.example", name.to_ascii_lowercase())] },
            "credentials": [{ "type": "basic-auth", "username": format!("{name}-user"), "password": format!("{name}-pw") }],
        }));
        if collection.is_empty() {
            continue;
        }
        match collections.iter_mut().find(|(title, _)| title == collection) {
            Some((_, members)) => members.push(json!({ "item": id })),
            None => collections.push((collection.to_string(), vec![json!({ "item": id })])),
        }
    }
    let collections: Vec<Value> = collections
        .into_iter()
        .enumerate()
        .map(|(idx, (title, members))| json!({ "id": format!("col-{idx}"), "title": title, "items": members }))
        .collect();
    json!({
        "version": { "major": 1, "minor": 0 },
        "exporterRpId": "com.test",
        "exporterDisplayName": "Test",
        "timestamp": 1_765_950_000,
        "accounts": [{ "id": "acct", "collections": collections, "items": items }],
    })
    .to_string()
}

/// Stores a preview of `entries` and returns its id and session epoch.
fn exclusive_import_preview(vc: &VaultController, entries: &[(&str, &str)]) -> (String, u64) {
    let cxf = exclusive_import_cxf(entries);
    let preview =
        keyfold_windows::migration_bridge::preview_from_bytes(vc, "cxf", "import.cxf", cxf.as_bytes()).unwrap();
    assert_eq!(preview["items"].as_array().unwrap().len(), entries.len());
    (
        preview["previewId"].as_str().unwrap().to_string(),
        preview["sessionEpoch"].as_u64().unwrap(),
    )
}

#[test]
fn mixed_cxf_login_keeps_its_metadata_when_saved_and_reimported() {
    use keyfold_windows::migration_bridge::{commit_stored_preview, preview_from_bytes};

    let dir = TempVaultDir::new("kf-win-mixed-login");
    let vc = VaultController::open(dir.path().to_path_buf(), None, None).unwrap();
    vc.create_identity("Import", IdentityGlyph::User, EXCLUSIVE_IMPORT_PW).unwrap();
    let mut cxf: Value = serde_json::from_str(&exclusive_import_cxf(&[("", "Example"), ("", "Example")])).unwrap();
    for item in cxf["accounts"][0]["items"].as_array_mut().unwrap() {
        item["credentials"].as_array_mut().unwrap().push(json!({
            "type": "api-key", "provider": "Fixture", "key": "example-api"
        }));
    }
    let file = cxf.to_string();
    for (added, skipped) in [(1, 1), (0, 2)] {
        let preview = preview_from_bytes(&vc, "cxf", "mixed.cxf", file.as_bytes()).unwrap();
        assert_eq!(preview["summary"]["duplicateCount"], skipped);
        let report = commit_stored_preview(
            &vc, preview["previewId"].as_str().unwrap(), preview["sessionEpoch"].as_u64(), "skip", "preserve", None,
        ).unwrap();
        assert_eq!((report.imported_count, report.skipped_count, report.failed_count), (added, skipped, 0));
        let items = vc.snapshot().unwrap().items;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].item_kind, VaultItemKind::Login);
        assert_eq!(items[0].dev_meta.provider, "Fixture");
    }
    let saved = vc.snapshot().unwrap().items.remove(0);
    let mut edit = exclusive_import_login(Some(saved.id), "Renamed", "example.example", "changed");
    edit.sections = Some(saved.sections);
    assert_eq!(vc.save_item(edit).unwrap().dev_meta.provider, "Fixture");
}

#[test]
fn changing_import_target_rechecks_duplicates_without_consuming_the_preview() {
    use keyfold_windows::migration_bridge::{commit_stored_preview, duplicate_flags_for_target, preview_from_bytes};
    let dir = TempVaultDir::new("kf-win-import-target");
    let vc = VaultController::open(dir.path().to_path_buf(), None, None).unwrap();
    vc.create_identity("Import", IdentityGlyph::User, "win-master-pw-1!").unwrap();
    let home = vc.snapshot().unwrap().default_vault_id.unwrap();
    let work = vc.create_vault("Work", VaultIcon::Work, VaultColor::Indigo, "", false).unwrap();
    let entries = [("Work", "Example")];
    let (id, epoch) = exclusive_import_preview(&vc, &entries);
    assert_eq!(commit_stored_preview(&vc, &id, Some(epoch), "skip", "single", Some(&home)).unwrap().imported_count, 1);

    let cxf = exclusive_import_cxf(&entries);
    let preview = preview_from_bytes(&vc, "cxf", "test.cxf", cxf.as_bytes()).unwrap();
    let id = preview["previewId"].as_str().unwrap();
    assert_eq!(preview["summary"]["duplicateCount"], 0);
    assert_eq!(duplicate_flags_for_target(&vc, id, epoch, Some(&home)).unwrap(), [true]);
    assert_eq!(duplicate_flags_for_target(&vc, id, epoch, Some(&work.id)).unwrap(), [false]);
    let snapshot = vc.snapshot().unwrap();
    assert_eq!(preview["contentGeneration"], snapshot.content_generation);
    // A second window changes the destination while the first preview remains open.
    let item_id = &snapshot.items[0].id;
    vc.move_item(item_id, &work.id).unwrap();
    let refreshed = vc.snapshot().unwrap();
    assert_ne!(snapshot.content_generation, refreshed.content_generation);
    assert_eq!(vc.browser_connection_status().unwrap()["contentGeneration"], refreshed.content_generation);
    assert_eq!(json!(refreshed.redacted_for_ui())["contentGeneration"], refreshed.content_generation);
    assert_eq!(duplicate_flags_for_target(&vc, id, epoch, None).unwrap(), [true]);
    assert_eq!(duplicate_flags_for_target(&vc, id, epoch, Some(&home)).unwrap(), [false]);
    vc.move_item(item_id, &home).unwrap();
    assert_eq!(duplicate_flags_for_target(&vc, id, epoch, None).unwrap(), [false]);
    assert!(duplicate_flags_for_target(&vc, id, epoch + 1, Some(&home)).is_err());
    assert_eq!(commit_stored_preview(&vc, id, Some(epoch), "skip", "preserve", None).unwrap().imported_count, 1);
    assert!(duplicate_flags_for_target(&vc, id, epoch, Some(&home)).is_err());
}

/// The stored items that hold the passkey with this credential id.
fn passkey_holders<'a>(
    items: &'a [keyfold_windows::models::LoginItem],
    credential_id: &str,
) -> Vec<&'a keyfold_windows::models::LoginItem> {
    items.iter().filter(|i| i.passkeys.iter().any(|p| p.credential_id == credential_id)).collect()
}

fn sorted_titles(items: &[keyfold_windows::models::LoginItem]) -> Vec<String> {
    let mut titles: Vec<String> = items.iter().map(|i| i.title.clone()).collect();
    titles.sort();
    titles
}

/// Runs `f` on a thread of its own. The thread that ran an import is the one thread its
/// claim never excluded, so a write from it says nothing about the claim being released.
fn on_another_thread<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|s| s.spawn(f).join().unwrap())
}

/// Two devices of one identity, paired over the LAN and in sync, holding one record.
struct PairedDevices {
    dir_a: TempVaultDir,
    dir_b: TempVaultDir,
    dev_a: std::sync::Arc<VaultController>,
    dev_b: std::sync::Arc<VaultController>,
    port_a: u16,
    port_b: u16,
    space_id: String,
}

impl PairedDevices {
    fn new(prefix: &str) -> Self {
        let dir_a = TempVaultDir::new(&format!("{prefix}-a"));
        let dir_b = TempVaultDir::new(&format!("{prefix}-b"));
        let dev_a = VaultController::open(dir_a.path().to_path_buf(), Some("Importing PC".into()), None).unwrap();
        let dev_b = VaultController::open(dir_b.path().to_path_buf(), Some("Paired Mac".into()), None).unwrap();
        let receipt = dev_a.create_identity("个人", IdentityGlyph::User, EXCLUSIVE_IMPORT_PW).unwrap();
        dev_a.save_item(exclusive_import_login(None, "Shared", "shared.example", "pw")).unwrap();

        let (port_b, _offer, _fingerprint, code_b) = dev_b.start_receiving_pairing(0).unwrap();
        let (offer, _) = dev_a.fetch_peer_pairing_offer("127.0.0.1", port_b).unwrap();
        dev_a.complete_xwing_pairing_as_sender(&offer, &code_b, "127.0.0.1", port_b).unwrap();
        dev_b.unlock_selected_identity(None, EXCLUSIVE_IMPORT_PW).unwrap();
        let port_a = dev_a.start_lan_server(0).unwrap();
        dev_b.sync_with_lan_peer("127.0.0.1", port_a, None).unwrap();
        assert_eq!(sorted_titles(&dev_b.snapshot().unwrap().items), ["Shared"]);
        Self { dir_a, dir_b, dev_a, dev_b, port_a, port_b, space_id: receipt.profile.space_id() }
    }

    /// Where `dir` keeps the sealed object `object_id_hex` of the shared identity.
    fn object_path(&self, dir: &TempVaultDir, object_id_hex: &str) -> PathBuf {
        dir.path().join("spaces").join(&self.space_id).join("objects").join(format!("{object_id_hex}.kfobj"))
    }

    fn stop(&self) {
        self.dev_a.stop_lan_server();
        self.dev_b.stop_lan_server();
    }
}

#[test]
fn test_import_refuses_every_other_writer_until_it_ends() {
    use keyfold_windows::migration_bridge as mig;
    use keyfold_windows::vault::IMPORT_BUSY;

    let dir = TempVaultDir::new("kf-win-import-exclusive");
    let vc = VaultController::open(dir.path().to_path_buf(), Some("Import Desk".into()), None).unwrap();
    vc.create_identity("导入独占", IdentityGlyph::User, EXCLUSIVE_IMPORT_PW).unwrap();
    let side = vc.create_vault("Side", VaultIcon::Folder, VaultColor::Indigo, "", false).unwrap();
    let kept = vc.save_item(exclusive_import_login(None, "Kept", "kept.example", "kept-pw")).unwrap();
    let shelf = vc.save_item(exclusive_import_login(None, "Shelf", "shelf.example", "pw")).unwrap();
    vc.archive_item(&shelf.id).unwrap();
    let trash = vc.save_item(exclusive_import_login(None, "Trash", "trash.example", "pw")).unwrap();
    vc.delete_item(&trash.id).unwrap();
    let (pk_item, pk, _) = vc
        .register_passkey("pk.example", "pk.example", "PK", "pk-user", "PK User", "cGstdXNlcg", None)
        .unwrap();

    // The desktop UI talks to the same vault over HTTP, from threads of its own.
    let srv = start_desktop_ui_server(vc.clone()).unwrap();
    let boot_path = srv.bootstrap_url.split_once(&format!("127.0.0.1:{}", srv.port)).unwrap().1;
    let boot = http_request(srv.port, "GET", boot_path, None, &[], None);
    let cookie = boot.headers.get("set-cookie").unwrap().split(';').next().unwrap().to_string();
    let auth = [("Cookie", cookie.as_str()), ("X-Keyfold-CSRF", srv.csrf_token.as_str())];
    for locale in ["zh-Hans", "zh-Hant", "en", "ja", "ru"] {
        let served = http_request(srv.port, "GET", &format!("/locales/{locale}.json"), None, &auth, None);
        assert!(served.body.contains("\"migrate.busy\""), "{locale} lacks the text the UI shows for a busy vault");
    }

    let before = vc.snapshot().unwrap();
    let check_overlay = |importing: bool, generation: u64| {
        for path in ["/api/state", "/api/chrome/connections"] {
            let reply = http_request(srv.port, "GET", path, None, &auth, None);
            assert_eq!(reply.status, 200);
            let body: Value = serde_json::from_str(&reply.body).unwrap();
            assert_eq!(body["data"]["isImportInProgress"], importing, "{path}");
            assert_eq!(body["data"]["importGeneration"], generation, "{path}");
            assert_eq!(body["data"]["sessionEpoch"], before.session_epoch, "{path}");
        }
    };
    check_overlay(false, before.import_generation);
    let first = exclusive_import_preview(&vc, &[("", "One"), ("", "Two"), ("", "Three")]);
    let second = exclusive_import_preview(&vc, &[("", "Later")]);
    let mut checkpoints = Vec::new();

    let report = mig::commit_stored_preview_with_hook(
        &vc,
        &first.0,
        Some(first.1),
        "skip",
        "single",
        None,
        &mut |done| {
            checkpoints.push(done);
            if done != 1 {
                return;
            }
            check_overlay(true, before.import_generation + 1);
            // One of the three items is stored. Everything below comes from other threads.
            std::thread::scope(|s| {
                s.spawn(|| {
                    let writes: Vec<(&str, Result<(), String>)> = vec![
                        ("save a new item", vc.save_item(exclusive_import_login(None, "Intruder", "intruder.example", "x")).map(drop)),
                        ("edit an item", vc.save_item(exclusive_import_login(Some(kept.id.clone()), "Kept", "kept.example", "changed")).map(drop)),
                        ("delete an item", vc.delete_item(&kept.id)),
                        ("archive an item", vc.archive_item(&kept.id).map(drop)),
                        ("unarchive an item", vc.unarchive_item(&shelf.id).map(drop)),
                        ("restore a deleted item", vc.restore_deleted_item(&trash.id).map(drop)),
                        ("delete an item for good", vc.permanently_delete_item(&trash.id)),
                        ("empty the trash", vc.empty_recently_deleted().map(drop)),
                        ("purge expired items", vc.purge_expired_deleted_items_at(u64::MAX / 2).map(drop)),
                        ("favorite", vc.toggle_platform_favorite(&kept.group_key()).map(drop)),
                        ("move an item", vc.move_item(&kept.id, &side.id).map(drop)),
                        ("create a vault", vc.create_vault("Other", VaultIcon::Work, VaultColor::Indigo, "", false).map(drop)),
                        ("rename a vault", vc.update_vault(&side.id, "Renamed", side.icon, side.color, "", None).map(drop)),
                        ("set the default vault", vc.update_vault(&side.id, "Side", side.icon, side.color, "", Some(true)).map(drop)),
                        ("delete a vault", vc.delete_vault(&side.id, VaultDeleteStrategy::DeleteItems)),
                        ("register a passkey", vc.register_passkey("new-pk.example", "new-pk.example", "New", "u", "U", "dQ", None).map(drop)),
                        ("remove a passkey", vc.remove_passkey(&pk_item.id, Some("pk.example"), &pk.credential_id).map(drop)),
                        ("save the emergency kit", vc.save_emergency_kit_to_default_vault(None, None, None, None, None, None).map(drop)),
                        ("conflict demo", vc.trigger_concurrent_conflict_demo()),
                        ("a second import", mig::commit_migrated_items(&vc, Vec::new(), "skip", "single", None).map(drop)),
                        ("a second previewed import", mig::commit_stored_preview(&vc, &second.0, Some(second.1), "skip", "single", None).map(drop)),
                    ];
                    for (what, res) in writes {
                        assert_eq!(res.err().as_deref(), Some(IMPORT_BUSY), "{what} MUST be refused while an import runs");
                    }

                    // Reads go on, and see what the import has stored so far.
                    let mid = vc.snapshot().unwrap();
                    assert_eq!(mid.items.len(), before.items.len() + 1);
                    assert_eq!(vc.accounts_for_domain("kept.example").len(), 1);
                    assert_eq!(vc.matching_passkeys("pk.example", &[]).unwrap().len(), 1);
                    vc.sign_passkey_assertion(&pk_item.id, &pk.credential_id, "pk.example", "pk.example", &[7u8; 32])
                        .unwrap();
                    assert!(vc.export_vault_as_cxf().is_ok());
                });
            });

            // The UI server answers on its own thread: same refusal, plus the locale key.
            let payload = serde_json::to_string(&exclusive_import_login(None, "FromUi", "from-ui.example", "x")).unwrap();
            let refused = http_request(srv.port, "POST", "/api/items/save", None, &auth, Some(&payload));
            assert_eq!(refused.status, 400);
            let body: Value = serde_json::from_str(&refused.body).unwrap();
            assert_eq!(body["ok"], false);
            assert_eq!(body["error"], IMPORT_BUSY);
            assert_eq!(body["errorKey"], "migrate.busy");
            let state = http_request(srv.port, "GET", "/api/state", None, &auth, None);
            assert_eq!(state.status, 200);
        },
    )
    .unwrap();
    check_overlay(false, before.import_generation + 1);
    assert_eq!(checkpoints, [0, 1, 2], "the hook MUST run once before each incoming item");
    assert_eq!((report.imported_count, report.failed_count), (3, 0));
    assert!(report.aborted.is_none());

    // The vault holds what it held before plus exactly what the import wrote.
    let after = vc.snapshot().unwrap();
    let mut expected = sorted_titles(&before.items);
    expected.extend(["One", "Two", "Three"].map(String::from));
    expected.sort();
    assert_eq!(sorted_titles(&after.items), expected);
    let vaults = |s: &keyfold_windows::vault::VaultSnapshot| -> Vec<(String, String, bool)> {
        s.vaults.iter().map(|v| (v.id.clone(), v.name.clone(), v.is_default)).collect()
    };
    assert_eq!(vaults(&after), vaults(&before));
    assert_eq!(sorted_titles(&after.archived_items), ["Shelf"]);
    assert_eq!(sorted_titles(&after.deleted_items), ["Trash"]);
    let kept_after = after.items.iter().find(|i| i.id == kept.id).unwrap();
    assert_eq!(kept_after.revision_id_base64, kept.revision_id_base64);
    assert_eq!(kept_after.password, "kept-pw");
    assert_eq!(after.items.iter().find(|i| i.id == pk_item.id).unwrap().passkeys.len(), 1);

    // The import over, the same writers are served again, and the preview that was refused
    // as busy was not used up by the attempt.
    let edited =
        on_another_thread(|| vc.save_item(exclusive_import_login(Some(kept.id.clone()), "Kept", "kept.example", "changed")))
            .unwrap();
    assert_eq!(edited.password, "changed");
    let later = mig::commit_stored_preview(&vc, &second.0, Some(second.1), "skip", "single", None).unwrap();
    assert_eq!(later.imported_count, 1);
    let saved = http_request(
        srv.port,
        "POST",
        "/api/items/save",
        None,
        &auth,
        Some(&serde_json::to_string(&exclusive_import_login(None, "FromUi", "from-ui.example", "x")).unwrap()),
    );
    assert_eq!(saved.status, 200);

    srv.stop();
}

#[test]
fn test_sync_arriving_during_an_import_runs_once_it_has_ended() {
    use keyfold_windows::migration_bridge as mig;

    let pair = PairedDevices::new("kf-win-import-sync");
    let (dev_a, dev_b, port_a, port_b) = (&pair.dev_a, &pair.dev_b, pair.port_a, pair.port_b);

    // The peer now holds a record the importing device has not seen.
    let from_peer = dev_b.save_item(exclusive_import_login(None, "FromPeer", "peer.example", "peer-pw")).unwrap();
    let from_peer_on_a = pair.object_path(&pair.dir_a, &from_peer.object_id_hex);
    let has_from_peer = |vc: &VaultController| vc.snapshot().unwrap().items.iter().any(|i| i.title == "FromPeer");

    let preview = exclusive_import_preview(dev_a, &[("", "One"), ("", "Two"), ("", "Three")]);
    let mut pull: Option<std::thread::JoinHandle<_>> = None;
    let report = mig::commit_stored_preview_with_hook(
        dev_a,
        &preview.0,
        Some(preview.1),
        "skip",
        "single",
        None,
        &mut |done| match done {
            1 => {
                // The peer pushes: this device's LAN server turns the object away, and the
                // peer keeps it for its next run.
                assert!(dev_b.sync_with_lan_peer("127.0.0.1", port_a, None).is_err());
                assert!(!from_peer_on_a.exists(), "a pushed object MUST NOT be stored during an import");

                // This device pulls: the run is held back until the import has ended.
                let (started_tx, started_rx) = std::sync::mpsc::channel();
                let puller = dev_a.clone();
                pull = Some(std::thread::spawn(move || {
                    started_tx.send(()).unwrap();
                    puller.sync_with_lan_peer("127.0.0.1", port_b, None)
                }));
                started_rx.recv().unwrap();
                std::thread::sleep(Duration::from_millis(300));
            }
            2 => {
                assert!(!pull.as_ref().unwrap().is_finished(), "a sync run MUST wait for the import to end");
                assert!(!from_peer_on_a.exists(), "a sync run MUST NOT store objects during an import");
                assert!(!has_from_peer(dev_a), "remote changes MUST NOT reach memory during an import");
                assert_eq!(dev_a.snapshot().unwrap().items.len(), 3); // Shared + the two stored so far
            }
            _ => {}
        },
    )
    .unwrap();
    assert_eq!((report.imported_count, report.failed_count), (3, 0));

    // The postponed run goes through on its own and brings the peer's record in.
    let pull = pull.unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !pull.is_finished() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(pull.is_finished(), "the postponed sync run MUST start once the import has ended");
    let pulled = pull.join().unwrap().unwrap();
    assert_eq!(pulled.downloaded_count, 1);
    assert!(from_peer_on_a.exists());
    assert_eq!(sorted_titles(&dev_a.snapshot().unwrap().items), ["FromPeer", "One", "Shared", "Three", "Two"]);
    // And the peer's next run is accepted again: both sides end up with everything.
    dev_b.sync_with_lan_peer("127.0.0.1", port_a, None).unwrap();
    assert_eq!(sorted_titles(&dev_b.snapshot().unwrap().items), ["FromPeer", "One", "Shared", "Three", "Two"]);

    pair.stop();
}

#[test]
fn test_sync_held_back_by_an_import_is_dropped_when_the_session_changes() {
    use keyfold_windows::migration_bridge as mig;

    let pair = PairedDevices::new("kf-win-import-sync-session");
    let (dev_a, port_b) = (&pair.dev_a, pair.port_b);

    // A sync run is prepared for the session that is unlocked now and then held back by the
    // import. The session ends and another begins while it waits: the run was set up with the
    // old session's peer and must not go ahead with the keys of the new one.
    let preview = exclusive_import_preview(dev_a, &[("", "One"), ("", "Two")]);
    let mut pull: Option<std::thread::JoinHandle<_>> = None;
    let cut_short = mig::commit_stored_preview_with_hook(
        dev_a,
        &preview.0,
        Some(preview.1),
        "skip",
        "single",
        None,
        &mut |done| {
            if done == 1 {
                let (started_tx, started_rx) = std::sync::mpsc::channel();
                let puller = dev_a.clone();
                pull = Some(std::thread::spawn(move || {
                    started_tx.send(()).unwrap();
                    puller.sync_with_lan_peer("127.0.0.1", port_b, None)
                }));
                started_rx.recv().unwrap();
                std::thread::sleep(Duration::from_millis(300));
                assert!(!pull.as_ref().unwrap().is_finished(), "the sync run MUST be waiting for the import");
                std::thread::scope(|s| {
                    s.spawn(|| {
                        dev_a.lock_current_session();
                        dev_a.unlock_selected_identity(None, EXCLUSIVE_IMPORT_PW).unwrap();
                    });
                });
            }
        },
    );
    assert!(cut_short.is_err());

    // Whether the waiting run wakes while the vault is locked or after it is unlocked again
    // depends on timing; it must be refused either way. (This test passed before the session
    // check in `wait_out_import` existed whenever the run woke during the locked moment, so it
    // states the required outcome without pinning down that one interleaving.)
    let held_back = pull.unwrap().join().unwrap();
    assert!(held_back.is_err(), "a sync run prepared for an earlier session MUST NOT run in a later one");
    // A run started in the new session works as usual.
    dev_a.sync_with_lan_peer("127.0.0.1", port_b, None).unwrap();

    pair.stop();
}

#[test]
fn test_import_asked_for_during_a_sync_run_starts_after_it() {
    use keyfold_windows::migration_bridge as mig;
    use keyfold_windows::vault::IMPORT_BUSY;
    use std::sync::mpsc;

    /// A sync source offering one object, whose download stalls until it is released.
    struct StallingHub {
        object_id: String,
        object_file: PathBuf,
        fetching: Mutex<mpsc::Sender<()>>,
        release: Mutex<mpsc::Receiver<()>>,
    }
    impl CiphertextTransport for StallingHub {
        fn list(&self, _after: Option<&str>) -> Result<ObjectPage, String> {
            Ok(ObjectPage { ids: vec![self.object_id.clone()], next: None })
        }
        fn put(&self, _obj: &VerifiedSealedObject) -> Result<(), String> {
            Ok(())
        }
        fn fetch(&self, _id: &str, _limit: usize) -> Result<Vec<u8>, String> {
            self.fetching.lock().unwrap().send(()).map_err(|e| e.to_string())?;
            self.release.lock().unwrap().recv().map_err(|e| e.to_string())?;
            fs::read(&self.object_file).map_err(|e| e.to_string())
        }
    }

    let pair = PairedDevices::new("kf-win-sync-then-import");
    let dev_a = &pair.dev_a;
    let from_peer = pair.dev_b.save_item(exclusive_import_login(None, "FromPeer", "peer.example", "peer-pw")).unwrap();
    let (fetching_tx, fetching_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let hub = StallingHub {
        object_id: from_peer.object_id_hex.clone(),
        object_file: pair.object_path(&pair.dir_b, &from_peer.object_id_hex),
        fetching: Mutex::new(fetching_tx),
        release: Mutex::new(release_rx),
    };
    let preview = exclusive_import_preview(dev_a, &[("", "One"), ("", "Two")]);
    let has_from_peer = || dev_a.snapshot().unwrap().items.iter().any(|i| i.title == "FromPeer");
    let (first_item_tx, first_item_rx) = mpsc::channel();

    let (started_early, refused_meanwhile, saw_peer_record_first, pulled, report) = std::thread::scope(|s| {
        let sync = s.spawn(|| {
            dev_a.sync_with_transport::<_, fn(&[String], &str) -> Result<keyfold_windows::sync::CheckpointOutcome, String>>(
                &hub,
                SyncChannelKind::SynologyHub,
                None,
                None,
                None,
            )
        });
        // The run is under way and has stored nothing yet.
        fetching_rx.recv().unwrap();
        let import = s.spawn(|| {
            mig::commit_stored_preview_with_hook(dev_a, &preview.0, Some(preview.1), "skip", "single", None, &mut |done| {
                if done == 0 {
                    first_item_tx.send(has_from_peer()).unwrap();
                }
            })
        });
        let early = first_item_rx.recv_timeout(Duration::from_millis(400));
        // The import has claimed the vault all the same: other writers are refused already.
        let refused = dev_a.save_item(exclusive_import_login(None, "Intruder", "intruder.example", "x"));
        release_tx.send(()).unwrap();
        let pulled = sync.join().unwrap();
        let saw_peer_record_first = early.clone().or_else(|_| first_item_rx.recv_timeout(Duration::from_secs(20)));
        (early.is_ok(), refused, saw_peer_record_first, pulled, import.join().unwrap())
    });
    assert!(!started_early, "an import MUST NOT start while a sync run is under way");
    assert_eq!(refused_meanwhile.err().as_deref(), Some(IMPORT_BUSY));
    assert_eq!(pulled.unwrap().downloaded_count, 1);
    assert_eq!(saw_peer_record_first, Ok(true), "the import MUST start from what the sync run brought in");
    assert_eq!(report.unwrap().imported_count, 2);
    assert_eq!(sorted_titles(&dev_a.snapshot().unwrap().items), ["FromPeer", "One", "Shared", "Two"]);

    pair.stop();
}

#[test]
fn test_an_import_creates_an_independent_login_beside_another_of_the_same_account() {
    let dir = TempVaultDir::new("kf-win-import-twin");
    let vc = VaultController::open(dir.path().to_path_buf(), Some("Import Desk".into()), None).unwrap();
    vc.create_identity("同账号两条", IdentityGlyph::User, EXCLUSIVE_IMPORT_PW).unwrap();
    let epoch = vc.active_unlocked_session_epoch().unwrap();

    // One account as an import leaves it: a login with the password, and beside it a second
    // login of the same site and user name (the passkey-only one, in practice).
    let password_login = vc.save_item(exclusive_import_login(None, "Twin", "twin.example", "old-pw")).unwrap();
    let starred = vc.create_item_for_migration_session(
        exclusive_import_login(None, "Twin", "twin.example", ""),
        None,
        Some(epoch),
        true,
        true,
    )
    .unwrap();
    assert!(starred.is_favorite);

    let fresh = vc.create_item_for_migration_session(
        exclusive_import_login(None, "Twin", "twin.example", "new-pw"), None, Some(epoch), true, false,
    ).unwrap();
    assert_ne!(fresh.id, password_login.id);
    assert!(!fresh.is_favorite);
    assert!(vc.save_item(exclusive_import_login(None, "Twin", "twin.example", "manual")).is_err());
    let snapshot = vc.snapshot().unwrap();
    assert_eq!(snapshot.items.len(), 3);
    assert_eq!(snapshot.items.iter().find(|i| i.id == password_login.id).unwrap().password, "old-pw");
}

#[test]
fn test_import_does_not_store_a_passkey_the_archive_or_the_trash_holds_under_another_key() {
    use keyfold_windows::migration_bridge as mig;

    let dir = TempVaultDir::new("kf-win-import-set-aside");
    let vc = VaultController::open(dir.path().to_path_buf(), Some("Import Desk".into()), None).unwrap();
    vc.create_identity("搁置的通行密钥", IdentityGlyph::User, EXCLUSIVE_IMPORT_PW).unwrap();
    let epoch = vc.active_unlocked_session_epoch().unwrap();

    let holder = vc.save_item(exclusive_import_login(None, "Holder", "aside.example", "holder-pw")).unwrap();
    let (_, held, _) = vc
        .register_passkey("aside.example", "aside.example", "Aside", "holder", "Holder", "aG9sZGVy", Some(&holder.id))
        .unwrap();
    // A second, valid private key: the one a source file brings for the same credential id.
    let donor = vc.save_item(exclusive_import_login(None, "Donor", "donor.example", "donor-pw")).unwrap();
    let (_, other, _) = vc
        .register_passkey("donor.example", "donor.example", "Donor", "donor", "Donor", "ZG9ub3I", Some(&donor.id))
        .unwrap();
    assert_ne!(held.private_key_pkcs8, other.private_key_pkcs8);

    let incoming = |id: &str| json!({
        "id": id, "title": "Incoming",
        "scope": { "urls": ["https://aside.example"] },
        "credentials": [{
            "type": "passkey", "credentialId": held.credential_id, "rpId": "aside.example",
            "username": "holder", "userHandle": "aG9sZGVy", "key": other.private_key_pkcs8,
        }],
    });
    let cxf = json!({
        "version": { "major": 1, "minor": 0 },
        "exporterRpId": "com.test", "exporterDisplayName": "Test", "timestamp": 1_765_960_000,
        "accounts": [{ "id": "acct", "collections": [], "items": [incoming("first"), incoming("second")] }],
    }).to_string();
    let home = vc.snapshot().unwrap().default_vault_id.unwrap();
    let import = |second_is_duplicate: bool| {
        let preview = mig::preview_from_bytes(&vc, "cxf", "import.cxf", cxf.as_bytes()).unwrap();
        let id = preview["previewId"].as_str().unwrap();
        assert_eq!(preview["summary"]["duplicateCount"], usize::from(second_is_duplicate));
        let flags = mig::duplicate_flags_for_target(&vc, id, epoch, Some(&home)).unwrap();
        assert_eq!(flags, [false, second_is_duplicate]);
        mig::commit_stored_preview(&vc, id, Some(epoch), "keep_both", "single", None).unwrap()
    };
    let refused = |report: &mig::MigrationCommitReport| {
        report.imported_count == 0
            && report.failed_count == 2
            && report.errors.iter().any(|e| e.contains("merge.passkey_conflict"))
    };
    let holders = |vc: &VaultController| passkey_holders(&vc.snapshot().unwrap().items, &held.credential_id).len();

    // Archived: the passkey is no longer among the active items, and is still held.
    vc.archive_item(&holder.id).unwrap();
    assert_eq!(vc.set_aside_passkeys_for_session(epoch).unwrap().len(), 1);
    assert!(refused(&import(false)), "an archived passkey MUST still count");
    assert_eq!(holders(&vc), 0);

    // In the trash, from where it can be restored: the same.
    vc.unarchive_item(&holder.id).unwrap();
    assert!(vc.set_aside_passkeys_for_session(epoch).unwrap().is_empty());
    vc.delete_item(&holder.id).unwrap();
    assert_eq!(vc.set_aside_passkeys_for_session(epoch).unwrap().len(), 1);
    assert!(refused(&import(false)), "a passkey in the trash MUST still count");
    assert_eq!(holders(&vc), 0);

    // Once permanently deleted, the same two rows become eligible. "Keep both" saves both.
    vc.permanently_delete_item(&holder.id).unwrap();
    assert!(vc.set_aside_passkeys_for_session(epoch).unwrap().is_empty());
    let report = import(true);
    assert_eq!((report.imported_count, report.failed_count), (2, 0), "{:?}", report.errors);
    assert_eq!(holders(&vc), 2);
}

#[test]
fn test_import_that_stops_early_reports_what_it_stored_and_frees_the_vault() {
    use keyfold_windows::migration_bridge as mig;
    use keyfold_windows::vault::IMPORT_BUSY;

    let dir = TempVaultDir::new("kf-win-import-abort");
    let vc = VaultController::open(dir.path().to_path_buf(), Some("Import Desk".into()), None).unwrap();
    let receipt = vc.create_identity("导入中止", IdentityGlyph::User, EXCLUSIVE_IMPORT_PW).unwrap();
    let kept = vc.save_item(exclusive_import_login(None, "Kept", "kept.example", "kept-pw")).unwrap();
    let broken_object = dir
        .path()
        .join("spaces")
        .join(receipt.profile.space_id())
        .join("objects")
        .join(format!("{}.kfobj", "0".repeat(64)));

    // 1. The object store breaks after the first item: the commit cannot read the vault any
    //    more and stops. The session is still open, so the caller gets the report.
    let preview = exclusive_import_preview(&vc, &[("Alpha", "One"), ("Beta", "Two"), ("Gamma", "Three")]);
    let report = mig::commit_stored_preview_with_hook(
        &vc,
        &preview.0,
        Some(preview.1),
        "skip",
        "preserve",
        None,
        &mut |done| {
            if done == 1 {
                fs::write(&broken_object, b"not a sealed record").unwrap();
            }
        },
    )
    .unwrap();
    let reason = report.aborted.clone().expect("a commit that stopped early MUST say why");
    assert!(!reason.is_empty());
    assert_eq!(report.imported_count, 1, "what was stored before the stop MUST be reported");
    assert_eq!(report.failed_count, 2, "what was not reached MUST count as failed");
    assert!(!report.can_shred_source_file, "an aborted commit MUST NOT offer shredding");
    let as_json = serde_json::to_value(&report).unwrap();
    assert_eq!(as_json["aborted"], reason.as_str());
    assert_eq!(as_json["importedCount"], 1);

    // The vault is not left busy: with the store still broken a write fails for that reason,
    // and once it is repaired an ordinary edit goes through.
    let edit = |password: &str| {
        on_another_thread(|| vc.save_item(exclusive_import_login(Some(kept.id.clone()), "Kept", "kept.example", password)))
    };
    let while_broken = edit("edited");
    assert!(while_broken.is_err());
    assert_ne!(while_broken.err().as_deref(), Some(IMPORT_BUSY));
    fs::remove_file(&broken_object).unwrap();
    assert_eq!(edit("edited").unwrap().password, "edited");
    let snap = vc.snapshot().unwrap();
    assert_eq!(sorted_titles(&snap.items), ["Kept", "One"]);
    assert_eq!(snap.items.iter().find(|i| i.title == "One").unwrap().password, "One-pw");
    // The preview was used up by the attempt, which is why the UI is handed a report.
    assert!(mig::commit_stored_preview(&vc, &preview.0, Some(preview.1), "skip", "preserve", None).is_err());

    // 2. A commit that reports nothing but per-item results has no abort reason, in the
    //    report or in its JSON.
    let clean = exclusive_import_preview(&vc, &[("", "Four")]);
    let clean_report = mig::commit_stored_preview(&vc, &clean.0, Some(clean.1), "skip", "single", None).unwrap();
    assert!(clean_report.aborted.is_none());
    assert!(serde_json::to_value(&clean_report).unwrap().get("aborted").is_none());

    // 3. A panic in the middle of a commit releases the vault as well.
    let doomed = exclusive_import_preview(&vc, &[("", "Five"), ("", "Six")]);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        mig::commit_stored_preview_with_hook(&vc, &doomed.0, Some(doomed.1), "skip", "single", None, &mut |done| {
            if done == 1 {
                panic!("simulated failure in the middle of an import");
            }
        })
    }));
    assert!(panicked.is_err());
    assert_eq!(edit("after panic").unwrap().password, "after panic");
    assert_eq!(sorted_titles(&vc.snapshot().unwrap().items), ["Five", "Four", "Kept", "One"]);
}

#[test]
fn test_lock_and_identity_switch_still_abort_an_import() {
    use keyfold_windows::migration_bridge as mig;

    let dir = TempVaultDir::new("kf-win-import-lock");
    let vc = VaultController::open(dir.path().to_path_buf(), Some("Import Desk".into()), None).unwrap();
    let other = vc.create_identity("另一个身份", IdentityGlyph::Work, EXCLUSIVE_IMPORT_PW).unwrap();
    let main = vc.create_identity("导入锁定", IdentityGlyph::User, EXCLUSIVE_IMPORT_PW).unwrap();
    let kept = vc.save_item(exclusive_import_login(None, "Kept", "kept.example", "kept-pw")).unwrap();

    // 1. Locked from another thread after the first item: the lock does not wait, the session
    //    is gone at once, and the commit ends with an error instead of a report.
    let preview = exclusive_import_preview(&vc, &[("", "One"), ("", "Two"), ("", "Three")]);
    let locked = mig::commit_stored_preview_with_hook(
        &vc,
        &preview.0,
        Some(preview.1),
        "skip",
        "single",
        None,
        &mut |done| {
            if done == 1 {
                std::thread::scope(|s| {
                    s.spawn(|| vc.lock_current_session());
                });
                let snap = vc.snapshot().unwrap();
                assert!(!snap.is_unlocked && snap.items.is_empty(), "lock MUST take effect during an import");
            }
        },
    );
    assert!(locked.is_err(), "a commit whose session was locked MUST NOT hand out a report");
    vc.unlock_selected_identity(None, EXCLUSIVE_IMPORT_PW).unwrap();
    // What was stored before the lock stays stored, and the vault takes edits again.
    assert_eq!(sorted_titles(&vc.snapshot().unwrap().items), ["Kept", "One"]);
    on_another_thread(|| vc.save_item(exclusive_import_login(Some(kept.id.clone()), "Kept", "kept.example", "edited")))
        .unwrap();

    // 2. The same when another thread switches identity.
    let preview = exclusive_import_preview(&vc, &[("", "Four"), ("", "Five")]);
    let switched = mig::commit_stored_preview_with_hook(
        &vc,
        &preview.0,
        Some(preview.1),
        "skip",
        "single",
        None,
        &mut |done| {
            if done == 1 {
                std::thread::scope(|s| {
                    s.spawn(|| vc.switch_identity(&other.profile.id).unwrap());
                });
            }
        },
    );
    assert!(switched.is_err(), "a commit whose identity was switched away MUST NOT hand out a report");
    // The identity switched to is not held up by the import that was cut short.
    vc.unlock_selected_identity(None, EXCLUSIVE_IMPORT_PW).unwrap();
    assert!(vc.snapshot().unwrap().items.is_empty());
    on_another_thread(|| vc.save_item(exclusive_import_login(None, "Elsewhere", "elsewhere.example", "pw"))).unwrap();
    vc.switch_identity(&main.profile.id).unwrap();
    vc.unlock_selected_identity(None, EXCLUSIVE_IMPORT_PW).unwrap();
    assert_eq!(sorted_titles(&vc.snapshot().unwrap().items), ["Four", "Kept", "One"]);
}

#[test]
fn test_manual_post_import_shred_and_independent_partial_import() {
    use keyfold_windows::migration_bridge as mig;

    let dir = TempVaultDir::new("kf-win-manual-shred-a1-a3");
    let vc = VaultController::open(dir.path().to_path_buf(), Some("Shred Desk".into()), None).unwrap();
    vc.create_identity("手动粉碎", IdentityGlyph::User, EXCLUSIVE_IMPORT_PW).unwrap();
    let epoch1 = vc.active_unlocked_session_epoch().unwrap();

    // 1. A1: File-backed preview -> commit NEVER deletes file during commit, offers manual shred,
    //    and locking or starting a new preview request (`F849`) immediately revokes it.
    let export_dir = TempVaultDir::new("kf-win-export-files");
    let f1 = export_dir.path().join("first.cxf");
    let cxf1 = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{"id":"i1","title":"Healthy Login","scope":{"urls":["https://a1.example"]},"credentials":[{"type":"basic-auth","username":"alice","password":"HealthyPw!1"}]}]}]}"#;
    fs::write(&f1, cxf1).unwrap();
    let (bytes1, sha1, id1) = mig::read_bounded_verified_migration_file(&f1, mig::MAX_MIGRATION_FILE_BYTES).unwrap();
    assert!(id1.is_some());
    let (_, req1) = vc.begin_migration_preview_request(Some(epoch1)).unwrap();
    let prev1 = mig::preview_from_bytes_with_request(
        &vc,
        "cxf",
        "first.cxf",
        &bytes1,
        Some(epoch1),
        Some(req1),
        Some(f1.to_string_lossy().into_owned()),
        Some(sha1),
        id1,
    )
    .unwrap();
    let rep1 = mig::commit_stored_preview(
        &vc,
        prev1["previewId"].as_str().unwrap(),
        Some(epoch1),
        "skip",
        "single",
        None,
    )
    .unwrap();
    assert_eq!(rep1.imported_count, 1);
    assert!(rep1.can_shred_source_file, "File-backed commit MUST offer explicit post-import shredding");
    let tok1 = rep1.shred_token.clone().expect("file-backed report MUST include shredToken (`F863`)");
    assert!(f1.exists(), "Commit itself MUST NEVER auto-shred source file (A1)");

    // `F849`: Starting a new preview request (even if file B later fails to read/parse) MUST
    // immediately revoke `f1`'s manual shred handle!
    let _ = vc.begin_migration_preview_request(Some(epoch1)).unwrap();
    assert!(
        mig::shred_last_committed_source(&vc, Some(epoch1), &tok1).is_err(),
        "Starting a new preview request MUST immediately revoke previous shred eligibility (`F849`)"
    );
    assert!(f1.exists());

    // Re-preview & commit f1 so we can also verify lock clears it.
    let (_, req1b) = vc.begin_migration_preview_request(Some(epoch1)).unwrap();
    let prev1b = mig::preview_from_bytes_with_request(
        &vc,
        "cxf",
        "first.cxf",
        &bytes1,
        Some(epoch1),
        Some(req1b),
        Some(f1.to_string_lossy().into_owned()),
        Some(sha1),
        id1,
    )
    .unwrap();
    let rep1b = mig::commit_stored_preview(
        &vc,
        prev1b["previewId"].as_str().unwrap(),
        Some(epoch1),
        "skip",
        "single",
        None,
    )
    .unwrap();
    assert!(rep1b.can_shred_source_file);
    let tok1b = rep1b.shred_token.clone().unwrap();

    // Locking clears last_committed_migration_source; even after unlocking again, stale handle is rejected.
    vc.lock_current_session();
    assert!(mig::shred_last_committed_source(&vc, Some(epoch1), &tok1b).is_err());
    vc.unlock_selected_identity(None, EXCLUSIVE_IMPORT_PW).unwrap();
    let epoch2 = vc.active_unlocked_session_epoch().unwrap();
    assert!(mig::shred_last_committed_source(&vc, Some(epoch2), &tok1b).is_err());
    assert!(f1.exists());

    // 2. A3: A CXF file containing a healthy credential + malformed sibling credential marks
    //    `hasDamagedCredentials = true` and refuses to overwrite the existing healthy item!
    let f2 = export_dir.path().join("damaged.cxf");
    let cxf2 = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a2","items":[{"id":"i2","title":"Healthy Login","scope":{"urls":["https://a1.example"]},"credentials":[{"type":"basic-auth","username":"alice","password":"PartialPw!2"},{"type":"api-key","username":"bad-api-user","key":{"fieldType":"concealed-string","value":["corrupt"]}}]}]}]}"#;
    fs::write(&f2, cxf2).unwrap();
    let (bytes2, sha2, id2) = mig::read_bounded_verified_migration_file(&f2, mig::MAX_MIGRATION_FILE_BYTES).unwrap();
    let (_, req2) = vc.begin_migration_preview_request(Some(epoch2)).unwrap();
    let prev2 = mig::preview_from_bytes_with_request(
        &vc,
        "cxf",
        "damaged.cxf",
        &bytes2,
        Some(epoch2),
        Some(req2),
        Some(f2.to_string_lossy().into_owned()),
        Some(sha2),
        id2,
    )
    .unwrap();
    assert_eq!(prev2["items"][0]["hasDamagedCredentials"], serde_json::json!(true));
    let rep2 = mig::commit_stored_preview(
        &vc,
        prev2["previewId"].as_str().unwrap(),
        Some(epoch2),
        "skip",
        "single",
        None,
    )
    .unwrap();
    assert_eq!((rep2.imported_count, rep2.failed_count), (1, 0));
    assert!(vc.snapshot().unwrap().items.iter().any(|i| i.title == "Healthy Login" && i.password == "HealthyPw!1"));

    // 3. `F863` + explicit one-shot manual shred:
    //    Confirming an older report's `shredToken` MUST be refused WITHOUT deleting `f2` or
    //    revoking `f2`'s live token!
    assert!(rep2.can_shred_source_file && f2.exists());
    let tok2 = rep2.shred_token.clone().unwrap();
    assert!(
        mig::shred_last_committed_source(&vc, Some(epoch2), &tok1b).is_err(),
        "Stale shredToken from an older report MUST NOT delete a newer commit's file (`F863`)"
    );
    assert!(f2.exists());
    assert!(mig::shred_last_committed_source(&vc, Some(epoch2), &tok2).unwrap());
    assert!(!f2.exists(), "Explicit manual shred MUST verify token + identity + SHA-256 and delete source file");
    assert!(mig::shred_last_committed_source(&vc, Some(epoch2), &tok2).is_err(), "Manual shred MUST be one-shot");

    // 4. `F851`: Replacing the previewed file with an identical-content backup at the same path
    //    MUST be refused by open-handle file identity so the backup is never shredded!
    let f3 = export_dir.path().join("backup-swap.cxf");
    let f3_moved = export_dir.path().join("backup-swap.orig.cxf");
    fs::write(&f3, cxf1).unwrap();
    let (bytes3, sha3, id3) = mig::read_bounded_verified_migration_file(&f3, mig::MAX_MIGRATION_FILE_BYTES).unwrap();
    let (_, req3) = vc.begin_migration_preview_request(Some(epoch2)).unwrap();
    let prev3 = mig::preview_from_bytes_with_request(
        &vc,
        "cxf",
        "backup-swap.cxf",
        &bytes3,
        Some(epoch2),
        Some(req3),
        Some(f3.to_string_lossy().into_owned()),
        Some(sha3),
        id3,
    )
    .unwrap();
    let rep3 = mig::commit_stored_preview(
        &vc,
        prev3["previewId"].as_str().unwrap(),
        Some(epoch2),
        "skip",
        "single",
        None,
    )
    .unwrap();
    assert!(rep3.can_shred_source_file);
    let tok3 = rep3.shred_token.clone().unwrap();
    fs::rename(&f3, &f3_moved).unwrap();
    fs::write(&f3, cxf1).unwrap();
    assert!(
        mig::shred_last_committed_source(&vc, Some(epoch2), &tok3).is_err(),
        "Manual shred MUST refuse an identical-content replacement file (`F851`)"
    );
    assert_eq!(fs::read_to_string(&f3).unwrap(), cxf1, "Replacement backup file MUST remain intact");
}

#[test]
fn test_r52_totp_precise_boundary_ms() {
    // `F880`: At 29.8s into a 30s TOTP period (`1_700_000_009_800` ms, since `1_700_000_010 % 30 == 0`),
    // `compute_live_totp_at_ms` MUST report `remaining_secs == 1`, `remaining_ms == 200`, and exact
    // `expires_at_ms == 1_700_000_010_000` so the UI expires at 30.0s instead of lingering until 30.8s!
    let secret = "JBSWY3DPEHPK3PXP";
    let (digits, formatted, rem_secs, rem_ms, exp_ms) =
        VaultController::compute_live_totp_at_ms(secret, 1_700_000_009_800).unwrap();
    assert_eq!(digits.len(), 6);
    assert_eq!(formatted.len(), 7);
    assert_eq!(rem_secs, 1);
    assert_eq!(rem_ms, 200);
    assert_eq!(exp_ms, 1_700_000_010_000);

    // Next period starts at 1_700_000_010_000 with full 30,000 ms remaining:
    let (digits_next, _, rem_secs_next, rem_ms_next, exp_ms_next) =
        VaultController::compute_live_totp_at_ms(secret, 1_700_000_010_000).unwrap();
    assert_eq!(rem_secs_next, 30);
    assert_eq!(rem_ms_next, 30_000);
    assert_eq!(exp_ms_next, 1_700_000_040_000);
    assert_ne!(digits, digits_next);

    // Live wall-clock helper must satisfy exact boundary invariants too:
    let (_, _, live_rem_s, live_rem_ms, live_exp_ms) =
        VaultController::compute_live_totp_precise(secret).unwrap();
    assert!(live_rem_s >= 1 && live_rem_s <= 30);
    assert!(live_rem_ms <= live_rem_s * 1000);
    assert_eq!(live_exp_ms % 1000, 0);
}

#[test]
fn test_r53_windows_multi_otp_preserves_custom_field_label() {
    // `F896`: Expanding a multi-account OTP migration URI placed in a custom-labeled OTP field
    // MUST preserve the unused custom label once as `"OTP Label"` (matching core `push_custom_otp_field`),
    // while default labels (e.g. `"一次性验证码"`) do not emit a redundant `"OTP Label"`.
    let dir = TempVaultDir::new("win-r53-otp-label");
    let vc = VaultController::open(dir.path().to_path_buf(), Some("R53 Desk".into()), None).unwrap();
    vc.create_identity("R53OtpLabel", IdentityGlyph::Shield, "synthetic-fixture-r53").unwrap();

    let two_named_otps = "otpauth://totp/Corp:alice?secret=JBSWY3DPEHPK3PXP\notpauth://totp/Corp:bob?secret=GEZDGNBVGY3TQOJQ";
    let saved_custom = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: None,
            item_kind: VaultItemKind::Login,
            title: "Multi OTP Custom Label".to_string(),
            domain: "r53-label.example".to_string(),
            domains: Some(vec!["r53-label.example".to_string()]),
            username: "admin".to_string(),
            password: "pw".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: Some(vec![keyfold_windows::models::FieldSection {
                id: "sec-1".to_string(),
                name: "运维".to_string(),
                fields: vec![keyfold_windows::models::ExtraField {
                    id: "f-otp-1".to_string(),
                    field_type: keyfold_windows::models::ExtraFieldType::Otp,
                    label: "生产管理员组".to_string(),
                    value: two_named_otps.to_string(),
                    region: String::new(),
                    postal: String::new(),
                }],
            }]),
        })
        .unwrap();
    let fields_custom: Vec<_> = saved_custom.sections.iter().flat_map(|s| &s.fields).collect();
    assert_eq!(
        fields_custom.iter().filter(|f| f.field_type == keyfold_windows::models::ExtraFieldType::Otp).count(),
        2
    );
    assert!(
        fields_custom.iter().any(|f| {
            f.field_type == keyfold_windows::models::ExtraFieldType::Text
                && f.label == "OTP Label"
                && f.value == "生产管理员组"
        }),
        "Unused custom OTP field label MUST be preserved as `OTP Label` (`F896`): {fields_custom:?}"
    );

    let saved_default = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: None,
            item_kind: VaultItemKind::Login,
            title: "Multi OTP Default Label".to_string(),
            domain: "r53-def-label.example".to_string(),
            domains: Some(vec!["r53-def-label.example".to_string()]),
            username: "admin".to_string(),
            password: "pw".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: Some(vec![keyfold_windows::models::FieldSection {
                id: "sec-2".to_string(),
                name: String::new(),
                fields: vec![keyfold_windows::models::ExtraField {
                    id: "f-otp-2".to_string(),
                    field_type: keyfold_windows::models::ExtraFieldType::Otp,
                    label: "动态验证码".to_string(),
                    value: two_named_otps.to_string(),
                    region: String::new(),
                    postal: String::new(),
                }],
            }]),
        })
        .unwrap();
    assert!(
        saved_default
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .all(|f| f.label != "OTP Label"),
        "Default OTP label MUST NOT emit redundant `OTP Label` (`F896`)"
    );

    // `F905`: A huge custom OTP field label paired with many unlabeled URIs MUST NOT replicate
    // the full label onto every derived field; full label is stored ONCE in `"OTP Label"`.
    let huge_label = "L".repeat(64 * 1024);
    let mut unlabeled_50 = String::new();
    for i in 0..50 {
        if i > 0 {
            unlabeled_50.push('\n');
        }
        unlabeled_50.push_str("JBSWY3DPEHPK3PXP");
    }
    let saved_huge = vc
        .save_item(SaveItemInput {
            existing_id: None,
            vault_id: None,
            item_kind: VaultItemKind::Login,
            title: "Multi OTP Huge Label".to_string(),
            domain: "r54-huge-label.example".to_string(),
            domains: Some(vec!["r54-huge-label.example".to_string()]),
            username: "admin".to_string(),
            password: "pw".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            dev_meta: DevCredentialMeta::default(),
            sections: Some(vec![keyfold_windows::models::FieldSection {
                id: "sec-3".to_string(),
                name: String::new(),
                fields: vec![keyfold_windows::models::ExtraField {
                    id: "f-otp-3".to_string(),
                    field_type: keyfold_windows::models::ExtraFieldType::Otp,
                    label: huge_label.clone(),
                    value: unlabeled_50,
                    region: String::new(),
                    postal: String::new(),
                }],
            }]),
        })
        .unwrap();
    let fields_huge: Vec<_> = saved_huge.sections.iter().flat_map(|s| &s.fields).collect();
    let otp_fields_huge: Vec<_> = fields_huge
        .iter()
        .filter(|f| f.field_type == keyfold_windows::models::ExtraFieldType::Otp)
        .collect();
    assert_eq!(otp_fields_huge.len(), 50);
    assert!(otp_fields_huge.iter().all(|f| f.label.len() <= 256), "Huge label MUST NOT be replicated 50x (`F905`)");
    assert_eq!(
        fields_huge
            .iter()
            .filter(|f| f.label == "OTP Label" && f.value == huge_label)
            .count(),
        1,
        "Full huge custom label MUST be preserved ONCE as `OTP Label` (`F905`)"
    );
}

#[test]
fn test_passkey_attach_preserves_protected_primary_username() {
    use keyfold_windows::migration_bridge as mig;

    let dir = TempVaultDir::new("kf-win-f1131-protuser");
    let vc = VaultController::open(dir.path().to_path_buf(), Some("F1131 Desk".into()), None).unwrap();
    vc.create_identity("F1131", IdentityGlyph::Shield, "synthetic-fixture-f1131").unwrap();

    let cxf = r#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a","fullName":"Personal","items":[
        {"id":"p1","title":"Portal","scope":{"urls":["https://portal.example"]},"credentials":[
            {"type":"basic-auth","username":{"fieldType":"concealed-string","value":"alice-hidden"},"password":"pw-alice"}
        ]}
    ]}]}"#;
    let preview = mig::preview_from_bytes(&vc, "cxf", "hidden.cxf", cxf.as_bytes()).unwrap();
    let rep = mig::commit_stored_preview(
        &vc,
        preview["previewId"].as_str().unwrap(),
        preview["sessionEpoch"].as_u64(),
        "skip",
        "single",
        None,
    )
    .unwrap();
    assert_eq!((rep.imported_count, rep.failed_count), (1, 0));

    let target = vc.snapshot().unwrap().items.into_iter().next().unwrap();
    assert!(target.username.is_empty());
    assert!(target.has_protected_primary_username());

    // Attaching a passkey onto this hidden-username Login must keep `username` empty (`F1131`).
    let (saved, _, _) = vc
        .register_passkey(
            "portal.example",
            "portal.example",
            "Portal",
            "site-alias",
            "Site Alias",
            "YWxpYXM",
            Some(&target.id),
        )
        .unwrap();
    assert_eq!(saved.id, target.id);
    assert!(saved.username.is_empty(), "register_passkey must NOT overwrite protected primary username");
    assert!(saved.has_protected_primary_username());
    assert_eq!(saved.passkeys.len(), 1);

    // `attach_passkeys_to_item` must also preserve empty visible username when protected primary exists.
    let extra_pk = keyfold_windows::models::PasskeyRecord {
        credential_id: "ZXh0cmEtY3JlZA".to_string(),
        rp_id: "portal.example".to_string(),
        rp_name: "Portal".to_string(),
        user_handle: "YWxpYXMy".to_string(),
        user_name: "site-alias-2".to_string(),
        user_display_name: "Site Alias 2".to_string(),
        private_key_pkcs8: saved.passkeys[0].private_key_pkcs8.clone(),
        cose_algorithm: -7,
        created_at_ms: 1_700_000_000_000,
        last_used_at_ms: 1_700_000_000_000,
        origin: "https://portal.example".to_string(),
        hmac_secret: String::new(),
    };
    let (attached, added) = vc
        .attach_passkeys_for_session(&target.id, vec![extra_pk], "site-alias-2", None)
        .unwrap();
    assert_eq!(added, 1);
    assert!(attached.username.is_empty(), "attach_passkeys_to_item must NOT overwrite protected primary username");
    assert!(attached.has_protected_primary_username());
}

#[test]
fn test_windows_secure_note_http_edit_preserves_omitted_password_and_exposes_sentinel_id() {
    use keyfold_windows::migration_bridge as mig;

    let dir = TempVaultDir::new("kf-win-f1138-note-pw");
    let vc = VaultController::open(dir.path().to_path_buf(), Some("F1138 Desk".into()), None).unwrap();
    vc.create_identity("F1138", IdentityGlyph::Shield, "synthetic-fixture-f1138").unwrap();

    // Verify snapshot exposes core's single-source sentinel field ID (`F1141`).
    assert_eq!(
        vc.snapshot().unwrap().primary_protected_username_field_id,
        keyfold_migration::PRIMARY_PROTECTED_USERNAME_FIELD_ID
    );

    // Import a password-only 1Password category 005 Secure Note (body auto-filled from title by core).
    let doc = r#"{"accounts":[{"vaults":[{"items":[{
        "uuid":"pw1","categoryUuid":"005",
        "overview":{"title":"VaultSecret"},
        "details":{"password":"keep-imported-note-pw"}
    }]}]}]}"#;
    let preview = mig::preview_from_bytes(&vc, "onepassword", "pw.1pux", doc.as_bytes()).unwrap();
    let rep = mig::commit_stored_preview(
        &vc,
        preview["previewId"].as_str().unwrap(),
        preview["sessionEpoch"].as_u64(),
        "skip",
        "single",
        None,
    )
    .unwrap();
    assert_eq!((rep.imported_count, rep.failed_count), (1, 0));

    let note = vc.snapshot().unwrap().items.into_iter().next().unwrap();
    assert_eq!(note.item_kind, VaultItemKind::SecureNote);
    assert_eq!(note.password, "keep-imported-note-pw");
    assert_eq!(note.notes, "VaultSecret");

    // Editing title via HTTP `/api/items/save` without providing `"password"` MUST keep the stored password (`F1138`).
    let srv = start_desktop_ui_server(vc.clone()).unwrap();
    let boot_path = srv.bootstrap_url.split_once(&format!("127.0.0.1:{}", srv.port)).unwrap().1;
    let boot = http_request(srv.port, "GET", boot_path, None, &[], None);
    let cookie = boot.headers.get("set-cookie").unwrap().split(';').next().unwrap().to_string();
    let auth = [("Cookie", cookie.as_str()), ("X-Keyfold-CSRF", srv.csrf_token.as_str())];
    let edit_payload = serde_json::json!({
        "existingId": note.id,
        "vaultId": note.vault_id,
        "itemKind": "secureNote",
        "title": "RenamedSecret",
        "notes": note.notes,
        "devMeta": note.dev_meta,
        "sections": note.sections
    })
    .to_string();
    let resp = http_request(srv.port, "POST", "/api/items/save", None, &auth, Some(&edit_payload));
    assert_eq!(resp.status, 200, "save failed: {}", resp.body);
    let updated = vc.snapshot().unwrap().items.into_iter().next().unwrap();
    assert_eq!(updated.title, "RenamedSecret");
    assert_eq!(
        updated.password, "keep-imported-note-pw",
        "omitting password in HTTP secure-note edit must preserve imported password (`F1138`)"
    );
}

#[test]
fn database_import_can_store_a_missing_host_without_enabling_a_connection() {
    use keyfold_windows::migration_bridge as mig;
    let dir = TempVaultDir::new("kf-win-import-db-host");
    let vc = VaultController::open(dir.path().to_path_buf(), Some("Import Desk".into()), None).unwrap();
    vc.create_identity("DB", IdentityGlyph::User, EXCLUSIVE_IMPORT_PW).unwrap();
    let mut manual = exclusive_import_login(None, "DB", "", "pw");
    manual.item_kind = VaultItemKind::Database;
    assert!(vc.save_item(manual).is_err());
    let source = br#"[{"id":"db","category":"DATABASE","title":"DB","urls":[{"href":"postgresql://prod.example/orders"}],
        "fields":[{"id":"database","type":"STRING","value":"Orders"},{"id":"port","type":"STRING","value":"6432"},{"id":"database_type","type":"STRING","value":"PostgreSQL"}]}]"#;
    let preview = mig::preview_from_bytes(&vc, "onepassword", "db.json", source).unwrap();
    let report = mig::commit_stored_preview(
        &vc, preview["previewId"].as_str().unwrap(), preview["sessionEpoch"].as_u64(), "skip", "single", None,
    ).unwrap();
    assert_eq!(report.imported_count, 1);
    let items = vc.snapshot().unwrap().items;
    assert!(items[0].dev_meta.host.is_empty());
    assert!(items[0].quick_copy_snippet().is_none());
    let mut edit = exclusive_import_login(Some(items[0].id.clone()), "DB", "", "new-password");
    edit.item_kind = VaultItemKind::Database;
    edit.dev_meta = items[0].dev_meta.clone();
    edit.sections = Some(items[0].sections.clone());
    edit.notes = "edited".into();
    let saved = vc.save_item(edit).unwrap();
    assert_eq!(saved.notes, "edited");
    assert!(saved.dev_meta.host.is_empty());
    assert!(saved.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "postgresql://prod.example/orders"));
    let cxf = vc.export_vault_as_cxf().unwrap();
    let restored = keyfold_migration::MigrationRegistry::default().parse_for_provider("cxf", "db.cxf", cxf.as_bytes()).unwrap();
    assert!(restored.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| {
        f.value == "postgresql://prod.example/orders" && f.retained_role == keyfold_migration::RetainedFieldRole::Database
    }));
    let mut bound = exclusive_import_login(Some(saved.id.clone()), "DB", "", "new-password");
    bound.item_kind = VaultItemKind::Database;
    bound.dev_meta.host = "db.example".into();
    bound.dev_meta.db_engine = "PostgreSQL".into();
    let invalid = serde_json::json!({"devMeta":{"dbEditorAddress":"/invalid"}});
    assert_eq!(vc.save_item_from_editor(bound.clone(), &invalid).unwrap_err(), "editor.invalidDatabaseAddress");
    assert_eq!(vc.snapshot().unwrap().items[0].dev_meta.database_name, "Orders");
    let request = serde_json::json!({"devMeta":{"dbEditorAddress":"//db.example"}});
    let saved = vc.save_item_from_editor(bound, &request).unwrap();
    assert_eq!(saved.dev_meta.port, "6432");
    assert_eq!(saved.dev_meta.database_name, "Orders");
    let mut legacy = exclusive_import_login(None, "Legacy", "", "");
    legacy.item_kind = VaultItemKind::Database;
    legacy.dev_meta.host = "mysql://db.example:3307/Orders".into();
    legacy.dev_meta.db_engine = "PostgreSQL".into();
    legacy.dev_meta.database_name = "Billing".into();
    let previous = vc.save_item(legacy.clone()).unwrap();
    legacy.existing_id = Some(previous.id);
    let req = serde_json::json!({"devMeta":{"dbEditorAddress":"//db.example:6432/Sales%20Europe"}});
    let edited = vc.save_item_from_editor(legacy, &req).unwrap();
    assert_eq!(edited.dev_meta.database_name, "Sales Europe");
    assert_eq!(edited.dev_meta.host, "db.example");
    assert_eq!(edited.dev_meta.port, "6432");
    assert!(edited.quick_copy_snippet().is_none());
    let backup = edited.sections.iter().flat_map(|s| &s.fields).find(|f| f.value == "mysql://db.example:3307/Orders").unwrap();
    assert_eq!(keyfold_migration::RetainedFieldRole::from_field_id(&backup.id), keyfold_migration::RetainedFieldRole::Database);
}

#[test]
fn editor_validates_the_full_database_address_before_using_credentials() {
    let dir = TempVaultDir::new("kf-win-raw-address");
    let vc = VaultController::open(dir.path().to_path_buf(), Some("Editor".into()), None).unwrap();
    vc.create_identity("DB", IdentityGlyph::User, EXCLUSIVE_IMPORT_PW).unwrap();
    let mut input = exclusive_import_login(None, "Database", "", "");
    input.item_kind = VaultItemKind::Database;
    input.username.clear();
    for bad in ["data:abc@db.example", "alice:pw@//db.example/Orders"] {
        let req = serde_json::json!({"devMeta":{"dbEditorAddress":bad}});
        assert_eq!(vc.save_item_from_editor(input.clone(), &req).unwrap_err(), "editor.invalidDatabaseAddress");
    }
    assert!(vc.snapshot().unwrap().items.is_empty());
    let req = serde_json::json!({"devMeta":{"dbEditorAddress":"jdbc:postgresql://admin:P%40ss@db.example:5432/Orders?sslmode=require"}});
    let saved = vc.save_item_from_editor(input.clone(), &req).unwrap();
    assert_eq!((saved.username.as_str(), saved.password.as_str()), ("admin", "P@ss"));
    assert_eq!((saved.dev_meta.host.as_str(), saved.dev_meta.ssl_mode.as_str()), ("db.example", "require"));
    input.existing_id = Some(saved.id);
    input.username = "typed".into();
    input.password = "typed-pw".into();
    let edited = vc.save_item_from_editor(input, &req).unwrap();
    assert_eq!((edited.username.as_str(), edited.password.as_str()), ("typed", "typed-pw"));

    let mut hidden = exclusive_import_login(None, "Concealed", "", "");
    hidden.item_kind = VaultItemKind::Database;
    hidden.dev_meta.host = "db.example".into();
    hidden.sections = Some(serde_json::from_value(serde_json::json!([
        {"fields":[]},
        {"name":"Connection","fields":[
            {"id":"6b667572-6c14-4000-8000-000000000001","type":"password","value":"PostgreSQL"},
            {"id":"6b667572-6c13-4000-8000-000000000002","type":"password","value":"6432"}
        ]}
    ])).unwrap());
    let saved = vc.save_item(hidden.clone()).unwrap();
    hidden.existing_id = Some(saved.id);
    hidden.sections = None;
    let change = serde_json::json!({"devMeta":{"dbEditorAddress":"postgresql://db.example/Reports"}});
    let updated = vc.save_item_from_editor(hidden, &change).unwrap();
    assert_eq!(updated.sections, saved.sections);
    assert!(updated.dev_meta.port.is_empty());
    assert_eq!(updated.dev_meta.database_name, "Reports");
}

#[test]
fn desktop_device_unlock_is_session_bound_and_requires_prior_enrollment() {
    let dir = TempVaultDir::new("kf-device-unlock");
    let vault = VaultController::open(dir.path().to_owned(), None, None).unwrap();
    vault.create_identity("Synthetic", IdentityGlyph::User, "device-only-test!").unwrap();
    let original = vault.snapshot().unwrap();
    let profile = original.active_profile.unwrap();
    assert!(!original.quick_unlock.enabled);
    assert!(original.quick_unlock.editable);
    assert_eq!(original.quick_unlock.hours, 720);

    let ui = start_desktop_ui_server(vault.clone()).unwrap();
    let cookie = format!("{SESSION_COOKIE}={}", ui.session_cookie);
    let headers = [("Cookie", cookie.as_str()), ("X-Keyfold-CSRF", ui.csrf_token.as_str())];
    let config = "/api/identities/quick-unlock";
    let unlock = "/api/identities/device-unlock";
    let change = |id: &str, epoch: u64, enabled: bool, hours: i32| {
        let body = json!({"identityId": id, "sessionEpoch": epoch, "enabled": enabled, "hours": hours});
        http_request(ui.port, "POST", config, None, &headers, Some(&body.to_string())).status
    };
    for path in [config, unlock] {
        assert_eq!(http_request(ui.port, "POST", path, None, &[], Some("{}")).status, 401);
    }
    let epoch = original.session_epoch;
    assert_eq!(change(&profile.id, epoch, false, 720), 200);
    assert_eq!(change("another", epoch, false, 720), 400);
    assert_eq!(change(&profile.id, epoch, true, 0), 400);
    assert_eq!(change(&profile.id, epoch, true, 721), 400);
    #[cfg(not(windows))]
    assert_eq!(change(&profile.id, epoch, true, 720), 400);

    vault.lock_current_session();
    assert_eq!(change(&profile.id, epoch, false, 720), 400);
    let locked = vault.snapshot().unwrap();
    assert!(!locked.quick_unlock.editable);
    let body = json!({"identityId": profile.id, "sessionEpoch": locked.session_epoch});
    assert_eq!(http_request(ui.port, "POST", unlock, None, &headers, Some(&body.to_string())).status, 400);
    assert!(!vault.is_unlocked());
    vault.unlock_selected_identity(None, "device-only-test!").unwrap();
    assert_eq!(change(&profile.id, epoch, false, 720), 400);
}

fn login(title: &str) -> SaveItemInput {
    serde_json::from_value(json!({
        "title": title, "domain": "backup.example", "username": title, "password": "synthetic-secret",
    })).unwrap()
}

/// Reinstall: only the backup file, the emergency kit and the master password survive.
#[test]
fn test_backup_file_restores_everything_after_a_reinstall() {
    let old_pc = TempVaultDir::new("kf-backup-old");
    let new_pc = TempVaultDir::new("kf-backup-new");
    let usb = TempVaultDir::new("kf-backup-usb");
    let path = usb.path().join("copy.kfbackup");

    let vc = VaultController::open(old_pc.path().to_path_buf(), Some("Old".into()), None).unwrap();
    let receipt = vc.create_identity("Backup Owner", IdentityGlyph::Shield, "BackupPass#2026!").unwrap();
    let kit = receipt.emergency_kit_string.clone();
    let epoch = receipt.session_epoch;
    assert!(!vc.snapshot().unwrap().backup.unwrap().remind, "nothing to lose yet");
    let kept = vc.save_item(login("kept")).unwrap();
    let mut edited = login("kept");
    edited.existing_id = Some(kept.id.clone());
    edited.password = "synthetic-secret-2".into();
    vc.save_item(edited).unwrap();
    let trashed = vc.save_item(login("trashed")).unwrap();
    vc.delete_item(&trashed.id).unwrap();
    let before = vc.snapshot().unwrap();
    let status = before.backup.clone().unwrap();
    assert!(status.remind && status.changed && status.last_at_ms.is_none());

    assert_eq!(vc.export_backup(epoch + 1, &path).unwrap_err(), "backup.sessionChanged");
    assert_eq!(vc.export_backup(epoch, &old_pc.path().join("x.kfbackup")).unwrap_err(), "backup.insideVault");
    assert!(!path.exists());
    assert_eq!(vc.export_backup(epoch, &usb.path().join("copy")).unwrap(), path);
    assert!(vc.export_backup(epoch, &usb.path().join("copy")).is_err(), "must not replace a file nobody confirmed");
    let status = vc.snapshot().unwrap().backup.unwrap();
    assert!(!status.remind && !status.changed && status.last_at_ms.is_some());
    let file = fs::read(&path).unwrap();
    for secret in ["Backup Owner", "backup.example", "synthetic-secret", "BackupPass#2026!", kit.as_str()] {
        assert!(!file.windows(secret.len()).any(|w| w == secret.as_bytes()));
    }

    // The same identity is still usable here, so an older copy must not replace it.
    vc.change_master_password("BackupPass#2026!", "NewerPass#2026!").unwrap();
    assert!(vc.snapshot().unwrap().backup.unwrap().changed, "the old backup needs the old password");
    assert_eq!(vc.restore_backup(&path, &kit, "BackupPass#2026!").unwrap_err(), "backup.exists");
    vc.lock_current_session();
    assert!(vc.snapshot().unwrap().backup.is_none());
    vc.unlock_selected_identity(None, "NewerPass#2026!").unwrap();
    drop(vc);
    drop(old_pc);

    let fresh = VaultController::open(new_pc.path().to_path_buf(), Some("New".into()), None).unwrap();
    let mut untouched = Vec::new();
    walk_files(new_pc.path(), &mut untouched);
    let refuse = |file: &Path, kit: &str, password: &str, expected: &str| {
        assert_eq!(fresh.restore_backup(file, kit, password).unwrap_err(), expected);
        let mut now = Vec::new();
        walk_files(new_pc.path(), &mut now);
        assert_eq!(now, untouched, "{expected} must not change anything");
        assert!(fresh.snapshot().unwrap().profiles.is_empty());
    };
    refuse(&path, &kit, "wrong", "backup.wrongSecret");
    refuse(&path, &SecretKey::generate().unwrap().to_emergency_kit_string(), "BackupPass#2026!", "backup.wrongSecret");
    refuse(&path, "KF1-NOPE", "BackupPass#2026!", "backup.badKit");
    refuse(&usb.path().join("absent"), &kit, "BackupPass#2026!", "backup.failed");
    let bad = usb.path().join("bad.kfbackup");
    let mut bytes = file.clone();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    fs::write(&bad, bytes).unwrap();
    refuse(&bad, &kit, "BackupPass#2026!", "backup.damaged");
    fs::write(&bad, &file[..file.len() - 1]).unwrap();
    refuse(&bad, &kit, "BackupPass#2026!", "backup.damaged");

    let profile = fresh.restore_backup(&path, &kit, "BackupPass#2026!").unwrap();
    assert_eq!((profile.display_name.as_str(), profile.glyph), ("Backup Owner", IdentityGlyph::Shield));
    let after = fresh.snapshot().unwrap();
    assert!(after.is_unlocked);
    let content = |items: &[keyfold_windows::models::LoginItem]| serde_json::to_value(items).unwrap();
    assert_eq!(content(&after.items), content(&before.items));
    assert_eq!(content(&after.deleted_items), content(&before.deleted_items));
    assert_eq!(serde_json::to_value(&after.vaults).unwrap(), serde_json::to_value(&before.vaults).unwrap());
    let status = after.backup.unwrap();
    assert!(!status.remind && !status.changed && status.last_at_ms.is_some());
    fresh.save_item(login("after restore")).unwrap();
    drop(fresh);

    let again = VaultController::open(new_pc.path().to_path_buf(), Some("New".into()), None).unwrap();
    again.unlock_selected_identity(None, "BackupPass#2026!").unwrap();
    assert_eq!(again.snapshot().unwrap().items.len(), before.items.len() + 1);
}

/// The rule guards new passwords only: an identity that already has a weak one keeps opening.
#[test]
fn test_new_master_passwords_must_pass_the_shared_rule() {
    use keyfold_crypto::{Argon2Params, SecretKey, WrappedRootKey};

    let dir = TempVaultDir::new("kf-win-master-password-rule");
    let vc = VaultController::open(dir.path().to_path_buf(), Some("Rule Desk".into()), None).unwrap();
    let old = "synthetic-lantern-orchard";
    for (password, reason) in [
        ("vT9#kqLw2!x", "masterPassword.tooShort"),
        ("Password2024!", "masterPassword.guessable"),
        ("Synthetic-2024", "masterPassword.guessable"),
    ] {
        assert_eq!(vc.create_identity("Synthetic", IdentityGlyph::User, password).unwrap_err(), reason);
    }
    assert!(vc.snapshot().unwrap().profiles.is_empty());

    let receipt = vc.create_identity("Synthetic", IdentityGlyph::User, old).unwrap();
    assert_eq!(vc.change_master_password(old, "qwertyuiop12").unwrap_err(), "masterPassword.guessable");
    assert!(!vc.snapshot().unwrap().weak_password);
    vc.lock_current_session();
    vc.unlock_selected_identity(None, old).unwrap();

    // Stand in for an identity created before the rule existed.
    let secret = SecretKey::from_emergency_kit_string(&receipt.emergency_kit_string).unwrap();
    let wrap_path = dir.path().join("spaces").join(receipt.profile.space_id()).join("root-key.kfwrap");
    let wrap = WrappedRootKey::from_bytes(&fs::read(&wrap_path).unwrap()).unwrap();
    let root = wrap.open_with_password(old, &secret, wrap.vault_id).unwrap();
    let weak = WrappedRootKey::seal_with_password(
        &root, "1234", &secret, wrap.vault_id, wrap.key_generation, Argon2Params::RECOMMENDED,
    ).unwrap();
    vc.lock_current_session();
    fs::write(&wrap_path, weak.to_bytes().unwrap()).unwrap();

    vc.unlock_selected_identity(None, "1234").unwrap();
    assert!(vc.snapshot().unwrap().weak_password);
    vc.lock_current_session();
    assert!(!vc.snapshot().unwrap().weak_password);
    vc.unlock_selected_identity(None, "1234").unwrap();
    vc.change_master_password("1234", old).unwrap();
    assert!(!vc.snapshot().unwrap().weak_password);
}
