#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;

fn build_stored_zip(entry_name: &str, payload: &[u8]) -> Vec<u8> {
    let name_bytes = entry_name.as_bytes();
    let mut out = Vec::new();
    // Local file header
    out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // method = Stored (0)
    out.extend_from_slice(&0u16.to_le_bytes()); // time
    out.extend_from_slice(&0u16.to_le_bytes()); // date
    out.extend_from_slice(&0u32.to_le_bytes()); // crc32 (unchecked)
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(payload);

    let cd_offset = out.len() as u32;
    // Central directory header
    out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // method = 0
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // local header offset = 0
    out.extend_from_slice(name_bytes);

    let cd_size = (out.len() as u32) - cd_offset;
    // EOCD
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn build_deflated_zip(entry_name: &str, deflate_bytes: &[u8], raw_len: usize) -> Vec<u8> {
    let name_bytes = entry_name.as_bytes();
    let mut out = Vec::new();
    // Simulate a streaming Data-Descriptor ZIP (local header sizes = 0, real sizes in Central Directory)
    out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0x0008u16.to_le_bytes()); // bit 3 data descriptor
    out.extend_from_slice(&8u16.to_le_bytes()); // method = Deflate (8)
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // comp_size = 0 in local header!
    out.extend_from_slice(&0u32.to_le_bytes()); // uncomp_size = 0 in local header!
    out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(deflate_bytes);

    let cd_offset = out.len() as u32;
    out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0x0008u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(deflate_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&(raw_len as u32).to_le_bytes());
    out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(name_bytes);

    let cd_size = (out.len() as u32) - cd_offset;
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn registry_lists_active_onepassword_and_reserved_future_providers() {
    let reg = MigrationRegistry::default();
    let descs = reg.descriptors();
    assert_eq!(descs.len(), 5);
    assert_eq!(descs[0].id, MigrationSourceId::OnePassword);
    assert_eq!(descs[0].status, MigrationProviderStatus::Available);
    assert!(descs[0].supports_live_cli);

    assert_eq!(descs[1].id, MigrationSourceId::ApplePasswords);
    assert_eq!(descs[1].status, MigrationProviderStatus::ComingSoon);

    // Reserved providers cleanly return ProviderNotYetImplemented
    let err = reg
        .parse_for_provider("apple_passwords", "Passwords.csv", b"Title,URL,Username,Password\n")
        .unwrap_err();
    assert_eq!(
        err,
        MigrationError::ProviderNotYetImplemented(MigrationSourceId::ApplePasswords)
    );
}

#[test]
fn onepassword_1pux_archive_maps_all_five_keyfold_kinds_totp_and_sections() {
    let export_json = r#"{
      "accounts": [{
        "attrs": {"accountName": "Personal"},
        "vaults": [{
          "attrs": {"uuid": "v1", "name": "Private"},
          "items": [
            {
              "uuid": "item-login-1",
              "favIndex": 1,
              "categoryUuid": "001",
              "state": "active",
              "overview": {
                "title": "GitHub \uD83D\uDD11",
                "url": "https://GitHub.com:443/login?return=1",
                "tags": ["work", "git"]
              },
              "details": {
                "notesPlain": "Main engineering account",
                "loginFields": [
                  {"value": "alice@example.com", "designation": "username", "fieldType": "T"},
                  {"value": "SuperSecret#1P!", "designation": "password", "fieldType": "P"}
                ],
                "sections": [
                  {
                    "title": "2FA & Recovery",
                    "fields": [
                      {"id": "totp1", "title": "one-time password", "value": {"totp": "otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"}},
                      {"id": "sq1", "title": "Security Question 1", "value": {"concealed": "First pet name"}},
                      {"id": "addr1", "title": "Office", "value": {"address": {"street": "1 Infinite Loop", "city": "Cupertino", "state": "CA", "country": "US", "zip": "95014"}}}
                    ]
                  }
                ]
              }
            },
            {
              "uuid": "item-api-1",
              "favIndex": 0,
              "categoryUuid": "112",
              "state": "active",
              "overview": {"title": "Aliyun Prod OSS", "url": "https://oss.console.aliyun.com"},
              "details": {
                "sections": [{
                  "title": "",
                  "fields": [
                    {"id": "username", "title": "Access Key ID", "value": {"string": "LTAI5t1PuxAK"}},
                    {"id": "credential", "title": "credential", "value": {"concealed": "1PuxSecretSK!88"}},
                    {"id": "type", "title": "type", "value": {"menu": "Aliyun OSS"}},
                    {"id": "hostname", "title": "hostname", "value": {"string": "cn-hangzhou"}},
                    {"id": "expires", "title": "expires", "value": {"string": "2027-12-31"}}
                  ]
                }]
              }
            },
            {
              "uuid": "item-ssh-1",
              "favIndex": 0,
              "categoryUuid": "114",
              "state": "active",
              "overview": {"title": "Prod Bastion Key"},
              "details": {
                "sections": [{
                  "title": "",
                  "fields": [
                    {"id": "private_key", "title": "private key", "value": {"sshKey": {
                      "privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----\nTEST_1PUX_KEY\n-----END OPENSSH PRIVATE KEY-----",
                      "metadata": {"publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest", "fingerprint": "SHA256:abc123"}
                    }}},
                    {"id": "hostname", "title": "host", "value": {"string": "10.0.8.9"}}
                  ]
                }]
              }
            },
            {
              "uuid": "item-db-1",
              "favIndex": 0,
              "categoryUuid": "102",
              "state": "active",
              "overview": {"title": "Orders Primary DB"},
              "details": {
                "sections": [{
                  "title": "",
                  "fields": [
                    {"id": "database_type", "title": "type", "value": {"menu": "postgresql"}},
                    {"id": "hostname", "title": "server", "value": {"string": "pg.prod.internal"}},
                    {"id": "port", "title": "port", "value": {"string": "5432"}},
                    {"id": "database", "title": "database", "value": {"string": "orders"}},
                    {"id": "username", "title": "username", "value": {"string": "orders_rw"}},
                    {"id": "password", "title": "password", "value": {"concealed": "DbPass!2026"}}
                  ]
                }]
              }
            },
            {
              "uuid": "item-note-1",
              "favIndex": 0,
              "categoryUuid": "003",
              "state": "active",
              "overview": {"title": "Prod .env"},
              "details": {"notesPlain": "STRIPE_KEY=sk_live_test"}
            },
            {
              "uuid": "item-trashed-1",
              "favIndex": 0,
              "categoryUuid": "001",
              "state": "trashed",
              "overview": {"title": "Old Deleted"},
              "details": {}
            }
          ]
        }]
      }]
    }"#;

    let zip_bytes = build_stored_zip("export.data", export_json.as_bytes());
    let reg = MigrationRegistry::default();
    let preview = reg
        .parse_for_provider("onepassword", "OnePasswordExport.1pux", &zip_bytes)
        .unwrap();

    assert_eq!(preview.detected_format, "1password_1pux");
    assert_eq!(preview.summary.total_items, 5);
    assert_eq!(preview.summary.login_count, 1);
    assert_eq!(preview.summary.api_credential_count, 1);
    assert_eq!(preview.summary.server_count, 1);
    assert_eq!(preview.summary.database_count, 1);
    assert_eq!(preview.summary.secure_note_count, 1);
    assert_eq!(preview.summary.totp_count, 1);
    assert_eq!(preview.summary.skipped_count, 1);
    assert_eq!(preview.summary.vault_names, vec!["Private".to_string()]);

    let login = &preview.items[0];
    assert_eq!(login.title, "GitHub 🔑");
    assert_eq!(login.primary_domain(), "github.com");
    assert_eq!(login.domains, vec!["github.com".to_string()]);
    assert_eq!(login.username, "alice@example.com");
    assert_eq!(login.password, "SuperSecret#1P!");
    assert_eq!(login.totp_secret, "JBSWY3DPEHPK3PXP");
    assert!(login.is_favorite);
    assert!(login.notes.contains("Tags: work, git"));
    assert!(login.sections.iter().any(|s| s.name == "2FA & Recovery"));

    let api = &preview.items[1];
    assert_eq!(api.item_kind, "apiCredential");
    assert_eq!(api.username, "LTAI5t1PuxAK");
    assert_eq!(api.password, "1PuxSecretSK!88");
    assert_eq!(api.dev_meta.provider, "Aliyun OSS");
    assert_eq!(api.dev_meta.endpoint, "cn-hangzhou");

    let ssh = &preview.items[2];
    assert_eq!(ssh.item_kind, "server");
    assert_eq!(ssh.dev_meta.host, "10.0.8.9");
    assert!(ssh.dev_meta.ssh_private_key.contains("TEST_1PUX_KEY"));
    assert!(ssh.dev_meta.ssh_public_key.starts_with("ssh-ed25519"));

    let db = &preview.items[3];
    assert_eq!(db.item_kind, "database");
    assert_eq!(db.dev_meta.db_engine, "PostgreSQL");
    assert_eq!(db.dev_meta.database_name, "orders");
    assert_eq!(db.dev_meta.port, "5432");
    assert_eq!(db.password, "DbPass!2026");

    // Preview JSON roundtrips cleanly
    let json_str = preview.to_json_string();
    assert!(json_str.contains("\"detectedFormat\":\"1password_1pux\""));
    assert!(json::parse_json(&json_str).is_some());
}

#[test]
fn raw_deflate_streaming_and_real_dynamic_huffman_1pux_archive_decompress_cleanly() {
    // 1. Real zlib Fixed-Huffman (BTYPE=01) raw deflate for `"hello hello hello"`
    let fixed_huffman_hello: &[u8] = &[203, 72, 205, 201, 201, 87, 200, 64, 144, 0];
    let inflated = zip_inflate::inflate_raw(fixed_huffman_hello, 1024).unwrap();
    assert_eq!(inflated, b"hello hello hello");

    // 2. Real zlib Dynamic-Huffman (BTYPE=10) multi-entry ZIP_DEFLATED .1pux archive
    //    (`export.attributes` + `export.data` with 12 login items!)
    let real_zip_hex = concat!(
        "504b0304140000000800cb6c8e5d339a30710f0000000d000000110000006578706f72742e61747472696275746573",
        "ab562a4b2d2acecccf53b232ac0500504b0304140000000800cb6c8e5db22426ff750100002d0c00000b0000006578",
        "706f72742e64617461b5d6bb4ec3301406e05701cfa58d734fa74ecc080403a883e558c1921347b19d52557d77ec84",
        "a1a0b3f9a02cc91f5fceb7fd17c238d76eb086ec3f2e64664efdbc326b27ff762103eb05d99367c1d4bb1cdfc20a72",
        "dd106945bfae744eb67e417b1e1e12b2219c59d1e9e9fcbac649427d68ac4ffd17e356cec2077a16d32cc529dc60a5",
        "55e1e74b88b8b80ba7b849f9e4d3dad1ec773b33f3642bbe583f2ab1e5ba0f03b4c232a9961195eee4f028856ad789",
        "5a616437302bf5e00f71464c0b62e37dca2d63287f4f72f87de2df7d2333e6a4a7f666dfd3618dee13723d5ec3961b",
        "3c45c153084fd1f134024f017c8a824f217c8a8e4f23f02980cf50f01984cfd0f159043e03f0390a3e87f0393a3e8f",
        "c0e700be40c11710be40c71711f802c09728f812c297e8f832025f02f80a055f41f80a1d5f45e02b005fa3e06b085f",
        "a3e3eb087c0de01b147c03e11b747c13816fa0928353f128d8f1287ec9a3312d8f82350fa9e7c145ef1f9a5e54d55b",
        "bbde7179be01504b01021403140000000800cb6c8e5d339a30710f0000000d00000011000000000000000000000080",
        "01000000006578706f72742e61747472696275746573504b01021403140000000800cb6c8e5db22426ff750100002d",
        "0c00000b000000000000000000000080013e0000006578706f72742e64617461504b05060000000002000200780000",
        "00dc0100000000"
    );
    let real_zip: Vec<u8> = (0..real_zip_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&real_zip_hex[i..i + 2], 16).unwrap())
        .collect();
    let reg = MigrationRegistry::default();
    let real_preview = reg
        .parse_for_provider("onepassword", "Real1Password8.1pux", &real_zip)
        .unwrap();
    assert_eq!(real_preview.summary.total_items, 12);
    assert_eq!(real_preview.summary.vault_names, vec!["RealZipVault".to_string()]);
    assert_eq!(real_preview.items[0].primary_domain(), "svc0.example.com");
    assert_eq!(real_preview.items[11].username, "alice11@example.com");
    assert_eq!(real_preview.items[11].password, "P@ssword!11");

    // 3. Streaming data-descriptor ZIP with RFC 1951 BTYPE=00 deflate framing
    let raw_json = br#"{"accounts":[{"vaults":[{"attrs":{"name":"StreamVault"},"items":[{"uuid":"s1","categoryUuid":"001","state":"active","overview":{"title":"StreamApp","url":"https://stream.app"},"details":{"loginFields":[{"designation":"username","value":"u1"},{"designation":"password","value":"p1"}]}}]}]}]}"#;
    let mut deflate_stream = Vec::new();
    deflate_stream.push(0x01); // BFINAL=1, BTYPE=00 (stored block inside deflate)
    let len = raw_json.len() as u16;
    deflate_stream.extend_from_slice(&len.to_le_bytes());
    deflate_stream.extend_from_slice(&(!len).to_le_bytes());
    deflate_stream.extend_from_slice(raw_json);

    let zip_bytes = build_deflated_zip("export.data", &deflate_stream, raw_json.len());
    let preview = reg
        .parse_for_provider("onepassword", "streaming.1pux", &zip_bytes)
        .unwrap();
    assert_eq!(preview.summary.total_items, 1);
    assert_eq!(preview.items[0].primary_domain(), "stream.app");
    assert_eq!(preview.items[0].username, "u1");
    assert_eq!(preview.items[0].password, "p1");
}

#[test]
fn onepassword_csv_handles_bom_multiline_quotes_totp_and_kinds() {
    let csv = "\u{FEFF}Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes,Type\r\n\
\"Cloudflare\",https://dash.cloudflare.com/login,ops@dev.io,\"P@ss\"\"word!\",otpauth://totp/CF:ops@dev.io?secret=GEZDGNBVGY3TQOJQ,true,false,infra,\"Line 1\r\nLine 2\",Login\r\n\
\"OpenAI Key\",https://api.openai.com,org-123,sk-proj-secret,,false,false,ai,Prod key,API Credential\r\n\
\"App Secrets\",,,\"\",,false,false,,KEY=VAL,Secure Note\r\n";

    let reg = MigrationRegistry::default();
    let preview = reg
        .parse_for_provider("onepassword", "1Password.csv", csv.as_bytes())
        .unwrap();

    assert_eq!(preview.detected_format, "1password_csv");
    assert_eq!(preview.summary.total_items, 3);
    assert_eq!(preview.summary.login_count, 1);
    assert_eq!(preview.summary.api_credential_count, 1);
    assert_eq!(preview.summary.secure_note_count, 1);
    assert_eq!(preview.summary.totp_count, 1);

    assert_eq!(preview.items[0].primary_domain(), "dash.cloudflare.com");
    assert_eq!(preview.items[0].password, "P@ss\"word!");
    assert_eq!(preview.items[0].totp_secret, "GEZDGNBVGY3TQOJQ");
    assert!(preview.items[0].is_favorite);
    assert!(preview.items[0].notes.contains("Line 1\r\nLine 2"));
}

#[test]
fn onepassword_op_cli_live_json_parses_without_touching_disk() {
    let op_json = r#"[
      {
        "id": "op1",
        "title": "Stripe Dashboard",
        "favorite": true,
        "vault": {"id": "v1", "name": "Engineering"},
        "category": "LOGIN",
        "urls": [
          {"primary": true, "href": "https://dashboard.stripe.com/login"},
          {"primary": false, "href": "https://billing.stripe.com"}
        ],
        "fields": [
          {"id": "username", "type": "STRING", "purpose": "USERNAME", "label": "username", "value": "founder@corp.io"},
          {"id": "password", "type": "CONCEALED", "purpose": "PASSWORD", "label": "password", "value": "StripeLive#99"},
          {"id": "otp1", "type": "OTP", "label": "one-time password", "value": "otpauth://totp/Stripe?secret=JBSWY3DPEHPK3PXP"}
        ]
      },
      {
        "id": "op2",
        "title": "Deploy Key",
        "vault": {"id": "v1", "name": "Engineering"},
        "category": "SSH_KEY",
        "fields": [
          {"id": "private_key", "type": "SSHKEY", "label": "private key", "value": "PKCS8", "ssh_formats": {"openssh": {"private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nOP_CLI_KEY\n-----END OPENSSH PRIVATE KEY-----"}}},
          {"id": "public_key", "type": "STRING", "label": "public key", "value": "ssh-ed25519 AAAA_OP_PUB"}
        ]
      }
    ]"#;

    let reg = MigrationRegistry::default();
    let preview = reg
        .parse_for_provider("onepassword", "op-live.json", op_json.as_bytes())
        .unwrap();

    assert_eq!(preview.detected_format, "1password_op_cli");
    assert_eq!(preview.summary.total_items, 2);
    assert_eq!(preview.summary.login_count, 1);
    assert_eq!(preview.summary.server_count, 1);
    assert_eq!(preview.items[0].primary_domain(), "dashboard.stripe.com");
    assert_eq!(
        preview.items[0].domains,
        vec![
            "dashboard.stripe.com".to_string(),
            "billing.stripe.com".to_string()
        ]
    );
    assert_eq!(preview.items[0].totp_secret, "JBSWY3DPEHPK3PXP");
    assert!(preview.items[1].dev_meta.ssh_private_key.contains("OP_CLI_KEY"));
    assert_eq!(preview.items[1].dev_meta.ssh_public_key, "ssh-ed25519 AAAA_OP_PUB");
}

#[test]
fn secure_shred_only_allows_export_files_and_deletes_cleanly() {
    let dir = std::env::temp_dir().join(format!("keyfold-shred-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let bad_path = dir.join("important.txt");
    std::fs::write(&bad_path, b"do not delete").unwrap();
    let err = secure_shred_export_file(&bad_path).unwrap_err();
    assert!(matches!(err, MigrationError::SecureShredRefused(_)));
    assert!(bad_path.exists());

    let csv_path = dir.join("temp_export.csv");
    std::fs::write(&csv_path, b"Title,Password\nGitHub,SuperSecret123\n").unwrap();
    secure_shred_export_file(&csv_path).unwrap();
    assert!(!csv_path.exists());

    let _ = std::fs::remove_dir_all(&dir);
}
